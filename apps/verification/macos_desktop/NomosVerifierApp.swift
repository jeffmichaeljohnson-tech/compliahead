import AppKit
import AVFoundation
import CoreMotion
import CoreMedia
import CoreVideo
import CryptoKit
import Foundation
import LocalAuthentication
import Security
import SwiftUI

private final class ThreadSafePitchBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [Double] = []

    func append(_ pitchDeg: Double) {
        guard pitchDeg.isFinite else { return }
        lock.lock()
        values.append(pitchDeg)
        lock.unlock()
    }

    func snapshot() -> [Double] {
        lock.lock()
        defer { lock.unlock() }
        return values
    }
}

/// Where the guardian key blob lives. Ad-hoc local signing carries no `keychain-access-groups` entitlement, so the
/// data-protection keychain answers `errSecMissingEntitlement` (-34018); the blob then goes to the login keychain and
/// the status says so. The key itself stays in the Secure Enclave either way.
enum GuardianKeychainStatus: String {
    case dataProtectionKeychain = "DATA_PROTECTION_KEYCHAIN"
    case unentitledLocalKeychainFallback = "UNENTITLED_LOCAL_KEYCHAIN_FALLBACK"
    case secureEnclaveUnavailable = "SECURE_ENCLAVE_UNAVAILABLE"
    case keychainError = "KEYCHAIN_ERROR"
}

/// Secure Enclave guardian key persisted as a Keychain-held key blob, gated by the current biometric set.
/// There is no software fallback: without a Secure Enclave the receipt is refused.
private struct HardwareEnclaveP256Signer {
    private static let keychainService = "org.compliahead.verifier"
    private static let keychainAccount = "org.compliahead.verifier.guardian.p256"
    private let key: SecureEnclave.P256.Signing.PrivateKey

    private static func baseQuery(dataProtection: Bool, account: String = keychainAccount) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
        ]
        if dataProtection {
            query[kSecUseDataProtectionKeychain as String] = true
        }
        return query
    }

    private static func loadKeyBlob(dataProtection: Bool) -> (Data?, OSStatus) {
        var query = baseQuery(dataProtection: dataProtection)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        return (status == errSecSuccess ? item as? Data : nil, status)
    }

    private static func storeKeyBlob(_ blob: Data, dataProtection: Bool) -> OSStatus {
        var query = baseQuery(dataProtection: dataProtection)
        query[kSecValueData as String] = blob
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(query as CFDictionary, nil)
    }

    /// Read-only lookup of an account that is never written: reports the keychain tier without touching the guardian key.
    static func probeKeychainStatus() -> GuardianKeychainStatus {
        var query = baseQuery(dataProtection: true, account: keychainAccount + ".selftest-probe")
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        switch SecItemCopyMatching(query as CFDictionary, nil) {
        case errSecSuccess, errSecItemNotFound: return .dataProtectionKeychain
        case errSecMissingEntitlement: return .unentitledLocalKeychainFallback
        default: return .keychainError
        }
    }

    static func loadOrCreate() -> (signer: HardwareEnclaveP256Signer?, status: GuardianKeychainStatus) {
        guard SecureEnclave.isAvailable else { return (nil, .secureEnclaveUnavailable) }
        var dataProtection = true
        var (blob, status) = loadKeyBlob(dataProtection: true)
        if status == errSecMissingEntitlement || status == errSecItemNotFound {
            // An entitled build must still find a blob an earlier ad-hoc build left in the login keychain,
            // or it would mint a new guardian key and orphan the enrolled public key.
            let legacy = loadKeyBlob(dataProtection: false)
            // A legacy read that is denied or not allowed now is not "absent": minting then would orphan the enrolled key.
            if status == errSecItemNotFound, legacy.1 != errSecSuccess, legacy.1 != errSecItemNotFound {
                return (nil, .keychainError)
            }
            if status == errSecMissingEntitlement || legacy.1 == errSecSuccess {
                dataProtection = false
                (blob, status) = legacy
            }
        }
        if let blob, let stored = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob) {
            return (HardwareEnclaveP256Signer(key: stored), dataProtection ? .dataProtectionKeychain : .unentitledLocalKeychainFallback)
        }
        guard status == errSecItemNotFound || status == errSecSuccess else { return (nil, .keychainError) }
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            nil
        ), let created = try? SecureEnclave.P256.Signing.PrivateKey(accessControl: access) else {
            return (nil, .keychainError)
        }
        var stored = storeKeyBlob(created.dataRepresentation, dataProtection: dataProtection)
        if stored == errSecMissingEntitlement && dataProtection {
            // An unprovisioned local build can read "not found" yet be refused on write: keep the blob in the login keychain.
            dataProtection = false
            stored = storeKeyBlob(created.dataRepresentation, dataProtection: false)
        }
        guard stored == errSecSuccess else { return (nil, .keychainError) }
        return (HardwareEnclaveP256Signer(key: created), dataProtection ? .dataProtectionKeychain : .unentitledLocalKeychainFallback)
    }

    var publicKeyPem: String {
        key.publicKey.pemRepresentation
    }

    func sign(_ data: Data) throws -> Data {
        try key.signature(for: data).derRepresentation
    }

    /// Signs with the key re-bound to the `LAContext` that already passed Touch ID, so the Secure Enclave reuses
    /// that authentication instead of prompting a second time. Without a context the key prompts on its own.
    func sign(_ data: Data, authenticatedBy context: LAContext?) throws -> Data {
        guard let context else { return try sign(data) }
        let bound = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: key.dataRepresentation, authenticationContext: context)
        return try bound.signature(for: data).derRepresentation
    }
}

/// Mirrors `canonical_companion_transcript` in `apps/verification/companion_receipt_verifier.py`.
private func canonicalCompanionTranscript(challengeB64url: String, ticketId: String, diffSha256: String, selectedCode: Int, dwellMs: Int) -> Data {
    func lengthPrefixed(_ value: String) -> String { "\(value.utf8.count):\(value)" }
    let fields = [
        "COMPLIAHEAD-COMPANION-V1",
        lengthPrefixed(challengeB64url),
        lengthPrefixed(ticketId),
        lengthPrefixed(diffSha256),
        String(selectedCode),
        String(dwellMs),
    ]
    return Data(fields.joined(separator: "|").utf8)
}

// MARK: - Companion transport guards (begin)

/// The only hosts the companion may reach over plaintext HTTP: the loopback portal.
private let loopbackPortalHosts: Set<String> = ["127.0.0.1", "localhost", "::1", "[::1]"]

/// Accepts https to any host, or http only to a loopback host. Refuses user info and fragments.
/// Keeps scheme, host and port; drops path and query.
private func portalBase(_ raw: String) -> URL? {
    guard let parts = URLComponents(string: raw), let scheme = parts.scheme?.lowercased(),
          let host = parts.host?.lowercased(), !host.isEmpty,
          parts.user == nil, parts.password == nil, parts.fragment == nil else { return nil }
    guard scheme == "https" || (scheme == "http" && loopbackPortalHosts.contains(host)) else { return nil }
    var base = URLComponents()
    base.scheme = scheme
    base.host = host
    base.port = parts.port
    return base.url
}

/// A step-up request: from the command line, or from `compliahead://verify?...` / `https://compliahead.org/verify?...`.
struct CompanionRequest: Equatable {
    let semanticTarget: String
    let challengeB64url: String
    let ticketId: String
    let diffSha256: String
    let portalUrl: String
    let credentialId: String
}

private let companionDeepLinkKeys: Set<String> = ["semantic_target", "challenge", "ticket_id", "diff_sha256", "portal_url", "credential_id"]
private let base64UrlCharacters = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

/// Parses a verify deep link. Refuses other schemes, paths and hosts, any http link, user info, fragments, unknown or
/// repeated query keys, and malformed values. A deep-linked portal must be loopback, so a web page cannot redirect the
/// signed receipt to a remote server.
func parseCompanionDeepLink(_ url: URL) -> CompanionRequest? {
    guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false), let scheme = parts.scheme?.lowercased(),
          parts.user == nil, parts.password == nil, parts.fragment == nil else { return nil }
    switch scheme {
    case "compliahead":
        guard parts.host?.lowercased() == "verify", parts.port == nil, parts.path.isEmpty || parts.path == "/" else { return nil }
    case "https":
        guard parts.host?.lowercased() == "compliahead.org", parts.port == nil || parts.port == 443, parts.path == "/verify" else { return nil }
    default:
        return nil
    }
    var values: [String: String] = [:]
    for item in parts.queryItems ?? [] {
        guard companionDeepLinkKeys.contains(item.name), values[item.name] == nil, let value = item.value, value.unicodeScalars.count <= 512 else { return nil }
        values[item.name] = value
    }
    let isBase64Url = { (text: String) in text.unicodeScalars.allSatisfy { base64UrlCharacters.contains($0) } }
    let challenge = values["challenge"] ?? "", diff = values["diff_sha256"] ?? "", ticket = values["ticket_id"] ?? ""
    let target = values["semantic_target"] ?? "", portal = values["portal_url"] ?? "", credential = values["credential_id"] ?? ""
    guard !challenge.isEmpty, challenge.unicodeScalars.count <= 256, isBase64Url(challenge), isBase64Url(credential), isBase64Url(ticket), ticket.unicodeScalars.count <= 64,
          diff.count == 64, diff.allSatisfy({ $0.isASCII && "0123456789abcdef".contains($0) }),
          target.unicodeScalars.count <= displayedTargetLimit, !target.unicodeScalars.contains(where: unsafeDisplayScalars.contains),
          target.isEmpty || !target.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
    if !portal.isEmpty {
        guard let base = portalBase(portal), let host = base.host, loopbackPortalHosts.contains(host) else { return nil }
    }
    return CompanionRequest(semanticTarget: target, challengeB64url: challenge, ticketId: ticket, diffSha256: diff, portalUrl: portal, credentialId: credential)
}

/// Scalars never drawn from untrusted text: controls and bidi overrides (Cc/Cf), line and paragraph separators, illegal scalars,
/// and the Hangul fillers (U+115F, U+1160, U+3164, U+FFA0), which are letters that render as blank space.
let unsafeDisplayScalars = CharacterSet.controlCharacters.union(.newlines).union(.illegalCharacters)
    .union(CharacterSet(charactersIn: "\u{115F}\u{1160}\u{3164}\u{FFA0}"))
/// The Touch ID reason and the HUD show at most this many scalars of a target, so a deep link must fit in it whole.
let displayedTargetLimit = 60

// MARK: - Companion transport guards (end)

/// Fetches the portal CSRF token through a challenge peek, then POSTs the signed receipt. The server only reports.
private func submitCompanionReceipt(portal: URL, receipt: [String: Any]) async -> String {
    guard let challengeId = receipt["challenge_b64url"] as? String,
          var peek = URLComponents(url: portal.appendingPathComponent("api/challenge"), resolvingAgainstBaseURL: false) else {
        return "Receipt not sent: invalid portal URL"
    }
    peek.queryItems = [URLQueryItem(name: "challenge_id", value: challengeId)]
    do {
        guard let peekUrl = peek.url else { return "Receipt not sent: invalid portal URL" }
        let (peekData, _) = try await URLSession.shared.data(from: peekUrl)
        guard let meta = try JSONSerialization.jsonObject(with: peekData) as? [String: Any],
              let csrf = meta["csrf_token"] as? String else {
            return "Receipt not sent: challenge unknown or used"
        }
        var request = URLRequest(url: portal.appendingPathComponent("api/companion-receipt"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(csrf, forHTTPHeaderField: "X-CompliAhead-CSRF")
        request.setValue(csrf, forHTTPHeaderField: "X-Nomos-CSRF")
        request.httpBody = try JSONSerialization.data(withJSONObject: receipt)
        let (data, response) = try await URLSession.shared.data(for: request)
        let reply = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        let reason = String((reply?["reason"] as? String ?? "UNREADABLE_REPLY").prefix(80))
        let verified = (response as? HTTPURLResponse)?.statusCode == 200 && (reply?["receipt_verified"] as? Bool) == true
        return verified ? "Server verified: \(reason)" : "Server refused: \(reason)"
    } catch {
        return "Receipt not confirmed: \(error.localizedDescription)"
    }
}

/// Server-supplied and command-line text is untrusted: strip control characters and cap the length before it reaches the screen.
private func shown(_ text: String, limit: Int = 80) -> String {
    let kept = String(String.UnicodeScalarView(text.unicodeScalars.filter { !unsafeDisplayScalars.contains($0) }))
    return String(kept.prefix(limit))
}

/// Reads the three anti-pocket-tap candidate codes the portal serves for a challenge, and the target the portal minted it
/// for. The correct code is never served. Exactly 3 integers in 10...99 and a target string, or nil.
private func fetchConfirmCandidates(portal: URL, challengeB64url: String) async -> (codes: [Int], target: String)? {
    guard var peek = URLComponents(url: portal.appendingPathComponent("api/challenge"), resolvingAgainstBaseURL: false) else { return nil }
    peek.queryItems = [URLQueryItem(name: "challenge_id", value: challengeB64url)]
    guard let url = peek.url, let (data, response) = try? await URLSession.shared.data(from: url),
          (response as? HTTPURLResponse)?.statusCode == 200,
          let reply = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let challenge = reply["challenge"] as? [String: Any],
          let raw = challenge["confirm_candidates"] as? [Any], raw.count == 3,
          let target = challenge["semantic_target"] as? String else { return nil }
    let codes = raw.compactMap { $0 as? Int }
    return codes.count == 3 && codes.allSatisfy({ (10...99).contains($0) }) ? (codes, target) : nil
}

private func base64UrlNoPadding(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private struct ChromaFrameMean: Sendable {
    let red: Double
    let green: Double
    let blue: Double
}

/// Each pad must raise its two channels above the third, measured against a neutral-pad baseline frame,
/// because skin and ambient light dominate the absolute channel values.
private enum ChromaPad: CaseIterable {
    case cyan, magenta, yellow

    private static let minimumChannelDelta = 2.0

    var color: Color {
        switch self {
        case .cyan: return Color(red: 0.0, green: 1.0, blue: 1.0)
        case .magenta: return Color(red: 1.0, green: 0.0, blue: 1.0)
        case .yellow: return Color(red: 1.0, green: 1.0, blue: 0.0)
        }
    }

    func isReflected(in frame: ChromaFrameMean, over baseline: ChromaFrameMean) -> Bool {
        let red = frame.red - baseline.red
        let green = frame.green - baseline.green
        let blue = frame.blue - baseline.blue
        switch self {
        case .cyan: return min(green, blue) > red + Self.minimumChannelDelta
        case .magenta: return min(red, blue) > green + Self.minimumChannelDelta
        case .yellow: return min(red, green) > blue + Self.minimumChannelDelta
        }
    }
}

/// Holds the center-region mean of the most recent BGRA camera frame. Frames are never stored or transmitted.
private final class ChromaFrameSampler: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var latestMean: ChromaFrameMean?

    func clear() {
        lock.lock()
        latestMean = nil
        lock.unlock()
    }

    func latest() -> ChromaFrameMean? {
        lock.lock()
        defer { lock.unlock() }
        return latestMean
    }

    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection) {
        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }
        guard let base = CVPixelBufferGetBaseAddress(pixelBuffer) else { return }
        let width = CVPixelBufferGetWidth(pixelBuffer)
        let height = CVPixelBufferGetHeight(pixelBuffer)
        let rowBytes = CVPixelBufferGetBytesPerRow(pixelBuffer)
        let pixels = base.assumingMemoryBound(to: UInt8.self)
        var red = 0.0, green = 0.0, blue = 0.0, count = 0.0
        for row in stride(from: height / 4, to: height * 3 / 4, by: 8) {
            for column in stride(from: width / 4, to: width * 3 / 4, by: 8) {
                let offset = row * rowBytes + column * 4
                blue += Double(pixels[offset])
                green += Double(pixels[offset + 1])
                red += Double(pixels[offset + 2])
                count += 1
            }
        }
        guard count > 0 else { return }
        let mean = ChromaFrameMean(red: red / count, green: green / count, blue: blue / count)
        lock.lock()
        latestMean = mean
        lock.unlock()
    }
}

private final class ChromaCameraSession: @unchecked Sendable {
    private let session = AVCaptureSession()
    private let sampler = ChromaFrameSampler()
    private let queue = DispatchQueue(label: "org.compliahead.verifier.chroma")

    init?(device: AVCaptureDevice) {
        guard let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input) else { return nil }
        session.addInput(input)
        let output = AVCaptureVideoDataOutput()
        output.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA]
        output.alwaysDiscardsLateVideoFrames = true
        output.setSampleBufferDelegate(sampler, queue: queue)
        guard session.canAddOutput(output) else { return nil }
        session.addOutput(output)
    }

    func start() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            queue.async {
                self.session.startRunning()
                continuation.resume()
            }
        }
    }

    func stop() {
        queue.async {
            self.session.stopRunning()
        }
    }

    func meanAfterSettling(nanoseconds: UInt64) async -> ChromaFrameMean? {
        sampler.clear()
        try? await Task.sleep(nanoseconds: nanoseconds)
        return sampler.latest()
    }
}

/// CompliAhead Native macOS Desktop Multi-Modal Human Verification Ghost HUD (`NomosVerifierApp.swift`).
@MainActor
final class NomosDesktopQuorumViewModel: ObservableObject {
    @Published var statusBanner: String = "Awaiting Consequential Step-Up Ticket"
    /// The target the portal minted the bound challenge for; empty until `loadConfirmCandidates(for:)` accepts it.
    @Published private(set) var portalTarget: String = ""
    @Published var activeChromaHex: Color = Color(red: 0.06, green: 0.09, blue: 0.16)
    @Published var touchIdVerified: Bool = false
    @Published var visualChromaVerified: Bool = false
    @Published var gestureOrImuVerified: Bool = false
    @Published var quorumSignatureB64url: String = ""
    @Published var confirmCandidates: [Int] = []

    private let headphoneMotion = CMHeadphoneMotionManager()
    private let guardianKeyLoad = HardwareEnclaveP256Signer.loadOrCreate()
    private var guardianSigningKey: HardwareEnclaveP256Signer? { guardianKeyLoad.signer }
    private var openedNanoseconds: UInt64 = DispatchTime.now().uptimeNanoseconds
    private var signedDwellMs: Int = 0
    private var signedCode: Int = 0
    /// The context that passed Touch ID for this challenge; handed to the Secure Enclave key at signing time.
    private var authenticatedContext: LAContext?
    /// Bumped by every reset. A sensor or network result that started under an older request is dropped, so a deep link
    /// that swaps the request mid-check cannot inherit the previous request's Touch ID, chroma, nod or codes.
    private var requestGeneration: UInt64 = 0
    /// The request the last reset bound. A code tap rendered for a newer request before `.task(id:)` has reset is refused.
    private var boundRequest: CompanionRequest?

    func exportedGuardianPublicKeyPem() -> String? {
        guardianSigningKey?.publicKeyPem
    }

    private let blockedVirtualCameras: [String] = [
        "obs virtual camera", "obs-camera", "manycam", "snap camera",
        "camtwist", "loopback video", "ndi video", "droidcam", "epoccam"
    ]

    /// Fetches the portal's three candidate codes and the target it minted the challenge for. Without exactly 3 valid codes,
    /// or when the request names a different target than the portal, the challenge is refused. Touch ID and the HUD then show
    /// the portal's target, so a deep link that carries a real challenge cannot relabel what is being approved.
    func loadConfirmCandidates(for request: CompanionRequest) async {
        confirmCandidates = []
        portalTarget = ""
        let generation = requestGeneration
        var reply: (codes: [Int], target: String)?
        if let portal = portalBase(request.portalUrl), !request.challengeB64url.isEmpty {
            reply = await fetchConfirmCandidates(portal: portal, challengeB64url: request.challengeB64url)
        }
        guard generation == requestGeneration else { return }
        guard let reply else {
            statusBanner = "Challenge Refused: Portal Did Not Serve 3 Confirm Candidates"
            return
        }
        let target = NomosVerifierDesktopMain.displayedTarget(reply.target)
        guard [NomosVerifierDesktopMain.genericTarget, target].contains(request.semanticTarget) else {
            statusBanner = "Challenge Refused: Link Target Differs From The Portal's Challenge"
            return
        }
        portalTarget = target
        confirmCandidates = reply.codes
    }

    func resetChallengeTimer(for request: CompanionRequest) {
        requestGeneration &+= 1
        boundRequest = request
        portalTarget = ""
        statusBanner = "Awaiting Consequential Step-Up Ticket"
        confirmCandidates = []
        openedNanoseconds = DispatchTime.now().uptimeNanoseconds
        touchIdVerified = false
        visualChromaVerified = false
        gestureOrImuVerified = false
        quorumSignatureB64url = ""
        authenticatedContext?.invalidate()
        authenticatedContext = nil
    }

    func verifyPhysicalCameraNotVirtual() -> (AVCaptureDevice?, String) {
        let discovery = AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInWideAngleCamera, .external],
            mediaType: .video,
            position: .unspecified
        )
        guard !discovery.devices.isEmpty else {
            return (nil, "NO_PHYSICAL_CAMERA_DETECTED")
        }
        // An installed virtual camera is skipped, not fatal: only its frames would be untrusted. Names catch the known
        // ones; the CoreMediaIO transport type 'virt' catches any camera extension that declares itself virtual.
        let virtualTransport: Int32 = 0x7669_7274  // 'virt'
        let physical = discovery.devices.filter { device in
            let label = "\(device.localizedName) \(device.manufacturer)".lowercased()
            return device.transportType != virtualTransport && !blockedVirtualCameras.contains(where: { label.contains($0) })
        }
        guard let preferred = physical.first(where: { $0.deviceType == .builtInWideAngleCamera }) ?? physical.first else {
            return (nil, "VIRTUAL_CAMERA_BLOCKED:NO_PHYSICAL_CAMERA_REMAINS")
        }
        return (preferred, preferred.localizedName)
    }

    func authenticateTouchIDBiometric() async -> Bool {
        let semanticTarget = portalTarget
        guard !semanticTarget.isEmpty else {
            statusBanner = "Waiting For The Portal's Challenge"
            return false
        }
        let context = LAContext()
        context.localizedFallbackTitle = ""
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) else {
            statusBanner = "TouchID Biometric Hardware Unavailable"
            return false
        }
        let generation = requestGeneration
        do {
            let reason = "Confirm CompliAhead Step-Up Target: \(semanticTarget)"
            let ok = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
            guard generation == requestGeneration else {
                context.invalidate()
                return false
            }
            touchIdVerified = ok
            authenticatedContext = ok ? context : nil
            return ok
        } catch {
            report("TouchID Verification Rejected", from: generation)
            return false
        }
    }

    func runThreeFrameScreenChromaSequence() async -> Bool {
        visualChromaVerified = false
        let generation = requestGeneration
        let camCheck = verifyPhysicalCameraNotVirtual()
        guard let device = camCheck.0 else {
            statusBanner = camCheck.1
            return false
        }
        guard await AVCaptureDevice.requestAccess(for: .video) else {
            report("Camera Access Denied — Screen-Chroma Not Captured", from: generation)
            return false
        }
        guard let camera = ChromaCameraSession(device: device) else {
            report("Camera Session Unavailable — Screen-Chroma Not Captured", from: generation)
            return false
        }
        await camera.start()
        defer { camera.stop() }

        let neutralPad = Color(red: 0.06, green: 0.09, blue: 0.16)
        activeChromaHex = neutralPad
        defer { activeChromaHex = neutralPad }
        guard let baseline = await camera.meanAfterSettling(nanoseconds: 600_000_000) else {
            report("No Camera Frames — Screen-Chroma Not Captured", from: generation)
            return false
        }
        for pad in ChromaPad.allCases.shuffled() {  // a fresh order per run, so pre-recorded frames do not line up
            activeChromaHex = pad.color
            guard let frame = await camera.meanAfterSettling(nanoseconds: 350_000_000),
                  pad.isReflected(in: frame, over: baseline) else {
                report("Screen-Chroma Reflection Not Detected", from: generation)
                return false
            }
        }
        guard generation == requestGeneration else { return false }
        visualChromaVerified = true
        return true
    }

    func sampleClamshellAirPodsImuNod(pitchSamplesDegrees: [Double]) -> Bool {
        guard pitchSamplesDegrees.count >= 5, pitchSamplesDegrees.allSatisfy(\.isFinite) else { return false }
        var nodPeaks = 0
        for idx in 1..<(pitchSamplesDegrees.count - 1) {
            let curr = pitchSamplesDegrees[idx]
            if curr <= -10.0 && curr <= pitchSamplesDegrees[idx - 1] && curr <= pitchSamplesDegrees[idx + 1] {
                nodPeaks += 1
            }
        }
        gestureOrImuVerified = nodPeaks >= 2
        return gestureOrImuVerified
    }

    func collectLiveHeadphoneImuSamples() async -> Bool {
        let generation = requestGeneration
        guard headphoneMotion.isDeviceMotionAvailable else {
            statusBanner = "AirPods IMU Unavailable — Connect AirPods Pro/Max for Nod Quorum"
            return false
        }
        let pitchBuffer = ThreadSafePitchBuffer()
        let queue = OperationQueue()
        headphoneMotion.startDeviceMotionUpdates(to: queue) { motion, _ in
            if let pitchRad = motion?.attitude.pitch {
                pitchBuffer.append(pitchRad * 180.0 / .pi)
            }
        }
        try? await Task.sleep(nanoseconds: 1_200_000_000)
        headphoneMotion.stopDeviceMotionUpdates()
        guard generation == requestGeneration else { return false }
        return sampleClamshellAirPodsImuNod(pitchSamplesDegrees: pitchBuffer.snapshot())
    }

    func finalizeSignedQuorumReceipt(for request: CompanionRequest, selectedCode: Int) -> String? {
        guard request == boundRequest else {
            statusBanner = "Receipt Refused: Request Changed — Approve Again"
            return nil
        }
        let challengeB64url = request.challengeB64url, ticketId = request.ticketId, diffSha256 = request.diffSha256
        let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - openedNanoseconds) / 1_000_000.0
        guard elapsedMs >= 1500.0, touchIdVerified, visualChromaVerified, gestureOrImuVerified else {
            statusBanner = "Quorum Incomplete (Requires >=1500ms Dwell + TouchID + Chroma + Gesture/IMU)"
            return nil
        }
        guard confirmCandidates.contains(selectedCode) else {
            statusBanner = "Receipt Refused: Code Is Not One The Portal Offered"
            return nil
        }
        let hex64 = diffSha256.count == 64 && diffSha256.allSatisfy { $0.isASCII && "0123456789abcdef".contains($0) }
        guard !challengeB64url.isEmpty, hex64 else {
            statusBanner = "Receipt Refused: Server Challenge and Diff Digest Required"
            return nil
        }
        guard let signer = guardianSigningKey else {
            statusBanner = "Receipt Refused: Secure Enclave Key Unavailable (\(guardianKeyLoad.status.rawValue))"
            return nil
        }
        let transcript = canonicalCompanionTranscript(
            challengeB64url: challengeB64url,
            ticketId: ticketId,
            diffSha256: diffSha256,
            selectedCode: selectedCode,
            dwellMs: Int(elapsedMs)
        )
        guard let sigDer = try? signer.sign(transcript, authenticatedBy: authenticatedContext) else {
            statusBanner = "Receipt Refused: Secure Enclave Signing Failed"
            return nil
        }
        let encoded = base64UrlNoPadding(sigDer)
        // One Touch ID approves one signature: a later tap needs a fresh biometric.
        authenticatedContext?.invalidate()
        authenticatedContext = nil
        touchIdVerified = false
        quorumSignatureB64url = encoded
        statusBanner = "Companion Receipt Signed"
        signedDwellMs = Int(elapsedMs)
        signedCode = selectedCode
        return encoded
    }

    func submitSignedReceipt(for request: CompanionRequest) async {
        guard request == boundRequest, !quorumSignatureB64url.isEmpty, !request.credentialId.isEmpty,
              let portal = portalBase(request.portalUrl) else {
            statusBanner = "Receipt Not Sent: Portal URL and Credential ID Required"
            return
        }
        let generation = requestGeneration
        let verdict = await submitCompanionReceipt(portal: portal, receipt: [
            "challenge_b64url": request.challengeB64url,
            "credential_id": request.credentialId,
            "ticket_id": request.ticketId,
            "diff_sha256": request.diffSha256,
            "selected_code": signedCode,
            "dwell_ms": signedDwellMs,
            "signature_b64url": quorumSignatureB64url,
        ])
        report(verdict, from: generation)
    }

    /// Writes a banner only while the request it describes is still on screen.
    private func report(_ text: String, from generation: UInt64) {
        if generation == requestGeneration { statusBanner = text }
    }
}

/// The step-up request on screen. Command-line arguments set the first one; an accepted deep link replaces it and keeps
/// the launch portal and credential unless the link names its own.
@MainActor
final class CompanionRequestRouter: ObservableObject {
    @Published private(set) var request: CompanionRequest
    @Published private(set) var refusal: String = ""

    init(initial: CompanionRequest) {
        request = initial
    }

    func open(_ url: URL) {
        guard let link = parseCompanionDeepLink(url) else {
            refusal = "Deep Link Refused: Untrusted Host, Cleartext Remote HTTP or Malformed Request"
            return
        }
        refusal = ""
        request = CompanionRequest(
            semanticTarget: NomosVerifierDesktopMain.displayedTarget(link.semanticTarget),
            challengeB64url: link.challengeB64url,
            ticketId: link.ticketId,
            diffSha256: link.diffSha256,
            portalUrl: link.portalUrl.isEmpty ? request.portalUrl : link.portalUrl,
            credentialId: link.credentialId.isEmpty ? request.credentialId : link.credentialId
        )
    }
}

/// AppKit delivers `compliahead://` opens to the application delegate; they reach the same router as `.onOpenURL`.
private final class CompanionAppDelegate: NSObject, NSApplicationDelegate {
    let router: CompanionRequestRouter

    init(router: CompanionRequestRouter) {
        self.router = router
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        urls.forEach { router.open($0) }
    }
}

struct NomosGhostHUDView: View {
    @StateObject private var vm = NomosDesktopQuorumViewModel()
    @ObservedObject var router: CompanionRequestRouter

    var body: some View {
        let req = router.request
        let ticketId = req.ticketId, diffSha256 = req.diffSha256
        VStack(alignment: .leading, spacing: 12) {
            Text("CompliAhead Multi-Modal Human Verifier")
                .font(.headline)
                .foregroundColor(.green)
            Text(vm.statusBanner)
                .font(.subheadline)
            if !router.refusal.isEmpty {
                Text(router.refusal)
                    .font(.caption)
                    .foregroundColor(.orange)
            }
            Text(vm.portalTarget.isEmpty ? "Approving: (waiting for the portal)" : "Approving: \(shown(vm.portalTarget))")
                .font(.system(.caption, design: .monospaced))
            Text("Ticket: \(shown(ticketId))  Diff: \(shown(diffSha256, limit: 12))")
                .font(.system(.caption, design: .monospaced))
            RoundedRectangle(cornerRadius: 12)
                .fill(vm.activeChromaHex)
                .frame(height: 72)
                .overlay(Text("3-Frame Screen-Chroma Reflection Pad").font(.caption).foregroundColor(.white))
            HStack(spacing: 10) {
                Button("1. TouchID + Screen-Chroma") {
                    Task {
                        let bio = await vm.authenticateTouchIDBiometric()
                        if bio {
                            _ = await vm.runThreeFrameScreenChromaSequence()
                        }
                    }
                }
                Button("2. Verify AirPods IMU Nod") {
                    Task { _ = await vm.collectLiveHeadphoneImuSamples() }
                }
            }
            Text("3. Tap the code shown on the portal screen")
                .font(.caption)
            HStack(spacing: 10) {
                ForEach(vm.confirmCandidates, id: \.self) { code in
                    Button("\(code)") {
                        Task {
                            if vm.finalizeSignedQuorumReceipt(for: req, selectedCode: code) != nil {
                                await vm.submitSignedReceipt(for: req)
                            }
                        }
                    }
                }
            }
            if !vm.quorumSignatureB64url.isEmpty {
                Text("Receipt Signature: \(vm.quorumSignatureB64url.prefix(24))...")
                    .font(.system(.caption, design: .monospaced))
            }
        }
        .padding(18)
        .frame(width: 440)
        .task(id: req) {
            // A new request starts a new dwell window and clears every modality the previous one passed.
            vm.resetChallengeTimer(for: req)
            await vm.loadConfirmCandidates(for: req)
        }
        .onOpenURL { router.open($0) }
    }
}

struct NomosVerifierDesktopMain {
    static func configureFloatingGhostPanel(panel: NSPanel) {
        panel.level = .floating
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
    }

    static func argumentValue(_ flag: String, in args: [String]) -> String {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return "" }
        return args[idx + 1]
    }

    /// The Touch ID reason names the real target (`--semantic-target`), without control characters, else the generic step-up.
    /// Shown when no target was named: it accepts whatever target the portal minted the challenge for.
    static let genericTarget = "INTERACTIVE_STEP_UP"

    static func displayedTarget(_ raw: String) -> String {
        let kept = String(String.UnicodeScalarView(raw.unicodeScalars.filter { !unsafeDisplayScalars.contains($0) }))
            .trimmingCharacters(in: .whitespaces)
        return kept.isEmpty ? genericTarget : String(String.UnicodeScalarView(kept.unicodeScalars.prefix(displayedTargetLimit)))
    }

    @MainActor
    static func runEntrypoint() {
        let args = CommandLine.arguments
        if args.contains("--self-test-json") {
            // Ephemeral software key: proves CryptoKit P-256 works without touching the guardian key. The keychain
            // probe is a read-only lookup of an account that is never written.
            let samplePayload = Data("COMPLIAHEAD_MACOS_VERIFIER_SELFTEST".utf8)
            let sigDer = try? P256.Signing.PrivateKey().signature(for: samplePayload).derRepresentation
            let sigHex = sigDer?.prefix(8).map { String(format: "%02x", $0) }.joined() ?? ""
            print("{\"app\":\"CompliAheadVerifier\",\"platform\":\"macOS\",\"cryptokit_p256_ready\":\(!sigHex.isEmpty),\"secure_enclave_available\":\(SecureEnclave.isAvailable),\"guardian_keychain_status\":\"\(HardwareEnclaveP256Signer.probeKeychainStatus().rawValue)\",\"sig_prefix\":\"\(sigHex)\"}")
            return
        }
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let panel = NSPanel(
            contentRect: NSRect(x: 160, y: 160, width: 460, height: 360),
            styleMask: [.titled, .closable, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        configureFloatingGhostPanel(panel: panel)
        panel.title = "CompliAhead Multi-Modal Verifier"
        let router = CompanionRequestRouter(initial: CompanionRequest(
            semanticTarget: displayedTarget(argumentValue("--semantic-target", in: args)),
            challengeB64url: argumentValue("--challenge", in: args),
            ticketId: argumentValue("--ticket-id", in: args),
            diffSha256: argumentValue("--diff-sha256", in: args),
            portalUrl: argumentValue("--portal-url", in: args),
            credentialId: argumentValue("--credential-id", in: args)
        ))
        let delegate = CompanionAppDelegate(router: router)
        app.delegate = delegate
        panel.contentView = NSHostingView(rootView: NomosGhostHUDView(router: router))
        panel.makeKeyAndOrderFront(nil)
        withExtendedLifetime(delegate) { app.run() }  // NSApplication holds its delegate weakly
    }
}

// Top-level code runs on the main thread; this traps instead of running the UI anywhere else.
MainActor.assumeIsolated { NomosVerifierDesktopMain.runEntrypoint() }
