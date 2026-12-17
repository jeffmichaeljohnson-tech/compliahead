import AuthenticationServices
import AVFoundation
import CoreImage
import CryptoKit
import Foundation
import Security
import SwiftUI

/// CompliAhead iOS Companion (`NomosMobileApp.swift`).
/// Scans the portal's `?challenge_id=` QR link, requires a local passkey assertion over that server challenge,
/// signs a companion receipt with a Secure Enclave key, and POSTs it to `/api/companion-receipt`.
/// The server verifies the receipt signature only: it does not see the passkey assertion, and a receipt never
/// approves a step-up ticket. This app measures no face liveness, lip movement or speech.
///
/// Anti-pocket-tap code: the portal shows one confirm code on its own screen and serves only three candidate codes
/// to this app. The person taps the candidate that matches the portal screen, and that code is signed into the receipt.
///
/// Reaching a portal that accepts only loopback Host headers from a phone (UNTESTED; no device run has confirmed it):
/// 1. Put an https tunnel in front of `localhost:8765` that rewrites the Host header to `localhost`.
/// 2. Start the portal with its `rp_id` set to the tunnel's domain.
/// 3. Add that domain to this app's `webcredentials:` associated-domains entitlement
///    (`webcredentials:<tunnel domain>`), so the passkey assertion can be scoped to it.
///
/// Enclave-direct mode (no passkey, no associated domain): when the portal's `rp_id` is `localhost` / `127.0.0.1`
/// (AASA cannot be served there) or the scanned code is a zero-LAN `CA1P.` pairing QR, the app signs the 7-key
/// `COMPLIAHEAD-COMPANION-V1` receipt with the Secure Enclave key alone; that key's `.userPresence` access control
/// still requires Face ID / Touch ID or the passcode for each signature. In `CA1P.` air-gap mode nothing is sent:
/// the app shows a `CA1.<base64url_json>` return QR for the portal host to read. Untested on a device.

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

private func base64UrlNoPadding(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private func decodeBase64Url(_ value: String) -> Data? {
    guard !value.isEmpty, value.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else { return nil }
    var text = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    text += String(repeating: "=", count: (4 - text.count % 4) % 4)
    return Data(base64Encoded: text)
}

/// `CA1.<base64url(JSON)>`: the 7 receipt keys `decode_optical_companion_token` accepts, as the return-QR payload.
private func compactCompanionToken(_ receipt: [String: Any]) -> String? {
    guard receipt.count == 7, let body = try? JSONSerialization.data(withJSONObject: receipt, options: [.sortedKeys]) else { return nil }
    return "CA1." + base64UrlNoPadding(body)
}

/// Renders a payload as a QR image with Core Image's ISO/IEC 18004 generator (error correction M).
private func returnQrImage(_ payload: String) -> CGImage? {
    guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
    filter.setValue(Data(payload.utf8), forKey: "inputMessage")
    filter.setValue("M", forKey: "inputCorrectionLevel")
    guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 6, y: 6)) else { return nil }
    return CIContext().createCGImage(output, from: output.extent)
}

private func isHex64(_ text: String) -> Bool {
    text.count == 64 && text.allSatisfy { "0123456789abcdef".contains($0) }
}

/// Zero-LAN `CA1P.<compact JSON>` pairing QR from `optical_receipt_handoff.py`: challenge, candidates, purpose, ticket,
/// and the optional `d` (base64url of the 32 `diff_sha256` bytes the portal pinned). The `k` relay secret is not read:
/// this app returns receipts by QR, never through a relay.
private struct OpticalPairing {
    let challengeId: String
    let candidates: [Int]
    let semanticTarget: String
    let ticketId: String
    let diffSha256: String

    static func parse(_ raw: String) -> OpticalPairing? {
        guard raw.hasPrefix("CA1P."), raw.utf8.count <= 512,
              let obj = try? JSONSerialization.jsonObject(with: Data(raw.dropFirst(5).utf8)) as? [String: Any],
              let challenge = obj["c"] as? String, !challenge.isEmpty, decodeBase64Url(challenge) != nil,
              let rawCodes = obj["n"] as? [Any], rawCodes.count == 3 else { return nil }
        let codes = rawCodes.compactMap { $0 as? Int }
        guard codes.count == 3, codes.allSatisfy({ (10...99).contains($0) }) else { return nil }
        var diff = ""
        if let encoded = obj["d"] {
            guard let text = encoded as? String, text.count == 43, let bytes = decodeBase64Url(text), bytes.count == 32 else { return nil }
            diff = bytes.map { String(format: "%02x", $0) }.joined()
        }
        return OpticalPairing(
            challengeId: challenge, candidates: codes, semanticTarget: obj["s"] as? String ?? "",
            ticketId: obj["t"] as? String ?? "", diffSha256: diff
        )
    }
}

/// Server and QR text is untrusted: strip control and format characters and cap the length before it reaches the screen.
private func shown(_ text: String, limit: Int = 80) -> String {
    let kept = String(String.UnicodeScalarView(text.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }))
    return String(kept.prefix(limit))
}

/// WebAuthn scoping: the relying party id must be the portal host itself or a parent domain of it.
private func rpIdMatches(portalHost: String, rpId: String) -> Bool {
    let host = portalHost.lowercased(), relyingParty = rpId.lowercased()
    return !relyingParty.isEmpty && (host == relyingParty || host.hasSuffix("." + relyingParty))
}

private let ticketIdPattern = "^[A-Za-z0-9_.:-]{1,64}\\z"
/// The shapes `approve_command` in `apps/verification/guardian_enrollment_gate.py` emits: a bare or single-quoted root, then
/// a python3 interpreter running the checkout's `compliahead` launcher, or `compliahead` from PATH, then the ticket.
/// The interpreter slot names python3 only, so a portal cannot put another program there.
private let approveCommandPattern = "^COMPLIAHEAD_ROOT=([A-Za-z0-9@%+=:,./_-]+|'([^'\\r\\n]|'\"'\"')*') "
    + "((/[A-Za-z0-9@%+=:,./_-]*/python3(\\.[0-9]+t?)?|'/([^'\\r\\n]|'\"'\"')*/python3(\\.[0-9]+t?)?') -I "
    + "(/[A-Za-z0-9@%+=:,./_-]*/compliahead|'/([^'\\r\\n]|'\"'\"')*/compliahead')|compliahead) approve [A-Za-z0-9_.:-]{1,64}\\z"

private func matches(_ text: String, _ pattern: String) -> Bool {
    text.range(of: pattern, options: .regularExpression) != nil
}

private func hasUnsafeLinkScalar(_ text: String) -> Bool {
    text.unicodeScalars.contains { s in
        s.value < 0x20 || s.value == 0x7F || (0x80...0x9F).contains(s.value)
            || (0x202A...0x202E).contains(s.value) || (0x2066...0x2069).contains(s.value)
            || s.value == 0x200E || s.value == 0x200F || s.value == 0x061C
    }
}

/// Accepts `https` on a non-local public/tunnel host or `http`/`https` on loopback; drops userinfo, path, query and fragment.
private func validatedCompanionPortalUrl(_ raw: String) -> URL? {
    guard !raw.isEmpty, raw.utf8.count <= 512, !raw.contains("#"), !raw.contains("\\"), !hasUnsafeLinkScalar(raw),
          let parts = URLComponents(string: raw), parts.user == nil, parts.password == nil,
          parts.query == nil, parts.fragment == nil,
          parts.percentEncodedPath.isEmpty || parts.percentEncodedPath == "/",
          let scheme = parts.scheme?.lowercased(), scheme == "https" || scheme == "http",
          let rawHost = parts.host?.lowercased(), !rawHost.isEmpty else { return nil }
    let bare = rawHost.hasPrefix("[") && rawHost.hasSuffix("]") ? String(rawHost.dropFirst().dropLast()) : rawHost
    if bare.split(separator: ".") == ["0", "0", "0", "0"] || bare.hasSuffix(".local") || bare.hasSuffix(".local.") {
        return nil
    }
    let isLoopback = ["localhost", "127.0.0.1", "::1"].contains(bare)
    guard scheme == "https" || isLoopback else { return nil }
    if let port = parts.port, !(1...65535).contains(port) { return nil }
    var base = URLComponents()
    base.scheme = scheme
    base.host = parts.host
    base.port = parts.port
    return base.url
}

/// Fail-closed parser for `https://compliahead.org/verify` Universal Links (`applinks:compliahead.org`).
struct VerifyUniversalLink: Equatable {
    let challengeB64url: String
    let ticketId: String
    let diffSha256: String
    let portalUrl: String
    let credentialId: String

    static func parse(_ raw: String) -> VerifyUniversalLink? {
        guard !raw.isEmpty, raw.utf8.count <= 1024, !raw.contains("#"), !raw.contains("\\"), !hasUnsafeLinkScalar(raw),
              let parts = URLComponents(string: raw), parts.scheme?.lowercased() == "https",
              parts.user == nil, parts.password == nil, parts.fragment == nil,
              parts.host?.lowercased() == "compliahead.org",
              parts.port == nil || parts.port == 443 else { return nil }
        let encPath = parts.percentEncodedPath
        let lowPath = encPath.lowercased()
        guard !encPath.contains(".."), !encPath.contains("//"), !lowPath.contains("%2f"), !lowPath.contains("%5c") else { return nil }
        var pathChallenge = ""
        if encPath == "/verify" || encPath == "/verify/" || encPath == "/verify/approve" {
            pathChallenge = ""
        } else if encPath.hasPrefix("/verify/") {
            let tail = String(encPath.dropFirst("/verify/".count))
            guard !tail.isEmpty, !tail.contains("/") else { return nil }
            pathChallenge = tail
        } else {
            return nil
        }
        let allowedKeys: Set<String> = ["challenge_b64url", "challenge_id", "c", "ticket_id", "t", "diff_sha256", "d", "portal_url", "credential_id"]
        var seen: [String: String] = [:]
        for item in parts.queryItems ?? [] {
            guard allowedKeys.contains(item.name), seen[item.name] == nil else { return nil }
            let val = item.value ?? ""
            guard val.utf8.count <= 512, !hasUnsafeLinkScalar(val) else { return nil }
            seen[item.name] = val
        }
        let cCandidates = [seen["challenge_b64url"], seen["challenge_id"], seen["c"], pathChallenge.isEmpty ? nil : pathChallenge].compactMap { $0 }.filter { !$0.isEmpty }
        guard let challenge = cCandidates.first, Set(cCandidates).count == 1,
              (16...128).contains(challenge.count), let cBytes = decodeBase64Url(challenge), cBytes.count >= 12 else { return nil }
        let tCandidates = [seen["ticket_id"], seen["t"]].compactMap { $0 }.filter { !$0.isEmpty }
        guard Set(tCandidates).count <= 1 else { return nil }
        let ticket = tCandidates.first ?? ""
        if !ticket.isEmpty && !matches(ticket, ticketIdPattern) { return nil }
        let dCandidates = [seen["diff_sha256"], seen["d"]].compactMap { $0?.lowercased() }.filter { !$0.isEmpty }
        guard Set(dCandidates).count <= 1 else { return nil }
        let diff = dCandidates.first ?? ""
        if !diff.isEmpty && !isHex64(diff) { return nil }
        let cred = seen["credential_id"] ?? ""
        if !cred.isEmpty && !((1...128).contains(cred.count) && cred.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") })) {
            return nil
        }
        let rawPortal = seen["portal_url"] ?? ""
        var canonicalPortal = ""
        if !rawPortal.isEmpty {
            guard let portalBase = validatedCompanionPortalUrl(rawPortal) else { return nil }
            canonicalPortal = portalBase.absoluteString
        }
        return VerifyUniversalLink(challengeB64url: challenge, ticketId: ticket, diffSha256: diff, portalUrl: canonicalPortal, credentialId: cred)
    }
}

/// Secure Enclave key held as a Keychain blob. There is no software fallback.
private struct MobileEnclaveSigner {
    private static let service = "org.compliahead.mobile"
    private static let account = "org.compliahead.mobile.guardian.p256"
    private let key: SecureEnclave.P256.Signing.PrivateKey

    private static func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func loadOrCreate() -> MobileEnclaveSigner? {
        guard SecureEnclave.isAvailable else { return nil }
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let blob = item as? Data,
           let stored = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob) {
            return MobileEnclaveSigner(key: stored)
        }
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            nil
        ), let created = try? SecureEnclave.P256.Signing.PrivateKey(accessControl: access) else {
            return nil
        }
        var addQuery = baseQuery()
        addQuery[kSecValueData as String] = created.dataRepresentation
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        guard SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess else { return nil }
        return MobileEnclaveSigner(key: created)
    }

    var publicKeyPem: String { key.publicKey.pemRepresentation }
    var credentialId: String { base64UrlNoPadding(Data(SHA256.hash(data: key.publicKey.derRepresentation))) }
    /// Hex SHA-256 of the public key DER: the digest the portal host shows as "Diff SHA-256" for an enrollment ticket.
    var publicKeySha256Hex: String { SHA256.hash(data: key.publicKey.derRepresentation).map { String(format: "%02x", $0) }.joined() }
    func signDer(_ payload: Data) throws -> Data { try key.signature(for: payload).derRepresentation }
}

/// Runs one platform passkey assertion over the server challenge.
@MainActor
private final class PasskeyAssertionRunner: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private var continuation: CheckedContinuation<Bool, Never>?

    func requestAssertion(rpId: String, challenge: Data) async -> Bool {
        guard continuation == nil else { return false }
        return await withCheckedContinuation { (resume: CheckedContinuation<Bool, Never>) in
            continuation = resume
            let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
            let request = provider.createCredentialAssertionRequest(challenge: challenge)
            request.userVerificationPreference = .required
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }

    private func finish(_ result: Bool) {
        continuation?.resume(returning: result)
        continuation = nil
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        finish(authorization.credential is ASAuthorizationPlatformPublicKeyCredentialAssertion)
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        finish(false)
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        ASPresentationAnchor()
    }
}

@MainActor
final class NomosMobileCompanionViewModel: ObservableObject {
    @Published var status: String = "Scan the QR code shown by the portal."
    @Published var challengeLoaded: Bool = false
    @Published var busy: Bool = false
    @Published var scanning: Bool = false
    @Published var opticalAirgapMode: Bool = false
    @Published var returnToken: String = ""
    @Published var returnQr: CGImage?
    /// The digest the portal pinned (challenge JSON `diff_sha256` or `CA1P.` `d`); empty means the person types it.
    @Published private(set) var pinnedDiffSha256: String = ""
    @Published var manualDiffInput: String = ""

    private let signer = MobileEnclaveSigner.loadOrCreate()
    private let passkey = PasskeyAssertionRunner()
    private var portal: URL?
    private var challengeId: String = ""
    private var ticketId: String = ""
    private var semanticTarget: String = ""
    private var rpId: String = ""
    private var csrfToken: String = ""
    private var loadedAtNs: UInt64 = 0
    private var enrollmentTicket: String = ""
    private var launchTicketHint: String = ""
    private var launchDiffHint: String = ""
    @Published var confirmCandidates: [Int] = []

    /// Drops everything tied to the previous challenge, so a new scan never mixes in state from another portal.
    private func resetChallengeState() {
        challengeLoaded = false
        portal = nil
        challengeId = ""
        ticketId = ""
        semanticTarget = ""
        rpId = ""
        csrfToken = ""
        loadedAtNs = 0
        enrollmentTicket = ""
        launchTicketHint = ""
        launchDiffHint = ""
        confirmCandidates = []
        opticalAirgapMode = false
        returnToken = ""
        returnQr = nil
        pinnedDiffSha256 = ""
        manualDiffInput = ""
    }

    func reportScannerProblem(_ text: String) { status = text }

    func handleScannedLink(_ raw: String) async {
        // A scan that lands during the passkey sheet or the POST would swap the challenge under the receipt being built.
        guard !busy else {
            status = "Finish the current approval before scanning another challenge."
            return
        }
        resetChallengeState()
        if raw.hasPrefix("CA1P.") {
            guard let pairing = OpticalPairing.parse(raw) else {
                status = "Refused: this CompliAhead pairing QR is malformed."
                return
            }
            challengeId = pairing.challengeId
            ticketId = pairing.ticketId
            semanticTarget = pairing.semanticTarget
            pinnedDiffSha256 = pairing.diffSha256
            rpId = "localhost"
            confirmCandidates = pairing.candidates
            opticalAirgapMode = true
            loadedAtNs = DispatchTime.now().uptimeNanoseconds
            challengeLoaded = true
            status = "Air-gap challenge joined: \(shown(semanticTarget))"
            return
        }
        if let verified = VerifyUniversalLink.parse(raw) {
            await applyVerifiedLink(verified)
            return
        }
        guard !raw.contains("#"), !raw.contains("\\"), !hasUnsafeLinkScalar(raw),
              let parts = URLComponents(string: raw), parts.user == nil, parts.password == nil, parts.fragment == nil,
              let scheme = parts.scheme?.lowercased(), let host = parts.host,
              let id = parts.queryItems?.first(where: { $0.name == "challenge_id" })?.value,
              (1...128).contains(id.count), decodeBase64Url(id) != nil else {
            status = "This QR code is not a CompliAhead challenge link."
            return
        }
        var base = URLComponents()
        base.scheme = scheme
        base.host = host
        base.port = parts.port
        guard let rawBase = base.url?.absoluteString, let portalBase = validatedCompanionPortalUrl(rawBase) else {
            status = "Refused: portal address must use HTTPS or loopback."
            return
        }
        await loadChallenge(portalBase, id: id)
    }

    func handleIncomingVerifyURL(_ url: URL) async {
        guard !busy else {
            status = "Finish the current approval before opening another challenge."
            return
        }
        resetChallengeState()
        guard let verified = VerifyUniversalLink.parse(url.absoluteString) else {
            status = "Refused: invalid CompliAhead Universal Link."
            return
        }
        await applyVerifiedLink(verified)
    }

    private func applyVerifiedLink(_ verified: VerifyUniversalLink) async {
        launchTicketHint = verified.ticketId
        launchDiffHint = verified.diffSha256
        guard !verified.portalUrl.isEmpty, let portalBase = validatedCompanionPortalUrl(verified.portalUrl) else {
            status = "Universal Link verified (\(shown(verified.challengeB64url, limit: 20))). Scan the portal QR or CA1P. code to load confirm codes."
            return
        }
        await loadChallenge(portalBase, id: verified.challengeB64url)
    }

    /// Commits the portal and challenge only after the portal answered with a challenge for this id.
    private func loadChallenge(_ base: URL, id: String) async {
        guard var peek = URLComponents(url: base.appendingPathComponent("api/challenge"), resolvingAgainstBaseURL: false) else {
            status = "This QR code has an invalid address."
            return
        }
        peek.queryItems = [URLQueryItem(name: "challenge_id", value: id)]
        do {
            guard let url = peek.url else {
                status = "This QR code has an invalid address."
                return
            }
            let (data, response) = try await URLSession.shared.data(from: url)
            guard (response as? HTTPURLResponse)?.statusCode == 200,
                  let reply = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let challenge = reply["challenge"] as? [String: Any],
                  let csrf = reply["csrf_token"] as? String else {
                status = "Challenge unknown or already used."
                return
            }
            // The server must supply exactly three candidate codes of two digits; anything else is refused.
            guard let rawCandidates = challenge["confirm_candidates"] as? [Any], rawCandidates.count == 3 else {
                status = "Refused: the challenge does not carry exactly 3 confirm candidates."
                return
            }
            let candidates = rawCandidates.compactMap { $0 as? Int }
            guard candidates.count == 3, candidates.allSatisfy({ (10...99).contains($0) }) else {
                status = "Refused: the challenge's confirm candidates are not 3 two-digit codes."
                return
            }
            let host = base.host ?? ""
            let relyingParty = challenge["rp_id"] as? String ?? host
            guard rpIdMatches(portalHost: host, rpId: relyingParty) else {
                status = "Refused: the challenge names a relying party that is not this portal's domain."
                return
            }
            let pinned = (challenge["diff_sha256"] as? String ?? "").lowercased()
            guard pinned.isEmpty || isHex64(pinned) else {
                status = "Refused: the challenge's diff_sha256 is not 64 hex characters."
                return
            }
            let servedTicket = challenge["ticket_id"] as? String ?? ""
            guard servedTicket.isEmpty || matches(servedTicket, ticketIdPattern) else {
                status = "Refused: the challenge carries an invalid ticket identifier."
                return
            }
            guard launchTicketHint.isEmpty || launchTicketHint == servedTicket else {
                status = "Refused: Universal Link ticket differs from the portal's challenge."
                return
            }
            guard launchDiffHint.isEmpty || pinned.isEmpty || launchDiffHint == pinned else {
                status = "Refused: Universal Link digest differs from the portal's pinned digest."
                return
            }
            pinnedDiffSha256 = pinned
            portal = base
            challengeId = id
            csrfToken = csrf
            ticketId = servedTicket
            semanticTarget = challenge["semantic_target"] as? String ?? ""
            rpId = relyingParty
            confirmCandidates = candidates
            loadedAtNs = DispatchTime.now().uptimeNanoseconds
            challengeLoaded = true
            status = "Challenge joined: \(shown(semanticTarget))"
        } catch {
            status = "Could not reach the portal: \(shown(error.localizedDescription))"
        }
    }

    /// Returns the HTTP status with the JSON body; an enrollment ticket arrives on a 403, so the caller reads both.
    private func postJson(_ portal: URL, route: String, body: [String: Any]) async throws -> (status: Int, body: [String: Any]?) {
        var request = URLRequest(url: portal.appendingPathComponent(route))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(csrfToken, forHTTPHeaderField: "X-CompliAhead-CSRF")
        request.setValue(csrfToken, forHTTPHeaderField: "X-Nomos-CSRF")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await URLSession.shared.data(for: request)
        let code = (response as? HTTPURLResponse)?.statusCode ?? 0
        return (code, try? JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    func approveAndSubmit(selectedCode: Int) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        guard let signer else {
            status = "Secure Enclave key unavailable: receipt refused."
            return
        }
        guard confirmCandidates.contains(selectedCode) else {
            status = "That code is not one the portal offered."
            return
        }
        guard challengeLoaded, let challengeBytes = decodeBase64Url(challengeId), opticalAirgapMode || portal != nil else {
            status = "Scan a challenge first."
            return
        }
        let enclaveDirect = opticalAirgapMode || ["localhost", "127.0.0.1"].contains(rpId.lowercased())
        let dwellMs = Int(Double(DispatchTime.now().uptimeNanoseconds - loadedAtNs) / 1_000_000.0)
        guard dwellMs >= 1500 else {
            status = "Review the request for at least 1.5 seconds."
            return
        }
        // A pinned digest wins; otherwise only a typed 64-hex digest is signed, never one derived from the target name.
        let diffSha256 = pinnedDiffSha256.isEmpty ? manualDiffInput.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() : pinnedDiffSha256
        guard isHex64(diffSha256) else {
            status = "Refused: a 64-hex release digest is required before signing."
            return
        }
        // Captured before any await, so the receipt names one challenge, one ticket, one digest and one portal.
        let (challengeId, ticketId, portal, airgap) = (challengeId, ticketId, portal, opticalAirgapMode)
        if !enclaveDirect {
            guard await passkey.requestAssertion(rpId: rpId, challenge: challengeBytes) else {
                status = "Passkey assertion not completed: receipt refused."
                return
            }
        }
        let transcript = canonicalCompanionTranscript(challengeB64url: challengeId, ticketId: ticketId, diffSha256: diffSha256, selectedCode: selectedCode, dwellMs: dwellMs)
        do {
            let receipt: [String: Any] = [
                "challenge_b64url": challengeId,
                "credential_id": signer.credentialId,
                "ticket_id": ticketId,
                "diff_sha256": diffSha256,
                "selected_code": selectedCode,
                "dwell_ms": dwellMs,
                "signature_b64url": base64UrlNoPadding(try signer.signDer(transcript)),
            ]
            if enclaveDirect, let token = compactCompanionToken(receipt) {
                returnToken = token
                returnQr = returnQrImage(token)
            }
            guard !airgap, let portal else {
                challengeLoaded = false
                status = returnQr == nil ? "Receipt signed, but the return QR could not be drawn." : "Show this return QR to the portal host."
                return
            }
            let result = try await postJson(portal, route: "api/companion-receipt", body: receipt)
            challengeLoaded = false
            let reason = shown(result.body?["reason"] as? String ?? "UNREADABLE_REPLY")
            if result.status == 200, (result.body?["receipt_verified"] as? Bool) == true {
                status = "Portal verified the receipt: \(reason)"
            } else {
                status = "Portal refused the receipt (HTTP \(result.status)): \(reason)"
            }
        } catch {
            status = "Receipt not confirmed: \(shown(error.localizedDescription))"
        }
    }

    func enrollThisDevice() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        guard let portal, let signer else {
            status = "Scan a challenge first, on a device with a Secure Enclave."
            return
        }
        // Every enrollment waits for a human to approve its ticket at the portal host's terminal; resend carries it.
        var body: [String: Any] = [
            "credential_id": signer.credentialId,
            "public_key_spki_pem": signer.publicKeyPem,
            "guardian_label": "iOS Companion Secure Enclave Key",
        ]
        if !enrollmentTicket.isEmpty { body["stepup_ticket_id"] = enrollmentTicket }
        do {
            let result = try await postJson(portal, route: "api/enroll-guardian", body: body)
            let reply = result.body
            if let ticket = reply?["stepup_ticket_id"] as? String {
                // The device knows its own key digest; a portal that reports another one is not enrolling this key.
                let localSha = signer.publicKeySha256Hex
                guard matches(ticket, ticketIdPattern), (reply?["public_key_sha256"] as? String)?.lowercased() == localSha else {
                    enrollmentTicket = ""
                    status = "Enrollment refused: the portal's ticket or key digest does not match this device."
                    return
                }
                enrollmentTicket = ticket
                let served = reply?["approve_command"] as? String ?? ""
                let trusted = matches(served, approveCommandPattern) && served.hasSuffix(" approve \(ticket)")
                let command = trusted ? served : "./compliahead approve \(ticket) (from the portal's workspace folder)"
                status = "Awaiting approval. On the portal host run: \(command)\nCheck its Diff SHA-256 is \(localSha), then tap Enroll again."
            } else if result.status == 200, reply?["enrolled"] is String {
                enrollmentTicket = ""
                status = "This device key is enrolled."
            } else {
                enrollmentTicket = ""
                status = "Enrollment refused (HTTP \(result.status)): \(shown(reply?["error"] as? String ?? "UNREADABLE_REPLY"))"
            }
        } catch {
            status = "Enrollment not confirmed: \(shown(error.localizedDescription))"
        }
    }
}

#if canImport(UIKit)
import UIKit

/// Hosts the camera preview and keeps it the size of the view.
final class NomosQrScannerController: UIViewController {
    var previewLayer: AVCaptureVideoPreviewLayer?

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }
}

/// Live QR scanner; reports the first decoded code once, reports an unusable camera, and stops the camera when removed.
struct NomosQrScannerView: UIViewControllerRepresentable {
    let onCode: (String) -> Void
    let onUnavailable: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(onCode: onCode, onUnavailable: onUnavailable) }

    func makeUIViewController(context: Context) -> NomosQrScannerController {
        let controller = NomosQrScannerController()
        let coordinator = context.coordinator
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            coordinator.configure(in: controller)
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { granted in
                DispatchQueue.main.async { coordinator.accessAnswered(granted, in: controller) }
            }
        default:
            coordinator.fail("Camera access is off. Allow it in Settings to scan.")
        }
        return controller
    }

    func updateUIViewController(_ controller: NomosQrScannerController, context: Context) {}

    static func dismantleUIViewController(_ controller: NomosQrScannerController, coordinator: Coordinator) {
        coordinator.stop()
    }

    /// Touched on the main thread only, apart from its own serial session queue.
    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
        private let session = AVCaptureSession()
        private let sessionQueue = DispatchQueue(label: "org.compliahead.mobile.qr-session")
        private let onCode: (String) -> Void
        private let onUnavailable: (String) -> Void
        private var delivered = false
        private var stopped = false

        init(onCode: @escaping (String) -> Void, onUnavailable: @escaping (String) -> Void) {
            self.onCode = onCode
            self.onUnavailable = onUnavailable
        }

        /// Reports an unusable camera after the current view update, so state is never changed mid-update.
        func fail(_ message: String) {
            DispatchQueue.main.async { self.onUnavailable(message) }
        }

        func accessAnswered(_ granted: Bool, in controller: NomosQrScannerController) {
            if granted { configure(in: controller) } else { fail("Camera access was denied. Allow it in Settings to scan.") }
        }

        /// Main thread only. Starts the session off the main thread, or reports why the camera cannot be used.
        func configure(in controller: NomosQrScannerController) {
            guard !stopped else { return }
            guard let camera = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: camera),
                  session.canAddInput(input) else {
                fail("No usable camera was found.")
                return
            }
            session.addInput(input)
            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else {
                fail("The camera cannot read QR codes.")
                return
            }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]
            let preview = AVCaptureVideoPreviewLayer(session: session)
            preview.videoGravity = .resizeAspectFill
            preview.frame = controller.view.bounds
            controller.view.layer.addSublayer(preview)
            controller.previewLayer = preview
            let running = session
            sessionQueue.async { running.startRunning() }
        }

        /// Main thread only. `stopRunning()` blocks until the session has stopped, so it runs on the session queue.
        func stop() {
            stopped = true
            let running = session
            sessionQueue.async { running.stopRunning() }
        }

        func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
            guard !delivered, let code = objects.first as? AVMetadataMachineReadableCodeObject, let value = code.stringValue else { return }
            delivered = true
            stop()
            onCode(value)
        }
    }
}
#endif

struct NomosMobileCompanionView: View {
    @StateObject private var vm = NomosMobileCompanionViewModel()

    var body: some View {
        VStack(spacing: 16) {
            Text("CompliAhead Companion")
                .font(.title3.bold())
            Text(vm.status)
                .font(.footnote)
            #if canImport(UIKit)
            if vm.scanning {
                NomosQrScannerView(onCode: { code in
                    vm.scanning = false
                    Task { await vm.handleScannedLink(code) }
                }, onUnavailable: { message in
                    vm.scanning = false
                    vm.reportScannerProblem(message)
                })
                .frame(height: 280)
            }
            Button(vm.scanning ? "Stop Scanning" : "Scan QR Code") { vm.scanning.toggle() }
            #endif
            if vm.challengeLoaded {
                if vm.pinnedDiffSha256.isEmpty {
                    TextField("Release SHA-256 you verified (64 hex)", text: $vm.manualDiffInput)
                        .font(.caption.monospaced())
                        .autocorrectionDisabled()
                } else {
                    Text("Diff SHA-256 \(vm.pinnedDiffSha256)")
                        .font(.caption2.monospaced())
                        .textSelection(.enabled)
                }
                Text("Tap the code shown on the portal screen")
                    .font(.footnote)
                HStack(spacing: 12) {
                    ForEach(vm.confirmCandidates, id: \.self) { code in
                        Button("\(code)") {
                            Task { await vm.approveAndSubmit(selectedCode: code) }
                        }
                        .disabled(vm.busy)
                    }
                }
                if !vm.opticalAirgapMode {
                    Button("Enroll This Device Key") {
                        Task { await vm.enrollThisDevice() }
                    }
                    .disabled(vm.busy)
                }
            }
            if let qr = vm.returnQr {
                Image(decorative: qr, scale: 1)
                    .interpolation(.none)
                    .resizable()
                    .frame(width: 240, height: 240)
                    .accessibilityLabel("CompliAhead return receipt QR")
                Text(vm.returnToken)
                    .font(.caption2.monospaced())
                    .lineLimit(3)
                    .textSelection(.enabled)
            }
        }
        .padding(20)
        .onOpenURL { url in
            vm.scanning = false
            Task { await vm.handleIncomingVerifyURL(url) }
        }
    }
}

#if os(iOS)
@main
struct NomosMobileCompanionApp: App {
    var body: some Scene {
        WindowGroup { NomosMobileCompanionView() }
    }
}
#endif
