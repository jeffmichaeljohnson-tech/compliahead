import CryptoKit
import Foundation
import Security
import SwiftUI

/// Secure Enclave guardian key persisted as a Keychain-held key blob. There is no software fallback:
/// without a Secure Enclave the signer is unavailable and the view model refuses to sign.
/// Apple Watch has no biometric sensor, so the key is gated by `.userPresence` (wrist passcode).
private struct WristEnclaveSigner {
    private static let keychainService = "org.compliahead.watch"
    private static let keychainAccount = "org.compliahead.watch.guardian.p256"
    private let key: SecureEnclave.P256.Signing.PrivateKey

    private static func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private static func loadKeyBlob() -> Data? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }

    private static func storeKeyBlob(_ blob: Data) -> Bool {
        var query = baseQuery()
        query[kSecValueData as String] = blob
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }

    static func loadOrCreate() -> WristEnclaveSigner? {
        guard SecureEnclave.isAvailable else { return nil }
        if let blob = loadKeyBlob(), let stored = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob) {
            return WristEnclaveSigner(key: stored)
        }
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            nil
        ), let created = try? SecureEnclave.P256.Signing.PrivateKey(accessControl: access),
           storeKeyBlob(created.dataRepresentation) else {
            return nil
        }
        return WristEnclaveSigner(key: created)
    }

    var publicKeyPem: String {
        key.publicKey.pemRepresentation
    }

    /// base64url(SHA-256(SPKI DER)): the same credential id derivation as the iOS and Wear OS companions.
    var credentialId: String { base64UrlNoPadding(Data(SHA256.hash(data: key.publicKey.derRepresentation))) }

    func signDer(_ payload: Data) throws -> Data {
        try key.signature(for: payload).derRepresentation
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

private func hasUnsafeWatchScalar(_ text: String) -> Bool {
    text.unicodeScalars.contains { s in
        s.value < 0x20 || s.value == 0x7F || (0x80...0x9F).contains(s.value)
            || (0x202A...0x202E).contains(s.value) || (0x2066...0x2069).contains(s.value)
            || s.value == 0x200E || s.value == 0x200F || s.value == 0x061C
    }
}

/// Accepts `https` on a non-local public/tunnel host or `http`/`https` on loopback; rejects userinfo, query and fragment.
private func portalBase(_ raw: String) -> URL? {
    guard !raw.isEmpty, raw.utf8.count <= 512, !raw.contains("#"), !raw.contains("\\"), !hasUnsafeWatchScalar(raw),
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

/// Server-supplied and caller-supplied text is untrusted: strip control characters and cap the length before it reaches the screen.
private func shown(_ text: String, limit: Int = 80) -> String {
    let kept = String(String.UnicodeScalarView(text.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }))
    return String(kept.prefix(limit))
}

/// Reads the three anti-pocket-tap candidate codes the portal serves for a challenge, and the digest it pinned ("" if none).
/// The correct code is never served. Exactly 3 integers in 10...99 and an empty or 64-hex digest, or nil.
private func isValidWatchTicketId(_ text: String) -> Bool {
    (1...64).contains(text.count) && text.allSatisfy {
        $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "." || $0 == ":" || $0 == "-")
    }
}

private func fetchConfirmCandidates(portal: URL, challengeB64url: String) async -> (codes: [Int], diff: String, ticket: String)? {
    guard var peek = URLComponents(url: portal.appendingPathComponent("api/challenge"), resolvingAgainstBaseURL: false) else { return nil }
    peek.queryItems = [URLQueryItem(name: "challenge_id", value: challengeB64url)]
    guard let url = peek.url, let (data, response) = try? await URLSession.shared.data(from: url),
          (response as? HTTPURLResponse)?.statusCode == 200,
          let reply = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let challenge = reply["challenge"] as? [String: Any],
          let raw = challenge["confirm_candidates"] as? [Any], raw.count == 3 else { return nil }
    let codes = raw.compactMap { $0 as? Int }
    let diff = (challenge["diff_sha256"] as? String ?? "").lowercased()
    let ticket = challenge["ticket_id"] as? String ?? ""
    guard (diff.isEmpty || isHex64(diff)), (ticket.isEmpty || isValidWatchTicketId(ticket)) else { return nil }
    return codes.count == 3 && codes.allSatisfy({ (10...99).contains($0) }) ? (codes, diff, ticket) : nil
}

/// All 64 hex characters in four rows, so the person compares the whole digest, not a prefix.
private func digestRows(_ hex: String) -> String {
    stride(from: 0, to: hex.count, by: 16).map { String(Array(hex)[$0..<min($0 + 16, hex.count)]) }.joined(separator: "\n")
}

private func base64UrlNoPadding(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

/// `CA1.<base64url(JSON)>`: the 7 receipt keys `decode_optical_companion_token` accepts, for a zero-LAN return path
/// (the paired iPhone or the portal host reads it) when the wrist cannot reach the portal's loopback port.
private func compactCompanionToken(_ receipt: [String: Any]) -> String? {
    guard receipt.count == 7, let body = try? JSONSerialization.data(withJSONObject: receipt, options: [.sortedKeys]) else { return nil }
    return "CA1." + base64UrlNoPadding(body)
}

private func decodeBase64Url(_ value: String) -> Data? {
    guard !value.isEmpty, value.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else { return nil }
    let b64 = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    return Data(base64Encoded: b64 + String(repeating: "=", count: (4 - b64.count % 4) % 4))
}

private func isHex64(_ text: String) -> Bool {
    text.count == 64 && text.allSatisfy { "0123456789abcdef".contains($0) }
}

/// Zero-LAN `CA1P.<compact JSON>` pairing code from `optical_receipt_handoff.py`: challenge `c`, candidates `n`, ticket `t`,
/// and, when the portal pinned one, `d` (base64url of the 32 `diff_sha256` bytes). The relay secret `k` is not used here.
private func parseOpticalPairing(_ raw: String) -> (challenge: String, codes: [Int], ticket: String, diff: String)? {
    guard raw.hasPrefix("CA1P."), raw.utf8.count <= 230,
          let obj = try? JSONSerialization.jsonObject(with: Data(raw.dropFirst(5).utf8)) as? [String: Any],
          let challenge = obj["c"] as? String, decodeBase64Url(challenge) != nil, challenge.count <= 128,
          let rawCodes = obj["n"] as? [Any], rawCodes.count == 3 else { return nil }
    let codes = rawCodes.compactMap { $0 as? Int }
    guard codes.count == 3, codes.allSatisfy({ (10...99).contains($0) }) else { return nil }
    var diff = ""
    if let encoded = obj["d"] {
        guard let text = encoded as? String, text.count == 43, let bytes = decodeBase64Url(text), bytes.count == 32 else { return nil }
        diff = bytes.map { String(format: "%02x", $0) }.joined()
    }
    return (challenge, codes, String((obj["t"] as? String ?? "").prefix(64)), diff)
}

/// ISO/IEC 18004 QR encoder (byte mode, ECC-L, versions 1..20, fixed mask 0) for the `CA1.` return token and the key
/// export. watchOS has no CoreImage `CIQRCodeGenerator`, so the matrix is computed here and drawn as a SwiftUI grid.
private enum CompanionQr {
    private static let eccPerBlock = [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28]
    private static let blockCount = [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8]

    private static func gfMul(_ x: Int, _ y: Int) -> Int {
        var z = 0
        for i in stride(from: 7, through: 0, by: -1) {
            z = (z << 1) ^ ((z >> 7) * 0x11D)
            z ^= ((y >> i) & 1) * x
        }
        return z
    }

    private static func rsRemainder(_ data: [Int], degree: Int) -> [Int] {
        var divisor = [Int](repeating: 0, count: degree)
        divisor[degree - 1] = 1
        var root = 1
        for _ in 0..<degree {
            for j in 0..<degree {
                divisor[j] = gfMul(divisor[j], root) ^ (j + 1 < degree ? divisor[j + 1] : 0)
            }
            root = gfMul(root, 0x02)
        }
        var rem = [Int](repeating: 0, count: degree)
        for byte in data {
            let factor = byte ^ rem.removeFirst()
            rem.append(0)
            for i in 0..<degree { rem[i] ^= gfMul(divisor[i], factor) }
        }
        return rem
    }

    private static func rawModules(_ ver: Int) -> Int {
        guard ver >= 2 else { return 208 }
        let align = ver / 7 + 2
        return (16 * ver + 128) * ver + 64 - ((25 * align - 10) * align - 55) - (ver >= 7 ? 36 : 0)
    }

    private static func dataCodewords(_ ver: Int) -> Int { rawModules(ver) / 8 - eccPerBlock[ver] * blockCount[ver] }

    private static func bit(_ value: Int, _ index: Int) -> Bool { (value >> index) & 1 == 1 }

    static func encode(_ text: String) -> [[Bool]]? {
        let bytes = Array(text.utf8)
        guard let ver = (1...20).first(where: { 4 + ($0 < 10 ? 8 : 16) + bytes.count * 8 <= dataCodewords($0) * 8 }) else { return nil }
        let capacity = dataCodewords(ver) * 8
        var bits: [Bool] = []
        func put(_ value: Int, _ count: Int) { for i in stride(from: count - 1, through: 0, by: -1) { bits.append(bit(value, i)) } }
        put(4, 4)
        put(bytes.count, ver < 10 ? 8 : 16)
        bytes.forEach { put(Int($0), 8) }
        put(0, min(4, capacity - bits.count))
        put(0, (8 - bits.count % 8) % 8)
        var pad = 0xEC
        while bits.count < capacity {
            put(pad, 8)
            pad ^= 0xEC ^ 0x11
        }
        let data = stride(from: 0, to: bits.count, by: 8).map { i in bits[i..<i + 8].reduce(0) { $0 << 1 | ($1 ? 1 : 0) } }
        // Split into blocks (short blocks first), append RS codewords, then interleave column by column.
        let blocks = blockCount[ver], ecc = eccPerBlock[ver], raw = rawModules(ver) / 8
        let numShort = blocks - raw % blocks, shortLen = raw / blocks
        var chunks: [[Int]] = []
        var offset = 0
        for b in 0..<blocks {
            let len = shortLen - ecc + (b < numShort ? 0 : 1)
            let dat = Array(data[offset..<offset + len])
            offset += len
            var chunk = dat + rsRemainder(dat, degree: ecc)
            if b < numShort { chunk.insert(0, at: len) }
            chunks.append(chunk)
        }
        var codewords: [Int] = []
        for i in 0...shortLen {
            for (b, chunk) in chunks.enumerated() where i != shortLen - ecc || b >= numShort { codewords.append(chunk[i]) }
        }
        let size = ver * 4 + 17
        var modules = [[Bool]](repeating: [Bool](repeating: false, count: size), count: size)
        var isFunction = modules
        func setFn(_ x: Int, _ y: Int, _ dark: Bool) {
            modules[y][x] = dark
            isFunction[y][x] = true
        }
        for i in 0..<size {
            setFn(6, i, i % 2 == 0)
            setFn(i, 6, i % 2 == 0)
        }
        for (cx, cy) in [(3, 3), (size - 4, 3), (3, size - 4)] {
            for dy in -4...4 {
                for dx in -4...4 where (0..<size).contains(cx + dx) && (0..<size).contains(cy + dy) {
                    let dist = max(abs(dx), abs(dy))
                    setFn(cx + dx, cy + dy, dist != 2 && dist != 4)
                }
            }
        }
        var align: [Int] = []
        if ver >= 2 {
            let count = ver / 7 + 2, step = (ver * 4 + count * 2 + 1) / (count * 2 - 2) * 2
            align = [6] + (0..<(count - 1)).map { size - 7 - $0 * step }.reversed()
        }
        for (i, ax) in align.enumerated() {
            for (j, ay) in align.enumerated() where !((i == 0 && j == 0) || (i == 0 && j == align.count - 1) || (i == align.count - 1 && j == 0)) {
                for dy in -2...2 {
                    for dx in -2...2 { setFn(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1) }
                }
            }
        }
        var rem = 1 << 3  // ECC level L (01) with mask 0, BCH(15,5) via 0x537, then XOR 0x5412.
        for _ in 0..<10 { rem = (rem << 1) ^ ((rem >> 9) * 0x537) }
        let format = ((1 << 3) << 10 | rem) ^ 0x5412
        for i in 0...5 { setFn(8, i, bit(format, i)) }
        setFn(8, 7, bit(format, 6))
        setFn(8, 8, bit(format, 7))
        setFn(7, 8, bit(format, 8))
        for i in 9..<15 { setFn(14 - i, 8, bit(format, i)) }
        for i in 0..<8 { setFn(size - 1 - i, 8, bit(format, i)) }
        for i in 8..<15 { setFn(8, size - 15 + i, bit(format, i)) }
        setFn(8, size - 8, true)
        if ver >= 7 {
            var vrem = ver
            for _ in 0..<12 { vrem = (vrem << 1) ^ ((vrem >> 11) * 0x1F25) }
            let info = ver << 12 | vrem
            for i in 0..<18 {
                setFn(size - 11 + i % 3, i / 3, bit(info, i))
                setFn(i / 3, size - 11 + i % 3, bit(info, i))
            }
        }
        var index = 0
        for right in stride(from: size - 1, through: 1, by: -2).map({ $0 <= 6 ? $0 - 1 : $0 }) {
            for vert in 0..<size {
                for j in 0..<2 {
                    let x = right - j, y = ((right + 1) & 2) == 0 ? size - 1 - vert : vert
                    guard !isFunction[y][x], index < codewords.count * 8 else { continue }
                    modules[y][x] = bit(codewords[index >> 3], 7 - (index & 7))
                    index += 1
                }
            }
        }
        for y in 0..<size {
            for x in 0..<size where !isFunction[y][x] && (x + y) % 2 == 0 { modules[y][x].toggle() }
        }
        return modules
    }
}

/// Scannable monochrome grid with a 4-module quiet zone, drawn from `CompanionQr.encode`.
struct CompanionQrGridView: View {
    let payload: String
    let label: String

    var body: some View {
        let matrix = CompanionQr.encode(payload) ?? []
        Canvas { context, size in
            let cell = min(size.width, size.height) / CGFloat(matrix.count + 8)
            context.fill(Path(CGRect(x: 0, y: 0, width: cell * CGFloat(matrix.count + 8), height: cell * CGFloat(matrix.count + 8))), with: .color(.white))
            for (row, line) in matrix.enumerated() {
                for (col, dark) in line.enumerated() where dark {
                    context.fill(Path(CGRect(x: CGFloat(col + 4) * cell, y: CGFloat(row + 4) * cell, width: cell, height: cell)), with: .color(.black))
                }
            }
        }
        .aspectRatio(1, contentMode: .fit)
        .accessibilityLabel(label)
    }
}

/// Fail-closed parser for `https://compliahead.org/verify` Universal Links and `compliahead-watch://approve` launch links.
struct WatchVerifyDeepLink: Equatable {
    let challengeB64url: String
    let ticketId: String
    let diffSha256: String
    let portalUrl: String
    let credentialId: String

    static func parse(_ raw: String) -> WatchVerifyDeepLink? {
        guard !raw.isEmpty, raw.utf8.count <= 1024, !raw.contains("#"), !raw.contains("\\"), !hasUnsafeWatchScalar(raw),
              let parts = URLComponents(string: raw), parts.user == nil, parts.password == nil, parts.fragment == nil,
              let scheme = parts.scheme?.lowercased() else { return nil }
        var pathChallenge = ""
        var minChallengeLen = 16
        if scheme == "https" {
            guard parts.host?.lowercased() == "compliahead.org", parts.port == nil || parts.port == 443 else { return nil }
            let encPath = parts.percentEncodedPath
            let lowPath = encPath.lowercased()
            guard !encPath.contains(".."), !encPath.contains("//"), !lowPath.contains("%2f"), !lowPath.contains("%5c") else { return nil }
            if encPath == "/verify" || encPath == "/verify/" || encPath == "/verify/approve" {
                pathChallenge = ""
            } else if encPath.hasPrefix("/verify/") {
                let tail = String(encPath.dropFirst("/verify/".count))
                guard !tail.isEmpty, !tail.contains("/") else { return nil }
                pathChallenge = tail
            } else {
                return nil
            }
        } else if scheme == "compliahead-watch" {
            guard parts.host?.lowercased() == "approve", parts.port == nil,
                  parts.percentEncodedPath.isEmpty || parts.percentEncodedPath == "/" else { return nil }
            minChallengeLen = 1
        } else {
            return nil
        }
        let allowedKeys: Set<String> = ["challenge_b64url", "challenge_id", "c", "ticket_id", "t", "diff_sha256", "d", "portal_url", "credential_id"]
        var seen: [String: String] = [:]
        for item in parts.queryItems ?? [] {
            guard allowedKeys.contains(item.name), seen[item.name] == nil else { return nil }
            let val = item.value ?? ""
            guard val.utf8.count <= 512, !hasUnsafeWatchScalar(val) else { return nil }
            seen[item.name] = val
        }
        let cCandidates = [seen["challenge_b64url"], seen["challenge_id"], seen["c"], pathChallenge.isEmpty ? nil : pathChallenge].compactMap { $0 }.filter { !$0.isEmpty }
        guard let challenge = cCandidates.first, Set(cCandidates).count == 1,
              (minChallengeLen...128).contains(challenge.count), let cBytes = decodeBase64Url(challenge),
              scheme == "compliahead-watch" || cBytes.count >= 12 else { return nil }
        let tCandidates = [seen["ticket_id"], seen["t"]].compactMap { $0 }.filter { !$0.isEmpty }
        guard Set(tCandidates).count <= 1 else { return nil }
        let ticket = tCandidates.first ?? ""
        if !ticket.isEmpty && !isValidWatchTicketId(ticket) { return nil }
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
            guard let validated = portalBase(rawPortal) else { return nil }
            canonicalPortal = validated.absoluteString
        }
        return WatchVerifyDeepLink(challengeB64url: challenge, ticketId: ticket, diffSha256: diff, portalUrl: canonicalPortal, credentialId: cred)
    }
}

/// Builds a wrist view model from a verified `https://compliahead.org/verify` Universal Link or `compliahead-watch://approve` link.
@MainActor
private func watchLaunchModel(_ url: URL) -> NomosWatchApprovalViewModel? {
    guard let parsed = WatchVerifyDeepLink.parse(url.absoluteString) else { return nil }
    return NomosWatchApprovalViewModel(
        challengeB64url: parsed.challengeB64url, ticketId: parsed.ticketId, diffSha256: parsed.diffSha256,
        portalUrl: parsed.portalUrl, credentialId: parsed.credentialId
    )
}

/// CompliAhead watchOS Wrist Companion (`NomosWatchApp.swift` — `F50`).
@MainActor
final class NomosWatchApprovalViewModel: ObservableObject {
    @Published private(set) var challengeB64url: String
    @Published private(set) var ticketId: String
    /// The digest the portal pinned (challenge peek or `CA1P.` `d`); empty means the person types the verified digest.
    @Published private(set) var diffSha256: String = ""
    /// A launch link's digest: any app can open the link, so it is only checked against the portal's pinned one.
    private let launchDiff: String
    private let launchTicket: String
    /// Manual `CA1P.` pairing code and, when no digest was pinned, the release digest the person verified elsewhere.
    @Published var pairingInput: String = ""
    @Published var manualDiffInput: String = ""
    @Published var showKeyExport: Bool = false
    private var signedDiff: String = ""
    private let wristGuardianKey = WristEnclaveSigner.loadOrCreate()
    private var appearedAtNs: UInt64 = DispatchTime.now().uptimeNanoseconds
    @Published var approvalSignature: String = ""
    @Published var submissionStatus: String = ""
    /// The signed receipt as a `CA1.` token; empty until a signature exists and the credential id is known.
    @Published var opticalToken: String = ""
    /// The portal's three candidate codes; the correct one is shown only on the portal screen, never here.
    @Published var confirmCandidates: [Int] = []
    /// Cleared when a `CA1P.` code is joined, so that receipt goes back only as the `CA1.` QR.
    private var portalUrl: String
    private let credentialId: String

    var isHardwareSignerAvailable: Bool {
        wristGuardianKey != nil
    }

    func exportedGuardianPublicKeyPem() -> String? {
        wristGuardianKey?.publicKeyPem
    }

    /// The launch link's credential id, else the one derived from this wrist's key (what enrollment registers).
    var effectiveCredentialId: String { credentialId.isEmpty ? (wristGuardianKey?.credentialId ?? "") : credentialId }

    /// Joins a challenge from a typed `CA1P.` code: the receipt is then returned only as the `CA1.` QR.
    func joinPairingCode() {
        guard let pairing = parseOpticalPairing(pairingInput.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            submissionStatus = "Refused: pairing code malformed"
            return
        }
        portalUrl = ""
        challengeB64url = pairing.challenge
        ticketId = pairing.ticket
        diffSha256 = pairing.diff
        manualDiffInput = ""  // a digest typed for the previous challenge must not sign this one
        confirmCandidates = pairing.codes
        approvalSignature = ""
        opticalToken = ""
        markViewAppeared()
        submissionStatus = pairing.diff.isEmpty ? "Joined: type the release digest you verified" : "Joined: digest pinned by the portal"
    }

    init(challengeB64url: String, ticketId: String, diffSha256: String, portalUrl: String = "", credentialId: String = "") {
        self.portalUrl = portalUrl
        self.credentialId = credentialId
        self.challengeB64url = challengeB64url
        self.ticketId = ticketId
        self.launchTicket = ticketId
        self.launchDiff = diffSha256.lowercased()
    }

    /// Fetches the portal's candidate codes. Without exactly 3 valid codes the challenge is refused.
    func loadConfirmCandidates() async {
        guard !portalUrl.isEmpty else {  // a joined `CA1P.` code keeps its own candidates
            if confirmCandidates.isEmpty {
                submissionStatus = challengeB64url.isEmpty
                    ? "Enter a CA1P. pairing code or open a launch link"
                    : "Link verified: enter a CA1P. pairing code or provide portal_url"
            }
            return
        }
        confirmCandidates = []
        guard let portal = portalBase(portalUrl), !challengeB64url.isEmpty,
              let peek = await fetchConfirmCandidates(portal: portal, challengeB64url: challengeB64url) else {
            submissionStatus = "Refused: no 3 confirm candidates from the portal"
            return
        }
        guard launchTicket.isEmpty || launchTicket == peek.ticket else {
            submissionStatus = "Refused: the launch ticket differs from the portal's challenge"
            return
        }
        guard launchDiff.isEmpty || launchDiff == peek.diff || peek.diff.isEmpty else {
            submissionStatus = "Refused: the launch digest differs from the portal's pinned digest"
            return
        }
        ticketId = peek.ticket
        diffSha256 = peek.diff
        confirmCandidates = peek.codes
    }

    func markViewAppeared() {
        appearedAtNs = DispatchTime.now().uptimeNanoseconds
    }

    func currentDwellMilliseconds() -> Double {
        Double(DispatchTime.now().uptimeNanoseconds - appearedAtNs) / 1_000_000.0
    }

    func signWristApproval(selectedCode: Int, dwellMs: Double) -> String? {
        guard confirmCandidates.contains(selectedCode), !challengeB64url.isEmpty, let signer = wristGuardianKey else {
            return nil
        }
        guard dwellMs.isFinite, dwellMs >= 1500.0 else {
            submissionStatus = "Refused: read the portal screen, then tap after 1.5 s"
            return nil
        }
        // A pinned digest wins; otherwise only a typed 64-hex digest is signed, never one derived from the target name.
        let digest = diffSha256.isEmpty ? manualDiffInput.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() : diffSha256
        guard isHex64(digest) else {
            submissionStatus = "Refused: a 64-hex release digest is required"
            return nil
        }
        let transcript = canonicalCompanionTranscript(
            challengeB64url: challengeB64url,
            ticketId: ticketId,
            diffSha256: digest,
            selectedCode: selectedCode,
            dwellMs: Int(dwellMs)
        )
        guard let sigDer = try? signer.signDer(transcript) else {
            submissionStatus = "Not signed: cancelled or the Secure Enclave refused"
            return nil
        }
        let encoded = base64UrlNoPadding(sigDer)
        approvalSignature = encoded
        signedDiff = digest
        if !effectiveCredentialId.isEmpty {
            opticalToken = compactCompanionToken([
                "challenge_b64url": challengeB64url,
                "credential_id": effectiveCredentialId,
                "ticket_id": ticketId,
                "diff_sha256": digest,
                "selected_code": selectedCode,
                "dwell_ms": Int(dwellMs),
                "signature_b64url": encoded,
            ]) ?? ""
        }
        return encoded
    }

    func submitSignedReceipt(selectedCode: Int, dwellMs: Double) async {
        guard !approvalSignature.isEmpty, !effectiveCredentialId.isEmpty, dwellMs.isFinite, let portal = portalBase(portalUrl) else {
            submissionStatus = opticalToken.isEmpty ? "Receipt not sent: portal or credential missing" : "Show this return QR to the portal host"
            return
        }
        submissionStatus = await submitCompanionReceipt(portal: portal, receipt: [
            "challenge_b64url": challengeB64url,
            "credential_id": effectiveCredentialId,
            "ticket_id": ticketId,
            "diff_sha256": signedDiff,
            "selected_code": selectedCode,
            "dwell_ms": Int(dwellMs),
            "signature_b64url": approvalSignature,
        ])
    }
}

struct NomosWatchApprovalView: View {
    @ObservedObject var vm: NomosWatchApprovalViewModel

    var body: some View {
        ScrollView {
            VStack(spacing: 8) {
                Text("CompliAhead Wrist Gate")
                    .font(.caption.bold())
                if vm.isHardwareSignerAvailable {
                    if vm.challengeB64url.isEmpty || !vm.approvalSignature.isEmpty {  // also the next code after a signature
                        TextField("CA1P. pairing code", text: $vm.pairingInput)
                            .font(.caption2)
                        Button("Join") { vm.joinPairingCode() }
                    }
                    if !vm.challengeB64url.isEmpty {
                        Text("Ticket \(shown(vm.ticketId, limit: 40))")
                            .font(.caption2)
                        if vm.diffSha256.isEmpty {
                            TextField("Release SHA-256 (64 hex)", text: $vm.manualDiffInput)
                                .font(.caption2)
                        } else {
                            Text("Release digest pinned by the portal:\n\(digestRows(vm.diffSha256))")
                                .font(.system(size: 9, design: .monospaced))
                        }
                        Text("Tap the code shown on the portal screen")
                            .font(.footnote)
                        HStack {
                            ForEach(vm.confirmCandidates, id: \.self) { code in
                                Button("\(code)") {
                                    let dwellMs = vm.currentDwellMilliseconds()
                                    if vm.signWristApproval(selectedCode: code, dwellMs: dwellMs) != nil {
                                        Task { await vm.submitSignedReceipt(selectedCode: code, dwellMs: dwellMs) }
                                    }
                                }
                            }
                        }
                    }
                    if !vm.opticalToken.isEmpty {
                        CompanionQrGridView(payload: vm.opticalToken, label: "CompliAhead CA1 return receipt QR")
                    }
                    Button(vm.showKeyExport ? "Hide Key" : "Export Key") { vm.showKeyExport.toggle() }
                    if vm.showKeyExport, let pem = vm.exportedGuardianPublicKeyPem() {
                        // Enroll on the portal host with this credential id and PEM (scan the QR, or read the text).
                        Text("Credential \(vm.effectiveCredentialId)")
                            .font(.system(size: 9, design: .monospaced))
                        CompanionQrGridView(payload: pem, label: "Guardian public key PEM QR")
                        Text(pem)
                            .font(.system(size: 8, design: .monospaced))
                    }
                } else {
                    Text("Secure Enclave key unavailable")
                        .font(.footnote)
                }
                if !vm.approvalSignature.isEmpty {
                    Text("Signed")
                        .font(.caption2)
                        .foregroundColor(.green)
                }
                if !vm.submissionStatus.isEmpty {
                    Text(vm.submissionStatus)
                        .font(.caption2)
                }
            }
        }
        .onAppear {
            vm.markViewAppeared()
            Task { await vm.loadConfirmCandidates() }
        }
    }
}

#if os(watchOS)
@MainActor
final class NomosWatchLaunchRouter: ObservableObject {
    @Published var vm = NomosWatchApprovalViewModel(challengeB64url: "", ticketId: "", diffSha256: "")
}

@main
struct NomosWatchCompanionApp: App {
    @StateObject private var router = NomosWatchLaunchRouter()

    var body: some Scene {
        WindowGroup {
            NomosWatchApprovalView(vm: router.vm)
                .id(ObjectIdentifier(router.vm))  // a new launch model re-runs onAppear, even for the same challenge
                .onOpenURL { url in
                    if let next = watchLaunchModel(url) {
                        router.vm = next
                    } else {
                        let rejected = NomosWatchApprovalViewModel(challengeB64url: "", ticketId: "", diffSha256: "")
                        rejected.submissionStatus = "Refused: invalid launch or verify link"
                        router.vm = rejected
                    }
                }
        }
    }
}
#endif
