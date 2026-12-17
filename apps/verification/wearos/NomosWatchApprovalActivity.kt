package org.compliahead.watch

import android.content.Context
import android.content.Intent
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.json.JSONObject

/**
 * CompliAhead Wear OS Wrist Companion (`NomosWatchApprovalActivity.kt` — `F50`).
 * Enforces:
 * 1. Hardware-backed StrongBox (with TEE fallback) `ECDSA` (`secp256r1` / `SHA256withECDSA`) key generation.
 *    The key needs a strong biometric for every signature (`setUserAuthenticationRequired(true)`,
 *    `AUTH_BIOMETRIC_STRONG`, validity 0). A watch without a strong biometric sensor is refused: there is no
 *    PIN, pattern or wrist-detection fallback.
 * 2. Anti-pocket-tap confirmation: the portal screen shows one 2-digit code, and this app shows three candidate
 *    codes the server minted (`confirm_candidates`). The user taps the one shown on the portal. The app has no
 *    local expected code; the server checks the signed `selected_code`. A >=1500ms dwell gate starts when the
 *    candidates appear.
 * 3. Enrollment: "Enroll this watch" sends the public key (SPKI PEM) and credential id to
 *    `/api/enroll-guardian`. The server answers HTTP 403 with a step-up ticket; approve it at the portal host's
 *    terminal after checking its Diff SHA-256 equals the key hash this app shows, then tap Enroll again.
 *    Reading the public key needs no biometric.
 *
 * How the watch reaches the portal: run `adb reverse tcp:8765 tcp:8765` on the host so the watch's
 * http://localhost:8765 reaches the host's portal. `src/main/res/xml/network_security_config.xml` permits
 * cleartext only to `localhost` / `127.0.0.1` and refuses it everywhere else. Untested on a device.
 * 4. Zero-LAN return path: every signed receipt is also kept as a `CA1.<base64url_json>` token carrying the same
 *    7 keys, which the portal accepts as `{"optical_token": ...}` at `/api/companion-receipt`. It is drawn on the
 *    watch face as a QR (`CompanionQr` + `QrMatrixView`) for the portal host's camera.
 * 5. Launcher start (no extras): "Export key" shows the SPKI PEM and its QR for enrollment, and a typed
 *    `CA1P.` pairing code joins a challenge with no network. A receipt is signed only over a 64-hex digest: the
 *    one the portal pinned (`d`, or the challenge's `diff_sha256`), else one the person typed after verifying it.
 */
object NomosWearOsStrongBoxSigner {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "org.compliahead.watch.guardian.p256"
    const val MIN_DWELL_MS = 1500L

    private fun buildSpec(enableStrongBox: Boolean): KeyGenParameterSpec {
        return KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .apply {
                // Per-use authorization with a strong biometric, stated rather than left to the platform default.
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                } else {
                    @Suppress("DEPRECATION")
                    setUserAuthenticationValidityDurationSeconds(-1)
                }
            }
            .setIsStrongBoxBacked(enableStrongBox)
            .build()
    }

    fun ensureHardwareGuardianKey(useStrongBox: Boolean = true) {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(KEY_ALIAS)) return

        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        try {
            generator.initialize(buildSpec(useStrongBox))
            generator.generateKeyPair()
        } catch (_: StrongBoxUnavailableException) {
            generator.initialize(buildSpec(false))
            generator.generateKeyPair()
        }
    }

    /** Mirrors `canonical_companion_transcript` in `apps/verification/companion_receipt_verifier.py`. */
    private fun lengthPrefixed(value: String): String = "${value.toByteArray(Charsets.UTF_8).size}:$value"

    /** Returns a signature bound to the key but not yet authorized; `BiometricPrompt` authorizes this one operation. */
    fun prepareSignature(): Signature {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry = ks.getEntry(KEY_ALIAS, null) as KeyStore.PrivateKeyEntry
        return Signature.getInstance("SHA256withECDSA").apply { initSign(entry.privateKey) }
    }

    /** `CA1.<base64url(JSON)>` of the 7 receipt keys `decode_optical_companion_token` accepts. */
    fun compactCompanionToken(receipt: JSONObject): String {
        require(receipt.length() == 7) { "RECEIPT_MUST_HAVE_7_KEYS" }
        return "CA1." + Base64.getUrlEncoder().withoutPadding().encodeToString(receipt.toString().toByteArray(Charsets.UTF_8))
    }

    /** PEM (X.509 SubjectPublicKeyInfo, 64-character base64 lines) of a DER-encoded public key. Pure; no keystore. */
    fun pemFromSpkiDer(spkiDer: ByteArray): String =
        "-----BEGIN PUBLIC KEY-----\n" +
            Base64.getMimeEncoder(64, "\n".toByteArray(Charsets.US_ASCII)).encodeToString(spkiDer) +
            "\n-----END PUBLIC KEY-----\n"

    /** Lowercase hex SHA-256 of the SPKI DER bytes. Pure. */
    fun sha256HexOfSpkiDer(spkiDer: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(spkiDer).joinToString("") { "%02x".format(it) }

    /** Credential id: base64url without padding of SHA-256(SPKI DER), the same derivation as the iOS app. Pure. */
    fun credentialIdFromSpkiDer(spkiDer: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(spkiDer))

    private fun publicKeyDer(): ByteArray {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val certificate = ks.getCertificate(KEY_ALIAS) ?: throw IllegalStateException("GUARDIAN_KEY_MISSING")
        return certificate.publicKey.encoded
    }

    /** Reading the public key needs no biometric. */
    fun publicKeySpkiPem(): String = pemFromSpkiDer(publicKeyDer())

    fun credentialId(): String = credentialIdFromSpkiDer(publicKeyDer())

    fun publicKeySha256Hex(): String = sha256HexOfSpkiDer(publicKeyDer())

    /** The server checks the signed `selectedCode` against its own `confirm_code`; there is no local expected code. */
    fun signStepUpTicket(
        authorizedSignature: Signature,
        challengeB64url: String,
        ticketId: String,
        diffSha256: String,
        selectedCode: Int,
        dwellMs: Long
    ): String {
        require(dwellMs >= MIN_DWELL_MS) { "COGNITIVE_DWELL_BELOW_1500MS" }
        require(challengeB64url.isNotEmpty()) { "SERVER_CHALLENGE_REQUIRED" }

        val canonicalTranscript = listOf(
            "COMPLIAHEAD-COMPANION-V1",
            lengthPrefixed(challengeB64url),
            lengthPrefixed(ticketId),
            lengthPrefixed(diffSha256),
            selectedCode.toString(),
            dwellMs.toString()
        ).joinToString("|")
        authorizedSignature.update(canonicalTranscript.toByteArray(Charsets.UTF_8))
        return Base64.getUrlEncoder().withoutPadding().encodeToString(authorizedSignature.sign())
    }
}

/**
 * ISO/IEC 18004 QR encoder (byte mode, ECC-L, versions 1..20, fixed mask 0), the same algorithm as `CompanionQr` in
 * `watchos/NomosWatchApp.swift`. Wear OS ships no QR generator. Kotlin and java.lang only, so it runs off-device.
 */
object CompanionQr {
    private val ECC_PER_BLOCK = intArrayOf(0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28)
    private val BLOCK_COUNT = intArrayOf(0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8)

    private fun gfMul(x: Int, y: Int): Int {
        var z = 0
        for (i in 7 downTo 0) {
            z = (z shl 1) xor ((z ushr 7) * 0x11D)
            z = z xor (((y ushr i) and 1) * x)
        }
        return z
    }

    private fun rsRemainder(data: IntArray, degree: Int): IntArray {
        val divisor = IntArray(degree).also { it[degree - 1] = 1 }
        var root = 1
        repeat(degree) {
            for (j in 0 until degree) divisor[j] = gfMul(divisor[j], root) xor (if (j + 1 < degree) divisor[j + 1] else 0)
            root = gfMul(root, 0x02)
        }
        val rem = IntArray(degree)
        for (byte in data) {
            val factor = byte xor rem[0]
            System.arraycopy(rem, 1, rem, 0, degree - 1)
            rem[degree - 1] = 0
            for (i in 0 until degree) rem[i] = rem[i] xor gfMul(divisor[i], factor)
        }
        return rem
    }

    private fun rawModules(ver: Int): Int {
        if (ver < 2) return 208
        val align = ver / 7 + 2
        return (16 * ver + 128) * ver + 64 - ((25 * align - 10) * align - 55) - (if (ver >= 7) 36 else 0)
    }

    private fun dataCodewords(ver: Int): Int = rawModules(ver) / 8 - ECC_PER_BLOCK[ver] * BLOCK_COUNT[ver]

    private fun bit(value: Int, index: Int): Boolean = ((value ushr index) and 1) == 1

    /** Row-major dark modules, or null when the UTF-8 text exceeds version 20-L (858 bytes). */
    fun encode(text: String): Array<BooleanArray>? {
        val bytes = text.toByteArray(Charsets.UTF_8)
        val ver = (1..20).firstOrNull { 4 + (if (it < 10) 8 else 16) + bytes.size * 8 <= dataCodewords(it) * 8 } ?: return null
        val capacity = dataCodewords(ver) * 8
        val bits = ArrayList<Boolean>(capacity)
        fun put(value: Int, count: Int) { for (i in count - 1 downTo 0) bits.add(bit(value, i)) }
        put(4, 4)
        put(bytes.size, if (ver < 10) 8 else 16)
        for (b in bytes) put(b.toInt() and 0xFF, 8)
        put(0, minOf(4, capacity - bits.size))
        put(0, (8 - bits.size % 8) % 8)
        var pad = 0xEC
        while (bits.size < capacity) {
            put(pad, 8)
            pad = pad xor (0xEC xor 0x11)
        }
        val data = IntArray(bits.size / 8) { i -> (0 until 8).fold(0) { acc, k -> (acc shl 1) or (if (bits[i * 8 + k]) 1 else 0) } }
        // Split into blocks (short blocks first), append RS codewords, then interleave column by column.
        val blocks = BLOCK_COUNT[ver]
        val ecc = ECC_PER_BLOCK[ver]
        val raw = rawModules(ver) / 8
        val numShort = blocks - raw % blocks
        val shortLen = raw / blocks
        val chunks = ArrayList<IntArray>()
        var offset = 0
        for (b in 0 until blocks) {
            val len = shortLen - ecc + (if (b < numShort) 0 else 1)
            val dat = data.copyOfRange(offset, offset + len)
            offset += len
            val chunk = (dat.toList() + rsRemainder(dat, ecc).toList()).toMutableList()
            if (b < numShort) chunk.add(len, 0)
            chunks.add(chunk.toIntArray())
        }
        val codewords = ArrayList<Int>()
        for (i in 0..shortLen) {
            for ((b, chunk) in chunks.withIndex()) if (i != shortLen - ecc || b >= numShort) codewords.add(chunk[i])
        }
        val size = ver * 4 + 17
        val modules = Array(size) { BooleanArray(size) }
        val isFunction = Array(size) { BooleanArray(size) }
        fun setFn(x: Int, y: Int, dark: Boolean) {
            modules[y][x] = dark
            isFunction[y][x] = true
        }
        for (i in 0 until size) {
            setFn(6, i, i % 2 == 0)
            setFn(i, 6, i % 2 == 0)
        }
        for ((cx, cy) in listOf(3 to 3, size - 4 to 3, 3 to size - 4)) {
            for (dy in -4..4) for (dx in -4..4) {
                if (cx + dx !in 0 until size || cy + dy !in 0 until size) continue
                val dist = maxOf(Math.abs(dx), Math.abs(dy))
                setFn(cx + dx, cy + dy, dist != 2 && dist != 4)
            }
        }
        val align = if (ver < 2) emptyList() else {
            val count = ver / 7 + 2
            val step = (ver * 4 + count * 2 + 1) / (count * 2 - 2) * 2
            listOf(6) + (0 until count - 1).map { size - 7 - it * step }.reversed()
        }
        for ((i, ax) in align.withIndex()) for ((j, ay) in align.withIndex()) {
            if ((i == 0 && j == 0) || (i == 0 && j == align.size - 1) || (i == align.size - 1 && j == 0)) continue
            for (dy in -2..2) for (dx in -2..2) setFn(ax + dx, ay + dy, maxOf(Math.abs(dx), Math.abs(dy)) != 1)
        }
        var rem = 1 shl 3 // ECC level L (01) with mask 0, BCH(15,5) via 0x537, then XOR 0x5412.
        repeat(10) { rem = (rem shl 1) xor ((rem ushr 9) * 0x537) }
        val format = (((1 shl 3) shl 10) or rem) xor 0x5412
        for (i in 0..5) setFn(8, i, bit(format, i))
        setFn(8, 7, bit(format, 6))
        setFn(8, 8, bit(format, 7))
        setFn(7, 8, bit(format, 8))
        for (i in 9 until 15) setFn(14 - i, 8, bit(format, i))
        for (i in 0 until 8) setFn(size - 1 - i, 8, bit(format, i))
        for (i in 8 until 15) setFn(8, size - 15 + i, bit(format, i))
        setFn(8, size - 8, true)
        if (ver >= 7) {
            var vrem = ver
            repeat(12) { vrem = (vrem shl 1) xor ((vrem ushr 11) * 0x1F25) }
            val info = (ver shl 12) or vrem
            for (i in 0 until 18) {
                setFn(size - 11 + i % 3, i / 3, bit(info, i))
                setFn(i / 3, size - 11 + i % 3, bit(info, i))
            }
        }
        var index = 0
        for (column in size - 1 downTo 1 step 2) {
            val right = if (column <= 6) column - 1 else column
            for (vert in 0 until size) for (j in 0 until 2) {
                val x = right - j
                val y = if (((right + 1) and 2) == 0) size - 1 - vert else vert
                if (isFunction[y][x] || index >= codewords.size * 8) continue
                modules[y][x] = bit(codewords[index ushr 3], 7 - (index and 7))
                index++
            }
        }
        for (y in 0 until size) for (x in 0 until size) if (!isFunction[y][x] && (x + y) % 2 == 0) modules[y][x] = !modules[y][x]
        return modules
    }
}

/**
 * Fail-closed parser for `https://compliahead.org/verify` Android App Links (`AndroidManifest.xml` `autoVerify="true"`).
 * Uses only Kotlin and `java.net` / `java.util` so JVM unit tests compile and verify it off-device.
 */
object CompanionDeepLink {
    data class ParsedVerifyLink(
        val challengeB64url: String,
        val ticketId: String,
        val diffSha256: String,
        val portalUrl: String,
        val credentialId: String
    )

    private val ALLOWED_KEYS = setOf(
        "challenge_b64url", "challenge_id", "c", "ticket_id", "t", "diff_sha256", "d", "portal_url", "credential_id"
    )
    private val B64URL_16_128 = Regex("^[A-Za-z0-9_-]{16,128}$")
    private val CRED_PATTERN = Regex("^[A-Za-z0-9_-]{1,128}$")
    private val TICKET_ID_RE = Regex("^[A-Za-z0-9_.:-]{1,64}$")
    private val HEX64_RE = Regex("^[0-9a-f]{64}$")
    private val LOOPBACK = setOf("localhost", "127.0.0.1", "::1")

    private fun hasUnsafeScalar(text: String): Boolean = text.any { ch ->
        val cp = ch.code
        cp < 0x20 || cp == 0x7F || cp in 0x80..0x9F || cp in 0x202A..0x202E || cp in 0x2066..0x2069
            || cp == 0x200E || cp == 0x200F || cp == 0x061C
    }

    fun validatePortalUri(rawPortal: String): String? {
        if (rawPortal.isEmpty() || rawPortal.toByteArray(Charsets.UTF_8).size > 512) return null
        if (rawPortal.contains('#') || rawPortal.contains('\\') || hasUnsafeScalar(rawPortal)) return null
        val uri = try { URI(rawPortal) } catch (_: Exception) { return null }
        val scheme = uri.scheme?.lowercase() ?: return null
        if (scheme != "https" && scheme != "http") return null
        if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return null
        val rawPath = uri.rawPath ?: ""
        if (rawPath.isNotEmpty() && rawPath != "/") return null
        val rawHost = uri.host?.lowercase() ?: return null
        if (rawHost.isEmpty()) return null
        val bare = if (rawHost.startsWith("[") && rawHost.endsWith("]")) rawHost.substring(1, rawHost.length - 1) else rawHost
        if (bare.split(".") == listOf("0", "0", "0", "0") || bare.endsWith(".local") || bare.endsWith(".local.")) return null
        val isLoopback = bare in LOOPBACK
        if (scheme == "http" && !isLoopback) return null
        if (uri.port != -1 && uri.port !in 1..65535) return null
        val portSuffix = if (uri.port == -1) "" else ":${uri.port}"
        return "$scheme://$rawHost$portSuffix"
    }

    fun parseVerifyUri(rawUri: String): ParsedVerifyLink? {
        if (rawUri.isEmpty() || rawUri.toByteArray(Charsets.UTF_8).size > 1024) return null
        if (rawUri.contains('#') || rawUri.contains('\\') || hasUnsafeScalar(rawUri)) return null
        val uri = try { URI(rawUri) } catch (_: Exception) { return null }
        if (uri.scheme?.lowercase() != "https" || uri.rawUserInfo != null || uri.rawFragment != null) return null
        if (uri.host?.lowercase() != "compliahead.org" || (uri.port != -1 && uri.port != 443)) return null
        val rawPath = uri.rawPath ?: return null
        val lowPath = rawPath.lowercase()
        if (rawPath.contains("..") || rawPath.contains("//") || lowPath.contains("%2f") || lowPath.contains("%5c")) return null
        val pathChallenge = when {
            rawPath == "/verify" || rawPath == "/verify/" || rawPath == "/verify/approve" -> ""
            rawPath.startsWith("/verify/") -> {
                val tail = rawPath.removePrefix("/verify/")
                if (tail.isEmpty() || tail.contains('/')) return null
                tail
            }
            else -> return null
        }
        val seen = HashMap<String, String>()
        val rawQuery = uri.rawQuery
        if (rawQuery != null && rawQuery.isNotEmpty()) {
            for (part in rawQuery.split('&')) {
                val eq = part.indexOf('=')
                if (eq <= 0 || part.contains('+')) return null
                val key = try { URLDecoder.decode(part.substring(0, eq), "UTF-8") } catch (_: Exception) { return null }
                val value = try { URLDecoder.decode(part.substring(eq + 1), "UTF-8") } catch (_: Exception) { return null }
                if (key !in ALLOWED_KEYS || seen.containsKey(key)) return null
                if (value.toByteArray(Charsets.UTF_8).size > 512 || hasUnsafeScalar(value)) return null
                seen[key] = value
            }
        }
        val cCandidates = listOfNotNull(seen["challenge_b64url"], seen["challenge_id"], seen["c"], pathChallenge.ifEmpty { null }).filter { it.isNotEmpty() }
        if (cCandidates.isEmpty() || cCandidates.toSet().size != 1) return null
        val challenge = cCandidates.first()
        if (!B64URL_16_128.matches(challenge)) return null
        val decoded = try { Base64.getUrlDecoder().decode(challenge) } catch (_: IllegalArgumentException) { return null }
        if (decoded.size < 12) return null
        val tCandidates = listOfNotNull(seen["ticket_id"], seen["t"]).filter { it.isNotEmpty() }
        if (tCandidates.toSet().size > 1) return null
        val ticket = tCandidates.firstOrNull().orEmpty()
        if (ticket.isNotEmpty() && !TICKET_ID_RE.matches(ticket)) return null
        val dCandidates = listOfNotNull(seen["diff_sha256"], seen["d"]).map { it.lowercase() }.filter { it.isNotEmpty() }
        if (dCandidates.toSet().size > 1) return null
        val diff = dCandidates.firstOrNull().orEmpty()
        if (diff.isNotEmpty() && !HEX64_RE.matches(diff)) return null
        val cred = seen["credential_id"].orEmpty()
        if (cred.isNotEmpty() && !CRED_PATTERN.matches(cred)) return null
        val rawPortal = seen["portal_url"].orEmpty()
        val portal = if (rawPortal.isEmpty()) "" else (validatePortalUri(rawPortal) ?: return null)
        return ParsedVerifyLink(challenge, ticket, diff, portal, cred)
    }
}

/** Monochrome QR grid with a 4-module quiet zone on white, drawn from `CompanionQr.encode`. */
class QrMatrixView(context: Context, private val matrix: Array<BooleanArray>) : View(context) {
    private val dark = Paint().apply {
        color = Color.BLACK
        isAntiAlias = false
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val side = View.MeasureSpec.getSize(widthMeasureSpec)
        setMeasuredDimension(side, side)
    }

    override fun onDraw(canvas: Canvas) {
        canvas.drawColor(Color.WHITE)
        val cell = width.toFloat() / (matrix.size + 8)
        for (y in matrix.indices) for (x in matrix.indices) {
            if (matrix[y][x]) canvas.drawRect((x + 4) * cell, (y + 4) * cell, (x + 5) * cell, (y + 5) * cell, dark)
        }
    }
}

/**
 * Peeks the server challenge, shows the server-minted candidate codes, authorizes one signature through
 * `BiometricPrompt.CryptoObject`, and POSTs the receipt to `/api/companion-receipt`. It can also enroll this
 * watch's key through `/api/enroll-guardian`. Launch extras (all optional): portal_url, challenge_b64url, ticket_id,
 * diff_sha256. Without them the app exports its key and joins a typed `CA1P.` code, returning the receipt only as
 * the `CA1.` QR. The server reports the result and never approves a ticket from it.
 */
class NomosWatchApprovalActivity : FragmentActivity() {
    private companion object {
        const val NETWORK_TIMEOUT_MS = 10_000
        const val PAIRING_MAX_BYTES = 230
        val LOOPBACK_HOSTS = setOf("127.0.0.1", "localhost", "[::1]")
        val TICKET_PATTERN = Regex("^[A-Za-z0-9_.:-]{1,64}$")
        val HEX64_PATTERN = Regex("^[0-9a-f]{64}$")
        val B64URL_PATTERN = Regex("^[A-Za-z0-9_-]{1,128}$")
    }

    private class Pairing(val challenge: String, val codes: IntArray, val ticket: String, val diff: String)

    private lateinit var statusView: TextView
    private lateinit var layout: LinearLayout
    private lateinit var codesColumn: LinearLayout
    private lateinit var qrSlot: LinearLayout
    private lateinit var pairingInput: EditText
    private lateinit var digestInput: EditText
    private var openedAtMs: Long = 0L
    private var pendingEnrollTicket: String = ""
    private var lastOpticalToken: String = ""
    // The joined challenge, from the launch extras (portal set) or a typed `CA1P.` code (portal null: QR return only).
    private var portalUrl: String? = null
    private var challengeB64url: String = ""
    private var ticketId: String = ""
    private var diffSha256: String = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        statusView = TextView(this).apply { text = "Loading challenge from the portal" }
        codesColumn = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        qrSlot = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        pairingInput = EditText(this).apply {
            hint = "CA1P. pairing code"
            isSingleLine = true
        }
        digestInput = EditText(this).apply {
            hint = "Release SHA-256 (64 hex)"
            isSingleLine = true
        }
        layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(statusView)
            addView(codesColumn)
            addView(qrSlot)
            addView(pairingInput)
        }
        layout.addView(Button(this).apply {
            text = "Join pairing code"
            setOnClickListener { joinPairingCode(pairingInput.text.toString()) }
        })
        layout.addView(digestInput)
        layout.addView(Button(this).apply {
            text = "Enroll this watch"
            setOnClickListener { enrollWatch() }
        })
        layout.addView(Button(this).apply {
            text = "Export key"
            setOnClickListener { exportKey() }
        })
        setContentView(ScrollView(this).apply { addView(layout) })
        handleLaunchIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleLaunchIntent(intent)
    }

    private fun handleLaunchIntent(incoming: Intent?) {
        portalUrl = null
        challengeB64url = ""
        ticketId = ""
        diffSha256 = ""
        lastOpticalToken = ""
        codesColumn.removeAllViews()
        qrSlot.removeAllViews()
        digestInput.setText("")
        openedAtMs = SystemClock.elapsedRealtime()
        val dataUri = incoming?.dataString.orEmpty()
        if (dataUri.isNotEmpty()) {
            val deep = CompanionDeepLink.parseVerifyUri(dataUri)
            if (deep == null) {
                statusView.text = "Verify link refused: invalid https://compliahead.org/verify URL"
                return
            }
            if (deep.portalUrl.isEmpty()) {
                statusView.text = "Verify link checked (${deep.challengeB64url.take(16)}...). Enter a CA1P. pairing code or provide portal_url"
                return
            }
            startPortalChallengePeek(deep.portalUrl, deep.challengeB64url, deep.ticketId, deep.diffSha256, requireExactTicket = deep.ticketId.isNotEmpty())
            return
        }
        val rawPortal = incoming?.getStringExtra("portal_url").orEmpty()
        val challenge = incoming?.getStringExtra("challenge_b64url").orEmpty()
        if (rawPortal.isEmpty() && challenge.isEmpty()) {
            statusView.text = "Enter a CA1P. pairing code, or export this watch's key to enroll it"
            return
        }
        val portal = validatedPortal(rawPortal)
        if (portal == null) {
            statusView.text = "Portal URL refused: a loopback host is required"
            return
        }
        if (challenge.isEmpty() || !B64URL_PATTERN.matches(challenge)) {
            statusView.text = "Server challenge missing or malformed: receipt refused"
            return
        }
        val launchTicket = incoming?.getStringExtra("ticket_id").orEmpty()
        val launchDiff = incoming?.getStringExtra("diff_sha256").orEmpty().lowercase()
        if (launchDiff.isNotEmpty() && !HEX64_PATTERN.matches(launchDiff)) {
            statusView.text = "Launch digest is not 64 hex characters: receipt refused"
            return
        }
        startPortalChallengePeek(portal, challenge, launchTicket, launchDiff, requireExactTicket = true)
    }

    private fun startPortalChallengePeek(portal: String, challenge: String, launchTicket: String, launchDiff: String, requireExactTicket: Boolean) {
        Thread {
            val peeked = try {
                peekChallenge(portal, challenge).getJSONObject("challenge")
            } catch (err: Exception) {
                runOnUiThread { statusView.text = "Challenge not loaded: ${err.message}" }
                return@Thread
            }
            val candidates = peeked.optJSONArray("confirm_candidates")
            // Same rule as `CA1P.`: exactly three JSON integers in 10..99; no string or fraction coercion.
            val codes = IntArray(if (candidates?.length() == 3) 3 else 0) { (candidates!!.opt(it) as? Int)?.takeIf { c -> c in 10..99 } ?: -1 }
            val shownTicket = peeked.optString("ticket_id")
            val pinned = peeked.optString("diff_sha256").lowercase()
            val target = peeked.optString("semantic_target").filter { !it.isISOControl() }.take(60)
            runOnUiThread {
                if (challengeB64url.isNotEmpty()) return@runOnUiThread // a `CA1P.` code was joined while this peek ran
                if (codes.isEmpty() || codes.any { it < 0 }) {
                    statusView.text = "Challenge has no usable codes: receipt refused"
                    return@runOnUiThread
                }
                val ticketMismatch = if (requireExactTicket) shownTicket != launchTicket else false
                if (ticketMismatch || (shownTicket.isNotEmpty() && !TICKET_PATTERN.matches(shownTicket))) {
                    statusView.text = "Challenge ticket differs from the launch ticket: receipt refused"
                    return@runOnUiThread
                }
                if (pinned.isNotEmpty() && (!HEX64_PATTERN.matches(pinned) || (launchDiff.isNotEmpty() && launchDiff != pinned))) {
                    statusView.text = "Challenge digest differs from the launch digest: receipt refused"
                    return@runOnUiThread
                }
                portalUrl = portal
                challengeB64url = challenge
                ticketId = shownTicket
                // Any app can start this exported activity, so a launch digest is never trusted alone: it only has to
                // match the portal's pinned one. Unpinned, the person types the digest they verified.
                diffSha256 = pinned
                digestInput.setText("")
                statusView.text = "Ticket $shownTicket\n$target\n" + digestPrompt()
                showCodes(codes)
            }
        }.start()
    }

    private fun showCodes(codes: IntArray) {
        codesColumn.removeAllViews()
        for (code in codes) {
            codesColumn.addView(Button(this).apply {
                text = code.toString()
                setOnClickListener { requestSignature(code) }
            })
        }
        openedAtMs = SystemClock.elapsedRealtime()
    }

    /** `CA1P.<compact JSON>` from `optical_receipt_handoff.py`: `c`, `n` (three 10..99 codes), `t`, optional `d`. */
    private fun parsePairing(text: String): Pairing? {
        if (!text.startsWith("CA1P.") || text.toByteArray(Charsets.UTF_8).size > PAIRING_MAX_BYTES) return null
        val obj = try { JSONObject(text.substring(5)) } catch (_: org.json.JSONException) { return null }
        val challenge = obj.optString("c")
        val rawCodes = obj.optJSONArray("n") ?: return null
        if (!B64URL_PATTERN.matches(challenge) || rawCodes.length() != 3) return null
        val codes = IntArray(3) { (rawCodes.opt(it) as? Int)?.takeIf { code -> code in 10..99 } ?: -1 }
        val ticket = obj.optString("t")
        if (codes.any { it < 0 } || (ticket.isNotEmpty() && !TICKET_PATTERN.matches(ticket))) return null
        var diff = ""
        if (obj.has("d")) {
            val encoded = obj.opt("d") as? String ?: return null
            val bytes = try { Base64.getUrlDecoder().decode(encoded) } catch (_: IllegalArgumentException) { return null }
            if (encoded.length != 43 || bytes.size != 32) return null
            diff = bytes.joinToString("") { "%02x".format(it) }
        }
        return Pairing(challenge, codes, ticket, diff)
    }

    private fun joinPairingCode(raw: String) {
        val pairing = parsePairing(raw.trim())
        if (pairing == null) {
            statusView.text = "Pairing code refused: malformed"
            return
        }
        portalUrl = null
        challengeB64url = pairing.challenge
        ticketId = pairing.ticket
        diffSha256 = pairing.diff
        digestInput.setText("") // a digest typed for the previous challenge must not sign this one
        lastOpticalToken = ""
        qrSlot.removeAllViews()
        statusView.text = "Joined.\n" + digestPrompt()
        showCodes(pairing.codes)
    }

    /** The full pinned digest, so the person compares all 64 hex characters before signing, or the typing prompt. */
    private fun digestPrompt(): String =
        if (diffSha256.isEmpty()) "Type the release digest you verified, then tap the code shown on the portal screen"
        else "Release digest pinned by the portal:\n${diffSha256.chunked(16).joinToString("\n")}\nCheck it, then tap the code shown on the portal screen"

    /** Credential id, SPKI PEM text and its QR for enrollment on the portal host; reading the key needs no biometric. */
    private fun exportKey() {
        if (BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) !=
            BiometricManager.BIOMETRIC_SUCCESS
        ) {
            statusView.text = "Strong biometric unavailable: key export refused"
            return
        }
        val pem = try {
            NomosWearOsStrongBoxSigner.ensureHardwareGuardianKey()
            NomosWearOsStrongBoxSigner.publicKeySpkiPem()
        } catch (err: Exception) {
            statusView.text = "Key export not available: ${err.message}"
            return
        }
        val credential = runCatching { NomosWearOsStrongBoxSigner.credentialId() }.getOrDefault("")
        val keyHex = runCatching { NomosWearOsStrongBoxSigner.publicKeySha256Hex() }.getOrDefault("")
        qrSlot.removeAllViews()
        CompanionQr.encode(pem)?.let { qrSlot.addView(QrMatrixView(this, it)) }
        qrSlot.addView(TextView(this).apply {
            text = "Credential $credential\n$pem"
            textSize = 9f
            setTextIsSelectable(true)
        })
        statusView.text = "Enroll this key on the portal host; its SHA-256 is $keyHex"
    }

    private fun enrollWatch() {
        val portal = portalUrl
        if (portal == null) {
            statusView.text = "Enrollment over the network needs a portal launch link: use Export key instead"
            return
        }
        val challenge = challengeB64url
        if (challenge.isEmpty()) {
            statusView.text = "Server challenge missing: enrollment refused"
            return
        }
        if (BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) !=
            BiometricManager.BIOMETRIC_SUCCESS
        ) {
            statusView.text = "Strong biometric unavailable: enrollment refused"
            return
        }
        val pending = pendingEnrollTicket
        statusView.text = "Enrolling"
        Thread {
            val outcome = try {
                NomosWearOsStrongBoxSigner.ensureHardwareGuardianKey()
                submitEnrollment(portal, challenge, pending)
            } catch (err: Exception) {
                "Enrollment not completed: ${err.message}"
            }
            runOnUiThread { statusView.text = outcome }
        }.start()
    }

    private fun submitEnrollment(portal: String, challenge: String, pendingTicket: String): String {
        val localHex = NomosWearOsStrongBoxSigner.publicKeySha256Hex()
        val body = JSONObject()
            .put("credential_id", NomosWearOsStrongBoxSigner.credentialId())
            .put("public_key_spki_pem", NomosWearOsStrongBoxSigner.publicKeySpkiPem())
            .put("guardian_label", "Wear OS StrongBox Key")
        if (pendingTicket.isNotEmpty()) body.put("stepup_ticket_id", pendingTicket)
        val csrf = peekChallenge(portal, challenge).getString("csrf_token")
        val post = open("$portal/api/enroll-guardian")
        post.requestMethod = "POST"
        post.doOutput = true
        post.setRequestProperty("Content-Type", "application/json")
        post.setRequestProperty("X-CompliAhead-CSRF", csrf)
        post.setRequestProperty("X-Nomos-CSRF", csrf)
        post.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
        val code = post.responseCode
        val text = (if (code < 400) post.inputStream else post.errorStream)?.bufferedReader()?.use { it.readText() }.orEmpty()
        val reply = try { JSONObject(text) } catch (_: org.json.JSONException) { JSONObject() }
        if (code == 200 && reply.has("enrolled") && reply.opt("enrolled") is String) {
            pendingEnrollTicket = ""
            return "This watch key is enrolled"
        }
        if (code == 403) {
            val ticket = reply.optString("stepup_ticket_id")
            val serverHex = reply.optString("public_key_sha256").lowercase()
            if (TICKET_PATTERN.matches(ticket) && serverHex == localHex) {
                pendingEnrollTicket = ticket
                return "Approve ticket $ticket at the portal host's terminal. Check that its Diff SHA-256 equals $localHex, then tap Enroll again."
            }
        }
        val reason = reply.optString("reason", reply.optString("error", "NO_REASON")).filter { !it.isISOControl() }.take(80)
        return "Enrollment refused (HTTP $code): $reason"
    }

    private fun requestSignature(selectedCode: Int) {
        val dwellMs = SystemClock.elapsedRealtime() - openedAtMs
        if (selectedCode !in 0..99) {
            statusView.text = "Code out of range: receipt refused"
            return
        }
        if (dwellMs < NomosWearOsStrongBoxSigner.MIN_DWELL_MS) {
            statusView.text = "Too fast: wait and tap again"
            return
        }
        val challenge = challengeB64url
        val ticket = ticketId
        if (challenge.isEmpty()) {
            statusView.text = "Server challenge missing: receipt refused"
            return
        }
        // A pinned digest wins; otherwise only a typed 64-hex digest is signed, never one derived from the target name.
        val digest = diffSha256.ifEmpty { digestInput.text.toString().trim().lowercase() }
        if (!HEX64_PATTERN.matches(digest)) {
            statusView.text = "A 64-hex release digest is required: receipt refused"
            return
        }
        val portal = portalUrl
        val strongBiometric = BiometricManager.Authenticators.BIOMETRIC_STRONG
        if (BiometricManager.from(this).canAuthenticate(strongBiometric) != BiometricManager.BIOMETRIC_SUCCESS) {
            statusView.text = "Strong biometric unavailable: receipt refused"
            return
        }
        val prepared = try {
            NomosWearOsStrongBoxSigner.ensureHardwareGuardianKey()
            NomosWearOsStrongBoxSigner.prepareSignature()
        } catch (_: KeyPermanentlyInvalidatedException) {
            statusView.text = "Key invalidated by a biometric change: this app cannot replace or enroll a key yet"
            return
        } catch (err: Exception) {
            statusView.text = "Hardware key unavailable: ${err.message}"
            return
        }
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val authorized = result.cryptoObject?.signature
                if (authorized == null) {
                    statusView.text = "Authorized signature missing: receipt refused"
                    return
                }
                signAndSubmit(authorized, selectedCode, dwellMs, portal, challenge, ticket, digest)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                statusView.text = "Authentication not completed: $errString"
            }
        })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Approve compliance step-up")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(strongBiometric)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(prepared))
    }

    private fun signAndSubmit(
        authorized: Signature, selectedCode: Int, dwellMs: Long, portal: String?, challenge: String, ticketId: String, diffSha256: String
    ) {
        val signature = try {
            NomosWearOsStrongBoxSigner.signStepUpTicket(
                authorized, challenge, ticketId, diffSha256, selectedCode, dwellMs
            )
        } catch (err: Exception) {
            statusView.text = "Receipt refused: ${err.message}"
            return
        }
        val credentialId = try {
            NomosWearOsStrongBoxSigner.credentialId()
        } catch (err: Exception) {
            statusView.text = "Receipt refused: ${err.message}"
            return
        }
        val receipt = JSONObject()
            .put("challenge_b64url", challenge)
            .put("credential_id", credentialId)
            .put("ticket_id", ticketId)
            .put("diff_sha256", diffSha256)
            .put("selected_code", selectedCode)
            .put("dwell_ms", dwellMs)
            .put("signature_b64url", signature)
        lastOpticalToken = runCatching { NomosWearOsStrongBoxSigner.compactCompanionToken(receipt) }.getOrDefault("")
        qrSlot.removeAllViews()
        val matrix = if (lastOpticalToken.isEmpty()) null else CompanionQr.encode(lastOpticalToken)
        matrix?.let { qrSlot.addView(QrMatrixView(this, it)) }
        val tokenNote = if (matrix == null) "CA1 token unavailable" else "CA1 return QR shown (${lastOpticalToken.length} chars)"
        if (portal == null) {
            statusView.text = if (matrix == null) "Receipt signed, but the return QR could not be drawn" else "Show this return QR to the portal host"
            return
        }
        Thread {
            val outcome = try {
                submitReceipt(portal, challenge, receipt)
            } catch (err: Exception) {
                "Receipt not sent: ${err.message}"
            }
            runOnUiThread { statusView.text = "$outcome\n$tokenNote" }
        }.start()
    }

    /** The portal base URL when it names a loopback host, the only Hosts the portal accepts; else null. */
    private fun validatedPortal(raw: String): String? {
        val url = try { URL(raw) } catch (_: java.net.MalformedURLException) { return null }
        val loopback = url.protocol in setOf("http", "https") && url.host.lowercase() in LOOPBACK_HOSTS
        return if (loopback && url.userInfo == null && url.query == null && url.ref == null) raw.trimEnd('/') else null
    }

    private fun open(target: String): HttpURLConnection =
        (URL(target).openConnection() as HttpURLConnection).apply {
            connectTimeout = NETWORK_TIMEOUT_MS
            readTimeout = NETWORK_TIMEOUT_MS
            instanceFollowRedirects = false
        }

    /** GET /api/challenge: {"challenge": {...}, "csrf_token": "..."}. */
    private fun peekChallenge(portal: String, challenge: String): JSONObject {
        val query = URLEncoder.encode(challenge, "UTF-8")
        val peek = open("$portal/api/challenge?challenge_id=$query")
        return peek.inputStream.bufferedReader().use { JSONObject(it.readText()) }
    }

    private fun submitReceipt(portal: String, challenge: String, receipt: JSONObject): String {
        val csrf = peekChallenge(portal, challenge).getString("csrf_token")
        val post = open("$portal/api/companion-receipt")
        post.requestMethod = "POST"
        post.doOutput = true
        post.setRequestProperty("Content-Type", "application/json")
        post.setRequestProperty("X-CompliAhead-CSRF", csrf)
        post.setRequestProperty("X-Nomos-CSRF", csrf)
        post.outputStream.use { it.write(receipt.toString().toByteArray(Charsets.UTF_8)) }
        // The body is on the wire from here on, so a failure below must not be reported as "not sent".
        return try {
            val code = post.responseCode
            val stream = (if (code < 400) post.inputStream else post.errorStream)
                ?: return "Receipt sent; HTTP $code with no body"
            val text = stream.bufferedReader().use { it.readText() }
            try {
                JSONObject(text).optString("reason", "UNREADABLE_REPLY")
            } catch (_: org.json.JSONException) {
                "Receipt sent; reply unreadable (HTTP $code)"
            }
        } catch (err: java.io.IOException) {
            "Receipt sent; reply not read: ${err.message}"
        }
    }
}
