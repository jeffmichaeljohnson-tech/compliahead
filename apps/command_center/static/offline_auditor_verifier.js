/*
 * CompliAhead Stage-2 offline auditor verifier (`offline_auditor_verifier.js`).
 * Runs fully client-side with no network use: ZIP central-directory parsing with streaming DEFLATE caps,
 * SHA-256 digests (WebCrypto, with a pure-JS fallback), WORM chain_hash and RFC 6962 Merkle recomputation from
 * WORM_CHAIN_SNAPSHOT.json, and ECDSA P-256 verification of MANIFEST_SIGNATURE.json (WebCrypto, with a BigInt
 * fallback). Output is written with textContent / createElement only. Conformity is never claimed.
 * An RFC 3161 token, when present, gets the same structural check as the Python verifier (PKIStatus, CMS/TSTInfo
 * shape, message imprint over MANIFEST_SHA256.json, signedAttrs messageDigest); the TSA's CMS signature is not checked.
 * INTEGER fields (status, version, serialNumber, nonce) decode via BigInt up to 33 octets, as in Python. Clause section
 * presence and WORM tip binding are required for every clause deliverable present (parity with binder_verifier.py).
 * A pass without an authenticated manifest signature is labelled UNSIGNED_INTEGRITY_ONLY (amber), never as signed.
 * The expected signer may be pinned by a 32-hex key_id or by the full fim_authority_pub.json point (parseAuthorityPin): a full
 * pin requires the signature document's qx and qy to equal the pin exactly before any ECDSA math, and a pinned key with no
 * MANIFEST_SIGNATURE.json fails closed (SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT).
 */
(function (root) {
  "use strict";

  var MAX_ENTRIES = 64; /* same cap as apps/autopilot/binder_verifier.py */
  var MAX_TOTAL_BYTES = 32 * 1024 * 1024;
  var MAX_ENTRY_BYTES = 32 * 1024 * 1024;
  var INFLATE_SLICE = 1024;
  var MANIFEST = "MANIFEST_SHA256.json";
  var SNAPSHOT = "WORM_CHAIN_SNAPSHOT.json";
  var SIGNATURE = "MANIFEST_SIGNATURE.json";
  var TSR = "RFC3161_TIMESTAMP.tsr";
  var ALLOWLIST = [MANIFEST, SNAPSHOT, SIGNATURE, TSR];
  var SIG_DOMAIN = "COMPLIAHEAD-BINDER-MANIFEST-V1";
  var BANNER_OK = "Conformity: NOT CLAIMED — Cryptographic Evidence Integrity Verified; Accredited Human Lead Auditor Attestation Required";
  var BANNER_FAIL = "Conformity: NOT CLAIMED — Cryptographic Evidence Integrity NOT Verified; Accredited Human Lead Auditor Attestation Required";
  /* Mirrors binder_verifier.CLAUSE_CHECKS: filename -> dotted paths that must be present and non-empty. */
  var CLAUSE_CHECKS = [
    ["ISO/IEC 42001", "03_ISO_42001_SOA_AND_READINESS.json", ["iso_42001_controls_oracle", "publish_gate_readiness", "worm_binding"]],
    ["EU AI Act Annex IV", "04_EU_AI_ACT_ANNEX_IV_DOSSIER.json", ["regulation", "system_information.annex_iv_technical_dossier", "system_information.qms_clauses"]],
    ["GDPR Art. 30 RoPA", "01_AI_SYSTEM_INVENTORY_AND_GDPR_ROPA.json", ["gdpr_ropa.controller_details", "gdpr_ropa.cross_border_transfers", "gdpr_ropa.dpia_summary", "gdpr_ropa.erasure_mechanism_art_17"]],
    ["NIST OSCAL Assessment Results", "05_NIST_OSCAL_CONTINUOUS_ASSESSMENT.json", ["assessment-results.metadata", "assessment-results.import-ap", "assessment-results.results"]]
  ];
  var STATUS_SIGNED = "SIGNED_INTEGRITY_VERIFIED", STATUS_UNSIGNED = "UNSIGNED_INTEGRITY_ONLY", STATUS_FAIL = "INTEGRITY_NOT_VERIFIED";

  function fail(code) { var e = new Error(code); e.code = code; throw e; }
  function utf8(s) { return new TextEncoder().encode(s); }
  function hex(bytes) { var o = ""; for (var i = 0; i < bytes.length; i++) o += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16); return o; }
  function concat(chunks, total) { var out = new Uint8Array(total), p = 0; chunks.forEach(function (c) { out.set(c, p); p += c.length; }); return out; }
  function subtle() { var c = root.crypto; return c && c.subtle && typeof c.subtle.digest === "function" ? c.subtle : null; }

  /* ---------- SHA-256 (WebCrypto, or pure JS for restricted file:// previews) ---------- */
  var K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function sha256Pure(data) {
    var len = data.length, bitLenHi = Math.floor(len / 0x20000000), bitLenLo = (len << 3) >>> 0;
    var padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
    padded.set(data);
    padded[len] = 0x80;
    var dv = new DataView(padded.buffer);
    dv.setUint32(padded.length - 8, bitLenHi);
    dv.setUint32(padded.length - 4, bitLenLo);
    var h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    var w = new Uint32Array(64);
    for (var off = 0; off < padded.length; off += 64) {
      for (var t = 0; t < 16; t++) w[t] = dv.getUint32(off + t * 4);
      for (t = 16; t < 64; t++) {
        var x = w[t - 15], y = w[t - 2];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
      for (t = 0; t < 64; t++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ (~e & g);
        var t1 = (k + S1 + ch + K[t] + w[t]) >>> 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        k = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
      h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + k) >>> 0;
    }
    var out = new Uint8Array(32), odv = new DataView(out.buffer);
    for (var i = 0; i < 8; i++) odv.setUint32(i * 4, h[i]);
    return out;
  }

  async function sha256(data) {
    var s = subtle();
    if (s) return new Uint8Array(await s.digest("SHA-256", data));
    return sha256Pure(data);
  }

  /* ---------- CRC-32 ---------- */
  var CRC_TABLE = (function () {
    var t = new Uint32Array(256);
    for (var n = 0; n < 256; n++) { var c = n; for (var k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
    return t;
  })();
  function crc32(data) { var c = 0xffffffff; for (var i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }

  /* ---------- ZIP central directory parser (bounds-checked) ---------- */
  function u16(b, o) { return b[o] | (b[o + 1] << 8); }
  function u32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000; }
  function sameBytes(a, b) { if (a.length !== b.length) return false; for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; }

  function parseCentralDirectory(b) {
    if (b.length < 22) fail("ZIP_TOO_SHORT");
    var eocd = -1;
    /* The EOCD must end the file with no comment: trailing or prepended bytes are refused, as in Python. */
    if (u32(b, b.length - 22) === 0x06054b50 && u16(b, b.length - 2) === 0) eocd = b.length - 22;
    if (eocd < 0) fail("ZIP_EOCD_NOT_AT_END");
    var nThis = u16(b, eocd + 8), n = u16(b, eocd + 10), cdSize = u32(b, eocd + 12), cdOff = u32(b, eocd + 16);
    if (u16(b, eocd + 4) || u16(b, eocd + 6) || nThis !== n) fail("ZIP_MULTIDISK_UNSUPPORTED");
    if (n === 0xffff || cdSize === 0xffffffff || cdOff === 0xffffffff) fail("ZIP64_UNSUPPORTED");
    if (n > MAX_ENTRIES) fail("ZIP_TOO_MANY_ENTRIES");
    if (cdOff + cdSize !== eocd) fail("ZIP_CENTRAL_DIRECTORY_NOT_CONTIGUOUS");
    var decoder = new TextDecoder("utf-8", { fatal: true });
    var p = cdOff, end = cdOff + cdSize, seen = Object.create(null), out = [], declared = 0;
    for (var idx = 0; idx < n; idx++) {
      if (p + 46 > end || u32(b, p) !== 0x02014b50) fail("ZIP_CENTRAL_HEADER_INVALID");
      var flags = u16(b, p + 8), method = u16(b, p + 10), crc = u32(b, p + 16), csize = u32(b, p + 20), usize = u32(b, p + 24);
      var nl = u16(b, p + 28), xl = u16(b, p + 30), cl = u16(b, p + 32), attr = u32(b, p + 38), lho = u32(b, p + 42);
      if (p + 46 + nl + xl + cl > end) fail("ZIP_CENTRAL_HEADER_OUT_OF_BOUNDS");
      var nameBytes = b.subarray(p + 46, p + 46 + nl), name;
      try { name = decoder.decode(nameBytes); } catch (e) { fail("ZIP_ENTRY_NAME_NOT_UTF8"); }
      p += 46 + nl + xl + cl;
      if (!name || name.charAt(0) === "/" || name.indexOf("\\") >= 0 || name.indexOf("\u0000") >= 0 || name.split("/").indexOf("..") >= 0) fail("ZIP_PATH_TRAVERSAL_REJECTED");
      if (((attr >>> 16) & 0o170000) === 0o120000) fail("ZIP_SYMLINK_REJECTED");
      if (seen[name]) fail("ZIP_DUPLICATE_ENTRY_REJECTED");
      seen[name] = true;
      if (flags & 1) fail("ZIP_ENCRYPTED_ENTRY_REJECTED");
      if (flags & 8) fail("ZIP_ENTRY_FLAGS_OR_METHOD_UNSUPPORTED");
      if (method !== 0 && method !== 8) fail("ZIP_COMPRESSION_METHOD_UNSUPPORTED");
      if (csize === 0xffffffff || usize === 0xffffffff || lho === 0xffffffff) fail("ZIP64_UNSUPPORTED");
      if (usize > MAX_ENTRY_BYTES) fail("ZIP_ENTRY_SIZE_LIMIT_EXCEEDED");
      declared += usize;
      if (declared > MAX_TOTAL_BYTES) fail("ZIP_UNCOMPRESSED_SIZE_LIMIT_EXCEEDED");
      if (lho + 30 > cdOff || u32(b, lho) !== 0x04034b50) fail("ZIP_LOCAL_HEADER_INVALID");
      var lnl = u16(b, lho + 26), lxl = u16(b, lho + 28), start = lho + 30 + lnl + lxl;
      if (!sameBytes(b.subarray(lho + 30, lho + 30 + lnl), nameBytes)) fail("ZIP_LOCAL_NAME_MISMATCH");
      if (u16(b, lho + 6) !== flags || u16(b, lho + 8) !== method || u32(b, lho + 14) !== crc || u32(b, lho + 18) !== csize || u32(b, lho + 22) !== usize) fail("ZIP_LOCAL_HEADER_MISMATCH");
      if (start + csize > cdOff) fail("ZIP_ENTRY_DATA_OUT_OF_BOUNDS");
      out.push({ name: name, method: method, crc: crc, usize: usize, lho: lho, end: start + csize, data: b.subarray(start, start + csize), isDir: name.charAt(name.length - 1) === "/" });
    }
    /* Local records must tile [0, cdOff) exactly; otherwise a hidden record could be what an extractor unpacks. */
    var pos = 0;
    out.slice().sort(function (x, y) { return x.lho - y.lho; }).forEach(function (e) { if (e.lho !== pos) fail("ZIP_LOCAL_RECORDS_NOT_CONTIGUOUS"); pos = e.end; });
    if (pos !== cdOff) fail("ZIP_LOCAL_RECORDS_NOT_CONTIGUOUS");
    return out;
  }

  /* ---------- Streaming inflate with caps enforced while bytes are produced ---------- */
  async function inflateRaw(data, limit, budget) {
    if (typeof root.DecompressionStream !== "function") fail("DEFLATE_RAW_UNAVAILABLE");
    var ds = new root.DecompressionStream("deflate-raw");
    var writer = ds.writable.getWriter(), reader = ds.readable.getReader();
    var pump = (async function () {
      for (var off = 0; off < data.length; off += INFLATE_SLICE) await writer.write(data.slice(off, off + INFLATE_SLICE));
      await writer.close();
    })().catch(function () { return null; });
    var chunks = [], total = 0;
    try {
      for (;;) {
        var r = await reader.read();
        if (r.done) break;
        total += r.value.length;
        if (total > limit) fail("ZIP_ENTRY_INFLATE_LIMIT_EXCEEDED");
        if (budget.used + total > MAX_TOTAL_BYTES) fail("ZIP_TOTAL_INFLATE_LIMIT_EXCEEDED");
        chunks.push(r.value);
      }
    } catch (e) {
      try { await reader.cancel(); } catch (ignored) { /* stream already errored */ }
      if (e && e.code) throw e;
      fail("ZIP_INFLATE_FAILED");
    }
    await pump;
    return concat(chunks, total);
  }

  async function readEntries(zipBytes) {
    var entries = parseCentralDirectory(zipBytes), out = Object.create(null), budget = { used: 0 };
    for (var i = 0; i < entries.length; i++) {
      var ent = entries[i];
      if (ent.isDir) continue;
      var raw;
      if (ent.method === 0) {
        if (ent.data.length !== ent.usize) fail("ZIP_STORED_SIZE_MISMATCH");
        raw = ent.data.slice();
      } else {
        raw = await inflateRaw(ent.data, Math.min(ent.usize, MAX_ENTRY_BYTES), budget);
      }
      if (raw.length !== ent.usize) fail("ZIP_ENTRY_SIZE_MISMATCH");
      if (crc32(raw) !== ent.crc) fail("ZIP_ENTRY_CRC_MISMATCH");
      budget.used += raw.length;
      out[ent.name] = raw;
    }
    return out;
  }

  /* ---------- WORM snapshot: chain_hash links + RFC 6962 Merkle roots ---------- */
  function scanString(s, i) {
    if (s.charAt(i) !== '"') fail("RECORDS_JSON_KEY_INVALID");
    for (var j = i + 1; j < s.length; j++) { var c = s.charAt(j); if (c === "\\") j++; else if (c === '"') return j + 1; }
    fail("RECORDS_JSON_UNTERMINATED_STRING");
  }
  function scanValue(s, i) {
    var c = s.charAt(i);
    if (c === '"') return scanString(s, i);
    if (c === "{" || c === "[") {
      var depth = 0;
      for (var j = i; j < s.length; j++) {
        var d = s.charAt(j);
        if (d === '"') { j = scanString(s, j) - 1; continue; }
        if (d === "{" || d === "[") depth++;
        else if (d === "}" || d === "]") { depth--; if (depth === 0) return j + 1; }
      }
      fail("RECORDS_JSON_UNBALANCED");
    }
    var k = i;
    while (k < s.length && /[-+0-9.eEa-z]/.test(s.charAt(k))) k++;
    return k;
  }
  /* Python orders str keys by code point; JS `<` compares UTF-16 units, which differs above U+FFFF. */
  function cmpCodePoints(a, b) {
    var x = Array.from(a), y = Array.from(b);
    for (var i = 0; i < Math.min(x.length, y.length); i++) { var d = x[i].codePointAt(0) - y[i].codePointAt(0); if (d) return d; }
    return x.length - y.length;
  }
  /* Mirrors binder_verifier._raw_member_values: exact raw value substrings, never re-serialized. */
  function rawMemberValues(rj) {
    if (!/^[\x00-\x7f]*$/.test(rj) || rj.charAt(0) !== "{" || rj.charAt(rj.length - 1) !== "}") fail("RECORDS_JSON_NOT_ASCII_OBJECT");
    var out = [], prevKey = null, i = 1;
    while (rj !== "{}") {
      var keyEnd = scanString(rj, i), key = JSON.parse(rj.slice(i, keyEnd));
      if (rj.charAt(keyEnd) !== ":" || (prevKey !== null && cmpCodePoints(key, prevKey) <= 0)) fail("RECORDS_JSON_KEY_INVALID");
      var vEnd = scanValue(rj, keyEnd + 1), raw = rj.slice(keyEnd + 1, vEnd);
      JSON.parse(raw);
      out.push(utf8(raw));
      prevKey = key;
      if (vEnd === rj.length - 1) break;
      if (rj.charAt(vEnd) !== ",") fail("RECORDS_JSON_SEPARATOR_INVALID");
      i = vEnd + 1;
    }
    return out;
  }
  function prefixed(tag, parts) { var total = 1; parts.forEach(function (p) { total += p.length; }); var o = new Uint8Array(total); o[0] = tag; var q = 1; parts.forEach(function (p) { o.set(p, q); q += p.length; }); return o; }
  async function merkleRoot(leaves) {
    if (!leaves.length) return hex(await sha256(new Uint8Array(0)));
    var level = [];
    for (var i = 0; i < leaves.length; i++) level.push(await sha256(prefixed(0, [leaves[i]])));
    while (level.length > 1) {
      var next = [];
      for (var j = 0; j < level.length; j += 2) next.push(j + 1 < level.length ? await sha256(prefixed(1, [level[j], level[j + 1]])) : level[j]);
      level = next;
    }
    return hex(level[0]);
  }

  async function verifySnapshot(raw) {
    var base = { source: "EMBEDDED_SNAPSHOT", hmac_checked: false, merkle_checked: true, checkpoints: 0, chain_hashes: [] };
    var doc, prev = "0".repeat(64);
    var text;
    try { text = new TextDecoder("utf-8", { fatal: true }).decode(raw); doc = JSON.parse(text); } catch (e) { return Object.assign(base, { status: "BROKEN", reason: "SNAPSHOT_UNPARSEABLE" }); }
    if (!doc || doc.format !== "COMPLIAHEAD-WORM-CHAIN-SNAPSHOT-V1" || !Array.isArray(doc.checkpoints)) return Object.assign(base, { status: "BROKEN", reason: "SNAPSHOT_FORMAT_INVALID" });
    /* JSON.parse turns 1.0 into 1; Python refuses a non-integer seq_no token, so refuse it here too. */
    if (/"seq_no"\s*:\s*-?[0-9]+[.eE]/.test(text)) return Object.assign(base, { status: "BROKEN", reason: "SNAPSHOT_UNPARSEABLE" });
    if ("checkpoint_count" in doc && doc.checkpoint_count !== doc.checkpoints.length) return Object.assign(base, { status: "BROKEN", reason: "SNAPSHOT_UNPARSEABLE" });
    base.checkpoints = doc.checkpoints.length;
    for (var i = 0; i < doc.checkpoints.length; i++) {
      var c = doc.checkpoints[i] || {};
      var fields = [c.event_type, c.prev_chain_hash, c.merkle_root, c.records_json, c.chain_hash];
      if (!Number.isSafeInteger(c.seq_no) || c.seq_no < 1 || (i > 0 && c.seq_no <= doc.checkpoints[i - 1].seq_no) || typeof c.timestamp_ns !== "string" || !/^(0|-?[1-9][0-9]*)$/.test(c.timestamp_ns) || fields.some(function (f) { return typeof f !== "string"; })) {
        return Object.assign(base, { status: "BROKEN", reason: "SNAPSHOT_FIELD_TYPE_AT_INDEX:" + i, chain_hashes: [] });
      }
      if (c.prev_chain_hash !== prev) return Object.assign(base, { status: "BROKEN", reason: "PREV_HASH_MISMATCH_AT_SEQ:" + c.seq_no, chain_hashes: [] });
      var payload = [String(c.seq_no), c.timestamp_ns, c.event_type, c.prev_chain_hash, c.merkle_root, c.records_json].join("|");
      if (hex(await sha256(utf8(payload))) !== c.chain_hash) return Object.assign(base, { status: "BROKEN", reason: "CHAIN_HASH_MISMATCH_AT_SEQ:" + c.seq_no, chain_hashes: [] });
      var mr;
      try { mr = await merkleRoot(rawMemberValues(c.records_json)); } catch (e) { mr = ""; }
      if (mr !== c.merkle_root) return Object.assign(base, { status: "BROKEN", reason: "MERKLE_ROOT_MISMATCH_AT_SEQ:" + c.seq_no, chain_hashes: [] });
      prev = c.chain_hash;
      base.chain_hashes.push(c.chain_hash);
    }
    return Object.assign(base, { status: base.checkpoints ? "INTACT" : "UNKNOWN", reason: base.checkpoints ? "" : "EMPTY_LEDGER" });
  }

  /* ---------- ECDSA P-256 (WebCrypto, or BigInt fallback) ---------- */
  var P = BigInt("0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
  var N = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
  var A = P - BigInt(3);
  var B = BigInt("0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
  var G = [BigInt("0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"), BigInt("0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")];
  var ZERO = BigInt(0), ONE = BigInt(1), TWO = BigInt(2), THREE = BigInt(3);
  function mod(a, m) { var r = a % m; return r < ZERO ? r + m : r; }
  function inv(a, m) {
    var lo = ONE, hi = ZERO, l = mod(a, m), h = m;
    while (l > ONE) { var q = h / l, nm = hi - lo * q, nw = h - l * q; hi = lo; h = l; lo = nm; l = nw; }
    return mod(lo, m);
  }
  function add(p1, p2) {
    if (!p1) return p2;
    if (!p2) return p1;
    var lam;
    if (p1[0] === p2[0]) {
      if (mod(p1[1] + p2[1], P) === ZERO) return null;
      lam = mod((THREE * p1[0] * p1[0] + A) * inv(TWO * p1[1], P), P);
    } else {
      lam = mod((p2[1] - p1[1]) * inv(p2[0] - p1[0], P), P);
    }
    var x3 = mod(lam * lam - p1[0] - p2[0], P);
    return [x3, mod(lam * (p1[0] - x3) - p1[1], P)];
  }
  function shamir(u1, g, u2, q) {
    var gq = add(g, q), acc = null, bits = Math.max(u1.toString(2).length, u2.toString(2).length);
    for (var i = bits - 1; i >= 0; i--) {
      acc = add(acc, acc);
      var b1 = (u1 >> BigInt(i)) & ONE, b2 = (u2 >> BigInt(i)) & ONE;
      if (b1 && b2) acc = add(acc, gq); else if (b1) acc = add(acc, g); else if (b2) acc = add(acc, q);
    }
    return acc;
  }
  function bytesToBig(b) { return b.length ? BigInt("0x" + hex(b)) : ZERO; }
  function verifyP256Pure(qx, qy, msgHash, r, s) {
    var x = bytesToBig(qx), y = bytesToBig(qy), R = bytesToBig(r), S = bytesToBig(s);
    if (x >= P || y >= P || mod(y * y - (x * x * x + A * x + B), P) !== ZERO) return false;
    if (R < ONE || R >= N || S < ONE || S >= N) return false;
    var e = bytesToBig(msgHash), w = inv(S, N);
    var pt = shamir(mod(e * w, N), G, mod(R * w, N), [x, y]);
    return !!pt && mod(pt[0], N) === R;
  }

  function hexToBytes(h) {
    if (typeof h !== "string" || h.length !== 64 || !/^[0-9a-f]+$/.test(h)) fail("P256_COORDINATE_MALFORMED");
    var o = new Uint8Array(32);
    for (var i = 0; i < 32; i++) o[i] = parseInt(h.substr(i * 2, 2), 16);
    return o;
  }
  function b64ToBytes(s) {
    if (typeof s !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) fail("SIGNATURE_BASE64_MALFORMED");
    var bin = root.atob ? root.atob(s) : Buffer.from(s, "base64").toString("binary");
    var o = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i);
    return o;
  }
  /* DER ECDSA-Sig-Value SEQUENCE { r INTEGER, s INTEGER } -> 64-byte IEEE P1363 r || s. */
  function derToP1363(der) {
    if (der.length < 8 || der.length > 72 || der[0] !== 0x30 || der[1] !== der.length - 2) fail("SIGNATURE_DER_INVALID");
    var out = new Uint8Array(64), p = 2;
    for (var k = 0; k < 2; k++) {
      if (der[p] !== 0x02) fail("SIGNATURE_DER_INVALID");
      var n = der[p + 1], v = der.subarray(p + 2, p + 2 + n);
      if (n < 1 || n > 33 || p + 2 + n > der.length || (n > 1 && v[0] === 0 && v[1] < 0x80) || v[0] & 0x80) fail("SIGNATURE_DER_INVALID");
      while (v.length > 32 && v[0] === 0) v = v.subarray(1);
      if (v.length > 32) fail("SIGNATURE_DER_INVALID");
      out.set(v, k * 32 + (32 - v.length));
      p += 2 + n;
    }
    if (p !== der.length) fail("SIGNATURE_DER_INVALID");
    return out;
  }

  /* ---------- Expected-signer pins: a 32-hex key_id, or fim_authority_pub.json {alg: "ES256", qx, qy, key_id?} ---------- */
  var PIN_KEY_ID = "KEY_ID", PIN_AUTHORITY_PUB = "AUTHORITY_PUB";
  /* Same-length strings compared without an early exit. */
  function sameText(a, b) {
    if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
    var d = 0;
    for (var i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return d === 0;
  }
  function onCurve(qx, qy) {
    var x = bytesToBig(qx), y = bytesToBig(qy);
    return x < P && y < P && mod(y * y - (x * x * x + A * x + B), P) === ZERO;
  }
  /* Returns null (no pin), {kind: KEY_ID, key_id} or {kind: AUTHORITY_PUB, alg, qx, qy, key_id}. A full pin needs ES256, 64-hex
   * lowercase coordinates on P-256, and a key_id (when given) equal to SHA-256 over the 64 raw bytes qx || qy, first 32 hex
   * characters; anything else fails closed. Each field is read once, so an accessor cannot change a value after it was checked. */
  function parseAuthorityPin(rawPinOrObj) {
    var raw = rawPinOrObj, obj;
    if (raw === undefined || raw === null) return null;
    if (typeof raw === "string") {
      raw = raw.trim();
      if (!raw) return null;
      if (raw.charAt(0) !== "{") {
        if (!/^[0-9a-fA-F]{32}$/.test(raw)) fail("AUTHORITY_PIN_MALFORMED");
        return { kind: PIN_KEY_ID, key_id: raw.toLowerCase() };
      }
      if (raw.length > 4096) fail("AUTHORITY_PUB_PIN_INVALID");
      try { obj = JSON.parse(raw); } catch (e) { fail("AUTHORITY_PUB_PIN_INVALID"); }
    } else {
      obj = raw;
    }
    if (!isObj(obj)) fail("AUTHORITY_PUB_PIN_INVALID");
    var alg = obj.alg, pinQx = obj.qx, pinQy = obj.qy, pinKeyId = obj.key_id;
    if (alg !== "ES256" || typeof pinQx !== "string" || typeof pinQy !== "string" || !/^[0-9a-f]{64}$/.test(pinQx) || !/^[0-9a-f]{64}$/.test(pinQy)) fail("AUTHORITY_PUB_PIN_INVALID");
    var qx = hexToBytes(pinQx), qy = hexToBytes(pinQy), derived = hex(sha256Pure(concat([qx, qy], 64))).slice(0, 32);
    var hasKeyId = pinKeyId !== undefined && pinKeyId !== null;
    if (!onCurve(qx, qy) || (hasKeyId && !sameText(pinKeyId, derived))) fail("AUTHORITY_PUB_PIN_INVALID");
    return { kind: PIN_AUTHORITY_PUB, alg: "ES256", qx: pinQx, qy: pinQy, key_id: derived };
  }
  /* options.expectedAuthorityPub (object or JSON text) and options.expectedKeyId (32 hex, or pasted JSON) must agree when both are set.
   * Only an absent pin, or an empty key-ID field, means "no pin": an explicit pin that is blank fails closed. */
  function resolveAuthorityPin(opts) {
    var pubOpt = opts.expectedAuthorityPub, idOpt = opts.expectedKeyId;
    var full = pubOpt === undefined || pubOpt === null ? null : parseAuthorityPin(pubOpt) || fail("AUTHORITY_PUB_PIN_INVALID");
    if (typeof idOpt === "string" && idOpt !== "" && !idOpt.trim()) fail("AUTHORITY_PIN_MALFORMED");
    var byId = parseAuthorityPin(idOpt ? idOpt : null);
    if (full && full.kind !== PIN_AUTHORITY_PUB) fail("AUTHORITY_PUB_PIN_INVALID");
    if (full && byId && (byId.key_id !== full.key_id || (byId.kind === PIN_AUTHORITY_PUB && !(sameText(byId.qx, full.qx) && sameText(byId.qy, full.qy))))) fail("AUTHORITY_PUB_PIN_INVALID");
    return full || byId;
  }

  async function verifyManifestSignature(manifestRaw, sigRaw, pin) {
    var out = { present: true, valid: false, key_id: "", ecdsa_engine: "", pin_kind: pin ? pin.kind : "NONE" };
    try {
      var doc = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(sigRaw));
      if (pin) out.signer_matches_pinned_key = false;
      /* A full pin binds the exact coordinates before anything else in the signature document is decoded or any signature math runs. */
      if (pin && pin.kind === PIN_AUTHORITY_PUB) {
        var coordsOk = sameText(doc && doc.qx, pin.qx) & sameText(doc && doc.qy, pin.qy);
        if (!coordsOk) { out.reason = "SIGNER_COORDINATES_NOT_EXPECTED"; return out; }
      }
      var qx = hexToBytes(doc.qx), qy = hexToBytes(doc.qy), sig = derToP1363(b64ToBytes(doc.signature_der_b64));
      var keyId = hex(await sha256(concat([qx, qy], 64))).slice(0, 32);
      var digestHex = hex(await sha256(manifestRaw));
      var msg = utf8(SIG_DOMAIN + "\n" + digestHex);
      out.key_id = keyId;
      var domainOk = !("signed_message_domain" in doc) || doc.signed_message_domain === SIG_DOMAIN;
      if (doc.alg !== "ES256" || doc.key_id !== keyId || doc.manifest_sha256 !== digestHex || !domainOk) { out.reason = "SIGNATURE_METADATA_MISMATCH"; return out; }
      if (pin && pin.key_id !== keyId) { out.reason = "SIGNER_KEY_NOT_EXPECTED"; return out; }
      if (pin) out.signer_matches_pinned_key = true;
      var s = subtle();
      if (s && typeof s.importKey === "function" && typeof s.verify === "function") {
        out.ecdsa_engine = "webcrypto";
        var key = await s.importKey("raw", prefixed(4, [qx, qy]), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
        out.valid = await s.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, msg);
      } else {
        out.ecdsa_engine = "pure-js-bigint";
        out.valid = verifyP256Pure(qx, qy, sha256Pure(msg), sig.subarray(0, 32), sig.subarray(32));
      }
      if (!out.valid) out.reason = "SIGNATURE_DOES_NOT_VERIFY";
    } catch (e) {
      out.valid = false;
      out.reason = (e && e.code) || "SIGNATURE_UNPARSEABLE";
    }
    return out;
  }

  /* ---------- RFC 3161 TimeStampResp: structural check mirroring arena/jcs_and_tsa.py ---------- */
  var OID_SIGNED_DATA = "2a864886f70d010702", OID_TST_INFO = "2a864886f70d0109100104", OID_SHA256 = "608648016503040201", OID_MESSAGE_DIGEST = "2a864886f70d010904";
  function derTlv(b, pos, end) {
    if (pos + 2 > end) fail("DER_TRUNCATED");
    var tag = b[pos], first = b[pos + 1], len = first, p = pos + 2;
    if ((tag & 0x1f) === 0x1f) fail("DER_HIGH_TAG_UNSUPPORTED");
    if (first & 0x80) {
      var n = first & 0x7f;
      if (n === 0 || n > 4 || p + n > end || b[p] === 0) fail("DER_LENGTH_INVALID");
      len = 0;
      for (var k = 0; k < n; k++) len = len * 256 + b[p + k];
      if (len < 128) fail("DER_LENGTH_INVALID");
      p += n;
    }
    if (p + len > end) fail("DER_VALUE_OVERRUNS_PARENT");
    return { tag: tag, vs: p, ve: p + len };
  }
  function derKids(b, node, tag, what) {
    if (node === undefined || node.tag !== tag) fail("DER_UNEXPECTED_TAG:" + what);
    var out = [], pos = node.vs;
    while (pos < node.ve) { if (out.length > 4096) fail("DER_TOO_MANY_CHILDREN"); var t = derTlv(b, pos, node.ve); out.push(t); pos = t.ve; }
    return out;
  }
  function derVal(b, node, tag, what) { if (node === undefined || node.tag !== tag) fail("DER_UNEXPECTED_TAG:" + what); return b.subarray(node.vs, node.ve); }
  /* Minimal two's-complement DER INTEGER of at most 33 octets (a 256-bit positive value plus its sign octet) as a BigInt. */
  function derBigInt(v) {
    if (!v.length || v.length > 33 || (v.length > 1 && ((v[0] === 0 && v[1] < 0x80) || (v[0] === 0xff && v[1] >= 0x80)))) fail("DER_INTEGER_MALFORMED");
    var n = BigInt("0x" + hex(v));
    return v[0] & 0x80 ? n - (ONE << BigInt(8 * v.length)) : n;
  }
  async function verifyTimestampToken(tsr, manifestDigest) {
    var out = { present: true, ok: false, checked_in_browser: true, cms_signature_verified: false, reason: "" };
    try {
      if (tsr.length > 65536) fail("TSR_TOO_LARGE");
      var top = derTlv(tsr, 0, tsr.length);
      if (top.tag !== 0x30 || top.ve !== tsr.length) fail("TSR_NOT_A_SINGLE_SEQUENCE");
      var kids = derKids(tsr, top, 0x30, "TimeStampResp");
      var status = derBigInt(derVal(tsr, derKids(tsr, kids[0], 0x30, "PKIStatusInfo")[0], 0x02, "status"));
      if ((status !== ZERO && status !== ONE) || kids.length < 2) fail("PKI_STATUS_REJECTED_OR_TOKEN_MISSING");
      out.pki_status = Number(status);
      var ci = derKids(tsr, kids[1], 0x30, "ContentInfo");
      var sd = derKids(tsr, derKids(tsr, ci[1], 0xa0, "content[0]")[0], 0x30, "SignedData");
      if (sd.length < 4) fail("CMS_SIGNED_DATA_TRUNCATED"); /* version, digestAlgorithms, encapContentInfo, ..., signerInfos */
      var encap = derKids(tsr, sd[2], 0x30, "encapContentInfo");
      if (hex(derVal(tsr, ci[0], 0x06, "contentType")) !== OID_SIGNED_DATA || hex(derVal(tsr, encap[0], 0x06, "eContentType")) !== OID_TST_INFO) fail("CMS_CONTENT_TYPE_NOT_SIGNED_DATA_TSTINFO");
      var tst = derVal(tsr, derKids(tsr, encap[1], 0xa0, "eContent[0]")[0], 0x04, "eContent");
      var tTop = derTlv(tst, 0, tst.length);
      if (tTop.tag !== 0x30 || tTop.ve !== tst.length) fail("TSTINFO_NOT_A_SINGLE_SEQUENCE");
      var t = derKids(tst, tTop, 0x30, "TSTInfo");
      if (t.length < 5) fail("TSTINFO_TRUNCATED");
      if (t[1].tag !== 0x06) fail("TSTINFO_POLICY_OID_MISSING");
      var version = derBigInt(derVal(tst, t[0], 0x02, "version"));
      var imprint = derKids(tst, t[2], 0x30, "messageImprint");
      var hashOid = hex(derVal(tst, derKids(tst, imprint[0], 0x30, "hashAlgorithm")[0], 0x06, "hashAlgorithm.oid"));
      var hashed = derVal(tst, imprint[1], 0x04, "hashedMessage"), serial = derBigInt(derVal(tst, t[3], 0x02, "serialNumber"));
      var nonceNode = t.slice(5).find(function (n) { return n.tag === 0x02; }), nonce = nonceNode ? derBigInt(derVal(tst, nonceNode, 0x02, "nonce")) : null;
      var genTime = String.fromCharCode.apply(null, Array.from(derVal(tst, t[4], 0x18, "genTime")));
      var infos = derKids(tsr, sd[sd.length - 1], 0x31, "signerInfos");
      if (infos.length !== 1) fail("CMS_EXPECTED_EXACTLY_ONE_SIGNER_INFO");
      var attrs = derKids(tsr, infos[0], 0x30, "signerInfo").find(function (f) { return f.tag === 0xa0; }), md = null;
      (attrs ? derKids(tsr, attrs, 0xa0, "signedAttrs") : []).forEach(function (a) {
        var parts = derKids(tsr, a, 0x30, "attribute");
        if (parts.length === 2 && hex(derVal(tsr, parts[0], 0x06, "attr.oid")) === OID_MESSAGE_DIGEST) {
          var vals = derKids(tsr, parts[1], 0x31, "attr.values");
          if (vals.length === 1) md = derVal(tsr, vals[0], 0x04, "messageDigest");
        }
      });
      if (version !== ONE) fail("TSTINFO_VERSION_NOT_1");
      if (hashOid !== OID_SHA256) fail("TSTINFO_HASH_ALGORITHM_NOT_SHA256");
      if (!sameBytes(hashed, manifestDigest)) fail("TSTINFO_MESSAGE_IMPRINT_MISMATCH");
      if (serial < ZERO) fail("TSTINFO_SERIAL_NEGATIVE");
      if (!/^[0-9]{14}(\.[0-9]{1,9})?Z$/.test(genTime)) fail("TSTINFO_GENTIME_MALFORMED");
      if (!md || !sameBytes(md, await sha256(tst))) fail("CMS_SIGNED_ATTRS_MESSAGE_DIGEST_MISMATCH");
      out.ok = true;
      out.gen_time = genTime;
      out.serial_number = serial.toString(); /* decimal strings: BigInt is not JSON-serializable */
      out.nonce = nonce === null ? null : nonce.toString();
    } catch (e) {
      out.reason = (e && e.code) || "DER_STRUCTURE_INVALID";
    }
    return out;
  }

  /* ---------- Binder verification ---------- */
  function decodeJson(raw) { try { return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw)); } catch (e) { return undefined; } }
  function isObj(x) { return !!x && typeof x === "object" && !Array.isArray(x); }
  /* binder_verifier._has_path: dict-only traversal; null, "", [] and {} count as absent. */
  function sameJson(a, b) {
    if (a === b) return true;
    if (!a || !b || typeof a !== "object" || typeof b !== "object" || Array.isArray(a) !== Array.isArray(b)) return false;
    var keys = Object.keys(a);
    return keys.length === Object.keys(b).length && keys.every(function (key) {
      return Object.prototype.hasOwnProperty.call(b, key) && sameJson(a[key], b[key]);
    });
  }

  var scanFields = ["files_seen", "source_file_count", "text_files_read", "unreadable_count",
                    "oversized_count", "verified_count", "control_count", "media_count", "policy_count"];

  function projectChecksMatch(e) {
    var rows = e.project_checks;
    var remaining = new Set(["credentials", "privacy", "terms", "package", "media", "manifest"]);
    var fixed = {credentials: "review", package: "review", manifest: "unknown"};
    return Array.isArray(rows) && rows.length <= remaining.size && (!rows.length || e.files_seen > 0) &&
      rows.every(function (row) {
        return row && typeof row === "object" && !Array.isArray(row) && Object.keys(row).length === 5 &&
          remaining.delete(row.id) && ["review", "unknown", "observed"].includes(row.state) &&
          (!fixed[row.id] || row.state === fixed[row.id]) &&
          ["title", "evidence", "action"].every(function (key) {
            return typeof row[key] === "string" && row[key].length <= 400 &&
              /[^\s\u001c-\u001f\u0085]/.test(row[key]);
          });
      }) && remaining.has("media") === (e.media_count === 0);
  }

  function scanResult(e, limited) {
    if (e.unreadable_count || e.oversized_count) return "INCOMPLETE";
    if (!e.files_seen) return "EMPTY";
    if (limited) return "SELECTED_FOLDERS";
    if (e.control_count) return "CONTROLS_CHECKED";
    return e.project_checks.length ? "PROJECT_CHECKS" : "INVENTORY_ONLY";
  }

  function outsideMarkets(filename, regions) {
    var region = filename.startsWith("05_") ? "us" : /^(01|04)_/.test(filename) ? "eu" : null;
    return region && Array.isArray(regions) && regions.every(function (r) { return typeof r === "string"; }) &&
      !regions.includes("global") && !regions.includes(region);
  }

  function draftInventoryMatches(m, checks, entries) {
    var rows = m.binder_deliverables, excluded = m.excluded_deliverables, regions = m.regions;
    if (!Array.isArray(regions) || !regions.length || regions.length > 3 || new Set(regions).size !== regions.length ||
        !regions.every(function (r) { return ["us", "eu", "global"].includes(r); }) ||
        !Array.isArray(rows) || !Array.isArray(excluded) || rows.length + excluded.length !== checks.length) return false;
    var expected = new Set(), omitted = new Set(excluded);
    if (omitted.size !== excluded.length) return false;
    checks.forEach(function (c) {
      if (outsideMarkets(c[1], regions)) omitted.delete(c[1]);
      else expected.add(c[1]);
    });
    var status = m.status === "PARTIAL" ? "PARTIAL" : "AUTO_GENERATED";
    return !omitted.size && rows.length === expected.size && rows.every(function (row) {
      if (!isObj(row) || !expected.delete(row.filename)) return false;
      var raw = entries["audit_binder/" + row.filename];
      return raw && row.bytes === raw.length && row.status === status;
    });
  }

  function coverageMatches(m) {
    var scope = m.scan_scope, e = m.scan_evidence, stamp = m.last_organized_iso;
    if (!isObj(scope) || !["workspace_only", "all_files"].includes(scope.mode) ||
        !Array.isArray(m.regions) || !m.regions.length || !m.regions.every(function (r) { return ["us", "eu", "global"].includes(r); }) ||
        !Array.isArray(m.excluded_deliverables) || !m.excluded_deliverables.every(function (f) { return typeof f === "string"; }) ||
        typeof stamp !== "string" || stamp.length !== 20 || stamp.startsWith("0000") || !Number.isFinite(Date.parse(stamp)) ||
        new Date(stamp).toISOString().replace(".000Z", "Z") !== stamp ||
        !Number.isSafeInteger(m.last_organized_epoch) || m.last_organized_epoch < 0 ||
        Date.parse(stamp) / 1000 !== m.last_organized_epoch ||
        !isObj(e) || !scanFields.every(function (k) { return Number.isSafeInteger(e[k]) && e[k] >= 0; })) return false;
    var limited = scope.mode === "workspace_only", n = scope.folder_count, pct = m.completion_percent;
    return Number.isSafeInteger(n) && n >= 0 && n <= 64 && (n > 0) === limited &&
      (!limited || !e.control_count) && m.status === (limited ? "PARTIAL" : "SCAN_COMPLETE") &&
      m.total_count === e.control_count && e.verified_count <= e.control_count && e.source_file_count <= e.files_seen &&
      e.policy_count <= e.text_files_read && e.text_files_read + e.media_count + e.oversized_count <= e.files_seen &&
      projectChecksMatch(e) && e.result === scanResult(e, limited) &&
      (!e.control_count ? pct === null : Number.isFinite(pct) && pct >= 0 && pct <= 100 &&
        Math.abs(pct - e.verified_count * 100 / e.control_count) <= 0.005000001);
  }

  function releaseMatches(gate, e, limited) {
    if (!isObj(gate)) return false;
    var reason = limited ? "LIMITED_SCOPE" : e.result;
    if (limited || reason === "EMPTY" || reason === "INCOMPLETE" || !e.control_count) {
      if (!limited && reason !== "EMPTY" && reason !== "INCOMPLETE") reason = "NO_CONTROL_RESULTS";
      return sameJson(gate, {status: "NOT_EVALUATED", reason: reason, allowed: false, readiness_score_pct: null});
    }
    return gate.status === "CHECKED" && gate.scope === "Local publication checks only" &&
      Number.isFinite(gate.readiness_score_pct) && gate.readiness_score_pct >= 0 && gate.readiness_score_pct <= 100 &&
      Number.isSafeInteger(gate.blocking_count) && gate.blocking_count >= 0 && gate.allowed === (gate.blocking_count === 0);
  }

  var knownMarkers = {
    sdk: ["openai", "anthropic", "google-genai", "google-generativeai", "langchain", "langgraph",
      "elevenlabs", "replicate", "transformers", "vapi"],
    storage: ["pgvector", "milvus", "pinecone", "qdrant", "chromadb"],
    manifest: ["package.json", "pyproject.toml", "requirements.txt", "Cargo.toml", "go.mod"],
    license: ["MIT", "Apache-2.0", "GPL-3.0", "AGPL-3.0", "BSD-3-Clause", "CC-BY-NC"]
  };

  function markerList(values, known) {
    return Array.isArray(values) && values.length <= known.length && new Set(values).size === values.length &&
      values.every(function (value) { return known.includes(value); });
  }

  function draftMatchesScan(doc, m, filename, inventory) {
    if (!isObj(doc) || !coverageMatches(m) || m.excluded_deliverables.includes(filename) ||
        doc.generated_at !== m.last_organized_iso || !sameJson(doc.scan_scope, m.scan_scope) ||
        !sameJson(doc.scan_evidence, m.scan_evidence) || !isObj(doc.observations)) return false;
    var obs = doc.observations, e = m.scan_evidence, oracle = doc.iso_42001_controls_oracle;
    var limited = m.scan_scope.mode === "workspace_only";
    if (doc.reason !== (limited ? "LIMITED_SCOPE" : e.result) || ![doc.subject, doc.next_step].every(function (field) {
      return typeof field === "string" && /[^\s\u001c-\u001f\u0085]/.test(field);
    })) return false;
    if (/^(01|02|04)_/.test(filename)) {
      if (!markerList(obs.sdk_markers, knownMarkers.sdk)) return false;
      var markers = obs.sdk_markers.slice().sort();
      if (inventory.sdk && !sameJson(inventory.sdk, markers)) return false;
      inventory.sdk = markers;
    }
    if (filename.startsWith("01_")) return obs.policy_documents === e.policy_count &&
      Number.isSafeInteger(obs.data_field_pattern_count) && obs.data_field_pattern_count >= 0 && obs.data_field_pattern_count <= 2;
    if (filename.startsWith("02_")) return markerList(obs.manifest_types, knownMarkers.manifest) &&
      markerList(obs.license_markers, knownMarkers.license) &&
      Number.isSafeInteger(obs.other_license_marker_count) && obs.other_license_marker_count >= 0 &&
      Number.isSafeInteger(obs.manifest_count) && obs.manifest_count >= obs.manifest_types.length && obs.manifest_count <= e.files_seen;
    if (filename.startsWith("04_")) return obs.media_files === e.media_count && markerList(obs.storage_markers, knownMarkers.storage);
    if (filename.startsWith("05_")) return obs.source_files === e.source_file_count && obs.mapped_framework_controls === 0 &&
      Number.isSafeInteger(obs.workflow_files) && obs.workflow_files >= 0 && obs.workflow_files <= e.files_seen;
    if (!releaseMatches(doc.publish_gate_readiness, e, limited)) return false;
    return isObj(oracle) && oracle.total_count === e.control_count && oracle.verified_count === e.verified_count &&
      obs.requirements_checked === e.control_count && obs.requirements_verified === e.verified_count &&
      typeof oracle.all_verified === "boolean" && (!oracle.all_verified || (e.control_count > 0 && e.control_count === e.verified_count)) &&
      oracle.completion_percent === m.completion_percent;
  }

  function hasPath(doc, dotted) {
    var node = doc;
    dotted.split(".").forEach(function (part) { node = isObj(node) && Object.prototype.hasOwnProperty.call(node, part) ? node[part] : null; });
    return !(node === null || node === undefined || node === "" || (Array.isArray(node) && !node.length) || (isObj(node) && !Object.keys(node).length));
  }
  function bindingOf(doc) {
    if (!isObj(doc)) return null;
    var b = [doc.worm_anchor_binding, doc.worm_binding].find(isObj) || null;
    if (!b && isObj(doc.gdpr_ropa)) b = doc.gdpr_ropa.worm_anchor_binding;
    return isObj(b) ? b : null;
  }

  async function verifyBinderZip(zipInput, options) {
    var opts = options || {};
    var res = {
      conformity: BANNER_FAIL, conformity_claimed: false, integrity_ok: false, digests_ok: false, chain_binding_ok: false,
      manifest_authenticated: false, sha256_engine: subtle() ? "webcrypto" : "pure-js", verifier: "offline-browser", network_used: false
    };
    try {
      var pin = resolveAuthorityPin(opts); /* a malformed pin fails before the binder is read */
      res.authority_pin = pin ? { kind: pin.kind, key_id: pin.key_id } : { kind: "NONE" };
      var zipBytes = zipInput instanceof Uint8Array ? zipInput : new Uint8Array(zipInput);
      res.zip_sha256 = hex(await sha256(zipBytes));
      var entries = await readEntries(zipBytes);
      if (!entries[MANIFEST]) fail("MANIFEST_MISSING");
      var manifest = decodeJson(entries[MANIFEST]);
      if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) fail("MANIFEST_UNPARSEABLE");
      var listed = Object.create(null);
      [["binder_deliverables", "audit_binder/", 64], ["staged_fixes", "auto_fixes/", 16]].forEach(function (spec) {
        (Array.isArray(manifest[spec[0]]) ? manifest[spec[0]] : []).forEach(function (it) {
          if (!it || typeof it.filename !== "string") return;
          if (listed[spec[1] + it.filename]) fail("DUPLICATE_MANIFEST_FILENAME");
          listed[spec[1] + it.filename] = [String(it.sha256 || ""), spec[2]];
        });
      });
      var files = [];
      var names = Object.keys(listed).sort();
      for (var i = 0; i < names.length; i++) {
        var nm = names[i], rec = listed[nm][0], width = listed[nm][1];
        if (!entries[nm]) { files.push({ path: nm, status: "MISSING", recorded: rec }); continue; }
        var computed = hex(await sha256(entries[nm]));
        files.push({ path: nm, status: rec.length === width && computed.slice(0, width) === rec ? "MATCH" : "MISMATCH", recorded: rec, computed: computed, digest_hex_chars_compared: width });
      }
      var snapRec = String(manifest.worm_snapshot_sha256 || "");
      if (entries[SNAPSHOT] || snapRec) {
        var snapComputed = entries[SNAPSHOT] ? hex(await sha256(entries[SNAPSHOT])) : "";
        var snapOk = !!entries[SNAPSHOT] && /^[0-9a-f]{64}$/.test(snapRec) && snapComputed === snapRec;
        files.push({ path: SNAPSHOT, status: snapOk ? "MATCH" : (entries[SNAPSHOT] ? "MISMATCH" : "MISSING"), recorded: snapRec, computed: snapComputed, digest_hex_chars_compared: 64 });
      }
      var unlisted = Object.keys(entries).filter(function (n) { return !listed[n] && ALLOWLIST.indexOf(n) < 0; }).sort();
      res.files = files;
      res.unlisted_entries = unlisted;
      res.digests_ok = files.length > 0 && files.every(function (f) { return f.status === "MATCH"; }) && unlisted.length === 0;

      var signatureOk = true;
      if (entries[SIGNATURE]) {
        res.manifest_signature = await verifyManifestSignature(entries[MANIFEST], entries[SIGNATURE], pin);
        res.manifest_authenticated = res.manifest_signature.valid;
        signatureOk = res.manifest_signature.valid;
      } else if (pin) {
        res.manifest_signature = { present: false, valid: false, reason: "SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT" };
        signatureOk = false;
      } else {
        res.manifest_signature = { present: false, valid: false, reason: "UNSIGNED" };
      }
      if (entries[TSR]) {
        res.rfc3161_timestamp = await verifyTimestampToken(entries[TSR], await sha256(entries[MANIFEST]));
        signatureOk = signatureOk && res.rfc3161_timestamp.ok;
      } else {
        res.rfc3161_timestamp = { present: false };
      }

      var chain = entries[SNAPSHOT] ? await verifySnapshot(entries[SNAPSHOT]) : { status: "UNKNOWN", reason: "NO_EMBEDDED_SNAPSHOT", checkpoints: 0, chain_hashes: [] };
      var tips = {}, clauses = [], inventory = {};
      var draftFormat = "studio-project-review-v1";
      res.project_review_draft = manifest.report_format === draftFormat;
      var checks = CLAUSE_CHECKS;
      if (res.project_review_draft) {
        var fields = ["iso_42001_controls_oracle", "observations.media_files", "observations.policy_documents",
                      "observations.mapped_framework_controls", "observations.manifest_count"];
        checks = checks.concat([["Software inventory", "02_AI_SBOM_SPDX3.json", []]]).map(function (c, i) {
          var shared = ["subject", "generated_at", "scan_scope.mode", "scan_evidence.result", "next_step", "worm_binding", fields[i]];
          return [c[0], c[1], i === 0 ? shared.concat(c[2]) : shared];
        });
        res.draft_inventory_ok = draftInventoryMatches(manifest, checks, entries);
      }
      checks.forEach(function (c) {
        var fn = c[1], raw = entries["audit_binder/" + fn], row = { framework: c[0], filename: fn, missing_sections: [] };
        if (!raw) {
          var excluded = outsideMarkets(fn, manifest.regions) &&
            Array.isArray(manifest.excluded_deliverables) && manifest.excluded_deliverables.includes(fn);
          row.status = res.project_review_draft && !excluded ? "SECTIONS_MISSING" : "NOT_IN_BINDER";
          clauses.push(row);
          return;
        }
        var doc = decodeJson(raw), b = bindingOf(doc);
        tips[fn] = !!b && typeof b.chain_tip_hash === "string" && chain.chain_hashes.indexOf(b.chain_tip_hash) >= 0;
        if (doc === undefined) { clauses.push(Object.assign(row, { status: "UNPARSEABLE" })); return; }
        row.missing_sections = c[2].filter(function (pth) { return !hasPath(doc, pth); });
        if (res.project_review_draft && !draftMatchesScan(doc, manifest, fn, inventory)) {
          row.missing_sections.push("scan_consistency");
        } else if (res.project_review_draft && (doc.report_format !== draftFormat || doc.status !== "NOT_EVALUATED")) {
          row.missing_sections.push("draft_metadata");
        }
        clauses.push(Object.assign(row, { status: row.missing_sections.length ? "SECTIONS_MISSING" : "SECTIONS_PRESENT" }));
      });
      var tipVals = Object.keys(tips).map(function (k) { return tips[k]; });
      res.clauses = clauses;
      res.clauses_ok = res.draft_inventory_ok !== false && clauses.every(function (c) { return c.status === "SECTIONS_PRESENT" || c.status === "NOT_IN_BINDER"; });
      if (res.project_review_draft && res.digests_ok && res.clauses_ok) {
        res.reported_scan = { scanned_at: manifest.last_organized_iso, scope: manifest.scan_scope.mode,
          folder_count: manifest.scan_scope.folder_count, regions: manifest.regions, result: manifest.scan_evidence.result };
        scanFields.forEach(function (k) { res.reported_scan[k] = manifest.scan_evidence[k]; });
      }
      res.worm_chain = { status: chain.status, reason: chain.reason, checkpoints: chain.checkpoints, hmac_checked: false, merkle_checked: !!chain.merkle_checked, source: chain.source || "" };
      res.binder_tips_found_in_snapshot_chain = tips;
      res.chain_binding_ok = chain.status === "INTACT" && tipVals.length > 0 && tipVals.every(Boolean);
      res.integrity_ok = res.digests_ok && res.chain_binding_ok && signatureOk && res.clauses_ok;
    } catch (e) {
      res.error = (e && e.code) || ("VERIFIER_ERROR:" + String(e && e.name || "Error"));
      res.integrity_ok = false;
    }
    res.conformity = res.integrity_ok ? BANNER_OK : BANNER_FAIL;
    res.verification_status = !res.integrity_ok ? STATUS_FAIL : res.manifest_authenticated ? STATUS_SIGNED : STATUS_UNSIGNED;
    var pinnedPub = res.manifest_authenticated && res.manifest_signature.pin_kind === PIN_AUTHORITY_PUB;
    var pinnedId = res.manifest_authenticated && res.manifest_signature.pin_kind === PIN_KEY_ID;
    res.origin = pinnedPub ? "Manifest signed by the pinned P-256 authority key " + res.manifest_signature.key_id + " (qx, qy equal the pinned fim_authority_pub.json)"
      : pinnedId ? "Manifest signed by the pinned P-256 key " + res.manifest_signature.key_id + " (key ID match)"
      : res.manifest_authenticated ? "Manifest signed by P-256 key " + res.manifest_signature.key_id + " (compare against the expected authority key)" : "Origin NOT authenticated: no valid manifest signature";
    return res;
  }

  /* ---------- Rendering (textContent / createElement only) ---------- */
  function coverageText(report) {
    var e = report.reported_scan;
    if (!e) return "Scan coverage unavailable. Check the report details.";
    var parts = [report.manifest_authenticated ? "Signed manifest" : "Unconfirmed manifest"];
    if (e.scanned_at) parts.push("Saved scan " + e.scanned_at.replace("T", " ").replace("Z", " UTC"));
    if (e.scope === "workspace_only") parts.push("Selected folders (" + e.folder_count + ")");
    if (e.scope === "all_files") parts.push("Whole project");
    if (Array.isArray(e.regions)) parts.push("Markets " + e.regions.map(function (r) {
      return r === "global" ? "Global" : r.toUpperCase();
    }).join(", "));
    if (e.unreadable_count || e.oversized_count) parts.push("Incomplete scan");
    parts.push("Files seen " + e.files_seen, "Text files read " + e.text_files_read, "Source files " + e.source_file_count,
      "Supported media files " + e.media_count, "Policy documents " + e.policy_count, "Read errors " + e.unreadable_count,
      "Over size limit " + e.oversized_count,
      e.control_count ? e.verified_count + " of " + e.control_count + " project requirements verified" : "No controls checked");
    return parts.join(" · ") + (e.files_seen ?
      ". Media checks cover MP4, MOV, PNG, WebP, WAV and MP3. For files over 128 KiB, only the first and last 64 KiB and available sidecars are checked." :
      ". Check the project folder and scan again.");
  }

  function renderReport(res, els) {
    if (els.coverage) els.coverage.textContent = coverageText(res);
    if (els.integrity) {
      var unsigned = !!res.integrity_ok && !res.manifest_authenticated;
      if (!res.integrity_ok) els.integrity.textContent = STATUS_FAIL + ": integrity check did not pass" + (res.error ? ": " + res.error : "");
      else if (unsigned) els.integrity.textContent = STATUS_UNSIGNED + ": digests, WORM chain, Merkle roots and clause sections agree, but no authenticated manifest signature establishes origin";
      else els.integrity.textContent = STATUS_SIGNED + ": digests, WORM chain, Merkle roots, clause sections and the P-256 manifest signature verified";
      if (res.digests_ok && res.worm_chain && res.worm_chain.reason === "EMPTY_LEDGER")
        els.integrity.textContent += ". No ledger checkpoints to verify.";
      if (res.digests_ok && res.worm_chain && res.worm_chain.reason === "NO_EMBEDDED_SNAPSHOT")
        els.integrity.textContent += ". Ledger history is unavailable in this ZIP.";
      if (res.draft_inventory_ok === false)
        els.integrity.textContent += " Report list does not match the saved markets, scope or files. Request a new ZIP.";
      else if (res.clauses && res.clauses.some(function (row) { return row.missing_sections.includes("scan_consistency"); }))
        els.integrity.textContent += " Cannot confirm that the reports describe the same scan. Request a new ZIP.";
      if (res.project_review_draft) els.integrity.textContent += " Project draft. Frameworks have not been assessed.";
      els.integrity.className = !res.integrity_ok ? els.failClass : unsigned ? (els.warnClass || els.failClass) : els.okClass;
    }
    if (els.conformity) els.conformity.textContent = res.conformity;
    if (els.origin) els.origin.textContent = res.origin;
    if (els.list) {
      while (els.list.firstChild) els.list.removeChild(els.list.firstChild);
      (res.files || []).forEach(function (f) {
        var li = root.document.createElement("li");
        li.className = f.status === "MATCH" ? "oav-file oav-file-ok" : "oav-file oav-file-bad";
        li.textContent = f.status + "  " + f.path + (f.computed ? "  sha256:" + f.computed.slice(0, 16) + "…" : "");
        els.list.appendChild(li);
      });
    }
    if (els.output) els.output.textContent = JSON.stringify(res, null, 2);
  }

  function wirePage(doc) {
    var input = doc.getElementById("oav-file");
    var button = doc.getElementById("oav-verify");
    var drop = doc.getElementById("oav-drop");
    var keyEl = doc.getElementById("oav-key-id");
    if (!input || !button) return;
    var els = {
      integrity: doc.getElementById("oav-integrity"), conformity: doc.getElementById("oav-conformity"), origin: doc.getElementById("oav-origin"),
      coverage: doc.getElementById("oav-coverage"),
      list: doc.getElementById("oav-files"), output: doc.getElementById("oav-output"), okClass: "oav-badge oav-badge-ok", failClass: "oav-badge oav-badge-fail",
      warnClass: "oav-badge oav-badge-warn"
    };
    var runSeq = 0;
    function resetBadge(message) {
      if (els.integrity) { els.integrity.textContent = message; els.integrity.className = els.failClass; }
      if (els.conformity) els.conformity.textContent = BANNER_FAIL;
      if (els.origin) els.origin.textContent = "";
      if (els.coverage) els.coverage.textContent = "";
      if (els.list) while (els.list.firstChild) els.list.removeChild(els.list.firstChild);
    }
    /* Each run first clears the previous verdict; only the latest run may render, and any error renders as a failure. */
    async function run(file) {
      var token = ++runSeq;
      resetBadge(file ? "Verifying…" : "No file selected");
      if (!file) { els.output.textContent = "Choose an Evidence Binder ZIP first."; return; }
      els.output.textContent = "Verifying locally. No data leaves this page.";
      var pinText = keyEl ? String(keyEl.value || "").trim() : "", res;
      /* Pasted fim_authority_pub.json JSON pins the full (qx, qy); 32 hex characters pin the key ID only. */
      var pinOpts = pinText.charAt(0) === "{" ? { expectedAuthorityPub: pinText } : { expectedKeyId: pinText.toLowerCase() };
      try {
        var bytes = await file.arrayBuffer();
        if (token !== runSeq) return;
        res = await verifyBinderZip(bytes, pinOpts);
      } catch (e) {
        res = { integrity_ok: false, conformity: BANNER_FAIL, origin: "Origin NOT authenticated", error: "FILE_UNREADABLE:" + String(e && e.name || "Error"), files: [] };
      }
      if (token === runSeq) renderReport(res, els);
    }
    function invalidate(message) {
      ++runSeq;
      resetBadge(message);
      els.output.textContent = "No current result.";
    }
    input.addEventListener("change", function () {
      invalidate(input.files.length ? "ZIP selected. Verify to see results." : "No file selected");
    });
    if (keyEl) keyEl.addEventListener("input", function () {
      invalidate("Expected key changed. Verify again.");
    });
    button.addEventListener("click", function () { run(input.files[0]); });
    if (drop) {
      drop.addEventListener("dragover", function (ev) { ev.preventDefault(); drop.className = "oav-drop oav-drop-active"; });
      drop.addEventListener("dragleave", function () { drop.className = "oav-drop"; });
      drop.addEventListener("drop", function (ev) {
        ev.preventDefault();
        drop.className = "oav-drop";
        var files = ev.dataTransfer && ev.dataTransfer.files;
        input.value = "";
        if (!files || files.length !== 1) return invalidate("Choose one ZIP to verify.");
        // Keep the picker and subsequent Verify clicks on the same file after a drop.
        try {
          var selection = new DataTransfer();
          selection.items.add(files[0]);
          input.files = selection.files;
        } catch (_) {
          return invalidate("Use the file picker to choose a ZIP.");
        }
        if (input.files.length !== 1) return invalidate("Use the file picker to choose a ZIP.");
        run(input.files[0]);
      });
    }
  }

  var api = {
    verifyBinderZip: verifyBinderZip,
    parseAuthorityPin: parseAuthorityPin,
    coverageText: coverageText,
    renderReport: renderReport,
    wirePage: wirePage,
    parseCentralDirectory: parseCentralDirectory,
    readEntries: readEntries,
    sha256Pure: sha256Pure,
    rawMemberValues: rawMemberValues,
    merkleRoot: merkleRoot,
    derToP1363: derToP1363,
    verifyP256Pure: verifyP256Pure,
    verifyTimestampToken: verifyTimestampToken,
    derBigInt: derBigInt,
    STATUS_UNSIGNED: STATUS_UNSIGNED,
    BANNER_OK: BANNER_OK,
    BANNER_FAIL: BANNER_FAIL,
    MAX_TOTAL_BYTES: MAX_TOTAL_BYTES
  };
  root.CompliAheadOfflineVerifier = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (root.document && typeof root.document.getElementById === "function") {
    if (root.document.readyState === "loading") root.document.addEventListener("DOMContentLoaded", function () { wirePage(root.document); });
    else wirePage(root.document);
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
