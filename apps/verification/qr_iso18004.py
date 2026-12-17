"""
Nomos-42 ISO/IEC 18004 Scannable QR Code Matrix & Vector SVG Renderer.

Implements pure-stdlib GF(256) (0x11D) Reed-Solomon QR Code Matrix & SVG Renderer
(Versions 1..9, ECC-L, byte mode, fixed mask 0) with zero external network dependencies. V6..V9 split data into
2 Reed-Solomon blocks that are interleaved codeword by codeword; V7+ add the 18-bit BCH (0x1F25) version info.
"""

from __future__ import annotations

inferred_anger_or_yelling: bool = False

# ISO/IEC 18004 Version 1..9 (ECC Level L) parameters: (size, total_data_codewords, ec_codewords_per_block, alignment_centers)
QR_VERSION_TABLE: dict[int, tuple[int, int, int, tuple[int, ...]]] = {
    1: (21, 19, 7, ()),
    2: (25, 34, 10, (6, 18)),
    3: (29, 55, 15, (6, 22)),
    4: (33, 80, 20, (6, 26)),
    5: (37, 108, 26, (6, 30)),
    6: (41, 136, 18, (6, 34)),  # V6-L uses 2 blocks of (68 data, 18 ec)
    7: (45, 156, 20, (6, 22, 38)),  # 2 blocks of (78, 20)
    8: (49, 194, 24, (6, 24, 42)),  # 2 blocks of (97, 24)
    9: (53, 232, 30, (6, 26, 46)),  # 2 blocks of (116, 30)
}
QR_BLOCK_COUNT: dict[int, int] = {1: 1, 2: 1, 3: 1, 4: 1, 5: 1, 6: 2, 7: 2, 8: 2, 9: 2}
QR_MAX_PAYLOAD_BYTES = QR_VERSION_TABLE[max(QR_VERSION_TABLE)][1] - 2

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        nxt = [0] * (len(poly) + 1)
        factor = _GF_EXP[i]
        for j, coeff in enumerate(poly):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, factor)
        poly = nxt
    return poly


def rs_encode_codewords(data: list[int], ec_count: int) -> list[int]:
    """Compute ISO 18004 GF(256) Reed-Solomon error-correction codewords."""
    gen = _rs_generator_poly(ec_count)
    rem = [0] * ec_count
    for byte in data:
        lead = byte ^ rem[0]
        rem = rem[1:] + [0]
        if lead != 0:
            for j in range(ec_count):
                rem[j] ^= _gf_mul(gen[j + 1], lead)
    return rem


def _bch_format_bits(ec_indicator: int, mask_pattern: int) -> int:
    data = ((ec_indicator & 0x03) << 3) | (mask_pattern & 0x07)
    rem = data << 10
    for i in range(4, -1, -1):
        if rem & (1 << (i + 10)):
            rem ^= 0x537 << i
    return ((data << 10) | rem) ^ 0x5412


def _bch_version_bits(version: int) -> int:
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    return (version << 12) | rem


def encode_iso18004_qr_matrix(payload: str) -> list[list[int]]:
    """Encode UTF-8 string into an authentic ISO/IEC 18004 QR Code bit matrix (1=dark, 0=light)."""
    raw = payload.encode("utf-8")
    version = 0
    for v, (_, total_dcw, _, _) in sorted(QR_VERSION_TABLE.items()):
        if len(raw) + 2 <= total_dcw:
            version = v
            break
    if version == 0:
        raise ValueError(f"QR payload too long ({len(raw)} bytes > {QR_MAX_PAYLOAD_BYTES} bytes for V9-L)")

    size, total_dcw, ec_per_blk, align_pos = QR_VERSION_TABLE[version]
    bits: list[int] = [0, 1, 0, 0]  # Byte mode indicator 0100
    for shift in range(7, -1, -1):
        bits.append((len(raw) >> shift) & 1)
    for b in raw:
        for shift in range(7, -1, -1):
            bits.append((b >> shift) & 1)
    for _ in range(min(4, total_dcw * 8 - len(bits))):
        bits.append(0)
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw = [int("".join(str(b) for b in bits[i : i + 8]), 2) for i in range(0, len(bits), 8)]
    pad_seq = (0xEC, 0x11)
    p_idx = 0
    while len(data_cw) < total_dcw:
        data_cw.append(pad_seq[p_idx % 2])
        p_idx += 1

    # V1..V9 ECC-L blocks are all equal length, so interleaving is a plain column-wise zip.
    blk_len = total_dcw // QR_BLOCK_COUNT[version]
    blocks = [data_cw[i : i + blk_len] for i in range(0, total_dcw, blk_len)]
    ecs = [rs_encode_codewords(b, ec_per_blk) for b in blocks]
    final_cw = [x for col in zip(*blocks) for x in col] + [x for col in zip(*ecs) for x in col]

    matrix: list[list[int | None]] = [[None] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    def _set_mod(r: int, c: int, val: int, rsv: bool = True) -> None:
        if 0 <= r < size and 0 <= c < size:
            matrix[r][c] = val
            if rsv:
                reserved[r][c] = True

    def _place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                if 0 <= top + dr < size and 0 <= left + dc < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6 and (dr in (0, 6) or dc in (0, 6))
                    in_inner = 2 <= dr <= 4 and 2 <= dc <= 4
                    _set_mod(top + dr, left + dc, 1 if (in_outer or in_inner) else 0, True)

    _place_finder(0, 0)
    _place_finder(0, size - 7)
    _place_finder(size - 7, 0)

    for i in range(8, size - 8):
        _set_mod(6, i, 1 if i % 2 == 0 else 0, True)
        _set_mod(i, 6, 1 if i % 2 == 0 else 0, True)

    if align_pos:
        for ar in align_pos:
            for ac in align_pos:
                if (ar == 6 and ac == 6) or (ar == 6 and ac == size - 7) or (ar == size - 7 and ac == 6):
                    continue
                for dr in range(-2, 3):
                    for dc in range(-2, 3):
                        dark = max(abs(dr), abs(dc)) in (0, 2)
                        _set_mod(ar + dr, ac + dc, 1 if dark else 0, True)

    for i in range(9):
        if not reserved[8][i]:
            _set_mod(8, i, 0, True)
        if not reserved[i][8]:
            _set_mod(i, 8, 0, True)
    for i in range(8):
        _set_mod(8, size - 1 - i, 0, True)
        _set_mod(size - 1 - i, 8, 0, True)
    _set_mod(size - 8, 8, 1, True)
    if version >= 7:
        ver_bits = _bch_version_bits(version)
        for i in range(18):
            bit = (ver_bits >> i) & 1
            _set_mod(i // 3, size - 11 + i % 3, bit, True)
            _set_mod(size - 11 + i % 3, i // 3, bit, True)

    stream_bits = [(cw >> s) & 1 for cw in final_cw for s in range(7, -1, -1)]
    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        row_iter = range(size - 1, -1, -1) if upward else range(size)
        for row in row_iter:
            for dc in (0, -1):
                c = col + dc
                if not reserved[row][c]:
                    b_val = stream_bits[bit_idx] if bit_idx < len(stream_bits) else 0
                    bit_idx += 1
                    if (row + c) % 2 == 0:
                        b_val ^= 1
                    matrix[row][c] = b_val
        upward = not upward
        col -= 2

    fmt_bits = _bch_format_bits(0b01, 0)
    fmt_coords_a = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    fmt_coords_b = [(size - 1 - i, 8) for i in range(7)] + [(8, size - 8 + i) for i in range(8)]
    for idx in range(15):
        bit = (fmt_bits >> (14 - idx)) & 1
        r1, c1 = fmt_coords_a[idx]
        r2, c2 = fmt_coords_b[idx]
        matrix[r1][c1] = bit
        matrix[r2][c2] = bit

    return [[int(cell or 0) for cell in row] for row in matrix]


def render_qr_svg(payload: str, module_px: int = 6, quiet_zone: int = 4) -> str:
    """Render scannable ISO/IEC 18004 QR Code as crisp vector <svg> (zero external URLs)."""
    mat = encode_iso18004_qr_matrix(payload)
    n = len(mat)
    total = (n + 2 * quiet_zone) * module_px
    rects: list[str] = [f'<rect width="{total}" height="{total}" fill="#ffffff"/>']
    for r, row in enumerate(mat):
        for c, cell in enumerate(row):
            if cell:
                x = (c + quiet_zone) * module_px
                y = (r + quiet_zone) * module_px
                rects.append(f'<rect x="{x}" y="{y}" width="{module_px}" height="{module_px}" fill="#0f172a"/>')
    return f'<svg viewBox="0 0 {total} {total}" width="{total}" height="{total}" role="img" aria-label="Nomos-42 Verification QR">{"".join(rects)}</svg>'
