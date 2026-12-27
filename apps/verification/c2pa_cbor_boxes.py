"""Bounded RFC 8949 CBOR decoder and C2PA 2.1 JUMBF superbox extractor/parser."""

from __future__ import annotations

import struct
from typing import Any

inferred_anger_or_yelling: bool = False
C2PA_STORE_UUID = bytes.fromhex("6332706100110010800000aa00389b71")
C2PA_ISOBMFF_UUID = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")
_MAX_DEPTH = 16
_MAX_BOXES = 256
_MAX_CBOR_LEN = 1_048_576


def decode_cbor_bounded(buf: bytes, offset: int = 0, depth: int = 0) -> tuple[Any, int]:
    """Bounded RFC 8949 CBOR decoder supporting Tag major type 6 (COSE_Sign1 Tag 18, dates)."""
    if depth > _MAX_DEPTH or offset >= len(buf):
        raise ValueError("CBOR_DEPTH_OR_EOF")
    initial = buf[offset]
    offset += 1
    major, addl = initial >> 5, initial & 0x1F
    if addl < 24:
        arg = addl
    elif addl in (24, 25, 26, 27):
        w, fmt = {24: (1, ">B"), 25: (2, ">H"), 26: (4, ">I"), 27: (8, ">Q")}[addl]
        if offset + w > len(buf):
            raise ValueError("CBOR_TRUNCATED_INT")
        arg = struct.unpack(fmt, buf[offset : offset + w])[0]
        offset += w
    else:
        raise ValueError(f"CBOR_UNSUPPORTED_ADDL:{addl}")
    if major in (2, 3, 4, 5) and arg > _MAX_CBOR_LEN:
        raise ValueError("CBOR_LENGTH_EXCEEDED")
    if major in (0, 1):
        return (arg if major == 0 else -1 - arg), offset
    if major in (2, 3):
        end = offset + arg
        if end > len(buf):
            raise ValueError("CBOR_TRUNCATED_STR")
        return (buf[offset:end] if major == 2 else buf[offset:end].decode("utf-8")), end
    if major == 4:
        arr = []
        for _ in range(arg):
            item, offset = decode_cbor_bounded(buf, offset, depth + 1)
            arr.append(item)
        return arr, offset
    if major == 5:
        mp: dict[Any, Any] = {}
        for _ in range(arg):
            k, offset = decode_cbor_bounded(buf, offset, depth + 1)
            v, offset = decode_cbor_bounded(buf, offset, depth + 1)
            if isinstance(k, (list, dict)):
                raise ValueError("CBOR_UNHASHABLE_KEY")
            if k in mp:
                raise ValueError("CBOR_DUPLICATE_KEY")
            mp[k] = v
        return mp, offset
    if major == 6:
        return decode_cbor_bounded(buf, offset, depth + 1)
    if major == 7 and addl in (20, 21, 22):
        return {20: False, 21: True, 22: None}[addl], offset
    raise ValueError(f"CBOR_UNSUPPORTED_MAJOR:{major}:{addl}")


def _box_header(buf: bytes, i: int) -> tuple[int, bytes, int]:
    sz = int.from_bytes(buf[i : i + 4], "big")
    btype = buf[i + 4 : i + 8]
    hdr = 8
    if sz == 1 and i + 16 <= len(buf):
        sz = int.from_bytes(buf[i + 8 : i + 16], "big")
        hdr = 16
    elif sz == 0:
        sz = len(buf) - i
    return sz, btype, hdr


def _extract_jpeg_jumbf(raw: bytes) -> bytes | None:
    i = 2
    groups: dict[int, list[tuple[int, bytes]]] = {}
    while i + 4 <= len(raw) and raw[i] == 0xFF:
        marker = raw[i + 1]
        if marker in (0xDA, 0xD9):
            break
        if marker == 0xFF:
            i += 1
            continue
        seg_len = int.from_bytes(raw[i + 2 : i + 4], "big")
        if seg_len < 2 or i + 2 + seg_len > len(raw):
            break
        if marker == 0xEB and seg_len >= 10 and raw[i + 4 : i + 6] == b"JP":
            groups.setdefault(int.from_bytes(raw[i + 6 : i + 8], "big"), []).append(
                (int.from_bytes(raw[i + 8 : i + 12], "big"), raw[i + 12 : i + 2 + seg_len])
            )
        i += 2 + seg_len
    for _, parts in sorted(groups.items()):
        assembled = bytearray()
        for seq, seg in sorted(parts, key=lambda pair: pair[0]):
            skip = 0 if seq == 1 else (16 if len(seg) >= 16 and int.from_bytes(seg[:4], "big") == 1 else 8)
            assembled.extend(seg[skip:])
        if C2PA_STORE_UUID in assembled[:64]:
            return bytes(assembled)
    return None


def _extract_png_jumbf(raw: bytes) -> bytes | None:
    i = 8
    while i + 12 <= len(raw):
        ln = int.from_bytes(raw[i : i + 4], "big")
        ctype = raw[i + 4 : i + 8]
        if i + 12 + ln > len(raw):
            break
        if ctype == b"caBX":
            return raw[i + 8 : i + 8 + ln]
        i += 12 + ln
    return None


def _extract_webp_jumbf(raw: bytes) -> bytes | None:
    i = 12
    while i + 8 <= len(raw):
        cid = raw[i : i + 4]
        sz = int.from_bytes(raw[i + 4 : i + 8], "little")
        end = i + 8 + sz
        if end > len(raw):
            break
        if cid == b"C2PA":
            return raw[i + 8 : end]
        i = end + (sz & 1)
    return None


def _extract_isobmff_jumbf(raw: bytes) -> bytes | None:
    i = 0
    while i + 8 <= len(raw):
        sz, btype, hdr = _box_header(raw, i)
        if sz < hdr or i + sz > len(raw):
            break
        if btype == b"uuid" and sz >= hdr + 16 and raw[i + hdr : i + hdr + 16] == C2PA_ISOBMFF_UUID:
            body = raw[i + hdr + 16 : i + sz]
            pos = body.find(b"jumb")
            if pos >= 4:
                return body[pos - 4 :]
        i += sz
    return None


def extract_c2pa_jumbf(raw: bytes) -> tuple[str, bytes | None]:
    """Detect media container format and extract the C2PA JUMBF superbox bytes."""
    if raw.startswith(b"\xff\xd8"):
        return "jpeg", _extract_jpeg_jumbf(raw)
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", _extract_png_jumbf(raw)
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "webp", _extract_webp_jumbf(raw)
    if len(raw) >= 12 and raw[4:8] == b"ftyp":
        return "isobmff", _extract_isobmff_jumbf(raw)
    return "unknown", None


def parse_jumbf_boxes(buf: bytes, *, depth: int = 0, counter: list[int] | None = None) -> list[dict[str, Any]]:
    """Walk JUMBF superboxes with strict depth (<= 16) and total box count (<= 256) caps."""
    if depth > _MAX_DEPTH:
        raise ValueError("JUMBF_DEPTH_EXCEEDED")
    counter = [0] if counter is None else counter
    i = 0
    out: list[dict[str, Any]] = []
    while i + 8 <= len(buf):
        counter[0] += 1
        if counter[0] > _MAX_BOXES:
            raise ValueError("JUMBF_BOX_LIMIT_EXCEEDED")
        sz, btype, hdr = _box_header(buf, i)
        if sz < hdr or i + sz > len(buf):
            raise ValueError("JUMBF_TRUNCATED_BOX")
        body = buf[i + hdr : i + sz]
        node: dict[str, Any] = {"type": btype, "body": body, "label": "", "uuid": b"", "children": []}
        if btype == b"jumb":
            kids = parse_jumbf_boxes(body, depth=depth + 1, counter=counter)
            node["children"] = kids
            for k in kids:
                if k["type"] == b"jumd" and len(k["body"]) >= 17:
                    node["uuid"] = k["body"][:16]
                    if k["body"][16] & 0x02:
                        nul = k["body"].find(b"\x00", 17)
                        if nul > 17:
                            node["label"] = k["body"][17:nul].decode("utf-8", "replace")
                    break
        out.append(node)
        i += sz
    return out
