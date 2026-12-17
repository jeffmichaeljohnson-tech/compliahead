"""
Nomos-42 Deterministic RFC 8949 CBOR Codec & Base64URL Encoders.

Implements pure Python 3 standard library CBOR canonical encoding and parsing
with strict safety caps, depth recursion bounds, and rejection of trailing garbage.
"""

from __future__ import annotations

import base64
import struct
from typing import Any

inferred_anger_or_yelling: bool = False


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(val: str, max_bytes: int = 65536) -> bytes:
    cleaned = val.strip()
    if len(cleaned) > max_bytes * 2:
        raise ValueError(f"Base64url input exceeds max_bytes ({max_bytes})")
    pad = "=" * ((4 - (len(cleaned) % 4)) % 4)
    out = base64.urlsafe_b64decode(cleaned + pad)
    if len(out) > max_bytes:
        raise ValueError(f"Decoded base64url exceeds max_bytes ({max_bytes})")
    return out


def _cbor_head(major: int, length: int) -> bytes:
    prefix = major << 5
    if length < 24:
        return bytes([prefix | length])
    if length < 256:
        return struct.pack(">BB", prefix | 24, length)
    if length < 65536:
        return struct.pack(">BH", prefix | 25, length)
    if length < 4294967296:
        return struct.pack(">BI", prefix | 26, length)
    return struct.pack(">BQ", prefix | 27, length)


def encode_cbor(value: Any) -> bytes:
    """Deterministic RFC 8949 CBOR encoder supporting int, bytes, str, list, dict, bool, None."""
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        b = bytes(value)
        return _cbor_head(2, len(b)) + b
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _cbor_head(4, len(value)) + b"".join(encode_cbor(item) for item in value)
    if isinstance(value, dict):
        encoded_pairs = [(encode_cbor(k), encode_cbor(v)) for k, v in value.items()]
        encoded_pairs.sort(key=lambda pair: (len(pair[0]), pair[0]))
        return _cbor_head(5, len(encoded_pairs)) + b"".join(k + v for k, v in encoded_pairs)
    raise TypeError(f"Unsupported CBOR type: {type(value).__name__}")


def _decode_cbor_item(buf: bytes, offset: int, depth: int = 0) -> tuple[Any, int]:
    if depth > 16:
        raise ValueError("CBOR nesting depth exceeded")
    if offset >= len(buf):
        raise ValueError("Unexpected end of CBOR buffer")
    initial = buf[offset]
    offset += 1
    major = initial >> 5
    addl = initial & 0x1F

    if addl < 24:
        arg = addl
    elif addl in (24, 25, 26, 27):
        width, fmt = {24: (1, ">B"), 25: (2, ">H"), 26: (4, ">I"), 27: (8, ">Q")}[addl]
        if offset + width > len(buf):
            raise ValueError("Truncated CBOR integer header")
        arg = struct.unpack(fmt, buf[offset : offset + width])[0]
        offset += width
    else:
        raise ValueError(f"Unsupported CBOR additional info: {addl}")

    if major in (2, 3, 4, 5) and arg > 1_048_576:
        raise ValueError(f"CBOR collection/string length exceeds safety cap: {arg}")

    if major == 0:
        return arg, offset
    if major == 1:
        return -1 - arg, offset
    if major == 2:
        end = offset + arg
        if end > len(buf):
            raise ValueError("Truncated CBOR byte string")
        return buf[offset:end], end
    if major == 3:
        end = offset + arg
        if end > len(buf):
            raise ValueError("Truncated CBOR text string")
        return buf[offset:end].decode("utf-8"), end
    if major == 4:
        arr: list[Any] = []
        for _ in range(arg):
            item, offset = _decode_cbor_item(buf, offset, depth + 1)
            arr.append(item)
        return arr, offset
    if major == 5:
        mp: dict[Any, Any] = {}
        seen_typed_keys: set[tuple[type, Any]] = set()
        for _ in range(arg):
            k, offset = _decode_cbor_item(buf, offset, depth + 1)
            if isinstance(k, (list, dict)):
                raise ValueError("CBOR_UNHASHABLE_MAP_KEY")
            typed_k = (type(k), k)
            if typed_k in seen_typed_keys or k in mp:
                raise ValueError("CBOR_DUPLICATE_MAP_KEY")
            seen_typed_keys.add(typed_k)
            v, offset = _decode_cbor_item(buf, offset, depth + 1)
            mp[k] = v
        return mp, offset
    if major == 7:
        if addl == 20:
            return False, offset
        if addl == 21:
            return True, offset
        if addl == 22:
            return None, offset
    raise ValueError(f"Unsupported CBOR major={major} addl={addl}")


def decode_cbor(buf: bytes) -> Any:
    """Decode a single RFC 8949 CBOR object and reject trailing garbage."""
    val, end = _decode_cbor_item(buf, 0)
    if end != len(buf):
        raise ValueError(f"Trailing bytes in CBOR payload ({len(buf) - end} extra bytes)")
    return val
