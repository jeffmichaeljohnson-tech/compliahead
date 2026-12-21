"""Local text hints only. No media decoding, document loading or permission decisions."""
from __future__ import annotations

import re
import struct
import unicodedata
import zlib

from shields.redaction_primitives import TOKEN_CANDIDATE_RE, is_high_entropy_secret, scrub_pii_string

_PNG = b"\x89PNG\r\n\x1a\n"
_PNG_KEYS = {
    b"author": "credit", b"artist": "credit", b"credit": "credit", b"attribution": "credit",
    b"copyright": "rights", b"rights": "rights", b"license": "license", b"licence": "license",
}
_WAVE_KEYS = {b"IART": "credit", b"ICOP": "rights"}
_EXIF_KEYS = {0x013B: "credit", 0x8298: "rights"}
_MAX_CHUNKS = 1024
_MAX_FIELD = 2048
_REVIEW_TEXT = re.compile(
    r"[<>\\]|://[^\s/]*@|://\S*[?#]|(?:javascript|data|file|vbscript):"
    r"|\bbearer\s+|ya29\.|ghp_\w{16}|\b(?:api[_ -]?key|password|passwd|secret|(?:access[_ -]?)?token)\s*[:=]",
    re.IGNORECASE,
)


def _check(condition):
    if not condition:
        raise ValueError("Review the source metadata")


def _plain(text):
    _check(len(text) <= 500 and text.isprintable() and text.strip())
    normalized = unicodedata.normalize("NFKC", text)
    _check(not _REVIEW_TEXT.search(normalized) and not scrub_pii_string(normalized)[1])
    _check(not any(is_high_entropy_secret(part) for part in TOKEN_CANDIDATE_RE.findall(normalized)))
    return text


def _png_value(kind, raw, limit=_MAX_FIELD):
    compressed = kind == b"zTXt"
    if kind == b"iTXt":
        _check(raw[:2] in (b"\x00\x00", b"\x01\x00"))
        compressed = raw[0] == 1
        _, _, raw = raw[2:].split(b"\x00", 2)
    elif compressed:
        _check(raw.startswith(b"\x00"))
        raw = raw[1:]
    if compressed:
        reader = zlib.decompressobj()
        raw = reader.decompress(raw, limit + 1)
        _check(reader.eof and not reader.unused_data)
    _check(len(raw) <= limit)
    return raw


def _png(data):
    from bootstrap.media_xmp import MAX_PACKET, xmp_fields
    packets = 0
    pos = len(_PNG)
    for _ in range(_MAX_CHUNKS):
        size, kind = struct.unpack_from(">I4s", data, pos)
        start = pos + 8
        end = start + size
        _check(end + 4 <= len(data))
        if kind == b"IEND":
            _check(size == 0 and end + 4 == len(data))
            return
        if kind in (b"tEXt", b"iTXt", b"zTXt"):
            sep = data.find(b"\x00", start, min(start + 80, end))
            _check(sep > start)
            field = _PNG_KEYS.get(data[start:sep].lower())
            packet = kind == b"iTXt" and data[start:sep] == b"XML:com.adobe.xmp"
            if field or packet:
                limit = MAX_PACKET if packet else _MAX_FIELD
                _check(size <= limit + 512)
                _check(zlib.crc32(data[pos + 4:end]) == struct.unpack_from(">I", data, end)[0])
                value = _png_value(kind, data[sep + 1:end], limit)
                if packet:
                    packets += 1
                    _check(packets <= 4)
                    yield from xmp_fields(value)
                else:
                    yield field, value.decode("utf-8" if kind == b"iTXt" else "latin-1")
        pos = end + 4
    raise ValueError("Too many PNG chunks")


def _riff_chunks(data, pos, limit, budget):
    while pos < limit:
        _check(next(budget, None) is not None)
        _check(pos + 8 <= limit)
        kind, size = struct.unpack_from("<4sI", data, pos)
        start = pos + 8
        end = start + size
        pos = end + size % 2
        _check(pos <= limit)
        yield kind, start, end


def _wave(data):
    from bootstrap.media_xmp import MAX_PACKET, xmp_fields
    packets = 0
    _check(struct.unpack_from("<I", data, 4)[0] + 8 == len(data))
    budget = iter(range(1, _MAX_CHUNKS + 1))
    for kind, start, end in _riff_chunks(data, 12, len(data), budget):
        if kind == b"_PMX":
            packets += 1
            _check(packets <= 4 and end - start <= MAX_PACKET)
            yield from xmp_fields(data[start:end])
        if kind != b"LIST" or end - start < 4 or data[start:start + 4] != b"INFO":
            continue
        for key, offset, stop in _riff_chunks(data, start + 4, end, budget):
            if key in _WAVE_KEYS:
                _check(stop - offset <= _MAX_FIELD)
                yield _WAVE_KEYS[key], data[offset:stop].rstrip(b"\x00").decode("utf-8")


def _exif(tiff):
    # Read only IFD0. Do not follow nested directories, thumbnails or location tags.
    _check(tiff[:2] in (b"II", b"MM"))
    order = "<" if tiff[:2] == b"II" else ">"
    magic, offset = struct.unpack_from(order + "HI", tiff, 2)
    _check(magic == 42 and offset >= 8)
    count, = struct.unpack_from(order + "H", tiff, offset)
    end = offset + 2 + 12 * count
    _check(count <= 256 and end + 4 <= len(tiff))
    for pos in range(offset + 2, end, 12):
        tag, code, size = struct.unpack_from(order + "HHI", tiff, pos)
        if tag not in _EXIF_KEYS:
            continue
        _check(code == 2 and 1 <= size <= _MAX_FIELD)
        start = pos + 8
        if size > 4:
            start, = struct.unpack_from(order + "I", tiff, start)
            _check(start >= end + 4 and start + size <= len(tiff))
        yield _EXIF_KEYS[tag], tiff[start:start + size].rstrip(b"\x00").decode("ascii")


def _jpeg(data):
    from bootstrap.media_xmp import xmp_fields
    prefix = b"http://ns.adobe.com/xap/1.0/\x00"
    packets = 0
    pos = 2
    for _ in range(_MAX_CHUNKS):
        _check(pos + 2 <= len(data) and data[pos] == 0xFF)
        marker = data[pos + 1]
        if marker == 0xFF:
            pos += 1
            continue
        if marker == 0xD9:
            return
        _check(marker != 0 and marker != 0xD8)
        size, = struct.unpack_from(">H", data, pos + 2)
        start = pos + 4
        pos += 2 + size
        _check(size >= 2 and pos <= len(data))
        if marker == 0xDA:  # Stop at the first image scan.
            return
        if marker == 0xE1 and data.startswith(b"Exif\x00\x00", start, pos):
            yield from _exif(data[start + 6:pos])
        if marker == 0xE1 and data.startswith(prefix, start, pos):
            packets += 1
            _check(packets <= 4)
            yield from xmp_fields(data[start + len(prefix):pos])
        if marker == 0xE1 and data.startswith(b"http://ns.adobe.com/xmp/extension/", start, pos):
            raise ValueError("Extended XMP requires review")
    raise ValueError("Too many JPEG markers")


def _collect(kind, records):
    result = dict(format=kind, status="none", credit="", rights="", license="")
    fields = {}
    try:
        for index, (name, value) in enumerate(records):
            _check(index < 16)
            _check(fields.setdefault(name, _plain(value)) == value)
    except (ValueError, struct.error, zlib.error):
        result["status"] = "review"
    else:
        if fields:
            result.update(fields, status="hints")
    return result


def merge_xmp(metadata: dict[str, str], sidecar: bytes) -> dict[str, str]:
    """Reconcile independent hints without changing the input or granting rights."""
    from bootstrap.media_xmp import xmp_fields
    if type(sidecar) is not bytes:
        raise TypeError("Expected immutable metadata bytes")

    def fields():
        _check(metadata["status"] in ("none", "hints"))
        for key in ("credit", "rights", "license"):
            if metadata[key]:
                yield key, metadata[key]
        yield from xmp_fields(sidecar)

    return _collect(metadata["format"], fields())


def extract_metadata(data: bytes) -> dict[str, str]:
    """Inspect supported fields in a complete byte string, never a path or URL."""
    if type(data) is not bytes:
        raise TypeError("Expected immutable media bytes")
    if data.startswith(_PNG):
        return _collect("png", _png(data))
    if data.startswith(b"RIFF") and data[8:12] == b"WAVE":
        return _collect("wav", _wave(data))
    if data.startswith(b"\xff\xd8"):
        return _collect("jpeg", _jpeg(data))
    from bootstrap.media_containers import identify
    kind, records = identify(data)
    return _collect(kind, records)
