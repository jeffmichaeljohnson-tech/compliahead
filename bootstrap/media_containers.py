"""Bounded, read-only ID3, ISO media and WebP metadata readers."""
from __future__ import annotations

import struct

from bootstrap.media_metadata import _check, _exif, _MAX_CHUNKS, _MAX_FIELD, _riff_chunks
from bootstrap.media_xmp import MAX_PACKET, xmp_fields

_ID3_FIELDS = {b"TPE1": "credit", b"TCOP": "rights", b"TP1": "credit", b"TCR": "rights"}
_NAMED = {"credit": "credit", "artist": "credit", "copyright": "rights",
          "rights": "rights", "license": "license", "licence": "license"}
_MOV_FIELDS = {b"\xa9ART": "credit", b"\xa9art": "credit", b"\xa9cpy": "rights", b"cprt": "rights"}
_XMP_UUID = bytes.fromhex("be7acfcb97a942e89c71999491e3afac")
_STILL_BRANDS = {b"avif", b"avis", b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"}


def _sync(raw):
    _check(len(raw) == 4 and max(raw) <= 127)
    return sum(byte << shift for byte, shift in zip(raw, (21, 14, 7, 0)))


def _id3_value(tag, raw, version):
    _check(raw and raw[0] <= (3 if version == 4 else 1))
    if raw[0] == 1:
        _check(raw[1:3] in (b"\xff\xfe", b"\xfe\xff"))
    encoding = ("latin-1", "utf-16", "utf-16-be", "utf-8")[raw[0]]
    text = raw[1:].decode(encoding).rstrip("\x00")
    if tag in (b"TXXX", b"TXX"):
        name, sep, value = text.partition("\x00")
        _check(sep)
        field = _NAMED.get(name.casefold())
        if field:
            yield field, value.removeprefix("\ufeff")
    else:
        yield _ID3_FIELDS[tag], text


def _id3(data):
    end = 0
    if data.startswith(b"ID3"):
        _check(len(data) >= 10)
        version = data[3]
        # Leave compressed, encrypted, extended, unsynchronized or footer tags for review.
        _check(version in (2, 3, 4) and data[4:6] == b"\0\0")
        size = _sync(data[6:10])
        pos, end = 10, 10 + size
        _check(end <= len(data) and size <= 16 * 1024 * 1024)
        width, header = (3, 6) if version == 2 else (4, 10)
        packets = 0
        for _ in range(_MAX_CHUNKS):
            if pos == end:
                break
            if data[pos] == 0:
                _check(data.count(b"\x00", pos, end) == end - pos)
                break
            _check(pos + header <= end)
            tag = data[pos:pos + width]
            _check(all(65 <= c <= 90 or 48 <= c <= 57 for c in tag))
            length = data[pos + width:pos + 2 * width]
            size = _sync(length) if version == 4 else int.from_bytes(length, "big")
            if version != 2:
                _check(data[pos + 9] == 0)
            start = pos + header
            pos = start + size
            _check(size and pos <= end)
            if tag in _ID3_FIELDS or tag in (b"TXXX", b"TXX"):
                _check(size <= _MAX_FIELD)
                yield from _id3_value(tag, data[start:pos], version)
            if tag == b"PRIV" and data.startswith(b"XMP\x00", start, pos):
                packets += 1
                _check(packets <= 4 and size <= MAX_PACKET + 4)
                yield from xmp_fields(data[start + 4:pos])
        else:
            raise ValueError("Too many ID3 fields")
    if len(data) >= end + 128 and data[-128:-125] == b"TAG":
        artist = data[-95:-65].rstrip(b"\x00 ")
        if artist:
            yield "credit", artist.decode("latin-1")


def _boxes(data, pos, limit, budget):
    while pos < limit:
        _check(next(budget, None) is not None and pos + 8 <= limit)
        size, tag = struct.unpack_from(">I4s", data, pos)
        start = pos + 8
        if size == 1:
            _check(start + 8 <= limit)
            size, = struct.unpack_from(">Q", data, start)
            start += 8
        elif size == 0:
            size = limit - pos
        pos += size
        _check(start <= pos <= limit)
        yield tag, start, pos


def _movie(data):
    budget = iter(range(_MAX_CHUNKS))
    packets = 0
    pending = [(0, len(data), 0, None)]
    while pending:
        pos, limit, depth, parent = pending.pop()
        _check(depth <= 6)
        for tag, start, end in _boxes(data, pos, limit, budget):
            length = end - start
            if tag == b"ftyp":
                _check(length >= 8 and not length % 4)
            elif tag in (b"moov", b"udta", b"meta", b"ilst"):
                # ISO meta has four full-box bytes. Older QuickTime meta starts with hdlr.
                if tag == b"meta" and not data.startswith(b"hdlr", start + 4, end):
                    _check(length >= 4 and data[start:start + 4] == bytes(4))
                    start += 4
                pending.append((start, end, depth + 1, tag))
            elif tag == b"XMP_" or (tag == b"uuid" and data.startswith(_XMP_UUID, start, end)):
                packets += 1
                if tag == b"uuid":
                    start += 16
                _check(packets <= 4 and end - start <= MAX_PACKET)
                yield from xmp_fields(data[start:end])
            elif tag in _MOV_FIELDS and parent == b"ilst":
                for child, offset, stop in _boxes(data, start, end, budget):
                    if child == b"data":
                        _check(8 < stop - offset <= _MAX_FIELD + 8)
                        encoding, = struct.unpack_from(">I", data, offset)
                        _check(encoding in (1, 2))
                        yield _MOV_FIELDS[tag], data[offset + 8:stop].decode("utf-8" if encoding == 1 else "utf-16-be")
            elif tag in _MOV_FIELDS and parent == b"udta":
                _check(length <= _MAX_FIELD + 6)
                if tag == b"cprt":
                    _check(length >= 7 and data[start:start + 4] == bytes(4))
                    yield "rights", data[start + 6:end].rstrip(b"\x00").decode("utf-8")
                else:
                    _check(length >= 4 and int.from_bytes(data[start:start + 2], "big") == length - 4)
                    yield _MOV_FIELDS[tag], data[start + 4:end].decode("utf-8")


def _webp(data):
    _check(struct.unpack_from("<I", data, 4)[0] + 8 == len(data))
    seen = set()
    for kind, start, end in _riff_chunks(data, 12, len(data), iter(range(_MAX_CHUNKS))):
        if kind in (b"EXIF", b"XMP "):
            _check(kind not in seen and end - start <= MAX_PACKET)
            seen.add(kind)
            if kind == b"XMP ":
                yield from xmp_fields(data[start:end])
            else:
                if data.startswith(b"Exif\x00\x00", start, end):
                    start += 6
                yield from _exif(data[start:end])


def identify(data):
    """Identify by container signatures only. No decoding or trust decisions."""
    if data.startswith(b"ID3") or (data.startswith((b"\xff\xfb", b"\xff\xfa", b"\xff\xf3", b"\xff\xf2"))
                                    and data[-128:-125] == b"TAG"):
        return "mp3", _id3(data)
    if data[4:8] == b"ftyp":
        offset = 16 if data[:4] == b"\x00\x00\x00\x01" else 8
        brand = data[offset:offset + 4]
        if brand in _STILL_BRANDS:
            return "unknown", ()
        return ("mov" if brand == b"qt  " else "mp4"), _movie(data)
    if data[4:8] in (b"moov", b"mdat", b"wide"):
        return "mov", _movie(data)
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "webp", _webp(data)
    prefix = data[:512].removeprefix(b"\xef\xbb\xbf").lstrip()
    if prefix.startswith((b"<x:xmpmeta", b"<rdf:RDF", b"<?xpacket", b"<?xml")):
        return "xmp", xmp_fields(data)
    return "unknown", ()
