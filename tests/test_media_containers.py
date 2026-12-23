"""Synthetic media container metadata, including bounded malformed inputs."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.media_metadata import extract_metadata
from tests.test_media_metadata import jpeg, riff
from tests.test_media_xmp import packet


def sync(n):
    return bytes((n >> shift) & 127 for shift in (21, 14, 7, 0))


def id3(*frames, version=4, flags=0):
    data = b""
    for key, value in frames:
        size = sync(len(value)) if version == 4 else len(value).to_bytes(3 if version == 2 else 4, "big")
        data += key + size + (b"" if version == 2 else bytes(2)) + value
    return b"ID3" + bytes((version, 0, flags)) + sync(len(data)) + data


def box(name, contents, extended=False):
    if extended:
        return struct.pack(">I4sQ", 1, name, len(contents) + 16) + contents
    return struct.pack(">I4s", len(contents) + 8, name) + contents


def movie(contents, brand=b"mp42"):
    return box(b"ftyp", brand + bytes(4)) + box(b"moov", box(b"udta", contents), True)


def item(key, value, encoding=1):
    return box(key, box(b"data", struct.pack(">II", encoding, 0) + value))


def webp(*chunks):
    return riff(b"RIFF", b"WEBP" + b"".join(chunks))


class ContainerTests(unittest.TestCase):
    def check_review(self, data, kind):
        self.assertEqual(extract_metadata(data),
                         dict(format=kind, status="review", credit="", rights="", license=""))

    def test_id3_tags(self):
        for version in (2, 3, 4):
            tag = id3((b"TP1" if version == 2 else b"TPE1", b"\x00Artist"),
                      (b"TCR" if version == 2 else b"TCOP", b"\x01" + "Rights".encode("utf-16")),
                      (b"TXX" if version == 2 else b"TXXX", b"\x00LICENSE\x00Sample"),
                      (b"PIC" if version == 2 else b"APIC", bytes(208)), version=version)
            self.assertEqual(extract_metadata(tag), dict(format="mp3", credit="Artist", rights="Rights",
                                                         license="Sample", status="hints"))
        legacy = b"\xff\xfb" + b"TAG" + bytes(30) + b"Voice" + bytes(90)
        self.assertEqual(extract_metadata(legacy)["credit"], "Voice")

    def test_id3_conflicts_and_invalid_lengths(self):
        first = b"TPE1", b"\x03Sample"
        for data in (id3(first, (b"TPE1", b"\x03Other")), id3(first)[:-1], id3(first, flags=128),
                     id3(first, (b"TCOP", b"\x01x")), b"ID3\x04\x00\x00\xff\x00\x00\x01",
                     id3(first, (b"TCOP", b"\x00" + bytes(2048))), id3((b"TXXX", b"\x00one")),
                     id3((b"TPE1", b"\x00x\x00y")), id3((b"TPE1", b"\x00test"), version=1)):
            self.check_review(data, "mp3")

    def test_mp4_and_quicktime_layouts(self):
        fields = item(b"\xa9ART", b"Artist") + item(b"\xa9cpy", "Rights".encode("utf-16-be"), 2)
        meta = box(b"meta", bytes(4) + box(b"ilst", fields))
        self.assertEqual(extract_metadata(movie(meta)), dict(format="mp4", status="hints", credit="Artist",
                                                             rights="Rights", license=""))
        quick = movie(box(b"\xa9ART", b"\x00\x06\x00\x00Artist") + box(b"cprt", bytes(6) + b"Rights\0"), b"qt  ")
        self.assertEqual(extract_metadata(quick), dict(format="mov", status="hints", credit="Artist",
                                                      rights="Rights", license=""))
        self.assertEqual(extract_metadata(box(b"mdat", meta))["status"], "none")
        for brand in (b"heic", b"avif"):
            self.assertEqual(extract_metadata(movie(meta, brand))["format"], "unknown")

    def test_mp4_box_bounds(self):
        deep = b""
        for _ in range(12):
            deep = box(b"moov", deep)
        for content in (b"short", b"\x00\x00\x00\x01uuid", b"\xff\xff\xff\xffmoov", deep,
                        box(b"ilst", item(b"\xa9ART", b"sample", 7)), box(b"udta", b"") * 1025,
                        box(b"ilst", item(b"\xa9ART", b"one") + item(b"\xa9ART", b"two"))):
            self.check_review(movie(content), "mp4")

    def test_webp_exif_and_xmp(self):
        exif = riff(b"EXIF", jpeg("<")[6:-2])
        data = webp(exif, riff(b"XMP ", packet(attrs=b'cc:license="Example"')))
        self.assertEqual(extract_metadata(data), dict(format="webp", status="hints", credit="Sample studio",
                                                     rights="ABC", license="Example"))
        for raw in (data[:-1], webp(exif, exif), webp(riff(b"EXIF", bytes(5))),
                    webp(exif, riff(b"XMP ", packet(attrs=b'ps:Credit="Other"'))),
                    webp(exif, riff(b"XMP ", bytes(65537)))):
            self.check_review(raw, "webp")

    def test_packets_and_unrelated_payloads(self):
        raw = packet(attrs=b'ps:Credit="Example"')
        uuid = bytes.fromhex("be7acfcb97a942e89c71999491e3afac")
        for data in (movie(box(b"uuid", uuid + raw)), movie(box(b"XMP_", raw), b"qt  "),
                     id3((b"PRIV", b"XMP\x00" + raw)), webp(riff(b"XMP ", raw))):
            self.assertEqual(extract_metadata(data)["credit"], "Example")
            for i in range(len(data)):
                self.assertIn(extract_metadata(data[:i])["status"], ("none", "review"))
        for data in (movie(box(b"uuid", bytes(16) + raw)), id3((b"APIC", raw)), webp(riff(b"VP8 ", raw))):
            self.assertEqual(extract_metadata(data)["status"], "none")
