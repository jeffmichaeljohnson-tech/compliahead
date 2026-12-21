"""Synthetic container metadata. No media files, accounts or network needed."""
from pathlib import Path
import struct
import sys
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.media_metadata import extract_metadata


def chunk(tag, raw):
    return struct.pack(">I", len(raw)) + tag + raw + struct.pack(">I", zlib.crc32(tag + raw))


def png(*chunks):
    header = struct.pack(">2I5B", 1, 1, 8, 0, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + b"".join(chunks)
            + chunk(b"IDAT", zlib.compress(b"\x00\x00")) + chunk(b"IEND", b""))


def riff(tag, raw):
    return tag + struct.pack("<I", len(raw)) + raw + b"\x00" * (len(raw) % 2)


def wave(*fields):
    audio = riff(b"fmt ", struct.pack("<HHIIHH", 1, 1, 8000, 8000, 1, 8))
    return riff(b"RIFF", b"WAVE" + audio + riff(b"data", b"\x80")
                + riff(b"LIST", b"INFO" + b"".join(fields)))


def jpeg(order, pointer=38):
    name = b"Sample studio\x00"
    tiff = (b"II" if order == "<" else b"MM") + struct.pack(order + "HIH", 42, 8, 2)
    tiff += struct.pack(order + "HHII", 0x13B, 2, len(name), pointer)
    tiff += struct.pack(order + "HHI4sI", 0x8298, 2, 4, b"ABC\x00", 0, ) + name
    payload = b"Exif\x00\x00" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload + b"\xff\xd9"


class MetadataTests(unittest.TestCase):
    def assert_review(self, data, kind="png"):
        self.assertEqual(extract_metadata(data),
                         dict(format=kind, status="review", credit="", rights="", license=""))

    def test_png_encodings_and_unrelated_fields(self):
        data = png(chunk(b"tEXt", b"Author\x00Sample Studio"),
                   chunk(b"zTXt", b"Copyright\x00\x00" + zlib.compress(b"\xa9 Example")),
                   chunk(b"iTXt", b"License\x00\x00\x00en\x00\x00" + "Example – 2".encode()),
                   chunk(b"iTXt", b"XML:com.adobe.xmp\x00\x00\x00\x00\x00<ignored/>"),
                   chunk(b"tEXt", b"Comment\x00Unrelated note"))
        self.assertEqual(extract_metadata(data),
                         dict(format="png", status="hints", credit="Sample Studio",
                              rights="© Example", license="Example – 2"))

    def test_empty_and_unknown_do_not_infer_rights(self):
        for kind, data in (("png", png()), ("wav", wave()), ("unknown", b"Author\x00Sample"),
                           ("unknown", b""), ("unknown", b"RIFF....NONE")):
            self.assertEqual(extract_metadata(data),
                             dict(format=kind, status="none", credit="", rights="", license=""))
        with self.assertRaises(TypeError):
            extract_metadata("sample.png")
        self.assert_review(b"RIFF....WEBP", "webp")

    def test_png_duplicate_and_conflicting_credits(self):
        first = chunk(b"tEXt", b"Credit\x00Sample")
        self.assertEqual(extract_metadata(png(first, first))["credit"], "Sample")
        self.assert_review(png(first, chunk(b"tEXt", b"Author\x00Other")))
        self.assert_review(png(*([first] * 17)))

    def test_ambiguous_text_suppresses_all_hints(self):
        for value in (" ", "one\ntwo", "<b>label</b>", "a\u202eb", "a\x00b", "Bearer ",
                      "https://example.invalid/path?token=", "javascript:void(0)", "A" * 501):
            self.assert_review(png(chunk(b"tEXt", b"Credit\x00Sample"),
                                   chunk(b"iTXt", b"License\x00\x00\x00\x00\x00" + value.encode())))

    def test_png_limits_and_integrity(self):
        text = chunk(b"tEXt", b"Credit\x00Sample")
        self.assert_review(png(text[:-4] + bytes(4)))
        self.assert_review(png(text)[:-1])
        self.assert_review(png(chunk(b"tEXt", b"Artist\x00" + b"x" * 3000)))
        self.assert_review(png(chunk(b"tEXt", b"Author")))
        self.assert_review(png(chunk(b"zTXt", b"License\x00\x00" + zlib.compress(b"x" * 50000))))
        self.assert_review(png(chunk(b"iTXt", b"License\x00\x01\x00\x00\x00bad")))
        self.assert_review(png(chunk(b"tIME", b"") * 1024))

    def test_wave_padded_tags_and_bounds(self):
        data = wave(riff(b"IART", b"Take\x00"), riff(b"ICMT", b"unrelated"),
                    riff(b"ICOP", b"Sample notice\x00"))
        self.assertEqual(extract_metadata(data),
                         dict(format="wav", status="hints", credit="Take", rights="Sample notice", license=""))
        self.assert_review(data[:-1], "wav")
        self.assert_review(wave(b"IART" + b"\xff" * 4), "wav")
        self.assert_review(wave(riff(b"IART", b"\xff")), "wav")

    def test_jpeg_both_byte_orders_and_checked_offsets(self):
        for order in ("<", ">"):
            self.assertEqual(extract_metadata(jpeg(order)),
                             dict(format="jpeg", status="hints", credit="Sample studio", rights="ABC", license=""))
            for pointer in (0, 16, 0xFFFFFFFF):
                self.assert_review(jpeg(order, pointer), "jpeg")
        self.assert_review(b"\xff\xd8\xff\xe1\x00\x01", "jpeg")

    def test_partial_containers_do_not_return_partial_credits(self):
        for data in (jpeg("<"), png(chunk(b"tEXt", b"Author\x00Sample")), wave(riff(b"IART", b"Sample"))):
            for i in range(len(data)):
                self.assertIn(extract_metadata(data[:i])["status"], ("none", "review"))
