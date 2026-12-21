"""Synthetic RDF packets and scoped merges. No external resources."""
from pathlib import Path
import struct
import sys
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.media_xmp import extract_xmp
from bootstrap.media_metadata import extract_metadata, merge_xmp
from tests.test_media_metadata import chunk, png, riff, wave


def packet(body=b"", attrs=b""):
    return (b'<?xpacket begin=""?><x:xmpmeta xmlns:x="adobe:ns:meta/">'
            b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
            b'xmlns:cc="http://creativecommons.org/ns#" xmlns:dc="http://purl.org/dc/elements/1.1/" '
            b'xmlns:ps="http://ns.adobe.com/photoshop/1.0/">'
            b'<rdf:Description ' + attrs + b'>' + body +
            b'</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>')


def jpeg_packet(raw):
    segment = b"http://ns.adobe.com/xap/1.0/\x00" + raw
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(segment) + 2) + segment + b"\xff\xd9"


class PacketTests(unittest.TestCase):
    def test_namespaces_resources_and_alternates(self):
        raw = packet(b'<dc:creator><rdf:Seq><rdf:li>Sample audio</rdf:li></rdf:Seq></dc:creator>'
                     b'<dc:rights><rdf:Alt><rdf:li xml:lang="x-default">Example &amp; Co.</rdf:li>'
                     b'</rdf:Alt></dc:rights><cc:license rdf:resource="https://example.invalid/terms"/>',
                     b'ps:Credit="Sample audio"')
        expected = dict(format="xmp", status="hints", credit="Sample audio", rights="Example & Co.",
                        license="https://example.invalid/terms")
        self.assertEqual(extract_xmp(raw), expected)
        self.assertEqual(extract_metadata(raw), expected)
        self.assertEqual(extract_xmp(b"\xef\xbb\xbf" + raw), expected)

    def test_no_unknown_namespaces_or_other_fields(self):
        data = packet(b'<dc:description>Unused</dc:description><credit>Unknown</credit>',
                      b'dc:creator="Sample"').replace(b'http://purl.org/dc/elements/1.1/', b'urn:unknown')
        self.assertEqual(extract_xmp(data)["status"], "none")
        self.assertEqual(extract_xmp(packet(b'<dc:creator xmlns:dc="urn:other">X</dc:creator>'))["status"], "none")

    def test_no_entity_expansion_or_external_lookups(self):
        for xml in (b'<!DOCTYPE x [<!ENTITY v "Sample">]><x>&v;</x>',
                    b'<!DOCTYPE x SYSTEM "urn:unavailable"><x/>',
                    b'<?xml-stylesheet href="urn:unavailable"?>' + packet(),
                    b'<root>' * 17 + b'</root>' * 17, b'<root>' + b'<n/>' * 512 + b'</root>',
                    packet()[:-10], b'\xff\xfe', b" " * 65537, b"",
                    packet(attrs=b'dc:creator="a" dc:rights="&missing;"')):
            self.assertEqual(extract_xmp(xml), dict(format="xmp", status="review", credit="", rights="", license=""))

    def test_no_ambiguous_or_unsafe_values(self):
        for item in (b'<dc:creator>Other</dc:creator>',
                     b'<dc:creator><rdf:Seq><rdf:li>Sample</rdf:li><rdf:li>Other</rdf:li></rdf:Seq></dc:creator>',
                     b'<cc:license rdf:resource="https://example.invalid/p?foo=1"/>',
                     b'<dc:rights>&lt;invalid&gt;</dc:rights>', b'<dc:rights><unknown/></dc:rights>'):
            self.assertEqual(extract_xmp(packet(item, b'ps:Credit="Sample"')),
                             dict(format="xmp", status="review", credit="", rights="", license=""))

    def test_sidecar_and_embedded_hints_must_agree(self):
        first = extract_metadata(wave(riff(b"IART", b"One")))
        merged = merge_xmp(first, packet(attrs=b'ps:Credit="One" dc:rights="Note"'))
        self.assertEqual(merged, dict(format="wav", status="hints", credit="One", rights="Note", license=""))
        self.assertEqual(first["rights"], "")
        invalid = merge_xmp(first, packet(attrs=b'ps:Credit="Two"'))
        self.assertEqual(invalid, dict(format="wav", status="review", credit="", rights="", license=""))
        self.assertEqual(merge_xmp(invalid, packet(attrs=b'ps:Credit="One"')), invalid)

    def test_jpeg_png_and_wav_packets(self):
        raw = packet(attrs=b'ps:Credit="Sample"')
        embedded = chunk(b"iTXt", b"XML:com.adobe.xmp\x00\x01\x00\x00\x00" + zlib.compress(raw))
        for image in (png(embedded), jpeg_packet(raw), riff(b"RIFF", b"WAVE" + riff(b"_PMX", raw))):
            self.assertEqual(extract_metadata(image)["credit"], "Sample")
        self.assertEqual(extract_metadata(png(embedded, chunk(b"tEXt", b"Author\x00Other")))["status"], "review")
