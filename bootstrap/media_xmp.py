"""Read a small UTF-8 XMP packet as inert hints. Never resolve a URL or external resource."""
from __future__ import annotations

from xml.etree import ElementTree as ET

from bootstrap.media_metadata import _check, _collect

MAX_PACKET = 65536
_RDF = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
_DC = "{http://purl.org/dc/elements/1.1/}"
_FIELDS = {
    _DC + "creator": "credit",
    _DC + "rights": "rights",
    "{http://ns.adobe.com/photoshop/1.0/}Credit": "credit",
    "{http://ns.adobe.com/xap/1.0/rights/}UsageTerms": "license",
    "{http://ns.adobe.com/xap/1.0/rights/}WebStatement": "rights",
    "{http://creativecommons.org/ns#}license": "license",
    "{http://creativecommons.org/ns#}attributionName": "credit",
}
_GROUPS = {_RDF + tag for tag in ("Seq", "Alt", "Bag")}


class _Tree(ET.TreeBuilder):
    depth = count = 0

    def start(self, tag, attrs):
        self.depth += 1
        self.count += 1
        _check(self.depth <= 16 and self.count <= 512 and len(attrs) <= 32)
        _check(len(tag) <= 256 and all(len(key) <= 256 for key in attrs))
        return super().start(tag, attrs)

    def end(self, tag):
        self.depth -= 1
        return super().end(tag)

    def doctype(self, name, pubid, system):
        raise ValueError("Unsupported metadata declaration")

    def pi(self, target, text):
        _check(target == "xpacket")


def _text(node):
    _check(not len(node))
    value = (node.text or "").strip()
    resource = node.get(_RDF + "resource")
    if resource is None:
        return value
    _check(not value)
    return resource


def _values(node):
    if not len(node):
        yield _text(node)
        return
    _check(len(node) == 1 and node[0].tag in _GROUPS and 0 < len(node[0]) <= 16)
    _check(not (node.text or "").strip() and _RDF + "resource" not in node.attrib)
    _check(not (node[0].text or "").strip() and not (node[0].tail or "").strip())
    for child in node[0]:
        _check(child.tag == _RDF + "li" and not (child.tail or "").strip())
        yield _text(child)


def xmp_fields(packet):
    """Collect only top-level RDF properties from known namespaces."""
    _check(0 < len(packet) <= MAX_PACKET)
    xml = packet.decode("utf-8-sig")
    _check("\x00" not in xml and "<!DOCTYPE" not in xml and "<!ENTITY" not in xml)
    try:
        root = ET.fromstring(xml, parser=ET.XMLParser(target=_Tree()))
    except (ET.ParseError, LookupError) as error:
        raise ValueError("Invalid metadata packet") from error
    if root.tag == "{adobe:ns:meta/}xmpmeta":
        _check(len(root) == 1 and root[0].tag == _RDF + "RDF")
        root = root[0]
    if root.tag != _RDF + "RDF":
        return
    for description in root:
        if description.tag != _RDF + "Description":
            continue
        for tag, value in description.attrib.items():
            if tag in _FIELDS:
                yield _FIELDS[tag], value
        for child in description:
            if child.tag in _FIELDS:
                for value in _values(child):
                    yield _FIELDS[child.tag], value


def extract_xmp(data: bytes) -> dict[str, str]:
    """Read one standalone packet. Conflicting or malformed values clear every hint."""
    if type(data) is not bytes:
        raise TypeError("Expected immutable metadata bytes")
    return _collect("xmp", xmp_fields(data))
