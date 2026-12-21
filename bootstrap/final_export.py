"""Check the exact in-memory export against fresh source options before handoff."""
from __future__ import annotations

from binascii import crc32
from dataclasses import replace
from datetime import datetime, timezone
from itertools import chain
from struct import pack
from typing import TYPE_CHECKING

from bootstrap.media_credits import _credit
from bootstrap.release_assets import (ATTRIBUTION_FILENAME, HTML_CREDIT_FILENAME, AssetOption, ReleasePreparationError,
                                      _unavailable_reason)

if TYPE_CHECKING:
    from bootstrap.release_decision import Release


def _check_zip(data: bytes, selected: AssetOption, credit: str, *, website: bool) -> None:
    """Match the stored ZIP format, including local headers and the central directory.

    Derive sizes, names, offsets and checksums from the known inputs. No archive
    field controls a read, allocation, decompression or filesystem operation.
    """
    entries = [(selected.asset.name, selected.asset.data)]
    if credit:
        entries.append((ATTRIBUTION_FILENAME, credit.encode("utf-8")))
        if website:
            # Derive the expected fragment independently of the package renderer.
            entities = str.maketrans({"&": "&amp;", "<": "&lt;", ">": "&gt;",
                                      '"': "&quot;", "'": "&#x27;", "\r": "&#13;"})
            body = credit.translate(entities).encode("ascii", "xmlcharrefreplace")
            entries.append((HTML_CREDIT_FILENAME, b'<pre class="media-credit"><span>' + body + b'</span></pre>'))
    offset = 0
    directory = bytearray()
    if type(data) is not bytes:
        raise ReleasePreparationError("export_changed")
    for name, content in entries:
        filename = name.encode("utf-8")
        size = len(content)
        if size > 0x7FFFFFFF or len(filename) > 65535:
            raise ReleasePreparationError("export_format_review")
        # ZIP 2.0, UTF-8 flag for non-ASCII names, stored, 1980-01-01.
        common = pack("<5H3I2H", 20, 0 if filename.isascii() else 0x800, 0, 0, 33,
                      crc32(content), size, size, len(filename), 0)
        header = b"PK\x03\x04" + common + filename
        if not data.startswith(header, offset) or not data.startswith(content, offset + len(header)):
            raise ReleasePreparationError("export_changed")
        # Unix creator, regular file, no comments, extra fields or alternate names.
        directory += b"PK\x01\x02\x14\x03" + common + pack("<3H2I", 0, 0, 0, 0o100644 << 16, offset) + filename
        offset += len(header) + size
    end = pack("<4s4H2IH", b"PK\x05\x06", 0, 0, len(entries), len(entries), len(directory), offset, 0)
    if len(data) != offset + len(directory) + len(end) or not data.startswith(directory + end, offset):
        raise ReleasePreparationError("export_changed")


def verify_final_export(draft: Release, outgoing: Release, primary: AssetOption,
                        alternates: tuple[AssetOption, ...]) -> AssetOption:
    """Resolve the eligible selection independently of the package builder."""
    if draft.content != primary.asset.data:
        raise ReleasePreparationError("asset_changed")
    now = datetime.now(timezone.utc)
    for index, candidate in enumerate(chain((primary,), alternates)):
        if index and (candidate.is_paid or candidate.material_change or candidate.asset.data == draft.content):
            continue
        if not _unavailable_reason(candidate, draft.route, draft.account, now, draft.destination or None):
            break
    else:
        raise ReleasePreparationError("export_permission_required")

    credit = _credit(candidate.evidence.attribution)
    description = draft.description
    if draft.destination:
        # Match complete lines independently of the draft correction function.
        block = credit.replace("\r\n", "\n")
        existing = description.replace("\r\n", "\n")
        if credit and f"\n{block}\n" not in f"\n{existing}\n":
            description += ("\n\n" if description else "") + credit
        if len(description) > 262144 or "\x00" in description:
            raise ReleasePreparationError("description_required")
        description.encode("utf-8")
    if outgoing != replace(draft, content=outgoing.content, description=description):
        raise ReleasePreparationError("export_description_or_destination_changed")
    _check_zip(outgoing.content, candidate, credit, website=draft.route == draft.destination == "website")
    return candidate
