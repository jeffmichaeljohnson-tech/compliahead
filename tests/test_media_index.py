"""Synthetic local projects exercise bounded refreshes and hint invalidation."""
from hashlib import sha256
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import media_discovery as media, media_documents as docs, media_index
from apps.autopilot.credit_monitor import project_media
from apps.autopilot.os_service import persist_autopilot_state


@unittest.skipUnless(os.name == "posix" and os.scandir in os.supports_fd, "Requires directory descriptors")
class MediaIndexTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.folder = self.root / "work"
        self.folder.mkdir()
        self.select("work")
        self.addCleanup(media_index.forget, self.root)

    def select(self, *names):
        persist_autopilot_state(self.root, dict(watch_scope="workspace_only",
                                               onboarding_profile=dict(selected_folders=list(names))))

    def pair(self, n):
        raw = f"generated sample {n}".encode()
        (self.folder / f"{n}.wav").write_bytes(raw)
        (self.folder / f"{n}.receipt.txt").write_text("unused text\nsha256: " + sha256(raw).hexdigest())

    def test_1024_pairs_converge_then_only_changed_files_are_reopened(self):
        for n in range(1024):
            self.pair(n)
        with (patch.object(media, "_inspect", wraps=media._inspect) as assets,
              patch.object(docs, "_inspect", wraps=docs._inspect) as receipts):
            for count in (256, 512, 768, 1024):
                result = project_media(self.root)
                self.assertEqual(len(result["items"]), count)
                self.assertEqual((assets.call_count, receipts.call_count), (count, count))
                self.assertEqual(result.get("pending", 0), 2 * (1024 - count))
                self.assertEqual(result["skipped"], result.get("pending", 0))
                self.assertEqual(result["status"], "partial" if count < 1024 else "ready")
                self.assertTrue(all(item["document_review"] == (count < 1024) for item in result["items"]))
            self.assertTrue(all([d["basis"] for d in item["documents"]] == ["sha256"]
                                for item in result["items"]))
            self.assertEqual(result, project_media(self.root))
            self.assertEqual((assets.call_count, receipts.call_count), (1024, 1024))
            (self.folder / "0.wav").write_bytes(b"generated change")
            (self.folder / "1.receipt.txt").write_text("sha256: " + "a" * 64)
            for name in ("2.wav", "2.receipt.txt"):
                (self.folder / name).rename(self.root / name)
            rows = {row["path"]: row for row in project_media(self.root)["items"]}
            self.assertEqual((assets.call_count, receipts.call_count), (1025, 1025))
            self.assertEqual(len(rows), 1023)
            self.assertNotIn("work/2.wav", rows)
            for n in (0, 1):
                self.assertEqual(rows[f"work/{n}.wav"]["documents"][0]["basis"], "stale")

    def test_cache_retains_no_raw_payloads_and_revocation_discards_both_maps(self):
        self.pair(5)
        row, = project_media(self.root)["items"]
        index = media_index._projects[self.root]
        self.assertTrue(index.documents and index.media)
        self.assertNotIn("unused text", repr(index))
        self.assertNotIn("generated sample", repr(index))
        self.assertNotIn("unused text", repr(row))
        self.select()
        self.assertEqual(docs.associate(self.root, [row])["status"], "inactive")
        self.assertNotIn(self.root, media_index._projects)
        self.select("work")
        self.assertEqual(docs.associate(self.root, [row])["status"], "unavailable")
        with (patch.object(media, "_inspect", wraps=media._inspect) as assets,
              patch.object(docs, "_inspect", wraps=docs._inspect) as receipts):
            self.assertEqual(project_media(self.root)["status"], "ready")
            self.assertEqual((assets.call_count, receipts.call_count), (1, 1))

    def test_permanent_capacity_limit_does_not_prompt_endless_refresh(self):
        for n in range(3):
            self.pair(n)
        with patch.object(media, "MAX_ITEMS", 1), patch.object(docs, "MAX_DOCUMENTS", 1):
            result = project_media(self.root)
            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["skipped"], 4)
            self.assertNotIn("pending", result)
            self.assertTrue(result["items"][0]["document_review"])

    def test_deferred_copy_cannot_hide_conflicting_receipt(self):
        for n in range(2):
            (self.folder / f"{n}.wav").write_bytes(b"same")
        with patch.object(media_index, "MAX_NEW_FILES", 1):
            first = media.discover(self.root)["items"][0]
            other = "1" if first["path"] == "work/0.wav" else "0"
            (self.folder / f"{other}.receipt.txt").write_text("sha256: " + "a" * 64)
            media_index.forget(self.root)
            partial = project_media(self.root)
            self.assertEqual(partial["pending"], 1)
            self.assertTrue(partial["items"][0]["document_review"])
            finished = project_media(self.root)
            self.assertEqual(finished["status"], "ready")
            self.assertTrue(all(row["document_review"] for row in finished["items"]))
