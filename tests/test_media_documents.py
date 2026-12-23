"""Only generated local examples are used for permission document discovery."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import media_discovery as media, media_documents as docs
from apps.autopilot.os_service import persist_autopilot_state
from tests.test_media_metadata import riff, wave


def packet(name):
    return ('<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            f'<rdf:Description dc:creator="{name}"/></rdf:RDF>').encode()


@unittest.skipUnless(os.name == "posix" and os.scandir in os.supports_fd, "Requires directory descriptors")
class MediaDocuments(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.select("work")
        self.track = self.put("work/song.wav", wave())
        self.digest = sha256(self.track.read_bytes()).hexdigest()

    def put(self, path, data):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data if type(data) is bytes else data.encode())
        return file

    def select(self, *folders):
        persist_autopilot_state(self.root, dict(watch_scope="workspace_only",
                                               onboarding_profile=dict(selected_folders=list(folders))))

    def scan(self):
        return docs.associate(self.root, media.discover(self.root)["items"])

    def without_revision(self, rows):
        for row in rows:
            self.assertRegex(row.pop("revision"), r"^[a-f0-9]{64}$")
        return rows

    def test_exact_bytes_across_names_with_no_content_returned(self):
        self.put("work/other.ogg", self.track.read_bytes())
        self.put("work/licenses/order.json", json.dumps({"asset_sha256": self.digest.upper(),
                                                       "payment": "never returned"}))
        self.put("work/receipt.md", "SHA-256: " + self.digest + "\nnever returned")
        self.put("work/notes.txt", "sha256: " + self.digest)
        result = self.scan()
        self.assertEqual(result["status"], "ready")
        self.assertEqual(set(result["matches"]), {"work/song.wav", "work/other.ogg"})
        for rows in result["matches"].values():
            self.assertEqual(self.without_revision(rows),
                             [dict(path="work/licenses/order.json", basis="sha256", kind="license"),
                              dict(path="work/receipt.md", basis="sha256", kind="receipt")])
        self.assertNotIn(self.digest, str(result))
        self.assertFalse((self.root / ".nomos42_data/attribution").exists())

    def test_full_filename_and_unambiguous_stem_only(self):
        self.put("work/song.permission.txt", "Sample conditions")
        self.put("work/song.wav.licence.pdf", b"Opaque example")
        self.put("work/songs.receipt.md", "Unrelated")
        self.put("work/sub/song.receipt.md", "Wrong folder")
        self.assertEqual(self.without_revision(self.scan()["matches"]["work/song.wav"]),
                         [dict(path="work/song.permission.txt", basis="filename", kind="permission"),
                          dict(path="work/song.wav.licence.pdf", basis="filename", kind="license")])
        self.put("work/song.mp3", b"ambiguous")
        result = self.scan()["matches"]
        self.assertEqual([r["basis"] for r in result["work/song.wav"]], ["review", "filename"])
        self.assertEqual([r["basis"] for r in result["work/song.mp3"]], ["review"])

    def test_no_filename_fallback_on_mismatched_or_invalid_fingerprint(self):
        other = self.put("work/b.wav", b"second")
        digest = sha256(other.read_bytes()).hexdigest()
        self.put("work/song.license.txt", "media_sha256: " + digest)
        self.put("work/song.wav.permission.json", json.dumps({"sha256": self.digest, "media_sha256": digest}))
        self.put("work/song.receipt.json", '{"asset_sha256":"bad","asset_sha256":"bad"}')
        result = self.scan()
        self.assertEqual(result["status"], "partial")
        self.assertEqual([r["basis"] for r in result["matches"]["work/song.wav"]],
                         ["stale", "review", "conflict"])
        self.assertEqual([r["basis"] for r in result["matches"]["work/b.wav"]], ["conflict", "conflict"])

    def test_xmp_merged_and_cleared_on_conflict(self):
        self.put("work/song.xmp", packet("Audio Example"))
        result = self.scan()["matches"]["work/song.wav"][0]
        self.assertEqual(result["metadata"]["credit"], "Audio Example")
        self.assertEqual(result["metadata"]["format"], "wav")
        self.track.write_bytes(wave(riff(b"IART", b"Other")))
        conflict = self.scan()["matches"]["work/song.wav"][0]
        self.assertNotIn("metadata", conflict)
        self.assertEqual(conflict["basis"], "review")
        self.put("work/song.wav.xmp", packet("Second"))
        rows = self.scan()["matches"]["work/song.wav"]
        self.assertEqual([r["basis"] for r in rows], ["conflict", "conflict"])
        self.assertNotIn("metadata", str(rows))

    def test_paths_scoped_and_no_reads_of_unrelated_files(self):
        for folder in ("outside", "work/.git", "work/private", "work/generated"):
            self.put(folder + "/receipt.json", json.dumps({"sha256": self.digest}))
        for filename in ("work/token.license.txt", "work/notes.md", "work/receipt.name@example.test.json"):
            self.put(filename, "label")
        items = media.discover(self.root)["items"]
        with patch.object(media, "_read", wraps=media._read) as read:
            result = docs.associate(self.root, items)
            self.assertEqual({call.args[1] for call in read.call_args_list}, {"autopilot_state.json"})
        self.assertFalse(result["matches"])
        self.select()
        self.assertEqual(docs.associate(self.root, items)["status"], "inactive")

    def test_does_not_trust_caller_or_previous_scan(self):
        self.put("work/song.license.md", "sha256: " + self.digest)
        row, = media.discover(self.root)["items"]
        for field in (dict(path="../outside/song.wav"), dict(digest="a" * 64)):
            self.assertEqual(docs.associate(self.root, [row | field])["status"], "unavailable")
        self.track.write_bytes(b"new media")
        self.assertEqual(docs.associate(self.root, [row])["status"], "unavailable")
        self.assertEqual(self.scan()["matches"]["work/song.wav"][0]["basis"], "stale")

    def test_document_or_scope_change_during_read(self):
        file = self.put("work/song.license.md", "sha256: " + self.digest)
        original = media._read
        for alter in (lambda: file.write_bytes(b"revision"), lambda: self.select()):
            def read(*args):
                data = original(*args)
                if args[1] == file.name:
                    alter()
                return data
            items = media.discover(self.root)["items"]
            with patch.object(media, "_read", side_effect=read):
                self.assertEqual(docs.associate(self.root, items), dict(status="unavailable", skipped=0, matches={}))

    def test_revision_changes_for_new_document_version(self):
        file = self.put("work/song.permission.txt", "first")
        row = self.scan()["matches"]["work/song.wav"][0]
        self.assertEqual(self.scan()["matches"]["work/song.wav"][0], row)
        file.write_bytes(b"second")
        new = self.scan()["matches"]["work/song.wav"][0]
        self.assertNotEqual(row.pop("revision"), new.pop("revision"))
        self.assertEqual(row, new)

    def test_sidecar_cache_reconciles_new_media_and_drops_moved_files(self):
        xmp = self.put("work/song.xmp", packet("Studio"))
        with patch.object(docs, "_inspect", wraps=docs._inspect) as inspect:
            first = self.scan()["matches"]["work/song.wav"][0]
            first["metadata"]["credit"] = "altered"
            self.assertEqual(self.scan()["matches"]["work/song.wav"][0]["metadata"]["credit"], "Studio")
            self.track.write_bytes(wave(riff(b"IART", b"Other")))
            self.assertEqual(self.scan()["matches"]["work/song.wav"][0]["basis"], "review")
            self.assertEqual(inspect.call_count, 1)
            xmp.write_bytes(packet("Other"))
            self.assertEqual(self.scan()["matches"]["work/song.wav"][0]["basis"], "filename")
            self.assertEqual(inspect.call_count, 2)
            xmp.rename(self.root / "song.xmp")
            self.assertEqual(self.scan()["matches"], {})

    def test_document_byte_budget_converges_without_reparsing_invalid_document(self):
        self.put("work/song.license.json", b"{bad")
        self.put("work/song.receipt.txt", b"data")
        with patch.object(docs, "MAX_TOTAL", 4), patch.object(docs, "_inspect", wraps=docs._inspect) as inspect:
            self.assertEqual(self.scan()["pending"], 1)
            result = self.scan()
            self.assertNotIn("pending", result)
            self.assertEqual((result["status"], result["skipped"]), ("partial", 1))
            self.assertEqual(self.scan(), result)
            self.assertEqual(inspect.call_count, 2)

    def test_limit_is_explicit(self):
        self.put("work/song.receipt.txt", "sample")
        self.put("work/song.license.md", "sample")
        for key in ("MAX_DOCUMENTS", "MAX_BYTES", "MAX_MATCHES", "MAX_TOTAL"):
            with self.subTest(key=key), patch.object(docs, key, 1):
                result = self.scan()
                self.assertEqual(result["status"], "partial")
                self.assertGreater(result["skipped"], 0)
                self.assertLessEqual(len(result["matches"].get("work/song.wav", [])), 1)
