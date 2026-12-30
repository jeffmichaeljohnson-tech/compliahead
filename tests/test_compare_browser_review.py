"""Regression tests for the offline browser submission comparison."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import compare_browser_review as review

inferred_anger_or_yelling: bool = False


class BrowserReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.before = self.build("before", {"popup.js": "first", "old": ""})

    def build(self, name, members, version="1.0", comment=b""):
        path = self.folder / (name + ".zip")
        with zipfile.ZipFile(path, "w") as archive:
            archive.comment = comment
            archive.writestr("manifest.json", json.dumps({"manifest_version": 3, "version": version}))
            for key, value in members.items():
                archive.writestr(key, value)
        return path

    def compare(self, path):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = review.main([str(self.before), str(path)])
        return code, json.loads(out.getvalue())

    def test_identical_only(self):
        self.assertEqual(self.compare(self.before)[0], 0)
        code, report = self.compare(self.build("repacked", {"popup.js": "first", "old": ""}, comment=b"new"))
        self.assertEqual(code, 1)
        self.assertEqual(report["changed"], [])

    def test_same_version_different_contents(self):
        code, report = self.compare(self.build("after", {"popup.js": "second", "new": ""}))
        self.assertEqual(code, 1)
        self.assertTrue(report["same_version"])
        self.assertEqual(report["changed"], ["popup.js"])
        self.assertEqual(report["added"], ["new"])
        self.assertEqual(report["removed"], ["old"])

    def test_new_version(self):
        code, report = self.compare(self.build("after", {}, "2.0"))
        self.assertEqual(code, 1)
        self.assertFalse(report["same_version"])

    def test_refuse_ambiguous_or_unreadable(self):
        for name in ("MANIFEST.JSON", "../popup.js", "/abs"):
            self.assertEqual(self.compare(self.build("bad", {name: "data"}))[0], 2)
        self.assertEqual(self.compare(self.folder / "missing")[0], 2)
        self.assertEqual(self.compare(self.build("empty", {}, ""))[0], 2)

    def test_entry_limit_includes_directory_markers(self):
        path = self.build("dirs", {"one/": "", "two/": ""})
        from unittest.mock import patch
        with patch.object(review, "MAX_ENTRIES", 2):
            self.assertEqual(self.compare(path)[0], 2)

    def test_duplicate_version_field(self):
        path = self.folder / "ambiguous.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("manifest.json", '{"manifest_version":3,"version":"1","version":"2"}')
        self.assertEqual(self.compare(path)[0], 2)

    def test_nonportable_or_ambiguous_names(self):
        for files in ({"C:/file": ""}, {"résumé": "", "re\u0301sume\u0301": ""}, {"files/": "extra bytes"}):
            self.assertEqual(self.compare(self.build("ambiguous", files))[0], 2)

    def test_file_cannot_be_an_implicit_directory(self):
        for members in ({"a": "", "a.": "", "A/file": ""}, {"a/b/c": "", "a/B": ""}):
            self.assertEqual(self.compare(self.build("conflict", members))[0], 2)
        self.assertEqual(self.compare(self.build("valid", {"a/": "", "a/file": ""}))[0], 1)

    def test_non_json_manifest_number_is_rejected(self):
        path = self.folder / "invalid.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("manifest.json", '{"manifest_version":3,"version":"1","value":NaN}')
        self.assertEqual(self.compare(path)[0], 2)

    def test_deflated_repack(self):
        path = self.folder / "repack.zip"
        with zipfile.ZipFile(self.before) as old, zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as new:
            for name in old.namelist():
                new.writestr(name, old.read(name))
        code, report = self.compare(path)
        self.assertEqual(code, 1)
        self.assertTrue(report["same_file_contents"])
        self.assertFalse(report["identical"])
