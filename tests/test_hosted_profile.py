"""Public hosted copy needs independent tools/list evidence."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import check_hosted_profile as check

inferred_anger_or_yelling: bool = False


class PublicProfile(unittest.TestCase):
    def setUp(self):
        self.path = ROOT / "platforms/mcp_registry/hosted.review.json"
        self.profile = check.read_json(self.path)
        self.rows = []
        for name, arg in [("info", ""), ("scan_text", "text"), ("framework_matrix", ""), ("vet_brand_name", "name")]:
            schema = {"type": "object", "properties": {}, "additionalProperties": False}
            if arg:
                schema.update(properties={arg: {"type": "string"}}, required=[arg])
            self.rows.append({"name": "compliahead_" + name, "inputSchema": schema,
                              "annotations": {"readOnlyHint": True, "destructiveHint": False}})

    def compare(self):
        return check.compare(self.profile, {"result": {"tools": self.rows}})

    def test_matching_declarations_are_not_live_proof(self):
        self.assertEqual(self.compare()["status"], "declarations_match")
        self.assertFalse(self.compare()["auth_verified"])
        self.assertFalse(self.compare()["runtime_behavior_verified"])
        self.assertFalse(self.compare()["live_checked"])

    def test_summary_and_profile_are_not_independent_evidence(self):
        self.assertEqual(check.compare(self.profile, self.profile["tools"])["status"], "incomplete")
        with self.assertRaises(ValueError):
            check.compare(self.profile, self.profile)

    def test_wrong_profile(self):
        for field, value in [("auth", {"type": "oauth"}), ("mcp_endpoint", "https://example.org/")]:
            self.assertEqual(check.compare({**self.profile, field: value}, {"tools": self.rows})["status"], "mismatch")
        self.profile["tools"][0]["readOnlyHint"] = False
        self.assertIn("profile_read_only", self.compare()["mismatches"])

    def test_ambiguous_or_incomplete_input(self):
        for invalid in ([], self.rows * 2, {"nextCursor": "more", "tools": self.rows},
                        {"error": {}, "result": {"tools": self.rows}}, {"tools": self.profile["tools"]}):
            with self.assertRaises(ValueError):
                check.compare(self.profile, invalid)

    def test_invalid_wrapper_or_argument_constraints_cannot_match(self):
        result = {"tools": self.rows}
        for extra in ({"jsonrpc": "1.0"}, {"method": "tools/list"}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                check.compare(self.profile, {"result": result, **extra})
        self.profile["tools"][1]["arguments"][0]["required"] = False
        with self.assertRaises(ValueError):
            self.compare()

    def test_absent_or_contradictory_hints(self):
        self.rows[0]["annotations"] = {}
        self.assertEqual(self.compare()["status"], "incomplete")
        self.rows[0]["annotations"] = {"readOnlyHint": True, "destructiveHint": True}
        self.assertEqual(self.compare()["status"], "mismatch")
        summary = self.profile["tools"]
        summary[0]["readOnlyHint"] = False
        self.assertIn("observed_read_only", check.compare(self.profile, summary)["mismatches"])

    def test_missing_required_or_changed_arguments(self):
        s = self.rows[1]["inputSchema"]
        s.pop("required")
        self.assertIn("required_arguments", self.compare()["mismatches"])
        s["additionalProperties"] = True
        self.assertIn("unexpected_arguments_allowed", self.compare()["mismatches"])
        s["properties"]["text"]["type"] = "number"
        self.assertIn("observed_arguments", self.compare()["mismatches"])

    def test_unsupported_contracts_need_review(self):
        self.rows[1]["inputSchema"]["properties"]["text"]["pattern"] = "example"
        self.assertEqual(self.compare()["status"], "incomplete")
        self.rows.pop()
        self.assertIn("observed_tool_names", self.compare()["mismatches"])

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            observed = Path(tmp) / "tools.json"
            for raw, expected in [(json.dumps({"tools": self.rows}), 0), (json.dumps({"tools": self.rows[:-1]}), 1),
                                  ('{"tools":[],"tools":[]}', 2), (json.dumps(self.profile["tools"]), 3)]:
                observed.write_text(raw, encoding="utf-8")
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(check.main([str(self.path), str(observed)]), expected)
