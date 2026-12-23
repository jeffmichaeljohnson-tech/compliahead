"""Codex launch check metadata and local tool contracts."""
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.attribution_library import AttributionLibrary
from bootstrap.creator_connections import CreatorConnections
from bootstrap.release_assets import EvidenceStatus, RightsEvidence
from mcp.nomos_mcp_server import handle_jsonrpc_request


class LaunchCheckTests(unittest.TestCase):
    def test_launch_check_matches_local_tool_capabilities(self):
        manifest = json.loads((ROOT / ".codex-plugin/plugin.json").read_bytes())
        skill = ROOT / manifest["skills"] / "launch-check/SKILL.md"
        tools = set(re.findall(r"`(compliahead_[a-z_]+)`", skill.read_text(encoding="utf-8")))
        expected = {"compliahead_readiness_status": True, "compliahead_verify_binder": True,
                    "compliahead_scan_content": False}
        self.assertEqual(tools, set(expected))
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            response = handle_jsonrpc_request(dict(jsonrpc="2.0", id=1, method="tools/list"), project)
            listed = response["result"]["tools"]
            self.assertEqual({t["name"]: t["annotations"]["readOnlyHint"] for t in listed
                              if t["name"] in tools}, expected)
            self.assertEqual(list(project.iterdir()), [])
        self.assertCountEqual(manifest["interface"]["capabilities"], ["Read", "Write"])

    def test_skill_is_discoverable_with_local_icons(self):
        manifest = json.loads((ROOT / ".codex-plugin/plugin.json").read_bytes())
        skills = ROOT / manifest["skills"]
        self.assertEqual([p.parent.name for p in skills.glob("*/SKILL.md")], ["launch-check"])
        skill = skills / "launch-check"
        # The interface file uses one group with double-quoted scalar values.
        lines = (skill / "agents/openai.yaml").read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], "interface:")
        fields = dict(line.strip().split(": ", 1) for line in lines[1:] if line.strip())
        ui = {k: json.loads(v) for k, v in fields.items()}
        self.assertTrue(25 <= len(ui["short_description"]) <= 64)
        self.assertIn("$" + skill.name, ui["default_prompt"])
        self.assertEqual(ui["display_name"], "Launch Check")
        self.assertEqual(ui["brand_color"], manifest["interface"]["brandColor"])
        for key, size in (("icon_small", 128), ("icon_large", 512)):
            path = skill / ui[key]
            self.assertTrue(path.resolve().is_relative_to(skill.resolve()) and not path.is_symlink())
            data = path.read_bytes()
            self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
            self.assertEqual(struct.unpack(">IIBB", data[16:26]), (size, size, 8, 6))

    def call(self, project, name, **kwargs):
        response = handle_jsonrpc_request(dict(jsonrpc="2.0", id=1, method="tools/call",
            params=dict(name="compliahead_" + name, arguments=kwargs)), project)
        self.assertIn("result", response)
        return response["result"]

    def test_missing_credits_and_missing_binder_do_not_create_records(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            status = self.call(project, "readiness_status")
            self.assertNotIn("media_credits", status["structuredContent"]["policy_review"])
            self.assertTrue(self.call(project, "verify_binder", binder_path="absent.zip")["isError"])
            self.assertEqual(list(project.iterdir()), [])

    def test_creator_gets_counts_without_private_credit_text(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            for provider, account, route, digest, state in (
                ("youtube_studio", "fixture-channel", "video", "a" * 64, EvidenceStatus.LICENSED),
                ("website", "https://creator.example", "website", "b" * 64, EvidenceStatus.UNRESOLVED),
            ):
                CreatorConnections(project).select(provider, account, enabled=True)
                AttributionLibrary(project).record(RightsEvidence(state, "fixture", frozenset({route}),
                    "fixture-credit", requires_attribution=True, destination=provider, account=account,
                    asset_sha256=digest))
            result = self.call(project, "readiness_status")
            review = result["structuredContent"]["policy_review"]
            self.assertEqual(review["media_credits"], {"prepared": 1, "review": 1})
            self.assertIn("REVIEW_CREDITS", {a["code"] for a in review["actions"]})
            self.assertFalse(review["creator"]["publication_authorized"])
            for value in ("fixture-credit", "fixture-channel", "a" * 64):
                self.assertNotIn(value, str(result))

