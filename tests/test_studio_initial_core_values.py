"""Exercise baseline selection from an isolated onboarding profile without signing."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center import onboarding_bootstrap_bridge as bridge
from bootstrap.covenant_core_values import render_project_core_values


class TestStudioInitialCoreValues(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.studio = mock.Mock(workspace_root=self.root)
        self.studio._safe_json.side_effect = lambda body, code=200: (code, body)
        self.file = self.root / "governance" / "CORE_VALUES.md"
        self.file.parent.mkdir()
        data = self.root / ".nomos42_data"
        (data / "autopilot").mkdir(parents=True)
        (data / "anchors").mkdir()
        (data / "anchors" / "fim_session.key").write_bytes(bytes(64))
        self.state = data / "autopilot" / "autopilot_state.json"
        self.ledger = self.enterContext(mock.patch.object(bridge, "PersistentWormLedgerFIM"))
        self.sign = self.enterContext(mock.patch.object(
            bridge, "sign_human_ai_covenant", return_value={"covenant_payload_sha256": "preview"},
        ))

    def select(self, mode, text="", disabled=None):
        preview = render_project_core_values(mode, text, disabled)
        profile = {"core_values_mode": mode, "core_values_sha256": hashlib.sha256(preview.encode()).hexdigest()}
        self.state.write_text(json.dumps({"watch_scope": "all_files", "onboarding_profile": profile}))
        return preview

    def initialize(self, **choices):
        return bridge.initialize_governance_baseline(self.studio, {
            "compliance_tier": "builder", "covenant_confirmation": "I ACCEPT",
            "accountable_human_name": "Sample", "accountable_human_email": "sample@example.test", **choices,
        })

    def test_custom_text_and_digest(self):
        preview = self.select("bring_your_own", "Preserve user choices.")
        code, body = self.initialize(core_values_mode="bring_your_own", custom_core_values_text="Preserve user choices.")
        self.assertEqual(code, 200, body)
        self.assertEqual(self.file.read_text(), preview)
        signed = self.sign.call_args.args[0]
        self.assertEqual(signed["core_values_mode"], "bring_your_own")
        self.assertEqual(signed["core_values_sha256"], hashlib.sha256(self.file.read_bytes()).hexdigest())

    def test_saved_floor_mode_survives_restart(self):
        preview = self.select("statutory_floor_only")
        self.assertEqual(self.initialize()[0], 200)
        self.assertEqual(self.file.read_text(), preview)
        self.assertEqual(self.sign.call_args.args[0]["core_values_mode"], "statutory_floor_only")

    def test_matching_project_file_is_preserved(self):
        preview = self.select("customize_sections", disabled=["zero_remarks"])
        self.file.write_bytes(preview.encode())
        before = self.file.stat()
        self.assertEqual(self.initialize(disabled_core_values_sections=["zero_remarks"])[0], 200)
        self.assertEqual(before.st_ino, self.file.stat().st_ino)
        self.assertNotIn("### 2.5", self.file.read_text())

    def test_unreviewed_or_incomplete_custom_input(self):
        self.select("bring_your_own", "Reviewed text")
        for value in (None, "", "   ", 1, "invalid\x00"):
            with self.subTest(value=value):
                self.assertEqual(self.initialize(custom_core_values_text=value)[0], 400)
        self.assertEqual(self.initialize()[0], 400)
        code, body = self.initialize(custom_core_values_text="Changed text")
        self.assertEqual((code, body["error"]), (409, "CORE_VALUES_SELECTION_CHANGED"))
        self.assertFalse(self.file.exists())
        self.sign.assert_not_called()
        self.ledger.assert_not_called()

    def test_stale_level_does_not_create_a_covenant(self):
        self.select("founder_default")
        code, body = self.initialize(level_revision="1234")
        self.assertEqual((code, body["error"]), (409, "LEVEL_CHANGED"))
        self.assertFalse(self.file.exists())
        self.sign.assert_not_called()
        self.ledger.assert_not_called()

    def test_partial_draft_never_truncates_user_input(self):
        from apps.command_center.autopilot_detail_routes import validate_onboarding_draft
        for key, value in (("custom_core_values_text", "a" * 16385),
                           ("disabled_core_values_sections", ["x"] * 17),
                           ("disabled_core_values_sections", ["x" * 49])):
            self.assertEqual(validate_onboarding_draft({key: value}), (None, "INVALID_CUSTOM_CORE_VALUES"))
        raw = {"custom_core_values_text": "Partially typed", "disabled_core_values_sections": []}
        self.assertEqual(validate_onboarding_draft(raw), (raw, ""))

    def test_conflict_does_not_change_project_files(self):
        self.select("founder_default")
        self.file.write_bytes(b"existing file")
        code, body = self.initialize()
        self.assertEqual((code, body["error"]), (409, "CORE_VALUES_FILE_CONFLICT"))
        self.assertEqual(self.file.read_bytes(), b"existing file")
        self.sign.assert_not_called()
        self.ledger.assert_not_called()

    def test_preexisting_identity_preserved(self):
        self.select("founder_default")
        identity = self.file.with_name("COVENANT_ACCOUNTABLE_HUMAN.json")
        identity.write_bytes(b"prior identity")
        self.assertEqual(self.initialize()[0], 409)
        self.assertEqual(identity.read_bytes(), b"prior identity")
        self.ledger.assert_not_called()
