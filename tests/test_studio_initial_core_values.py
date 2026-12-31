"""Exercise baseline selection from an isolated onboarding profile without signing."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.os_service import persist_autopilot_state
from apps.command_center import onboarding_bootstrap_bridge as bridge
from bootstrap import windows_storage
from bootstrap.covenant_core_values import render_project_core_values
from tests.test_windows_workspace import adapt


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
        windows_storage.initialize_metadata(self.root)
        (data / "anchors").mkdir(parents=True, exist_ok=True)
        (data / "anchors" / "fim_session.key").write_bytes(bytes(64))
        self.ledger = self.enterContext(mock.patch.object(bridge, "PersistentWormLedgerFIM"))
        self.sign = self.enterContext(mock.patch.object(
            bridge, "sign_human_ai_covenant", return_value={"covenant_payload_sha256": "preview"},
        ))

    def select(self, mode, text="", disabled=None):
        preview = render_project_core_values(mode, text, disabled)
        profile = {"core_values_mode": mode, "core_values_sha256": hashlib.sha256(preview.encode()).hexdigest()}
        persist_autopilot_state(self.root, {"watch_scope": "all_files", "onboarding_profile": profile})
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
        self.assertEqual(self.file.read_text(encoding="utf-8"), preview)
        signed = self.sign.call_args.args[0]
        self.assertEqual(signed["core_values_mode"], "bring_your_own")
        self.assertEqual(signed["core_values_sha256"], hashlib.sha256(self.file.read_bytes()).hexdigest())

    def test_saved_floor_mode_survives_restart(self):
        preview = self.select("statutory_floor_only")
        self.assertEqual(self.initialize()[0], 200)
        self.assertEqual(self.file.read_text(encoding="utf-8"), preview)
        self.assertEqual(self.sign.call_args.args[0]["core_values_mode"], "statutory_floor_only")

    def test_matching_project_file_is_preserved(self):
        preview = self.select("customize_sections", disabled=["zero_remarks"])
        self.file.write_bytes(preview.encode())
        before = self.file.stat()
        self.assertEqual(self.initialize(disabled_core_values_sections=["zero_remarks"])[0], 200)
        self.assertEqual(before.st_ino, self.file.stat().st_ino)
        self.assertNotIn("### 2.5", self.file.read_text(encoding="utf-8"))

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

    def _new_studio_workspace(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        ws = Path(temp.name).resolve()
        (ws / "governance").mkdir()
        studio = mock.Mock(workspace_root=ws)
        studio._safe_json.side_effect = lambda body, code=200: (code, body)
        return ws, studio

    def _initialize_studio(self, studio, **choices):
        return bridge.initialize_governance_baseline(studio, {
            "compliance_tier": "builder", "covenant_confirmation": "I ACCEPT",
            "accountable_human_name": "Sample", "accountable_human_email": "sample@example.test", **choices,
        })

    def test_windows_storage_contract_allows_persisted_selection(self):
        ws, studio = self._new_studio_workspace()
        adapt(self)
        windows_storage.initialize_metadata(ws)
        anchors = ws / ".nomos42_data" / "anchors"
        anchors.mkdir(parents=True, exist_ok=True)
        (anchors / "fim_session.key").write_bytes(bytes(64))
        preview = render_project_core_values("founder_default", "", None)
        digest = hashlib.sha256(preview.encode()).hexdigest()
        persist_autopilot_state(ws, {
            "watch_scope": "all_files",
            "onboarding_profile": {"core_values_mode": "founder_default", "core_values_sha256": digest},
        })
        code, body = self._initialize_studio(studio)
        self.assertEqual(code, 200, body)
        cv_file = ws / "governance" / "CORE_VALUES.md"
        self.assertEqual(cv_file.read_text(encoding="utf-8"), preview)
        self.assertEqual(self.sign.call_args.args[0]["core_values_sha256"], digest)

    def test_windows_storage_contract_refuses_broad_autopilot_dir_before_writing(self):
        ws, studio = self._new_studio_workspace()
        adapt(self)
        data = ws / ".nomos42_data"
        folder = data / "autopilot"
        folder.mkdir(parents=True)
        anchors = data / "anchors"
        anchors.mkdir(parents=True, exist_ok=True)
        (anchors / "fim_session.key").write_bytes(bytes(64))
        preview = render_project_core_values("founder_default", "", None)
        digest = hashlib.sha256(preview.encode()).hexdigest()
        (folder / "autopilot_state.json").write_text(json.dumps({
            "watch_scope": "all_files",
            "onboarding_profile": {"core_values_mode": "founder_default", "core_values_sha256": digest},
        }), encoding="utf-8")
        if os.name == "posix":
            os.chmod(folder, 0o777)
            pin_patch = contextmanager(lambda: (yield))()
        else:
            original_pin = windows_storage.native.pin

            @contextmanager
            def reject_broad(path, *, private=None):
                if path == folder and private is False:
                    raise PermissionError("Storage permissions are too broad")
                with original_pin(path, private=private) as pinned:
                    yield pinned

            pin_patch = mock.patch.object(windows_storage.native, "pin", reject_broad)
        with pin_patch, self.assertRaises(PermissionError):
            self._initialize_studio(studio)
        for name in (
            "CORE_VALUES.md",
            "AIMS_AND_GDPR_CHARTER.json",
            "HUMAN_AI_COMPLIANCE_COVENANT.json",
            "COVENANT_ACCOUNTABLE_HUMAN.json",
        ):
            self.assertFalse((ws / "governance" / name).exists(), name)
        self.sign.assert_not_called()
        self.ledger.assert_not_called()
