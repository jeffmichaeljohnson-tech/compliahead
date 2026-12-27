"""Antigravity D1 hook protocol contract tests for .agents/plugins/nomos42/hooks.json and scripts/hooks/*.py."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = ROOT / ".agents" / "plugins" / "nomos42"
PY = sys.executable
ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "en_US.UTF-8"}

READ_ONLY_TOOLS = (
    "view_file",
    "read",
    "read_file",
    "grep_search",
    "find_by_name",
    "list_dir",
    "view_file_outline",
    "view_code_item",
    "glob",
    "grep",
    "ls",
)


def _seed_isolated_ws(ws: Path, *, break_engine: bool = False, seed_cv: bool = True) -> None:
    shutil.copytree(ROOT / "engine", ws / "engine", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ROOT / "scripts" / "hooks", ws / "scripts" / "hooks", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ROOT / "standards", ws / "standards", ignore=shutil.ignore_patterns("__pycache__"))
    (ws / "governance").mkdir(parents=True, exist_ok=True)
    for name in ("AIMS_AND_GDPR_CHARTER.json", "AIMS_POLICY.md", "INCIDENT_RESPONSE_PLAN.md"):
        src = ROOT / "governance" / name
        if src.is_file():
            shutil.copy2(src, ws / "governance" / name)
    if seed_cv:
        import hashlib

        cv = ws / "governance" / "CORE-VALUES-MASTER.md"
        shutil.copy2(ROOT / "governance" / "templates" / "DEFAULT_CORE_VALUES.md", cv)
        ch_p = ws / "governance" / "AIMS_AND_GDPR_CHARTER.json"
        ch = json.loads(ch_p.read_text(encoding="utf-8"))
        ch["upstream_constitutional_bindings"]["core_values_master_sha256"] = hashlib.sha256(cv.read_bytes()).hexdigest()
        ch_p.write_text(json.dumps(ch, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        sys.path.insert(0, str(ws))
        from engine.integrity_ledger import PersistentWormLedgerFIM

        PersistentWormLedgerFIM(ws).create_checkpoint("INIT")
    if break_engine:
        init_py = ws / "engine" / "__init__.py"
        init_py.write_text("raise RuntimeError('broken_engine_probe')\n", encoding="utf-8")


def _run_hook(ws: Path, script: str, raw: bytes | str, *extra_args: str) -> subprocess.CompletedProcess[bytes]:
    data = raw if isinstance(raw, bytes) else raw.encode("utf-8")
    return subprocess.run(
        [PY, "-I", str(ws / "scripts" / "hooks" / script), *extra_args],
        input=data,
        capture_output=True,
        cwd=str(ws),
        env=ENV,
        timeout=30,
        check=False,
    )


class TestAntigravityHookContracts(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(os.path.realpath(self._tmp.name)) / "ws"
        self.ws.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_hooks_json_relative_paths_and_protocol_flag(self) -> None:
        doc = json.loads((PLUGIN_DIR / "hooks.json").read_text(encoding="utf-8"))
        entries: list[str] = []
        cfg = doc["nomos42-governance"]
        for hook in cfg["SessionStart"] + cfg["Stop"]:
            entries.append(hook["command"])
        for group in cfg["PreToolUse"] + cfg["PostToolUse"]:
            for hook in group["hooks"]:
                entries.append(hook["command"])
        self.assertEqual(len(entries), 4)
        for cmd in entries:
            parts = shlex.split(cmd)
            self.assertEqual(parts[:2], ["python3", "-I"])
            self.assertTrue(parts[2].startswith("../../../scripts/hooks/"), cmd)
            self.assertEqual(parts[3], "--protocol=antigravity", cmd)
            resolved = (PLUGIN_DIR / parts[2]).resolve()
            self.assertTrue(resolved.is_file() and not resolved.is_symlink(), resolved)

    def test_02_pre_tool_gate_import_and_stdin_contracts(self) -> None:
        _seed_isolated_ws(self.ws, break_engine=True, seed_cv=False)
        agy_imp = _run_hook(self.ws, "pre_tool_gate.py", "{}", "--protocol=antigravity")
        self.assertEqual(agy_imp.returncode, 0, agy_imp.stderr)
        self.assertEqual(json.loads(agy_imp.stdout), {"decision": "deny", "reason": "NOMOS_PRE_TOOL_IMPORT_FAIL_CLOSED"})
        cc_imp = _run_hook(self.ws, "pre_tool_gate.py", "{}")
        self.assertEqual(cc_imp.returncode, 2)
        self.assertIn(b"NOMOS_PRE_TOOL_IMPORT_FAIL_CLOSED", cc_imp.stderr)

        ws2 = Path(os.path.realpath(self._tmp.name)) / "ws_ok"
        ws2.mkdir()
        _seed_isolated_ws(ws2, break_engine=False, seed_cv=True)
        bad_inputs: list[tuple[bytes, str]] = [
            (b"", "NOMOS_HOOK_STDIN_EMPTY_FAIL_CLOSED"),
            (b"{" + b" " * (1024 * 1024 + 5) + b"}", "NOMOS_HOOK_STDIN_OVERSIZED_FAIL_CLOSED"),
            (b"\xff\xfe", "NOMOS_HOOK_STDIN_MALFORMED_FAIL_CLOSED"),
            (b"{not-json", "NOMOS_HOOK_STDIN_MALFORMED_FAIL_CLOSED"),
            (b"[" * 2000 + b"]" * 2000, "NOMOS_HOOK_STDIN_NOT_OBJECT_FAIL_CLOSED"),
            (b'{"a":' * 150000 + b"1" + b"}" * 150000, "NOMOS_HOOK_STDIN_MALFORMED_FAIL_CLOSED"),
            (b"[1, 2, 3]", "NOMOS_HOOK_STDIN_NOT_OBJECT_FAIL_CLOSED"),
        ]
        for raw, expected_code in bad_inputs:
            with self.subTest(expected=expected_code, size=len(raw)):
                p_agy = _run_hook(ws2, "pre_tool_gate.py", raw, "--protocol=antigravity")
                self.assertEqual(p_agy.returncode, 0, p_agy.stderr)
                out = json.loads(p_agy.stdout)
                self.assertEqual(out["decision"], "deny")
                self.assertEqual(out["reason"], expected_code)
                p_cc = _run_hook(ws2, "pre_tool_gate.py", raw)
                self.assertEqual(p_cc.returncode, 2)
                self.assertIn(expected_code.encode("utf-8"), p_cc.stderr)

    def test_03_post_tool_shadow_never_denies_and_skips_read_only_tools(self) -> None:
        _seed_isolated_ws(self.ws, break_engine=True, seed_cv=False)
        p_agy = _run_hook(self.ws, "post_tool_shadow.py", '{"toolCall":{"name":"write_to_file"}}', "--protocol=antigravity")
        self.assertEqual(p_agy.returncode, 0, p_agy.stderr)
        self.assertEqual(json.loads(p_agy.stdout), {})
        self.assertNotIn(b"deny", p_agy.stdout)
        p_cc = _run_hook(self.ws, "post_tool_shadow.py", '{"tool_name":"Write"}')
        self.assertEqual(p_cc.returncode, 2)
        self.assertNotIn(b"deny", p_cc.stdout)

        ws2 = Path(os.path.realpath(self._tmp.name)) / "ws_post_ro"
        ws2.mkdir()
        _seed_isolated_ws(ws2, break_engine=False, seed_cv=False)
        # Replace verify_and_self_heal with a boom probe so any call fails loudly
        il_path = ws2 / "engine" / "integrity_ledger.py"
        il_path.write_text(
            il_path.read_text(encoding="utf-8").replace(
                "def verify_and_self_heal(",
                "def _unused_orig_verify(",
            )
            + "\n    def verify_and_self_heal(self, *a, **kw):\n        raise RuntimeError('auto_restore_called')\n",
            encoding="utf-8",
        )
        for tool in READ_ONLY_TOOLS:
            with self.subTest(tool=tool):
                payload = json.dumps({"conversationId": "c1", "toolCall": {"name": tool, "args": {}}})
                p = _run_hook(ws2, "post_tool_shadow.py", payload, "--protocol=antigravity")
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(json.loads(p.stdout), {})
                self.assertNotIn(b"auto_restore_called", p.stderr)

        # Runtime error on non-read-only tool still emits {} and exit 0 under AGY, exit 2 under Claude Code
        p_err_agy = _run_hook(ws2, "post_tool_shadow.py", json.dumps({"toolCall": {"name": "write_to_file"}}), "--protocol=antigravity")
        self.assertEqual(p_err_agy.returncode, 0)
        self.assertEqual(json.loads(p_err_agy.stdout), {})
        self.assertIn(b"NOMOS_POST_TOOL_FAIL_CLOSED", p_err_agy.stderr)
        p_err_cc = _run_hook(ws2, "post_tool_shadow.py", json.dumps({"tool_name": "Write"}))
        self.assertEqual(p_err_cc.returncode, 2)
        self.assertNotIn(b"deny", p_err_cc.stdout)

    def test_04_stop_gate_continuation_termination_and_recursion_error(self) -> None:
        _seed_isolated_ws(self.ws, break_engine=False, seed_cv=True)
        noisy = "What a brilliant question! Great job!"
        p_cont = _run_hook(
            self.ws,
            "stop_gate.py",
            json.dumps({"continuationActive": True, "terminationReason": "NO_TOOL_CALL", "last_assistant_message": noisy}),
            "--protocol=antigravity",
        )
        self.assertEqual(p_cont.returncode, 0, p_cont.stderr)
        self.assertEqual(json.loads(p_cont.stdout), {"decision": "stop"})

        p_hook_act = _run_hook(
            self.ws,
            "stop_gate.py",
            json.dumps({"stop_hook_active": True, "terminationReason": "NO_TOOL_CALL", "last_assistant_message": noisy}),
            "--protocol=antigravity",
        )
        self.assertEqual(p_hook_act.returncode, 0, p_hook_act.stderr)
        self.assertEqual(json.loads(p_hook_act.stdout), {"decision": "stop"})

        p_term = _run_hook(
            self.ws,
            "stop_gate.py",
            json.dumps({"terminationReason": "MAX_STEPS", "last_assistant_message": noisy}),
            "--protocol=antigravity",
        )
        self.assertEqual(p_term.returncode, 0, p_term.stderr)
        self.assertEqual(json.loads(p_term.stdout), {"decision": "stop"})

        p_norm = _run_hook(
            self.ws,
            "stop_gate.py",
            json.dumps({"terminationReason": "NO_TOOL_CALL", "last_assistant_message": noisy}),
            "--protocol=antigravity",
        )
        self.assertEqual(p_norm.returncode, 0, p_norm.stderr)
        self.assertEqual(json.loads(p_norm.stdout)["decision"], "continue")

        p_rec = _run_hook(self.ws, "stop_gate.py", '{"a":' * 150000 + "1" + "}" * 150000, "--protocol=antigravity")
        self.assertEqual(p_rec.returncode, 0, p_rec.stderr)
        self.assertIn("decision", json.loads(p_rec.stdout))

        ws_broken = Path(os.path.realpath(self._tmp.name)) / "ws_stop_broken"
        ws_broken.mkdir()
        _seed_isolated_ws(ws_broken, break_engine=True, seed_cv=False)
        p_term_err = _run_hook(
            ws_broken,
            "stop_gate.py",
            json.dumps({"terminationReason": "USER_CANCEL"}),
            "--protocol=antigravity",
        )
        self.assertEqual(p_term_err.returncode, 0)
        self.assertEqual(json.loads(p_term_err.stdout)["decision"], "stop")

    def test_05_session_start_import_and_runtime_warnings(self) -> None:
        _seed_isolated_ws(self.ws, break_engine=True, seed_cv=False)
        p_imp = _run_hook(self.ws, "session_start.py", "{}", "--protocol=antigravity")
        self.assertEqual(p_imp.returncode, 0, p_imp.stderr)
        out = json.loads(p_imp.stdout)
        self.assertEqual(out, {"injectSteps": [{"systemMessage": {"systemMessage": "NOMOS_SESSION_START_WARNING: RuntimeError"}}]})
        p_imp_cc = _run_hook(self.ws, "session_start.py", "{}")
        self.assertEqual(p_imp_cc.returncode, 2)
        self.assertIn(b"NOMOS_SESSION_START_FAIL_CLOSED", p_imp_cc.stderr)

        ws_no_cv = Path(os.path.realpath(self._tmp.name)) / "ws_ss_nocv"
        ws_no_cv.mkdir()
        _seed_isolated_ws(ws_no_cv, break_engine=False, seed_cv=False)
        p_rt = _run_hook(ws_no_cv, "session_start.py", "{}", "--protocol=antigravity")
        self.assertEqual(p_rt.returncode, 0, p_rt.stderr)
        self.assertEqual(json.loads(p_rt.stdout), {"injectSteps": [{"systemMessage": {"systemMessage": "NOMOS_SESSION_START_WARNING: FileNotFoundError"}}]})

        ws_ok = Path(os.path.realpath(self._tmp.name)) / "ws_ss_ok"
        ws_ok.mkdir()
        _seed_isolated_ws(ws_ok, break_engine=False, seed_cv=True)
        p_ok = _run_hook(ws_ok, "session_start.py", "{}", "--protocol=antigravity")
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        self.assertEqual(json.loads(p_ok.stdout), {})

    def test_06_bad_utf8_and_oversized_stdin_contracts(self) -> None:
        _seed_isolated_ws(self.ws, break_engine=False, seed_cv=True)
        cases = (
            ("bad_utf8", b"\xff\xfe"),
            ("oversized", b"{" + b" " * (1024 * 1024 + 5) + b"}"),
        )
        for label, raw in cases:
            with self.subTest(hook="stop_gate.py", case=label):
                p_agy = _run_hook(self.ws, "stop_gate.py", raw, "--protocol=antigravity")
                self.assertEqual(p_agy.returncode, 0, p_agy.stderr)
                self.assertEqual(json.loads(p_agy.stdout), {"decision": "stop"})
                p_cc = _run_hook(self.ws, "stop_gate.py", raw)
                self.assertEqual(p_cc.returncode, 2)
                self.assertIn(b"NOMOS_STOP_GATE_FAIL_CLOSED", p_cc.stderr)
            with self.subTest(hook="post_tool_shadow.py", case=label):
                p_agy = _run_hook(self.ws, "post_tool_shadow.py", raw, "--protocol=antigravity")
                self.assertEqual(p_agy.returncode, 0, p_agy.stderr)
                self.assertEqual(json.loads(p_agy.stdout), {})
                self.assertNotIn(b"deny", p_agy.stdout)
                p_cc = _run_hook(self.ws, "post_tool_shadow.py", raw)
                self.assertEqual(p_cc.returncode, 2)
                self.assertIn(b"NOMOS_POST_TOOL_FAIL_CLOSED", p_cc.stderr)
            with self.subTest(hook="session_start.py", case=label):
                p_agy = _run_hook(self.ws, "session_start.py", raw, "--protocol=antigravity")
                self.assertEqual(p_agy.returncode, 0, p_agy.stderr)
                out = json.loads(p_agy.stdout)
                msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
                self.assertTrue(msg.startswith("NOMOS_SESSION_START_WARNING: "), out)
                p_cc = _run_hook(self.ws, "session_start.py", raw)
                self.assertEqual(p_cc.returncode, 2)
                self.assertIn(b"NOMOS_SESSION_START_FAIL_CLOSED", p_cc.stderr)


if __name__ == "__main__":
    unittest.main()
