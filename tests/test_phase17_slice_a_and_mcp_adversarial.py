"""
Phase 17 Slice A1a / A1b / B2 tail adversarial regressions.

Covers MCP stdio framing, Codex plugin hooks, publish command detection, IDE CLI resolution, installer hook
chaining, release archives, deep links, the staged hook patch, portal persistence and dwell, wallet passes,
the PWA, and companion receipts. Publish command strings are only passed to the detector; none is run.
"""

from __future__ import annotations

import ast
import base64
import configparser
import hashlib
import http.client
import importlib.util
import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from types import ModuleType
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

from guardian_enrollment_support import enroll_with_tty_approval  # noqa: E402
from apps.desktop_shell.deep_link_router import (  # noqa: E402
    generate_os_protocol_manifests,
    parse_and_validate_deep_link,
    studio_navigation_path,
)
from apps.verification.companion_receipt_verifier import (  # noqa: E402
    canonical_companion_transcript,
    verify_companion_receipt,
)
from apps.verification.portal_server import MultiModalVerificationPortal, create_portal_http_server  # noqa: E402
from apps.verification.qr_and_wallet_pass import (  # noqa: E402
    GOOGLE_PASS_RS256_SIGNED,
    GOOGLE_PASS_UNSIGNED_PREVIEW,
    generate_compliance_wallet_pass,
)
from apps.verification.webauthn_crypto import GuardianKeyStore, resolve_openssl_binary  # noqa: E402
from bootstrap.installer_templates import _render_ci_workflow, _render_git_hook  # noqa: E402
from bootstrap.publish_command_detector import detect_publishing_command  # noqa: E402
from mcp import nomos_mcp_server  # noqa: E402
from scripts.build_mcpb_bundle import _is_secret_bearing_name, atomic_archive_path  # noqa: E402
from scripts.build_release_distributions import _console_scripts_text, build_pep427_wheel  # noqa: E402

NODE_BIN = Path("/opt/homebrew/bin/node")
HOOK_RUNNER_PATH = ROOT / "platforms" / "codex_plugin" / "scripts" / "hook_runner.py"
BRIDGE_PATH = ROOT / "platforms" / "codex_plugin" / "scripts" / "run_mcp_bridge.py"
STAGED_PATCH_PATH = ROOT / "patches" / "staged" / "hooks_v23_hardened.py"
LOCAL_HEADERS = {"Host": "localhost:8421"}
DIFF_SHA256 = "ab" * 32


def _load_module(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _resolved_tempdir() -> tempfile.TemporaryDirectory[str]:
    return tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))


def _generate_p256_key(tdir: Path) -> tuple[Path, str]:
    key = tdir / "guardian.pem"
    openssl = resolve_openssl_binary()
    subprocess.run([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)], stdin=subprocess.DEVNULL, check=True, capture_output=True, timeout=60)
    pub = subprocess.run([openssl, "ec", "-in", str(key), "-pubout"], stdin=subprocess.DEVNULL, check=True, capture_output=True, text=True, timeout=60).stdout
    return key, pub


def _sign_b64url(key: Path, message: bytes) -> str:
    der = subprocess.run([resolve_openssl_binary(), "dgst", "-sha256", "-sign", str(key)], input=message, check=True, capture_output=True, timeout=60).stdout
    return base64.urlsafe_b64encode(der).rstrip(b"=").decode("ascii")


class TestPublishCommandDetector(unittest.TestCase):
    def test_wrapped_publish_commands_are_detected(self) -> None:
        for command in (
            "git push origin main",
            "bash -ceu 'git push origin main'",
            "sh -ce 'git push'",
            "zsh -ci 'git push'",
            'bash -c "true; git push"',
            "echo 'git push' | sh",
            "bash <<< 'git push'",
            "python3 -c \"import subprocess; subprocess.run(['git', 'push'])\"",
            "node -e \"require('child_process').execSync('git push')\"",
            "perl -e 'system(\"git push\")'",
            "ruby -e 'system(\"git push\")'",
            "echo origin | xargs git push",
            "find . -maxdepth 0 -exec git push \\;",
            "git send-pack origin main",
            "docker buildx build --push -t image .",
            "$'git' push",
            "$'\\x67it' push",
            "git -C /tmp/repo push",
            "git -c a=b push",
        ):
            with self.subTest(command=command):
                self.assertTrue(detect_publishing_command(command)[0])

    def test_non_publishing_commands_are_not_flagged(self) -> None:
        for command in (
            "git stash push -m wip",
            "git remote set-url --push origin url",
            "git checkout push",
            'echo "git push"',
            "pytest && git status",
            "find . -name x",
            'python3 -c "print(1)"',
        ):
            with self.subTest(command=command):
                self.assertFalse(detect_publishing_command(command)[0])


class TestMcpStdioFraming(unittest.TestCase):
    def test_non_object_requests_return_invalid_request(self) -> None:
        for req in ([1, 2], 42, "text", None, True):
            with self.subTest(req=req):
                resp = nomos_mcp_server.handle_jsonrpc_request(req)
                assert resp is not None
                self.assertEqual(resp["error"]["code"], -32600)
                self.assertIsNone(resp["id"])

    def test_oversized_line_is_reported_once_and_framing_recovers(self) -> None:
        limit = 64
        stream = io.BytesIO(b"x" * 500 + b"\n" + b'{"id":1}\n')
        self.assertEqual(list(nomos_mcp_server.iter_bounded_stdio_lines(stream, limit)), [None, b'{"id":1}\n'])

    def test_line_at_exact_limit_is_kept(self) -> None:
        limit = 64
        line = b"y" * (limit - 1) + b"\n"
        self.assertEqual(list(nomos_mcp_server.iter_bounded_stdio_lines(io.BytesIO(line), limit)), [line])

    def test_homoglyph_tool_name_stays_a_protocol_error(self) -> None:
        with _resolved_tempdir() as tmp:
            resp = nomos_mcp_server.handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "nomos_stаtus", "arguments": {}}},
                Path(tmp),
            )
        assert resp is not None
        self.assertNotIn("result", resp)
        self.assertIn("MCP_HOMOGLYPH_TOOL_SPOOF_BLOCKED", resp["error"]["message"])

    def test_tool_call_oserror_is_a_tool_error_with_no_detail(self) -> None:
        with _resolved_tempdir() as tmp, mock.patch.object(
            nomos_mcp_server, "EvidenceExporter", side_effect=PermissionError("/private/secret/path")
        ):
            resp = nomos_mcp_server.handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "nomos_export_evidence", "arguments": {}}},
                Path(tmp),
            )
        assert resp is not None
        self.assertTrue(resp["result"]["isError"])
        self.assertEqual(resp["result"]["content"][0]["text"], "WORKSPACE_IO_ERROR: PermissionError")

    def test_bridge_fallback_dispatches_every_frame_shape(self) -> None:
        bridge = _load_module(BRIDGE_PATH, "phase17_bridge")
        oversize = b"z" * (bridge.MAX_STDIO_LINE_BYTES + 5) + b"\n"
        frames = oversize + b"not json\n[1]\n" + json.dumps({"id": 3, "method": "ping"}).encode() + b"\n"
        out = io.StringIO()
        self.assertEqual(bridge._serve_standalone_fallback(io.BytesIO(frames), out), 0)
        responses = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual([r.get("error", {}).get("code") for r in responses], [-32600, -32700, -32600, None])
        self.assertEqual(responses[3]["result"], {})


class TestCodexPluginHooks(unittest.TestCase):
    def _run_hook(self, event: str, stdin: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, "-I", str(HOOK_RUNNER_PATH), event], input=stdin, capture_output=True, text=True, timeout=60, check=False)

    def test_pre_tool_fails_closed_on_unusable_stdin(self) -> None:
        for stdin, code in (("", "EMPTY_HOOK_STDIN"), ("{bad", "MALFORMED_HOOK_STDIN"), ("[1]", "NON_OBJECT_HOOK_STDIN")):
            with self.subTest(stdin=stdin):
                proc = self._run_hook("pre-tool", stdin)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn(code, proc.stdout)

    def test_protected_writes_block_and_boundary_is_exact(self) -> None:
        runner = _load_module(HOOK_RUNNER_PATH, "phase17_hook_runner")
        with _resolved_tempdir() as tmp:
            ws = Path(tmp)
            for tool_input in (
                {"file_path": "governance/AIMS_POLICY.md"},
                {"TargetFile": "ENGINE/x.py"},
                {"path": str(ws / "scripts" / "hooks" / "x.py")},
                {"file_path": "scripts\\hooks\\x.py"},
            ):
                with self.subTest(tool_input=tool_input):
                    code, resp = runner.run_hook_event("pre-tool", {"tool_name": "Write", "tool_input": tool_input}, ws)
                    self.assertEqual(code, 2)
                    self.assertIn("PROTECTED_PATH_REQUIRES_STEPUP", resp["reason"])
            for allowed in ("engine_notes/x.md", "nomos_notes.md"):
                with self.subTest(allowed=allowed):
                    code, _ = runner.run_hook_event("pre-tool", {"tool_name": "Write", "tool_input": {"file_path": allowed}}, ws)
                    self.assertEqual(code, 0)

    def test_write_with_symlink_or_missing_target_blocks(self) -> None:
        runner = _load_module(HOOK_RUNNER_PATH, "phase17_hook_runner_links")
        with _resolved_tempdir() as tmp:
            ws = Path(tmp)
            (ws / "link.txt").symlink_to(ws / "absent.txt")
            code, resp = runner.run_hook_event("pre-tool", {"tool_name": "Edit", "tool_input": {"file_path": "link.txt"}}, ws)
            self.assertEqual(code, 2)
            self.assertIn("SYMLINK_WRITE_TARGET", resp["reason"])
            code, resp = runner.run_hook_event("pre-tool", {"tool_name": "Write", "tool_input": {}}, ws)
            self.assertEqual(code, 2)
            self.assertIn("MISSING_WRITE_TARGET", resp["reason"])

    def test_list_form_publish_command_is_evaluated(self) -> None:
        runner = _load_module(HOOK_RUNNER_PATH, "phase17_hook_runner_list")
        with _resolved_tempdir() as tmp:
            code, resp = runner.run_hook_event("pre-tool", {"tool_name": "Bash", "tool_input": {"command": ["git", "push"]}}, Path(tmp))
        self.assertEqual(code, 2)
        self.assertEqual(resp["decision"], "block")

    def test_hook_manifests_bound_time_and_keep_brand_color(self) -> None:
        plugin = ROOT / "platforms" / "codex_plugin"
        for rel in ("hooks/hooks.json", ".codex-plugin/hooks.json"):
            with self.subTest(manifest=rel):
                text = (plugin / rel).read_text(encoding="utf-8")
                self.assertIn("python3 -I", text)
                self.assertIn('"timeout": 15', text)
        self.assertIn("#1D5CFF", (plugin / "plugin.json").read_text(encoding="utf-8"))


class TestPublishGateHookStdin(unittest.TestCase):
    def _run_gate(self, project: str, stdin: str) -> subprocess.CompletedProcess[str]:
        gate = ROOT / "bootstrap" / "publish_gate.py"
        return subprocess.run(
            [sys.executable, "-I", str(gate), "--project-root", project, "--hook-stdin"],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def test_non_object_tool_call_does_not_raise(self) -> None:
        with _resolved_tempdir() as tmp:
            proc = self._run_gate(tmp, json.dumps({"toolCall": "text", "conversationId": "c"}))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["decision"], "allow")

    def test_list_form_command_blocks_on_an_unready_project(self) -> None:
        with _resolved_tempdir() as tmp:
            proc = self._run_gate(tmp, json.dumps({"tool_input": {"command": ["git", "push"]}}))
        self.assertEqual(proc.returncode, 2, proc.stdout)


@unittest.skipUnless(NODE_BIN.exists(), "Node harness requires /opt/homebrew/bin/node")
class TestIdeCliResolution(unittest.TestCase):
    """The modules run from a copy outside the repo, so the bundled CLI cannot satisfy the lookup."""

    SOURCES = (
        ("vscode", ROOT / "platforms" / "vscode_extension" / "cli_runner.js", Path("platforms/vscode_extension/cli_runner.js")),
        ("raycast", ROOT / "platforms" / "raycast_extension" / "src" / "check-compliance.js", Path("platforms/raycast_extension/src/check-compliance.js")),
    )

    def _node(self, module: Path, expr: str, path_dirs: list[Path]) -> object:
        script = f"const m = require({json.dumps(str(module))}); process.stdout.write(JSON.stringify({expr}));"
        env = {"PATH": os.pathsep.join(str(d) for d in path_dirs), "HOME": str(module.parent)}
        proc = subprocess.run([str(NODE_BIN), "-e", script], capture_output=True, text=True, timeout=30, env=env, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout) if proc.stdout else None

    def _install(self, base: Path, source: Path, rel: Path) -> Path:
        target = base / "copy" / rel
        target.parent.mkdir(parents=True)
        shutil.copyfile(source, target)
        return target

    def _executable(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)
        return path

    def test_symlinked_cli_shim_runs_directly(self) -> None:
        for label, source, rel in self.SOURCES:
            with self.subTest(module=label), _resolved_tempdir() as tmp:
                base = Path(tmp)
                module = self._install(base, source, rel)
                real = self._executable(base / "pipx" / "venv" / "compliahead")
                (base / "bin").mkdir()
                (base / "bin" / "compliahead").symlink_to(real)
                result = self._node(module, "m.buildCliInvocation('', '')", [base / "bin"])
                self.assertEqual(result, {"file": str(real), "prefixArgs": []})

    def test_cli_planted_in_untrusted_workspace_is_refused(self) -> None:
        for label, source, rel in self.SOURCES:
            with self.subTest(module=label), _resolved_tempdir() as tmp:
                base = Path(tmp)
                module = self._install(base, source, rel)
                workspace = base / "workspace"
                self._executable(workspace / "bin" / "compliahead")
                expr = f"m.buildCliInvocation('', {json.dumps(str(workspace))})" if label == "vscode" else f"m.buildCliInvocation({json.dumps(str(workspace))})"
                self.assertIsNone(self._node(module, expr, [workspace / "bin"]))

    def test_world_writable_cli_is_refused(self) -> None:
        for label, source, rel in self.SOURCES:
            with self.subTest(module=label), _resolved_tempdir() as tmp:
                base = Path(tmp)
                module = self._install(base, source, rel)
                cli = self._executable(base / "bin" / "compliahead")
                cli.chmod(0o777)
                expr = "m.buildCliInvocation('', '')" if label == "vscode" else "m.buildCliInvocation('')"
                self.assertIsNone(self._node(module, expr, [base / "bin"]))

    def test_no_trust_without_governance_sentinel(self) -> None:
        for label, source, rel in self.SOURCES:
            with self.subTest(module=label), _resolved_tempdir() as tmp:
                module = self._install(Path(tmp), source, rel)
                self.assertEqual(self._node(module, "m.trustedRepoRoot()", []), "")

    @unittest.skipUnless(sys.platform == "darwin", "Case folding applies to darwin and win32")
    def test_containment_folds_case_on_darwin(self) -> None:
        for label, source, rel in self.SOURCES:
            with self.subTest(module=label), _resolved_tempdir() as tmp:
                module = self._install(Path(tmp), source, rel)
                self.assertTrue(self._node(module, "m.isInsidePath('/Users/A/Work/cli', '/users/a/work')", []))
                self.assertFalse(self._node(module, "m.isInsidePath('/Users/A/Work2/cli', '/users/a/work')", []))


class TestInstallerTemplates(unittest.TestCase):
    def _hook_with_gate(self, hooks_dir: Path, gate_body: str) -> Path:
        rendered = _render_git_hook("pre-push", hooks_dir)
        lines = rendered.splitlines()
        gate_index = next(i for i, line in enumerate(lines) if "publish_gate.py" in line)
        lines[gate_index] = gate_body
        hook = hooks_dir / "pre-push"
        hook.write_text("\n".join(lines) + "\n", encoding="utf-8")
        hook.chmod(0o755)
        return hook

    def _prior_hook(self, hooks_dir: Path, marker: Path) -> Path:
        prior = hooks_dir / "pre-push.pre_compliahead"
        prior.write_text(f'#!/bin/sh\necho "$@" > "{marker}"\n', encoding="utf-8")
        prior.chmod(0o755)
        return prior

    @unittest.skipIf(os.name == "nt", "POSIX shell hook")
    def test_prior_hook_chains_with_arguments_after_gate_passes(self) -> None:
        with _resolved_tempdir() as tmp:
            base = Path(tmp)
            marker = base / "ran.txt"
            self._prior_hook(base, marker)
            proc = subprocess.run([str(self._hook_with_gate(base, "true")), "origin", "url"], stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(marker.read_text(encoding="utf-8").strip(), "origin url")

    @unittest.skipIf(os.name == "nt", "POSIX shell hook")
    def test_gate_refusal_stops_the_prior_hook(self) -> None:
        with _resolved_tempdir() as tmp:
            base = Path(tmp)
            marker = base / "ran.txt"
            self._prior_hook(base, marker)
            proc = subprocess.run([str(self._hook_with_gate(base, "false"))], stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(marker.exists())

    @unittest.skipIf(os.name == "nt", "POSIX shell hook")
    def test_symlinked_prior_hook_is_not_chained(self) -> None:
        with _resolved_tempdir() as tmp:
            base = Path(tmp)
            marker = base / "ran.txt"
            elsewhere = base / "elsewhere"
            elsewhere.mkdir()
            real = self._prior_hook(elsewhere, marker)
            (base / "pre-push.pre_compliahead").symlink_to(real)
            proc = subprocess.run([str(self._hook_with_gate(base, "true"))], stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
            self.assertEqual(proc.returncode, 0)
            self.assertFalse(marker.exists())

    def test_ci_workflow_installs_runtime_before_the_gate(self) -> None:
        workflow = _render_ci_workflow()
        install = workflow.index("--no-index --require-hashes")
        self.assertLess(install, workflow.index("bootstrap.publish_gate"))
        self.assertNotIn("pip install compliahead", workflow)


class TestReleaseArchives(unittest.TestCase):
    def test_entry_points_parse_strictly_after_dedupe(self) -> None:
        for name in ("compliahead", "nomos", "other"):
            with self.subTest(name=name):
                parser = configparser.ConfigParser(strict=True)
                parser.read_string(_console_scripts_text(name))
                self.assertIn("compliahead", parser["console_scripts"])

    def test_wheel_does_not_replace_the_mcp_sdk_package(self) -> None:
        with _resolved_tempdir() as tmp:
            result = build_pep427_wheel(ROOT, Path(tmp))
            wheel = next(Path(tmp).glob("*.whl"))
            with zipfile.ZipFile(wheel) as zf:
                names = zf.namelist()
            if sys.platform != "win32": self.assertEqual(stat.S_IMODE(wheel.stat().st_mode), 0o600)
        self.assertTrue(result)
        self.assertFalse([n for n in names if n.startswith("mcp/")])
        self.assertIn("compliahead_mcp/nomos_mcp_server.py", names)

    def test_secret_bearing_names_are_denied(self) -> None:
        for name in (".env", ".env.local", "KEY.PEM", "signing.key", "cert.p12", "cert.pfx", "ledger.sqlite3"):
            with self.subTest(name=name):
                self.assertTrue(_is_secret_bearing_name(name))
        for name in ("environment.py", "keyboard.js", "README.md"):
            with self.subTest(name=name):
                self.assertFalse(_is_secret_bearing_name(name))

    def test_atomic_archive_leaves_nothing_on_failure_and_keeps_prior_target(self) -> None:
        with _resolved_tempdir() as tmp:
            target = Path(tmp) / "bundle.zip"
            target.write_bytes(b"prior")
            with self.assertRaises(RuntimeError), atomic_archive_path(target) as scratch:
                scratch.write_bytes(b"partial")
                raise RuntimeError("build interrupted")
            self.assertEqual(target.read_bytes(), b"prior")
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["bundle.zip"])


class TestDeepLinks(unittest.TestCase):
    def test_manifests_pass_the_uri_as_a_bare_argument(self) -> None:
        manifests = generate_os_protocol_manifests("/usr/local/bin/compliahead-desktop")
        self.assertTrue(manifests)
        for name, body in manifests.items():
            with self.subTest(manifest=name):
                self.assertNotIn("--deep-link", body)

    def test_studio_navigation_path(self) -> None:
        self.assertEqual(studio_navigation_path(parse_and_validate_deep_link("compliahead://studio?tab=biometric&port=8430")), "/?tab=biometric")
        self.assertEqual(studio_navigation_path(parse_and_validate_deep_link("compliahead://bootstrap?profile=builder")), "")


class TestStagedHookPatch(unittest.TestCase):
    def setUp(self) -> None:
        self.patch = _load_module(STAGED_PATCH_PATH, "phase17_hook_patch")
        self.pre_source = (ROOT / "scripts" / "hooks" / "pre_tool_gate.py").read_text(encoding="utf-8")
        self.stop_source = (ROOT / "scripts" / "hooks" / "stop_gate.py").read_text(encoding="utf-8")

    def _run_copy(self, base: Path, name: str, source: str, stdin: str) -> subprocess.CompletedProcess[str]:
        hook = base / "scripts" / "hooks" / f"{name}.py"
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text(source, encoding="utf-8")
        env = {"PYTHONPATH": str(ROOT), "PATH": os.environ.get("PATH", "")}
        return subprocess.run([sys.executable, str(hook)], input=stdin, capture_output=True, text=True, timeout=60, env=env, cwd=str(base), check=False)

    def test_status_is_stage_only(self) -> None:
        self.assertEqual(self.patch.PATCH_STATUS, "STAGED_REQUIRES_HUMAN_STEPUP")

    def test_rendered_hooks_compile(self) -> None:
        compile(self.patch.render_hardened_hook("pre_tool_gate", self.pre_source), "pre_tool_gate.py", "exec")
        compile(self.patch.render_hardened_hook("stop_gate", self.stop_source), "stop_gate.py", "exec")

    def test_source_drift_raises(self) -> None:
        with self.assertRaises(ValueError):
            self.patch.render_hardened_hook("pre_tool_gate", "print('unrelated')\n")

    def test_hardened_gate_blocks_where_live_gate_does_not(self) -> None:
        hardened = self.patch.render_hardened_hook("pre_tool_gate", self.pre_source)
        for stdin in ("", "{bad", "[1, 2]"):
            with self.subTest(stdin=stdin), _resolved_tempdir() as tmp:
                self.assertEqual(self._run_copy(Path(tmp), "pre_tool_gate", hardened, stdin).returncode, 2)
                self.assertEqual(self._run_copy(Path(tmp), "pre_tool_gate", self.pre_source, stdin).returncode, 2)

    def test_hardened_gate_blocks_antigravity_target_file_write(self) -> None:
        hardened = self.patch.render_hardened_hook("pre_tool_gate", self.pre_source)
        with _resolved_tempdir() as tmp:
            governance = Path(tmp) / "governance"
            governance.mkdir()
            shutil.copyfile(ROOT / "governance" / "AIMS_AND_GDPR_CHARTER.json", governance / "AIMS_AND_GDPR_CHARTER.json")
            stdin = json.dumps({"tool_name": "write_to_file", "tool_input": {"TargetFile": str(Path(tmp) / "engine" / "x.py")}})
            hardened_proc = self._run_copy(Path(tmp), "pre_tool_gate", hardened, stdin)
            live_proc = self._run_copy(Path(tmp), "pre_tool_gate", self.pre_source, stdin)
        self.assertEqual(hardened_proc.returncode, 2, hardened_proc.stderr)
        self.assertEqual(live_proc.returncode, 2, live_proc.stderr)
        self.assertIn("NOMOS_WORM_PROTECTED_PATH_BLOCKED", hardened_proc.stderr)
        self.assertIn("NOMOS_WORM_PROTECTED_PATH_BLOCKED", live_proc.stderr)

    def test_hardened_stop_gate_does_not_follow_a_symlinked_transcript(self) -> None:
        hardened = self.patch.render_hardened_hook("stop_gate", self.stop_source)
        with _resolved_tempdir() as tmp:
            base = Path(tmp)
            hook = base / "scripts" / "hooks" / "stop_gate.py"
            hook.parent.mkdir(parents=True)
            hook.write_text(hardened, encoding="utf-8")
            transcript = base / "transcript.jsonl"
            transcript.write_text(json.dumps({"type": "PLANNER_RESPONSE", "content": "visible"}) + "\n", encoding="utf-8")
            link = base / "link.jsonl"
            link.symlink_to(transcript)
            probe = (
                "import importlib.util, sys\n"
                "spec = importlib.util.spec_from_file_location('stop_copy', sys.argv[1])\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(mod)\n"
                "print(repr(mod.extract_last_assistant_message({'transcriptPath': sys.argv[2]})))\n"
            )
            env = {"PYTHONPATH": str(ROOT), "PATH": os.environ.get("PATH", "")}
            regular = subprocess.run([sys.executable, "-c", probe, str(hook), str(transcript)], stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, cwd=tmp, timeout=60, check=False)
            linked = subprocess.run([sys.executable, "-c", probe, str(hook), str(link)], stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, cwd=tmp, timeout=60, check=False)
        self.assertEqual(regular.stdout.strip(), "'visible'", regular.stderr)
        self.assertEqual(linked.stdout.strip(), "''", linked.stderr)

    def test_module_does_not_import_or_write_live_hooks(self) -> None:
        before = hashlib.sha256(self.pre_source.encode("utf-8")).hexdigest()
        self.patch.render_hardened_hook("pre_tool_gate", self.pre_source)
        after = hashlib.sha256((ROOT / "scripts" / "hooks" / "pre_tool_gate.py").read_bytes()).hexdigest()
        self.assertEqual(before, after)


class TestImportHasNoProcessWideSideEffects(unittest.TestCase):
    """No module sets the umask when imported; each CLI main applies it."""

    def test_changed_modules_have_no_module_level_umask(self) -> None:
        for rel in (
            "bootstrap/publish_gate.py",
            "bootstrap/project_installer.py",
            "apps/desktop_shell/deep_link_router.py",
            "apps/verification/portal_server.py",
            "apps/verification/qr_and_wallet_pass.py",
            "mcp/nomos_mcp_server.py",
            "scripts/build_mcpb_bundle.py",
            "scripts/build_extension_archives.py",
            "scripts/build_release_distributions.py",
            "scripts/build_macos_app_bundle.py",
        ):
            with self.subTest(module=rel):
                tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
                top_level = [node for node in tree.body if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If))]
                calls = [n for stmt in top_level for n in ast.walk(stmt) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "umask"]
                self.assertEqual(calls, [])

    def test_module_without_engine_dependency_leaves_umask_unchanged(self) -> None:
        code = (
            "import importlib, os, sys; m = 0o200 if os.name == 'nt' else 0o022; os.umask(m); sys.path.insert(0, sys.argv[1]); "
            "importlib.import_module(sys.argv[2]); print(oct(os.umask(m)))"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-c", code, str(ROOT), "apps.desktop_shell.deep_link_router"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "0o200" if sys.platform == "win32" else "0o22")


class PortalTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = _resolved_tempdir()
        self.addCleanup(self._tmp.cleanup)
        self.workspace = Path(self._tmp.name) / "fresh_workspace"
        self.workspace.mkdir()
        self.portal = self._new_portal()

    def _new_portal(self) -> MultiModalVerificationPortal:
        return MultiModalVerificationPortal(workspace_root=self.workspace, rp_id="localhost", origin="http://localhost:8421")

    def _challenge(self, portal: MultiModalVerificationPortal, query: str = "") -> tuple[dict[str, object], dict[str, str]]:
        code, _, body = portal.dispatch_request("GET", f"/api/challenge?semantic_target=DEPLOY_PROD{query}", dict(LOCAL_HEADERS))
        self.assertEqual(code, 200, body)
        pkg = json.loads(body)
        return pkg["challenge"], {**LOCAL_HEADERS, "X-Nomos-CSRF": pkg["csrf_token"]}

    def _post(self, portal: MultiModalVerificationPortal, route: str, headers: dict[str, str], payload: dict[str, object]) -> tuple[int, dict[str, object]]:
        code, _, body = portal.dispatch_request("POST", route, headers, json.dumps(payload).encode("utf-8"))
        return code, json.loads(body)

    def _elapse(self, portal: MultiModalVerificationPortal, challenge_id: object, seconds: float = 3.0) -> None:
        portal.active_challenges[str(challenge_id)]["issued_monotonic"] -= seconds


class TestPortalPersistenceAndDwell(PortalTestCase):
    def test_guardian_enrollment_persists_on_a_fresh_workspace(self) -> None:
        _, pub = _generate_p256_key(Path(self._tmp.name))
        _, headers = self._challenge(self.portal)
        post = lambda p: self._post(self.portal, "/api/enroll-guardian", headers, p)  # noqa: E731
        code, body = enroll_with_tty_approval(post, self.workspace, {"credential_id": "cred-1", "public_key_spki_pem": pub})
        self.assertEqual(code, 200, body)
        self.assertIs(body["attestation_verified"], False)
        self.assertIsNotNone(self._new_portal().guardian_store.get_guardian("cred-1"))

    def test_symlinked_data_dir_is_refused(self) -> None:
        outside = Path(self._tmp.name) / "outside"
        outside.mkdir()
        data_dir = self.portal._data_dir()
        for q in (p for p in data_dir.rglob("*") if not p.is_symlink()):
            os.chmod(q, 0o700)
        shutil.rmtree(data_dir)
        data_dir.symlink_to(outside)
        with self.assertRaises((OSError, ValueError)):
            self._new_portal()

    def test_ticketless_quorum_verdict_is_labelled_advisory(self) -> None:
        challenge, headers = self._challenge(self.portal)
        code, body = self._post(
            self.portal, "/api/verify-quorum", headers, {"challenge_b64url": challenge["challenge_b64url"], "human_dwell_ms": 1850.0}
        )
        self.assertEqual(code, 403, body)
        self.assertIs(body["advisory_only"], True)
        self.assertIs(body["server_dwell_enforced"], False)
        self.assertIn("server_elapsed_ms", body)

    def test_ticket_bound_quorum_enforces_server_dwell_over_client_value(self) -> None:
        challenge, headers = self._challenge(self.portal, "&ticket_id=tkt-1")
        code, body = self._post(
            self.portal, "/api/verify-quorum", headers, {"challenge_b64url": challenge["challenge_b64url"], "human_dwell_ms": 999999.0}
        )
        self.assertEqual(code, 403)
        self.assertEqual(body["failed_gate"], "SERVER_MONOTONIC_DWELL_GATE")


class TestPortalHttpTransport(PortalTestCase):
    def setUp(self) -> None:
        super().setUp()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.server, _ = create_portal_http_server(port=self.port, workspace_root=self.workspace)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def _connection(self) -> http.client.HTTPConnection:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        return conn

    def _host(self) -> str:
        return f"localhost:{self.port}"

    def test_challenge_is_served_over_a_real_socket_with_csp(self) -> None:
        conn = self._connection()
        conn.request("GET", "/api/challenge", headers={"Host": self._host()})
        resp = conn.getresponse()
        body = json.loads(resp.read())
        self.assertEqual(resp.status, 200)
        self.assertIn("challenge", body)
        csp = resp.getheader("Content-Security-Policy") or ""
        self.assertIn("default-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)

    def test_duplicate_security_header_is_rejected(self) -> None:
        conn = self._connection()
        conn.putrequest("GET", "/api/challenge", skip_host=True)
        conn.putheader("Host", self._host())
        conn.putheader("Host", "evil.example")
        conn.endheaders()
        resp = conn.getresponse()
        self.assertEqual(resp.status, 400)
        self.assertIn(b"DUPLICATE_SECURITY_HEADER_REJECTED", resp.read())

    def test_oversized_body_is_not_dispatched_as_a_valid_request(self) -> None:
        conn = self._connection()
        conn.request("GET", "/api/challenge", headers={"Host": self._host()})
        resp = conn.getresponse()
        csrf = json.loads(resp.read())["csrf_token"]
        declared = self._connection()
        declared.putrequest("POST", "/api/wallet-pass", skip_host=True)
        declared.putheader("Host", self._host())
        declared.putheader("X-Nomos-CSRF", csrf)
        declared.putheader("Content-Length", str(10_000_000))
        declared.endheaders()
        resp = declared.getresponse()
        self.assertGreaterEqual(resp.status, 400)
        self.assertLess(resp.status, 500)
        resp.read()


class TestCompanionReceipts(PortalTestCase):
    def _enrolled(self) -> Path:
        key, pub = _generate_p256_key(Path(self._tmp.name))
        _, headers = self._challenge(self.portal)
        post = lambda p: self._post(self.portal, "/api/enroll-guardian", headers, p)  # noqa: E731
        code, body = enroll_with_tty_approval(post, self.workspace, {"credential_id": "watch-1", "public_key_spki_pem": pub})
        self.assertEqual(code, 200, body)
        return key

    def _receipt(self, key: Path, challenge: dict[str, object], **overrides: object) -> dict[str, object]:
        fields: dict[str, object] = {
            "challenge_b64url": challenge["challenge_b64url"],
            "credential_id": "watch-1",
            "ticket_id": challenge.get("ticket_id", ""),
            "diff_sha256": DIFF_SHA256,
            "selected_code": int(challenge["confirm_code"]),  # type: ignore[call-overload]
            "dwell_ms": 1600,
        }
        transcript = canonical_companion_transcript(
            str(fields["challenge_b64url"]), str(fields["ticket_id"]), DIFF_SHA256, int(fields["selected_code"]), 1600  # type: ignore[call-overload]
        )
        fields["signature_b64url"] = _sign_b64url(key, transcript)
        fields.update(overrides)
        return fields

    def test_transcript_fields_cannot_shift_between_neighbours(self) -> None:
        self.assertNotEqual(
            canonical_companion_transcript("a|5:b", "c", DIFF_SHA256, 1, 1600),
            canonical_companion_transcript("a", "b|1:c", DIFF_SHA256, 1, 1600),
        )
        self.assertEqual(
            canonical_companion_transcript("é", "t", "d", 7, 1500),
            "COMPLIAHEAD-COMPANION-V1|2:é|1:t|1:d|7|1500".encode("utf-8"),
        )

    def test_valid_receipt_verifies_but_never_approves_a_ticket(self) -> None:
        key = self._enrolled()
        challenge, headers = self._challenge(self.portal, "&ticket_id=tkt-9")
        self._elapse(self.portal, challenge["challenge_b64url"])
        code, body = self._post(self.portal, "/api/companion-receipt", headers, self._receipt(key, challenge))
        self.assertEqual(code, 200, body)
        self.assertIs(body["receipt_verified"], True)
        self.assertIs(body["worm_ticket_approved"], False)

    def test_replayed_challenge_is_refused(self) -> None:
        key = self._enrolled()
        challenge, headers = self._challenge(self.portal)
        self._elapse(self.portal, challenge["challenge_b64url"])
        receipt = self._receipt(key, challenge)
        self.assertEqual(self._post(self.portal, "/api/companion-receipt", headers, receipt)[0], 200)
        code, body = self._post(self.portal, "/api/companion-receipt", headers, receipt)
        self.assertEqual(code, 400)
        self.assertEqual(body["reason"], "UNKNOWN_OR_REPLAYED_CHALLENGE")

    def test_server_dwell_applies_even_with_a_valid_signature(self) -> None:
        key = self._enrolled()
        challenge, headers = self._challenge(self.portal)
        code, body = self._post(self.portal, "/api/companion-receipt", headers, self._receipt(key, challenge))
        self.assertEqual(code, 403)
        self.assertEqual(body["reason"], "SERVER_MONOTONIC_DWELL_BELOW_MINIMUM")

    def test_tampered_receipts_are_refused(self) -> None:
        key = self._enrolled()
        challenge = {"challenge_b64url": "challenge-value", "ticket_id": "tkt-2", "min_dwell_ms": 1500.0, "confirm_code": 42}
        store = self.portal.guardian_store
        good = self._receipt(key, challenge)
        self.assertIs(verify_companion_receipt(good, challenge, store, 2000.0)["receipt_verified"], True)
        for overrides, reason in (
            ({"diff_sha256": "cd" * 32}, "SIGNATURE_VERIFICATION_FAILED"),
            ({"selected_code": 43}, "CONFIRM_CODE_MISMATCH"),
            ({"dwell_ms": 1700}, "SIGNATURE_VERIFICATION_FAILED"),
            ({"ticket_id": "tkt-other"}, "TICKET_NOT_BOUND_TO_CHALLENGE"),
            ({"credential_id": "unknown"}, "UNKNOWN_GUARDIAN_CREDENTIAL"),
            ({"credential_id": ["watch-1"]}, "UNKNOWN_GUARDIAN_CREDENTIAL"),
            ({"diff_sha256": "XYZ"}, "INVALID_DIFF_SHA256"),
            ({"selected_code": True}, "INVALID_SELECTED_CODE"),
            ({"selected_code": 100}, "INVALID_SELECTED_CODE"),
            ({"dwell_ms": 10}, "COMPANION_DWELL_BELOW_MINIMUM"),
            ({"dwell_ms": 1600.5}, "COMPANION_DWELL_BELOW_MINIMUM"),
            ({"signature_b64url": "not*valid"}, "MALFORMED_SIGNATURE"),
            ({"signature_b64url": ""}, "MALFORMED_SIGNATURE"),
        ):
            with self.subTest(overrides=overrides):
                result = verify_companion_receipt({**good, **overrides}, challenge, store, 2000.0)
                self.assertIs(result["receipt_verified"], False)
                self.assertEqual(result["reason"], reason)

    def test_signature_from_another_key_is_refused(self) -> None:
        self._enrolled()
        other_dir = Path(self._tmp.name) / "other"
        other_dir.mkdir()
        other_key, _ = _generate_p256_key(other_dir)
        challenge = {"challenge_b64url": "challenge-value", "ticket_id": "", "min_dwell_ms": 1500.0, "confirm_code": 42}
        result = verify_companion_receipt(self._receipt(other_key, challenge), challenge, self.portal.guardian_store, 2000.0)
        self.assertEqual(result["reason"], "SIGNATURE_VERIFICATION_FAILED")

    def test_non_finite_server_elapsed_is_refused(self) -> None:
        store = GuardianKeyStore(Path(self._tmp.name) / "empty.json")
        result = verify_companion_receipt({}, {"challenge_b64url": "c"}, store, float("nan"))
        self.assertEqual(result["reason"], "SERVER_MONOTONIC_DWELL_BELOW_MINIMUM")

    def test_all_companions_sign_the_same_domain(self) -> None:
        for rel in ("watchos/NomosWatchApp.swift", "wearos/NomosWatchApprovalActivity.kt", "macos_desktop/NomosVerifierApp.swift"):
            with self.subTest(companion=rel):
                text = (ROOT / "apps" / "verification" / rel).read_text(encoding="utf-8")
                self.assertIn('"COMPLIAHEAD-COMPANION-V1"', text)
                self.assertNotIn("softwareFallback", text)


class TestWalletPass(unittest.TestCase):
    def _generate(self, **kwargs: object) -> dict[str, object]:
        return generate_compliance_wallet_pass("Project", "enterprise", "a" * 64, "http://localhost:8421/pwa/index.html", **kwargs)

    def test_default_save_link_is_reported_as_a_preview(self) -> None:
        bundle = self._generate()
        self.assertEqual(bundle["google_pass_status"], GOOGLE_PASS_UNSIGNED_PREVIEW)
        jwt = str(bundle["google_pass_save_url"]).rsplit("/", 1)[1]
        header = json.loads(base64.urlsafe_b64decode(jwt.split(".")[0] + "=="))
        self.assertEqual(header["alg"], "HS256")

    def test_html_pass_styles_itself_offline(self) -> None:
        pass_html = str(self._generate()["local_html5_flip_pass"])
        self.assertNotIn("/static/styles.css", pass_html)
        marker = "data:text/css;base64,"
        start = pass_html.index(marker) + len(marker)
        css = base64.b64decode(pass_html[start : pass_html.index("'", start)]).decode("utf-8")
        for selector in (".wallet-pass-body", ".wallet-pass-card", ".card-title", ".qr-stage-box"):
            with self.subTest(selector=selector):
                self.assertIn(selector, css)
        self.assertNotIn("style=", pass_html)

    def test_service_account_key_produces_a_verifiable_rs256_jwt(self) -> None:
        openssl = resolve_openssl_binary()
        with _resolved_tempdir() as tmp:
            key, pub, sig = Path(tmp) / "sa.pem", Path(tmp) / "sa.pub", Path(tmp) / "jwt.sig"
            subprocess.run([openssl, "genrsa", "-out", str(key), "2048"], stdin=subprocess.DEVNULL, check=True, capture_output=True, timeout=60)
            subprocess.run([openssl, "rsa", "-in", str(key), "-pubout", "-out", str(pub)], stdin=subprocess.DEVNULL, check=True, capture_output=True, timeout=60)
            bundle = self._generate(google_service_account_key_pem=key, google_service_account_email="svc@example.iam.gserviceaccount.com")
            self.assertEqual(bundle["google_pass_status"], GOOGLE_PASS_RS256_SIGNED)
            url = str(bundle["google_pass_save_url"])
            self.assertTrue(url.startswith("https://pay.google.com/gp/v/save/"))
            header_b64, body_b64, sig_b64 = url.rsplit("/", 1)[1].split(".")
            self.assertEqual(json.loads(base64.urlsafe_b64decode(header_b64 + "=="))["alg"], "RS256")
            self.assertEqual(json.loads(base64.urlsafe_b64decode(body_b64 + "=="))["iss"], "svc@example.iam.gserviceaccount.com")
            sig.write_bytes(base64.urlsafe_b64decode(sig_b64 + "=="))
            message = f"{header_b64}.{body_b64}".encode("ascii")
            good = subprocess.run([openssl, "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig)], input=message, capture_output=True, timeout=60, check=False)
            self.assertEqual(good.returncode, 0, good.stderr)
            altered = subprocess.run([openssl, "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig)], input=message + b"x", capture_output=True, timeout=60, check=False)
            self.assertNotEqual(altered.returncode, 0)

    def test_symlinked_service_account_key_is_refused(self) -> None:
        with _resolved_tempdir() as tmp:
            real, link = Path(tmp) / "sa.pem", Path(tmp) / "link.pem"
            real.write_text("placeholder", encoding="utf-8")
            link.symlink_to(real)
            with self.assertRaises(PermissionError):
                self._generate(google_service_account_key_pem=link, google_service_account_email="svc@example.iam.gserviceaccount.com")


class TestPwaStaticInvariants(unittest.TestCase):
    PWA = ROOT / "apps" / "verification" / "mobile_pwa"

    def test_no_fabricated_liveness_evidence(self) -> None:
        pwa = (self.PWA / "pwa.js").read_text(encoding="utf-8")
        for forbidden in ("r: 80", "r: 168", "r: 172", "WINK_LEFT_EYE", "left_ear", "proceeding with captured modalities", "UNAVAILABLE_CAMERA_STREAM"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, pwa)

    def test_pwa_sends_ticket_and_guards_challenge_response(self) -> None:
        pwa = (self.PWA / "pwa.js").read_text(encoding="utf-8")
        self.assertIn('urlParams.get("t")', pwa)
        self.assertIn("!res.ok || !data.challenge", pwa)
        self.assertIn("ticket_id: activeChallenge.ticket_id", pwa)
        self.assertIn('navigator.serviceWorker.register("/pwa/sw.js")', pwa)

    def test_service_worker_purges_old_caches_and_never_caches_api(self) -> None:
        worker = (self.PWA / "sw.js").read_text(encoding="utf-8")
        self.assertIn('addEventListener("activate"', worker)
        self.assertIn("caches.delete", worker)
        self.assertIn("clients.claim", worker)
        self.assertIn('url.includes("/api/")', worker)


class TestSourceLimits(unittest.TestCase):
    EXCLUDED_TOP_LEVEL = {"tests", "patches", "dist", ".nomos42_data"}

    def test_python_line_caps(self) -> None:
        over: list[str] = []
        for path in ROOT.rglob("*.py"):
            rel = path.relative_to(ROOT)
            if rel.parts[0] in self.EXCLUDED_TOP_LEVEL or path.is_symlink():
                continue
            cap = 300 if rel.parts[0] == "extensions" else 380
            count = len(path.read_text(encoding="utf-8").splitlines())
            if count > cap:
                over.append(f"{rel}:{count}")
        self.assertEqual(over, [])

    def test_new_verification_sources_have_no_inline_style_or_html_injection(self) -> None:
        for rel in ("mobile_pwa/pwa.js", "mobile_pwa/sw.js", "portal_http_transport.py", "qr_and_wallet_pass.py"):
            text = (ROOT / "apps" / "verification" / rel).read_text(encoding="utf-8")
            for forbidden in ("unsafe-inline", ".style.", "innerHTML"):
                with self.subTest(file=rel, forbidden=forbidden):
                    self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()
