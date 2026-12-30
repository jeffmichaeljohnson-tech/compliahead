"""Studio Git hook checks in isolated, temporary repositories."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center.initial_git_hooks import create_hooks, hook_conflict, roll_back_hooks, verify_installed_hooks

SCRIPTS = {"git_pre_commit_hook": "#!/bin/sh\nexit 0\n", "git_pre_push_hook": "#!/bin/sh\nexit 1\n"}


class TestStudioInitialGitHooks(unittest.TestCase):
    def setUp(self) -> None:
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home = Path(home.name).resolve()
        self.enterContext(mock.patch.dict(os.environ, {
            "HOME": str(self.home), "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "file",
            "GIT_CONFIG_GLOBAL": str(self.home / ".gitconfig"),
        }))
        for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_TEMPLATE_DIR", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"):
            os.environ.pop(name, None)
        self.root = self.home / "Project café"
        self.folder = self.root / ".git" / "hooks"
        self.git("init", "-q", str(self.root))

    def git(self, *args: str) -> None:
        subprocess.run(["git", *args], capture_output=True, check=True, timeout=5)

    def test_switch_projects_ignores_prior_repository_but_keeps_global_settings(self) -> None:
        prior = self.home / "prior"
        self.git("init", "-q", str(prior))
        owned = prior / ".git" / "hooks" / "pre-commit"
        owned.write_bytes(b"project-owned")
        with mock.patch.dict(os.environ, {"GIT_DIR": str(prior / ".git"), "GIT_WORK_TREE": str(prior)}):
            self.assertEqual(hook_conflict(prior), "GIT_HOOK_EXISTS")
            self.assertEqual(hook_conflict(self.root), "")
            created = {}
            create_hooks(self.root, SCRIPTS, created)
            verify_installed_hooks(self.root, created)
            roll_back_hooks(self.root, created)
            (self.home / ".gitconfig").write_text("[core]\n hooksPath = shared-hooks\n", encoding="utf-8")
            self.assertEqual(hook_conflict(self.root), "GIT_HOOKS_PATH_OVERRIDE")
        self.assertEqual(owned.read_bytes(), b"project-owned")
        self.assertFalse((prior / ".git" / "hooks" / "pre-push").exists())

    def test_explicit_local_default_path_would_block_gate_two(self) -> None:
        self.git("-C", str(self.root), "config", "core.hooksPath", ".git/hooks")
        self.assertEqual(hook_conflict(self.root), "GIT_HOOKS_PATH_OVERRIDE")

    def test_git_directory_for_another_worktree_is_refused(self) -> None:
        other = self.home / "other"
        other.mkdir()
        self.git("-C", str(self.root), "config", "core.worktree", str(other))
        self.assertEqual(hook_conflict(self.root), "GIT_HOOKS_PATH_UNCONFIRMED")

    def test_late_collision_preserves_the_project_hook(self) -> None:
        self.assertEqual(hook_conflict(self.root), "")
        push = self.folder / "pre-push"
        push.write_bytes(b"created after preflight")
        created = {}
        with self.assertRaises(FileExistsError):
            create_hooks(self.root, SCRIPTS, created)
        roll_back_hooks(self.root, created)
        self.assertEqual(push.read_bytes(), b"created after preflight")
        self.assertFalse((self.folder / "pre-commit").exists())

    def test_edit_before_checkpoint_preserved_on_rollback(self) -> None:
        created = {}
        create_hooks(self.root, SCRIPTS, created)
        push = self.folder / "pre-push"
        push.write_bytes(b"changed by project")
        with self.assertRaises((OSError, ValueError)):
            verify_installed_hooks(self.root, created)
        roll_back_hooks(self.root, created)
        self.assertEqual(push.read_bytes(), b"changed by project")
        self.assertFalse((self.folder / "pre-commit").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX executable permissions")
    def test_disabled_hook_preserved_on_rollback(self) -> None:
        created = {}
        create_hooks(self.root, SCRIPTS, created)
        push = self.folder / "pre-push"
        push.chmod(0o600)
        with self.assertRaises(OSError):
            verify_installed_hooks(self.root, created)
        roll_back_hooks(self.root, created)
        self.assertTrue(push.exists())
        self.assertFalse((self.folder / "pre-commit").exists())

    def test_hook_location_change_before_checkpoint_refused(self) -> None:
        created = {}
        create_hooks(self.root, SCRIPTS, created)
        self.git("-C", str(self.root), "config", "core.hooksPath", "custom-hooks")
        with self.assertRaises(OSError):
            verify_installed_hooks(self.root, created)
        roll_back_hooks(self.root, created)
        for name in ("pre-commit", "pre-push"):
            self.assertFalse((self.folder / name).exists())
