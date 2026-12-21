"""
CompliAhead Publishing Command Detector & Deterministic Tree Hasher.

Detects deployment, publish, and release commands across package ecosystems,
nested subshell expressions, shell `-c` / `eval` / `python -m` invocations,
background `&` segments, and runner wrappers, plus 64 KiB streaming SHA-256 tree digests.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bootstrap.publish_shell_parser import _is_git_publish, _split_shell_segments
from bootstrap.repo_recon import IGNORED_SCAN_DIRS

inferred_anger_or_yelling: bool = False

PUBLISHING_COMMAND_PATTERNS: dict[str, tuple[tuple[str, ...], ...]] = {
    "git_push": (("git", "push"),),
    "github_release": (
        ("gh", "release", "create"),
        ("gh", "release", "upload"),
        ("gh", "release", "edit"),
        ("docker", "push"),
        ("docker", "image", "push"),
    ),
    "vercel_netlify": (
        ("vercel", "--prod"),
        ("vercel", "deploy"),
        ("netlify", "deploy"),
        ("wrangler", "deploy"),
        ("wrangler", "publish"),
    ),
    "npm_pypi_registry": (
        ("npm", "publish"),
        ("pnpm", "publish"),
        ("yarn", "publish"),
        ("bun", "publish"),
        ("twine", "upload"),
        ("poetry", "publish"),
        ("uv", "publish"),
        ("flit", "publish"),
        ("cargo", "publish"),
    ),
    "supabase_cloud": (
        ("supabase", "db", "push"),
        ("supabase", "functions", "deploy"),
    ),
    "social_video_platforms": (
        ("youtube-upload",),
        ("tiktok-uploader",),
        ("yt-upload",),
        ("social-upload",),
        ("reels-upload",),
    ),
}

FORBIDDEN_COMMERCIAL_LICENSES: tuple[str, ...] = (
    "agpl-3.0",
    "gpl-3.0",
    "sspl-1.0",
    "cc-by-nc",
    "bfl-nc-1.0",
    "suno-free-nc",
)

VERCEL_NON_DEPLOY_SUBCOMMANDS: frozenset[str] = frozenset(
    {"dev", "env", "ls", "list", "logs", "login", "logout", "whoami", "pull", "link", "inspect", "help"}
)


@dataclass(frozen=True)
class PublishReadinessContract:
    allowed: bool
    is_publishing_command: bool
    matched_publishing_surface: str
    compliance_tier: str
    readiness_score_pct: float
    blocking_reasons: tuple[str, ...]
    remediations: tuple[str, ...]
    notifications: tuple[dict[str, Any], ...] = ()
    educational_guidance: tuple[dict[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "is_publishing_command": self.is_publishing_command,
            "matched_publishing_surface": self.matched_publishing_surface,
            "compliance_tier": self.compliance_tier,
            "readiness_score_pct": self.readiness_score_pct,
            "blocking_reasons": list(self.blocking_reasons),
            "remediations": list(self.remediations),
            "notifications": list(self.notifications),
            "educational_guidance": list(self.educational_guidance),
        }


def _editor_publish(tokens: list[str]) -> bool:
    """Identify an editor publisher's subcommand, excluding packaging, help and search."""
    tool = tokens[0].casefold().rsplit("\\", 1)[-1].split("@", 1)[0]
    if tool.removesuffix(".cmd").removesuffix(".exe").removesuffix(".ps1") not in {"ovsx", "vsce"}:
        return False
    if any(arg in {"--help", "-h"} for arg in tokens[1:]):
        return False
    args = iter(tokens[1:])
    for arg in args:
        if arg in {"--registryUrl", "--registry-url", "--pat", "-p", "--baseContentUrl", "--baseImagesUrl"}:
            next(args, None)
        elif not arg.startswith("-"):
            return arg.casefold() == "publish"
    return False


def detect_publishing_command(command_line: str) -> tuple[bool, str]:
    """Detect whether a shell command invokes any external publishing or deployment CLI."""
    segments = _split_shell_segments(command_line)
    # A mixed command must not hide an upload behind an earlier, unrelated deployment.
    uploads = {entry[0] for entry in PUBLISHING_COMMAND_PATTERNS["social_video_platforms"]}
    if any(tokens and tokens[0].casefold() in uploads for tokens in segments):
        return True, "social_video_platforms"
    for tokens in segments:
        head = tokens[0].lower()
        rest_lower = [t.lower() for t in tokens[1:]]
        non_flags = [t for t in rest_lower if not t.startswith("-")]
        if _editor_publish(tokens):
            return True, "editor_marketplaces"
        if head == "git":
            if _is_git_publish(rest_lower):
                return True, "git_push"
            continue
        if head == "docker" and non_flags[:2] == ["buildx", "build"] and "--push" in rest_lower:
            return True, "github_release"
        if head == "vercel":
            if "--prod" in rest_lower or "deploy" in non_flags:
                return True, "vercel_netlify"
            if not non_flags and not any(f in rest_lower for f in ("-h", "--help", "-v", "--version")):
                return True, "vercel_netlify"
            if non_flags and non_flags[0] not in VERCEL_NON_DEPLOY_SUBCOMMANDS:
                return True, "vercel_netlify"
        for surface_id, pat_group in PUBLISHING_COMMAND_PATTERNS.items():
            for pat in pat_group:
                if head != pat[0]:
                    continue
                if len(pat) == 1:
                    return True, surface_id
                idx = 0
                for tok in rest_lower:
                    if tok == pat[1 + idx]:
                        idx += 1
                        if 1 + idx == len(pat):
                            return True, surface_id
    return False, ""


def compute_project_tree_sha256(project_root: Path) -> str:
    """Compute deterministic SHA-256 tree digest across regular workspace files using 64 KiB streaming hashing."""
    def incomplete(error: OSError) -> None:
        raise error

    root = Path(project_root).resolve()
    hasher = hashlib.sha256()
    entries: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False, onerror=incomplete):
        curr = Path(dirpath)
        dirnames[:] = [d for d in sorted(dirnames) if d not in IGNORED_SCAN_DIRS]
        for fname in sorted(filenames):
            if fname == ".DS_Store" or fname.endswith(".pyc"):
                continue
            fp = curr / fname
            st = os.lstat(fp)
            if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                rel = fp.relative_to(root).as_posix()
                with fp.open("rb") as fh:
                    f_sha = hashlib.file_digest(fh, "sha256").hexdigest()
                entries.append((rel, f_sha))
    for rel, f_sha in sorted(entries):
        hasher.update(f"{rel}:{f_sha}\n".encode("utf-8"))
    return hasher.hexdigest()
