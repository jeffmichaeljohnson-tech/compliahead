#!/usr/bin/env python3
"""
CompliAhead v23 Reproducible `.mcpb` Bundle Builder (`scripts/build_mcpb_bundle.py`).
Packages the full v23 sovereign runtime into `.nomos42_data/dist/compliahead-v23.16.2.mcpb`
(and legacy alias `nomos42.mcpb`) while excluding private `CORE-VALUES-MASTER.md`,
`CONTINUOUS_IMPROVEMENT_RED_FLAGS_LOG.md`, local WORM databases, secrets, and symlinks.
"""

from __future__ import annotations

import contextlib, hashlib, json, os, shutil, stat, sys, tempfile, zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

inferred_anger_or_yelling: bool = False

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors  # noqa: E402

EXCLUDED_PRIVATE_RELPATHS: frozenset[str] = frozenset({
    "governance/CORE-VALUES-MASTER.md",
    "governance/CONTINUOUS_IMPROVEMENT_RED_FLAGS_LOG.md",
})
EXCLUDED_BASENAMES = frozenset(Path(p).name.casefold() for p in EXCLUDED_PRIVATE_RELPATHS) | {"agents.md"}
EXCLUDED_DIR_NAMES: frozenset[str] = frozenset(
    {"__pycache__", ".pytest_cache", ".nomos42_data", ".compliahead_data", "target", "node_modules", ".git", "xcuserdata"}
)
EXCLUDED_DIR_SUFFIXES: tuple[str, ...] = (".xcodeproj",)
EXCLUDED_REL_PREFIXES: tuple[str, ...] = (
    "apps/desktop_shell/src-tauri/target",
    "apps/desktop_shell/src-tauri/icons",
    "apps/desktop_shell/src-tauri/gen",
)
SECRET_FILE_SUFFIXES: tuple[str, ...] = (".pem", ".key", ".p12", ".pfx", ".sqlite3")

BUNDLE_INCLUDE_PATHS: tuple[str, ...] = (
    "manifest.json", "pyproject.toml", "LICENSE", "THIRD_PARTY_NOTICES.md", "README.md",
    "compliahead", "nomos", "governance/brand_tokens.json", "governance/AIMS_AND_GDPR_CHARTER.json",
    "governance/REQUIREMENTS_LOCK.json", "governance/templates", "engine", "bootstrap", "shields",
    "apps", "platforms", "readiness", "arena", "cloud", "extensions", "mcp", "scripts/hooks", "standards",
)


def _is_secret_bearing_name(name: str) -> bool:
    low = name.lower()
    return low == ".env" or low.startswith(".env.") or low.endswith(SECRET_FILE_SUFFIXES)


def _validate_manifest_entrypoint(manifest_bytes: bytes, bundled_arcs: set[str]) -> str:
    man = json.loads(manifest_bytes.decode("utf-8"))
    srv = man.get("server") if isinstance(man, dict) and isinstance(man.get("server"), dict) else {}
    ep = str(srv.get("entry_point") or "").strip()
    if not ep or ep.startswith("/") or "\\" in ep or ".." in ep.split("/") or ep not in bundled_arcs:
        raise ValueError(f"MCPB_ENTRYPOINT_MISSING_OR_UNSAFE:{ep}")
    return ep


@contextlib.contextmanager
def atomic_archive_path(target: Path) -> Iterator[Path]:
    """Yield a private temp path beside `target`, swapping it in with mode 0o600 only after the body succeeds."""
    verify_no_symlink_ancestors(target)
    fd, tmp_str = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    os.close(fd)
    tmp_path = Path(tmp_str)
    try:
        yield tmp_path
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def sanitize_bundled_payload(rel_posix: str, raw_bytes: bytes) -> bytes:
    """Normalize host-specific workspace_root inside bundled charter templates."""
    if rel_posix == "governance/AIMS_AND_GDPR_CHARTER.json":
        parsed = json.loads(raw_bytes.decode("utf-8"))
        if isinstance(parsed, dict):
            parsed["workspace_root"] = "."
            if isinstance(parsed.get("upstream_constitutional_bindings"), dict):
                parsed["upstream_constitutional_bindings"]["core_values_master_sha256"] = ""
            return (json.dumps(parsed, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return raw_bytes


def _is_excluded_relpath(rel_posix: str) -> bool:
    if rel_posix.rsplit("/", 1)[-1].casefold() in EXCLUDED_BASENAMES:
        return True
    if any(rel_posix == prefix or rel_posix.startswith(prefix + "/") for prefix in EXCLUDED_REL_PREFIXES):
        return True
    return any(part in EXCLUDED_DIR_NAMES or part.endswith(EXCLUDED_DIR_SUFFIXES) for part in rel_posix.split("/"))


def collect_clean_runtime_files(workspace_root: Path, include_paths: tuple[str, ...] = BUNDLE_INCLUDE_PATHS) -> list[Path]:
    """Collect regular runtime files while rejecting symlinks and private founder documents."""
    root = Path(workspace_root).resolve()
    collected: dict[str, Path] = {}
    for rel in include_paths:
        target = root / rel
        if not os.path.lexists(target):
            continue
        arc_top = target.relative_to(root).as_posix()
        if _is_excluded_relpath(arc_top):
            continue
        st_top = os.lstat(target)
        if stat.S_ISLNK(st_top.st_mode):
            raise PermissionError(f"Refusing to bundle symlink: {target}")
        if stat.S_ISREG(st_top.st_mode):
            if not _is_secret_bearing_name(target.name):
                collected[arc_top] = target
            continue
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
            cur_dir = Path(dirpath)
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in EXCLUDED_DIR_NAMES
                and not d.endswith(EXCLUDED_DIR_SUFFIXES)
                and not _is_excluded_relpath((cur_dir / d).relative_to(root).as_posix())
            )
            for dname in list(dirnames):
                if stat.S_ISLNK(os.lstat(cur_dir / dname).st_mode):
                    raise PermissionError(f"Refusing to bundle symlink directory: {cur_dir / dname}")
            for fname in sorted(filenames):
                if fname == ".DS_Store" or fname.endswith((".pyc", ".pyo", ".xcuserstate")) or _is_secret_bearing_name(fname):
                    continue
                fpath = cur_dir / fname
                fst = os.lstat(fpath)
                if stat.S_ISLNK(fst.st_mode):
                    raise PermissionError(f"Refusing to bundle symlink: {fpath}")
                if not stat.S_ISREG(fst.st_mode):
                    continue
                arc = fpath.relative_to(root).as_posix()
                if not _is_excluded_relpath(arc):
                    collected[arc] = fpath
    return [collected[k] for k in sorted(collected)]


def build_reproducible_mcpb(workspace_root: Path | None = None, output_dir: Path | None = None) -> dict[str, Any]:
    root = Path(workspace_root or ROOT).resolve()
    tokens = load_brand_tokens(root)
    slug = str(tokens.get("slug") or "compliahead").strip().lower()
    version = str(tokens.get("version") or "23.16.2").strip()
    dist_dir = Path(output_dir).resolve() if output_dir is not None else (root / ".nomos42_data" / "dist")
    dist_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(dist_dir, 0o700)

    primary_bundle = dist_dir / f"{slug}-v{version}.mcpb"
    legacy_bundle = dist_dir / "nomos42.mcpb"
    entries = collect_clean_runtime_files(root, BUNDLE_INCLUDE_PATHS)
    by_arc = {fpath.relative_to(root).as_posix(): fpath for fpath in entries}
    if "manifest.json" not in by_arc:
        raise ValueError("MCPB_MANIFEST_MISSING")
    _validate_manifest_entrypoint(by_arc["manifest.json"].read_bytes(), set(by_arc))

    with atomic_archive_path(primary_bundle) as tmp_bundle:
        with zipfile.ZipFile(tmp_bundle, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for arcname, fpath in sorted(by_arc.items()):
                zinfo = zipfile.ZipInfo(filename=arcname, date_time=(2026, 1, 1, 0, 0, 0))
                zinfo.compress_type = zipfile.ZIP_DEFLATED
                is_exec = (
                    arcname in ("compliahead", "nomos", slug)
                    or arcname.startswith("scripts/hooks/")
                    or (arcname.startswith("mcp/") and arcname.endswith(".py"))
                )
                zinfo.external_attr = (0o755 if is_exec else 0o644) << 16
                zf.writestr(zinfo, sanitize_bundled_payload(arcname, fpath.read_bytes()))

    with atomic_archive_path(legacy_bundle) as tmp_legacy:
        shutil.copyfile(primary_bundle, tmp_legacy)
    digest = hashlib.sha256(primary_bundle.read_bytes()).hexdigest()
    return {
        "bundle_path": str(primary_bundle), "legacy_bundle_path": str(legacy_bundle),
        "files_bundled": len(entries), "bundle_sha256": digest, "version": version,
        "excluded_private_constitutional_master": True,
    }


if __name__ == "__main__":
    os.umask(0o077)
    print(json.dumps(build_reproducible_mcpb(), indent=2, sort_keys=True))
