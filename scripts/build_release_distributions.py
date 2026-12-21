#!/usr/bin/env python3
"""
CompliAhead PEP 427 Wheel, PEP 517 Sdist, v23 `.mcpb`, MV3, IDE, Raycast Store, OpenAI, Grok, Cursor & Windsurf Distribution Builder.
Pure Python 3 stdlib deterministic release packager outputting into `.nomos42_data/dist/`, or into `output_dir` when
given (every sub-builder then writes there and nothing lands in the workspace; a symlink `output_dir` is refused),
with zero root workspace pollution, zero symlinks, and zero private charter leakage.
"""

from __future__ import annotations

import base64, csv, gzip, hashlib, io, json, os, re, stat, sys, tarfile, zipfile
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from scripts.build_extension_archives import (  # noqa: E402
    REPRO_ZIP_DT, build_browser_mv3_archives, build_cursor_plugin_archive, build_grok_plugin_archive,
    build_ide_and_raycast_archives, build_openai_plugin_archive, build_raycast_store_submission_bundle,
    build_windsurf_plugin_archive,
)
from scripts.build_mcpb_bundle import (  # noqa: E402
    EXCLUDED_BASENAMES, atomic_archive_path, build_reproducible_mcpb,
    collect_clean_runtime_files, sanitize_bundled_payload,
)

inferred_anger_or_yelling: bool = False

PACKAGE_NAME = "compliahead"
PACKAGE_VERSION = "23.16.2"
REPRO_EPOCH = 1767225600  # 2026-01-01T00:00:00Z

WHEEL_INCLUDE_PATHS: tuple[str, ...] = (
    "governance/brand_tokens.json", "governance/AIMS_AND_GDPR_CHARTER.json", "governance/REQUIREMENTS_LOCK.json",
    "governance/templates", "engine", "bootstrap", "shields", "apps", "platforms", "readiness",
    "arena", "cloud", "extensions", "mcp", "scripts", "standards",
)
# Installed entry points and plugin bridges keep their exec bit (pip honours it); every other wheel entry is 0o644.
WHEEL_EXECUTABLE_RE = re.compile(r"\A(?:compliahead_mcp/[^/]+\.py|platforms/[^/]+_plugin/scripts/[^/]+\.py|bootstrap/cli_main\.py)\Z")
SDIST_INCLUDE_PATHS: tuple[str, ...] = (
    "pyproject.toml", "manifest.json", "gemini-extension.json", "LICENSE", "THIRD_PARTY_NOTICES.md",
    "README.md", "compliahead", "nomos", *WHEEL_INCLUDE_PATHS,
)


def _wheel_arcname(rel_posix: str) -> str:
    """Install the MCP server as `compliahead_mcp` so a wheel never replaces the official `mcp` SDK package."""
    return "compliahead_mcp/" + rel_posix.removeprefix("mcp/") if rel_posix.startswith("mcp/") else rel_posix


def wheel_external_attr(arcname: str) -> int:
    """Regular-file `ZipInfo.external_attr`: `0o100755 << 16` for executable bridges and entry points, else `0o100644 << 16`."""
    return (0o100755 if WHEEL_EXECUTABLE_RE.fullmatch(arcname) else 0o100644) << 16


def _console_scripts_text(pkg_name: str) -> str:
    names = dict.fromkeys((pkg_name, "compliahead"))  # no global `nomos` script: it would clash on PATH
    return "[console_scripts]\n" + "".join(f"{name} = bootstrap.cli_main:main\n" for name in names)


def _pkg_slug_and_version(workspace_root: Path) -> tuple[str, str]:
    tokens = load_brand_tokens(workspace_root)
    return str(tokens.get("slug") or PACKAGE_NAME).strip().lower(), str(tokens.get("version") or PACKAGE_VERSION).strip()


def _record_digest(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")


def _metadata_text(readme_body: str, pkg_name: str = PACKAGE_NAME, pkg_version: str = PACKAGE_VERSION) -> str:
    return (
        "Metadata-Version: 2.1\n"
        f"Name: {pkg_name}\n"
        f"Version: {pkg_version}\n"
        "Summary: Local project readiness, media attribution and release checks for creators and small teams.\n"
        "Author: Jeffrey Michael Johnson\n"
        "License: Apache-2.0\n"
        "Requires-Python: >=3.11\n"
        "Description-Content-Type: text/markdown\n\n"
        f"{readme_body.strip()}\n"
    )


def _is_unsafe_archive_path(entry_name: str) -> bool:
    norm = entry_name.replace("\\", "/")
    return norm.startswith("/") or ".." in norm.split("/") or (len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha())


def build_pep427_wheel(workspace_root: Path, dist_dir: Path) -> dict[str, Any]:
    pkg_name, pkg_version = _pkg_slug_and_version(workspace_root)
    wheel_path = dist_dir / f"{pkg_name}-{pkg_version}-py3-none-any.whl"
    dist_info = f"{pkg_name}-{pkg_version}.dist-info"
    entries = collect_clean_runtime_files(workspace_root, WHEEL_INCLUDE_PATHS)
    readme_txt = (workspace_root / "README.md").read_text(encoding="utf-8") if (workspace_root / "README.md").is_file() else ""

    record_tuples: list[tuple[str, str, str]] = []
    with atomic_archive_path(wheel_path) as tmp_wheel, zipfile.ZipFile(tmp_wheel, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in entries:
            rel_posix = fpath.relative_to(workspace_root).as_posix()
            arcname = _wheel_arcname(rel_posix)
            payload = sanitize_bundled_payload(rel_posix, fpath.read_bytes())
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=REPRO_ZIP_DT)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = wheel_external_attr(arcname)
            zf.writestr(zinfo, payload)
            record_tuples.append((arcname, _record_digest(payload), str(len(payload))))

        meta_files: list[tuple[str, bytes]] = [
            (f"{dist_info}/METADATA", _metadata_text(readme_txt, pkg_name, pkg_version).encode("utf-8")),
            (f"{dist_info}/WHEEL", f"Wheel-Version: 1.0\nGenerator: {pkg_name}-stdlib-builder ({pkg_version})\nRoot-Is-Purelib: true\nTag: py3-none-any\n".encode("utf-8")),
            (f"{dist_info}/entry_points.txt", _console_scripts_text(pkg_name).encode("utf-8")),
        ]
        for legal_name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
            if (workspace_root / legal_name).is_file():
                meta_files.append((f"{dist_info}/{legal_name}", (workspace_root / legal_name).read_bytes()))

        for arcname, payload in meta_files:
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=REPRO_ZIP_DT)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = wheel_external_attr(arcname)
            zf.writestr(zinfo, payload)
            record_tuples.append((arcname, _record_digest(payload), str(len(payload))))

        rec_arc = f"{dist_info}/RECORD"
        record_tuples.append((rec_arc, "", ""))
        rec_buf = io.StringIO()
        csv.writer(rec_buf, lineterminator="\n").writerows(record_tuples)
        rec_bytes = rec_buf.getvalue().encode("utf-8")
        zrec = zipfile.ZipInfo(filename=rec_arc, date_time=REPRO_ZIP_DT)
        zrec.compress_type = zipfile.ZIP_DEFLATED
        zrec.external_attr = wheel_external_attr(rec_arc)
        zf.writestr(zrec, rec_bytes)

    return {"wheel_path": str(wheel_path), "wheel_sha256": hashlib.sha256(wheel_path.read_bytes()).hexdigest(), "files_count": len(record_tuples)}


def build_pep517_sdist(workspace_root: Path, dist_dir: Path) -> dict[str, Any]:
    pkg_name, pkg_version = _pkg_slug_and_version(workspace_root)
    sdist_path = dist_dir / f"{pkg_name}-{pkg_version}.tar.gz"
    prefix = f"{pkg_name}-{pkg_version}"
    entries = collect_clean_runtime_files(workspace_root, SDIST_INCLUDE_PATHS)
    readme_txt = (workspace_root / "README.md").read_text(encoding="utf-8") if (workspace_root / "README.md").is_file() else ""

    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        pkg_info = _metadata_text(readme_txt, pkg_name, pkg_version).encode("utf-8")
        ti_pkg = tarfile.TarInfo(name=f"{prefix}/PKG-INFO")
        ti_pkg.size, ti_pkg.mtime, ti_pkg.mode = len(pkg_info), REPRO_EPOCH, 0o644
        ti_pkg.uid = ti_pkg.gid = 0
        ti_pkg.uname = ti_pkg.gname = ""
        tf.addfile(ti_pkg, io.BytesIO(pkg_info))

        for fpath in entries:
            rel = fpath.relative_to(workspace_root).as_posix()
            payload = sanitize_bundled_payload(rel, fpath.read_bytes())
            ti = tarfile.TarInfo(name=f"{prefix}/{rel}")
            ti.size, ti.mtime = len(payload), REPRO_EPOCH
            is_exec = rel in ("compliahead", "nomos", pkg_name) or rel.startswith("scripts/hooks/") or bool(WHEEL_EXECUTABLE_RE.fullmatch(_wheel_arcname(rel)))
            ti.mode = 0o755 if is_exec else 0o644
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            tf.addfile(ti, io.BytesIO(payload))

    with atomic_archive_path(sdist_path) as tmp_sdist, open(tmp_sdist, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=REPRO_EPOCH) as gz:
            gz.write(raw_tar.getvalue())
    return {"sdist_path": str(sdist_path), "sdist_sha256": hashlib.sha256(sdist_path.read_bytes()).hexdigest(), "files_count": len(entries) + 1}


def verify_release_archives_cleanliness(zip_paths: list[Path], tar_paths: list[Path]) -> dict[str, Any]:
    for zp in zip_paths:
        with zipfile.ZipFile(zp, "r") as zf:
            for zi in zf.infolist():
                if ((zi.external_attr >> 16) & 0o170000) == stat.S_IFLNK:
                    raise PermissionError(f"Symlink detected inside archive {zp.name}: {zi.filename}")
                if _is_unsafe_archive_path(zi.filename):
                    raise PermissionError(f"Unsafe entry path inside archive {zp.name}: {zi.filename}")
                if Path(zi.filename.replace("\\", "/")).name.casefold() in EXCLUDED_BASENAMES:
                    raise PermissionError(f"Excluded file inside {zp.name}: {zi.filename}")
    for tp in tar_paths:
        with tarfile.open(tp, "r:gz") as tf:
            for ti in tf.getmembers():
                if ti.issym() or ti.islnk():
                    raise PermissionError(f"Symlink/hardlink detected inside sdist {tp.name}: {ti.name}")
                if _is_unsafe_archive_path(ti.name):
                    raise PermissionError(f"Unsafe entry path inside sdist {tp.name}: {ti.name}")
                if Path(ti.name.replace("\\", "/")).name.casefold() in EXCLUDED_BASENAMES:
                    raise PermissionError(f"Excluded file inside {tp.name}: {ti.name}")
    return {"zero_symlinks_verified": True, "excluded_private_constitutional_master": True}


def build_all_release_distributions(workspace_root: Path | None = None, output_dir: Path | None = None) -> dict[str, Any]:
    ws = Path(workspace_root or ROOT).resolve()
    _, pkg_version = _pkg_slug_and_version(ws)
    if output_dir is not None and os.path.islink(output_dir):  # resolve() would follow it to wherever it points
        raise PermissionError(f"RELEASE_OUTPUT_DIR_IS_SYMLINK:{output_dir}")
    dist_dir = Path(output_dir).resolve() if output_dir is not None else (ws / ".nomos42_data" / "dist")
    dist_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    wheel_rep = build_pep427_wheel(ws, dist_dir)
    sdist_rep = build_pep517_sdist(ws, dist_dir)
    mcpb_rep = build_reproducible_mcpb(ws, output_dir=dist_dir)
    mv3_rep = build_browser_mv3_archives(ws, dist_dir)
    ide_rep = build_ide_and_raycast_archives(ws, dist_dir)
    openai_rep = build_openai_plugin_archive(ws, dist_dir)
    raycast_store_rep = build_raycast_store_submission_bundle(ws, dist_dir)
    grok_rep = build_grok_plugin_archive(ws, dist_dir)
    cursor_rep = build_cursor_plugin_archive(ws, dist_dir)
    windsurf_rep = build_windsurf_plugin_archive(ws, dist_dir)

    clean_rep = verify_release_archives_cleanliness(
        zip_paths=[
            Path(wheel_rep["wheel_path"]), Path(mcpb_rep["bundle_path"]), Path(mcpb_rep["legacy_bundle_path"]),
            Path(mv3_rep["chrome_zip_path"]), Path(mv3_rep["firefox_zip_path"]),
            Path(ide_rep["vscode_vsix_path"]), Path(ide_rep["raycast_zip_path"]),
            Path(openai_rep["openai_plugin_zip_path"]), Path(raycast_store_rep["raycast_store_zip_path"]),
            Path(grok_rep["grok_plugin_zip_path"]), Path(cursor_rep["cursor_plugin_zip_path"]),
            Path(windsurf_rep["windsurf_plugin_zip_path"]),
        ],
        tar_paths=[Path(sdist_rep["sdist_path"])],
    )
    return {
        "status": "RELEASE_DISTRIBUTIONS_BUILT", "version": pkg_version, "dist_dir": str(dist_dir),
        "wheel": wheel_rep, "sdist": sdist_rep, "mcpb": mcpb_rep, "browser_mv3": mv3_rep,
        "ide_and_raycast": ide_rep, "openai_plugin": openai_rep, "raycast_store": raycast_store_rep,
        "grok_plugin": grok_rep, "cursor_plugin": cursor_rep, "windsurf_plugin": windsurf_rep,
        "cleanliness": dict(clean_rep), **clean_rep,
    }


def cli_build_distributions(output_dir: str | Path | None = None) -> int:
    os.umask(0o077)
    from scripts.creator_distribution import build_packages
    rep = build_packages(ROOT, Path(output_dir) if output_dir else ROOT / ".nomos42_data" / "dist")
    sys.stdout.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    """`--help` prints usage and builds nothing; `--output-dir` defaults to `.nomos42_data/dist`."""
    import argparse

    p = argparse.ArgumentParser(prog="build_release_distributions.py", description="Build every CompliAhead release distribution.")
    p.add_argument("--output-dir", default="", help="write all archives here instead of .nomos42_data/dist (a symlink is refused)")
    p.add_argument("--creator-kit", action="store_true", help="only build the versioned local creator kit")
    p.add_argument("--mac-runtime", type=Path, help="pinned Apple silicon CPython standalone full archive")
    options = p.parse_args(argv)
    if options.mac_runtime and not options.creator_kit:
        p.error("--mac-runtime requires --creator-kit")
    if options.creator_kit:
        os.umask(0o077)
        from scripts.build_creator_release import build_creator_kit
        print(json.dumps(build_creator_kit(options.output_dir or ROOT / "dist",
                                           mac_runtime=options.mac_runtime), indent=2))
        return 0
    return cli_build_distributions(options.output_dir or None)


if __name__ == "__main__":
    raise SystemExit(main())
