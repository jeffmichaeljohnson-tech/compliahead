#!/usr/bin/env python3
"""
CompliAhead Native macOS Ghost HUD `.app` Bundle Compiler (`scripts/build_macos_app_bundle.py`).

Compiles `apps/verification/macos_desktop/NomosVerifierApp.swift` via `/usr/bin/swiftc`
into a regular-file-only macOS `.app` bundle with `Info.plist`, `PkgInfo`, and Mach-O executable.
"""

from __future__ import annotations

import hashlib, json, os, plistlib, re, shutil, stat, struct, subprocess, sys, tempfile, unicodedata
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors  # noqa: E402
from engine import clean_subproc_env  # noqa: E402
from scripts.build_companion_store_assets import PNG_MAGIC, _write_regular_file as _write_regular_asset, render_rgba_icon_png  # noqa: E402,F401
inferred_anger_or_yelling: bool = False
MACHO_MAGICS: frozenset[bytes] = frozenset({b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe"})
_CODENAME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$")
_SLUG_RE: re.Pattern[str] = re.compile(r"^[a-z][a-z0-9-]{1,39}$")
_VER_RE: re.Pattern[str] = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?$")
PLIST_DTD_PATH = b"www.apple.com/DTDs/PropertyList-1.0.dtd"


def _validated_bundle_tokens(brand_tokens: dict[str, Any]) -> tuple[str, str, str]:
    codename = str(brand_tokens.get("codename") or "CompliAhead").strip()
    slug = str(brand_tokens.get("slug") or "compliahead").strip().lower()
    version = str(brand_tokens.get("version") or "23.17.1").strip()
    for val in (codename, slug, version):
        if any(unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Co", "Cn"} for ch in val):
            raise ValueError("INVALID_CONTROL_OR_BIDI_IN_BRAND_TOKENS")
    if not _CODENAME_RE.fullmatch(codename):
        raise ValueError(f"UNSAFE_BUNDLE_CODENAME:{codename}")
    if not _SLUG_RE.fullmatch(slug):
        raise ValueError(f"UNSAFE_BUNDLE_SLUG:{slug}")
    if not _VER_RE.fullmatch(version):
        raise ValueError(f"UNSAFE_BUNDLE_VERSION:{version}")
    return codename, slug, version


MACOS_TRANSPORT_POLICY: dict[str, bool] = {"NSAllowsArbitraryLoads": False, "NSAllowsLocalNetworking": True}


def checked_in_transport_policy(source_plist: Path, slug: str) -> dict[str, Any]:
    """`NSAppTransportSecurity` read from the checked-in `apps/verification/macos_desktop/Info.plist`.

    The built bundle keeps its own identifier (`org.<slug>.verifier`), so the guardian key's keychain entry is unaffected; it
    takes only the transport rule. The build is refused when that plist is missing or a symlink, when its rule is anything but
    TLS-only with loopback HTTP, or when its URL scheme differs from the one this builder declares.
    """
    if not source_plist.is_file() or source_plist.is_symlink():
        raise ValueError("MISSING_OR_SYMLINK_MACOS_INFO_PLIST")
    doc = plistlib.loads(source_plist.read_bytes())
    ats = doc.get("NSAppTransportSecurity")
    # `0 == False` in Python, so the values must also be plist booleans, the type ATS reads.
    if ats != MACOS_TRANSPORT_POLICY or not all(type(value) is bool for value in ats.values()):
        raise ValueError("UNEXPECTED_MACOS_TRANSPORT_POLICY")
    if [s for entry in doc.get("CFBundleURLTypes") or [] for s in entry.get("CFBundleURLSchemes") or []] != [slug]:
        raise ValueError("MACOS_INFO_PLIST_URL_SCHEME_MISMATCH")
    return {"NSAppTransportSecurity": dict(MACOS_TRANSPORT_POLICY)}


def build_macos_info_plist(brand_tokens: dict[str, Any], source_plist: Path | None = None) -> bytes:
    """Render deterministic XML `Info.plist` for the macOS Ghost HUD Verifier `.app` bundle.

    With `source_plist`, the transport rule comes from that checked-in plist (`checked_in_transport_policy`).
    """
    codename, slug, version = _validated_bundle_tokens(brand_tokens)
    exec_name = f"{codename}Verifier"
    short_version, build_number = bundle_version_strings(version)
    plist_dict: dict[str, Any] = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleDisplayName": f"{codename} Multi-Modal Verifier",
        "CFBundleExecutable": exec_name,
        "CFBundleIdentifier": f"org.{slug}.verifier",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": exec_name,
        "CFBundlePackageType": "APPL",
        "CFBundleIconFile": "AppIcon",
        "CFBundleShortVersionString": short_version,
        "CFBundleVersion": build_number,
        "ITSAppUsesNonExemptEncryption": False,
        "LSMinimumSystemVersion": "14.0",
        "LSUIElement": True,
        "NSHighResolutionCapable": True,
        "NSCameraUsageDescription": f"{codename} verifies 3-frame screen-chroma reflection liveness locally without transmitting raw video.",
        "NSMotionUsageDescription": f"{codename} samples AirPods Pro/Max 100Hz IMU head-nod kinematics locally for step-up quorum.",
        "CFBundleURLTypes": [
            {
                "CFBundleTypeRole": "Viewer",
                "CFBundleURLName": f"org.{slug}.deeplink",
                "CFBundleURLSchemes": [slug],
            }
        ],
    }
    if source_plist is not None:
        plist_dict.update(checked_in_transport_policy(source_plist, slug))
    return normalize_plist_doctype(plistlib.dumps(plist_dict, fmt=plistlib.FMT_XML, sort_keys=True))


def bundle_version_strings(version: str) -> tuple[str, str]:
    """`23.17.1` -> (`23.17.1`, `231701`): numeric short version and an integer build number that grows with it."""
    major, minor, patch = (int(p) for p in version.split("-", 1)[0].split("."))
    if minor > 99 or patch > 99:
        raise ValueError(f"UNSUPPORTED_BUNDLE_VERSION_COMPONENT:{version}")
    return f"{major}.{minor}.{patch}", str(major * 10000 + minor * 100 + patch)


def normalize_plist_doctype(plist_bytes: bytes) -> bytes:
    """`plistlib.dumps` writes the Apple DTD with a plaintext transport URL; rewrite it to the https form."""
    return plist_bytes.replace(b'"' + b"http" + b"://" + PLIST_DTD_PATH, b'"https://' + PLIST_DTD_PATH, 1)


TAURI_ICONS_DIR = ROOT / "apps" / "desktop_shell" / "src-tauri" / "icons"


def render_icon_png(size: int, variant: str = "default", root: Path | None = None) -> bytes:
    """Deterministic 8-bit RGBA PNG rendered from the selected 1024x1024 CompliAhead brand icon variant."""
    if not 16 <= size <= 1024:
        raise ValueError(f"UNSUPPORTED_ICON_SIZE:{size}")
    return render_rgba_icon_png(size, root=root, variant=variant)


def render_icns(png128: bytes, png256: bytes) -> bytes:
    """macOS `.icns`: `icns` magic + `ic07` (128x128 PNG) + `ic08` (256x256 PNG)."""
    body = b"".join(tag + struct.pack(">I", len(data) + 8) + data for tag, data in ((b"ic07", png128), (b"ic08", png256)))
    return b"icns" + struct.pack(">I", len(body) + 8) + body


def render_ico(entries: list[tuple[int, bytes]]) -> bytes:
    """Windows `.ico`: ICONDIR + ICONDIRENTRY per image, each embedding a PNG (size 256 encodes as 0)."""
    head = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    dirs, blobs = b"", b""
    for size, png in entries:
        dim = 0 if size >= 256 else size
        dirs += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset + len(blobs))
        blobs += png
    return head + dirs + blobs


def _ensure_regular_dir(raw_dir: Path, err_code: str) -> Path:
    if os.path.lexists(raw_dir) and stat.S_ISLNK(os.lstat(raw_dir).st_mode):
        raise ValueError(err_code)
    try:
        verify_no_symlink_ancestors(raw_dir)
    except PermissionError as exc:
        raise ValueError(err_code) from exc
    resolved = raw_dir.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def _run_tool(cmd: list[str], timeout: int, err_prefix: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(cmd, env=clean_subproc_env(), capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{err_prefix}_TIMEOUT") from exc


def build_tauri_icon_set(icons_dir: Path | None = None) -> dict[str, str]:
    """Materialize `32x32.png`, `128x128@2x.png`, `icon.icns`, `icon.ico` as regular files; returns SHA-256 per file."""
    raw_dir = _ensure_regular_dir(Path(icons_dir or TAURI_ICONS_DIR), "SYMLINK_ICONS_DIR_REJECTED")
    p32 = render_icon_png(32, variant="mark_full")
    p256_mark = render_icon_png(256, variant="mark_full")
    p128, p256 = render_icon_png(128, variant="default"), render_icon_png(256, variant="default")
    files = {"32x32.png": p32, "128x128@2x.png": p256, "icon.icns": render_icns(p128, p256), "icon.ico": render_ico([(32, p32), (256, p256_mark)])}
    for name, data in files.items():
        _write_regular_asset(raw_dir / name, data)
    return {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())}


def _assert_zero_symlinks(bundle_dir: Path) -> None:
    if os.path.lexists(bundle_dir) and stat.S_ISLNK(os.lstat(bundle_dir).st_mode):
        raise ValueError("SYMLINK_BUNDLE_ROOT_REJECTED")
    for dirpath, dirnames, filenames in os.walk(bundle_dir, followlinks=False):
        cur = Path(dirpath)
        for name in [*dirnames, *filenames]:
            if stat.S_ISLNK(os.lstat(cur / name).st_mode):
                raise ValueError(f"SYMLINK_IN_APP_BUNDLE_REJECTED:{cur / name}")


def build_macos_verifier_app_bundle(
    output_dir: Path | None = None,
    *,
    compile_binary: bool = True,
    require_compiled: bool = False,
    workspace_root: Path | None = None,
) -> dict[str, Any]:
    """Assemble and optionally compile `<Codename>Verifier.app` in `.nomos42_data/dist/`."""
    if require_compiled and not compile_binary:
        raise ValueError("CONFLICTING_COMPILE_FLAGS")
    raw_ws = Path(workspace_root or ROOT)
    try:
        verify_no_symlink_ancestors(raw_ws)
    except PermissionError as exc:
        raise ValueError("SYMLINK_WORKSPACE_REJECTED") from exc
    ws = raw_ws.resolve()
    tokens = load_brand_tokens(ws)
    codename, _, _ = _validated_bundle_tokens(tokens)
    exec_name = f"{codename}Verifier"
    raw_out = Path(output_dir) if output_dir is not None else (ws / ".nomos42_data" / "dist")
    dist_dir = _ensure_regular_dir(raw_out, "SYMLINK_OUTPUT_DIR_REJECTED")

    bundle_dir = dist_dir / f"{exec_name}.app"
    if os.path.lexists(bundle_dir) and stat.S_ISLNK(os.lstat(bundle_dir).st_mode):
        raise ValueError("SYMLINK_BUNDLE_ROOT_REJECTED")
    if bundle_dir.resolve().parent != dist_dir:
        raise ValueError("BUNDLE_DIR_ESCAPED_DIST_ROOT")
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)

    contents_dir = bundle_dir / "Contents"
    macos_dir = contents_dir / "MacOS"
    resources_dir = contents_dir / "Resources"
    macos_dir.mkdir(parents=True, exist_ok=True)
    resources_dir.mkdir(parents=True, exist_ok=True)

    plist_bytes = build_macos_info_plist(tokens, ws / "apps" / "verification" / "macos_desktop" / "Info.plist")
    _write_regular_asset(contents_dir / "Info.plist", plist_bytes)
    _write_regular_asset(contents_dir / "PkgInfo", b"APPL????")

    swift_src = ws / "apps" / "verification" / "macos_desktop" / "NomosVerifierApp.swift"
    if not swift_src.is_file() or swift_src.is_symlink():
        raise ValueError("MISSING_OR_SYMLINK_SWIFT_SOURCE")
    privacy_src = swift_src.parent / "PrivacyInfo.xcprivacy"
    if not privacy_src.is_file() or privacy_src.is_symlink():
        raise ValueError("MISSING_OR_SYMLINK_PRIVACY_MANIFEST")
    _write_regular_asset(resources_dir / "PrivacyInfo.xcprivacy", privacy_src.read_bytes())
    _write_regular_asset(resources_dir / "AppIcon.icns", render_icns(render_icon_png(128, root=ws), render_icon_png(256, root=ws)))

    exec_path = macos_dir / exec_name
    compiled, exec_sha256, selftest_output = False, "", {}
    swiftc_bin = Path("/usr/bin/swiftc")

    try:
        if compile_binary and ((sys.platform == "darwin" and not swiftc_bin.is_file()) or (require_compiled and (sys.platform != "darwin" or not swiftc_bin.is_file()))):
            raise RuntimeError("SWIFTC_UNAVAILABLE")

        if compile_binary and sys.platform == "darwin" and swiftc_bin.is_file():
            with tempfile.TemporaryDirectory(prefix="compliahead_swift_cache_") as cache_tmp:
                proc = _run_tool([str(swiftc_bin), "-module-cache-path", cache_tmp, "-O", "-o", str(exec_path), str(swift_src)], 90, "SWIFTC_COMPILATION")
            if proc.returncode != 0:
                raise RuntimeError(f"SWIFTC_COMPILATION_FAILED:{proc.stderr.strip()[:400]}")
            os.chmod(exec_path, 0o755)
            if exec_path.read_bytes()[:4] not in MACHO_MAGICS:
                raise RuntimeError("INVALID_MACHO_EXECUTABLE_HEADER")
            codesign_bin = Path("/usr/bin/codesign")
            if not codesign_bin.is_file():
                raise RuntimeError("CODESIGN_UNAVAILABLE")
            ent = swift_src.parent / "Entitlements.plist"
            if not ent.is_file() or ent.is_symlink():
                raise ValueError("MISSING_OR_SYMLINK_ENTITLEMENTS_PLIST")
            cs_proc = _run_tool([str(codesign_bin), "--force", "--deep", "--entitlements", str(ent), "-s", "-", str(bundle_dir)], 30, "CODESIGN_ADHOC")
            if cs_proc.returncode != 0:
                raise RuntimeError(f"CODESIGN_ADHOC_FAILED:{cs_proc.stderr.strip()[:240]}")
            exec_sha256 = hashlib.sha256(exec_path.read_bytes()).hexdigest()
            compiled = True

            st_proc = _run_tool([str(exec_path), "--self-test-json"], 15, "MACOS_APP_SELFTEST")
            if st_proc.returncode != 0 or not st_proc.stdout.strip():
                raise RuntimeError(f"MACOS_APP_SELFTEST_FAILED:{st_proc.stderr.strip()[:200]}")
            selftest_output = json.loads(st_proc.stdout.strip().splitlines()[-1])
            if selftest_output.get("cryptokit_p256_ready") is not True:
                raise RuntimeError("MACOS_APP_CRYPTOKIT_SELFTEST_NOT_READY")

        _assert_zero_symlinks(bundle_dir)
    except BaseException:
        shutil.rmtree(bundle_dir, ignore_errors=True)
        raise
    return {
        "status": "MACOS_APP_BUNDLE_BUILT" if compiled else "MACOS_APP_BUNDLE_SCAFFOLDED",
        "bundle_path": str(bundle_dir),
        "info_plist_sha256": hashlib.sha256(plist_bytes).hexdigest(),
        "binary_compiled": compiled,
        "executable_path": str(exec_path) if compiled else "",
        "executable_sha256": exec_sha256,
        "selftest": selftest_output,
        "zero_symlinks_verified": True,
    }


def cli_build_macos_app(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args, ws, out_dir, compile_bin, req_compiled, tauri_icons, i = list(sys.argv[1:] if argv is None else argv), ROOT, None, True, False, False, 0
    while i < len(args):
        tok = args[i]
        if tok in ("-h", "--help"):
            sys.stdout.write("usage: build_macos_app_bundle.py [--manifest-only] [--require-compiled] [--tauri-icons] [--workspace DIR] [--output-dir DIR]\n")
            return 0
        if tok == "--manifest-only":
            compile_bin, i = False, i + 1
        elif tok == "--require-compiled":
            req_compiled, i = True, i + 1
        elif tok == "--tauri-icons":
            tauri_icons, i = True, i + 1
        elif tok.startswith(("--workspace=", "--output-dir=")) or (tok in ("--workspace", "--output-dir") and i + 1 < len(args)):
            key, val = tok.split("=", 1) if "=" in tok else (tok, args[i + 1])
            if not val.strip() or val.startswith("-"):
                sys.stderr.write(json.dumps({"error": "INVALID_MACOS_APP_ARG", "arg": tok}) + "\n")
                return 2
            ws, out_dir, i = (Path(val), out_dir, i + (1 if "=" in tok else 2)) if key == "--workspace" else (ws, Path(val), i + (1 if "=" in tok else 2))
        else:
            sys.stderr.write(json.dumps({"error": "UNKNOWN_MACOS_APP_ARG", "arg": tok}) + "\n")
            return 2
    try:
        if tauri_icons:
            sys.stdout.write(json.dumps({"tauri_icons_sha256": build_tauri_icon_set(out_dir)}, indent=2, sort_keys=True) + "\n")
            return 0
        res = build_macos_verifier_app_bundle(output_dir=out_dir, compile_binary=compile_bin, require_compiled=req_compiled, workspace_root=ws)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.stderr.write(json.dumps({"error": str(exc)}) + "\n")
        return 2
    sys.stdout.write(json.dumps(res, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_build_macos_app())
