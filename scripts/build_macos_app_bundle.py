#!/usr/bin/env python3
"""
CompliAhead Native macOS Ghost HUD `.app` Bundle Compiler (`scripts/build_macos_app_bundle.py`).

Compiles `apps/verification/macos_desktop/NomosVerifierApp.swift` via `/usr/bin/swiftc`
into a regular-file-only macOS `.app` bundle with `Info.plist`, `PkgInfo`, and Mach-O executable.
"""

from __future__ import annotations

import hashlib, json, os, plistlib, re, shutil, stat, struct, subprocess, sys, tempfile, unicodedata, zlib
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from engine import clean_subproc_env  # noqa: E402

inferred_anger_or_yelling: bool = False
MACHO_MAGICS: frozenset[bytes] = frozenset({
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xca\xfe\xba\xbe",
})
_CODENAME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$")
_SLUG_RE: re.Pattern[str] = re.compile(r"^[a-z][a-z0-9-]{1,39}$")
_VER_RE: re.Pattern[str] = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?$")
PLIST_DTD_PATH = b"www.apple.com/DTDs/PropertyList-1.0.dtd"


def _validated_bundle_tokens(brand_tokens: dict[str, Any]) -> tuple[str, str, str]:
    codename = str(brand_tokens.get("codename") or "CompliAhead").strip()
    slug = str(brand_tokens.get("slug") or "compliahead").strip().lower()
    version = str(brand_tokens.get("version") or "23.0.0").strip()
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
    """`23.0.0` -> (`23.0.0`, `230000`): numeric short version and an integer build number that grows with it."""
    major, minor, patch = (int(p) for p in version.split("-", 1)[0].split("."))
    if minor > 99 or patch > 99:
        raise ValueError(f"UNSUPPORTED_BUNDLE_VERSION_COMPONENT:{version}")
    return f"{major}.{minor}.{patch}", str(major * 10000 + minor * 100 + patch)


def normalize_plist_doctype(plist_bytes: bytes) -> bytes:
    """`plistlib.dumps` writes the Apple DTD with a plaintext transport URL; rewrite it to the https form."""
    return plist_bytes.replace(b'"' + b"http" + b"://" + PLIST_DTD_PATH, b'"https://' + PLIST_DTD_PATH, 1)


TAURI_ICONS_DIR = ROOT / "apps" / "desktop_shell" / "src-tauri" / "icons"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)


def render_icon_png(size: int) -> bytes:
    """Deterministic 8-bit RGBA PNG: rounded-square blue gradient with a white ring (integer math only)."""
    if not 16 <= size <= 1024:
        raise ValueError(f"UNSUPPORTED_ICON_SIZE:{size}")
    radius, c2 = size * 22 // 100, size - 1
    ring_out, ring_in = (size * 30 // 100) ** 2, (size * 22 // 100) ** 2
    rows = bytearray()
    for y in range(size):
        rows.append(0)
        for x in range(size):
            cx, cy = min(x, c2 - x), min(y, c2 - y)
            if cx < radius and cy < radius and (radius - cx) ** 2 + (radius - cy) ** 2 > radius * radius:
                rows += b"\x00\x00\x00\x00"
                continue
            d2 = (2 * x - c2) ** 2 // 4 + (2 * y - c2) ** 2 // 4
            if ring_in <= d2 <= ring_out:
                rows += b"\xff\xff\xff\xff"
                continue
            t = (x + y) * 255 // (2 * c2)
            rows += bytes((0x1E + (0x0E - 0x1E) * t // 255, 0x3A + (0xA5 - 0x3A) * t // 255, 0x8A + (0xE9 - 0x8A) * t // 255, 0xFF))
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return PNG_MAGIC + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", zlib.compress(bytes(rows), 9)) + _png_chunk(b"IEND", b"")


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


def _write_regular_asset(path: Path, data: bytes) -> None:
    if os.path.lexists(path) and not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError(f"NON_REGULAR_ICON_TARGET_REJECTED:{path.name}")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))  # O_EXCL: never reuses a planted name
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


def build_tauri_icon_set(icons_dir: Path | None = None) -> dict[str, str]:
    """Materialize `32x32.png`, `128x128@2x.png`, `icon.icns`, `icon.ico` as regular files; returns SHA-256 per file."""
    raw_dir = Path(icons_dir or TAURI_ICONS_DIR)
    if os.path.lexists(raw_dir) and stat.S_ISLNK(os.lstat(raw_dir).st_mode):
        raise ValueError("SYMLINK_ICONS_DIR_REJECTED")
    raw_dir.mkdir(parents=True, exist_ok=True)
    p32, p128, p256 = render_icon_png(32), render_icon_png(128), render_icon_png(256)
    files = {"32x32.png": p32, "128x128@2x.png": p256, "icon.icns": render_icns(p128, p256), "icon.ico": render_ico([(32, p32), (256, p256)])}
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
    workspace_root: Path | None = None,
) -> dict[str, Any]:
    """Assemble and optionally compile `<Codename>Verifier.app` in `.nomos42_data/dist/`."""
    ws = Path(workspace_root or ROOT).resolve()
    tokens = load_brand_tokens(ws)
    codename, _, _ = _validated_bundle_tokens(tokens)
    exec_name = f"{codename}Verifier"
    raw_out = Path(output_dir) if output_dir is not None else (ws / ".nomos42_data" / "dist")
    if os.path.lexists(raw_out) and stat.S_ISLNK(os.lstat(raw_out).st_mode):
        raise ValueError("SYMLINK_OUTPUT_DIR_REJECTED")
    dist_dir = raw_out.resolve()
    dist_dir.mkdir(parents=True, exist_ok=True)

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
    (contents_dir / "Info.plist").write_bytes(plist_bytes)
    (contents_dir / "PkgInfo").write_bytes(b"APPL????")

    swift_src = ws / "apps" / "verification" / "macos_desktop" / "NomosVerifierApp.swift"
    if not swift_src.is_file() or swift_src.is_symlink():
        raise ValueError("MISSING_OR_SYMLINK_SWIFT_SOURCE")
    privacy_src = swift_src.parent / "PrivacyInfo.xcprivacy"
    if not privacy_src.is_file() or privacy_src.is_symlink():
        raise ValueError("MISSING_OR_SYMLINK_PRIVACY_MANIFEST")
    _write_regular_asset(resources_dir / "PrivacyInfo.xcprivacy", privacy_src.read_bytes())
    _write_regular_asset(resources_dir / "AppIcon.icns", render_icns(render_icon_png(128), render_icon_png(256)))

    exec_path = macos_dir / exec_name
    compiled = False
    exec_sha256 = ""
    selftest_output: dict[str, Any] = {}
    swiftc_bin = Path("/usr/bin/swiftc")

    if compile_binary and sys.platform == "darwin" and swiftc_bin.is_file():
        with tempfile.TemporaryDirectory(prefix="compliahead_swift_cache_") as cache_tmp:
            proc = subprocess.run(
                [str(swiftc_bin), "-module-cache-path", cache_tmp, "-O", "-o", str(exec_path), str(swift_src)],
                env=clean_subproc_env(),
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )
        if proc.returncode != 0:
            raise RuntimeError(f"SWIFTC_COMPILATION_FAILED:{proc.stderr.strip()[:400]}")
        os.chmod(exec_path, 0o755)
        if exec_path.read_bytes()[:4] not in MACHO_MAGICS:
            raise RuntimeError("INVALID_MACHO_EXECUTABLE_HEADER")
        codesign_bin = Path("/usr/bin/codesign")
        if codesign_bin.is_file():
            ent = swift_src.parent / "Entitlements.plist"
            ent_args = ["--entitlements", str(ent)] if ent.is_file() and not ent.is_symlink() else []
            cs_proc = subprocess.run(
                [str(codesign_bin), "--force", "--deep", *ent_args, "-s", "-", str(bundle_dir)],
                env=clean_subproc_env(),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if cs_proc.returncode != 0:
                raise RuntimeError(f"CODESIGN_ADHOC_FAILED:{cs_proc.stderr.strip()[:240]}")
        exec_sha256 = hashlib.sha256(exec_path.read_bytes()).hexdigest()
        compiled = True

        st_proc = subprocess.run(
            [str(exec_path), "--self-test-json"],
            env=clean_subproc_env(),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if st_proc.returncode != 0 or not st_proc.stdout.strip():
            raise RuntimeError(f"MACOS_APP_SELFTEST_FAILED:{st_proc.stderr.strip()[:200]}")
        selftest_output = json.loads(st_proc.stdout.strip().splitlines()[-1])
        if selftest_output.get("cryptokit_p256_ready") is not True:
            raise RuntimeError("MACOS_APP_CRYPTOKIT_SELFTEST_NOT_READY")

    _assert_zero_symlinks(bundle_dir)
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
    args = list(sys.argv[1:] if argv is None else argv)
    ws = ROOT
    compile_bin = True
    i = 0
    while i < len(args):
        if args[i] == "--manifest-only":
            compile_bin, i = False, i + 1
        elif args[i] == "--tauri-icons":
            sys.stdout.write(json.dumps({"tauri_icons_sha256": build_tauri_icon_set()}, indent=2, sort_keys=True) + "\n")
            return 0
        elif args[i] == "--workspace" and i + 1 < len(args):
            ws, i = Path(args[i + 1]).resolve(), i + 2
        else:
            sys.stderr.write(json.dumps({"error": "UNKNOWN_MACOS_APP_ARG", "arg": args[i]}) + "\n")
            return 2
    res = build_macos_verifier_app_bundle(compile_binary=compile_bin, workspace_root=ws)
    sys.stdout.write(json.dumps(res, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_build_macos_app())
