#!/usr/bin/env python3
"""CompliAhead Category B Desktop Signing, Notarization & Package-Manager Manifest Planner (`scripts/category_b_desktop_notarize.py`).
Produces argv plans; never runs `codesign`, `notarytool` or `signtool` itself. Conformity: NOT CLAIMED."""

from __future__ import annotations

import hashlib, hmac, json, os, plistlib, re, stat, sys, urllib.parse
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

inferred_anger_or_yelling: bool = False

MACHO_MAGICS: frozenset[bytes] = frozenset({b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"})
NESTED_BUNDLE_SUFFIXES: tuple[str, ...] = (".framework", ".app", ".xpc", ".appex", ".bundle")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
CERT_THUMBPRINT_RE = re.compile(r"^[0-9A-Fa-f]{40}$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
CASK_TOKEN_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
WINGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*\.[A-Za-z0-9][A-Za-z0-9.-]*$")
WINGET_MANIFEST_VERSION = "1.6.0"
STUDIO_DESC = "AI compliance gap checker and publishing gate studio"
STUDIO_ZAP = tuple(f"~/Library/{d}/org.compliahead.studio{s}" for d, s in (
    ("Application Support", ""), ("Caches", ""), ("Preferences", ".plist"), ("Saved Application State", ".savedState"), ("WebKit", ""),
))
COMMANDS = ("plan-macos", "plan-windows", "plan-dmg", "plan-exec", "verify-post-sign", "render-homebrew", "render-winget")
UNSAFE_TEXT_RE = re.compile(r'["\\\x00-\x1f\x7f]|#[{@$]')  # Ruby interpolates #{...}, #@ivar and #$gvar


def require_https_url(url: str, label: str) -> str:
    parts = urllib.parse.urlsplit(url if isinstance(url, str) else "")
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or any(c.isspace() for c in url):
        raise ValueError(f"{label}_MUST_BE_HTTPS_WITHOUT_CREDENTIALS")
    return url

def require_sha256(value: str, label: str) -> str:
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise ValueError(f"{label}_MUST_BE_64_HEX")
    if set(value) == {"0"}:
        raise ValueError(f"{label}_ALL_ZERO_PLACEHOLDER")
    return value.lower()

def _safe_text(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or UNSAFE_TEXT_RE.search(value):
        raise ValueError(f"{label}_EMPTY_OR_UNSAFE_CHARACTERS")
    return value.strip()

def is_macho(path: Path) -> bool:
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_size < 4:
        return False
    with open(path, "rb") as fh:
        return fh.read(4) in MACHO_MAGICS


def _main_executable(bundle: Path) -> str:
    """`CFBundleExecutable` from `<bundle>/Contents/Info.plist`, or `""` when absent or unreadable."""
    try:
        with open(bundle / "Contents" / "Info.plist", "rb") as fh:
            return str(plistlib.load(fh).get("CFBundleExecutable") or "")
    except (OSError, ValueError, plistlib.InvalidFileException):
        return ""

def discover_nested_code(app_path: Path) -> list[str]:
    """Every nested bundle and Mach-O file inside `app_path` (relative POSIX paths), except the top-level main executable."""
    app = Path(app_path)
    exe_name = _main_executable(app)
    main_exe = app / "Contents" / "MacOS" / exe_name if exe_name else None
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(app, followlinks=False):
        cur = Path(dirpath)
        in_framework = any(seg.endswith(".framework") for seg in cur.relative_to(app).as_posix().split("/"))
        for name in dirnames + filenames:
            if stat.S_ISLNK(os.lstat(cur / name).st_mode) and not in_framework:
                raise PermissionError(f"SYMLINK_IN_APP_BUNDLE:{(cur / name).relative_to(app).as_posix()}")
        dirnames[:] = sorted(d for d in dirnames if not stat.S_ISLNK(os.lstat(cur / d).st_mode))
        found += [(cur / d).relative_to(app).as_posix() for d in dirnames if d.endswith(NESTED_BUNDLE_SUFFIXES)]
        found += [(cur / f).relative_to(app).as_posix() for f in sorted(filenames) if cur / f != main_exe and is_macho(cur / f)]
    return found


def _sign_argv(identity: str, target: str, entitlements: str | None = None, *, exe: str = "codesign") -> list[str]:
    argv = [exe, "--force", "--timestamp", "--options", "runtime", "--sign", identity]
    return argv + (["--entitlements", entitlements] if entitlements else []) + [target]

def assert_codesign_plan_safe(plan: list[list[str]]) -> None:
    """Refuse `--deep` on any signing step and the ad-hoc identity `-` anywhere in a notarization plan."""
    for argv in plan:
        if not argv or argv[0] not in ("codesign", "/usr/bin/codesign") or "--sign" not in argv:
            continue
        if any(a == "--deep" or a.startswith("--deep=") for a in argv):
            raise ValueError("CODESIGN_DEEP_FORBIDDEN_ON_SIGN")
        if argv[argv.index("--sign") + 1] == "-":
            raise ValueError("ADHOC_IDENTITY_CANNOT_BE_NOTARIZED")
        if "runtime" not in argv or "--timestamp" not in argv:
            raise ValueError("HARDENED_RUNTIME_AND_TIMESTAMP_REQUIRED")


def plan_macos_inside_out_signing(app_path: str | Path, identity: str, entitlements: str | Path, notary_profile: str,
                                  nested_code: list[str] | None = None) -> dict[str, Any]:
    """Return the ordered argv plan for signing, notarizing and stapling one `.app` bundle."""
    app = Path(app_path)
    if app.suffix != ".app":
        raise ValueError("MACOS_TARGET_MUST_BE_DOT_APP")
    if not isinstance(identity, str) or identity.strip() in ("", "-"):
        raise ValueError("ADHOC_IDENTITY_CANNOT_BE_NOTARIZED")
    profile = _safe_text(notary_profile, "NOTARY_KEYCHAIN_PROFILE")
    entitlements_str = _safe_text(str(entitlements or ""), "ENTITLEMENTS_PATH")
    nested = list(discover_nested_code(app) if nested_code is None else nested_code)
    for rel in nested:
        if rel.startswith("/") or ".." in rel.split("/") or not rel:
            raise ValueError(f"NESTED_CODE_PATH_UNSAFE:{rel}")
    ordered = sorted(dict.fromkeys(nested), key=lambda r: (-len(r.split("/")), r))
    archive = str(app.with_suffix(".notarize.zip"))
    plan = [
        *(_sign_argv(identity, str(app / rel)) for rel in ordered),
        _sign_argv(identity, str(app), entitlements_str),
        ["codesign", "--verify", "--deep", "--strict", "--verbose=2", str(app)],
        ["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(app), archive],
        ["xcrun", "notarytool", "submit", archive, "--keychain-profile", profile, "--wait"],
        ["xcrun", "stapler", "staple", str(app)],
        ["xcrun", "stapler", "validate", str(app)],
        ["spctl", "--assess", "--type", "execute", "--verbose=2", str(app)],
    ]
    assert_codesign_plan_safe(plan)
    return {"platform": "macos", "signing_order": ordered + ["."], "plan": plan}


def plan_windows_authenticode_signing(files: list[str], cert_sha1_thumbprint: str, timestamp_url: str) -> dict[str, Any]:
    """Return `signtool sign` + `signtool verify` argv lists (SHA-256 file and timestamp digests, RFC 3161 HTTPS TSA)."""
    if not CERT_THUMBPRINT_RE.fullmatch(cert_sha1_thumbprint or ""):
        raise ValueError("CERT_THUMBPRINT_MUST_BE_40_HEX")
    tsa = require_https_url(timestamp_url, "TIMESTAMP_URL")
    if not files or any(not str(f).lower().endswith((".exe", ".msi", ".dll")) for f in files):
        raise ValueError("WINDOWS_SIGN_TARGETS_MUST_BE_EXE_MSI_OR_DLL")
    sign = [["signtool", "sign", "/fd", "SHA256", "/td", "SHA256", "/tr", tsa, "/sha1", cert_sha1_thumbprint.upper(), str(f)] for f in files]
    verify = [["signtool", "verify", "/pa", "/v", str(f)] for f in files]
    return {"platform": "windows", "plan": sign + verify}


def render_homebrew_cask(token: str, version: str, sha256: str, url: str, app_name: str, homepage: str, desc: str,
                         min_macos: str = "ventura", zap_trash: tuple[str, ...] = ()) -> str:
    """Render a Homebrew cask (`Casks/<token>.rb`)."""
    if not CASK_TOKEN_RE.fullmatch(token or "") or not VERSION_RE.fullmatch(version or ""):
        raise ValueError("CASK_TOKEN_OR_VERSION_INVALID")
    if not re.fullmatch(r"[a-z_]+", min_macos or ""):
        raise ValueError("CASK_MIN_MACOS_INVALID")
    app = _safe_text(app_name, "CASK_APP_NAME")
    if not app.endswith(".app") or "/" in app:
        raise ValueError("CASK_APP_NAME_MUST_BE_DOT_APP")
    zap_lines = ["", "  zap trash: [",
        *(f'    "{_safe_text(z if str(z).startswith("~/Library/") and ".." not in str(z).split("/") else "", "CASK_ZAP_PATH")}",' for z in zap_trash),
        "  ]"] if zap_trash else []
    studio = token == "compliahead-studio" and app == "CompliAhead Studio.app"
    lines = [
        f'cask "{token}" do', f'  version "{version}"', f'  sha256 "{require_sha256(sha256, "CASK_SHA256")}"', "",
        f'  url "{_safe_text(require_https_url(url, "CASK_URL"), "CASK_URL")}"', f'  name "{app.removesuffix(".app")}"',
        f'  desc "{_safe_text(desc, "CASK_DESC")}"', f'  homepage "{_safe_text(require_https_url(homepage, "CASK_HOMEPAGE"), "CASK_HOMEPAGE")}"',
        "", f'  depends_on macos: ">= :{min_macos}"', *(['  depends_on formula: "python"'] if studio else []), "",
        f'  app "CompliAhead.app", target: "{app}"' if studio else f'  app "{app}"', *zap_lines, "end",
    ]
    return "\n".join(lines) + "\n"


def _yaml(doc: dict[str, Any], indent: str = "") -> str:
    out = []
    for key, val in doc.items():
        if isinstance(val, dict):
            out.append(f"{indent}{key}:\n{_yaml(val, indent + '  ')}")
        elif isinstance(val, list):
            out.append(f"{indent}{key}:\n" + "".join(f"{indent}  - " + _yaml(item, indent + "    ").lstrip() for item in val))
        else:
            out.append(f"{indent}{key}: {json.dumps(val, ensure_ascii=False)}\n")
    return "".join(out)


def render_winget_manifest(identifier: str, version: str, installer_url: str, sha256: str, publisher: str, name: str,
                           license_name: str, short_description: str, installer_type: str = "msi",
                           architecture: str = "x64", package_url: str = "") -> dict[str, str]:
    if not WINGET_ID_RE.fullmatch(identifier or "") or not VERSION_RE.fullmatch(version or ""):
        raise ValueError("WINGET_IDENTIFIER_OR_VERSION_INVALID")
    if installer_type not in ("msi", "nullsoft", "wix", "inno", "exe") or architecture not in ("x64", "arm64", "x86"):
        raise ValueError("WINGET_INSTALLER_TYPE_OR_ARCH_INVALID")
    digest = require_sha256(sha256, "WINGET_SHA256").upper()
    base, tail = {"PackageIdentifier": identifier, "PackageVersion": version}, {"ManifestVersion": WINGET_MANIFEST_VERSION}
    installer = {"Architecture": architecture, "InstallerUrl": require_https_url(installer_url, "WINGET_INSTALLER_URL"), "InstallerSha256": digest}
    docs = {
        f"{identifier}.yaml": {**base, "DefaultLocale": "en-US", "ManifestType": "version", **tail},
        f"{identifier}.installer.yaml": {**base, "InstallerType": installer_type,
            **({"Dependencies": {"PackageDependencies": [{"PackageIdentifier": "Python.Python.3.13"}]}} if identifier == "CompliAhead.Studio" else {}),
            "Installers": [installer], "ManifestType": "installer", **tail},
        f"{identifier}.locale.en-US.yaml": {
            **base, "PackageLocale": "en-US", "Publisher": _safe_text(publisher, "WINGET_PUBLISHER"),
            "PackageName": _safe_text(name, "WINGET_NAME"),
            **({"PackageUrl": require_https_url(package_url, "WINGET_PACKAGE_URL")} if package_url else {}),
            "License": _safe_text(license_name, "WINGET_LICENSE"),
            "ShortDescription": _safe_text(short_description, "WINGET_SHORT_DESCRIPTION"),
            "ManifestType": "defaultLocale", **tail,
        },
    }
    header = f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.{{}}.{WINGET_MANIFEST_VERSION}.schema.json\n"
    return {fname: header.format(doc["ManifestType"]) + _yaml(doc) for fname, doc in docs.items()}


def build_macos_dmg_plan(app_path: Path, dmg_out: Path, *, identity: str = "Developer ID Application", notary_profile: str = "compliahead-notary") -> list[list[str]]:
    """Argv steps that wrap a signed `.app` in a UDZO DMG, sign, notarize, staple and assess the DMG itself."""
    app, dmg = Path(app_path).as_posix(), Path(dmg_out).as_posix()
    if not app.endswith(".app") or not dmg.endswith(".dmg") or app.startswith("-") or dmg.startswith("-"):
        raise ValueError("DMG_PLAN_NEEDS_DOT_APP_SOURCE_AND_DOT_DMG_OUTPUT")
    if not isinstance(identity, str) or identity.strip() in ("", "-"):
        raise ValueError("ADHOC_IDENTITY_CANNOT_BE_NOTARIZED")
    ident, profile = _safe_text(identity, "CODESIGN_IDENTITY"), _safe_text(notary_profile, "NOTARY_KEYCHAIN_PROFILE")
    return [
        ["hdiutil", "create", "-volname", "CompliAhead", "-srcfolder", app, "-ov", "-format", "UDZO", dmg],
        ["codesign", "--force", "--sign", ident, "--timestamp", dmg],
        ["xcrun", "notarytool", "submit", dmg, "--keychain-profile", profile, "--wait"],
        ["xcrun", "stapler", "staple", dmg], ["xcrun", "stapler", "validate", dmg],
        ["spctl", "-a", "-t", "open", "--context", "context:primary-signature", "-vv", dmg],
    ]


def build_executable_signing_plan(
    artifact_root: str | Path, app_path: str | Path, identity: str, entitlements: str | Path,
    notary_profile: str, *, dmg_out: str | Path | None = None, nested_code: list[str] | None = None,
) -> dict[str, Any]:
    """Build an `execute_signing_plan.py`-compatible JSON plan (`INT-W6-03` + `RR6-07`) inside `artifact_root`."""
    root_str = os.path.normpath(str(artifact_root))
    if not os.path.isabs(root_str) or ".." in root_str.replace("\\", "/").split("/"):
        raise ValueError("ARTIFACT_ROOT_MUST_BE_ABSOLUTE_NORMALISED")
    app, ent = Path(os.path.normpath(str(app_path))), Path(os.path.normpath(str(entitlements)))
    targets = [("APP_PATH", app), ("ENTITLEMENTS_PATH", ent), *((("DMG_OUT", Path(os.path.normpath(str(dmg_out)))),) if dmg_out is not None else ())]
    for label, p in targets:
        if not os.path.isabs(str(p)) or not str(p).startswith(root_str + os.sep):
            raise ValueError(f"TARGET_OUTSIDE_ARTIFACT_ROOT:{label}")
    if app.suffix != ".app" or not isinstance(identity, str) or identity.strip() in ("", "-"):
        raise ValueError("INVALID_APP_OR_SIGNING_IDENTITY")
    profile = _safe_text(notary_profile, "NOTARY_KEYCHAIN_PROFILE")
    nested = sorted(dict.fromkeys(discover_nested_code(app) if nested_code is None else nested_code), key=lambda r: (-len(r.split("/")), r))
    cs, xc = "/usr/bin/codesign", "/usr/bin/xcrun"
    steps = [*(_sign_argv(identity, str(app / rel), exe=cs) for rel in nested), _sign_argv(identity, str(app), str(ent), exe=cs),
             [cs, "--verify", "--deep", "--strict", "--verbose=2", str(app)],
             [xc, "notarytool", "submit", str(app.with_suffix(".notarize.zip")), "--keychain-profile", profile, "--wait"],
             [xc, "stapler", "staple", str(app)], [xc, "stapler", "validate", str(app)]]
    if dmg_out is not None:
        dmg = str(Path(os.path.normpath(str(dmg_out))))
        steps += [[cs, "--force", "--timestamp", "--options", "runtime", "--sign", identity, dmg], [xc, "notarytool", "submit", dmg, "--keychain-profile", profile, "--wait"], [xc, "stapler", "staple", dmg], [xc, "stapler", "validate", dmg]]
    assert_codesign_plan_safe(steps)
    return {"artifact_root": root_str, "steps": [{"argv": a} for a in steps]}


def _open_regular(path: Path) -> Any:
    if os.path.islink(path): raise PermissionError("SYMLINK_NOT_ALLOWED")
    fh = os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)), "rb")
    if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
        fh.close()
        raise PermissionError("NOT_REGULAR_FILE")
    return fh


def _manifest_digests(path: Path) -> dict[str, str]:
    with _open_regular(path) as fh:
        doc = json.loads(fh.read(1 << 20).decode("utf-8"))
    out: dict[str, str] = {}
    for target, entry in sorted(doc["platforms"].items()):
        name = urllib.parse.unquote(urllib.parse.urlsplit(entry["url"]).path.rsplit("/", 1)[-1])
        if name in ("", ".", "..") or any(c in name for c in "/\\\x00"):
            raise ValueError(f"UPDATER_URL_FILE_NAME_UNSAFE:{target}")
        if out.setdefault(name, str(entry["sha256"]).lower()) != str(entry["sha256"]).lower():
            raise ValueError(f"UPDATER_MANIFEST_CONFLICTING_DIGESTS:{name}")
    return out


def verify_post_sign_checksums(sums_file: Path, artifact_dir: Path, updater_manifest: Path | None = None) -> dict[str, Any]:
    """Recompute SHA-256 of every file after signing/stapling; `ok` is False on drift, a missing, symlinked or unlisted file."""
    sums, base = Path(sums_file), Path(artifact_dir)
    problems, expected, manifest, files = [], {}, {}, {}  # type: list[str], dict[str, str], dict[str, str], dict[str, str]
    if os.path.islink(base) or not base.is_dir():
        return {"ok": False, "problems": ["ARTIFACT_DIR_SYMLINK_OR_MISSING"], "files": {}, "checked": 0}
    try:
        with _open_regular(sums) as fh:
            lines = fh.read(1 << 20).decode("utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        lines, problems = [], [f"SUMS_FILE_UNREADABLE_OR_SYMLINK:{type(exc).__name__}"]
    for line in filter(str.strip, lines):
        m = re.fullmatch(r"([0-9a-fA-F]{64}) [ *]([^/\\\x00]+)", line)
        if not m or m.group(2) in (".", "..", *expected):
            problems.append(f"SUMS_LINE_INVALID_OR_DUPLICATE:{line[:120]}")
        else:
            expected[m.group(2)] = m.group(1).lower()
    if updater_manifest is not None:
        try:
            manifest = _manifest_digests(Path(updater_manifest))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            problems.append(f"UPDATER_MANIFEST_INVALID:{type(exc).__name__}")
    for name in sorted(set(expected) | set(manifest)):
        try:
            with _open_regular(base / name) as fh:
                files[name] = hashlib.file_digest(fh, "sha256").hexdigest()
        except OSError:
            problems.append(f"{'SYMLINK_REJECTED' if os.path.islink(base / name) else 'MISSING_OR_UNREADABLE'}:{name}")
            continue
        problems += [f"DIGEST_DRIFT_{label}:{name}" for label, table in (("SHA256SUMS", expected), ("LATEST_JSON", manifest))
                     if name in table and not hmac.compare_digest(table[name], files[name])]
    listed = set(expected) | set(manifest) | ({sums.name} if sums.parent.resolve() == base.resolve() else set())
    problems += [f"UNLISTED_FILE:{p.name}" for p in sorted(base.iterdir()) if p.name not in listed] + ([] if expected else ["SUMS_FILE_EMPTY"])
    return {"ok": not problems, "problems": problems, "files": files, "checked": len(files)}


def _render_cli(cmd: str, opts: dict[str, str]) -> dict[str, Any]:
    ver, digest, url, desc = (opts.get(f"--{k}", "") for k in ("version", "sha256", "url", "desc"))
    desc, home = desc or STUDIO_DESC, "https://compliahead.org"
    if cmd == "render-homebrew":
        return {"files": {"compliahead-studio.rb": render_homebrew_cask("compliahead-studio", ver, digest, url, "CompliAhead Studio.app", home, desc, "sonoma", STUDIO_ZAP)}}
    return {"files": render_winget_manifest("CompliAhead.Studio", ver, url, digest, "CompliAhead", "CompliAhead Studio", "Apache-2.0", desc, opts.get("--installer-type", "msi"), package_url=home)}


def main(argv: list[str] | None = None) -> int:
    """One of `COMMANDS` plus `--flag value` pairs (see each function). Exit 0 on pass, 2 on refusal or post-sign drift."""
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in COMMANDS:
        sys.stdout.write(json.dumps({"error": "USAGE: " + " | ".join(COMMANDS)}) + "\n")
        return 2
    opts, files, idx = {}, [], 1  # type: dict[str, str], list[str], int
    while idx < len(args):
        if args[idx].startswith("--") and idx + 1 < len(args):
            opts[args[idx]], idx = args[idx + 1], idx + 2
        else:
            files, idx = files + [args[idx]], idx + 1
    try:
        if args[0] == "plan-macos":
            rep = plan_macos_inside_out_signing(opts.get("--app", ""), opts.get("--identity", ""), opts.get("--entitlements", ""), opts.get("--notary-profile", ""))
        elif args[0] == "plan-windows":
            rep = plan_windows_authenticode_signing(files, opts.get("--cert-sha1", ""), opts.get("--tsa", ""))
        elif args[0] == "plan-dmg":
            extra = {k.replace("-", "_"): opts[f"--{k}"] for k in ("identity", "notary-profile") if f"--{k}" in opts}
            rep = {"platform": "macos-dmg", "plan": build_macos_dmg_plan(Path(opts.get("--app", "")), Path(opts.get("--dmg-out", "")), **extra)}
        elif args[0] == "plan-exec":
            rep = build_executable_signing_plan(opts.get("--artifact-root", ""), opts.get("--app", ""), opts.get("--identity", ""), opts.get("--entitlements", ""), opts.get("--notary-profile", ""), dmg_out=opts.get("--dmg-out"))
        elif args[0] == "verify-post-sign":
            man = Path(opts["--updater-manifest"]) if "--updater-manifest" in opts else None
            rep = verify_post_sign_checksums(Path(opts.get("--sums", "")), Path(opts.get("--artifact-dir", "")), man)
        else:
            rep = _render_cli(args[0], opts)
    except (OSError, ValueError) as exc:
        sys.stdout.write(json.dumps({"error": f"{type(exc).__name__}:{str(exc)[:200]}"}) + "\n")
        return 2
    sys.stdout.write(json.dumps(rep, indent=2) + "\n")
    return 2 if rep.get("ok") is False else 0


if __name__ == "__main__":
    raise SystemExit(main())
