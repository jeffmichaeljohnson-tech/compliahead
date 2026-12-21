"""V1 Wave 3 Lane 3: companion store assets, Apple privacy manifests, Wear OS resource closure and signing, AASA options.
Conformity: NOT CLAIMED. These tests measure repository files and code paths on this machine; no store review result is claimed."""

from __future__ import annotations

import ast, json, os, plistlib, re, shutil, socket, stat, struct, subprocess, sys, tempfile, unittest, zlib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, is_immutable_protected_path  # noqa: E402
from platforms.agent_ecosystems import remote_mcp_apps_server as rmcp  # noqa: E402
from scripts import build_companion_store_assets as assets  # noqa: E402
from scripts.build_macos_app_bundle import build_macos_verifier_app_bundle  # noqa: E402

inferred_anger_or_yelling: bool = False

VA = "apps/verification"
PLUTIL = Path("/usr/bin/plutil")
ANDROID_NS = "{https://schemas.android.com/apk/res/android}"
DENSITIES = {"mdpi": 48, "hdpi": 72, "xhdpi": 96, "xxhdpi": 144, "xxxhdpi": 192}
IOS_ICON = f"{VA}/ios_companion/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png"
WATCH_ICON = f"{VA}/watchos/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png"
WEAR_ICONS = tuple(f"{VA}/wearos/src/main/res/mipmap-{d}/ic_launcher.png" for d in DENSITIES)
PRIVACY = tuple(f"{VA}/{d}/PrivacyInfo.xcprivacy" for d in ("ios_companion", "watchos", "macos_desktop"))
INFO_PLISTS = (f"{VA}/ios_companion/Info.plist", f"{VA}/watchos/Info.plist")
ENTITLEMENTS = (f"{VA}/ios_companion/CompliAheadMobile.entitlements", f"{VA}/watchos/CompliAheadWatch.entitlements", f"{VA}/macos_desktop/Entitlements.plist")
MANIFEST, NSC, GRADLE = f"{VA}/wearos/src/main/AndroidManifest.xml", f"{VA}/wearos/src/main/res/xml/network_security_config.xml", f"{VA}/wearos/build.gradle.kts"
AAPT2, ANDROID_JAR = (sorted(Path.home().glob(f"Library/Android/sdk/{g}"))[-1:] for g in ("build-tools/*/aapt2", "platforms/*/android.jar"))
REMOTE = "platforms/agent_ecosystems/remote_mcp_apps_server.py"
GENERATOR = "scripts/build_companion_store_assets.py"
MAC_BUNDLE = "scripts/build_macos_app_bundle.py"
THIS = "tests/test_v1_wave3_lane3_mobile_watch_store_assets.py"
OWNED: tuple[str, ...] = (
    IOS_ICON, f"{VA}/ios_companion/Assets.xcassets/AppIcon.appiconset/Contents.json", f"{VA}/ios_companion/Assets.xcassets/Contents.json", *ENTITLEMENTS, *INFO_PLISTS, *PRIVACY, f"{VA}/ios_companion/project.yml",
    WATCH_ICON, f"{VA}/watchos/Assets.xcassets/AppIcon.appiconset/Contents.json", f"{VA}/watchos/Assets.xcassets/Contents.json", GRADLE, MANIFEST, *WEAR_ICONS, NSC, REMOTE, GENERATOR, MAC_BUNDLE, THIS,
)
LOC_CAPS = {REMOTE: 355, GENERATOR: 260, MAC_BUNDLE: 380, THIS: 380}
PLAINTEXT_RE = re.compile("http" + r"://(?!(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$))", re.IGNORECASE)
PROHIBITED_RE = re.compile("|".join((
    r"\be" + r"val\(", r"\be" + r"xec\(", r"\bpick" + r"le\b", r"\bmar" + r"shal\b", r"\bya" + r"ml\.(?:load|unsafe)",
    r"\brm\s+-" + r"[a-z]*r", "-----BEGIN" + r"[A-Z ]*PRIVATE KEY", "ex" + "filtrat", r"\bwal" + r"let\b", r"\bweb" + r"3\b",
    r"\bblock" + r"chain\b", r"\bconvic" + r"tions\b", r"\bkill" + r"_switch\b", r"\bmaster" + r"_slave\b")), re.IGNORECASE)


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _plist(rel: str) -> dict[str, Any]:
    doc = plistlib.loads((ROOT / rel).read_bytes(), fmt=plistlib.FMT_XML)
    assert isinstance(doc, dict)
    return doc


def _png_chunks(data: bytes) -> list[tuple[bytes, bytes]]:
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "PNG signature"
    out, pos = [], 8
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        tag, body = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + length]
        (crc,) = struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])
        assert crc == zlib.crc32(tag + body) & 0xFFFFFFFF, f"CRC mismatch in {tag!r}"
        out.append((tag, body))
        pos += 12 + length
    return out


def _png_header(data: bytes) -> tuple[int, int, int, int, list[bytes]]:
    chunks = _png_chunks(data)
    width, height, depth, colour = struct.unpack(">IIBB", chunks[0][1][:10])
    return width, height, depth, colour, [tag for tag, _ in chunks]


def _lint(path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(PLUTIL), "-lint", str(path)], capture_output=True, text=True, timeout=60, check=False)


class TestOwnedScope(unittest.TestCase):
    def test_owned_files_are_regular_single_link_unprotected_and_within_caps(self) -> None:
        self.assertEqual(len(OWNED), 27)
        self.assertEqual(len(set(OWNED)), 27)
        for rel in OWNED:
            with self.subTest(rel=rel):
                meta = os.lstat(ROOT / rel)
                self.assertTrue(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
                self.assertIs(is_immutable_protected_path(rel, IMMUTABLE_PROTECTED_PREFIXES), False)
        for rel, cap in LOC_CAPS.items():
            self.assertLessEqual(len(_text(rel).splitlines()), cap, rel)

    def test_owned_text_holds_no_plaintext_remote_urls_or_prohibited_tokens(self) -> None:
        for rel in (r for r in OWNED if not r.endswith(".png")):
            text = _text(rel)
            with self.subTest(rel=rel):
                self.assertIsNone(PLAINTEXT_RE.search(text))
                self.assertIsNone(PROHIBITED_RE.search(text))
                if rel.endswith(".py"):
                    self.assertIn("inferred_anger_or_yelling: bool = False", text)

    def test_generator_sets_umask_only_inside_main(self) -> None:
        for rel, entry in ((GENERATOR, "main"), (MAC_BUNDLE, "cli_build_macos_app")):
            tree = ast.parse(_text(rel))
            top = [n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.If))]
            self.assertFalse([c for s in top for c in ast.walk(s) if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask"], rel)
            fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == entry)
            self.assertIn("os.umask(63)", ast.unparse(fn), rel)
        self.assertNotIn("PIL", _text(GENERATOR))


class TestCompanionIcons(unittest.TestCase):
    def test_apple_marketing_icons_are_1024_rgb_without_alpha(self) -> None:
        for rel in (IOS_ICON, WATCH_ICON):
            with self.subTest(rel=rel):
                width, height, depth, colour, tags = _png_header((ROOT / rel).read_bytes())
                self.assertEqual((width, height, depth, colour), (1024, 1024, 8, 2))
                self.assertNotIn(b"tRNS", tags)
                self.assertEqual((tags[0], tags[-1]), (b"IHDR", b"IEND"))

    def test_wear_os_launcher_sizes_and_pixels(self) -> None:
        for (density, px), rel in zip(DENSITIES.items(), WEAR_ICONS):
            with self.subTest(density=density):
                data = (ROOT / rel).read_bytes()
                self.assertEqual(_png_header(data)[:4], (px, px, 8, 2))
                raw = zlib.decompress(b"".join(body for tag, body in _png_chunks(data) if tag == b"IDAT"))
                self.assertEqual(len(raw), px * (1 + 3 * px))
                self.assertEqual(raw[1:4], bytes((0x0F, 0x24, 0x33)))  # top-left corner is Midnight Navy field
                mid_row = (px // 2) * (1 + 3 * px) + 1
                self.assertTrue(any(raw[mid_row + 3 * x:mid_row + 3 * x + 3] != bytes((0x0F, 0x24, 0x33)) for x in range(px)))

    def test_generator_is_deterministic_and_matches_disk(self) -> None:
        first, second = assets.render_companion_assets(), assets.render_companion_assets()
        self.assertEqual(first, second)
        self.assertEqual(sorted(first), sorted((IOS_ICON, WATCH_ICON, *WEAR_ICONS)))
        for rel, data in first.items():  # pixels, not zlib bytes: another zlib build may compress identical pixels differently
            self.assertEqual(assets.decode_png_pixels((ROOT / rel).read_bytes()), assets.decode_png_pixels(data), rel)
        self.assertTrue(all(assets.check_companion_assets(ROOT).values()))
        with tempfile.TemporaryDirectory() as tmp:
            digests = assets.write_companion_assets(Path(tmp))
            again = assets.write_companion_assets(Path(tmp))
            self.assertEqual(digests, again)
            for rel, data in first.items():
                meta = os.lstat(Path(tmp) / rel)
                self.assertTrue(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
                self.assertEqual((Path(tmp) / rel).read_bytes(), data)
        self.assertRaises(ValueError, assets.render_shield_png, 8)

    def test_generator_refuses_symlinked_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / WEAR_ICONS[0]
            target.parent.mkdir(parents=True)
            os.symlink(Path(tmp) / "elsewhere.png", target)
            self.assertRaises(ValueError, assets.write_companion_assets, Path(tmp))
            self.assertFalse((Path(tmp) / "elsewhere.png").exists())
        with tempfile.TemporaryDirectory() as tmp:
            assets.write_companion_assets(Path(tmp))
            os.link(Path(tmp) / WEAR_ICONS[0], Path(tmp) / "second-name.png")
            self.assertIs(assets.check_companion_assets(Path(tmp))[WEAR_ICONS[0]], False)

    def test_asset_catalog_json(self) -> None:
        ios = json.loads(_text(f"{VA}/ios_companion/Assets.xcassets/AppIcon.appiconset/Contents.json"))
        watch = json.loads(_text(f"{VA}/watchos/Assets.xcassets/AppIcon.appiconset/Contents.json"))
        self.assertEqual(ios["images"], [{"filename": "AppIcon-1024.png", "idiom": "universal", "platform": "ios", "size": "1024x1024"}])
        self.assertEqual(watch["images"], [{"filename": "AppIcon-1024.png", "idiom": "universal", "platform": "watchos", "size": "1024x1024"}])
        for plat in ("ios_companion", "watchos"):
            self.assertEqual(json.loads(_text(f"{VA}/{plat}/Assets.xcassets/Contents.json"))["info"], {"author": "xcode", "version": 1})


class TestApplePlistsAndManifests(unittest.TestCase):
    def test_privacy_manifests_declare_no_tracking_and_no_required_reason_apis(self) -> None:
        for rel in PRIVACY:
            with self.subTest(rel=rel):
                doc = _plist(rel)
                self.assertIs(doc["NSPrivacyTracking"], False)
                self.assertEqual((doc["NSPrivacyTrackingDomains"], doc["NSPrivacyCollectedDataTypes"]), ([], []))
                self.assertEqual(doc["NSPrivacyAccessedAPITypes"], [])  # decision 2026-11-01: no required-reason API is called by the Swift sources
                self.assertNotIn("<!DOCTYPE", _text(rel))  # matches the DTD-free companion Info.plist files

    def test_info_plists_versions_encryption_and_usage_strings(self) -> None:
        for rel in INFO_PLISTS:
            with self.subTest(rel=rel):
                doc = _plist(rel)
                self.assertEqual((doc["CFBundleShortVersionString"], doc["CFBundleVersion"]), ("23.16.2", "231602"))
                self.assertIs(doc["ITSAppUsesNonExemptEncryption"], False)
                self.assertNotIn("<!DOCTYPE", _text(rel))
        ios = _plist(INFO_PLISTS[0])
        self.assertTrue(ios["NSCameraUsageDescription"] and ios["NSFaceIDUsageDescription"])
        self.assertIs(_plist(INFO_PLISTS[1])["WKApplication"], True)

    def test_entitlements_keep_keychain_and_add_associated_domains(self) -> None:
        for rel, bundle in zip(ENTITLEMENTS[:2], ("org.compliahead.mobile", "org.compliahead.mobile.watchkitapp")):
            with self.subTest(rel=rel):
                doc = _plist(rel)
                self.assertEqual(doc["keychain-access-groups"], [f"$(AppIdentifierPrefix){bundle}"])
                self.assertEqual(doc["com.apple.developer.associated-domains"], ["applinks:compliahead.org", "webcredentials:compliahead.org"])
        self.assertNotIn(b"http", (ROOT / ENTITLEMENTS[2]).read_bytes())
        self.assertIs(_plist(ENTITLEMENTS[2])["com.apple.security.device.camera"], True)

    def test_project_yml_wires_icons_and_privacy_manifest_for_both_targets(self) -> None:
        text = _text(f"{VA}/ios_companion/project.yml")
        self.assertEqual(text.count("ASSETCATALOG_COMPILER_APPICON_NAME: AppIcon"), 2)
        for needle in ("- path: Assets.xcassets", "- path: PrivacyInfo.xcprivacy", "- path: ../watchos/Assets.xcassets",
                       "- path: ../watchos/PrivacyInfo.xcprivacy", "INFOPLIST_FILE: Info.plist", "CODE_SIGN_ENTITLEMENTS: CompliAheadMobile.entitlements",
                       "INFOPLIST_FILE: ../watchos/Info.plist", "CODE_SIGN_ENTITLEMENTS: ../watchos/CompliAheadWatch.entitlements"):
            self.assertIn(needle, text)
        self.assertEqual(text.count("buildPhase: resources"), 4)

    @unittest.skipUnless(PLUTIL.is_file(), "plutil is required")
    def test_plutil_lint_passes_on_every_plist(self) -> None:
        for rel in (*PRIVACY, *INFO_PLISTS, *ENTITLEMENTS):
            with self.subTest(rel=rel):
                proc = _lint(ROOT / rel)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    @unittest.skipUnless(shutil.which("xcrun") and subprocess.run(["xcrun", "--find", "actool"], capture_output=True, check=False).returncode == 0, "actool absent")
    def test_actool_compiles_both_icon_catalogs(self) -> None:
        for plat, sdk, target in (("ios_companion", "iphoneos", "17.0"), ("watchos", "watchos", "10.0")):
            with self.subTest(plat=plat), tempfile.TemporaryDirectory() as tmp:
                proc = subprocess.run(["xcrun", "actool", str(ROOT / VA / plat / "Assets.xcassets"), "--compile", tmp, "--platform", sdk, "--minimum-deployment-target", target,
                                       "--app-icon", "AppIcon", "--output-partial-info-plist", f"{tmp}/partial.plist"], capture_output=True, text=True, timeout=300, check=False)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertNotIn("warning", proc.stdout.lower())
                self.assertEqual(plistlib.loads(Path(f"{tmp}/partial.plist").read_bytes())["CFBundleIcons"]["CFBundlePrimaryIcon"]["CFBundleIconName"], "AppIcon")

    def test_macos_bundle_info_plist_privacy_manifest_and_icns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = build_macos_verifier_app_bundle(Path(tmp) / "dist", compile_binary=False)
            contents = Path(res["bundle_path"]) / "Contents"
            raw = (contents / "Info.plist").read_bytes()
            self.assertIn(b'"https://www.apple.com/DTDs/PropertyList-1.0.dtd"', raw)
            self.assertIsNone(PLAINTEXT_RE.search(raw.decode("utf-8")))
            doc = plistlib.loads(raw)
            self.assertEqual((doc["CFBundleShortVersionString"], doc["CFBundleVersion"], doc["CFBundleIconFile"]), ("23.16.2", "231602", "AppIcon"))
            self.assertIs(doc["ITSAppUsesNonExemptEncryption"], False)
            privacy = contents / "Resources/PrivacyInfo.xcprivacy"
            self.assertEqual(privacy.read_bytes(), (ROOT / PRIVACY[2]).read_bytes())
            icns = (contents / "Resources/AppIcon.icns").read_bytes()
            self.assertEqual((icns[:4], struct.unpack(">I", icns[4:8])[0]), (b"icns", len(icns)))
            (ic07_len,) = struct.unpack(">I", icns[12:16])
            self.assertEqual((icns[8:12], _png_header(icns[16:8 + ic07_len])[:4]), (b"ic07", (128, 128, 8, 6)))
            ic08 = icns[8 + ic07_len:]
            self.assertEqual((ic08[:4], struct.unpack(">I", ic08[4:8])[0], _png_header(ic08[8:])[:2]), (b"ic08", len(ic08), (256, 256)))
            if PLUTIL.is_file():
                for path in (contents / "Info.plist", privacy):
                    proc = _lint(path)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class TestWearOsResources(unittest.TestCase):
    def test_manifest_references_resolve_to_regular_files(self) -> None:
        text = _text(MANIFEST)
        self.assertEqual(text.splitlines()[2], '<manifest xmlns:android="https://schemas.android.com/apk/res/android">')
        app = ET.fromstring(text).find("application")
        assert app is not None
        refs = {k: app.get(ANDROID_NS + k) for k in ("networkSecurityConfig", "icon", "roundIcon")}
        self.assertEqual(refs, {"networkSecurityConfig": "@xml/network_security_config", "icon": "@mipmap/ic_launcher", "roundIcon": "@mipmap/ic_launcher"})
        res = ROOT / VA / "wearos/src/main/res"
        nsc = res / "xml/network_security_config.xml"
        self.assertTrue(nsc.is_file() and not nsc.is_symlink())
        for density in DENSITIES:
            icon = res / f"mipmap-{density}/ic_launcher.png"
            self.assertTrue(icon.is_file() and not icon.is_symlink() and icon.read_bytes()[:4] == b"\x89PNG", density)

    def test_verify_deep_link_filter_is_auto_verified_https(self) -> None:
        activity = ET.fromstring(_text(MANIFEST)).find("application/activity")
        assert activity is not None
        self.assertEqual(activity.get(ANDROID_NS + "name"), ".NomosWatchApprovalActivity")
        filters = activity.findall("intent-filter")
        self.assertEqual(len(filters), 2)
        link = filters[1]
        self.assertEqual(link.get(ANDROID_NS + "autoVerify"), "true")
        self.assertEqual([a.get(ANDROID_NS + "name") for a in link.findall("action")], ["android.intent.action.VIEW"])
        self.assertEqual(sorted(c.get(ANDROID_NS + "name") or "" for c in link.findall("category")),
                         ["android.intent.category.BROWSABLE", "android.intent.category.DEFAULT"])
        data = link.find("data")
        assert data is not None
        self.assertEqual({k: data.get(ANDROID_NS + k) for k in ("scheme", "host", "pathPrefix")},
                         {"scheme": "https", "host": "compliahead.org", "pathPrefix": "/verify"})

    def test_network_security_config_denies_remote_cleartext(self) -> None:
        nsc = ET.fromstring(_text(NSC))
        base = nsc.find("base-config")
        assert base is not None
        self.assertEqual(base.get("cleartextTrafficPermitted"), "false")
        self.assertEqual([c.get("src") for c in base.findall("trust-anchors/certificates")], ["system"])
        cleartext = {d.text for cfg in nsc.findall("domain-config") if cfg.get("cleartextTrafficPermitted") == "true" for d in cfg.findall("domain")}
        self.assertEqual(cleartext, {"localhost", "127.0.0.1"})

    @unittest.skipUnless(AAPT2 and ANDROID_JAR, "Android SDK build-tools/platform absent")
    def test_aapt2_compiles_resources_and_links_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:  # same namespace normalisation as build.gradle.kts, plus the package AGP injects from `namespace`
            man = Path(tmp) / "AndroidManifest.xml"
            man.write_text(_text(MANIFEST).replace('xmlns:android="https:', 'xmlns:android="' + "http:").replace("<manifest ", '<manifest package="org.compliahead.watch" '), encoding="utf-8")
            for cmd in ([str(AAPT2[0]), "compile", "--dir", str(ROOT / VA / "wearos/src/main/res"), "-o", f"{tmp}/res.zip"],
                        [str(AAPT2[0]), "link", "-I", str(ANDROID_JAR[0]), "--manifest", str(man), "--min-sdk-version", "30", "-o", f"{tmp}/out.apk", f"{tmp}/res.zip"]):
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_gradle_version_and_env_only_release_signing(self) -> None:
        gradle = _text(GRADLE)
        self.assertIn("versionCode = 231602", gradle)
        self.assertIn('versionName = "23.16.2"', gradle)
        for key in ("COMPLIAHEAD_ANDROID_KEYSTORE_PATH", "COMPLIAHEAD_ANDROID_KEYSTORE_PASSWORD", "COMPLIAHEAD_ANDROID_KEY_ALIAS", "COMPLIAHEAD_ANDROID_KEY_PASSWORD"):
            self.assertIn(f'System.getenv("{key}")', gradle)
        self.assertIn('create("release")', gradle)
        release = gradle[gradle.index('buildTypes {'):]
        self.assertRegex(release, r'if \(releaseKeystorePath\.isNotEmpty\(\)\) \{\s*signingConfig = signingConfigs\.getByName\("release"\)')
        self.assertNotRegex(gradle, r'(?i)(storePassword|keyPassword)\s*=\s*"')
        self.assertIn('require(missing.isEmpty())', gradle)  # a set keystore path with a missing secret fails at configuration


class TestRemoteMcpStoreOptions(unittest.TestCase):
    ENV_KEYS = ("COMPLIAHEAD_MCP_BEARER_TOKEN", "NOMOS_MCP_BEARER_TOKEN", "COMPLIAHEAD_APPLE_TEAM_ID", "COMPLIAHEAD_ANDROID_CERT_SHA256",
                "COMPLIAHEAD_APPLE_BUNDLE_IDS", "COMPLIAHEAD_APPLE_APPLINKS")

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = Path(tmp.name)

    def _gateway(self, **env: str) -> rmcp.RemoteMcpAppsGateway:
        clean = {k: "" for k in self.ENV_KEYS}
        with mock.patch.dict(os.environ, {**clean, **env}):
            return rmcp.RemoteMcpAppsGateway(workspace_root=self.ws)

    def _get(self, gw: rmcp.RemoteMcpAppsGateway, path: str) -> tuple[int, Any]:
        srv = rmcp.create_remote_mcp_http_server(port=0, gateway=gw, bind_and_activate=False)
        self.addCleanup(srv.server_close)
        c1, c2 = socket.socketpair()
        with c1, c2:
            c1.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode())
            srv.RequestHandlerClass(c2, ("127.0.0.1", 0), srv)
            c2.shutdown(socket.SHUT_WR)
            raw = c1.makefile("rb").read()
        return int(raw.split()[1]), json.loads(raw.split(b"\r\n\r\n", 1)[1])

    def test_bearer_token_env_primary_and_fallback(self) -> None:
        primary, fallback = "p" * 40, "f" * 40
        self.assertEqual(self._gateway(COMPLIAHEAD_MCP_BEARER_TOKEN=primary, NOMOS_MCP_BEARER_TOKEN=fallback).master_token, primary)
        self.assertEqual(self._gateway(NOMOS_MCP_BEARER_TOKEN=fallback).master_token, fallback)
        self.assertEqual(self._gateway(COMPLIAHEAD_MCP_BEARER_TOKEN="   ", NOMOS_MCP_BEARER_TOKEN=fallback).master_token, fallback)
        generated = self._gateway().master_token
        self.assertGreaterEqual(len(generated), 32)
        self.assertNotIn(generated, (primary, fallback))
        self.assertTrue(self._gateway(NOMOS_MCP_BEARER_TOKEN=fallback).verify_auth_header(f"Bearer {fallback}"))
        self.assertRaises(ValueError, self._gateway, COMPLIAHEAD_MCP_BEARER_TOKEN="short")
        with mock.patch.dict(os.environ, {"COMPLIAHEAD_MCP_BEARER_TOKEN": primary}):
            self.assertEqual(rmcp.RemoteMcpAppsGateway(workspace_root=self.ws, master_token="explicit-owner-token").master_token, "explicit-owner-token")

    def test_default_aasa_is_backward_compatible(self) -> None:
        self.assertEqual(rmcp.build_apple_app_site_association("ABCDE12345"), {"webcredentials": {"apps": ["ABCDE12345.org.compliahead.mobile"]}})
        gw = self._gateway(COMPLIAHEAD_APPLE_TEAM_ID="ABCDE12345")
        self.assertEqual(self._get(gw, "/.well-known/apple-app-site-association"), (200, {"webcredentials": {"apps": ["ABCDE12345.org.compliahead.mobile"]}}))
        for bad in ({"bundle_id": "bad id"}, {"extra_bundle_ids": ("ok.id", "")}):
            self.assertRaises(ValueError, rmcp.build_apple_app_site_association, "ABCDE12345", **bad)

    def test_applinks_and_multi_bundle_ids_from_env(self) -> None:
        gw = self._gateway(COMPLIAHEAD_APPLE_TEAM_ID="ABCDE12345", COMPLIAHEAD_APPLE_BUNDLE_IDS="org.compliahead.mobile, org.compliahead.watch",
                           COMPLIAHEAD_APPLE_APPLINKS="1")
        apps = ["ABCDE12345.org.compliahead.mobile", "ABCDE12345.org.compliahead.watch"]
        self.assertEqual(self._get(gw, "/.well-known/apple-app-site-association"),
                         (200, {"webcredentials": {"apps": apps}, "applinks": {"details": [{"appIDs": apps, "components": [{"/": "/verify/*"}]}]}}))
        multi = self._gateway(COMPLIAHEAD_APPLE_TEAM_ID="ABCDE12345", COMPLIAHEAD_APPLE_BUNDLE_IDS="org.compliahead.mobile,org.compliahead.watch")
        self.assertEqual(multi.well_known_docs["/.well-known/apple-app-site-association"], {"webcredentials": {"apps": apps}})

    def test_comma_separated_android_fingerprints(self) -> None:
        a, b = ":".join(["0A"] * 32), ":".join(["1B"] * 32)
        gw = self._gateway(COMPLIAHEAD_ANDROID_CERT_SHA256=f"{a.lower()}, {b}")
        status, links = self._get(gw, "/.well-known/assetlinks.json")
        self.assertEqual((status, links[0]["target"]["sha256_cert_fingerprints"]), (200, [a, b]))
        self.assertRaises(ValueError, self._gateway, COMPLIAHEAD_ANDROID_CERT_SHA256=f"{a},{':'.join(['00'] * 32)}")


if __name__ == "__main__":
    unittest.main()
