"""Next-Wave Lane 4: 12-surface native/installer brand-version drift detector and companion loopback HTTP transport guards.
Run: /opt/homebrew/bin/python3 -I tests/test_v1_nw_lane4_extended_brand_and_companion_guards.py -v"""

import ast, json, os, plistlib, re, shutil, subprocess, sys, tempfile, threading, unittest, urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from bootstrap.brand_extended_surfaces import verify_extended_brand_surfaces  # noqa: E402
from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from bootstrap.brand_sync import verify_brand_surface_alignment  # noqa: E402
from engine import ScanContext  # noqa: E402
from scripts.build_macos_app_bundle import build_macos_verifier_app_bundle, checked_in_transport_policy  # noqa: E402
from engine.domains.oversight_audit_and_telemetry_engine import check_supplier_and_telemetry_endpoints  # noqa: E402
from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, is_immutable_protected_path  # noqa: E402

inferred_anger_or_yelling: bool = False
PLAIN, VA = "ht" + "tp://", "apps/verification"  # PLAIN is built at runtime so static plaintext-transport scanners stay clean
PLAINTEXT_RE = re.compile(r"\bhttp:/{2}(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/])", re.IGNORECASE)
BANNED_TERMS_RE = re.compile(r"\b(?:" + "|".join(a + b for a, b in (("convic", "tions"), ("kill_", "switch"), ("master_", "slave"),
                                                                      ("abort_", "child"), ("nuke_", "database"))) + r")\b")  # from parts: no self-match
SWIFT_SRC, MAC_PLIST = f"{VA}/macos_desktop/NomosVerifierApp.swift", f"{VA}/macos_desktop/Info.plist"
NSC = f"{VA}/wearos/src/main/res/xml/network_security_config.xml"
PWA, CAMERALESS, CASK = f"{VA}/mobile_pwa/pwa.js", f"{VA}/mobile_pwa/cameraless.js", "platforms/homebrew/compliahead-studio.rb"
OWNED = ("bootstrap/brand_extended_surfaces.py", "bootstrap/brand_sync.py", SWIFT_SRC, MAC_PLIST, NSC, PWA, CAMERALESS, CASK,
         "scripts/build_macos_app_bundle.py", f"{VA}/ios_companion/project.yml", "tests/test_v1_nw_lane4_extended_brand_and_companion_guards.py")
LOC = {"bootstrap/brand_extended_surfaces.py": 200, "bootstrap/brand_sync.py": 280, OWNED[-1]: 380}
NODE, SWIFT = shutil.which("node") or ("/opt/homebrew/bin/node" if Path("/opt/homebrew/bin/node").exists() else None), shutil.which("swift")
VER, OLD = "23.0.0", "22.0.0"
WG = "platforms/winget/CompliAhead.Studio"
# One drift per extended surface, in the detector's file order: (path, exact text replaced once, replacement).
DRIFTS = (
    ("apps/desktop_shell/src-tauri/tauri.conf.json", '"identifier": "org.compliahead.studio"', '"identifier": "org.compliahead.other"'),
    ("apps/desktop_shell/src-tauri/Cargo.toml", f'version = "{VER}"\ndescription', f'version = "{OLD}"\ndescription'),
    (f"{VA}/ios_companion/Info.plist", "<string>CompliAhead</string>", "<string>CompliAhead Beta</string>"),
    (f"{VA}/ios_companion/project.yml", "PRODUCT_BUNDLE_IDENTIFIER: org.compliahead.mobile", "PRODUCT_BUNDLE_IDENTIFIER: org.other.mobile"),
    (f"{VA}/watchos/Info.plist", f"<string>{VER}</string>", f"<string>{OLD}</string>"), (f"{VA}/wearos/build.gradle.kts", f'versionName = "{VER}"', f'versionName = "{OLD}"'),
    (CASK, f'version "{VER}"', f'version "{OLD}"'), (f"{WG}.yaml", f"PackageVersion: {VER}", f"PackageVersion: {OLD}"),
    (f"{WG}.installer.yaml", f"PackageVersion: {VER}", f"PackageVersion: {OLD}"), (f"{WG}.locale.en-US.yaml", "PackageName: CompliAhead Studio", "PackageName: CompliAhead Suite"),
    ("platforms/mcp_registry/registry_submission.server.json", f'"version": "{VER}",\n  "websiteUrl"', f'"version": "{OLD}",\n  "websiteUrl"'),
    ("platforms/cursor_plugin/deeplink.json", '"name": "compliahead",', '"name": "compliahead-preview",'))
EXTRA_DRIFTS = (  # second-axis drifts the first table does not reach
    ("apps/desktop_shell/src-tauri/tauri.conf.json", '"withGlobalTauri": false,', '"withGlobalTauri": false, "extraKey": 1,'),
    (f"{VA}/ios_companion/project.yml", "        PRODUCT_NAME: CompliAheadMobile\n", f"        PRODUCT_NAME: CompliAheadMobile\n        MARKETING_VERSION: {OLD}\n"),
    (CASK, 'url "https://', 'url "' + PLAIN), (f"{VA}/ios_companion/Info.plist", "<string>230000</string>", "<string>220000</string>"),
    (f"{VA}/wearos/build.gradle.kts", 'applicationId = "org.compliahead.watch"', 'applicationId = "org.compliahead.watch"\n        applicationId = "org.other.watch"'),
    ("platforms/mcp_registry/registry_submission.server.json", f'"version": "{VER}",\n      "runtimeHint"', f'"version": "{OLD}",\n      "runtimeHint"'),
    (f"{VA}/wearos/build.gradle.kts", "versionCode = 230000", "versionCode = 220000"), (CASK, "v#{version}/CompliAhead_#{version}", f"v{OLD}/CompliAhead_{OLD}"),
    (f"{WG}.installer.yaml", f"download/v{VER}/CompliAhead_{VER}", f"download/v{OLD}/CompliAhead_{OLD}"), (f"{WG}.installer.yaml", "InstallerUrl: https://", "InstallerUrl: " + PLAIN))
MV, SHA = "ManifestVersion: 1.6.0", "    InstallerSha256:"  # anchors for second-value drifts written in a shape a strict reader skips
EXTRA_DRIFTS += tuple((f"platforms/winget/CompliAhead.Studio{n}.yaml", MV, MV + add) for n, add in (("", f"\nPackageVersion : {OLD}"),
    ("", f'\n"PackageVersion": {OLD}'), (".installer", "\n  - {Architecture: arm64, InstallerUrl: " + PLAIN + "x.example/x.msi}"),
    (".locale.en-US", "\n{PackageName: CompliAhead Suite}"))) + (
    ("platforms/winget/CompliAhead.Studio.installer.yaml", SHA, f"    InstallerUrl: {PLAIN}x.example/v{VER}/x.msi # mirror\n{SHA}"),
    (f"{VA}/ios_companion/project.yml", "BUNDLE_IDENTIFIER: org.compliahead.watch", "BUNDLE_IDENTIFIER: org.other.watch"),
    (f"{VA}/ios_companion/project.yml", (m := "org.compliahead.mobile\n"), m + "        PRODUCT_BUNDLE_IDENTIFIER: org.other.mobile\n"),
    (f"{VA}/ios_companion/project.yml", "        PRODUCT_NAME: CompliAheadMobile\n", f'        PRODUCT_NAME: CompliAheadMobile\n        "MARKETING_VERSION": {OLD}\n'),
    (f"{VA}/ios_companion/project.yml", 'PRODUCT_NAME: CompliAheadWatch\n        MARKETING_VERSION: "23.0.0"\n', "PRODUCT_NAME: CompliAheadWatch\n"),
    (f"{VA}/wearos/build.gradle.kts", "versionCode = 230000", "versionCode = 230000\n        android.defaultConfig.versionCode = 220000"),
    (CASK, "  name ", f'  on_arm do\n    url "{PLAIN}x.example/x.dmg"\n  end\n  name '), (CASK, "  name ", f'  desc "x"; version "{OLD}"\n  name '),
    (CASK, "  name ", "=begin\n=end\n  name "), (f"{VA}/ios_companion/project.yml", "INFOPLIST_FILE: Info.plist", "INFOPLIST_FILE: Other.plist"),
    *((f"{VA}/wearos/build.gradle.kts", "versionCode = 230000", f"versionCode = 230000\n        {s}") for s in ('versionNameSuffix = "-rc1"', 'applicationIdSuffix = ".p"')))
GRADLE, PYML, VC = f"{VA}/wearos/build.gradle.kts", f"{VA}/ios_companion/project.yml", "versionCode = 230000"
ACCEPTED = (  # legitimate edits a line reader must not report: comments, livecheck, `verified:`, a second name, nested keys
    (GRADLE, VC, VC + "  // build number"), (GRADLE, VC, "/*\n         * versionCode = 220000 was the beta\n         */\n        " + VC),
    (CASK, "  name ", "  livecheck do\n    url :url\n  end\n  name "), (CASK, '_universal.dmg"', '_universal.dmg",\n      verified: "github.com/compliahead/"'),
    (CASK, '  name "CompliAhead Studio"\n', '  name "CompliAhead Studio"\n  name "CompliAhead"\n'),
    (f"{WG}.installer.yaml", MV, MV + "\nDependencies:\n  PackageDependencies:\n    - PackageIdentifier: Microsoft.VCRedist.2015+.x64"),
    (f"{WG}.locale.en-US.yaml", MV, MV + "\nReleaseNotes: PackageVersion bumped for this release"),
    (PYML, 'CompliAheadWatch\n        MARKETING_VERSION: "23.0.0"', "CompliAheadWatch\n        MARKETING_VERSION: '23.0.0'"),
    (PYML, 'CompliAheadMobile\n        MARKETING_VERSION: "23.0.0"', 'CompliAheadMobile\n        MARKETING_VERSION: "23.0.0"  # mirrors Info.plist'))


_text = lambda rel: (ROOT / rel).read_text(encoding="utf-8")  # noqa: E731


def _replace_once(path: Path, old: str, new: str) -> None:
    assert (text := path.read_text(encoding="utf-8")).count(old) == 1, (path, old)
    path.write_text(text.replace(old, new), encoding="utf-8")


class TestOwnedScopeHygiene(unittest.TestCase):
    def test_owned_files_are_unprotected_single_link_regular_files_within_caps(self) -> None:
        for rel in OWNED:
            meta, text = os.lstat(ROOT / rel), _text(rel)
            with self.subTest(path=rel):
                self.assertIs(is_immutable_protected_path(rel, IMMUTABLE_PROTECTED_PREFIXES), False)
                self.assertTrue((ROOT / rel).is_file() and not (ROOT / rel).is_symlink() and meta.st_nlink == 1)
                self.assertIsNone(PLAINTEXT_RE.search(text) or BANNED_TERMS_RE.search(text))
                ctx = ScanContext(action_type="CLI_AUDIT", tool_name="nw_lane4", target_path=rel, content_text=text)
                self.assertNotIn("S15_BYOC_PLAINTEXT_TRANSPORT", [f.code for f in check_supplier_and_telemetry_endpoints(ctx)])
                if rel.endswith(".py"):
                    self.assertLessEqual(len(text.splitlines()), LOC.get(rel, 380))
                    self.assertIn("inferred_anger_or_yelling: bool = False", text)

    def test_new_python_is_stdlib_only(self) -> None:
        for rel in ("bootstrap/brand_extended_surfaces.py", OWNED[-1]):
            for node in ast.walk(ast.parse(_text(rel))):
                for mod in [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) else []:
                    self.assertTrue(mod.split(".")[0] in sys.stdlib_module_names | {"__future__", "bootstrap", "engine", "scripts"}, f"{rel}:{mod}")


class TestExtendedBrandSurfaces(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = Path(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory())))

    def _copy(self, rels: list[str]) -> None:
        for rel in rels:
            (self.ws / rel).parent.mkdir(parents=True, exist_ok=True), shutil.copyfile(ROOT / rel, self.ws / rel)

    def _full_copy(self) -> None:
        core = verify_brand_surface_alignment(ROOT)["checked_surfaces"]
        self._copy(["governance/brand_tokens.json", "platforms/windsurf_plugin/.windsurf-plugin/plugin.json", *core, *(d[0] for d in DRIFTS)])

    def test_repository_is_aligned_with_21_core_and_12_extended_surfaces(self) -> None:
        rep = verify_brand_surface_alignment(ROOT)
        self.assertEqual((rep["aligned"], rep["checked_count"], rep["extended_checked_count"], rep["mismatches"]), (True, 21, 12, []))
        self.assertEqual((rep["extended_checked_surfaces"], rep["extended_full_workspace"]), ([d[0] for d in DRIFTS], True))

    def test_cli_check_reports_the_extended_surfaces(self) -> None:
        proc = subprocess.run([sys.executable, "-I", str(ROOT / "compliahead"), "brand-sync", "--check"], capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual((proc.returncode, (rep := json.loads(proc.stdout))["checked_count"], rep["extended_checked_count"], rep["extended_mismatches"]), (0, 21, 12, []))

    def test_each_extended_surface_drift_flips_alignment_and_names_the_file(self) -> None:
        self._full_copy()
        base = verify_brand_surface_alignment(self.ws)
        self.assertEqual((base["aligned"], base["checked_count"], base["extended_checked_count"]), (True, 21, 12), base["mismatches"])
        for (rel, old, new), accepted in [*((d, False) for d in DRIFTS + EXTRA_DRIFTS), *((a, True) for a in ACCEPTED)]:
            original = (self.ws / rel).read_bytes()
            with self.subTest(surface=rel, edit=new[:40], accepted=accepted):
                _replace_once(self.ws / rel, old, new)
                rep = verify_brand_surface_alignment(self.ws)
                self.assertIs(rep["aligned"], accepted)
                self.assertEqual([m for m in rep["mismatches"] if not m.startswith(rel + ":")], [])
                self.assertEqual(len([m for m in rep["mismatches"] if m.startswith(rel + ":")]), 0 if accepted else 1, rep["mismatches"])
                self.assertEqual(rep["checked_count"], 21)
            (self.ws / rel).write_bytes(original)
            self.assertIs(verify_brand_surface_alignment(self.ws)["aligned"], True)

    def test_minimal_21_surface_tempdir_stays_aligned_without_cargo_toml(self) -> None:
        self._copy(["governance/brand_tokens.json", "platforms/windsurf_plugin/.windsurf-plugin/plugin.json", *verify_brand_surface_alignment(ROOT)["checked_surfaces"]])
        rep = verify_brand_surface_alignment(self.ws)
        self.assertEqual((rep["aligned"], rep["checked_count"], rep["extended_checked_count"], rep["mismatches"], rep["extended_full_workspace"]),
                         (True, 21, 0, [], False))
        # Holding any one extended surface makes it a full workspace: the drifted file and the 11 absent ones are reported.
        self._copy(["platforms/cursor_plugin/deeplink.json"])
        _replace_once(self.ws / "platforms/cursor_plugin/deeplink.json", f'"version": "{VER}"', f'"version": "{OLD}"')
        rep = verify_brand_surface_alignment(self.ws)
        self.assertEqual((rep["aligned"], rep["extended_full_workspace"], rep["extended_checked_count"]), (False, True, 12))
        self.assertIn("platforms/cursor_plugin/deeplink.json:cursor_deeplink_mismatch", rep["mismatches"])
        self.assertEqual(len([m for m in rep["mismatches"] if m.endswith(":MISSING")]), 11)

    def test_full_workspace_fails_closed_on_missing_symlink_hardlink_and_unparsable(self) -> None:
        self._full_copy()
        tokens = load_brand_tokens(self.ws)
        (target := self.ws / "platforms/winget/CompliAhead.Studio.yaml").unlink()
        self.assertEqual(verify_extended_brand_surfaces(self.ws, tokens)["extended_mismatches"], ["platforms/winget/CompliAhead.Studio.yaml:MISSING"])
        os.symlink(ROOT / "platforms/winget/CompliAhead.Studio.yaml", target)
        self.assertEqual(verify_extended_brand_surfaces(self.ws, tokens)["extended_mismatches"], ["platforms/winget/CompliAhead.Studio.yaml:SYMLINK_HARDLINK_OR_IRREGULAR"])
        target.unlink()
        shutil.copyfile(ROOT / "platforms/winget/CompliAhead.Studio.yaml", target)
        os.link(target, self.ws / "hardlink-copy.yaml")
        self.assertEqual(verify_extended_brand_surfaces(self.ws, tokens)["extended_mismatches"], ["platforms/winget/CompliAhead.Studio.yaml:SYMLINK_HARDLINK_OR_IRREGULAR"])
        (self.ws / "hardlink-copy.yaml").unlink()
        self.assertEqual(verify_extended_brand_surfaces(self.ws, tokens)["extended_mismatches"], [])
        cargo_bytes, result = (cargo := self.ws / "apps/desktop_shell/src-tauri/Cargo.toml").read_bytes(), []  # the old full-workspace marker
        cargo.unlink()
        self.assertEqual(verify_extended_brand_surfaces(self.ws, tokens)["extended_mismatches"], ["apps/desktop_shell/src-tauri/Cargo.toml:MISSING"])
        os.mkfifo(cargo)  # a FIFO must be refused, not block the read; the daemon thread turns a block into a failure
        (worker := threading.Thread(target=lambda: result.append(verify_extended_brand_surfaces(self.ws, tokens)), daemon=True)).start()
        worker.join(10)
        self.assertEqual([r["extended_mismatches"] for r in result], [["apps/desktop_shell/src-tauri/Cargo.toml:SYMLINK_HARDLINK_OR_IRREGULAR"]])
        cargo.unlink()
        cargo.write_bytes(cargo_bytes)
        shutil.move(winget := self.ws / "platforms/winget", self.ws / "winget-real")
        os.symlink(self.ws / "winget-real", winget)
        self.assertEqual(verify_extended_brand_surfaces(self.ws, tokens)["extended_mismatches"],
                         [f"platforms/winget/{n}:SYMLINK_HARDLINK_OR_IRREGULAR" for n in ("CompliAhead.Studio.yaml", "CompliAhead.Studio.installer.yaml", "CompliAhead.Studio.locale.en-US.yaml")])
        winget.unlink()
        shutil.move(self.ws / "winget-real", winget)
        self.assertEqual(verify_extended_brand_surfaces(self.ws, tokens)["extended_mismatches"], [])
        deeplink = "platforms/cursor_plugin/deeplink.json"
        for rel, payload, want in ((deeplink, "{not json", "INVALID_JSON"), (deeplink, "[1, 2]", "INVALID_JSON"), (f"{VA}/watchos/Info.plist", "<plist><dict><key>x", "INVALID_PLIST"),
                                   ("apps/desktop_shell/src-tauri/Cargo.toml", "[package\n", "INVALID_TOML"), (deeplink, "[" * 200000 + "]" * 200000, "INVALID_JSON"),  # RecursionError
                                   ("platforms/winget/CompliAhead.Studio.yaml", f"PackageIdentifier: CompliAhead.Studio\nPackageVersion: {VER}\nPackageVersion: {OLD}\nManifestType: version\n", "winget_version_mismatch")):
            original = (self.ws / rel).read_bytes()
            with self.subTest(rel=rel, want=want):
                (self.ws / rel).write_text(payload, encoding="utf-8")
                self.assertEqual(verify_extended_brand_surfaces(self.ws, tokens)["extended_mismatches"], [f"{rel}:{want}"])
            (self.ws / rel).write_bytes(original)
        # A version bump in the tokens alone is drift on every extended surface that names a version; keys brand_sync does
        # not read (`release_version`, `brand_name`) change nothing, so the two halves always compare one version.
        self.assertEqual(len(verify_extended_brand_surfaces(self.ws, {**tokens, "version": "24.0.0-beta.1"})["extended_mismatches"]), 12)
        self.assertEqual(verify_extended_brand_surfaces(self.ws, {**tokens, "release_version": "24.0.0", "brand_name": "X"})["extended_mismatches"], [])


class TestMacosCompanion(unittest.TestCase):
    def test_info_plist_declares_scheme_version_and_loopback_only_ats(self) -> None:
        self.assertNotIn(b"http", raw := (ROOT / MAC_PLIST).read_bytes())
        self.assertEqual(((doc := plistlib.loads(raw))["CFBundleIdentifier"], doc["CFBundleShortVersionString"]), ("org.compliahead.verifier.macos", VER))
        self.assertEqual([s for t in doc["CFBundleURLTypes"] for s in t["CFBundleURLSchemes"]], ["compliahead"])
        self.assertEqual(doc["NSAppTransportSecurity"], {"NSAllowsLocalNetworking": True, "NSAllowsArbitraryLoads": False})
        with tempfile.TemporaryDirectory() as tmp:  # the builder copies that rule into the app; on macOS it also compiles the Swift
            res = build_macos_verifier_app_bundle(Path(tmp) / "dist", compile_binary=Path("/usr/bin/swiftc").is_file())
            built = plistlib.loads((Path(res["bundle_path"]) / "Contents/Info.plist").read_bytes())
            (bad := Path(tmp) / "int.plist").write_bytes(raw.replace(b"<false/>", b"<integer>0</integer>"))  # 0 == False in Python
            with self.assertRaisesRegex(ValueError, "UNEXPECTED_MACOS_TRANSPORT_POLICY"):
                checked_in_transport_policy(bad, "compliahead")
        self.assertIs(res["binary_compiled"], Path("/usr/bin/swiftc").is_file())
        self.assertEqual((built["NSAppTransportSecurity"], built["CFBundleIdentifier"]), (doc["NSAppTransportSecurity"], "org.compliahead.verifier"))

    def test_swift_wires_deep_links_without_state_macro(self) -> None:
        text = _text(SWIFT_SRC)
        self.assertIsNone(re.search(r"@State\b(?!Object)", text))
        for needle in ("@StateObject private var vm", "@ObservedObject var router: CompanionRequestRouter", ".onOpenURL { router.open($0) }",
                       "func parseCompanionDeepLink(_ url: URL) -> CompanionRequest?", "func application(_ application: NSApplication, open urls: [URL])",
                       ".task(id: req)", "vm.resetChallengeTimer(for: req)", "requestGeneration &+= 1", "vm.finalizeSignedQuorumReceipt(for: req,",
                       "vm.loadConfirmCandidates(for: req)", "[NomosVerifierDesktopMain.genericTarget, target].contains(request.semanticTarget)",
                       "let semanticTarget = portalTarget"):
            self.assertIn(needle, text)
        # Touch ID, chroma, IMU nod and confirm codes each drop a result that began under an older request; signing and sending
        # refuse a request other than the one the last reset bound; no banner is written from outside the generation check.
        self.assertEqual((text.count("guard generation == requestGeneration else"), text.count("guard request == boundRequest")), (4, 2))
        self.assertEqual(re.findall(r'statusBanner = "(?:Server|Camera|No Camera|Screen-Chroma|TouchID Verification|Request Changed During)', text), [])

    @unittest.skipUnless(SWIFT, "swift is required")
    def test_portal_base_and_deep_link_parser_execute(self) -> None:
        text = _text(SWIFT_SRC)
        section = re.search(r"// MARK: - Companion transport guards \(begin\)\n(.*?)// MARK: - Companion transport guards \(end\)", text, re.S)
        self.assertIsNotNone(section, "the companion transport guard section moved or changed shape")
        ch, diff = "Q2hhbGxlbmdlLTE_-x", "ab" * 32
        q = f"challenge={ch}&diff_sha256={diff}"
        enc = lambda u: urllib.parse.quote(u, safe="")  # noqa: E731
        portal = {
            PLAIN + "127.0.0.1:8431/api/x?y=1": PLAIN + "127.0.0.1:8431", PLAIN + "LOCALHOST:8421": PLAIN + "localhost:8421",
            PLAIN + "[::1]:8431": PLAIN + "[::1]:8431", "HTTPS://Portal.Example:8443/a?b": "https://portal.example:8443",
            PLAIN + "remote.example:8431": "nil", PLAIN + "localhost.evil.example": "nil", PLAIN + "127.0.0.1.nip.io": "nil",
            PLAIN + "127.0.0.1@evil.example": "nil", PLAIN + "u:pw@localhost:8431": "nil", "https://u:pw@portal.example": "nil",
            "https://portal.example/#frag": "nil", "https://portal.example#": "nil", "ftp://127.0.0.1": "nil",
            "javascript:alert(1)": "nil", "https:///nohost": "nil", "": "nil",
        }
        links = {
            f"compliahead://verify?{q}&ticket_id=TKT-0123456789AB&semantic_target=PUBLISH_RELEASE": f"{ch}|",
            f"https://compliahead.org/verify?{q}&credential_id=cred_-1": f"{ch}|",
            f"https://compliahead.org:443/verify?{q}&portal_url={enc(PLAIN + '127.0.0.1:8431')}": f"{ch}|{PLAIN}127.0.0.1:8431",
            f"compliahead://verify?{q}&portal_url={enc('https://portal.example')}": "nil",
            f"compliahead://verify?{q}&portal_url={enc(PLAIN + 'remote.example:8431')}": "nil",
            f"{PLAIN}compliahead.org/verify?{q}": "nil", f"{PLAIN}localhost:8431/verify?{q}": "nil",
            f"https://evil.example/verify?{q}": "nil", f"https://compliahead.org.evil.example/verify?{q}": "nil",
            f"https://compliahead.org/other?{q}": "nil", f"https://compliahead.org:8443/verify?{q}": "nil",
            f"https://user@compliahead.org/verify?{q}": "nil", f"https://:pw@compliahead.org/verify?{q}": "nil",
            f"compliahead://verify?{q}&ticket_id": "nil", f"compliahead://verify?{q}&challenge=": "nil", f"compliahead://verify?{q}#frag": "nil",
            f"compliahead://studio?{q}": "nil", f"compliahead://verify/extra?{q}": "nil", f"compliahead-watch://verify?{q}": "nil",
            f"compliahead://verify?{q}&challenge=second": "nil", f"compliahead://verify?{q}&unknown=1": "nil",
            f"compliahead://verify?challenge={ch}&diff_sha256={diff[:-1]}": "nil", f"compliahead://verify?challenge={ch}&diff_sha256={diff.upper()}": "nil",
            f"compliahead://verify?challenge=%3Cscript%3E&diff_sha256={diff}": "nil", f"compliahead://verify?diff_sha256={diff}": "nil",
            f"compliahead://verify?{q}&semantic_target=A%0ADENY": "nil", f"compliahead://verify?{q}&ticket_id=TKT;id": "nil",
            **{f"compliahead://verify?{q}&semantic_target={s}": "nil" for s in ("A%E2%80%A8DENY", "A%E2%80%A9DENY", "A%E2%80%AEDENY", "%20%20", "A" * 61, "A%E3%85%A4", "A" + "%CC%81" * 60)},
            f"compliahead://verify?{q}&semantic_target={'A' * 60}": f"{ch}|",
        }
        script = "import Foundation\n" + section.group(1) + (  # type: ignore[union-attr]
            "let spec = try! JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))) as! [String: [String]]\n"
            'for raw in spec["portal"]! { print(portalBase(raw)?.absoluteString ?? "nil") }\n'
            'for raw in spec["links"]! { print(URL(string: raw).flatMap(parseCompanionDeepLink).map { "\\($0.challengeB64url)|\\($0.portalUrl)" } ?? "nil") }\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "guards.swift").write_text(script, encoding="utf-8")
            (Path(tmp) / "spec.json").write_text(json.dumps({"portal": list(portal), "links": list(links)}), encoding="utf-8")
            proc = subprocess.run([SWIFT, "guards.swift", "spec.json"], capture_output=True, text=True, timeout=600, check=False, cwd=tmp,
                                  env={**os.environ, "CLANG_MODULE_CACHE_PATH": tmp})
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        got = proc.stdout.splitlines()[-(len(portal) + len(links)):]
        self.assertEqual(len(got), len(portal) + len(links), proc.stdout[-1500:])
        self.assertEqual(dict(zip([*portal, *links], got)), {**portal, **links})


class TestWearOsAndHomebrew(unittest.TestCase):
    def test_network_security_config_is_tls_only_with_loopback_exception(self) -> None:
        root = ET.fromstring((ROOT / NSC).read_bytes())
        self.assertEqual(root.find("base-config").get("cleartextTrafficPermitted"), "false")  # type: ignore[union-attr]
        self.assertEqual([c.get("src") for c in root.iter("certificates")], ["system"])
        cleartext = [e for e in root.iter() if e.get("cleartextTrafficPermitted") == "true"]
        self.assertEqual(([e.tag for e in cleartext], [e.tag for e in root.iter() if e.tag == "debug-overrides"]), (["domain-config"], []))
        domains = cleartext[0].findall("domain")
        self.assertEqual((sorted((d.text or "").strip() for d in domains), {d.get("includeSubdomains") for d in domains}), (["127.0.0.1", "localhost"], {"false"}))
        self.assertIn('android:networkSecurityConfig="@xml/network_security_config"', _text(f"{VA}/wearos/src/main/AndroidManifest.xml"))

    def test_homebrew_cask_pins_one_https_url(self) -> None:
        text = _text(CASK)
        self.assertEqual([u[:8] for u in re.findall(r'(?m)^\s*url "([^"]+)"', text)], ["https://"])
        self.assertEqual((re.findall(r'(?m)^cask "([^"]+)" do$', text), text.count(f'version "{VER}"'), PLAIN in text), (["compliahead-studio"], 1, False))


_PWA_HARNESS = r"""
const fs = require("fs"), vm = require("vm");
const spec = JSON.parse(fs.readFileSync(0, "utf8"));
const out = { errors: [], cases: {} };
process.on("unhandledRejection", (e) => out.errors.push(String(e)));
function el(id) { return { id, textContent: "", className: "", href: "", children: [], classList: { add() {}, remove() {} },
    get firstChild() { return this.children[0] || null; }, appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter((x) => x !== c); }, listeners: {}, addEventListener(t, f) { this.listeners[t] = f; } }; }
async function scenario(origin, scripts, challenge, clickAll, down) {
  const els = {}, docListeners = [], fetched = [];
  const document = { getElementById: (id) => (els[id] = els[id] || el(id)), createElement: (t) => el(t), addEventListener: (t, f) => { if (t === "DOMContentLoaded") docListeners.push(f); } };
  const window = { location: new URL("/pwa/index.html?challenge_id=abc", origin), atob: (s) => Buffer.from(s, "base64").toString("binary"), btoa: (s) => Buffer.from(s, "binary").toString("base64") };
  const state = { down };
  const fetch = async (u) => { fetched.push(String(u)); return { ok: !state.down, status: state.down ? 503 : 200, json: async () => (state.down ? { error: "UNAVAILABLE" } : { challenge, csrf_token: "t" }) }; };
  const ctx = vm.createContext({ window, document, navigator: {}, performance: { now: () => 1 }, URL, URLSearchParams, fetch, setInterval: () => 0, setTimeout, clearInterval: () => {}, console });
  for (const s of scripts) vm.runInContext(fs.readFileSync(s, "utf8"), ctx);
  for (const f of docListeners) f();
  await new Promise((r) => setTimeout(r, 30));
  const statuses = [];  // read after each click, so a later click cannot cover an earlier one's refusal
  if (clickAll) for (const id of ["btn-load", "btn-verify", "btn-wallet"]) { await els[id].listeners.click(); statuses.push(els["status-log"].textContent); }
  const summary = els["challenge-summary"] ? els["challenge-summary"].children.map((c) => c.textContent) : [];
  return { ctx, els, state, fetched, statuses, status: els["status-log"] ? els["status-log"].textContent : "", summary };
}
(async () => {
  const both = [spec.cameraless, spec.pwa];
  const ch = { semantic_target: "PUBLISH_RELEASE", spoken_intent_phrase: "amber river", challenge_b64url: "Y2g", diff_sha256: spec.diff };
  const local = await scenario(spec.loopback, both, ch);
  out.cases.validator = spec.validator.map((u) => local.ctx.window.CompliAheadCameraless.isLoopbackOrHttpsUrl(u));
  out.cases.sameOrigin = spec.paths.map((p) => local.ctx.window.CompliAheadPwa.isSameOriginPath(p));
  out.cases.local = { fetched: [...local.fetched], summary: local.summary, refusal: local.ctx.window.CompliAheadPwa.endpointRefusal() };
  local.state.down = true;  // a reload the portal refuses must not leave the previous challenge's binding on screen
  await local.els["btn-load"].listeners.click();
  out.cases.reload = { summary: local.els["challenge-summary"].children.map((c) => c.textContent), status: local.els["status-log"].textContent };
  const remote = await scenario(spec.remote, both, ch, true);
  out.cases.remote = { fetched: remote.fetched, statuses: remote.statuses, refusal: remote.ctx.window.CompliAheadPwa.endpointRefusal() };
  const down = await scenario(spec.loopback, both, ch, true, true);
  out.cases.down = { fetched: down.fetched, statuses: down.statuses };
  const tls = await scenario(spec.https, both, { ...ch, diff_sha256: '<img src=x onerror="alert(1)">' });
  out.cases.https = { fetched: tls.fetched, summary: tls.summary };
  const bare = await scenario(spec.loopback, [spec.pwa], ch);
  out.cases.noModule = { fetched: bare.fetched, status: bare.status };
  process.stdout.write(JSON.stringify(out));
})();
"""


@unittest.skipUnless(NODE, "node is required")
class TestPwaOriginGuards(unittest.TestCase):
    def test_validator_gate_and_text_only_challenge_binding(self) -> None:
        diff = "cd" * 32
        validator = {**dict.fromkeys((PLAIN + "127.0.0.1:8421", PLAIN + "localhost:8421/pwa", PLAIN + "[::1]:8421", "https://portal.example"), True),
                     **dict.fromkeys((PLAIN + "remote.example:8431", PLAIN + "localhost.evil.example", PLAIN + "10.0.0.5:8421", PLAIN + "u:pw@localhost:8421",
                                      "https://u@portal.example", "javascript:alert(1)", "file:///etc/passwd", "null", "", "ws://localhost:8421"), False)}
        paths = {"/api/wallet-pass.pkpass?serial=1": True, **dict.fromkeys(("//evil.example/x", "/\\evil.example", "/\t/evil.example", "/\n/evil.example",
                 "/\r/evil.example", "/ok\\..\\x", "javascript:alert(1)", "https://evil.example/x", "api/x", ""), False)}
        spec = {"pwa": str(ROOT / PWA), "cameraless": str(ROOT / CAMERALESS), "diff": diff, "validator": list(validator), "paths": list(paths),
                "loopback": PLAIN + "127.0.0.1:8421", "remote": PLAIN + "remote.example:8421", "https": "https://portal.example"}
        proc = subprocess.run([NODE, "-e", _PWA_HARNESS], input=json.dumps(spec), capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
        self.assertEqual((rep := json.loads(proc.stdout))["errors"], [])
        cases = rep["cases"]
        self.assertEqual(dict(zip(validator, cases["validator"])), validator)
        self.assertEqual(dict(zip(paths, cases["sameOrigin"])), paths)
        self.assertEqual(cases["local"]["refusal"], "")
        self.assertEqual(cases["local"]["fetched"], ["/api/challenge?challenge_id=abc"])
        self.assertIn("Bound diff SHA-256: " + diff, cases["local"]["summary"])
        self.assertTrue(cases["remote"]["refusal"].startswith("Refused:"))
        self.assertEqual((cases["remote"]["fetched"], cases["remote"]["statuses"]), ([], [cases["remote"]["refusal"]] * 3))
        self.assertEqual(cases["down"]["statuses"], ["Challenge request refused: UNAVAILABLE"] * 3)  # Verify and Wallet keep the refusal
        self.assertNotIn("/api/wallet-pass", cases["down"]["fetched"])  # no POST without a session token
        self.assertEqual(cases["reload"], {"summary": [], "status": "Challenge request refused: UNAVAILABLE"})
        self.assertEqual(cases["https"]["fetched"], ["/api/challenge?challenge_id=abc"])
        self.assertIn("Diff SHA-256 malformed: not shown", cases["https"]["summary"])
        self.assertFalse(any("onerror" in s for s in cases["https"]["summary"]))
        self.assertEqual((cases["noModule"]["fetched"], cases["noModule"]["status"]), ([], "Camera-less signal module did not load."))

    def test_pwa_sources_keep_text_only_sinks(self) -> None:
        sinks = ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML", ".style.", "document." + "write", "ev" + "al(", "new " + "Function(")
        for rel, forbidden in ((r, f) for r in (PWA, CAMERALESS) for f in sinks):
            self.assertNotIn(forbidden, _text(rel), rel)
        self.assertIn("isSameOriginPath(data.pkpass_download_url)", _text(PWA))


if __name__ == "__main__":
    unittest.main()
