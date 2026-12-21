"""V1 Wave 3 Lane 2: signed multi-platform updater manifest build, DMG staple plan, post-sign checksum gate, Homebrew/winget
manifests and the draft-only GitHub release with unsigned desktop bundles kept out of it."""
import ast, hashlib, json, os, re, shutil, stat, subprocess, sys, tempfile, unittest, unittest.mock  # noqa: E401
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from apps.desktop_shell import updater_manifest_builder as bld, updater_verifier as uv  # noqa: E402
from bootstrap.authority_signer import generate_private_pem, public_point_from_pem  # noqa: E402
from engine import PINNED_SYSTEM_BINARIES  # noqa: E402
from engine.ledger_verify import write_authority_pub  # noqa: E402
from engine.p256_verify import p256_key_id  # noqa: E402
from scripts import category_b_desktop_notarize as notar  # noqa: E402

inferred_anger_or_yelling: bool = False
PY = "/opt/homebrew/bin/python3" if Path("/opt/homebrew/bin/python3").exists() else sys.executable
NOTAR = ROOT / "scripts" / "category_b_desktop_notarize.py"
WORKFLOW = ROOT / ".github" / "workflows" / "compliahead-release.yml"
CASK = ROOT / "platforms" / "homebrew" / "compliahead-studio.rb"
WINGET = ROOT / "platforms" / "winget"
TARGETS = ("darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64")
PLAIN = "http" + "://"
PLAINTEXT_RE = re.compile(r"\bhttp:/{2}(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/])", re.IGNORECASE)
BANNED_RE = re.compile(r"BEGIN (?:EC |RSA |ENCRYPTED |OPENSSH )?PRIVAT[E] KEY|exfil[t]rat|\bwal[l]et\b|\bwe[b]3\b|convi[c]tions|kil[l]_switch", re.I)
OWNED_PY = {"apps/desktop_shell/updater_manifest_builder.py": 240, "apps/desktop_shell/updater_verifier.py": 275, "bootstrap/cli_v1_commands.py": 380,
            "scripts/category_b_desktop_notarize.py": 355, "tests/test_v1_wave3_lane2_release_updater_and_pkg.py": 380}
OWNED_TEXT = (".github/workflows/compliahead-release.yml", "platforms/homebrew/compliahead-studio.rb", "platforms/winget/CompliAhead.Studio.yaml",
              "platforms/winget/CompliAhead.Studio.installer.yaml", "platforms/winget/CompliAhead.Studio.locale.en-US.yaml")


def _run(argv: list[str], ws: Path, extra_env: dict[str, str] | None = None) -> tuple[int, dict]:
    env = {k: os.environ[k] for k in ("HOME", "PATH", "USER", "LANG", "NOMOS42_OPENSSL_PATH", "SYSTEMROOT") if k in os.environ}
    env.update({"COMPLIAHEAD_ROOT": str(ws), **(extra_env or {})})
    proc = subprocess.run([PY, "-I", *argv], capture_output=True, text=True, env=env, cwd=str(ws), timeout=120, check=False)
    try:
        return proc.returncode, json.loads(proc.stdout)
    except ValueError:
        raise AssertionError(f"rc={proc.returncode} stdout={proc.stdout[:400]!r} stderr={proc.stderr[:400]!r}") from None


def _cli(ws: Path, *argv: str, env: dict[str, str] | None = None) -> tuple[int, dict]:
    return _run([str(ROOT / "compliahead"), "updater-manifest", *argv], ws, env)


def _notar(ws: Path, *argv: str) -> tuple[int, dict]:
    return _run([str(NOTAR), *argv], ws)


def _keypair(ws: Path, keys: Path, stem: str) -> tuple[Path, Path, dict[str, str]]:
    pem = generate_private_pem(ws)
    key = keys / f"{stem}.key"
    with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
        fh.write(pem)
    pub_pem = keys / f"{stem}.pub.pem"
    subprocess.run([(os.environ.get("NOMOS42_OPENSSL_PATH") or shutil.which("openssl") or PINNED_SYSTEM_BINARIES["openssl"]) if sys.platform == "win32" else PINNED_SYSTEM_BINARIES["openssl"], "ec", "-in", str(key), "-pubout", "-out", str(pub_pem)], capture_output=True, check=True, timeout=30)
    qx, qy = public_point_from_pem(ws, pem)
    return key, pub_pem, {"alg": "ES256", "qx": qx, "qy": qy}


class TestUpdaterManifestBuildAndVerify(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp(prefix="w3l2_"))
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        cls.ws, cls.keys, cls.rel = cls.tmp / "ws", cls.tmp / "keys", cls.tmp / "release"
        for d in (cls.ws, cls.keys, cls.rel):
            d.mkdir(mode=0o700)
        cls.key, cls.pub_pem, cls.pub = _keypair(cls.ws, cls.keys, "release")
        cls.other_key, cls.other_pub_pem, _ = _keypair(cls.ws, cls.keys, "other")
        cls.files = {}
        for i, target in enumerate(TARGETS):
            (path := cls.rel / f"CompliAhead_23.0.2_{target}.tar.gz").write_bytes(f"artifact-{target}-".encode() * (100 + i))
            cls.files[target] = (path, f"https://github.com/compliahead/compliahead/releases/download/v23.0.2/{path.name}")
        cls.specs = [x for t, (p, u) in cls.files.items() for x in ("--artifact", f"{t}={p}@{u}")]

    def _build(self, out: Path, *extra: str, specs: list[str] | None = None) -> tuple[int, dict]:
        return _cli(self.ws, "--build", str(out), "--version", "23.0.2", "--pub-date", "2026-11-01T00:00:00Z", "--notes", "Wave 3",
                    *(self.specs if specs is None else specs), "--key-file", str(self.key), *extra)

    def _verify(self, man: Path, target: str, current: str = "22.9.0", artifact: Path | None = None, key: tuple[str, str] | None = None) -> tuple[int, dict]:
        return _cli(self.ws, "--verify", "--manifest", str(man), "--platform", target, "--artifact", str(artifact or self.files[target][0]),
                    "--current-version", current, *(key or ("--pubkey-pem", str(self.pub_pem))))

    def test_cli_build_then_verify_round_trip_across_four_platforms(self) -> None:
        code, out = self._build(man := self.tmp / "out" / "latest.json", "--pubkey-pem", str(self.pub_pem))
        self.assertEqual((code, out["ok"], out["mode"], out["self_verified"]), (0, True, "BUILD", True), out)
        if sys.platform != "win32": self.assertEqual(stat.S_IMODE(os.lstat(man).st_mode), 0o644)
        self.assertEqual(out["manifest_sha256"], hashlib.sha256(man.read_bytes()).hexdigest())
        doc = json.loads(man.read_text(encoding="utf-8"))
        self.assertEqual((sorted(doc["platforms"]), doc["version"], doc["pub_date"], doc["notes"]), (sorted(TARGETS), "23.0.2", "2026-11-01T00:00:00Z", "Wave 3"))
        for target, (path, url) in self.files.items():
            entry = doc["platforms"][target]
            self.assertEqual((entry["sha256"], entry["url"]), (hashlib.sha256(path.read_bytes()).hexdigest(), url))
            self.assertRegex(entry["signature"], r"^[0-9a-f]{64}:[0-9a-f]{64}$")
            code, res = self._verify(man, target)
            self.assertEqual((code, res["status"], res["to_version"], res["platform"]), (0, "UPDATE_VERIFIED", "23.0.2", target), res)
        code, res = self._verify(man, "linux-x86_64", key=("--authority-pub", json.dumps(self.pub)))  # the unchanged JSON key flag
        self.assertEqual((code, res["status"]), (0, "UPDATE_VERIFIED"))
        self.assertEqual(self._verify(man, "linux-x86_64", key=("--pubkey-pem", str(self.other_pub_pem)))[1]["refusal"], "UPDATER_SIGNATURE_INVALID")

    def test_tampered_signature_digest_plaintext_url_and_downgrade_are_refused(self) -> None:
        self.assertEqual(self._build(man := self.tmp / "tamper" / "latest.json")[0], 0)
        good = json.loads(man.read_text(encoding="utf-8"))

        def variant(name: str, edit) -> Path:
            doc = json.loads(json.dumps(good))
            edit(doc["platforms"]["darwin-aarch64"])
            (p := self.tmp / "tamper" / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")
            return p

        sig = good["platforms"]["darwin-aarch64"]["signature"]
        flipped = variant("sig", lambda e: e.update(signature=("0" if sig[0] != "0" else "1") + sig[1:]))
        self.assertEqual(self._verify(flipped, "darwin-aarch64")[1]["refusal"], "UPDATER_SIGNATURE_INVALID")
        swapped = variant("digest", lambda e: e.update(sha256=hashlib.sha256(b"other").hexdigest()))
        self.assertEqual(self._verify(swapped, "darwin-aarch64")[1]["refusal"], "UPDATER_SIGNATURE_INVALID")
        plain = variant("plain", lambda e: e.update(url=e["url"].replace("https://", PLAIN)))
        self.assertEqual(self._verify(plain, "darwin-aarch64")[1]["refusal"], "UPDATER_URL_NOT_HTTPS")
        (bad := self.tmp / "tamper" / "swapped.tar.gz").write_bytes(b"not the signed bytes")
        self.assertEqual(self._verify(man, "darwin-aarch64", artifact=bad)[1]["refusal"], "UPDATER_ARTIFACT_DIGEST_MISMATCH")
        for current in ("23.0.2", "24.0.0"):
            code, res = self._verify(man, "darwin-aarch64", current=current)
            self.assertEqual(code, 2)
            self.assertIn("UPDATER_DOWNGRADE_OR_REPLAY_REJECTED", res["refusal"])
        self.assertEqual(self._verify(man, "darwin-aarch64")[0], 0)  # the untouched manifest still verifies

    def test_build_refusals_write_nothing(self) -> None:
        out = self.tmp / "refused" / "latest.json"
        p, u = self.files["darwin-aarch64"]
        (empty := self.rel / "empty.tar.gz").write_bytes(b"")
        os.symlink(p, link := self.tmp / "link.tar.gz")
        cases = {
            "UPDATER_URL_NOT_HTTPS": [f"--artifact=darwin-aarch64={p}@{u.replace('https://', PLAIN)}"],
            "UPDATER_URL_SSRF_BLOCKED": [f"--artifact=darwin-aarch64={p}@https://127.0.0.1/x.tar.gz"],
            "UPDATER_BUILD_TARGET_UNSUPPORTED": [f"--artifact=windows-i686={p}@{u}"],
            "UPDATER_BUILD_TARGET_DUPLICATE": [f"--artifact=darwin-aarch64={p}@{u}"] * 2,
            "UPDATER_BUILD_FILE_EMPTY": [f"--artifact=darwin-aarch64={empty}@{u}"],
            "UPDATER_BUILD_FILE_IS_SYMLINK": [f"--artifact=darwin-aarch64={link}@{u}"],
            "UPDATER_BUILD_ARTIFACT_SPEC_INVALID": [f"--artifact=darwin-aarch64={p}"],
        }
        for want, specs in cases.items():
            code, res = self._build(out, specs=specs)
            self.assertEqual(code, 2, want)
            self.assertIn(want, res["refusal"])
        self.assertIn("UPDATER_BUILD_KEY_DOES_NOT_MATCH_PUBKEY_PEM", self._build(out, "--pubkey-pem", str(self.other_pub_pem))[1]["refusal"])
        for flag, value, want in (("--version", "23.0", "VERSION_NOT_X_Y_Z"), ("--version", "23.0.0-rc.1", "VERSION_NOT_X_Y_Z"),
                                  ("--pub-date", "2026-11-01", "PUB_DATE_NOT_RFC3339_UTC"), ("--pub-date", "2026-13-01T00:00:00Z", "PUB_DATE_NOT_RFC3339_UTC")):
            argv = ["--build", str(out), "--version", "23.0.2", "--pub-date", "2026-11-01T00:00:00Z", *self.specs, "--key-file", str(self.key)]
            argv[argv.index(flag) + 1] = value
            self.assertIn(want, _cli(self.ws, *argv)[1]["refusal"])
        shutil.copy2(self.key, loose := self.keys / "loose.key"); os.chmod(loose, 0o644)
        if sys.platform != "win32": self.assertIn("KEY_FILE_UNSAFE", self._build(out, "--key-file", str(loose))[1]["refusal"])
        shutil.copy2(self.key, inside := self.ws / "release.key")  # keeps 0600
        self.assertIn("KEY_FILE_INSIDE_WORKSPACE", self._build(out, "--key-file", str(inside))[1]["refusal"])
        before = p.read_bytes()
        for target_out in (p, self.tmp / "refused" / "latest.txt"):  # never overwrite an artifact, never a non-JSON name
            self.assertIn("OUTPUT_MUST_BE_A_JSON_PATH", self._build(target_out)[1]["refusal"])
        self.assertEqual(p.read_bytes(), before)
        self.assertIn("MIX_BUILD_AND_VERIFY", self._build(out, "--authority-pub", json.dumps(self.pub))[1]["refusal"])
        self.assertFalse(os.path.lexists(out))
        self.assertIn("VERIFY_NEEDS", _cli(self.ws, "--verify", "--manifest", str(out))[1]["refusal"])
        self.assertIn("MIX_BUILD_AND_VERIFY", self._verify(out, "darwin-aarch64", key=("--key-file", str(self.key)))[1]["refusal"])

    def test_noninteractive_pinned_signer_path_and_its_refusals(self) -> None:
        ws = self.tmp / "pinned_ws"
        (ws / ".nomos42_data" / "anchors").mkdir(parents=True)
        arts = {"windows-x86_64": self.files["windows-x86_64"]}
        kw = {"version": "23.0.2", "pub_date": "2026-11-01T00:00:00Z", "notes": "", "artifacts": arts, "workspace_root": ws}
        with unittest.mock.patch.dict(os.environ, {"NOMOS42_AUTHORITY_PRIVKEY_PATH": ""}):
            self.assertRaisesRegex(ValueError, "SIGNER_UNAVAILABLE:NO_PINNED_AUTHORITY", bld.build_signed_updater_manifest, **kw)
            write_authority_pub(ws / ".nomos42_data" / "anchors" / "fim_authority_pub.json",
                                {**self.pub, "key_id": p256_key_id(self.pub["qx"], self.pub["qy"]), "store": "external"})
            self.assertRaisesRegex(ValueError, "SIGNER_UNAVAILABLE:NO_NONINTERACTIVE_KEY_CONFIGURED", bld.build_signed_updater_manifest, **kw)
        with unittest.mock.patch.dict(os.environ, {"NOMOS42_AUTHORITY_PRIVKEY_PATH": str(self.key)}):
            res = bld.build_signed_updater_manifest(**kw, pubkey_pem=self.pub_pem, expires_at="2099-01-01T00:00:00Z")
            self.assertEqual((res["self_verified"], res["output"], res["manifest"]["expires_at"]), (True, None, "2099-01-01T00:00:00Z"))
            text = json.dumps(res["manifest"])
            self.assertEqual(uv.verify_update(text, "windows-x86_64", arts["windows-x86_64"][0].read_bytes(), "1.0.0", self.pub)["status"], "UPDATE_VERIFIED")
        with unittest.mock.patch.dict(os.environ, {"NOMOS42_AUTHORITY_PRIVKEY_PATH": str(self.other_key)}):
            self.assertRaisesRegex(ValueError, "NONINTERACTIVE_KEY_DOES_NOT_MATCH_PIN", bld.build_signed_updater_manifest, **kw)
        self.assertRaisesRegex(ValueError, "EXPIRED", bld.build_signed_updater_manifest, **kw, key_file=self.key, expires_at="2000-01-01T00:00:00Z")

    def test_artifact_spec_parser_keeps_at_signs_in_paths(self) -> None:
        self.assertEqual(bld.parse_artifact_spec("linux-x86_64=/a@b/c.AppImage@https://x.org/p@q/c.AppImage"),
                         ("linux-x86_64", Path("/a@b/c.AppImage"), "https://x.org/p@q/c.AppImage"))
        self.assertEqual(uv.signed_message("linux-x86_64", "1.0.0", "https://x.org/a", "ab" * 32, None), uv.signing_message("linux-x86_64", "1.0.0", "https://x.org/a", "ab" * 32))


class TestNotarizeCliSubcommands(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="w3l2n_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_plan_dmg_exact_argv_and_refusals(self) -> None:
        app, dmg, ident = "/b/CompliAhead Studio.app", "/b/CompliAhead_23.0.2_universal.dmg", "Developer ID Application: Example (ABCDE12345)"
        code, rep = _notar(self.tmp, "plan-dmg", "--app", app, "--dmg-out", dmg, "--identity", ident, "--notary-profile", "ca-notary")
        self.assertEqual(code, 0)
        self.assertEqual(rep["plan"], [
            ["hdiutil", "create", "-volname", "CompliAhead", "-srcfolder", app, "-ov", "-format", "UDZO", dmg],
            ["codesign", "--force", "--sign", ident, "--timestamp", dmg],
            ["xcrun", "notarytool", "submit", dmg, "--keychain-profile", "ca-notary", "--wait"],
            ["xcrun", "stapler", "staple", dmg], ["xcrun", "stapler", "validate", dmg],
            ["spctl", "-a", "-t", "open", "--context", "context:primary-signature", "-vv", dmg]])
        for flag, value in (("--identity", "-"), ("--dmg-out", "/b/x.zip"), ("--app", "/b/X")):
            args = {"--app": app, "--dmg-out": dmg, "--identity": ident, flag: value}
            self.assertEqual(_notar(self.tmp, "plan-dmg", *[x for kv in args.items() for x in kv])[0], 2, flag)

    def _release_dir(self) -> tuple[Path, Path, Path]:
        rel = self.tmp / "release-files"
        rel.mkdir()
        names = {"darwin-aarch64": "CompliAhead_23.0.2_universal.dmg", "windows-x86_64": "CompliAhead_23.0.2_x64_en-US.msi"}
        for name in names.values():
            (rel / name).write_bytes(b"signed-and-stapled " + name.encode())
        doc = {"platforms": {t: {"url": f"https://github.com/compliahead/compliahead/releases/download/v23.0.2/{n}",
                                 "sha256": hashlib.sha256((rel / n).read_bytes()).hexdigest()} for t, n in names.items()}}
        (man := rel / "latest.json").write_text(json.dumps(doc), encoding="utf-8")
        lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in sorted(rel.iterdir())]
        (sums := rel / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return rel, sums, man

    def test_verify_post_sign_clean_pass_drift_symlink_missing_and_unlisted(self) -> None:
        rel, sums, man = self._release_dir()
        argv = ["verify-post-sign", "--sums", str(sums), "--artifact-dir", str(rel), "--updater-manifest", str(man)]
        code, rep = _notar(self.tmp, *argv)
        self.assertEqual((code, rep["ok"], rep["problems"], rep["checked"]), (0, True, [], 3), rep)
        dmg = rel / "CompliAhead_23.0.2_universal.dmg"
        dmg.write_bytes(dmg.read_bytes() + b"\x00staple-ticket")  # bytes change after the sums were taken
        code, rep = _notar(self.tmp, *argv)
        self.assertEqual(code, 2)
        self.assertEqual(sorted(p for p in rep["problems"] if p.startswith("DIGEST_DRIFT")),
                         ["DIGEST_DRIFT_LATEST_JSON:" + dmg.name, "DIGEST_DRIFT_SHA256SUMS:" + dmg.name])
        msi = rel / "CompliAhead_23.0.2_x64_en-US.msi"
        (self.tmp / "real.msi").write_bytes(msi.read_bytes())
        msi.unlink()
        os.symlink(self.tmp / "real.msi", msi)
        self.assertIn("SYMLINK_REJECTED:" + msi.name, _notar(self.tmp, *argv)[1]["problems"])
        msi.unlink()
        (rel / "extra.exe").write_bytes(b"x")
        problems = _notar(self.tmp, *argv)[1]["problems"]
        self.assertIn("MISSING_OR_UNREADABLE:" + msi.name, problems)
        self.assertIn("UNLISTED_FILE:extra.exe", problems)

    def test_verify_post_sign_refuses_traversal_symlinked_dir_and_empty_sums(self) -> None:
        rel, sums, man = self._release_dir()
        doc = json.loads(man.read_text(encoding="utf-8"))
        doc["platforms"]["darwin-aarch64"]["url"] = "https://x.org/d/..%2F..%2Fetc%2Fhosts"
        (bad := self.tmp / "bad.json").write_text(json.dumps(doc), encoding="utf-8")
        rep = _notar(self.tmp, "verify-post-sign", "--sums", str(sums), "--artifact-dir", str(rel), "--updater-manifest", str(bad))[1]
        self.assertIn("UPDATER_MANIFEST_INVALID:ValueError", rep["problems"])
        doc = json.loads(man.read_text(encoding="utf-8"))  # universal DMG named by two targets with different digests
        doc["platforms"]["darwin-x86_64"] = {**doc["platforms"]["darwin-aarch64"], "sha256": "ab" * 32}
        (two := self.tmp / "two.json").write_text(json.dumps(doc), encoding="utf-8")
        rep = _notar(self.tmp, "verify-post-sign", "--sums", str(sums), "--artifact-dir", str(rel), "--updater-manifest", str(two))[1]
        self.assertEqual((rep["ok"], "UPDATER_MANIFEST_INVALID:ValueError" in rep["problems"]), (False, True))
        (outside := self.tmp / "sums").mkdir()
        (outside / sums.name).write_text(sums.read_text(encoding="utf-8"), encoding="utf-8")
        rep = _notar(self.tmp, "verify-post-sign", "--sums", str(outside / sums.name), "--artifact-dir", str(rel))[1]
        self.assertIn("UNLISTED_FILE:SHA256SUMS.txt", rep["problems"])  # the in-dir copy is not exempt when another sums file is used
        os.symlink(rel, linked := self.tmp / "linked")
        self.assertEqual(_notar(self.tmp, "verify-post-sign", "--sums", str(sums), "--artifact-dir", str(linked))[1]["problems"], ["ARTIFACT_DIR_SYMLINK_OR_MISSING"])
        (empty := self.tmp / "EMPTY.txt").write_text("", encoding="utf-8")
        (one := self.tmp / "one").mkdir()
        self.assertIn("SUMS_FILE_EMPTY", _notar(self.tmp, "verify-post-sign", "--sums", str(empty), "--artifact-dir", str(one))[1]["problems"])

    def test_render_homebrew_and_winget(self) -> None:
        url, digest = "https://github.com/compliahead/compliahead/releases/download/v23.0.2/CompliAhead_23.0.2_universal.dmg", "ab" * 32
        code, rep = _notar(self.tmp, "render-homebrew", "--version", "23.0.2", "--sha256", digest, "--url", url)
        cask = rep["files"]["compliahead-studio.rb"]
        self.assertEqual(code, 0)
        for needle in ('cask "compliahead-studio" do', 'version "23.0.2"', f'sha256 "{digest}"', 'depends_on macos: ">= :sonoma"', 'app "CompliAhead.app", target: "CompliAhead Studio.app"'):
            self.assertIn(needle, cask)
        self.assertEqual(_notar(self.tmp, "render-homebrew", "--version", "23.0.2", "--sha256", "0" * 64, "--url", url)[0], 2)
        code, rep = _notar(self.tmp, "render-winget", "--version", "23.0.2", "--sha256", digest, "--url", url.replace("universal.dmg", "x64_en-US.msi"))
        self.assertEqual((code, sorted(rep["files"])), (0, ["CompliAhead.Studio.installer.yaml", "CompliAhead.Studio.locale.en-US.yaml", "CompliAhead.Studio.yaml"]))
        self.assertIn('InstallerSha256: "' + digest.upper() + '"', rep["files"]["CompliAhead.Studio.installer.yaml"])
        self.assertEqual(_notar(self.tmp, "render-winget", "--version", "23.0.2", "--sha256", digest, "--url", url.replace("https://", PLAIN))[0], 2)

    def test_rendered_manifests_match_the_committed_templates(self) -> None:
        """Stage 3 renders the published files; they must carry every field of the committed templates (zap, PackageUrl, ...)."""
        static_cask = CASK.read_text(encoding="utf-8").replace("#{version}", "23.16.2")
        url = re.search(r'\n  url "([^"]+)"', static_cask).group(1)
        cask = _notar(self.tmp, "render-homebrew", "--version", "23.16.2", "--sha256", "ab" * 32, "--url", url)[1]["files"]["compliahead-studio.rb"]
        body = [ln for ln in static_cask.splitlines() if not ln.startswith("#")]
        self.assertEqual(cask.splitlines(), [re.sub(r'sha256 "[0-9a-f]{64}"', f'sha256 "{"ab" * 32}"', ln) for ln in body])
        inst_url = re.search(r"InstallerUrl: (\S+)", (WINGET / "CompliAhead.Studio.installer.yaml").read_text(encoding="utf-8")).group(1)
        files = _notar(self.tmp, "render-winget", "--version", "23.16.2", "--sha256", "ab" * 32, "--url", inst_url)[1]["files"]
        for name, text in files.items():
            kv = lambda s: {k: v.strip('"').upper() if k == "InstallerSha256" else v.strip('"') for k, v in re.findall(r"^\s*-?\s*([A-Za-z0-9]+): (.+)$", s, re.M)}  # noqa: E731
            committed = kv((WINGET / name).read_text(encoding="utf-8"))
            self.assertEqual(kv(text), {**committed, **({"InstallerSha256": "AB" * 32} if "InstallerSha256" in committed else {})}, name)
        for z in ("~/Library/../../etc", "/Library/x", '~/Library/a"b', 7):
            self.assertRaises(ValueError, notar.render_homebrew_cask, "c", "1.0.0", "ab" * 32, "https://x.org/y.dmg", "C.app", "https://x.org", "d", "sonoma", (z,))


def _top_level_yaml(path: Path) -> dict[str, str]:
    return {m.group(1): m.group(2).strip('"') for m in re.finditer(r"^([A-Za-z0-9]+): (.+)$", path.read_text(encoding="utf-8"), re.M)}


class TestPackageManifestsAndReleaseWorkflow(unittest.TestCase):
    def test_homebrew_cask_structure(self) -> None:
        text = CASK.read_text(encoding="utf-8")
        for needle in ('cask "compliahead-studio" do', '  version "23.16.2"', '  name "CompliAhead Studio"', '  homepage "https://compliahead.org"',
                       '  url "https://github.com/jeffmichaeljohnson-tech/compliahead/releases/download/v#{version}/CompliAhead_#{version}_universal.dmg"',
                       '  depends_on macos: ">= :sonoma"', '  app "CompliAhead.app", target: "CompliAhead Studio.app"', "  zap trash: [", "\nend\n"):
            self.assertIn(needle, text)
        self.assertRegex(text, r'\n  sha256 "[0-9a-f]{64}"\n')
        self.assertRegex(text, r'\n  desc "[^"#]+"\n')
        if shutil.which("ruby"):
            self.assertEqual(subprocess.run(["ruby", "-c", str(CASK)], capture_output=True, timeout=30, check=False).returncode, 0)

    def test_winget_multi_file_manifests(self) -> None:
        ver, loc, inst = (_top_level_yaml(WINGET / f"CompliAhead.Studio{s}.yaml") for s in ("", ".locale.en-US", ".installer"))
        self.assertEqual({k: ver[k] for k in ("ManifestType", "PackageIdentifier", "PackageVersion", "DefaultLocale", "ManifestVersion")},
                         {"ManifestType": "version", "PackageIdentifier": "CompliAhead.Studio", "PackageVersion": "23.16.2", "DefaultLocale": "en-US", "ManifestVersion": "1.6.0"})
        for key, want in (("ManifestType", "defaultLocale"), ("Publisher", "CompliAhead"), ("PackageName", "CompliAhead Studio"), ("License", "Apache-2.0"),
                          ("PackageUrl", "https://compliahead.org"), ("PackageLocale", "en-US"), ("ManifestVersion", "1.6.0")):
            self.assertEqual(loc[key], want)
        self.assertTrue(loc["ShortDescription"])
        self.assertEqual((inst["ManifestType"], inst["ManifestVersion"], inst["InstallerType"]), ("installer", "1.6.0", "msi"))
        text = (WINGET / "CompliAhead.Studio.installer.yaml").read_text(encoding="utf-8")
        self.assertIn("  - Architecture: x64\n    InstallerUrl: https://github.com/jeffmichaeljohnson-tech/compliahead/releases/download/v23.16.2/", text)
        self.assertRegex(text, r'\n    InstallerSha256: "[0-9A-Fa-f]{64}"\n')
        for doc in (ver, loc, inst):
            self.assertEqual((doc["PackageIdentifier"], doc["PackageVersion"]), ("CompliAhead.Studio", "23.16.2"))
        for path in WINGET.glob("*.yaml"):
            first = path.read_text(encoding="utf-8").splitlines()[0]
            self.assertRegex(first, r"^# yaml-language-server: \$schema=https://aka\.ms/winget-manifest\.(version|defaultLocale|installer)\.1\.6\.0\.schema\.json$")

    def test_release_workflow_draft_and_unsigned_separation(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        job = lambda name: re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", text, re.M | re.S).group(1)  # noqa: E731
        desk, rel = job("build-tauri-desktop-bundles"), job("github-release")
        self.assertIn("name: desktop-unsigned-${{ matrix.os }}", desk)
        for needle in ("bundle/macos/*.app.tar.gz", "bundle/dmg/*.dmg", "bundle/msi/*.msi", "bundle/nsis/*.exe", "bundle/appimage/*.AppImage",
                       "bundle/deb/*.deb", "python -I ./compliahead macos-app", "dist-macos-verifier/CompliAheadVerifier.app.tar.gz"):
            self.assertIn(needle, desk)
        self.assertNotIn("compliahead-desktop-", text)
        self.assertIn("          name: compliahead-distributions\n          path: artifacts/compliahead-distributions\n", rel)
        self.assertNotIn("desktop-unsigned", rel)
        self.assertEqual(rel.count("uses: actions/download-artifact@"), 1)
        self.assertIn('gh release create "${GITHUB_REF_NAME}" --draft release-files/* --generate-notes', rel)
        self.assertLess(rel.index("uniq -d"), rel.index("exit 1"))
        self.assertLess(rel.index("exit 1"), rel.index("find artifacts -type f -exec cp"))
        self.assertLess(rel.index("sha256sum -- * > SHA256SUMS.txt"), rel.index("uses: actions/attest-build-provenance@"))
        self.assertIn("subject-path: release-files/*", rel)
        uses = set(re.findall(r"uses: (actions/[a-z-]+@[0-9a-f]{40})", text))
        self.assertEqual({u.split("@")[0] for u in uses}, {"actions/checkout", "actions/setup-python", "actions/upload-artifact", "actions/download-artifact", "actions/attest-build-provenance"})
        self.assertNotIn("${{ github.event.", text)

    def test_owned_files_caps_hygiene_and_umask(self) -> None:
        for rel, cap in OWNED_PY.items():
            text = (ROOT / rel).read_text(encoding="utf-8")
            tree = ast.parse(text)
            with self.subTest(path=rel):
                self.assertLessEqual(len(text.splitlines()), cap)
                self.assertIn("inferred_anger_or_yelling: bool = False", text)
                calls = {c.func.id for c in ast.walk(tree) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)}  # builtins, not re.compile
                self.assertFalse(calls & {"eval", "exec", "compile", "__import__"})
                mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
                mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module and n.level == 0}
                self.assertEqual(mods - set(sys.stdlib_module_names) - {"apps", "bootstrap", "engine", "cloud", "scripts", "__future__"}, set())
        for rel in (*OWNED_PY, *OWNED_TEXT):
            path = ROOT / rel
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=rel):
                self.assertTrue(stat.S_ISREG(os.lstat(path).st_mode))
                self.assertEqual(os.lstat(path).st_nlink, 1)
                self.assertIsNone(PLAINTEXT_RE.search(text))
                self.assertIsNone(BANNED_RE.search(text))
                self.assertNotRegex(text, r"\brm -r|\bpickl[e]\b|\bmarsha[l]\b|yaml\.loa[d]\(")
        tree = ast.parse(NOTAR.read_text(encoding="utf-8"))
        umask = lambda nodes: any(isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask" for n in nodes for c in ast.walk(n))  # noqa: E731
        self.assertTrue(umask([n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"]))
        self.assertFalse(umask([n for n in tree.body if not (isinstance(n, ast.FunctionDef) and n.name == "main")]))


if __name__ == "__main__":
    unittest.main()
