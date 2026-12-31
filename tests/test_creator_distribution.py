"""Distribution contracts and independent checks for local release candidates."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
import warnings
from xml.etree import ElementTree
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from readiness import clean_room_smoke
from readiness.plugin_contract import _hook, check_package
from scripts import build_release_distributions as archives
from scripts import creator_distribution as dist
from scripts.stage_tauri_runtime import stage_tauri_runtime, verify_staged_runtime


class DistributionTests(unittest.TestCase):
    def test_editor_bridge_checked_before_reserialization(self):
        good = b'"args":["-I","scripts/run_mcp_bridge.py"]'
        for filename in (".mcp.json", "mcp.json"):
            rel = "platforms/codex_plugin/" + filename
            for args in (b'"args":[],' + good, b'"args":"bad"', b'"args":["-I","missing.py"]', good + b',"env":[]'):
                raw = b'{"mcpServers":{"local":{"command":"python3",' + args + b'}}}'
                with self.subTest(name=filename, args=args), self.assertRaises(ValueError):
                    dist.kit.creator_plugin_payload(rel, raw)

    def test_plugin_preflight_checks_both_editor_entry_points(self):
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "run.py").touch()
            config = {"command": "python3", "args": ["-I", "run.py"]}
            payload = {"mcpServers": {"editor": config}}
            (folder / ".mcp.json").write_text(json.dumps(payload))
            mirror = folder / "mcp.json"
            mirror.write_text(json.dumps(payload, indent=2))
            self.assertEqual(dist.stores.check_plugin_bridge_paths(folder), [])
            config["args"][-1] = "missing.py"
            mirror.write_text(json.dumps(payload))
            self.assertTrue(dist.stores.check_plugin_bridge_paths(folder))

    def test_plugin_preflight_rejects_invalid_declarations(self):
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "run.py").touch()
            local = {"command": "python3", "args": ["-I", "run.py"]}
            for server in ({"url": "https://example.invalid:wrong/mcp"},
                           {"url": "https://example.invalid:65536/mcp"},
                           {"url": "https://example.invalid/mcp", "other": float("nan")},
                           {**local, "env": {"INVALID": False}}, {**local, "env": {"BAD=KEY": "1"}}):
                with self.subTest(server=server):
                    (folder / ".mcp.json").write_text(json.dumps({"mcpServers": {"test": server}}))
                    self.assertTrue(dist.stores.check_plugin_bridge_paths(folder))

    def test_plugin_counts_include_legal_files(self):
        with TemporaryDirectory() as temp:
            report = dist.build_packages(ROOT, Path(temp).resolve() / "dist")
            for host in dist.kit.HOSTS:
                entry = report[host + "_plugin"]
                with self.subTest(host=host), ZipFile(entry[host + "_plugin_zip_path"]) as archive:
                    self.assertEqual(entry["files_count"], len(archive.infolist()))
                    self.assertTrue({"LICENSE", "THIRD_PARTY_NOTICES.md"}.issubset(archive.namelist()))

    def test_desktop_cli_runs_from_staged_files_only(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            runtime = Path(stage_tauri_runtime(root / "stage", ROOT)["runtime_dir"])
            scripts = runtime / "scripts"
            self.assertEqual({p.name for p in scripts.iterdir()}, {
                "hooks", "build_macos_app_bundle.py", "build_companion_store_assets.py",
                "category_b_readiness_doctor.py", "category_b_domain_and_store_preflight.py",
                "build_mcpb_bundle.py", "build_release_distributions.py", "build_extension_archives.py",
            })
            env = {"HOME": temp, "PATH": os.defpath, "COMPLIAHEAD_ROOT": str(runtime), "TMPDIR": temp}
            if "SYSTEMROOT" in os.environ:
                env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]

            def run(*args):
                proc = subprocess.run([sys.executable, "-I", "-B", "-S", str(runtime / "compliahead"), *args],
                                      cwd=root, env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr[-400:] or proc.stdout[:400])
                return json.loads(proc.stdout)

            doctor = run("readiness-doctor")
            self.assertFalse(doctor["network_used"])
            self.assertEqual(doctor["structural_failures"], [])
            self.assertFalse((runtime / ".nomos42_data").exists())
            app = run("macos-app", "--manifest-only")
            self.assertFalse(app["binary_compiled"])
            plist = Path(app["bundle_path"]) / "Contents" / "Info.plist"
            self.assertEqual(sha256(plist.read_bytes()).hexdigest(), app["info_plist_sha256"])
            (scripts / "build_mcpb_bundle.py").rename(scripts / "extra.py")
            problems = verify_staged_runtime(runtime)["problems"]
            self.assertIn("UNEXPECTED_RUNTIME_SCRIPT:scripts/extra.py", problems)
            self.assertIn("REQUIRED_RUNTIME_FILE_MISSING:scripts/build_mcpb_bundle.py", problems)

    def test_raw_builds_exclude_workspace_instructions(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            src, out = root / "source", root / "dist"
            dist._stage(ROOT, src)
            (src / "AGENTS.md").touch()
            (src / "bootstrap" / "Agents.md").touch()
            self.assertIn("FORBIDDEN_PATH_STAGED:bootstrap/Agents.md", verify_staged_runtime(src)["problems"])
            archive = archives.build_reproducible_mcpb(src, out)
            wheel = archives.build_pep427_wheel(src, out)
            sdist = archives.build_pep517_sdist(src, out)
            for path in (archive["bundle_path"], archive["legacy_bundle_path"], wheel["wheel_path"]):
                with ZipFile(path) as z:
                    self.assertIn("bootstrap/cli_main.py", z.namelist())
                    self.assertFalse(any(Path(n).name.casefold() == "agents.md" for n in z.namelist()))
            with tarfile.open(sdist["sdist_path"]) as source:
                self.assertTrue(any(n.endswith("/bootstrap/cli_main.py") for n in source.getnames()))
                self.assertFalse(any(Path(n).name.casefold() == "agents.md" for n in source.getnames()))
            with ZipFile(archive["bundle_path"], "a") as z:
                z.writestr("bootstrap/AGENTS.md", b"")
            with self.assertRaisesRegex(PermissionError, "Excluded file"):
                archives.verify_release_archives_cleanliness([Path(archive["bundle_path"])], [])

    def test_clean_room_matches_staged_wheel(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            src = root / "source"
            for path in archives.collect_clean_runtime_files(ROOT, archives.SDIST_INCLUDE_PATHS):
                rel = path.relative_to(ROOT)
                (src / rel).parent.mkdir(parents=True, exist_ok=True)
                (src / rel).write_bytes(archives.sanitize_bundled_payload(rel.as_posix(), path.read_bytes()))
            report = dist.build_packages(src, root / "dist")
            path = Path(report["wheel"]["wheel_path"])
            with ZipFile(path) as z:
                self.assertIn("bootstrap/media_provenance.py", z.namelist())
                metadata, = (n for n in z.namelist() if n.endswith(".dist-info/METADATA"))
                self.assertIn(b"Summary: Local project readiness, media attribution and release checks for creators and small teams.\n", z.read(metadata))
            smoke = clean_room_smoke.run_clean_room_smoke_test(src)
            self.assertTrue(smoke["clean_room_verified"], smoke.get("wheel_install", {}).get("errors"))
            self.assertEqual(smoke["distributions"]["wheel_sha256"], sha256(path.read_bytes()).hexdigest())

    def test_ambiguous_wheel_records_are_rejected(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "sample.whl"
            name = "sample.dist-info/RECORD"
            row = name + ",,\n"
            for record in (row * 2, name + ",,0\n", name + ",,,extra\n"):
                with ZipFile(path, "w") as z:
                    z.writestr(name, record)
                with self.assertRaises(ValueError):
                    clean_room_smoke.verify_wheel_record_digests(path)
            with warnings.catch_warnings(), ZipFile(path, "w") as z:
                warnings.filterwarnings("ignore", message="Duplicate name:")
                z.writestr(name, row)
                z.writestr(name, row)
            with self.assertRaisesRegex(ValueError, "Duplicate wheel member"):
                clean_room_smoke.verify_wheel_record_digests(path)

    def test_private_review_is_repeatable_and_matches_kit(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            target = root / "review"
            result = dist.prepare(target)
            self.assertFalse(result["release_ready"])
            self.assertFalse(result["submitted"])
            with self.assertRaises(FileExistsError):
                dist.prepare(target)
            sums = (target / "SHA256SUMS").read_text().splitlines()
            self.assertEqual(len(sums), 15)
            for line in sums:
                digest, name = line.split("  ")
                self.assertEqual(sha256((target / name).read_bytes()).hexdigest(), digest)
            packages = target / "packages"
            other = root / "repeat"
            report = dist.build_packages(ROOT, other)
            self.assertEqual(report["version"], "23.17.1")
            self.assertEqual(len(list(other.iterdir())), 13)
            for path in packages.iterdir():
                self.assertEqual(path.read_bytes(), (other / path.name).read_bytes(), path.name)
            plugin = next(other.glob("*openai-plugin-*.zip"))
            self.assertEqual(report["openai_plugin"]["openai_plugin_zip_sha256"],
                             sha256(plugin.read_bytes()).hexdigest())
            check = check_package(plugin.read_bytes())
            self.assertEqual(check["package"], "editor_kit")
            self.assertFalse(report["openai_plugin"]["directory_upload"])
            self.assertEqual(result["openai_package"], "editor_kit")
            self.assertTrue((ROOT / result["desktop_builder"]).is_file())
            self.assertTrue(check["standalone_checks_passed"])
            self.assertTrue(check["with_local_runtime"]["readiness"])
            with self.assertRaises(ValueError):
                check_package(plugin.read_bytes() + b"extra")
            with ZipFile(plugin) as archive:
                self.assertNotIn("marketplace.json", archive.namelist())
                hook = root / "hook_runner.py"
                hook.write_bytes(archive.read("scripts/hook_runner.py"))
                for command in ("vsce publish", "npx @vscode/vsce@latest publish", "npx ovsx publish",
                                "ovsx --registryUrl https://example.invalid publish", "VSCE.CMD publish"):
                    self.assertEqual(_hook(hook, root, command), "held", command)
                self.assertEqual(_hook(hook, root, "vsce package"), "continue")
                for name in (".mcp.json", "mcp.json"):
                    config, = json.loads(archive.read(name))["mcpServers"].values()
                    self.assertEqual(config["command"], "python3")
                    self.assertNotIn("url", config)
            for folder, identity in ((target, "compliahead"), (packages, "compliahead-governance-extension")):
                with ZipFile(next(folder.glob("*.vsix"))) as archive:
                    manifest = json.loads(archive.read("extension/package.json"))
                    xml = ElementTree.fromstring(archive.read("extension.vsixmanifest"))
                    item = xml.find(".//{*}Identity")
                    self.assertEqual((item.get("Id"), manifest["name"]), (identity, identity))
                    self.assertEqual((item.get("Version"), manifest["version"]), ("23.17.1", "23.17.1"))
            bundles = dist._validate_packages(ROOT, packages)
            bundles[dist.kit.WHEEL] += b"changed"
            with self.assertRaisesRegex(ValueError, "differs"):
                dist._check_kit(target / "Creator-Kits" / dist.kit.KIT, bundles)
            (packages / "unrelated.txt").write_text("extra")
            with self.assertRaisesRegex(ValueError, "Unexpected"):
                dist._validate_packages(ROOT, packages)

    def test_installer_digests_are_independent(self):
        with TemporaryDirectory() as temp:
            source = Path(temp).resolve()
            sample = b"test installer bytes"
            digest = sha256(sample).hexdigest()
            for rel in dist.installers.ARTIFACT_FOR:
                raw, match = dist.installers.read_manifest(ROOT, rel)
                path = source / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(dist.installers.render(raw, match, dist.installers.ZERO))
            self.assertEqual({v["checksum"] for v in dist.installer_checks(source).values()}, {"placeholder"})
            for rel in dist.installers.ARTIFACT_FOR:
                raw, match = dist.installers.read_manifest(source, rel)
                (source / rel).write_bytes(dist.installers.render(raw, match, digest.upper()))
            missing = dist.installer_checks(source, source)
            self.assertEqual({v["checksum"] for v in missing.values()}, {"missing"})
            (source / missing["dmg"]["file"]).write_bytes(sample)
            (source / missing["win_installer"]["file"]).write_bytes(sample + b"changed")
            checked = dist.installer_checks(source, source)
            self.assertEqual(checked["dmg"]["checksum"], "matched")
            self.assertEqual(checked["win_installer"]["checksum"], "mismatch")

    def test_existing_output_is_checked_before_any_writes(self):
        with TemporaryDirectory() as temp:
            folder = Path(temp).resolve()
            old = folder / "previous.zip"
            old.write_bytes(b"previous")
            with self.assertRaisesRegex(FileExistsError, "fresh"):
                dist.build_packages(ROOT, folder)
            self.assertEqual(list(folder.iterdir()), [old])
            self.assertEqual(old.read_bytes(), b"previous")

    def test_review_cannot_write_to_project(self):
        with self.assertRaisesRegex(ValueError, "outside"):
            dist.prepare(ROOT.parent / "other" / ".." / ROOT.name)
        with self.assertRaisesRegex(ValueError, "outside"):
            dist.prepare(ROOT)
