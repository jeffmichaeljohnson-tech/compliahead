"""Exercise release checks offline with synthetic packages and a local gh fixture."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/compliahead-release.yml").read_text(encoding="utf-8")


def step(name):
    block = WORKFLOW.split("      - name: " + name + "\n", 1)[1].split("\n      - name:", 1)[0]
    return textwrap.dedent(block.split("        run: |\n", 1)[1])


class ReleaseChecks(unittest.TestCase):
    def test_publish_requires_a_separate_run(self):
        pub, draft = WORKFLOW.split("\n  publish-pypi-oidc:\n")[1].split("\n  github-release:\n")
        self.assertIn("type: boolean\n        default: false", WORKFLOW.split("permissions:")[0])
        self.assertIn("if: github.event_name == 'workflow_dispatch' && github.ref_type == 'tag' && inputs.publish_pypi == true", pub)
        self.assertNotIn("publish-pypi-oidc", draft)
        self.assertIn("--draft", draft)
        self.assertLess(pub.index('cmp "artifacts/$package"'), pub.index("uses: pypa/"))

    def test_installer_sources_and_dependencies(self):
        conf = json.loads((ROOT / "apps/desktop_shell/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
        cask = (ROOT / "platforms/homebrew/compliahead-studio.rb").read_text(encoding="utf-8")
        self.assertIn(f'app "{conf["productName"]}.app"', cask)
        self.assertIn('depends_on formula: "python"', cask)
        self.assertIn("PackageIdentifier: Python.Python.3.13",
                      (ROOT / "platforms/winget/CompliAhead.Studio.installer.yaml").read_text(encoding="utf-8"))
        self.assertIn("rustup target add aarch64-apple-darwin x86_64-apple-darwin", WORKFLOW)
        self.assertIn("--target universal-apple-darwin", WORKFLOW)
        self.assertIn("-verify_arch arm64 x86_64", WORKFLOW)
        self.assertIn("target/universal-apple-darwin/release/bundle/dmg/*.dmg", WORKFLOW)


@unittest.skipUnless(os.name == "posix" and shutil.which("bash") and shutil.which("jq"), "requires bash and jq")
class OfflineReleaseSteps(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def run_step(self, script, **extra):
        env = dict(PATH=os.environ["PATH"], VERSION="1.2.3", GITHUB_REPOSITORY="fixture/local",
                   GITHUB_REF_NAME="v1.2.3", RUNNER_TEMP=str(self.base))
        env.update(extra)
        return subprocess.run(["bash", "--noprofile", "--norc", "-c", script], cwd=self.base,
                              env=env, capture_output=True, text=True, timeout=15).returncode

    def test_published_release_matches_both_packages(self):
        script = """gh() {
          case "$2" in
            view) echo "$METADATA" ;;
            download) cp "fixture/$7" published/ ;;
            *) return 1 ;;
          esac
        }
        """ + step("Compare Python packages with the published release")
        names = ("compliahead-1.2.3-py3-none-any.whl", "compliahead-1.2.3.tar.gz")
        for folder in ("fixture", "artifacts"):
            (self.base / folder).mkdir()
            for name in names:
                (self.base / folder / name).write_bytes(name.encode())
        valid = dict(tagName="v1.2.3", isDraft=False, isPrerelease=False)
        for change in (dict(isDraft=True), dict(isPrerelease=True), dict(tagName="v1.2.4")):
            self.assertNotEqual(self.run_step(script, METADATA=json.dumps(valid | change)), 0)
            self.assertFalse((self.base / "dist").exists())
        for name in names:
            (self.base / "fixture" / name).write_bytes(b"different")
            self.assertNotEqual(self.run_step(script, METADATA=json.dumps(valid)), 0)
            self.assertFalse((self.base / "dist" / name).exists())
            (self.base / "fixture" / name).write_bytes(name.encode())
            for folder in ("dist", "published"):
                shutil.rmtree(self.base / folder)
        self.assertEqual(self.run_step(script, METADATA=json.dumps(valid)), 0)
        self.assertEqual({p.name for p in (self.base / "dist").iterdir()}, set(names))

    @unittest.skipUnless(shutil.which("sha256sum"), "requires sha256sum")
    def test_only_the_tested_wheel_can_be_staged(self):
        script = 'python() { cat fixture.json; }\n' + step("Verify external isolated clean-room wheel installation")
        folder = self.base / ".nomos42_data/dist"
        folder.mkdir(parents=True)
        wheel = folder / "build.whl"
        wheel.write_bytes(b"tested")
        for passed in (False, True):
            report = dict(clean_room_verified=passed, distributions=dict(wheel_sha256=sha256(b"tested").hexdigest()))
            (self.base / "fixture.json").write_text(json.dumps(report), encoding="utf-8")
            self.assertEqual(self.run_step(script) == 0, passed)
        wheel.write_bytes(b"changed")
        self.assertNotEqual(self.run_step(script), 0)
        (folder / "extra.whl").write_bytes(b"tested")
        self.assertNotEqual(self.run_step(script), 0)

    def test_every_staged_archive_matches_the_independent_build(self):
        check = step("Match all staged archives to the independent build")
        self.assertIn("python -I - ", check)
        script = 'python() { "$PYTHON_BIN" -I -B "$@"; }\n' + check
        folder = self.base / "release-dist"
        folder.mkdir()
        paths = [folder / name for name in ("build.whl", "source.tar.gz", "primary.mcpb", "legacy.mcpb",
                                             "extension.vsix", *(f"editor-{i}.zip" for i in range(8)))]
        for path in paths:
            path.write_bytes(path.name.encode())
        digests = {p.name: sha256(p.read_bytes()).hexdigest() for p in paths}
        report = self.base / "clean-room.json"
        run = lambda: self.run_step(script, PYTHON_BIN=sys.executable)
        report.write_text(json.dumps(dict(clean_room_verified=True, archive_sha256=digests)), encoding="utf-8")
        self.assertEqual(run(), 0)
        for path in paths:
            path.write_bytes(b"changed")
            self.assertNotEqual(run(), 0, path.name)
            path.write_bytes(path.name.encode())
        report.write_text(json.dumps(dict(clean_room_verified=False, archive_sha256=digests)), encoding="utf-8")
        self.assertNotEqual(run(), 0)
        paths[-1].unlink()
        digests.pop(paths[-1].name)
        report.write_text(json.dumps(dict(clean_room_verified=True, archive_sha256=digests)), encoding="utf-8")
        self.assertNotEqual(run(), 0)
