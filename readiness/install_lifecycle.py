"""Offline installation exercises. All install, repair and removal targets are disposable."""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.runtime_setup import VERSION, installation_steps
from scripts.build_release_distributions import build_pep427_wheel


def _require(ok, stage):
    if not ok:
        raise RuntimeError(f"Installation check failed during {stage}")


def _previous_fixture(folder):
    """Construct a minimal older package for testing pip replacement, never a prior release."""
    tag = "compliahead-0.0.1"
    wheel = folder / f"{tag}-py3-none-any.whl"
    info = f"{tag}.dist-info"
    payloads = {
        "compliahead_fixture_old.py": "BUILD = 'fixture'\n",
        f"{info}/METADATA": "Metadata-Version: 2.1\nName: compliahead\nVersion: 0.0.1\n\n",
        f"{info}/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    payloads[f"{info}/RECORD"] = "".join(f"{name},,\n" for name in (*payloads, f"{info}/RECORD"))
    with ZipFile(wheel, "x") as archive:
        for name, body in payloads.items():
            archive.writestr(name, body)
    return wheel.name


def check_lifecycle():
    guide = installation_steps()
    with tempfile.TemporaryDirectory(prefix="ca-install-") as directory:
        base = Path(directory).resolve()
        _require(ROOT not in base.parents and base != ROOT, "temporary folder selection")
        folder = base / "offline install"
        project = base / "creator project"
        folder.mkdir()
        project.mkdir()
        sample = project / "example.txt"
        sample.write_bytes(b"Synthetic project material")
        original = sha256(sample.read_bytes()).digest()
        env = dict(PATH=os.defpath, HOME=str(base), TMPDIR=str(base), PIP_CONFIG_FILE=os.devnull,
                   PIP_NO_INDEX="1", PIP_NO_CACHE_DIR="1", PIP_DISABLE_PIP_VERSION_CHECK="1",
                   PIP_REQUIRE_VIRTUALENV="1", COMPLIAHEAD_ROOT=str(project))
        for key in ("SYSTEMROOT", "WINDIR"):
            if key in os.environ:
                env[key] = os.environ[key]
        bundle = build_pep427_wheel(ROOT, folder)
        _require(Path(bundle["wheel_path"]) == folder / guide["wheel"], "matching local wheel")
        previous = _previous_fixture(folder)
        venv = folder / ".compliahead-runtime"
        python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

        def run(args, stage, code=0):
            proc = subprocess.run(args, cwd=folder, env=env, stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=120)
            _require(proc.returncode == code, stage)
            return proc.stdout

        def command(text, stage, *, code=0, extra=()):
            args = shlex.split(text, posix=os.name != "nt")
            _require((folder / args[0]).absolute() == python and args[1:3] == ["-I", "-m"], "command boundaries")
            return run([str(python), *args[1:], *extra], stage, code)

        def health(state="available"):
            report = json.loads(command(guide["steps"][2], "runtime check", code=0 if state == "available" else 2))
            _require(report == {"runtime": state, "version": VERSION, "expected": VERSION}, "reported installation")

        def absent():
            check = "import importlib.util as u;print(u.find_spec('compliahead_mcp') is None)"
            _require(run([str(python), "-I", "-c", check], "runtime absence").strip() == "True", "runtime removal")
            _require(not (folder / guide["launch"]).exists(), "launcher removal")

        run([sys.executable, "-I", "-m", "venv", "--copies", str(venv)], "create isolated Python")
        prefix = run([str(python), "-I", "-c", "import sys;print(sys.prefix)"], "verify destination").strip()
        _require(Path(prefix).resolve() == venv and not python.is_symlink(), "isolated destination")
        absent()
        command(guide["steps"][1], "fresh installation")
        health()
        cli = folder / guide["launch"]
        response = run([str(cli), "ui", "--once-json"], "Studio startup")
        _require(json.loads(response).get("status") == "HEALTHY", "installed Studio")
        saved_paths = sorted(p.relative_to(project) for p in project.rglob("*"))
        command(guide["remove"], "clean removal", extra=("--yes",))
        absent()
        run([str(python), "-I", "-m", "pip", "install", "--no-index", "--no-deps", previous], "older fixture")
        site, = [p for p in venv.rglob("site-packages") if (p / "compliahead_fixture_old.py").is_file()]
        command(guide["upgrade"], "upgrade from older fixture")
        _require(not (site / "compliahead_fixture_old.py").exists(), "old package replacement")
        health()
        component = site / "bootstrap/final_export.py"
        _require(component.is_file() and not component.is_symlink(), "installed component")
        fingerprint = sha256(component.read_bytes()).digest()
        component.rename(base / "withheld.py")
        health("incomplete")
        command(guide["repair"], "repair from matching wheel")
        health()
        _require(sha256(component.read_bytes()).digest() == fingerprint, "restored component")
        command(guide["remove"], "final removal", extra=("--yes",))
        absent()
        _require(sha256(sample.read_bytes()).digest() == original and
                 sorted(p.relative_to(project) for p in project.rglob("*")) == saved_paths, "project preservation")
        return dict(version=VERSION, installed=True, studio=True, upgraded_from_fixture=True, detected_incomplete=True,
                    repaired=True, removed=True, sample_preserved=True)


if __name__ == "__main__":
    os.umask(0o077)
    print(json.dumps(check_lifecycle(), sort_keys=True))
