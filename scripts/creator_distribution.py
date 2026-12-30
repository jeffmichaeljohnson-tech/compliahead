"""Build a private, reproducible creator distribution. No publishing or signing."""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
import tomllib
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.brand_sync import verify_brand_surface_alignment
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from scripts import build_creator_release as kit
from scripts import category_b_domain_and_store_preflight as stores
from scripts import update_package_manager_checksums as installers
from scripts.build_extension_archives import build_vsix
from scripts.build_mcpb_bundle import atomic_archive_path
from scripts.build_release_distributions import build_all_release_distributions


def _regular(path):
    verify_no_symlink_ancestors(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"Expected one regular file for {path.name}")
    return path.read_bytes()


def _stage(source, stage):
    kit._stage(source, stage)
    # Use only distribution inputs. Local agent instructions do not belong in a release.
    for name in ("pyproject.toml", "manifest.json", "gemini-extension.json", "compliahead", "nomos"):
        (stage / name).write_bytes(_regular(source / name))
    project = tomllib.loads((stage / "pyproject.toml").read_text("utf-8"))["project"]
    if project["version"] != kit.VERSION or project["name"] != "compliahead":
        raise ValueError("Project version mismatch")
    brand = verify_brand_surface_alignment(stage)
    if not brand["aligned"] or brand["active_version"] != kit.VERSION:
        raise ValueError("Release metadata mismatch")
    for host in ("codex", "cursor", "grok", "windsurf"):
        if stores.check_plugin_bridge_paths(stage / "platforms" / (host + "_plugin")):
            raise ValueError(f"Check {host} bridge paths")


def _validate_packages(stage, output):
    report = stores.run_store_submission_preflight(stage, output)
    if not report["passed"]:
        raise ValueError(f"Check distribution archives {sorted(report['failures'])}")
    names = stores.expected_release_archives(stage)
    if set(names.values()) != {f.name for f in output.iterdir()}:
        raise ValueError("Unexpected distribution contents")
    bundles = {name: _regular(output / name) for role, name in names.items()
               if role == "wheel" or role.endswith("_plugin")}
    kit._check(bundles)
    return bundles


def build_packages(source, output, *, marketplace=None):
    """The tag workflow and the local creator build use the same thirteen archives."""
    output = Path(os.path.abspath(output))
    verify_no_symlink_ancestors(output)
    if output.exists():
        entries = {p.name for p in output.iterdir()}
        if entries and entries != set(stores.expected_release_archives(source).values()):
            raise FileExistsError("Choose a fresh --output-dir for this version")
        for name in entries:
            info = (output / name).lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("Expected regular distribution archives")
    if marketplace is not None:
        marketplace = Path(os.path.abspath(marketplace))
        verify_no_symlink_ancestors(marketplace)
        if marketplace == output or os.path.lexists(marketplace / f"compliahead-vscode-marketplace-{kit.VERSION}.vsix"):
            raise FileExistsError("Choose a separate, unused Marketplace destination")
    with TemporaryDirectory(prefix="creator-packages-") as work:
        stage = Path(work).resolve()
        _stage(source, stage)
        report = build_all_release_distributions(stage, output)
        entry = report["openai_plugin"]
        path = Path(entry["openai_plugin_zip_path"])
        single = kit._single_plugin(_regular(path))
        with atomic_archive_path(path) as tmp:
            tmp.write_bytes(single)
        entry["openai_plugin_zip_sha256"] = sha256(single).hexdigest()
        with ZipFile(path) as archive:
            entry["files_count"] = len(archive.infolist())
        entry.update(purpose="editor_kit", directory_upload=False,
                     desktop_builder="scripts/build_openai_submission.py")
        _validate_packages(stage, output)
        if marketplace is not None:
            vsix = build_vsix(stage, marketplace, marketplace=True)
            if stores._check_one_archive("vsix", vsix):
                raise ValueError("Check Marketplace extension")
        return report


def installer_checks(source, folder=None):
    """Check package-manager hashes independently. Matching bytes alone cannot prove signing."""
    findings = {}
    for rel, label in installers.ARTIFACT_FOR.items():
        data, match = installers.read_manifest(source, rel)
        expected = match.group(1).decode("ascii").lower()
        name = installers.expected_artifact_name(rel, data)
        if not name or Path(name).name != name or name in (".", "..") or "\\" in name:
            raise ValueError("Invalid installer name")
        if expected == installers.ZERO:
            state = "placeholder"
        elif folder is None or not os.path.lexists(folder / name):
            state = "missing"
        else:
            verify_no_symlink_ancestors(folder / name)
            actual = installers.artifact_sha256(str(folder / name))
            state = "matched" if actual == expected else "mismatch"
        findings[label] = {"file": name, "checksum": state}
    return findings


def _check_kit(path, bundles):
    with ZipFile(path) as z:
        manifest = json.loads(z.read("manifest.json"))
        members = manifest["sha256"]
        if (manifest["version"] != kit.VERSION or len(z.namelist()) != len(members) + 1
                or set(z.namelist()) != set(members) | {"manifest.json"}
                or any(sha256(z.read(n)).hexdigest() != digest for n, digest in members.items())
                or any(z.read(n) != raw for n, raw in bundles.items())):
            raise ValueError("Creator kit differs from release packages")


def prepare(folder, *, source=ROOT, mac_runtime=None, installer_dir=None):
    """Never replace an earlier review. Write checksums only after all comparisons succeed."""
    folder = Path(os.path.abspath(folder))
    verify_no_symlink_ancestors(folder)
    if folder.is_relative_to(source.resolve()):
        raise ValueError("Choose a review folder outside the source tree")
    folder.mkdir(mode=0o700)
    packages = folder / "packages"
    build_packages(source, packages, marketplace=folder)
    bundles = _validate_packages(source, packages)
    kit_folder = folder / "Creator-Kits"
    signatures = {}
    for runtime in ([None, mac_runtime] if mac_runtime is not None else [None]):
        result = kit.build_creator_kit(kit_folder, source=source, mac_runtime=runtime)
        path = Path(result["kit"])
        _check_kit(path, bundles)
        signatures[path.name] = result.get("mac_preflight", {}).get("local_signatures", "unchecked")
    checks = installer_checks(source, installer_dir)
    files = sorted(p for p in folder.rglob("*") if not p.is_dir())
    if len(files) != 14 + len(signatures):
        raise ValueError("Unexpected review contents")
    with (folder / "SHA256SUMS").open("x", encoding="utf-8", newline="\n") as sums:
        for p in files:
            sums.write(f"{sha256(_regular(p)).hexdigest()}  {p.relative_to(folder).as_posix()}\n")
    return dict(version=kit.VERSION, distributions=14, kits=signatures, installers=checks,
                openai_package="editor_kit", desktop_builder="scripts/build_openai_submission.py",
                release_ready=False, submitted=False)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--mac-runtime", type=Path)
    parser.add_argument("--installer-dir", type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.output_dir, mac_runtime=args.mac_runtime,
                             installer_dir=args.installer_dir), indent=2))
