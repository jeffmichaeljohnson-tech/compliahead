"""Build a private desktop review copy independently of editor distributions."""
from __future__ import annotations

import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from readiness import openai_submission as rules
from readiness.launch_inventory import NOTICES, PLUGIN
from scripts import build_creator_release as kit
from scripts.build_extension_archives import write_repro_zip_entry

FILENAME = f"compliahead-openai-desktop-{kit.VERSION}-review.zip"


def _json(value):
    return (json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode()


def _listing(source):
    manifest = json.loads(source)
    ext = manifest["extensions"]["com.openai"]
    ui = ext["interface"]
    # The local editor has its own hooks and optional workspace UI. The directory
    # provides a portable stdio server, with no private app binding.
    prompts = ["Check the readiness of my local project and summarize the next steps.",
               "Which media credits in my project still need review?",
               "Check my proposed publishing command before I run it."]
    text = ("Check a local project for release issues, review saved media credit counts, "
            "inspect an audit binder and export supporting evidence. Checks run on request. "
            "Requires Python 3.11 or newer and a local project. Open a configured CompliAhead "
            "workspace or set COMPLIAHEAD_WORKSPACE_ROOT to its absolute path before connecting.")
    interface = {key: ui[key] for key in ("developerName", "category", "capabilities", "brandColor",
                                         "logo", "composerIcon", "composerIconDark")}
    interface.update(rules.PAGES, displayName="CompliAhead", shortDescription="Local launch and credit checks",
                     longDescription=text, defaultPrompt=prompts)
    public = {key: manifest[key] for key in ("$schema", "name", "version", "author")}
    public["description"] = "Review local project readiness, media credits and audit evidence."
    public["extensions"] = {"com.openai": {
        "interface": interface, "review": {"prompts": prompts},
        "publication": {"release_notes": "Includes the local MCP server and creator media provenance checks."}}}
    return _json(public)


def assemble():
    """Start from the sanitized wheel, selecting only desktop runtime files."""
    with TemporaryDirectory(prefix="ca-desktop-build-") as folder:
        base = Path(folder).resolve()
        stage = base / "source"
        kit._stage(ROOT, stage)
        kit.build_pep427_wheel(stage, base)
        contents = {"plugin.json": _listing((stage / PLUGIN / "plugin.json").read_bytes()),
                    "mcp.json": _json(rules.connection())}
        for name in rules.ICONS.values():
            contents[name] = (stage / PLUGIN / name).read_bytes()
        for name in NOTICES:
            contents[name] = (stage / name).read_bytes()
        with ZipFile(base / kit.WHEEL) as wheel:
            for item in wheel.infolist():
                if rules.runtime_file(item.filename):
                    name = "runtime/" + item.filename
                    if name in contents:
                        raise ValueError("Duplicate desktop file")
                    contents[name] = wheel.read(item)
    out = BytesIO()
    with ZipFile(out, "w") as archive:
        for name in sorted(contents):
            write_repro_zip_entry(archive, name, contents[name])
    blob = out.getvalue()
    rules.inspect_package(blob)
    return blob


def verify(blob):
    """Never run scripts supplied by an arbitrary archive."""
    from readiness.plugin_contract import exercise_desktop
    return exercise_desktop(blob)


def prepare(folder):
    """Use a fresh folder. Keep the editor, earlier reviews and signed packages intact."""
    folder = Path(os.path.abspath(folder))
    verify_no_symlink_ancestors(folder)
    if folder.resolve().is_relative_to(ROOT):
        raise ValueError("Use a private folder outside the checkout")
    if os.path.lexists(folder):
        raise FileExistsError("Choose a new review folder")
    blob = assemble()
    report = verify(blob)
    folder.mkdir(mode=0o700)
    dest = folder / FILENAME
    with dest.open("xb") as stream:
        stream.write(blob)
    if dest.read_bytes() != blob:
        raise ValueError("Stored package differs from checked bytes")
    report["path"] = str(dest)
    return report


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output-dir", type=Path)
    mode.add_argument("--check", type=Path)
    args = parser.parse_args()
    if args.check is not None:
        verify_no_symlink_ancestors(args.check)
        if not args.check.is_file() or args.check.stat().st_nlink != 1:
            parser.error("Expected one regular ZIP")
        with args.check.open("rb") as source:
            result = verify(source.read(16 * 1024**2 + 1))
    else:
        result = prepare(args.output_dir)
    print(json.dumps(result, indent=2))
