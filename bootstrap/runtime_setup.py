"""Generate local setup instructions. No package downloads or editor preference changes."""
from __future__ import annotations

import os
from pathlib import Path
import sys

from bootstrap.editor_status import HOSTS, MANUAL_MCP_HOSTS
from bootstrap.runtime_status import ROOT, VERSION, installation


def installation_steps():
    """A separate environment keeps existing Python installations unchanged."""
    prefix = Path(sys.prefix)
    # This selects help text only. The installer independently verifies ownership.
    if prefix.name == ".compliahead-runtime" and (
            os.path.lexists(prefix / "creator-kit.json")
            or os.path.lexists(prefix.parent / "setup_compliahead.py")):
        return dict(version=VERSION, creator_kit=True, steps=[
            "Extract the complete trusted kit into a new folder outside your project.",
            "Open Start CompliAhead and choose Try demo.",
            "Choose your project and reconnect your editor from Setup guide.",
        ], upgrade="Keep the previous kit for recovery. Install the new kit separately using the steps above.",
            repair="Close Studio and stop its worker. Open Start CompliAhead in this kit and choose Repair installation. "
                   "Allow space for a backup. If the kit no longer matches, extract a fresh copy separately.",
            remove="Undo editor settings and stop any sign-in worker in Organizer before closing Studio. "
                   "Keep the kit and any recovery copies until you have checked the replacement.")
    wheel = f"compliahead-{VERSION}-py3-none-any.whl"
    windows = os.name == "nt"
    interpreter = r".\.compliahead-runtime\Scripts\python.exe" if windows else "./.compliahead-runtime/bin/python"
    install = f"{interpreter} -I -m pip install --no-index --no-deps"
    return dict(version=VERSION, wheel=wheel, launch=(r".\.compliahead-runtime\Scripts\compliahead.exe" if windows
                else "./.compliahead-runtime/bin/compliahead"), steps=[
        ("py -3" if windows else "python3") + " -I -m venv --copies .compliahead-runtime",
        f"{install} ./{wheel}",
        f"{interpreter} -I -m bootstrap.runtime_setup",
    ], upgrade=f"{install} --upgrade ./{wheel}", repair=f"{install} --force-reinstall ./{wheel}",
        remove=f"{interpreter} -I -m pip uninstall compliahead")


def _path(value):
    path = Path(value)
    text = str(path)
    if not path.is_absolute() or not text.isprintable() or any(s in text for s in ("$","%","{","}")):
        raise ValueError("Use a local path without variable expansion")
    return text


def connection_settings(project, editor):
    """Build one local stdio entry only. The selected project never chooses the server script."""
    if editor not in (*HOSTS, *MANUAL_MCP_HOSTS) or installation() != ("available", VERSION):
        raise ValueError("Check the runtime installation")
    project = Path(project)
    project_path = _path(project)
    if project.is_symlink() or not project.is_dir() or project == project.parent:
        raise ValueError("Choose a project folder")
    executable = _path(sys.executable)
    if not os.path.isfile(executable):
        raise ValueError("Check the Python environment")
    if (ROOT / "compliahead_mcp/compliahead_mcp_server.py").is_file():
        arguments = ["-I", "-m", "compliahead_mcp.compliahead_mcp_server"]
    else:
        arguments = ["-I", _path(ROOT / "mcp/compliahead_mcp_server.py")]
    return dict(command=executable, args=arguments,
                env={"COMPLIAHEAD_ROOT": project_path, "COMPLIAHEAD_BRIDGE_NAME": editor})


def main():
    os.umask(0o077)
    import json
    state, version = installation()
    print(json.dumps({"runtime": state, "version": version, "expected": VERSION}))
    return 0 if state == "available" else 2


if __name__ == "__main__":
    raise SystemExit(main())
