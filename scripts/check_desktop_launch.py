"""Launch the staged Studio backend on loopback. Does not install or launch a GUI."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from scripts.stage_tauri_runtime import verify_staged_runtime


def check_metadata(ready: dict, response: dict) -> None:
    if not isinstance(ready, dict) or not isinstance(response, dict):
        raise RuntimeError("Studio launch response must be a JSON object")
    nonce = ready.get("launch_nonce")
    if (ready.get("status") != "LISTENING" or not isinstance(nonce, str) or not nonce.strip()
            or response.get("launch_nonce") != nonce or response.get("rp_id") != "localhost"
            or not isinstance(response.get("csrf_token"), str) or not response["csrf_token"].strip()):
        raise RuntimeError("Studio launch response did not match this process")


def check_fresh_project(project: Path, status: dict) -> None:
    """A healthy Studio on a different workspace cannot confirm a desktop launch."""
    host = status.get("host") if isinstance(status, dict) else None
    if (not isinstance(host, dict) or host.get("workspace_root") != str(project)
            or status.get("project_name") != project.name):
        raise RuntimeError("Studio opened a different project")
    worker = status.get("worker")
    if (status.get("can_start_scan") is not True or not isinstance(worker, dict)
            or worker.get("worker_running") is not False):
        raise RuntimeError("Fresh Studio project is not waiting for manual setup")


def _read_json(port: int, route: str) -> dict:
    conn = HTTPConnection("127.0.0.1", port, timeout=8)
    try:
        conn.request("GET", route, headers={"Host": f"localhost:{port}"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"Studio returned HTTP {response.status}")
        body = response.read(65537)
        if len(body) > 65536:
            raise RuntimeError("Unexpected Studio response size")
        return json.loads(body)
    finally:
        conn.close()


def probe(port: int, ready: dict, project: Path) -> None:
    check_metadata(ready, _read_json(port, "/api/bootstrap-meta"))
    check_fresh_project(project, _read_json(port, "/api/autopilot/status"))


def launch(runtime: Path, project: Path) -> None:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "TEMP", "TMP", "TMPDIR", "LANG") if k in os.environ}
    env.update(COMPLIAHEAD_ROOT=str(project), HOME=str(project.parent), USERPROFILE=str(project.parent),
               LOCALAPPDATA=str(project.parent), PYTHONDONTWRITEBYTECODE="1", COMPLIAHEAD_DISABLE_OS_REGISTER="1")
    cmd = [sys.executable, "-I", "-B", "-u", str(runtime / "bootstrap/cli_main.py"),
           "studio", "--host", "127.0.0.1", "--port", str(port)]
    with tempfile.TemporaryFile() as err_file, ThreadPoolExecutor(max_workers=1) as pool, subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err_file, cwd=project, env=env
    ) as child:
        primary_error: BaseException | None = None
        try:
            line = pool.submit(child.stdout.readline, 16385).result(timeout=25)
            if not line or len(line) > 16384:
                err_file.seek(0)
                err_tail = err_file.read(2048).decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"Studio did not report startup{(': ' + err_tail) if err_tail else ''}")
            probe(port, json.loads(line), project)
            if child.poll() is not None:
                raise RuntimeError("Studio exited before verification")
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            if child.stdin:
                child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
                if primary_error is None:
                    raise RuntimeError("Studio did not stop when its parent pipe closed") from None
    if child.returncode:
        raise RuntimeError(f"Studio exited with code {child.returncode}")


def verify(runtime: Path) -> None:
    if runtime.is_symlink() or runtime.name != "compliahead_runtime":
        raise ValueError("Expected a staged CompliAhead runtime")
    runtime = runtime.resolve(strict=True)
    before = verify_staged_runtime(runtime)
    if not before["ok"]:
        raise ValueError("Staged runtime is incomplete")
    with tempfile.TemporaryDirectory(prefix="ca-launch-") as temp:
        project = Path(temp).resolve() / "workspace"
        project.mkdir(mode=0o700)
        launch(runtime, project)
    if verify_staged_runtime(runtime) != before:
        raise RuntimeError("Staged files changed during launch")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path)
    verify(parser.parse_args().runtime)
    print("Staged Studio startup, project selection, idle worker, shutdown and file checks passed.")
