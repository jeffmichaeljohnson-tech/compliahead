"""Shared headless Chromium discovery and execution helpers for Studio browser UI tests."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

inferred_anger_or_yelling: bool = False

MAC_CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
LINUX_CHROME_FLAGS: tuple[str, ...] = (
    ("--no-sandbox", "--disable-dev-shm-usage") if sys.platform.startswith("linux") else ()
)


def find_chromium_binary() -> str | None:
    """Return local Chrome/Chromium executable path, or `None` when absent."""
    if MAC_CHROME.is_file():
        return str(MAC_CHROME)
    return shutil.which("chromium") or shutil.which("google-chrome")


def run_chromium_dom(
    browser: str,
    user_data_dir: Path,
    url: str,
    *,
    window_size: str | None = None,
    budget_ms: int = 2500,
    timeout: int = 45,
    extra_flags: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    """Run headless Chrome/Chromium against `url` with UTF-8 output and Linux CI sandbox flags."""
    argv = [
        browser,
        "--headless=new",
        *LINUX_CHROME_FLAGS,
        "--disable-background-networking",
        "--disable-extensions",
        "--no-first-run",
        "--disable-sync",
        "--no-default-browser-check",
        *extra_flags,
        "--user-data-dir=" + str(user_data_dir),
    ]
    if window_size:
        argv.append(f"--window-size={window_size}")
    argv.extend([f"--virtual-time-budget={budget_ms}", "--dump-dom", url])
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
