"""Shared non-`test_*.py` helpers for `ISO-42001/tests/` (brand version & portable symlink creation)."""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

inferred_anger_or_yelling: bool = False
REPO_ROOT = Path(__file__).resolve().parents[1]


def brand_version(root: Path = REPO_ROOT) -> str:
    """Read the canonical product version from `governance/brand_tokens.json`."""
    return str(json.loads((root / "governance" / "brand_tokens.json").read_text(encoding="utf-8"))["version"])


def symlink_or_skip(testcase: unittest.TestCase, link_path: Path, target: Path) -> None:
    """Create a symlink, skipping cleanly on Windows hosts lacking `SeCreateSymbolicLinkPrivilege`."""
    try:
        link_path.symlink_to(target)
    except (OSError, NotImplementedError) as exc:
        if os.name == "nt":
            testcase.skipTest(f"symlink privilege unavailable on Windows: {exc}")
        raise
