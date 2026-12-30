"""Exercise each permission bit even on filesystems that mask setuid and setgid."""
from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_v1_w6_lane5_cleanroom_oracles_and_atlas import _wheel
from readiness import clean_room_v1_probes as probes

inferred_anger_or_yelling: bool = False


class WheelSpecialModes(unittest.TestCase):
    def test_each_special_bit_triggers_a_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wheel = _wheel(root / "sample.whl", {"bootstrap/cli_main.py": 0o100755, "bootstrap/other.py": 0o100644})
            pkgs = root / "unpacked"
            probes.extract_wheel_preserving_modes(wheel, pkgs)
            target = pkgs / "bootstrap/other.py"
            lstat = Path.lstat
            self.assertEqual(probes.bridge_mode_errors(wheel, pkgs), [])
            for bit in (stat.S_ISUID, stat.S_ISGID, stat.S_ISVTX):
                def marked(path: Path, flag: int = bit) -> os.stat_result:
                    actual = lstat(path)
                    if path != target:
                        return actual
                    return os.stat_result((actual.st_mode | flag, *actual[1:]))

                with self.subTest(bit=oct(bit)), mock.patch.object(Path, "lstat", marked):
                    self.assertEqual(probes.bridge_mode_errors(wheel, pkgs), ["WHEEL_SPECIAL_MODE_BITS:bootstrap/other.py"])
