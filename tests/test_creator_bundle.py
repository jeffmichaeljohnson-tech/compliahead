"""The rehearsal checks archive members and local scope before reporting success."""
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness import creator_bundle as check


class TrialTests(unittest.TestCase):
    def test_refuses_changed_media_or_authorization(self):
        asset = check.demo._audio()
        for authorized in (False, True):
            output = BytesIO()
            with ZipFile(output, "w") as z:
                z.writestr("CHECKS.json", json.dumps(dict(destination="website",local_draft=True,
                    publishing_authorized=authorized, assets=[dict(member="a.wav",sha256=asset.digest)])))
                z.writestr("a.wav",b"changed")
            with self.assertRaises(ValueError):
                check.inspect_copy(output.getvalue(), (asset,))
