"""The staged review checks the actual executor format without applying any plan."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import creator_signing_stages as stages
from scripts.creator_signing_plan import APP, MAC_APP, MAC_BIN, PYTHON, INDEX, PREFIX
from readiness.bundled_runtime import LIBRARY, inventory


def tree_digest(data):
    hashes = {k: sha256(v).hexdigest() for k, v in data.items()}
    return sha256(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class SigningSchedule(unittest.TestCase):
    def test_executor_counts_verification_and_defers_rebuilt_app(self):
        for n in (0, 1, 31, 32, 33, 64, 70, 128):
            targets = [f"part{i}.so" for i in range(n)]
            batches = stages.schedule(targets)
            self.assertEqual([p for b in batches for p in b["targets"]], targets + [APP])
            self.assertEqual(batches[-1]["targets"], [APP])
            self.assertEqual([b["previous_batch"] for b in batches], [None, *range(1, len(batches))])
            self.assertTrue(all(b["separate_confirmation_required"] for b in batches))
            self.assertTrue(all(0 < b["executor_steps"] <= stages.executor.MAX_STEPS for b in batches))
            self.assertEqual(batches[-1]["input_source"],
                             "rebuilt_launcher_and_signed_runtime" if n else "original_kit")
            if n == 70:
                self.assertEqual([b["executor_steps"] for b in batches], [64, 64, 12, 2])

    def test_ambiguous_targets_refused(self):
        for names in (["x", "x"], [APP]):
            with self.assertRaises(ValueError):
                stages.schedule(names)


@unittest.skipUnless(os.name == "posix", "Executor requires absolute POSIX paths")
class BatchReview(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.folder / "release-dist"
        self.root.mkdir(mode=0o700)
        self.enterContext(patch.object(stages.executor, "ARTIFACT_PARENT", self.root))
        self.plan = self.folder / "plan.json"
        self.identity = "b" * 40
        self.setup = b"installer"
        self.runtime = {k: b"sample" for k in (
            "licenses/LICENSE.cpython.txt", LIBRARY, "lib/python3.14/os.py", "bin/python3.14",
            "lib/python3.14/venv/__init__.py", "lib/python3.14/ensurepip/__init__.py", "pip.whl")}
        self.targets = [PREFIX + f"lib/python3.14/lib-dynload/{i:02}.so" for i in range(32)] + [PYTHON]
        self.runtime.update({k.removeprefix(PREFIX): b"extension" for k in self.targets[:-1]})
        self.original = {PREFIX + k: v for k, v in self.runtime.items()}
        self.original.update({INDEX: inventory(self.runtime), "setup_compliahead.py": self.setup,
                              MAC_APP + "Info.plist": b"plist", MAC_BIN: self.launcher(self.runtime)})

    def launcher(self, runtime):
        return (sha256(self.setup).hexdigest() + sha256(inventory(runtime)).hexdigest()).encode()

    def prepare(self, files, targets):
        for name, data in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        steps = []
        for name in targets:
            path = str(self.root / name)
            inputs = ([str(self.root / k) for k in sorted(files) if k.startswith(MAC_APP)]
                      if name == APP else [path])
            for args in (["--force", "--timestamp", "--options", "runtime", "--sign", self.identity],
                         ["--verify", "--strict"]):
                steps.append(dict(argv=["/usr/bin/codesign", *args, path], inputs=inputs))
        self.plan.write_text(json.dumps(dict(artifact_root=str(self.root), steps=steps)))

    def check(self, number, files):
        with patch("subprocess.run", side_effect=AssertionError("No process may run")):
            return stages.check_batch(self.original, self.targets, 100000, number=number,
                                      plan_path=self.plan, identity=self.identity, input_sha256=tree_digest(files))

    def test_first_batch_and_changed_proposal(self):
        self.prepare(self.original, self.targets[:-1])
        report = self.check(1, self.original)
        self.assertEqual(report["validated_steps"], 64)
        self.assertEqual(report["steps_executed"], 0)
        self.assertEqual(report["plan_sha256"], sha256(self.plan.read_bytes()).hexdigest())
        self.plan.write_text(self.plan.read_text().replace(self.identity, "e" * 40))
        with self.assertRaisesRegex(ValueError, "differs"):
            self.check(1, self.original)
        self.prepare(self.original, self.targets)
        with self.assertRaisesRegex(ValueError, "TOO_MANY_STEPS"):
            self.check(1, self.original)

    def test_previous_outputs_required_and_pinned(self):
        self.prepare(self.original, [PYTHON])
        with self.assertRaisesRegex(ValueError, "unexpectedly"):
            self.check(2, self.original)
        previous = self.original | {t: b"reviewed" for t in self.targets[:-1]}
        self.prepare(previous, [PYTHON])
        with self.assertRaisesRegex(ValueError, "Stale"):
            self.check(2, self.original)
        self.assertEqual(self.check(2, previous)["validated_steps"], 2)
        for key in (PYTHON, "setup_compliahead.py"):
            changed = previous | {key: b"changed"}
            self.prepare(changed, [PYTHON])
            with self.assertRaisesRegex(ValueError, "unexpectedly"):
                self.check(2, changed)
        self.prepare(previous, [PYTHON])
        (self.root / "extra").write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "Unexpected staged"):
            self.check(2, previous)

    def test_launcher_requires_refreshed_index_and_new_binding(self):
        files = self.original | {t: b"reviewed" for t in self.targets}
        runtime = {k.removeprefix(PREFIX): v for k, v in files.items() if k.startswith(PREFIX)}
        files[INDEX] = inventory(runtime)
        self.prepare(files, [APP])
        with self.assertRaisesRegex(ValueError, "rebuild"):
            self.check(3, files)
        files[MAC_BIN] = self.launcher(runtime)
        self.prepare(files, [APP])
        self.assertEqual(self.check(3, files)["validated_steps"], 2)
        self.prepare(files, [PYTHON])
        with self.assertRaisesRegex(ValueError, "differs"):
            self.check(3, files)
