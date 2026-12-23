"""Negative controls for alternating fresh-process Pod bursts."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from report_runtime_pairs import compare


class RuntimePairs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        src = Path(__file__).resolve().parents[1]/"benchmarks/ecs-f29934d/70345cf/paired"
        self.root = shutil.copytree(src, Path(tmp.name)/"paired")
        self.builds = json.loads((self.root/"builds.json").read_text())

    def replay(self):
        return compare(self.root, self.builds)

    def test_all_trials(self):
        result = self.replay()
        self.assertEqual(len(result["runs"]),10)
        self.assertEqual(result["passed"], "medianPairedDeltaSeconds" in result)
        for key, run in result["runs"].items():
            status = (self.root/("status"+key)).read_text()
            self.assertEqual("ExecMainStatus=0" in status, run["passed"])

    def test_missing_trial(self):
        p = self.root/"timeline"
        p.write_text(p.read_text().replace("finished", ""))
        self.assertRaisesRegex(ValueError, "incomplete", self.replay)

    def test_order(self):
        p = self.root/"timeline"
        p.write_text(p.read_text().replace("78-2", "76-2"))
        self.assertRaisesRegex(ValueError, "order", self.replay)

    def test_wrong_binary(self):
        self.builds["78"][1] = "0"*64
        self.assertRaisesRegex(ValueError, "binary", self.replay)

    def test_repeated_identity(self):
        for prefix in ("out", "status", "err"):
            shutil.copyfile(self.root/(prefix+"76-1"), self.root/(prefix+"76-2"))
        self.assertRaisesRegex(ValueError, "repeated|replayed", self.replay)

    def test_wrong_status(self):
        p = self.root/"status78-1"
        p.write_text(p.read_text().replace("ExecMainStatus=", "invalid="))
        self.assertRaisesRegex(ValueError, "exit", self.replay)


if __name__ == "__main__":
    unittest.main()
