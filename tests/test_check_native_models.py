"""Regression cases for native/TLC comparisons, using actual run output."""
from pathlib import Path
import unittest

from check_native_models import compare, compare_rotation

EVIDENCE = Path(__file__).resolve().parents[1] / "benchmarks/native-models-20261222"


class ModelCounts(unittest.TestCase):
    def test_rotation(self):
        archive = EVIDENCE.parent / "d2ddbdf-orbstack"
        native = (archive / "native.txt").read_text()
        tlc = (archive / "tlc.txt").read_text()
        self.assertEqual(len(compare_rotation(native, tlc)), 2)
        for bad, external in (
            (native.replace("invariant=4", "invariant=1"), tlc),
            (native.replace("replay=Init", "missing"), tlc),
            (native, tlc.replace("651 distinct", "650 distinct")),
            (native, tlc.replace("0 states left", "1 states left")),
            (native, tlc + tlc),
        ):
            with self.assertRaises(ValueError):
                compare_rotation(bad, external)

    def test_real_runs(self):
        tlc = (EVIDENCE / "tlc.txt").read_text()
        for filename in ("native.txt", "linux.txt"):
            with self.subTest(filename=filename):
                self.assertEqual(len(compare((EVIDENCE / filename).read_text(), tlc)), 8)

    def test_reject_incomplete_or_disagreeing_runs(self):
        native = (EVIDENCE / "native.txt").read_text()
        tlc = (EVIDENCE / "tlc.txt").read_text()
        for name, candidate, external in (
            ("duplicate native", native + native, tlc),
            ("wrong total", native.replace("generated=511", "generated=501"), tlc),
            ("missing mutants", native.replace("PASS Agent", "FAIL Agent"), tlc),
            ("pending", native, tlc.replace("0 left on queue", "1 left on queue")),
            ("failed", native, tlc.replace("VERDICT: PASS", "VERDICT: FAIL")),
            ("deadlock off", native, tlc.replace("deadlock check: on", "deadlock check: off")),
            ("duplicate TLC", native, tlc + tlc),
            ("truncated", native, tlc.split("[AgentJoinAndLeaseFailover — +1 size]")[0]),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                compare(candidate, external)


if __name__ == "__main__":
    unittest.main()
