"""Do not let one strong dimension or a missed service target earn a pass."""
import unittest

from bench_efficiency import compare


class EfficiencyTest(unittest.TestCase):
    def setUp(self):
        self.rows = {kind: dict(qps=1000, p99_ms=3.5, requests_per_cpu_s=value,
                                qps_per_mib=value) for kind, value in (("go", 10), ("k", 50))}

    def test_threshold(self):
        self.assertTrue(compare(self.rows, 1000, 3.5)["both_5x"])

    def test_independent_resources(self):
        for key in ("qps_per_mib", "requests_per_cpu_s"):
            self.rows["k"][key] = 49
            self.assertFalse(compare(self.rows, 1000, 3.5)["both_5x"])
            self.rows["k"][key] = 50

    def test_missed_slo(self):
        for kind in self.rows:
            for key, bad in (("qps", 989), ("p99_ms", 3.51)):
                old = self.rows[kind][key]
                self.rows[kind][key] = bad
                self.assertEqual(compare(self.rows, 1000, 3.5), dict(slo_met=False, both_5x=False))
                self.rows[kind][key] = old

    def test_slow_writes_hidden_by_reads(self):
        self.rows["k"].update(writes=100, write_p99_ms=10.0)
        self.assertFalse(compare(self.rows, 1000, 3.5)["slo_met"])

    def test_invalid_measurements(self):
        for bad in (0, -1, float("inf"), float("nan")):
            self.rows["go"]["requests_per_cpu_s"] = bad
            with self.assertRaises(ValueError):
                compare(self.rows, 1000, 3.5)


if __name__ == "__main__":
    unittest.main()
