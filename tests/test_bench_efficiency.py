"""Do not let one strong dimension or a missed service target earn a pass."""
import unittest

from bench_efficiency import compare
from check_efficiency import check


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

    def test_five_pairs(self):
        runs = []
        for i in range(5):
            rows = {}
            for kind in (("go", "k") if i % 2 == 0 else ("k", "go")):
                scale = 6 if kind == "go" else 1
                rows[kind] = dict(cpu_s=scale * (1 + i / 10), seconds=60, pss_mib=scale * 10,
                                  requests_per_cpu_s=15000 / (scale * (1 + i / 10)),
                                  qps_per_mib=250 / (10 * scale), qps=250, n=15000,
                                  writes=0, p99_ms=2, sha256=str(scale) * 64)
            runs.append(dict(arch="x86_64", kernel="test", cpus=8, rate=250, clients=8,
                             write_every=0, seconds=60, warmup=30, p99_limit_ms=3.5,
                             rows=rows, **compare(rows, 250, 3.5)))
        self.assertTrue(check(runs, 0))
        for invalid in (runs[:4], runs[:4] + runs[:1]):
            with self.assertRaises(ValueError):
                check(invalid, 0)
        runs[-1]["rows"]["go"]["p99_ms"] = 4
        runs[-1].update(compare(runs[-1]["rows"], 250, 3.5))
        self.assertFalse(check(runs, 0))
        runs[-1]["rows"]["go"]["cpu_s"] *= 2
        with self.assertRaises(ValueError):
            check(runs, 0)


if __name__ == "__main__":
    unittest.main()
