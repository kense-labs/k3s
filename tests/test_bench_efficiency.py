"""Do not let one strong dimension or a missed service target earn a pass."""
import copy
import json
import unittest

from bench_efficiency import BASE, NAME, audit_counts, go_audit_counts, compare, timeline
from check_efficiency import check, check_series
from inspect_latency import inspect
from inspect_sync import intervals, overlap


class EfficiencyTest(unittest.TestCase):
    def test_audit_counts(self):
        def record(method, path):
            return json.dumps(dict(resource="configmaps", verb=method, requestURI=path,
                                   kind="Event", stage="ResponseComplete", authMethod="mtls")).encode()+b"\n"
        get, post = record("GET",BASE+"/"+NAME), record("POST",BASE)
        self.assertEqual(audit_counts([post,get],1,1),{"GET":1,"POST":1})
        for bad in ([post],[get,get],[post,get,get],[get,post[:-1]],
                    [record("GET",BASE),post],[get,b"{"]):
            with self.assertRaises(ValueError):
                audit_counts(bad,1,1)

    def test_audited_series(self):
        runs = self.pairs()
        for run in runs:
            run["audit_both"] = True
            for row in run["rows"].values():
                row["audit_counts"] = {"GET":15000,"POST":0}
        self.assertTrue(check(runs,0))
        for kind in ("go","k"):
            for bad in (None,{"GET":14999,"POST":1},{"GET":15000,"POST":False}):
                invalid = copy.deepcopy(runs)
                invalid[0]["rows"][kind]["audit_counts"] = bad
                with self.assertRaises(ValueError):
                    check(invalid,0)
        del runs[0]["rows"]["go"]["audit_counts"]
        with self.assertRaises(ValueError):
            check(runs,0)
        runs[0]["audit_both"] = False
        with self.assertRaises(ValueError):
            check(runs,0)

    def test_go_audit_counts(self):
        def record(**fields):
            row = dict(verb="get",stage="ResponseComplete",requestURI=BASE+"/"+NAME,
                       user={"username":"system:admin"},level="Metadata",
                       objectRef={"resource":"configmaps"},responseStatus={"code":200})
            return json.dumps(dict(row,**fields)).encode()+b"\n"
        create = record(verb="create",requestURI=BASE,responseStatus={"code":201})
        self.assertEqual(go_audit_counts([record(),create],1,1),{"GET":1,"POST":1})
        for bad in ([], [record()], [create,create], [record(stage="RequestReceived"),create],
                    [record(user={"username":"other"}),create], [record(level="Request"),create],
                    [record(),create[:-1]]):
            with self.assertRaises(ValueError):
                go_audit_counts(bad,1,1)

    def test_sync_intervals(self):
        entry = " 7 10.010000000: syscalls:sys_enter_fdatasync: fd: 0x3"
        leave = " 7 10.013000000: syscalls:sys_exit_fdatasync: 0x0"
        self.assertEqual(intervals([entry, leave]), [(10010000000, 10013000000)])
        for events in ([], [entry], [leave], [entry, entry], [entry, leave[:-1]+"1"],
                       [entry, leave.replace("fdatasync", "fsync")], [entry, "lost events"]):
            with self.assertRaises(ValueError):
                intervals(events)

    def test_concurrent_sync_counted_once(self):
        # A late first dispatch cannot advance the cursor past the next request.
        points = [[9, 10], [0, 8]]
        spans = [(1000000, 4000000), (2000000, 5000000)]
        result = overlap(points, 0, 1000, 2, 3.5, spans)
        self.assertEqual(result["read"]["slow_overlapping"], 0)
        self.assertEqual(result["write"]["slow_overlapping"], 1)
        self.assertEqual(result["write"]["slow_majority"], 0)

    def test_trace_replay(self):
        row = dict(dispatch_and_total_ms=[[4, 5], [1, 8]], n=2, writes=1,
                   p99_ms=8, p999_ms=8, max_ms=8, write_p99_ms=8)
        run = dict(rate=2, seconds=1, write_every=2, p99_limit_ms=3.5,
                   rows={"k": row, "go": copy.deepcopy(row)})
        out = inspect(run)
        self.assertEqual(out["k"]["read"]["late_before_dispatch"], 1)
        self.assertEqual(out["k"]["read"]["slow_after_dispatch"], 0)
        self.assertEqual(out["go"]["write"]["slow_after_dispatch"], 1)
        row["write_p99_ms"] = 2
        with self.assertRaises(ValueError):
            inspect(run)

    def test_trace_order_and_accounting(self):
        self.assertEqual(timeline([(1, 7, 8), (0, 0, 40)], 2), [[0, 40], [7, 8]])
        for points in ([], [(0, 0, 1)], [(0, 0, 1), (0, 0, 2)],
                       [(0, 3, 2), (1, 0, 1)], [(0, 0, float("nan")), (1, 0, 2)]):
            with self.assertRaises(ValueError):
                timeline(points, 2)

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

    def test_missed_slo_still_validates_other_server(self):
        self.rows["k"]["p99_ms"] = 4
        self.rows["go"]["p99_ms"] = float("nan")
        with self.assertRaises(ValueError):
            compare(self.rows, 1000, 3.5)

    def pairs(self):
        runs = []
        for i in range(5):
            rows = {}
            for kind in (("go", "k") if i % 2 == 0 else ("k", "go")):
                scale = 6 if kind == "go" else 1
                rows[kind] = dict(cpu_s=scale * (1 + i / 10), seconds=60, pss_mib=scale * 10,
                                  requests_per_cpu_s=15000 / (scale * (1 + i / 10)),
                                  qps_per_mib=250 / (10 * scale), qps=250, n=15000,
                                  writes=0, write_p99_ms=0, p99_ms=2, p999_ms=5, max_ms=9,
                                  peak_pss_mib=scale * 11, sha256=str(scale) * 64)
            runs.append(dict(arch="x86_64", kernel="test", cpus=8, rate=250, clients=8,
                             write_every=0, seconds=60, warmup=30, p99_limit_ms=3.5,
                             rows=rows, **compare(rows, 250, 3.5)))
        return runs

    def test_series(self):
        read = self.pairs()
        mixed = copy.deepcopy(read)
        for run in mixed:
            run["write_every"] = 10
            for row in run["rows"].values():
                row.update(writes=1500, write_p99_ms=3)
        self.assertEqual(check_series(read, mixed), (True, True))
        for run in mixed:
            run["rows"]["k"]["sha256"] = "a" * 64
        with self.assertRaisesRegex(ValueError, "same environment"):
            check_series(read, mixed)

    def test_invalid_peaks(self):
        for key, bad in (("peak_pss_mib", 9), ("p999_ms", 1), ("max_ms", 4), ("write_p99_ms", 1)):
            runs = self.pairs()
            runs[0]["rows"]["k"][key] = bad
            with self.assertRaises(ValueError):
                check(runs, 0)

    def test_reject_instrumented_series(self):
        runs = self.pairs()
        runs[1]["rows"]["k"]["dispatch_and_total_ms"] = []
        with self.assertRaisesRegex(ValueError, "diagnostic"):
            check(runs, 0)

    def test_five_pairs(self):
        runs = self.pairs()
        self.assertTrue(check(runs, 0))
        for invalid in (runs[:4], runs[:4] + runs[:1]):
            with self.assertRaises(ValueError):
                check(invalid, 0)
        runs[-1]["rows"]["go"]["p99_ms"] = 4
        runs[-1].pop("ratios")
        runs[-1].update(compare(runs[-1]["rows"], 250, 3.5))
        self.assertFalse(check(runs, 0))
        runs[-1]["rows"]["go"]["cpu_s"] *= 2
        with self.assertRaises(ValueError):
            check(runs, 0)


if __name__ == "__main__":
    unittest.main()
