from io import StringIO
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from trace_rotation import instrument, prefer_last_leader
from rotation_summary import summarize


class TestRotation(unittest.TestCase):
    def test_local_tail_tracks_same_cycles_and_ties(self):
        rows = [dict(cycle=i, offset_s=10*i, delete_s=1, wait_pod_absent_s=1,
                     launch_s=1, verify_s=1, through_verify_s=4) for i in range(1, 102)]
        rows[-3].update(delete_s=5, through_verify_s=8)
        rows[-2].update(verify_s=5, through_verify_s=8)
        rows[-1].update(verify_s=8, through_verify_s=11)
        result = summarize(rows, local=True)
        self.assertEqual(result["scope"], "local")
        self.assertNotIn("slowest_call_per_cycle", result)
        tail = result["at_or_above_p99"]
        self.assertEqual(tail["cycles"], 3)
        self.assertEqual(tail["mean_s"]["through_verify_s"], 9)
        self.assertAlmostEqual(tail["mean_s"]["verify_s"], 14 / 3, places=5)
        with self.assertRaises(ValueError):
            summarize(rows[1:], local=True)

    def test_discovery_rechecks_role_and_fails_over(self):
        calls = []
        leader = 3

        def request(server, path):
            self.assertEqual(path, '/_k3s/raft/status')
            calls.append(server)
            if server == 3 and leader != 3:
                raise TimeoutError
            return {'role': 'leader' if server == leader else 'follower'}

        driver = SimpleNamespace(SERVERS=(1, 2, 3), request=request)
        prefer_last_leader(driver)
        self.assertEqual(driver.leader_server(), 3)
        self.assertEqual(driver.leader_server(), 3)
        leader = 2
        self.assertEqual(driver.leader_server(), 2)
        self.assertEqual(calls, [1, 2, 3, 3, 3, 1, 2])
        self.assertEqual(driver.SERVERS, (1, 2, 3))
        leader = None
        with self.assertRaises(RuntimeError):
            driver.leader_server()

    def test_reconcile_is_nested_and_missing_evidence_is_unknown(self):
        base = dict(delete_s=1, wait_pod_absent_s=1, launch_s=1, verify_s=3,
                    through_verify_s=6, slow_path="/pods")
        row = dict(base, slow_calls=[[3, "POST", "/k3s/reconcile", 1.3],
                                    [4.4, "POST", "/k3s/reconcile", .5],
                                    [5, "GET", "/pods", .7]])
        other = dict(base, through_verify_s=7, wait_pod_absent_s=2, slow_calls=[])
        report = summarize([row, other])
        self.assertEqual(report["slow_reconcile"], dict(cycles=1, total_s=1.8,
                         max_per_cycle_s=1.8, in_slowest_cycle_s=0))
        self.assertEqual(report["through_verify_s"]["max"], 7)
        self.assertNotIn("slow_reconcile", summarize([row, base]))
        row["slow_calls"][0][-1] = float("nan")
        with self.assertRaises(ValueError):
            summarize([row])

    def test_reconcile_phases_preserve_missing_and_reject_invalid_samples(self):
        sample = dict(admission=500_000_000, write_slot=10, dispatch=80, post_dispatch=15)
        replies = iter([{"raft_timing_ns": sample}, {}])
        driver = SimpleNamespace(request=lambda *args: next(replies), delete=lambda *args: None,
                                 launch=lambda *args: None, verify=lambda: None,
                                 wait_pod_absent=lambda: None)
        trace = StringIO()
        instrument(driver, trace)
        with patch("trace_rotation.time.monotonic", side_effect=range(20)):
            driver.delete(None, "victim")
            driver.wait_pod_absent()
            driver.launch(None, "replacement", "cp")
            for _ in range(2):
                driver.request(None, "/k3s/reconcile", "POST")
            driver.verify()
        row = json.loads(trace.getvalue())
        self.assertEqual(row["slow_reconcile_ns"], [sample, None])
        self.assertEqual(summarize([row])["slow_reconcile_timing"],
                         dict(measured=1, missing=1, total_ns=sample))
        for bad in ([], [True, None], [{}, None], [dict(sample, dispatch=-1), None],
                    [dict(sample, admission=True), None], [dict(sample, admission=10**10), None]):
            with self.assertRaises(ValueError):
                summarize([dict(row, slow_reconcile_ns=bad)])
        del row["slow_reconcile_ns"]
        self.assertIsNone(summarize([row])["slow_reconcile_timing"]["total_ns"])

    def test_only_completed_rotations(self):
        def noop(*args):
            return True

        driver = SimpleNamespace(request=noop, delete=noop, launch=noop,
                                 wait_pod_absent=noop, verify=noop)
        trace = StringIO()
        instrument(driver, trace)
        driver.launch(None, 'initial', 'cp')
        driver.verify()
        driver.delete(None, 'initial')
        driver.wait_pod_absent('initial')
        driver.launch(None, 'replacement', 'cp')
        driver.request(None, '/pods')
        driver.verify()
        driver.delete(None, 'replacement')
        report = summarize([json.loads(line) for line in trace.getvalue().splitlines()])
        self.assertEqual(report['cycles'], 1)
        self.assertEqual(report['slowest']['requests'], {'/pods': 1})
        self.assertEqual(report['slowest']['victim'], 'initial')


if __name__ == '__main__':
    unittest.main()
