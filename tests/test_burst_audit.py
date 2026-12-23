"""Negative controls for the Pod burst diagnostic."""
import json
import unittest
import tempfile
import shutil
from report_paired_bursts import campaign
from pathlib import Path
from report_pod_burst import summarize
from report_pod_sync import covered, report
from burst_audit import correlate, timestamp_ns


class BurstAuditTest(unittest.TestCase):
    def setUp(self):
        self.inv = {"ListPodSandboxOwners":[("s","u")], "runtimeIds":[("u","krun://c")]}
        self.rows = [{"uid":"u"}]
        self.ts = "2026-12-23T12:00:00."
        self.start = (10, timestamp_ns(self.ts+"000000000Z"))
        self.events = [json.dumps(dict(schema="krun.audit.v1", event=event,
                                      resource_id=rid, ts=self.ts+f"{i:09}Z"))
                       for i,(event,rid) in enumerate([("RunPodSandbox","s"), ("CreateContainer","c"),
                                                       ("StartContainer","c")],1)]

    def run_case(self, drift=0):
        return correlate(self.events,self.inv,self.rows,self.start,(20,self.start[1]+10+drift))

    def test_reordered_lines_and_previous_round(self):
        self.events.reverse()
        self.events.append(self.events[0].replace('"c"', '"prior"'))
        self.assertEqual(self.run_case(),0)
        self.assertEqual(self.rows,[dict(uid="u",sandbox_ns=1,create_ns=2,launch_ns=3)])

    def test_incomplete(self):
        self.events.pop()
        self.assertRaisesRegex(ValueError,"incomplete",self.run_case)

    def test_duplicate(self):
        self.events.append(self.events[1])
        self.assertRaisesRegex(ValueError,"duplicate",self.run_case)

    def test_clock(self):
        self.assertRaisesRegex(ValueError,"clock",self.run_case,2_000_001)
        self.events[0] = self.events[0].replace("001Z","004Z")
        self.assertRaisesRegex(ValueError,"chronology",self.run_case)

    def test_mismatched_identity(self):
        self.inv["runtimeIds"] = [("wrong","krun://c")]
        self.assertRaisesRegex(ValueError,"owners",self.run_case)


class BurstReportTest(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1]/"benchmarks/ecs-f29934d/db1e880/burst/pods-4.jsonl"
        self.raw = [json.loads(line) for line in path.read_text().splitlines()]
        self.digest = self.raw[1]["sha256"]

    def replay(self):
        return list(summarize(map(json.dumps,self.raw),4,2,self.digest))

    def test_reproduce_failed_first_drain(self):
        first, second = self.replay()
        self.assertEqual(first["fd_delta"],dict(server=6,gateway=0))
        self.assertEqual(second["fd_delta"],dict(server=0,gateway=0))
        self.assertEqual(first["overlapping_neighbors"],0)

    def test_early_http_margin_and_drift(self):
        for row in self.raw[1]["samples"]:
            row.update(sandbox_ns=1, create_ns=2, launch_ns=round(row["reply_s"]*1e9)+3_000_000)
        self.assertEqual(self.replay()[0]["reply_before_audit_over_3ms"], 0)
        self.raw[1]["samples"][0]["launch_ns"] += 1
        first = self.replay()[0]
        self.assertEqual(first["reply_before_audit_over_3ms"], 1)
        self.assertEqual(first["max_reply_lead_ns"], 3_000_001)
        self.raw[1]["clock_drift_ns"] = -2_000_001
        self.assertRaisesRegex(ValueError, "clock", self.replay)

    def test_invalid_evidence(self):
        for key, value in [("sha256","0"*64),("ready_s",0),("pss_mib_per_pod",0)]:
            with self.subTest(key=key):
                row = self.raw[3]
                prior, row[key] = row[key], value
                self.assertRaises(ValueError,self.replay)
                row[key] = prior
        self.raw[3]["after"]["server"]["fds"] -= 1
        self.assertRaisesRegex(ValueError,"FD count",self.replay)

    def test_reused_identity(self):
        self.raw[3]["samples"][0]["uid"] = self.raw[1]["samples"][0]["uid"]
        self.assertRaisesRegex(ValueError,"UID",self.replay)

    def test_missing_drain(self):
        self.raw.pop()
        self.assertRaisesRegex(ValueError,"incomplete",self.replay)


class SyncTraceTest(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1]/"benchmarks/ecs-f29934d/7679e54/sync"
        self.out = (path/"profilee.out").read_text().splitlines()
        self.trace = (path/"profilee.trace").read_text().splitlines()
        self.expected = json.loads((path/"summary.json").read_text())

    def replay(self):
        return report(self.out, self.trace, 16, self.expected["sha256"])

    def test_overlap_and_replay(self):
        self.assertEqual(covered([(5,9), (1,7), (2,3), (10,12)]), 10)
        self.assertEqual(self.replay(), self.expected)

    def test_missing_start(self):
        self.trace.pop(0)
        self.assertRaisesRegex(ValueError, "trace start", self.replay)

    def test_failed_sync(self):
        self.trace[1] = self.trace[1].rsplit(" ", 1)[0]+" -5"
        self.assertRaisesRegex(ValueError, "sync event", self.replay)

    def test_partial_window(self):
        self.trace = self.trace[:3]
        self.assertRaisesRegex(ValueError, "incomplete", self.replay)


class PairedReportTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        src = Path(__file__).resolve().parents[1]/"benchmarks/ecs-f29934d/7d9d0b6/paired"
        self.folder = shutil.copytree(src, Path(tmp.name)/"paired")
        self.builds = {
            "68": "3d79488b2428ea2bf7cb42431bef736b6b56c817a33b57736d3761eb0eb716c5",
            "72": "d2c613cf6d77808ad97b3f8b835fda8968bae4dd2885a9430d006515de4a3110",
        }

    def replay(self):
        return campaign(self.folder, self.builds)

    def test_alternating(self):
        result = self.replay()
        self.assertEqual(len(result["paired_mean_delta_s"]), 5)
        self.assertEqual(len(result["runs"]), 10)

    def test_order(self):
        timeline = self.folder/"timeline"
        timeline.write_text(timeline.read_text().replace("72-2", "68-2"))
        self.assertRaisesRegex(ValueError, "reordered pair", self.replay)

    def test_ignored_failure(self):
        shutil.copyfile(self.folder/"status-72-1", self.folder/"status-68-1")
        self.assertRaisesRegex(ValueError, "unexplained failure", self.replay)

    def test_swapped_binary(self):
        self.builds["68"] = "0" * 64
        self.assertRaisesRegex(ValueError, "wrong build", self.replay)

    def test_replayed_pair(self):
        shutil.copyfile(self.folder/"out-72-1", self.folder/"out-72-2")
        self.assertRaisesRegex(ValueError, "duplicate Pod", self.replay)


if __name__ == "__main__":
    unittest.main()
