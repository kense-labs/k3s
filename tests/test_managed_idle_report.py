"""Replay the archived 128-stream runs and reject misleading summaries."""
import json
from pathlib import Path
import unittest

from report_managed_idle import summarize


class IdleReportTest(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]/"benchmarks/ecs-f29934d"
        self.rows = list(map(json.loads,(root/"6dd0860/managed.jsonl").read_text().splitlines()))
        self.ids = [r["sha256"] for r in self.rows[:3]]

    def report(self):
        return summarize(self.rows, self.ids)

    def test_replay(self):
        latest = self.report()[self.ids[2]]["server"]
        self.assertEqual(latest["medians"]["idle"]["rss_kib"],34244)
        self.assertEqual(latest["fdDeltas"],[0,0,0])

    def test_wrong_order(self):
        self.rows[4],self.rows[5] = self.rows[5],self.rows[4]
        self.assertRaisesRegex(ValueError,"order",self.report)

    def test_non_socket_growth(self):
        counts = self.rows[1]["opened"]["server"]["fd_types"]
        counts["socket"] -= 1
        counts["other"] += 1
        self.assertRaisesRegex(ValueError,"sockets",self.report)

    def test_inconsistent_totals(self):
        self.rows[6]["idle"]["gateway"]["fds"] += 1
        self.assertRaisesRegex(ValueError,"FD sample",self.report)

    def test_growth_visible_despite_flat_median(self):
        process = self.rows[2]["drained"]["server"]
        process["fds"] += 1
        process["fd_types"]["other"] += 1
        latest = self.report()[self.ids[2]]["server"]
        self.assertEqual(latest["fdDeltas"],[1,0,0])
        self.assertEqual(latest["medians"]["drained"]["fds"],71)


if __name__ == "__main__":
    unittest.main()
