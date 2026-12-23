"""Replay real qualified and unqualified rounds, and reject mixed evidence."""
import gzip
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from report_efficiency import report

ROOT = Path(__file__).resolve().parents[1]/"benchmarks/ecs-f29934d"


class Report(unittest.TestCase):
    def test_replay(self):
        for rev,count in (("74916ca",3),("84ce7bc",4)):
            contents = report(ROOT/rev)
            self.assertIn(f"只读 {count}/5、混合 0/5",contents)
            self.assertIn("五轮门禁未通过",contents)

    def test_corruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            for path in (ROOT/"84ce7bc").glob("candidate-*.json"):
                shutil.copy(path,dest)
            file = "read-tail.json.gz"
            for kind in ("hash","missing","bad_window","count","duplicate","unsorted","per_second","steady","nonfinite"):
                with gzip.open(ROOT/"84ce7bc"/file) as fp:
                    data = json.load(fp)
                rows = data["k"]["runs"]
                if kind=="hash":
                    data["k"]["sha256"] = "a"*64
                if kind=="missing":
                    rows.pop()
                if kind=="bad_window":
                    rows[0]["per_second"][0]["second"] += 1
                if kind=="count":
                    rows[0]["per_second"][0]["histogram_us"][0][1] += 1
                if kind=="unsorted":
                    rows[0]["per_second"][0]["histogram_us"].reverse()
                if kind=="per_second":
                    rows[0]["per_second"][0]["p99_ms"] += .002
                if kind=="steady":
                    rows[0]["steady"]["p999_ms"] += .002
                if kind=="nonfinite":
                    data["go"]["runs"][1]["steady"]["max_ms"] = float("nan")
                if kind=="duplicate":
                    rows[-1] = rows[0]
                with gzip.open(dest/file,"wt") as fp:
                    json.dump(data,fp)
                with self.assertRaises(ValueError,msg=kind):
                    report(dest)


if __name__=="__main__":
    unittest.main()
