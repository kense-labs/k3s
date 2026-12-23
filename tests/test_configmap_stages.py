"""Reject missing, reordered, duplicated and inconsistent timing evidence."""
import unittest

from inspect_configmap_stages import analyze


class WriteStages(unittest.TestCase):
    def setUp(self):
        self.row = dict(sample_start_mono_ns=40_000_000_000,n=15000,writes=1500,
                        dispatch_and_total_ms=[[0.1,4.0]]*15000,write_p99_ms=4.0)
        self.events = ["ready"]
        for seq in range(-751,1500):
            start=self.row["sample_start_mono_ns"]+(seq*10+9)*4_000_000
            self.events.append("1 "+" ".join(str(start+offset) for offset in
                               (200000,250000,300000,350000,370000,3910000,3920000,3930000)))

    def test_timing(self):
        stats=analyze(self.row,iter(self.events))
        self.assertEqual(stats["largest_stage_when_slow"],{"commit":1500})
        self.assertEqual(stats["stages"]["commit"]["above_limit"],1500)

    def test_nested(self):
        self.row["dispatch_and_total_ms"][9] = [0.1,44.1]
        self.assertEqual(analyze(self.row,iter(self.events))["n"],1500)
        self.events[752] = "2 " + self.events[753].split(" ",1)[1]
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            analyze(self.row,iter(self.events))

    def test_commit_waits(self):
        aux = ["aux " + " ".join(e.split()[:2]) + " 3000000 2900000"
               for e in self.events[1:]]
        def check(samples):
            return analyze(self.row,iter(self.events+samples),commit_waits=True)
        stats = check(aux)["commit_waits"]
        for label in ("sync", "off_cpu"):
            self.assertEqual(stats[label]["slow_commits_majority"],1500)
        for header, valid in ((" 3000000",True),(" 3000001",False),("",False)):
            events = iter(self.events + [line+header for line in aux])
            if valid:
                stats = analyze(self.row,events,header=True)
                self.assertEqual(stats["commit_waits"]["header_sync"]["observed"],1500)
            else:
                with self.assertRaises(ValueError):
                    analyze(self.row,events,header=True)
        calls = ["file " + " ".join(line.split()[1:3])+" 1004 1 0"
                 for line in aux]
        trace = self.events + [line+" 0" for line in aux] + calls
        self.assertEqual(len(analyze(self.row,iter(trace),frames=True)["slow_commit_files"]),1500)
        with self.assertRaises(ValueError):
            analyze(self.row,iter(trace[:-1]),frames=True)
        for bad in (aux[:-1],aux+[aux[-1]],aux[:-1]+[aux[-1]+"0"],
                    aux[:-1]+[aux[-1].replace(" 2900000"," -1")]):
            with self.assertRaises(ValueError):
                check(bad)

    def test_boundary(self):
        with self.assertRaisesRegex(ValueError,"warmup"):
            analyze(dict(self.row,sample_start_mono_ns=self.row["sample_start_mono_ns"]+40000000),
                    iter(self.events))

    def test_reject_corruption(self):
        for events in ([],self.events[:-1],self.events[:-1]+[self.events[-2]],
                       self.events[:-1]+["1 2 3 4 5 6 8 7 9"]):
            with self.assertRaises(ValueError):
                analyze(self.row,iter(events))
        with self.assertRaises(ValueError):
            analyze(dict(self.row,write_p99_ms=2),iter(self.events))


if __name__ == "__main__":
    unittest.main()
