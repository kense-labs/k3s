import unittest
from write_phases import summarize, unique_assignment


class PhaseTest(unittest.TestCase):
    def setUp(self):
        self.params = dict(rate=2, seconds=1, write_every=2)
        self.row = dict(n=2,writes=1,sample_start_mono_ns=1000000000,
                        dispatch_and_total_ms=[[0,1],[.1,5]],sha256="a"*64,write_p99_ms=5)
        self.spans = ["4 command 1500200000 1504800000",
                      "4 begin 1500300000 1503200000",
                      "4 revision 1503300000 1503400000",
                      "4 publish 1503500000 1504700000",
                      "4 commit 1503600000 1504600000"]

    def test_only_forced_bijections(self):
        self.assertEqual(unique_assignment([[1,2],[0,1],[0]],3),{0:2,1:1,2:0})
        for choices in ([[0,1],[1,0]], [[0],[0]], [[0],[]], [[0],[2]], [[0]]):
            with self.assertRaises(ValueError):
                unique_assignment(choices,2)

    def test_unordered(self):
        report = summarize(self.row,self.spans[::-1],self.params)
        self.assertEqual(report["slowMajority"]["begin"],1)
        self.assertEqual(report["p99Ms"]["commit"],1)
        self.assertEqual(report["slowMajority"]["commit"],0)
        parts = report["p99Ms"]
        self.assertAlmostEqual(sum(x for k,x in parts.items() if k not in ("command","total")),5)

    def test_router_phases(self):
        front = ["4 routing 1500110000 1500120000",
                 "4 access 1500120000 1500130000",
                 "4 quota 1500140000 1500150000",
                 "4 admission 1500160000 1500170000"]
        parts = summarize(self.row,self.spans+front,self.params,front=True)["p99Ms"]
        self.assertAlmostEqual(sum(parts[k] for k in (
            "toRouter","routing","access","toQuota","quota","toAdmission",
            "admission","toCommand")),parts["before"])
        detail = ["4 identity 1500120100 1500121000",
                  "4 namespace 1500122000 1500123000",
                  "4 audit 1500124000 1500125000"]
        def checked(events):
            return summarize(self.row,self.spans+front+events,self.params,
                             front=True,access_detail=True)["p99Ms"]
        sub = checked(detail[::-1])
        self.assertAlmostEqual(sum(sub[k] for k in (
            "identity","namespace","audit","accessOther")),parts["access"])
        for bad in ([],detail[1:],detail*2,
                    ["4 identity 1500119900 1500121000"]+detail[1:],
                    detail[:-1]+["4 audit 1500124000 1500130001"],
                    detail[:-1]+["4 audit 1500122500 1500125000"]):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                checked(bad)
        for bad in ([],front[1:],front*2,
                    ["4 routing 1500090000 1500120000"]+front[1:],
                    ["4 routing 1500110000 1500115000"]+front[1:],
                    front[:-1]+["4 admission 1500130000 1500170000"],
                    front[:-1]+["8 admission 1500160000 1500170000"]):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                summarize(self.row,self.spans+bad,self.params,front=True)

    def test_rejects_bad_spans(self):
        for spans in [[],self.spans[1:],self.spans[:-1],self.spans*2,
                      self.spans+["garbage"],self.spans[:-1]+["4 commit 1503400000 1503800000"],
                      self.spans[:-1]+["5 commit 1503600000 1504600000"],
                      ["4 command 1500000000 1504800000"]+self.spans[1:]]:
            with self.subTest(spans=spans),self.assertRaises(ValueError):
                summarize(self.row,spans,self.params)

    def test_rejects_wrong_latency(self):
        self.row["write_p99_ms"]=4
        with self.assertRaises(ValueError):
            summarize(self.row,self.spans,self.params)


if __name__=="__main__":
    unittest.main()
