"""Negative controls for the Pod burst diagnostic."""
import json
import unittest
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


if __name__ == "__main__":
    unittest.main()
