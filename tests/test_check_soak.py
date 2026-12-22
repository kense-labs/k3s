"""Validate the log parser with synthetic records only, without running a cluster."""
import hashlib
import os
import json
from pathlib import Path
import tempfile
import unittest

from check_soak import check, verify_unit_empty


class SoakEvidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root/"k3s").write_bytes(b"fixture")
        self.first = dict(sha256=hashlib.sha256(b"fixture").hexdigest(),replicas=16)
        self.tick = dict(seconds=60,cycles=5)
        self.last = dict(seconds=259201,cycles=17260,remaining=0,integrity="ok",interrupted=False)

    def read(self,*rows):
        (self.root/"log").write_text("".join(json.dumps(row)+"\n" for row in rows))
        return check(self.root)

    def test_states(self):
        self.assertTrue(self.read())
        self.assertTrue(self.read(self.first,self.tick))
        self.assertIsNone(self.read(self.first,self.tick,self.last))

    def test_release_candidate(self):
        candidate = self.root/"candidate"
        self.assertIsNone(self.read(self.first,self.tick,self.last))
        candidate.write_bytes(b"fixture")
        self.assertIsNone(check(self.root,candidate))
        candidate.write_bytes(b"next build")
        with self.assertRaisesRegex(ValueError,"release candidate"):
            check(self.root,candidate)

    def test_resource_gate(self):
        stats = dict(server_rss_kib=1024, server_threads=3, server_fds=8)
        initial, tick = dict(self.first, **stats), dict(self.tick, **stats)
        self.read(initial, tick, self.last)
        self.assertIsNone(check(self.root, resources=True))
        for row in [self.tick, dict(tick, server_threads=True), dict(tick, server_fds=0),
                    dict(tick, server_rss_kib=-1), dict(tick, cycles=0)]:
            self.read(initial, row, self.last)
            with self.assertRaises(ValueError):
                check(self.root, resources=True)

    def test_stability(self):
        stats = dict(server_rss_kib=4096, server_threads=4, server_fds=15)
        initial = dict(self.first, **stats)
        ticks = [dict(seconds=i*60, cycles=i*3, **stats) for i in range(1, 4321)]
        ticks[800]["server_fds"] += 1
        self.read(initial, *ticks, self.last)
        self.assertIsNone(check(self.root, stability=True))
        for truncated in (ticks[2:], ticks[:-2], ticks[:300] + ticks[302:]):
            self.read(initial, *truncated, self.last)
            with self.assertRaisesRegex(ValueError, "sampling gap"):
                check(self.root, stability=True)
        for key in stats:
            leaking = [dict(t, **{key: t[key]+t["seconds"]//86400}) for t in ticks]
            self.read(initial, *leaking, self.last)
            with self.assertRaisesRegex(ValueError, key):
                check(self.root, stability=True)

    def test_unit_survivors(self):
        unit = "k3s-local-soak-case.service"
        membership = f"0::/slice/{unit}\n"
        group = self.root/"slice"/unit
        group.mkdir(parents=True)
        (group/"cgroup.procs").write_text(str(os.getpid()))
        verify_unit_empty(unit, membership, self.root)
        with self.assertRaisesRegex(ValueError, "wrong soak cgroup"):
            verify_unit_empty(unit, "0::/other.service", self.root)
        child = group/"worker"
        child.mkdir()
        (child/"cgroup.procs").write_text(str(os.getpid()+1))
        with self.assertRaisesRegex(ValueError, "unexpected processes"):
            verify_unit_empty(unit, membership, self.root)

    def test_invalid(self):
        for change in (dict(seconds=259199),dict(seconds=float("nan")),dict(cycles=3),
                       dict(cycles=5.5),dict(interrupted=True),dict(remaining=1),
                       dict(remaining=False),dict(integrity="failed")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.read(self.first,self.tick,dict(self.last,**change))
        with self.assertRaises(ValueError):
            self.read(dict(self.first,sha256="different"),self.tick,self.last)
        with self.assertRaises(ValueError):
            self.read(self.first,self.tick,self.last,self.last)
        with self.assertRaises(ValueError):
            self.read(self.first,self.last)


if __name__ == "__main__":
    unittest.main()
