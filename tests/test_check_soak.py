"""Validate the log parser with synthetic records only, without running a cluster."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from check_soak import check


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
