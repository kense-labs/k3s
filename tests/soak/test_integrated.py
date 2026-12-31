"""Small synthetic fixtures for the decision logic, never release evidence."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import integrated as gate


def write(path, *rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


class Snapshot(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.primary = self.root / "node1"
        self.digest = "a" * 64
        self.runtime = hashlib.sha256(bytes.fromhex(self.digest * 3)).hexdigest()
        for i in range(1, 5):
            node = self.root / f"node{i}"
            node.mkdir()
            role = f"cp{i}" if i < 4 else "worker"
            unit = f"k3s-rolefix-{role}.service"
            (node / "manifest").write_text(
                f"date\n{unit}\nMainPID=42\nNRestarts=0\n" +
                "".join(f"{self.digest}  /path/{key}\n" for key in gate.ARTIFACTS))
            write(node / "resources.jsonl", dict(time=105, unit=unit, pid=42,
                  sha256=self.digest, server_rss_kib=100, server_fds=3, server_threads=1,
                  commit_index=16, applied=16, commit_hash="c"*64, db_bytes=4096))
            write(node / "cri.jsonl", dict(time=105, code=0, ready=True, elapsed_ms=1))
            if i < 4:
                write(node / "lease.jsonl", dict(time_ms=105000, expires_ms=115000,
                      remaining_ms=10000, ready=1))
            for path in node.glob("*.jsonl"):
                path.with_suffix(".err").touch()
        self.initial = dict(sha256=self.digest, replicas=16, node_counts=gate.COUNTS,
                            ready_nodes=4, raft_members=3,
                            topology=dict(control_planes=gate.CP, worker=gate.NODES[-1]))
        self.progress = dict(node_counts=gate.COUNTS, ready_nodes=4, raft_members=3,
                             pod_count=16, cycles=1, seconds=10, worst_s=10)
        self.final = dict(cycles=1, seconds=25, integrity="ok", interrupted=False,
                          remaining=0, raft_members=3, worst_s=10)
        (self.primary / "errors").touch()
        (self.primary / "samples.err").touch()
        write(self.primary / "log", self.initial, self.progress, self.final)
        write(self.primary / "samples.jsonl", dict(time=105, abnormal=False,
              members=gate.CP, ready=gate.NODES))
        write(self.primary / "rotations.jsonl", dict(start=100, end=110, victim="mn-00000000",
              pod="mn-00000031", node=gate.CP[0], errors={}, through_verify_s=10, delete_s=2,
              wait_pod_absent_s=2, launch_s=3, verify_s=3, slow_path="/api"))

    def audit(self):
        with patch.object(gate, "DURATION", 10):
            return gate.audit(self.root, self.digest, self.runtime)["status"]

    def test_complete_and_incomplete(self):
        self.assertEqual(self.audit(), "PASS")
        write(self.primary / "log", self.initial, self.progress)
        self.assertEqual(self.audit(), "INCOMPLETE")

    def test_window_boundaries(self):
        row = json.loads((self.primary / "rotations.jsonl").read_text())
        windows = list(gate.windows([dict(row, start=t) for t in (100, 399.9, 400)]))
        self.assertEqual([(w["offset_s"], w["cycles"]) for w in windows], [(0, 2), (300, 1)])

    def test_cleanup_cannot_count_as_steady(self):
        with self.assertRaisesRegex(ValueError, "final verdict"):
            gate.audit(self.root, self.digest, self.runtime)

    def test_mismatched_final(self):
        for change in (dict(interrupted=True), dict(cycles=2), dict(remaining=1),
                       dict(integrity="error"), dict(worst_s=9)):
            write(self.primary / "log", self.initial, self.progress, self.final | change)
            with self.assertRaises(ValueError):
                self.audit()

    def test_node_evidence(self):
        for path, old, new in (("node4/cri.jsonl", "true", "false"),
                               ("node2/lease.jsonl", "105000", "85000"),
                               ("node3/resources.jsonl", "42", "43"),
                               ("node2/resources.jsonl", "c"*64, "d"*64),
                               ("node1/samples.jsonl", "false", "true"),
                               ("node1/rotations.jsonl", "00000031", "00000032"),
                               ("node2/manifest", self.digest, "b"*64),
                               ("node1/errors", "", "failure")):
            file = self.root / path
            raw = file.read_text()
            file.write_text(raw.replace(old, new))
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.audit()
            file.write_text(raw)


if __name__ == "__main__":
    unittest.main()
