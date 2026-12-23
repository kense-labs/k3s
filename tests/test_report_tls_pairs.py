"""Replay the original node2 ABBA run, then damage one field at a time."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from report_tls_pairs import render

SOURCE = Path(__file__).resolve().parents[1]/"benchmarks/ecs-f29934d/84ce7bc"


class PairedTls(unittest.TestCase):
    def test_replay(self):
        text = render(SOURCE, 33, 34, 2)
        self.assertIn("+5.94%", text)
        self.assertIn("0/2", text)
        self.assertEqual(text.count("200/200/200"), 4)

    def test_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in ("executables.sha256", "1-33.json", "2-34.json", "3-34.json", "4-33.json"):
                shutil.copy(SOURCE/name, folder)
            path = folder/"3-34.json"
            original = path.read_bytes()
            for fault in ("repeat", "order", "host", "count", "latency", "resumed", "ticket"):
                with self.subTest(fault=fault):
                    data = json.loads(original)
                    k = data["k3s_k"]
                    if fault == "repeat":
                        data = json.loads((folder/"2-34.json").read_bytes())
                    if fault == "order":
                        k["sha256"] = json.loads((folder/"1-33.json").read_bytes())["k3s_k"]["sha256"]
                    if fault == "host":
                        data["host"]["cpus"] += 1
                    if fault == "count":
                        k["read_fresh_tls_1t"]["n"] = 199
                    if fault == "latency":
                        k["read_fresh_tls_1t"]["p99_ms"] = 0.001
                    if fault == "resumed":
                        k["read_tls_resumption_1t"]["resumed_qps"] = 100
                    if fault == "ticket":
                        data["k3s_go"]["read_tls_resumption_1t"]["offered"] = 199
                    path.write_text(json.dumps(data))
                    with self.assertRaises(ValueError):
                        render(folder, 33, 34, 2)


if __name__ == "__main__":
    unittest.main()
