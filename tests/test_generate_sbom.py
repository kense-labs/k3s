"""Unit tests for scripts/generate_sbom.py SBOM & provenance generation/verification."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/generate_sbom.py"


class TestGenerateSbom(unittest.TestCase):
    def test_generate_verify_and_reject_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            fake_bin = t / "k3s"
            fake_bin.write_bytes(b"\x7fELF-test-binary-payload-12345")
            out = t / "out"
            subprocess.run([sys.executable, "-B", str(SCRIPT),
                            "--binary", str(fake_bin), "--platform", "linux-x64",
                            "--compiler", "klang-v0.9.2", "--out-dir", str(out)], check=True)
            sbom = json.loads((out / "sbom.cdx.json").read_text())
            prov = json.loads((out / "provenance.json").read_text())
            self.assertEqual(sbom["bomFormat"], "CycloneDX")
            self.assertGreaterEqual(len(sbom["components"]), 11)
            self.assertEqual(prov["platform"], "linux-x64")
            subprocess.run([sys.executable, "-B", str(SCRIPT), "--verify",
                            "--binary", str(fake_bin), "--out-dir", str(out)], check=True)
            # Tamper 1 byte -> verify MUST fail closed
            fake_bin.write_bytes(b"\x7fELF-test-binary-payload-12346")
            bad = subprocess.run([sys.executable, "-B", str(SCRIPT), "--verify",
                                  "--binary", str(fake_bin), "--out-dir", str(out)],
                                 capture_output=True)
            self.assertNotEqual(bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
