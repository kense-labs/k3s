"""Reject a same-architecture non-gateway before replacing a runtime bundle."""
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import runtime


class RuntimeStage(unittest.TestCase):
    def test_wrong_role_preserves_previous_bundle(self):
        for target, header in (("linux-arm64", b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\x00"),
                               ("macos-x64", b"\xcf\xfa\xed\xfe\x07\x00\x00\x01")):
            with self.subTest(target=target), TemporaryDirectory() as tmp:
                root = Path(tmp)
                gateway, knix = root / "krun", root / "knix"
                knix.write_bytes(header + b"knix")
                (root / "knix-bootstrap").write_bytes(header + b"bootstrap")
                out = root / "build" / "runtime"
                out.parent.mkdir()
                with patch.object(runtime, "BUILD", root / "build"):
                    gateway.write_bytes(header + b"krun-vm")
                    with self.assertRaisesRegex(ValueError, "CRI gateway"):
                        runtime.stage(gateway, knix, target)
                    self.assertFalse(out.exists())
                    gateway.write_bytes(header + b"\x00".join(runtime.GATEWAY_MARKERS))
                    runtime.stage(gateway, knix, target)
                    before = {p.name: p.read_bytes() for p in out.iterdir()}
                    self.assertEqual(before["krun"], gateway.read_bytes())
                    for marker in runtime.GATEWAY_MARKERS:
                        gateway.write_bytes(before["krun"].replace(marker, b""))
                        with self.assertRaisesRegex(ValueError, "CRI gateway"):
                            runtime.stage(gateway, knix, target)
                        self.assertEqual(before, {p.name: p.read_bytes() for p in out.iterdir()})


if __name__ == "__main__":
    unittest.main()
