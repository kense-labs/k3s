import json
from pathlib import Path
import tempfile
import unittest

from node_resources import inventory


class SandboxInventory(unittest.TestCase):
    def test_scope_and_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "krun/sandboxes"
            folder.mkdir(parents=True)
            for sid, ns, name in (("a", "default", "mn-01"), ("b", "other", "mn-01"),
                                  ("c", "default", "other"), ("d", "default", "mn-01")):
                (folder / (sid + ".json")).write_text(json.dumps(dict(
                    id=sid, ns=ns, name=name, uid="uid-" + sid, state="ready",
                    pod_ip="10.0.0.1", annotations=["private"])))
            pods = inventory(root)
            self.assertEqual(set(pods), {"a", "d"})
            self.assertEqual(pods["a"], dict(name="mn-01", uid="uid-a",
                                             state="ready", pod_ip="10.0.0.1"))
            self.assertEqual(pods["d"]["uid"], "uid-d")
            (folder / "bad.json").write_text("{")
            with self.assertRaises(json.JSONDecodeError):
                inventory(root)


if __name__ == "__main__":
    unittest.main()
