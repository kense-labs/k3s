"""Drift between the application and its executable runtime must fail before compilation."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from runtime_pins import ROOT, check_core, core_digest


class RuntimeCore(unittest.TestCase):
    def setUp(self):
        self.rows = [line.split("\t") for line in (ROOT / "k.lock").read_text().splitlines()]
        self.pin = dict(line.split() for line in (ROOT / ".github/runtime/revisions").read_text().splitlines())["knix"]
        self.row, = [r for r in self.rows if r[0] == "path" and r[1] == "knix_core"]

    def test_published_copy_is_not_the_shared_tree(self):
        self.row[0] = "git"
        with self.assertRaises(ValueError):
            core_digest(self.rows, "../knix/src")

    def test_wrong_path_or_duplicate(self):
        with self.assertRaises(ValueError):
            core_digest(self.rows, "../knix_core")
        with self.assertRaises(ValueError):
            core_digest(self.rows + [self.row], "../knix/src")

    def test_wrong_digest(self):
        self.row[5] = "0"*64
        # Use a synthetic clean checkout so this unit test exercises the lock
        # content comparison even when the developer workspace has a different
        # knix revision or a newer knix lockfile.
        runtime_rows = []
        for row in (ROOT / "k.lock").read_text().splitlines():
            fields = row.split("\t")
            if fields[:2] == ["path", "knix_core"]:
                fields[2] = "src"
            runtime_rows.append("\t".join(fields))
        with TemporaryDirectory() as tmp:
            lock = Path(tmp) / "k.lock"
            lock.write_text("\n".join(runtime_rows) + "\n")
            with patch("runtime_pins.subprocess.check_output", side_effect=[self.pin, ""]):
                with self.assertRaisesRegex(ValueError, "content differs"):
                    check_core(Path(tmp), self.pin, self.rows)

    def test_local_edit_or_stale_revision(self):
        with patch("runtime_pins.subprocess.check_output", side_effect=[self.pin, " M src/core.k"]):
            with self.assertRaisesRegex(ValueError, "modified"):
                check_core(ROOT.parent / "knix", self.pin, self.rows)
        with patch("runtime_pins.subprocess.check_output", return_value=self.pin):
            with self.assertRaisesRegex(ValueError, "checkout differs"):
                check_core(ROOT.parent / "knix", "0"*40, self.rows)


if __name__ == "__main__":
    unittest.main()
