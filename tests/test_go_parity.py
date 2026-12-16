"""Negative controls for the upstream report gate."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import go_parity as gate


def report():
    return dict(SuiteSucceeded=True, SuiteHasProgrammaticFocus=False, SuiteConfig=dict(DryRun=False),
                PreRunStats=dict(TotalSpecs=1), SpecReports=[dict(
                    LeafNodeType="It", LeafNodeLocation=dict(FileName="/go/tests/docker/demo/test.go",
                                                              LineNumber=42),
                    ContainerHierarchyTexts=["case"], LeafNodeText="one",
                    NumAttempts=1, State="passed", RunTime=1)])


class GoGate(unittest.TestCase):
    def test_complete_suite_requires_exact_registration(self):
        row = ("docker/demo", "test.go", 42, "case", "one")
        self.assertEqual(gate.complete_suite(report(), row[0], [row]), 1)
        for rows in ([], [row, (*row[:-1], "two")], [(*row[:-1], "other")]):
            with self.assertRaisesRegex(ValueError, "registration mismatch"):
                gate.complete_suite(report(), row[0], rows)

    def test_dry_run_is_only_inventory(self):
        r = report()
        r["SuiteConfig"]["DryRun"] = True
        self.assertEqual(len(gate.cases(r, "docker/demo", True)), 1)
        with self.assertRaises(ValueError):
            gate.cases(r, "docker/demo", False)

    def test_reject_skips_retries_empty_and_failed(self):
        for key, value in [("State", "skipped"), ("State", "failed"), ("State", "pending"),
                           ("NumAttempts", 2), ("RunTime", 0)]:
            r = report()
            r["SpecReports"][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                gate.cases(r, "docker/demo", False)

    def test_reject_filters_and_suite_failures(self):
        for key, value in [("SuiteSucceeded", False), ("SuiteHasProgrammaticFocus", True),
                           ("SuiteConfig", {"DryRun": False, "FocusStrings": ["basics"]})]:
            r = report()
            r[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.cases(r, "docker/demo", False)

    def test_table_variants_and_duplicates(self):
        r = report()
        r["PreRunStats"]["TotalSpecs"] = 2
        r["SpecReports"].append(report()["SpecReports"][0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            gate.cases(r, "docker/demo", False)
        r["SpecReports"][1]["ContainerHierarchyTexts"] = ["other"]
        self.assertEqual(len(gate.cases(r, "docker/demo", False)), 2)

    def test_conformance_requires_both_modes(self):
        groups = []
        for mode in ("parallel", "serial"):
            r = report()
            r["PreRunStats"]["TotalSpecs"] = 2
            r["SpecReports"].append(report()["SpecReports"][0])
            for spec, which in zip(r["SpecReports"], ("parallel", "serial")):
                spec["LeafNodeLocation"]["FileName"] = "tests/docker/conformance/conformance_test.go"
                spec["LeafNodeText"] = f"should run {which} conformance tests"
                spec["State"] = "passed" if which == mode else "skipped"
            cases = gate.cases(r, "docker/conformance", False)
            groups.append({key for key, state in cases.items() if state == "passed"})
        self.assertEqual([len(group) for group in groups], [1, 1])
        self.assertEqual(len(groups[0] | groups[1]), 2)

    def test_reject_same_size_case_substitution(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp)/"changed.jsonl"
            copy.write_text(gate.BASE.read_text().replace("should provision server", "other case", 1))
            with mock.patch.object(gate, "BASE", copy), self.assertRaisesRegex(ValueError, "inventory"):
                gate.baseline()

    def test_installer_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            digest = hashlib.sha256((gate.ROOT/"install.sh").read_bytes()).hexdigest()
            path = folder/"inputs.sha256"
            valid = "0"*64+"  suite\n"+digest+"  /work/install.sh\n"
            path.write_text(valid)
            gate.check_installer(folder)
            for bad in ("", valid.replace(digest, "0"*64), valid.replace("install.sh","other.sh")):
                path.write_text(bad)
                with self.assertRaises(ValueError):
                    gate.check_installer(folder)

    def test_baseline(self):
        rows = gate.baseline()
        self.assertEqual(len({row[0] for row in rows}), 37)
        self.assertEqual(sum(row[0].startswith("e2e/") for row in rows), 177)
        self.assertEqual(sum(row[0] == "docker/snapshotrestore" for row in rows), 80)

    @mock.patch("builtins.print")
    def test_separate_targets(self, _print):
        rows = list(gate.cases(report(), "docker/demo", False))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for arch, machine in gate.ARCHES.items():
                folder = root/arch
                (folder/"docker/demo").mkdir(parents=True)
                binary = b"\x7fELF\x02\x01"+bytes(12)+machine.to_bytes(2, "little")
                (folder/"k3s").write_bytes(binary)
                meta = dict(arch=arch, upstream=gate.REV, commit="head", run="batch", runtime="krun",
                            sha256=hashlib.sha256(binary).hexdigest())
                (folder/"campaign.json").write_text(json.dumps(meta))
                path = folder/"docker/demo/run.json"
                path.write_text(json.dumps([report()]))
            gate.check(root, rows, "batch", "head")
            with self.assertRaises(ValueError):
                gate.check(root, rows, "old", "head")
            for arch in gate.ARCHES:
                (root/arch/"docker/demo/run.json").unlink()
            with self.assertRaisesRegex(ValueError, "missing") as error:
                gate.check(root, rows, "batch", "head")
            for arch in gate.ARCHES:
                self.assertIn(arch+"/docker/demo: 1 missing", str(error.exception))


if __name__ == "__main__":
    unittest.main()
