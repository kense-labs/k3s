"""Synthetic guard tests only. No generated reports count as E2E evidence."""
from pathlib import Path
import tempfile
from unittest import TestCase, main, mock

import linux_coverage as gate


class LinuxCoverage(TestCase):
    def report(self, arch):
        cov = gate.cov
        files = {name: dict(total=1, missed=[], sha256=sha) for name, sha in cov.sources().items()}
        return dict(campaign=dict(run="job-1", commit="abc", arch=arch, runs=3),
                    elf_machine=gate.ARCHES[arch], suites=[cov.LIVE, cov.PARITY],
                    files=files, hit=len(files), total=len(files), percent=100,
                    live_hit=len(files), fault_tests={name: {} for name in cov.FAULTS})

    def test_negative_counts_are_never_hits(self):
        name = "src/infrastructure/cri_runtime.k"
        for counts in ((9, -1), (-1, 9), (-1, 0)):
            lines = [dict(line_number=1, count=n) for n in counts]
            lines += [dict(line_number=2, count=3), dict(line_number=3, count=0)]
            result = gate.cov.measure(dict(files=[dict(file=name, lines=lines)]))
            self.assertEqual((result["hit"], result["total"]), (1, 3))
            self.assertEqual(result["files"][name]["missed"], [1, 3])

    def test_preflight_rejects_mapping_beyond_source_even_for_hits(self):
        name = "src/infrastructure/cri_runtime.k"
        limit = len((gate.cov.ROOT / name).read_bytes().splitlines())
        for number in (0, -1, True, limit + 1):
            report = dict(files=[dict(file=name, lines=[dict(line_number=number, count=9)])])
            with self.subTest(number=number), self.assertRaisesRegex(ValueError, "invalid gcov mapping"):
                gate.cov.mapped_lines(report)

    def test_preflight_has_no_hits_and_freezes_line_numbers(self):
        name = "src/infrastructure/cri_runtime.k"
        report = dict(files=[dict(file=name, lines=[dict(line_number=1, count=0)])])
        initial = gate.cov.mapped_lines(report)
        mapping = {k: set(v) for k,v in initial.items()}
        with self.assertRaisesRegex(RuntimeError, "no live coverage"):
            gate.cov.measure(report, mapping)
        row = report["files"][0]["lines"][0]
        row["count"] = 1
        self.assertEqual(gate.cov.measure(report, mapping)["hit"], 1)
        row["line_number"] = 2
        with self.assertRaisesRegex(RuntimeError, "map changed"):
            gate.cov.measure(report, mapping)

    def test_elf_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "server"
            for code in gate.ARCHES.values():
                binary.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + code.to_bytes(2, "little"))
                self.assertEqual(gate.cov.elf_machine(binary), code)
            binary.write_bytes(b"\x7fELF")
            with self.assertRaises(SystemExit):
                gate.cov.elf_machine(binary)

    @mock.patch("builtins.print")
    def test_each_architecture(self, _print):
        for arch in gate.ARCHES:
            gate.validate(self.report(arch), "job-1", "abc", arch)

    def test_wrong_provenance(self):
        for field, value in (("run", "old"), ("commit", "prev"), ("runs", 1), ("arch", "aarch64")):
            report = self.report("x86_64")
            report["campaign"][field] = value
            with self.subTest(field=field), self.assertRaises(SystemExit):
                gate.validate(report, "job-1", "abc", "x86_64")

    def test_relabeled_arm_and_missing_evidence(self):
        for field, value in (("elf_machine", 183), ("suites", [gate.cov.LIVE]),
                             ("fault_tests", {}), ("files", {}), ("campaign", None)):
            report = self.report("x86_64")
            report[field] = value
            with self.subTest(field=field), self.assertRaises(SystemExit):
                gate.validate(report, "job-1", "abc", "x86_64")

    def test_non_integer_counters(self):
        for field in ("hit", "total"):
            report = self.report("aarch64")
            report[field] = float(report[field])
            with self.subTest(field=field), self.assertRaisesRegex(SystemExit, "counter types"):
                gate.validate(report, "job-1", "abc", "aarch64")

    def test_fault_gains_cannot_exceed_file_hits(self):
        report = self.report("aarch64")
        first, second, _ = sorted(gate.cov.FAULTS)
        report["fault_tests"][first] = {"main.k": [1]}
        report["fault_tests"][second] = {"main.k": [2]}
        report["live_hit"] -= 2
        with self.assertRaisesRegex(SystemExit, "Fault gains exceed"):
            gate.validate(report, "job-1", "abc", "aarch64")

    def test_one_miss_fails(self):
        report = self.report("aarch64")
        report["files"]["main.k"]["missed"] = [1]
        report["hit"] -= 1
        report["live_hit"] -= 1
        report["percent"] = round(100 * report["hit"] / report["total"], 2)
        with self.assertRaisesRegex(SystemExit, "Full E2E coverage unmet"):
            gate.validate(report, "job-1", "abc", "aarch64")

    def test_cross_compiler(self):
        with mock.patch.object(gate.platform, "system", return_value="Linux"), \
             mock.patch.object(gate.platform, "machine", return_value="aarch64"), \
             mock.patch.object(gate.subprocess, "check_output", return_value="x86_64-linux-gnu"):
            with self.assertRaises(SystemExit):
                gate.target()


if __name__ == "__main__":
    main()
