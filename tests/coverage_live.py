"""Measure source lines mapped by GCC for an instrumented K server/agent E2E."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LIVE = "tests/run_live_krun_e2e.sh"
PARITY = "tests/run_k3s_go_parity_e2e.sh"
FAULTS = {"tests/entropy_failures.py", "tests/sqlite_failures.py", "tests/gateway_stop.py"}


def elf_machine(path):
    with path.open("rb") as binary:
        header = binary.read(20)
    if len(header) != 20 or header[:6] != b"\x7fELF\x02\x01":
        raise SystemExit("Expected a 64-bit little-endian Linux coverage executable")
    return int.from_bytes(header[18:20], "little")


def sources():
    return {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in [ROOT/"main.k", *(ROOT/"src").rglob("*.k")]}


def validate(result):
    expected = sources()
    files = result["files"]
    if set(files) != set(expected):
        raise SystemExit("Coverage file set differs: " + ", ".join(sorted(set(expected) ^ set(files))))
    limits = {name: len((ROOT/name).read_bytes().splitlines()) for name in expected}
    for name, digest in expected.items():
        data = files[name]
        if data.get("sha256") != digest:
            raise SystemExit("Coverage source mismatch: " + name)
        lines = data["missed"]
        if (type(data["total"]) is not int or not 0 < data["total"] <= limits[name] or
                len(lines) > data["total"] or lines != sorted(set(lines)) or
                any(type(n) is not int or not 1 <= n <= limits[name] for n in lines)):
            raise SystemExit("Invalid missed lines: " + name)
    if result["suites"] != [LIVE, PARITY]:
        raise SystemExit("Both live and upstream manifest suites are required")
    total = sum(f["total"] for f in files.values())
    missed = sum(len(f["missed"]) for f in files.values())
    hit = total - missed
    if type(result["hit"]) is not int or type(result["total"]) is not int:
        raise SystemExit("Invalid coverage counter types")
    if (result["hit"], result["total"], result["percent"]) != (hit, total, round(100*hit/total, 2)):
        raise SystemExit("Inconsistent coverage counters")
    # Each fault stage claims only lines newly reached since the previous stage.
    if set(result["fault_tests"]) != FAULTS:
        raise SystemExit("Missing or unexpected fault suites")
    gained = set()
    by_file = {}
    for changes in result["fault_tests"].values():
        for name, lines in changes.items():
            if name not in files or not lines:
                raise SystemExit("Invalid fault coverage file: " + name)
            for n in lines:
                if (type(n) is not int or not 1 <= n <= limits[name] or
                        n in files[name]["missed"] or (name, n) in gained):
                    raise SystemExit(f"Invalid fault coverage line: {name}:{n}")
                gained.add((name, n))
                by_file[name] = by_file.get(name, 0) + 1
                if by_file[name] > files[name]["total"] - len(files[name]["missed"]):
                    raise SystemExit("Fault gains exceed covered lines in " + name)
    if type(result["live_hit"]) is not int or not 0 < result["live_hit"] == hit - len(gained):
        raise SystemExit("Inconsistent live and fault coverage counters")
    return missed


def check_full(result):
    missed = validate(result)
    if missed:
        raise SystemExit(f"Full E2E coverage unmet. {missed} of {result['total']} mapped lines missed")
    print(f"All {result['total']} mapped lines executed across {len(result['files'])} files")


def mapped_lines(report):
    files = {}
    limits = {}
    for entry in report["files"]:
        path = Path(entry["file"])
        if path.is_absolute() and path.is_relative_to(ROOT):
            path = path.relative_to(ROOT)
        if path.suffix != ".k" or (path != Path("main.k") and path.parts[0] != "src"):
            continue
        if path not in limits:
            limits[path] = len((ROOT/path).read_bytes().splitlines())
        lines = files.setdefault(str(path), {})
        for line in entry["lines"]:
            number = line["line_number"]
            if type(number) is not int or not 1 <= number <= limits[path]:
                raise ValueError(f"invalid gcov mapping {path}:{number}, source has {limits[path]} lines")
            count = line["count"]
            if type(count) is not int:
                raise ValueError(f"invalid gcov counter at {path}:{number}")
            # gcov may infer a negative arc count at process exit. Never let
            # it disappear from both sets or be cancelled by a positive alias.
            if count < 0:
                print(f"negative gcov counter {path}:{number} ({count}), counted as missed", file=sys.stderr)
            old = lines.get(number, 0)
            lines[number] = min(old, count) if min(old, count) < 0 else old + count
    if "src/infrastructure/cri_runtime.k" not in files:
        raise RuntimeError("missing CRI line map, compile with k --debug")
    return files


def measure(report, mapping=None):
    files = mapped_lines(report)
    if mapping is not None and {k: set(v) for k, v in files.items()} != mapping:
        raise RuntimeError("gcov source map changed during collection")
    total = sum(map(len, files.values()))
    hit = sum(count > 0 for lines in files.values() for count in lines.values())
    if not hit:
        raise RuntimeError("no live coverage counters")
    return dict(scope="k3s server and agent, GCC mapped lines in main.k and src/",
                hit=hit, total=total, percent=round(100*hit/total, 2),
                files={name: dict(total=len(lines), missed=sorted(n for n,c in lines.items() if c <= 0))
                       for name, lines in sorted(files.items())})


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        check_full(json.loads(Path(sys.argv[2]).read_text()))
        return
    with tempfile.TemporaryDirectory(prefix="k3s-cov-") as work:
        inputs = sources()
        src = Path(work) / "server.c"
        if len(sys.argv) > 1:
            src.write_bytes(Path(sys.argv[1]).read_bytes())
        else:
            subprocess.run([os.getenv("K", "k"), "-o", src, "--debug", "--standalone", "main.k"],
                           cwd=ROOT, check=True)
        # The K runtime calls _Exit, bypassing the gcov atexit handler.
        subprocess.run(["gcc", "-x", "c", "-", "-c", "-o", "flush.o"], cwd=work, check=True,
                       input=b"""extern void __gcov_dump(void);
extern _Noreturn void __real__Exit(int);
_Noreturn void __wrap__Exit(int code) { __gcov_dump(); __real__Exit(code); }
""")
        subprocess.run(["gcc", "--coverage", "-fprofile-update=atomic", "-O0", "-pthread",
                        "-c", "server.c", "-o", "server.o"], cwd=work, check=True)
        subprocess.run(["gcc", "--coverage", "-pthread", "server.o", "flush.o",
                        "-Wl,--wrap=_Exit", "-lm", "-ldl", "-o", "server"],
                       cwd=work, check=True)
        if inputs != sources():
            raise SystemExit("Sources changed during compilation")
        machine = elf_machine(Path(work) / "server")
        def read_gcov():
            subprocess.run(["gcov", "--json-format", "server.gcno"], cwd=work, check=True,
                           stdout=subprocess.DEVNULL)
            with gzip.open(Path(work)/"server.gcov.json.gz") as stream:
                return json.load(stream)

        # Read the compiler map before any test runs. gcov marks all lines
        # unexecuted until a .gcda exists. This pass never supplies hit counts.
        initial = mapped_lines(read_gcov())
        if set(initial) != set(inputs):
            raise RuntimeError("instrumented source set differs before E2E")
        mapping = {name: set(lines) for name, lines in initial.items()}
        del initial

        def counts():
            return measure(read_gcov(), mapping)

        suites = [LIVE]
        if os.environ.get("K3S_GO_ROOT"):
            suites.append(PARITY)
        for suite in suites:
            subprocess.run([sys.executable, "-B", "tests/run_cri_e2e.py", "bash", suite],
                           cwd=ROOT, env=dict(os.environ, K3S_BIN=str(Path(work)/"server")), check=True)
        live = counts()
        # Relink the identical server.o with only the two OS entropy sources
        # unavailable. No production flags or test hooks in the server.
        subprocess.run(["gcc","--coverage","-pthread","server.o","flush.o",
                        ROOT/"tests/entropy_fault.c","-Wl,--wrap=_Exit,--wrap=getentropy,--wrap=fopen,--wrap=open",
                        "-lm","-ldl","-o","entropy-fault"],cwd=work,check=True)
        subprocess.run([sys.executable,"-B",ROOT/"tests/entropy_failures.py",
                        Path(work)/"server",Path(work)/"entropy-fault"],cwd=work,check=True)
        entropy = counts()
        subprocess.run(["gcc","--coverage","-pthread","server.o","flush.o",
                        ROOT/"tests/sqlite_fault.c","-Wl,--wrap=_Exit,--wrap=dlsym",
                        "-lm","-ldl","-o","db-fault"],cwd=work,check=True)
        subprocess.run([sys.executable,"-B",ROOT/"tests/sqlite_failures.py"],cwd=work,
                       env=dict(os.environ,K3S_BIN=str(Path(work)/"db-fault")),check=True)
        sqlite = counts()
        subprocess.run(["gcc","--coverage","-pthread","server.o","flush.o",
                        ROOT/"tests/gateway_fault.c","-Wl,--wrap=_Exit,--wrap=read,--wrap=connect,--wrap=send",
                        "-lm","-ldl","-o","gateway-fault"],cwd=work,check=True)
        subprocess.run([sys.executable,"-B",ROOT/"tests/gateway_stop.py",
                        Path(work)/"gateway-fault"],cwd=work,check=True)
        result = counts()

        def gained(before, after):
            assert before["total"] == after["total"]
            return {name: sorted(set(data["missed"]) - set(after["files"][name]["missed"]))
                    for name,data in before["files"].items() if data != after["files"][name]}

        result["elf_machine"] = machine
        result["live_hit"] = live["hit"]
        result["fault_tests"] = {"tests/entropy_failures.py": gained(live, entropy),
                                 "tests/sqlite_failures.py": gained(entropy, sqlite),
                                 "tests/gateway_stop.py": gained(sqlite, result)}
        result["suites"] = suites
        if inputs != sources():
            raise SystemExit("Sources changed during test run")
        for name, data in result["files"].items():
            data["sha256"] = inputs[name]
        output = ROOT/"build/live-coverage.json"
        output.parent.mkdir(exist_ok=True)
        output.write_text(json.dumps(result, indent=2)+"\n")
        print(result["scope"], result["hit"], "/", result["total"], result["percent"], "%", output)


if __name__ == "__main__":
    main()
