"""Compare single-run make verify-native and tests/verify_tla.sh logs.

A make verify log can supply both inputs. This checks bounded exploration
counts and verdicts. It cannot certify equivalence of two transition systems.
"""
from pathlib import Path
import re
import sys

MODELS = {
    "DeploymentReconcile": "actors",
    "ResourceVersionCAS": "actors",
    "AgentJoinAndLeaseFailover": "actors",
    "PvcBindingAndJobCompletion": "claims",
}


def one(pattern, log, label):
    matches = re.findall(pattern, log, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"{label} expected one match, found {len(matches)}")
    return matches[0]


def compare(native, tlc):
    rows = []
    for model, field in MODELS.items():
        one(rf"^PASS {model} 2 bounds, 3 mutants per bound$", native, model)
        for size, suffix in ((2, "base"), (3, "+1 size")):
            label = f"{model} — {suffix}"
            distinct, generated = one(
                rf"^{model} {field}={size} distinct=([1-9]\d*) generated=([1-9]\d*)$",
                native, label)
            block = one(rf"^\[{re.escape(label)}\]\n((?:[^\[\n][^\n]*\n)*)", tlc + "\n", label)
            if size == 2:
                one("^deadlock check: on$", block, label)
            verdict = one("^VERDICT: (.+)$", block, label)
            counts = one(r"^states: (\d+) generated, (\d+) distinct, (\d+) left on queue, depth \d+$",
                         block, label)
            if verdict != "PASS" or counts != (generated, distinct, "0"):
                raise ValueError(f"{label} native {(generated, distinct)} vs TLC {counts} {verdict}")
            rows.append(f"{model} {field}={size} distinct={distinct} generated={generated}")
    return rows


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit("usage: check_native_models.py native.log [tlc.log]")
    try:
        results = compare(Path(sys.argv[1]).read_text(), Path(sys.argv[-1]).read_text())
    except ValueError as error:
        raise SystemExit(str(error))
    print(*results, sep="\n")
    print(f"PASS {len(results)} native and TLC state counts matched")
