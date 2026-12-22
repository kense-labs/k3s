"""Compare single-run make verify-native and full make verify logs.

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


def compare_rotation(native, tlc):
    """The CRI suite uses raw TLC output and a different pair of bounds."""
    one("^PASS SecretRotation 2 bounds, 5 mutants per bound$", native, "SecretRotation")
    rows = []
    for size in (2, 3):
        label = f"SecretRotation count={size}"
        distinct, generated = one(rf"^{label} distinct=([1-9]\d*) generated=([1-9]\d*)$", native, label)
        one(rf"^\[{label}\]$", tlc, label)
        counts = one(rf"^\[{label}\]\nModel checking completed\. No error has been found\.\n"
                     r"(\d+) states generated, (\d+) distinct states found, 0 states left on queue\.$",
                     tlc, label)
        if counts != (generated, distinct):
            raise ValueError(f"{label} native {(generated, distinct)} vs TLC {counts}")
        for fault, invariant in enumerate((1, 1, 1, 3, 4), start=1):
            verdict, path = one(rf"^{label} mutant={fault} invariant=(\d+) replay=Init (.+)$", native, label)
            if int(verdict) != invariant or not path.strip():
                raise ValueError(f"{label} incorrect mutation witness {fault}")
        rows.append(f"{label} distinct={distinct} generated={generated}")
    return rows


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit("usage: check_native_models.py native.log [tlc.log]")
    try:
        native = Path(sys.argv[1]).read_text()
        tlc = Path(sys.argv[-1]).read_text()
        results = compare(native, tlc) + compare_rotation(native, tlc)
    except ValueError as error:
        raise SystemExit(str(error))
    print(*results, sep="\n")
    print(f"PASS {len(results)} native and TLC state counts matched")
