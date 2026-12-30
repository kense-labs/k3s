"""Reject drift between release checkouts, standalone builds and K dependencies."""
from collections import Counter
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CHECKOUT = re.compile(
    r"^ +repository: kense-labs/(krun|knix|kcli) *\n"
    r" +ref: ([0-9a-f]{40}) *\n +path: (\w+) *$", re.M)
COUNTS = Counter(krun=2, knix=2, kcli=1)


def check(text, revisions, packages):
    expected = dict(revisions)
    if set(expected) != {"krun","knix","kcli"} or len(revisions) != 3:
        raise ValueError("incomplete or duplicate runtime revision")
    for name, package in (("krun","krun_client"), ("kcli","kcli")):
        if packages[package] != expected[name]:
            raise ValueError(f"{name} revision differs from k.lock")
    matches = CHECKOUT.findall(text)
    if Counter(path for _,_,path in matches) != COUNTS:
        raise ValueError("missing or duplicate runtime checkout")
    for repo, revision, path in matches:
        if repo != path or revision != expected[path]:
            raise ValueError(f"incorrect checkout for {path}")


def core_digest(rows, path):
    core = [row for row in rows if row[0] in ("git", "path") and row[1] == "knix_core"]
    if len(core) != 1 or core[0][:3] != ["path", "knix_core", path]:
        raise ValueError(f"expected exactly one knix_core at {path}")
    if len(core[0]) != 7 or not re.fullmatch("[0-9a-f]{64}", core[0][5]):
        raise ValueError("invalid knix_core digest")
    return core[0][5]


def check_core(knix, revision, rows):
    def git(*args):
        return subprocess.check_output(["git", "-C", knix, *args], text=True).strip()

    if git("rev-parse", "HEAD") != revision:
        raise ValueError("knix checkout differs from the runtime pin")
    if git("status", "--porcelain", "--untracked-files=all", "--", "src", "k.lock", "k.kcl"):
        raise ValueError("modified knix sources or package metadata")
    runtime = [line.split("\t") for line in (knix/"k.lock").read_text().splitlines()]
    if core_digest(rows, "../knix/src") != core_digest(runtime, "src"):
        raise ValueError("knix_core content differs between k3s and knix locks")


if __name__ == "__main__":
    rows = [line.split("\t") for line in (ROOT/"k.lock").read_text().splitlines()]
    packages = {row[1]:row[4] for row in rows if row[0] == "git"}
    revisions = [line.split() for line in (ROOT/".github/runtime/revisions").read_text().splitlines()]
    for workflow in ("ci", "release"):
        text = (ROOT/f".github/workflows/{workflow}.yml").read_text()
        check(text,revisions,packages)
        for match in CHECKOUT.finditer(text):
            changed = text[:match.start(2)] + "0"*40 + text[match.end(2):]
            try:
                check(changed,revisions,packages)
            except ValueError:
                continue
            raise AssertionError(f"accepted mismatched {workflow} checkout")
        print(f"PASS {workflow} runtime revisions and five rejected checkout substitutions")
    check_core(ROOT.parent/"knix", dict(revisions)["knix"], rows)
    print("PASS k3s and knix use the same locked knix_core source")
