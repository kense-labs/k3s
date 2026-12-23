"""Reject drift between release checkouts, standalone builds and K dependencies."""
from collections import Counter
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
CHECKOUT = re.compile(
    r"^ +repository: kense-labs/(krun|knix|kcli) *\n"
    r" +ref: ([0-9a-f]{40}) *\n +path: (\w+) *$", re.M)
COUNTS = Counter(krun=2, knix=2, kcli=1, knix_core=1)


def check(text, revisions, packages):
    expected = dict(revisions)
    if set(expected) != {"krun","knix","kcli"} or len(revisions) != 3:
        raise ValueError("incomplete or duplicate runtime revision")
    for name, package in (("krun","krun_client"), ("kcli","kcli")):
        if packages[package] != expected[name]:
            raise ValueError(f"{name} revision differs from k.lock")
    expected["knix_core"] = packages["knix_core"]
    matches = CHECKOUT.findall(text)
    if Counter(path for _,_,path in matches) != COUNTS:
        raise ValueError("missing or duplicate runtime checkout")
    for repo, revision, path in matches:
        if repo != ("knix" if path == "knix_core" else path) or revision != expected[path]:
            raise ValueError(f"incorrect checkout for {path}")


if __name__ == "__main__":
    packages = {row[1]:row[4] for line in (ROOT/"k.lock").read_text().splitlines()
                if (row := line.split("\t"))[0] == "git"}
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
        print(f"PASS {workflow} runtime revisions and six rejected checkout substitutions")
