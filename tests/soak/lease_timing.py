#!/usr/bin/env python3
"""Read-only lease headroom and Raft progress on one Linux control plane."""
import argparse
import json
from pathlib import Path
import sqlite3
import time


def sample(root, db, worker):
    before = json.loads((root / "raft-meta.json").read_bytes())
    start = time.monotonic_ns()
    rows = db.execute("SELECT ready, lease_expires_at_ms FROM k3s_nodes WHERE name=?",
                      (worker,)).fetchall()
    now = time.time_ns() // 1_000_000
    elapsed = (time.monotonic_ns() - start) // 1_000_000
    if len(rows) != 1:
        raise ValueError("worker row missing or ambiguous")
    ready, expiry = rows[0]
    after = json.loads((root / "raft-meta.json").read_bytes())
    return dict(time_ms=now, query_ms=elapsed, ready=ready, expires_ms=expiry,
                remaining_ms=expiry-now, role=after["role"], term=after["term"],
                commit=after["commitIndex"], applied=after["lastApplied"],
                changed=any(before[k] != after[k] for k in ("term", "role", "commitIndex")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("worker")
    parser.add_argument("until", type=int, help="Unix deadline in seconds")
    args = parser.parse_args()
    uri = (args.root / "state.db").resolve().as_uri() + "?mode=ro"
    db = sqlite3.connect(uri, uri=True, timeout=0.1, isolation_level=None)
    try:
        while time.time() < args.until:
            start = time.monotonic()
            try:
                row = sample(args.root, db, args.worker)
            except (sqlite3.Error, OSError, ValueError, KeyError, TypeError) as exc:
                row = dict(time_ms=time.time_ns() // 1_000_000, error=str(exc))
            print(json.dumps(row), flush=True)
            time.sleep(max(0, 1 - (time.monotonic() - start)))
    finally:
        db.close()


if __name__ == "__main__":
    main()
