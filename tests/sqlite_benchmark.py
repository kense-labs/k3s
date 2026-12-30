#!/usr/bin/env python3
"""Repeatable SQLite WAL concurrency and restart benchmark.

This measures the local metadata path only. PostgreSQL wire compatibility and
fail-closed TLS behavior are covered by ``waveK_upstream_tls_pg.py``. The
benchmark deliberately reports latency and lock errors instead of claiming a
throughput SLO for every deployment shape.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import sqlite3
import tempfile
import time
from pathlib import Path


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return math.nan
    values = sorted(values)
    index = min(len(values) - 1, max(0, math.ceil(fraction * len(values)) - 1))
    return values[index]


def connect(path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(str(path), timeout=5.0, isolation_level=None)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA busy_timeout=5000")
    return db


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=24)
    parser.add_argument("--writes", type=int, default=192)
    parser.add_argument("--min-ops", type=float, default=50.0,
                        help="minimum successful writes per second")
    parser.add_argument("--max-p95-ms", type=float, default=1000.0)
    parser.add_argument("--max-lock-errors", type=int, default=0)
    parser.add_argument("--db", type=Path,
                        help="persistent database path, otherwise a temporary path")
    args = parser.parse_args()
    if args.workers < 1 or args.writes < 1:
        parser.error("--workers and --writes must be positive")

    temp = tempfile.TemporaryDirectory(prefix="k3s-sqlite-benchmark-") if args.db is None else None
    path = args.db or Path(temp.name) / "state.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    latencies: list[float] = []
    lock_errors = 0
    failures: list[str] = []
    started = time.perf_counter()

    keeper = connect(path)
    keeper.execute("CREATE TABLE IF NOT EXISTS benchmark_rows (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")

    def write_one(index: int) -> tuple[float, str | None]:
        began = time.perf_counter()
        conn = connect(path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO benchmark_rows(id, value) VALUES (?, ?)",
                         (index, f"value-{index}"))
            conn.execute("COMMIT")
            return (time.perf_counter() - began) * 1000.0, None
        except Exception as error:  # surfaced in the JSON result below
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            return (time.perf_counter() - began) * 1000.0, repr(error)
        finally:
            conn.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        for latency, error in pool.map(write_one, range(args.writes)):
            latencies.append(latency)
            if error is None:
                continue
            if "locked" in error.lower() or "busy" in error.lower():
                lock_errors += 1
            else:
                failures.append(error)

    elapsed = time.perf_counter() - started
    wal_path = Path(str(path) + "-wal")
    wal_bytes_before_checkpoint = wal_path.stat().st_size if wal_path.exists() else 0
    check = sqlite3.connect(str(path), timeout=5.0)
    integrity = check.execute("PRAGMA integrity_check").fetchone()[0]
    rows = check.execute("SELECT count(*) FROM benchmark_rows").fetchone()[0]
    journal_mode = check.execute("PRAGMA journal_mode").fetchone()[0]
    wal_checkpoint = check.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
    check.close()
    keeper.close()
    result = {
        "schema": "k3s.sqlite_benchmark.v1",
        "database": str(path),
        "journal_mode": journal_mode,
        "synchronous": "NORMAL",
        "workers": args.workers,
        "writes": args.writes,
        "successful_writes": args.writes - len(failures) - lock_errors,
        "lock_errors": lock_errors,
        "other_errors": failures,
        "elapsed_ms": round(elapsed * 1000.0, 3),
        "ops_per_sec": round((args.writes - len(failures) - lock_errors) / elapsed, 3),
        "p50_ms": round(percentile(latencies, 0.50), 3),
        "p95_ms": round(percentile(latencies, 0.95), 3),
        "p99_ms": round(percentile(latencies, 0.99), 3),
        "wal_bytes_before_checkpoint": wal_bytes_before_checkpoint,
        "wal_checkpoint": list(wal_checkpoint) if wal_checkpoint else None,
        "integrity_check": integrity,
        "reopen_rows": rows,
        "thresholds": {"min_ops_per_sec": args.min_ops, "max_p95_ms": args.max_p95_ms,
                       "max_lock_errors": args.max_lock_errors},
    }
    result["status"] = "PASS" if (
        result["successful_writes"] == args.writes and
        lock_errors <= args.max_lock_errors and
        result["ops_per_sec"] >= args.min_ops and
        result["p95_ms"] <= args.max_p95_ms and
        integrity == "ok" and rows == args.writes
    ) else "FAIL"
    print(json.dumps(result, sort_keys=True))
    if temp is not None:
        temp.cleanup()
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
