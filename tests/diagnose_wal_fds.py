"""Linux control for SQLite file retention, independent of K and the ORM."""
import json
import os
from pathlib import Path
import sqlite3
import tempfile


def sample(root):
    paths = []
    for fd in Path("/proc/self/fd").iterdir():
        try:
            paths.append(os.readlink(fd))
        except FileNotFoundError:
            continue
    return [paths.count(str(root/name)) for name in ("state.db", "state.db-wal", "state.db-shm")]


def measure(root, mode):
    def connect():
        connection = sqlite3.connect(root/"state.db")
        connection.execute("SELECT name FROM sqlite_schema").fetchall()
        return connection

    lead = connect()
    try:
        actual = lead.execute("PRAGMA journal_mode="+mode).fetchone()[0]
        if actual.upper() != mode:
            raise RuntimeError(f"expected {mode}, got {actual}")
        lead.execute("CREATE TABLE IF NOT EXISTS item(x INTEGER)")
        lead.commit()
        rows = []
        for _ in range(2):
            before = sample(root)
            pool = []
            try:
                for _ in range(14):
                    pool.append(connect())
                populated = sample(root)
            finally:
                for connection in pool:
                    connection.close()
            rows.append(dict(before=before, populated=populated, closed=sample(root)))
    finally:
        lead.close()
    final = sample(root)
    if any(final):
        raise RuntimeError(f"still open after last connection closed: {final}")
    return dict(cycles=rows, final=final)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        print(json.dumps(dict(sqlite=sqlite3.sqlite_version,
                              modes={m:measure(Path(folder),m) for m in ("DELETE","WAL")})))
