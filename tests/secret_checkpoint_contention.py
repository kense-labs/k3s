"""Exercise real WAL checkpoint contention in an isolated SQLite database."""
from contextlib import closing, contextmanager
import sys
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import time

from cli_contracts import BIN, run, start


HOLDER = """
import fcntl, sys
with open("state.db-shm", "r+b") as shm:
    fcntl.lockf(shm, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 121)
    print("locked", flush=True)
    sys.stdin.readline()
"""


@contextmanager
def enable(cmd, root):
    with subprocess.Popen(cmd, cwd=root, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=5)


def exercise(root):
    start(root)
    cmd = [BIN, "secrets-encrypt", "enable", "--data-dir", root]
    with closing(sqlite3.connect(root/"state.db")) as db:
        query = "SELECT encrypted_blob FROM k3s_secrets"
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        for transient in (False, True):
            run(root, "secrets-encrypt", "disable", "--data-dir", root)
            rows = db.execute(query).fetchall()
            assert rows and all(v.startswith("k3s:plain:v1:") for v, in rows)
            # POSIX SQLite WAL index byte 121 is the checkpoint lock. Hold only
            # this byte, leaving the writer free to commit the Secret rewrite.
            with subprocess.Popen([sys.executable, "-c", HOLDER], cwd=root,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as holder:
                assert holder.stdout.readline() == b"locked\n"
                with enable(cmd, root) as proc:
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        current = db.execute(query).fetchall()
                        if len(current)==len(rows) and all(v.startswith("k3s:enc:v1:") for v, in current):
                            break
                        time.sleep(.002)
                    else:
                        raise AssertionError("rewrite did not commit")
                    if transient:
                        time.sleep(.025)
                        holder.stdin.close()
                        assert holder.wait(timeout=2) == 0
                    out, err = proc.communicate(timeout=25 if sys.platform == "darwin" else 5)
                    if transient:
                        assert proc.returncode == 0 and b"secrets-encryption enabled" in out, (
                            proc.returncode, b"plaintext cleanup incomplete" in err)
                        assert (root/"state.db-wal").stat().st_size == 0
                    else:
                        assert proc.returncode != 0 and b"plaintext cleanup incomplete" in err
                        assert b"secrets-encryption enabled" not in out
                        assert (root/"state.db-wal").stat().st_size > 0
            if not transient:
                run(root, "secrets-encrypt", "enable", "--data-dir", root)
            print("PASS checkpoint", "transient" if transient else "held")


if __name__ == "__main__":
    with TemporaryDirectory(dir="/tmp") as tmp:
        exercise(Path(tmp))
