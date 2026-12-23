"""Check a passive WAL checkpoint with a pinned reader and a real crash restart."""
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time

from api_contracts import Api
from managed_runtime import command, process, serving, until

BASE = "/api/v1/namespaces/default/configmaps"


def run(root):
    args = command(root, "--disable-agent")
    args[args.index("--tick-ms") + 1] = "120000"
    port = int(args[args.index("--https-listen-port") + 1])
    db = root / "state.db"
    sql = "SELECT name FROM k3s_configmaps WHERE name LIKE 'wal-test-%' ORDER BY name"
    names = ["wal-test-first", "wal-test-second", "wal-test-last"]

    def main_file_has_both():
        # Never attach the live WAL or run a checkpoint from this observer.
        copy = root / "probe.db"
        shutil.copyfile(db, copy)
        try:
            with closing(sqlite3.connect(copy.as_uri() + "?immutable=1", uri=True)) as probe:
                return probe.execute(sql).fetchall() == [(name,) for name in names[:2]]
        except sqlite3.DatabaseError:
            # A file-only copy can race a page write. Retry with a fresh copy.
            return False

    with process(args) as proc:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root, port), "ready", proc)
        api = Api(port, root/"tls")
        with closing(api.conn):
            api.create(BASE, names[0], data={"v": names[0]})
            with closing(sqlite3.connect(db)) as reader:
                assert reader.execute("pragma journal_mode").fetchone() == ("wal",)
                reader.execute("BEGIN")
                assert reader.execute(sql).fetchall() == [(names[0],)]
                api.create(BASE, names[1], data={"v": names[1]})
                time.sleep(1.3)
                assert reader.execute(sql).fetchall() == [(names[0],)]
                assert api.call(BASE+"/"+names[1])["data"] == {"v": names[1]}
                assert not main_file_has_both()
                reader.rollback()
            until(main_file_has_both, "WAL pages copied after reader release", proc)
            api.create(BASE, names[2], data={"v": names[2]})
            proc.kill()
            proc.wait(timeout=5)
    with process(args) as proc:
        until(lambda: serving(root, port), "restart", proc)
        api = Api(port, root/"tls")
        with closing(api.conn), closing(sqlite3.connect(db)) as check:
            for name in names:
                assert api.call(BASE+"/"+name)["data"] == {"v": name}
            assert check.execute("pragma integrity_check").fetchall() == [("ok",)]
    print("PASS WAL snapshot isolation, passive checkpoint, crash restart and integrity")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp).resolve())
