"""Hold a real WAL snapshot past the auto-checkpoint and crash only the test server."""
from contextlib import closing
from pathlib import Path
import signal
import sqlite3
import tempfile
import time

from api_contracts import Api
from managed_runtime import command, process, serving, until


def check(root):
    args = command(root, "--disable-agent")
    args[args.index("--tick-ms")+1] = "5000"
    port = int(args[args.index("--https-listen-port")+1])
    path = "/api/v1/namespaces/default/configmaps"
    db = root/"state.db"
    expected = {}
    query = "SELECT count(*) FROM k3s_configmaps WHERE namespace='default' AND name LIKE 'wal-%'"
    with process(args) as server:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port), "WAL API", server)
        api = Api(port,root/"tls")
        with closing(api.conn), closing(sqlite3.connect(db,timeout=5)) as reader:
            assert reader.execute("PRAGMA journal_mode").fetchone() == ("wal",)
            page_size, = reader.execute("PRAGMA page_size").fetchone()
            reader.execute("BEGIN")
            assert reader.execute(query).fetchone() == (0,)
            for i in range(128):
                name = f"wal-{i}"
                data = {"key": str(i)+"x"*1024}
                obj = api.create(path,name,data=data)
                meta = obj["metadata"]
                expected[name] = (data,meta["uid"],meta["resourceVersion"])
                if i % 32 == 31:
                    time.sleep(.3)
            assert reader.execute(query).fetchone() == (0,)
            with closing(sqlite3.connect(db,timeout=5)) as current:
                assert current.execute(query).fetchone() == (len(expected),)
            size = (root/"state.db-wal").stat().st_size
            assert size >= 32 + 1000*(page_size+24),size
            server.kill()
            assert server.wait(timeout=5) == -signal.SIGKILL
            # Restart while the old read transaction still pins the log.
            with process(args) as restarted:
                until(lambda: serving(root,port),"WAL recovery",restarted)
                assert reader.execute(query).fetchone() == (0,)
                reader.rollback()
                assert reader.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
                assert reader.execute(query).fetchone() == (len(expected),)
                recovered = Api(port,root/"tls")
                with closing(recovered.conn):
                    for name,original in expected.items():
                        obj = recovered.call(path+"/"+name)
                        meta = obj["metadata"]
                        assert (obj["data"],meta["uid"],meta["resourceVersion"]) == original,name
                    recovered.create(path,"wal-after",data={"key":"after"})
    print("PASS pinned reader, WAL bytes",size,"SIGKILL, 128 ConfigMaps, revisions and post-restart write")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="wal-recovery-",dir="/tmp") as tmp:
        check(Path(tmp))
