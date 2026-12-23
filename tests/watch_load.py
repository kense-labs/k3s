"""Fan out a single committed change to twelve independent TLS watches."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import json
import sqlite3
import tempfile
import threading
import time

from watch_contracts import Api, DEPS, SPEC, command, process, serving, until


def check(root, *, slow_heartbeat=False):
    args = command(root,"--container-runtime-endpoint",root/"absent.sock")
    args[args.index("--tick-ms")+1] = "120000"
    port = int(args[args.index("--https-listen-port")+1])
    count = 12
    connected = threading.Event()
    handshakes = threading.Semaphore(0)
    ready = threading.Barrier(count+1,timeout=25)
    with process(args) as server:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",server)
        writer = Api(port,root/"tls")
        with closing(writer.conn), ThreadPoolExecutor(count) as workers:
            deployment = writer.create(DEPS,"observed",spec=SPEC)
            uid = deployment["metadata"]["uid"]
            cursor = writer.call(DEPS)["metadata"]["resourceVersion"]
            with closing(sqlite3.connect(root/"state.db")) as db:
                db.execute("""CREATE TRIGGER block_rv BEFORE UPDATE ON k3s_seq
                           BEGIN SELECT RAISE(IGNORE); END""")
                try:
                    try:
                        db.execute("UPDATE k3s_deployments SET observed_generation=1 WHERE id=?",(uid,))
                    except sqlite3.IntegrityError as exc:
                        assert "cannot advance deployment revision" in str(exc)
                    else:
                        raise AssertionError("unversioned Deployment status write succeeded")
                    assert db.execute("SELECT observed_generation FROM k3s_deployments WHERE id=?",
                                      (uid,)).fetchone()==(0,)
                finally:
                    db.rollback()
                    db.execute("DROP TRIGGER block_rv")
                if slow_heartbeat:
                    # Hold a later write in the same explicit reconciliation
                    # open across several 50 ms polls. Readers can still see
                    # the already committed Deployment in WAL mode.
                    db.executescript("""
                        CREATE TABLE heartbeat_probe(total INTEGER);
                        CREATE TRIGGER slow_node BEFORE UPDATE OF rv ON k3s_nodes
                        WHEN NEW.rv > (SELECT rv FROM k3s_deployments WHERE name='observed')
                        BEGIN
                            INSERT INTO heartbeat_probe
                            SELECT sum(i) FROM (
                                WITH RECURSIVE delay(i) AS (
                                    VALUES(1) UNION ALL SELECT i+1 FROM delay WHERE i<800000
                                ) SELECT i FROM delay
                            );
                        END;
                    """)
            assert writer.call(DEPS)["metadata"]["resourceVersion"] == cursor

            # Instrumented TLS handshakes may outlive the writer's idle
            # connection. Reconnect once before writing, never retry a POST.
            writer.conn.close()

            def watch():
                reader = Api(port,root/"tls")
                with closing(reader.conn):
                    reader.call("/version")
                    # Start bounded watches together after all TLS handshakes.
                    handshakes.release()
                    while not connected.wait(.5):
                        reader.call("/version")
                    reader.conn.request("GET",DEPS+"?fieldSelector=metadata.name%3Dobserved"
                                        "&watch=1&resourceVersion="+cursor)
                    ready.wait()
                    response = reader.conn.getresponse()
                    event = json.loads(response.read())
                    assert response.status == 200 and event["type"]=="MODIFIED"
                    assert event["object"]["metadata"]["uid"] == uid
                    assert event["object"]["status"]["observedGeneration"]==1
                    return event["object"]["metadata"]["resourceVersion"]

            futures = [workers.submit(watch) for _ in range(count)]
            deadline = time.monotonic()+25
            try:
                for _ in range(count):
                    if not handshakes.acquire(timeout=max(0,deadline-time.monotonic())):
                        raise TimeoutError("watch TLS setup did not finish")
            finally:
                connected.set()
            ready.wait()
            time.sleep(.15)
            assert not any(f.done() for f in futures)
            start = time.monotonic()
            writer.call("/k3s/reconcile","POST")
            revisions = {f.result(timeout=4) for f in futures}
            elapsed = time.monotonic()-start
            current = writer.call(DEPS)["metadata"]["resourceVersion"]
            assert revisions == {current}, dict(cursor=cursor, watches=sorted(revisions),
                                                collection=current, elapsed_s=elapsed)
            assert int(next(iter(revisions))) > int(cursor)
            if slow_heartbeat:
                with closing(sqlite3.connect(root/"state.db")) as db:
                    assert db.execute("SELECT total FROM heartbeat_probe").fetchall() == [(320000400000,)]
                    dep_rv, = db.execute("SELECT rv FROM k3s_deployments WHERE id=?", (uid,)).fetchone()
                    assert int(cursor) < dep_rv < int(current)
                print(f"PASS delayed heartbeat after Deployment {dep_rv}, collection {current}")
            print(f"PASS rollback on missing revision and {count} watchers converged in {elapsed:.3f}s")


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="k3-watch-load-") as tmp:
        check(Path(tmp))
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="k3-watch-delay-") as tmp:
        check(Path(tmp),slow_heartbeat=True)
