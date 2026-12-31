"""A failed foreground mark must not leave a live Pod without its Job."""
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time

from cri_inventory import count
from enterprise_multinode_contracts import api_json, wait_ready
from managed_runtime import command, process

JOBS = "/apis/batch/v1/namespaces/default/jobs"
PODS = "/api/v1/namespaces/default/pods"
TRACKER = "batch.kubernetes.io/job-tracking"


def exercise(root):
    token = secrets.token_hex(24)
    args = command(root, "--disable-agent", "--disable-scheduler", "--node-ip", "127.0.0.1",
                   "--node", "local", "--token", token, "--dns-port", "0", "--ingress-port", "0")
    args[args.index("--tick-ms")+1] = "120000"
    port = int(args[args.index("--https-listen-port")+1])
    ca = root / "tls/server-ca.crt"

    def call(method, path, body=None, expected=(200,)):
        return api_json(port, method, path, token, body, expected=expected, ca_path=ca)[1]

    with process(args):
        wait_ready(port, token, ca)
        with closing(sqlite3.connect(root / "state.db", isolation_level=None)) as db:
            for name, collection in (("named", False), ("selected", True)):
                job = call("POST", JOBS, {
                    "apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": name},
                    "spec": {"completions": 2, "parallelism": 2, "template": {"spec": {
                        "restartPolicy": "Never", "containers": [{"name": "main", "image": "alpine:3.10"}]}}}
                }, (201,))
                uid = job["metadata"]["uid"]
                path = JOBS + "/" + name
                target = JOBS + "?fieldSelector=metadata.name%3D" + name if collection else path
                call("POST", "/k3s/reconcile")

                def children():
                    return db.execute("SELECT id,version,rv,template_extra,deletion_timestamp_ms FROM k3s_pods "
                                      "WHERE owner_uid=? ORDER BY id", (uid,)).fetchall()

                original = children()
                assert len(original) == 2 and all(p[-1] == 0 for p in original), original
                assert all(TRACKER in json.loads(p[-2])["_userFinalizers"] for p in original)
                db.execute("""CREATE TRIGGER reject_second_mark BEFORE UPDATE OF deletion_timestamp_ms ON k3s_pods
                              WHEN NEW.deletion_timestamp_ms>0 AND EXISTS (
                                SELECT 1 FROM k3s_pods WHERE owner_uid=NEW.owner_uid AND deletion_timestamp_ms>0)
                              BEGIN SELECT RAISE(IGNORE); END""")
                call("DELETE", target, expected=(409,))
                assert children() == original
                assert call("GET", path)["metadata"]["uid"] == uid
                db.execute("DROP TRIGGER reject_second_mark")
                db.execute("CREATE TRIGGER reject_parent BEFORE DELETE ON k3s_jobs BEGIN SELECT RAISE(ABORT,'busy'); END")
                call("DELETE", target, expected=(500,))
                assert children() == original
                assert call("GET", path)["metadata"]["uid"] == uid
                db.execute("DROP TRIGGER reject_parent")
                if collection:
                    # A Pod may already have a pending deletion. Only release
                    # the Job's own tracker. Keep even deeply nested metadata.
                    nested = ["opaque"]
                    for _ in range(26):
                        nested = [nested]
                    extra = json.loads(original[0][-2])
                    extra.update(_userFinalizers=["example.com/hold", TRACKER, "example.com/other"],
                                 nested=nested)
                    db.execute("UPDATE k3s_pods SET template_extra=? WHERE id=?",
                               (json.dumps(extra, separators=(",", ":")), original[0][0]))
                    child = db.execute("SELECT name FROM k3s_pods WHERE id=?", (original[0][0],)).fetchone()[0]
                    call("DELETE", PODS + "/" + child, expected=(200, 202))
                    marked = children()
                    assert marked[0][-1] > 0
                    previous = json.loads(marked[0][-2])
                    assert previous["nested"] == nested
                    assert previous["_userFinalizers"] == extra["_userFinalizers"]
                    # The independent Pod DELETE advances generation. The
                    # subsequent Job DELETE may remove only its own tracker.
                    extra["_podGen"] = extra.get("_podGen", 1) + 1
                    assert previous == extra
                    db.execute("""CREATE TRIGGER reject_release BEFORE UPDATE OF template_extra ON k3s_pods
                                  WHEN OLD.deletion_timestamp_ms>0 BEGIN SELECT RAISE(IGNORE); END""")
                    call("DELETE", target, expected=(409,))
                    assert children() == marked and call("GET", path)["metadata"]["uid"] == uid
                    db.execute("DROP TRIGGER reject_release")
                call("DELETE", target)
                call("GET", path, expected=(404,))
                after = children()
                assert len(after) == 2 and all(p[-1] > 0 for p in after), after
                assert all(TRACKER not in json.loads(p[-2]).get("_userFinalizers", []) for p in after)
                if collection:
                    previous["_userFinalizers"].remove(TRACKER)
                    assert json.loads(after[0][-2]) == previous
                print("PASS Job deletion rollback and retry", name)

            # Simulate same-name recreation between the collection inventory
            # and the second per-Job transaction. The stale UID must not win.
            for name in ("first", "recreated"):
                call("POST", JOBS, {
                    "apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": name},
                    "spec": {"suspend": True, "template": {"spec": {"restartPolicy": "Never",
                             "containers": [{"name": "main", "image": "alpine:3.10"}]}}}
                }, (201,))
            replacement = "job_" + secrets.token_hex(18)
            db.execute(f"""CREATE TRIGGER replace_next_job AFTER DELETE ON k3s_jobs
                           WHEN OLD.name='first' BEGIN
                           UPDATE k3s_jobs SET id='{replacement}' WHERE name='recreated'; END""")
            call("DELETE", JOBS, expected=(409,))
            call("GET", JOBS + "/first", expected=(404,))
            assert call("GET", JOBS + "/recreated")["metadata"]["uid"] == replacement
            db.execute("DROP TRIGGER replace_next_job")
            call("DELETE", JOBS + "/recreated")
            assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            print("PASS stale collection cannot delete a same-name replacement")


def running_job(root):
    endpoint = os.environ["K3S_TEST_CRI"]
    sock = endpoint.removeprefix("unix://")
    token = secrets.token_hex(24)
    args = command(root, "--container-runtime-endpoint", endpoint, "--node-ip", "127.0.0.1",
                   "--node", "job-retire", "--token", token, "--dns-port", "0", "--ingress-port", "0")
    port = int(args[args.index("--https-listen-port")+1])
    ca = root / "tls/server-ca.crt"

    def call(method, path, body=None, expected=(200,)):
        return api_json(port, method, path, token, body, expected=expected, ca_path=ca)[1]

    with process(args):
        wait_ready(port, token, ca)
        call("POST", JOBS, {
            "apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "active"},
            "spec": {"template": {"spec": {"restartPolicy": "Never", "containers": [
                {"name": "main", "image": "alpine:3.10", "command": ["/bin/sh", "-c"],
                 "args": ["sleep 120"]}]}}}
        }, (201,))
        for _ in range(30):
            call("POST", "/k3s/reconcile")
            items = call("GET", PODS)["items"]
            if len(items) == 1 and items[0]["status"]["phase"] == "Running":
                break
            time.sleep(.2)
        else:
            raise AssertionError("Job never started")
        assert TRACKER in items[0]["metadata"]["finalizers"] and count(sock) > 0
        call("DELETE", JOBS + "/active")
        for _ in range(15):
            call("POST", "/k3s/reconcile")
            if not call("GET", PODS)["items"] and count(sock) == 0:
                break
            time.sleep(.25)
        else:
            raise AssertionError("deleted Job retained a Pod or CRI resources")
        print("PASS active Job retired with zero Pods, containers and sandboxes")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="job-retire-", dir="/tmp") as tmp:
        exercise(Path(tmp))
    with tempfile.TemporaryDirectory(prefix="job-active-", dir="/tmp") as tmp:
        running_job(Path(tmp))
