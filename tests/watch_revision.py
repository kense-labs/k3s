"""Reproduce object watch handoff after global revisions exceed retention."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile

from api_contracts import data_writes
from watch_contracts import Api, DEPS, SPEC, command, process, serving, until


def check(root):
    args = command(root, "--container-runtime-endpoint", root/"absent.sock")
    args[args.index("--tick-ms")+1] = "120000"
    port = int(args[args.index("--https-listen-port")+1])
    with process(args) as server:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root, port), "API", server)
        api = Api(port, root/"tls")
        with closing(api.conn), closing(sqlite3.connect(root/"state.db", isolation_level=None)) as db:
            # With the controller idle, also check exact adjacent ConfigMap revisions.
            data_writes(api, "default", db, interleave=False)
            data_writes(api, "default", db, interleave=True)
            # A different Deployment with the same object version is already too old.
            api.create(DEPS, "old", spec=SPEC)
            db.execute("UPDATE k3s_seq SET rv=rv+20000 WHERE id=1")
            obj = api.create(DEPS, "current", spec=SPEC)
            version = obj["metadata"]["resourceVersion"]
            api.call("/k3s/reconcile", "POST")
            def stream(name, rv):
                return (DEPS + "?watch=true&timeoutSeconds=1&fieldSelector=metadata.name%3D"
                        + name + "&resourceVersion=" + rv)
            event = api.call(stream("current", version))
            assert event["type"] == "MODIFIED", event
            assert event["object"]["metadata"]["uid"] == obj["metadata"]["uid"]
            assert event["object"]["status"]["observedGeneration"] == 1
            for name in ("missing", "old"):
                assert api.call(stream(name, version), status=(410,))["reason"] == "Expired"
            db.execute("UPDATE k3s_seq SET rv=rv+20000 WHERE id=1")
            assert api.call(stream("current", version), status=(410,))["reason"] == "Expired"
    print("PASS retained Deployment cursor after 20000 writes, selector isolation and stale rejection")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="k3-rv-") as tmp:
        check(Path(tmp))
