"""Test two distinct Linux builds against the same isolated store, including rollback."""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

from managed_runtime import Api, BIN, ENV, RUN, command, count, free_port, process, serving, until, wait_for

NS = "/api/v1/namespaces/default/"


def check_guest(root, api, step):
    name = f"reader-{step}"
    pod = NS+"pods/"+name
    guest = dict(name="main", image="alpine:3.10", command=["/bin/sleep", "120"],
                 volumeMounts=[dict(name="disk", mountPath="/data")])
    volume = dict(name="disk", persistentVolumeClaim=dict(claimName="upgrade"))
    api.create(NS+"pods", name, spec=dict(containers=[guest], volumes=[volume]))
    wait_for(api, pod, "Running")
    api.call(NS+"persistentvolumeclaims/upgrade", "DELETE", status=(409,))
    def execute(*args):
        return subprocess.check_output([os.getenv("KUBECTL") or "kubectl", "--kubeconfig",
                                        root/"kubeconfig.yaml", "-n", "default", "exec", name,
                                        "--", *args], timeout=10)

    assert execute("/bin/cat", "/data/sub/item") == b"baseline"
    # A database snapshot must not roll the separately backed PVC data back.
    marker = "/data/sub/guest"
    if step:
        assert execute("/bin/cat", marker) == str(step-1).encode()
    execute("/bin/sh", "-c", f"printf %s {step} > {marker}")
    assert execute("/bin/cat", marker) == str(step).encode()
    api.call(pod, "DELETE")
    wait_for(api, pod, None)
    assert count(str(root/"krun/cri.sock")) == 0
    print(f"PASS stage {step} guest read/write, in-use PVC protection and CRI cleanup")


def check(root, previous):
    hashes = [hashlib.sha256(binary.read_bytes()).hexdigest() for binary in (previous, BIN)]
    assert hashes[0] != hashes[1], "baseline and candidate must differ"
    print("baseline and candidate", *hashes)
    db_path = root/"state.db"
    subprocess.run([RUN, "cri", "load", os.environ["K3S_ALPINE_TAR"], "--tag", "alpine:3.10",
                    "--state-dir", root/"krun"], check=True, timeout=30)
    saved = {}
    extra = NS+"configmaps/new-build"
    claims = NS+"persistentvolumeclaims"
    claim = claims+"/upgrade"
    for step, binary in enumerate((previous, BIN, previous, BIN, BIN)):
        if step == 4:
            snapshot, = (root/"snapshots").iterdir()
            subprocess.run([BIN,"etcd-snapshot","restore","--data-dir",root,"--name",snapshot,
                            "--db",db_path],check=True,timeout=15,env=ENV)
        args = command(root,"--dns-port",str(free_port()))
        args[0] = binary
        port = int(args[args.index("--https-listen-port")+1])
        with process(args) as server:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",server)
            api = Api(port,root/"tls")
            with closing(api.conn):
                if step == 0:
                    for resource, value in (("configmaps","sample"),("secrets","c2FtcGxl")):
                        obj = api.create(NS+resource,"baseline",data={"key":value})
                        assert obj["data"]["key"] == value
                        saved[NS+resource+"/baseline"] = obj
                    pvc = api.create(claims,"upgrade",spec={"resources":{"requests":{"storage":"1Mi"}}})
                    api.call("/k3s/reconcile","POST")
                    saved[claim] = api.call(claim)
                    assert saved[claim]["status"]["phase"]=="Bound"
                    backing = root/"storage"/("default_upgrade_"+pvc["metadata"]["uid"])
                    (backing/"sub").mkdir()
                    (backing/"sub/item").write_text("baseline")
                # Snapshots restore the database. The backing directory stays on disk.
                assert (backing/"sub/item").read_text()=="baseline"
                for path, obj in saved.items():
                    assert api.call(path) == obj, path
                check_guest(root, api, step)
                if step == 1:
                    added = api.create(NS+"configmaps","new-build",data={"phase":"candidate"})
                elif step in (2,3):
                    assert api.call(extra) == added
                elif step == 4:
                    api.call(extra,status=(404,))
                    api.call(claim,"DELETE")
                    api.call("/k3s/reconcile","POST")
                    assert not backing.exists()
        with closing(sqlite3.connect(db_path)) as db:
            assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        if step == 0:
            subprocess.run([previous,"etcd-snapshot","save","--data-dir",root,"--name","baseline"],
                           check=True,timeout=15,env=ENV)
    print("PASS upgrade, downgrade, re-upgrade, snapshot restore, PVC continuity and reclaim, object identity and SQLite integrity")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="k3-upgrade-") as tmp:
        check(Path(tmp),Path(sys.argv[1]).resolve())
