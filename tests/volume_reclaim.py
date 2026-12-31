"""Private Alpine or static guest mount with a real CRI surviving API restarts."""
from contextlib import closing, contextmanager
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import argparse

from managed_runtime import Api, ENV, RUN, command, count, free_port, process, serving, until, wait_for
from run_cri_e2e import prepare_image


@contextmanager
def timed_phase(name):
    started = time.monotonic()
    try:
        yield
    finally:
        print(f"PVC {name} elapsed_s={time.monotonic()-started:.3f}", flush=True)


def check(root, static, managed=False):
    if managed:
        state = root / "krun"
        sock = str(state / "cri.sock")
        if static:
            tag = prepare_image(root)
            image = root / "demo.tar"
        else:
            tag = "alpine:3.10"
            image = os.environ["K3S_ALPINE_TAR"]
        subprocess.run([RUN, "cri", "load", image, "--tag", tag, "--state-dir", state],
                       check=True, timeout=30)
        # Only image import can use external binaries. All servers must
        # start the gateway and guest runtime embedded in this K3s build.
        ENV.update(KRUN_BIN=str(root / "missing"), KRUN_KNIX_BIN=str(root / "missing"))
        args = command(root, "--dns-port", str(free_port()))
    else:
        endpoint = os.environ["K3S_TEST_CRI"]
        sock = endpoint.removeprefix("unix://")
        args = command(root, "--container-runtime-endpoint", endpoint)
    args[args.index("--tick-ms")+1] = "120000"
    port = int(args[args.index("--https-listen-port")+1])
    namespace = "/api/v1/namespaces/volumes"
    claims = namespace+"/persistentvolumeclaims"
    pods = namespace+"/pods"
    path = pods+"/holder"

    @contextmanager
    def running():
        with process(args) as server:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",server)
            api = Api(port,root/"tls")
            with closing(api.conn), closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
                yield api,db,server

    def tick():
        api.call("/k3s/reconcile","POST")

    immediate = "reclaim-immediate"

    def claim(deferred=False):
        request = {"resources":{"requests":{"storage":"32Mi"}}}
        if not deferred:
            request["storageClassName"] = immediate
        item = api.create(claims,"disk",spec=request)
        tick()
        uid = item["metadata"]["uid"]
        backing = root/"storage"/("volumes_disk_"+uid)
        current = api.call(claims+"/disk")
        if deferred:
            assert current["status"]["phase"] == "Pending" and not backing.exists(), current
        else:
            assert current["status"]["phase"] == "Bound" and backing.is_dir(), current
        return backing

    def pending():
        return db.execute("SELECT COUNT(*) FROM k3s_pvc_reclaims").fetchone()[0]

    def run(*cmd):
        if static:
            cmd = ["/bin/hello",Path(cmd[0]).name,*(arg for arg in cmd[1:] if arg != "-1")]
        return subprocess.check_output([os.getenv("KUBECTL") or "kubectl","--kubeconfig",root/"kubeconfig.yaml",
                                        "-n","volumes","exec","holder","--",*cmd],timeout=10,text=True)

    with running() as (api,db,server):
        api.create("/api/v1/namespaces","volumes")
        assert api.call("/k3s/ddd")["pvc_delete_preconditions"] is True
        # The default local-path class waits for scheduling. Replacements and
        # bulk claims below need backing directories before any Pod exists.
        api.create("/apis/storage.k8s.io/v1/storageclasses", immediate,
                   provisioner="rancher.io/local-path", volumeBindingMode="Immediate",
                   reclaimPolicy="Delete")
        old = claim(deferred=True)
        guest = dict(name="main",image="alpine:3.10",command=["/bin/sh","-c"],
                     args=["mkdir -p /data/sub/inner && echo keep > /data/sub/inner/item && echo live > /data/msg && sleep 120"],
                     volumeMounts=[dict(name="v",mountPath="/data")])
        if static:
            guest.update(image="krun-demo:test",command=["/bin/hello"],args=[])
        spec = dict(containers=[guest],volumes=[dict(name="v",persistentVolumeClaim=dict(claimName="disk"))])
        api.create(pods,"holder",spec=spec)
        with timed_phase("initial holder startup"):
            wait_for(api,path,"Running")
        assert api.call(claims+"/disk")["status"]["phase"] == "Bound" and old.is_dir()
        until((old/"msg").exists,"mounted write",server)
        names = run("/bin/ls","-1","/").splitlines()
        required = {"data","bin"} if static else {"data","bin","etc","usr","tmp"}
        assert sorted(run("/bin/ls","-1","/data").splitlines())==["msg","sub"]
        if not static:
            (old/".stamp").write_text("hidden")
            assert sorted(run("/bin/ls","-1A","/data").splitlines())==[".stamp","msg","sub"]
            assert sorted(run("/bin/ls","-1a","/data/sub").splitlines())==[".","..","inner"]
        api.call(claims+"/disk","DELETE",status=(409,))
        assert run("/bin/cat","/data/msg","/data/sub/inner/item")=="live\nkeep\n" and not pending()
        api.call(path,"DELETE")
        api.call(claims+"/disk","DELETE",status=(409,))
        wait_for(api,path,None)
        assert count(sock)==0
        db.execute("CREATE TRIGGER fail_queue BEFORE INSERT ON k3s_pvc_reclaims BEGIN SELECT RAISE(ABORT,'test'); END")
        api.call(claims+"/disk","DELETE",status=(500,))
        assert api.call(claims+"/disk")["status"]["phase"]=="Bound" and not pending()
        db.execute("DROP TRIGGER fail_queue")

    with running() as (api,db,server):
        assert api.call(claims+"/disk")["status"]["phase"]=="Bound" and not pending()
        disk = claims+"/disk"
        meta = api.call(disk)["metadata"]
        expected = {k:meta[k] for k in ("uid","resourceVersion")}
        for invalid in (False, {"uid":""}, {"uid":1}, {"resourceVersion":0}):
            api.call(disk,"DELETE",{"preconditions":invalid},(422,))
        for stale in ({"uid":"other"}, {"resourceVersion":"0"}, dict(expected,resourceVersion="0")):
            api.call(disk,"DELETE",{"preconditions":stale},(409,))
        assert api.call(disk)["metadata"]==meta and not pending()
        api.call(disk,"DELETE",{"preconditions":expected})
        assert pending()==1 and (old/"msg").exists()
        server.kill()
        server.wait(timeout=5)
        if managed:
            # The orphaned gateway observes parent exit asynchronously.
            until(lambda: not Path(sock).exists(), "gateway shutdown after server crash")

    with running() as (api,db,server):
        # Hold the old item across recreation and verify path mismatch defers cleanup.
        other = root/"other"
        other.mkdir()
        sentinel = other/"untouched"
        sentinel.write_text("keep")
        uid = db.execute("SELECT id FROM k3s_pvc_reclaims").fetchone()[0]
        db.execute("UPDATE k3s_pvc_reclaims SET id='invalid'")
        tick()
        assert pending()==1 and (old/"msg").read_text()=="live\n"
        db.execute("UPDATE k3s_pvc_reclaims SET id=?,host_path=?",(uid,str(other)))
        new = claim()
        assert new!=old and old.exists() and pending()==1
        replacement = api.call(disk)["metadata"]
        assert replacement["uid"]!=expected["uid"]
        api.call(disk,"DELETE",{"preconditions":expected},(409,))
        api.call(disk,"DELETE",{"preconditions":dict(expected,resourceVersion=replacement["resourceVersion"])},(409,))
        assert api.call(disk)["metadata"]==replacement and pending()==1
        print("  [OK] PVC delete preconditions reject stale revisions and same-name replacement")
        (new/"new").write_text("new")
        db.execute("UPDATE k3s_pvc_reclaims SET host_path=?",(str(old),))
        # A line-delimited directory listing cannot represent this filename.
        unusual = old/"part\nend"
        unusual.write_text("retain")
        tick()
        assert pending()==1 and unusual.read_text()=="retain"
        unusual.unlink()
        if os.geteuid() != 0:
            locked = old/"locked"
            locked.mkdir()
            (locked/"keep").write_text("retry")
            locked.chmod(0o555)
            try:
                tick()
                assert pending()==1 and (locked/"keep").read_text()=="retry"
            finally:
                locked.chmod(0o755)
        (old/"sub").mkdir(exist_ok=True)
        (old/"sub/link").symlink_to(other,target_is_directory=True)
        db.execute("CREATE TRIGGER lose_ack BEFORE DELETE ON k3s_pvc_reclaims BEGIN SELECT RAISE(ABORT,'test'); END")
        tick()
        assert not old.exists() and pending()==1 and sentinel.read_text()=="keep"
        db.execute("DROP TRIGGER lose_ack")
        tick()
        assert not pending() and (new/"new").read_text()=="new"
        api.create(pods,"holder",spec=spec)
        wait_for(api,path,"Running")
        until((new/"msg").exists,"second mounted write",server)
        # Namespace purge must keep a mounted claim until the Pod is gone.
        # Make the first reclaim retryable so enqueue and ack are both observable
        # even if the controller performs both in one reconciliation pass.
        hold = new/"pending\nreclaim"
        hold.write_text("retain")
        api.call(namespace,"DELETE")
        assert pending()==0 and new.is_dir() and (new/"msg").read_text()=="live\n"
        assert db.execute("SELECT id FROM k3s_pvcs WHERE namespace='volumes' AND name='disk'").fetchall()==[(replacement["uid"],)]
        wait_for(api,namespace,None)
        assert pending()==1 and new.exists() and hold.read_text()=="retain"
        assert db.execute("SELECT id FROM k3s_pvc_reclaims").fetchall()==[(replacement["uid"],)]
        hold.unlink()
        tick()
        assert not new.exists() and not pending() and count(sock)==0
        assert db.execute("PRAGMA integrity_check").fetchall()==[("ok",)]

        # One bad volume must not block other claims from the same namespace.
        api.create("/api/v1/namespaces","volumes")
        roots = []
        for i in range(64):
            name = f"bulk{i}"
            obj = api.create(claims,name,spec={"storageClassName":immediate,"resources":{"requests":{"storage":"1Mi"}}})
            roots.append(root/"storage"/("volumes_"+name+"_"+obj["metadata"]["uid"]))
        tick()
        assert all(d.is_dir() for d in roots)
        for d in roots:
            sub = d
            for i in range(16):
                sub = sub/"a"
                sub.mkdir()
                (sub/".hidden").write_text("test")
        outside = root/"sentinel"
        outside.mkdir()
        (outside/"keep").write_text("keep")
        api.call(namespace,"DELETE")
        assert pending()==64
        restore = root/"hold"
        roots[0].rename(restore)
        roots[0].symlink_to(outside,target_is_directory=True)
        # Fail the second acknowledgement after one delete already succeeded.
        # The batch must roll back even though the filesystem work is durable.
        db.execute("CREATE TRIGGER lose_second_ack BEFORE DELETE ON k3s_pvc_reclaims "
                   "WHEN (SELECT count(*) FROM k3s_pvc_reclaims)=63 "
                   "BEGIN SELECT RAISE(ABORT,'test'); END")
        with timed_phase("nested deletion and acknowledgement rollback"):
            tick()
        assert pending()==64 and not any(d.exists() for d in roots[1:])
        db.execute("DROP TRIGGER lose_second_ack")
        with timed_phase("absent directory acknowledgement"):
            tick()
        assert pending()==1 and not any(d.exists() for d in roots[1:])
        assert (outside/"keep").read_text()=="keep"
        roots[0].unlink()
        restore.rename(roots[0])
        with timed_phase("restored root retry"):
            tick()
        assert not pending() and not any(d.exists() for d in roots)
        assert db.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
        wait_for(api,namespace,None)
        assert count(sock)==0
    print("PASS 64 PVCs with nested files, root symlink deferred and retried")
    print("PASS PVC listing, in-use conflict, rollback, restart, replacement, nested reclaim and namespace cleanup")
    assert required<=set(names) and names.count("data")==1,("guest root listing",names)
    print("PASS guest root listing")


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--static", action="store_true", help="use volume_guest.c as K3S_GUEST_ELF")
    parser.add_argument("--managed", action="store_true", help="use the embedded krun and knix")
    options = parser.parse_args()
    if options.managed and options.static and not os.getenv("K3S_GUEST_ELF"):
        parser.error("--static --managed requires K3S_GUEST_ELF built from tests/volume_guest.c")
    if options.managed and not options.static and not os.getenv("K3S_ALPINE_TAR"):
        parser.error("--managed requires K3S_ALPINE_TAR")
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="pvc-") as tmp:
        check(Path(tmp),options.static,options.managed)
