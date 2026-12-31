"""Check private gateway ownership with real k3s, krun, knix and an OCI guest."""
from contextlib import contextmanager, closing
import http.client
import json
import ssl
import sqlite3
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import tempfile
import time

from api_contracts import Api, wait_for, exec_contract
from worker_delivery import delivery_proxy
from gateway_stop import repeated_stop
from run_cri_e2e import ROOT, KRUN, prepare_image
from cri_inventory import count, cleanup_test_sandboxes, stage_created, remove_staged

BIN = Path(os.environ.get("K3S_BIN",ROOT/"build/k3s")).resolve()
RUN = Path(os.environ.get("KRUN_BIN",KRUN/"build/krun")).resolve()
ENV = dict(os.environ, KRUN_BIN=str(RUN))
ENV.setdefault("KRUN_KNIX_BIN",str(ROOT.parent/"knix/build/knix"))
ENV.pop("KRUN_DNS_PROXY",None)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]


def until(check, label, proc=None):
    deadline = time.monotonic()+30
    while time.monotonic() < deadline:
        if proc is not None:
            assert proc.poll() is None, (label,proc.returncode)
        if check():
            return
        time.sleep(.05)
    raise AssertionError(label)


def command(root, *extra):
    return [BIN,"server","--data-dir",root,"--https-listen-port",str(free_port()),"--tick-ms","200",*extra]


def reject(args, expected):
    result = subprocess.run(args,env=ENV,capture_output=True,timeout=15)
    assert result.returncode > 0 and expected in result.stderr,(result.returncode,result.stderr)


@contextmanager
def process(args, *, shutdown_timeout=8, private_group=False):
    if private_group:
        # knix can start a separate process group. Don't let a surviving
        # worker retain the caller's stdout/stderr pipe after probe shutdown.
        with tempfile.TemporaryFile() as log:
            try:
                with managed_child(args, shutdown_timeout, True, log) as proc:
                    yield proc
            finally:
                size = log.tell()
                print(os.pread(log.fileno(), min(size, 8192), max(0, size-8192)).decode(errors='replace'), end='')
    else:
        with managed_child(args, shutdown_timeout, False, None) as proc:
            yield proc


@contextmanager
def managed_child(args, shutdown_timeout, private_group, log):
    proc = subprocess.Popen(args, env=ENV, start_new_session=private_group, stdout=log, stderr=log)
    try:
        yield proc
    finally:
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    result = proc.wait(shutdown_timeout)
                    assert result == 0, result
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
        finally:
            # A private probe's descendants may outlive the server and keep
            # the Make caller's output pipe open. Never signal a shared group.
            if private_group:
                stop_probe_group(proc.pid)


def stop_probe_group(pgid):
    try:
        os.killpg(pgid, signal.SIGTERM)
        for _ in range(40):
            time.sleep(.05)
            os.killpg(pgid, 0)
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def doctor(root):
    result = subprocess.run([BIN,"doctor","--data-dir",root],capture_output=True,env=ENV,timeout=8)
    return result.returncode == 0 and b"RuntimeReady=true NetworkReady=true" in result.stdout


def finish_response(conn):
    # Read remaining window updates to avoid a reset on Linux.
    try:
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        return
    conn.settimeout(5)
    while conn.recv(4096):
        pass


def readiness_failures(root):
    state = root/"krun"
    knix, = state.glob("bin-*/knix")
    absent = knix.with_name("detached")
    knix.rename(absent)
    try:
        check = subprocess.run([BIN,"check-config","--data-dir",root],env=ENV,
                               capture_output=True,timeout=8)
        assert check.returncode == 1 and b"RuntimeReady=false NetworkReady=false" in check.stdout
        assert b"STATUS: fail" in check.stdout
    finally:
        absent.rename(knix)
    assert doctor(root)

    # Relay Version from the real gateway. Change only the runtime name or
    # close the next connection before the Status response can arrive.
    path = root/"relay.sock"
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(5)
        for wrong,reason in ((True,b"krun CRI v1 required"),(False,b"[FAIL] CRI Status")):
            with subprocess.Popen([BIN,"check-config","--container-runtime-endpoint",path],
                                  env=ENV,stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as cmd:
                client,_ = listener.accept()
                with client, socket.socket(socket.AF_UNIX) as gateway:
                    gateway.connect(str(state/"cri.sock"))
                    changed = False
                    while True:
                        ready = select.select([client,gateway],[],[],5)[0]
                        assert ready
                        if client in ready:
                            data = client.recv(65536)
                            if not data:
                                break
                            gateway.sendall(data)
                        if gateway in ready:
                            header = gateway.recv(9,socket.MSG_WAITALL)
                            assert len(header) == 9
                            payload = gateway.recv(int.from_bytes(header[:3],"big"),socket.MSG_WAITALL)
                            if wrong and header[3] == 0 and b"krun" in payload:
                                payload = payload.replace(b"krun",b"test",1)
                                changed = True
                            client.sendall(header+payload)
                            if header[3] == 1 and header[4] & 1:
                                break
                    finish_response(client)
                assert changed == wrong
                if not wrong:
                    status,_ = listener.accept()
                    with status:
                        finish_response(status)
                output,_ = cmd.communicate(timeout=8)
                assert cmd.returncode == 1 and reason in output and b"STATUS: fail" in output, output
    assert doctor(root)
    print("  [OK] missing knix, foreign CRI identity, interrupted Status and gateway recovery")


def serving(root, port):
    # CRI readiness can precede the API listener during recovery.
    try:
        api = Api(port,root/"tls")
        try:
            return bool(api.call("/version")["gitVersion"])
        finally:
            api.conn.close()
    except ConnectionRefusedError:
        return False


def child_of(parent):
    pairs = subprocess.check_output(["ps","-A","-o","pid=,ppid="],text=True)
    children = [int(pid) for pid,ppid in map(str.split,pairs.splitlines()) if int(ppid)==parent.pid]
    assert len(children)==1, children
    return children[0]


# These two probes need the original Pod binding after the node lease
# expires. Tolerate eviction only for the simulated unreachable condition.
UNREACHABLE_TOLERATION = {"key":"node.kubernetes.io/unreachable",
                          "operator":"Exists","effect":"NoExecute"}


@contextmanager
def stale_worker(root, uid, column):
    assert column in ("ready","lease_expires_at_ms")
    with closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
        ready, expires = db.execute(
            "SELECT ready,lease_expires_at_ms FROM k3s_nodes WHERE id=?", (uid,)).fetchone()
        assert ready == 1 and expires > time.time_ns() // 1_000_000, (column, ready, expires)
        try:
            assert db.execute(f"UPDATE k3s_nodes SET {column}=0 WHERE id=?",(uid,)).rowcount==1
            yield
            # Exercise the controller tick that can otherwise race this probe.
            if column == "lease_expires_at_ms":
                until(lambda: db.execute("SELECT ready FROM k3s_nodes WHERE id=?",
                                         (uid,)).fetchone() == (0,),
                      "controller observed expired worker lease")
        finally:
            # The controller can clear Ready while the injected lease is expired.
            # Restore both fields together without extending the paused agent's lease.
            restored = db.execute(
                "UPDATE k3s_nodes SET ready=?,lease_expires_at_ms=? WHERE id=?",
                (ready, expires, uid))
            assert restored.rowcount == 1


def worker_call(root, port, token, path, method="GET", body=None, status=200):
    ctx = ssl.create_default_context(cafile=root/"tls/server-ca.crt")
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
    try:
        conn.request(method,path,None if body is None else json.dumps(body),
                     {"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        r = conn.getresponse()
        data = r.read()
        assert r.status==status,(path,method,r.status,status)
        if path.endswith(("/environment","/volume-source","/identity","/certificate")) and status==200:
            assert r.getheader("Cache-Control")=="no-store"
        return json.loads(data)
    finally:
        conn.close()


@contextmanager
def reject_running(root):
    with closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
        db.execute("CREATE TRIGGER lose_start BEFORE UPDATE OF phase ON k3s_pods "
                   "WHEN NEW.phase='Running' BEGIN SELECT RAISE(IGNORE); END")
        try:
            yield
        finally:
            db.execute("DROP TRIGGER lose_start")


def assert_compensated(api, path, state, proc):
    audit = state/"audit.jsonl"
    until(lambda: audit.exists() and b'RemovePodSandbox' in audit.read_bytes(),
          "CRI rollback after rejected Running update",proc)
    rows = [json.loads(line) for line in audit.read_bytes().splitlines(keepends=True) if line.endswith(b"\n")]
    creates = [r["resource_id"] for r in rows if r["event"]=="RunPodSandbox"]
    removed = [r["resource_id"] for r in rows if r["event"]=="RemovePodSandbox"]
    assert creates and removed and creates[0]==removed[0]
    assert api.call(path)["status"]["phase"]=="Pending"


def finalizer_retry(api, root, port, token, path, binding, worker):
    with closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
        db.execute("CREATE TRIGGER lose_cleanup BEFORE DELETE ON k3s_pods "
                   "WHEN OLD.name='assigned' BEGIN SELECT RAISE(IGNORE); END")
        try:
            api.call(path,"DELETE")
            pending = api.call(path)["metadata"]
            assert pending["deletionTimestamp"]
            api.call(path,"DELETE")
            assert api.call(path)["metadata"]["resourceVersion"]==pending["resourceVersion"]
            expected = dict(binding,expectedVersion=int(pending["resourceVersion"]))
            worker_call(root,port,token,path+"/status","PUT",dict(expected,phase="Succeeded"),409)
            until(lambda: count(str(worker/"krun/cri.sock"))==0,"worker CRI cleanup")
            worker_call(root,port,token,path+"/finalize","POST",expected,409)
            assert api.call(path)["metadata"]["uid"]==binding["uid"]
            api.call("/api/v1/nodes/managed-worker","DELETE",status=(409,))
        finally:
            db.execute("DROP TRIGGER lose_cleanup")
    wait_for(api,path,None)


def admission_contracts(api, root, port):
    scope = "/api/v1/namespaces/default"
    nodes = "/api/v1/nodes"
    name = {"metadata":{"name":"bad"}}
    api.call(nodes,"POST",{"metadata":{"name":"INVALID"}},(422,))
    api.call(nodes+"/INVALID",status=(404,))
    api.call("/api/v1/namespaces","POST",{"metadata":{"name":"INVALID"}},(422,))
    api.call("/api/v1/namespaces","POST",{"metadata":{"name":"bad",
             "labels":{"pod-security.kubernetes.io/enforce":"invalid"}}},(422,))
    api.call("/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings","POST",name,(422,))
    api.call("/apis/apiextensions.k8s.io/v1/customresourcedefinitions","POST",name,(422,))
    for spec in ({"type":"invalid"},{"ports":[{"port":65536}]}):
        api.call(scope+"/services","POST",dict(name,spec=spec),(422,))
    template = {"template":{"spec":{"containers":[{"name":"main","image":"invalid image"}]}}}
    for resource in ("/apis/apps/v1/namespaces/default/daemonsets","/apis/batch/v1/namespaces/default/jobs"):
        api.call(resource,"POST",dict(name,spec=template),(422,))
    for role in ("viewer","editor"):
        credential = subprocess.check_output([BIN,"token","create","--data-dir",root,
                                              "--role",role],env=ENV,text=True).strip()
        worker_call(root,port,credential,scope+"/configmaps")
        worker_call(root,port,credential,scope+"/secrets",status=403)
        worker_call(root,port,credential,scope+"/pods/bad/environment","POST",{},403)
        worker_call(root,port,credential,nodes,"POST",registration(),403)


def issue(root, name="managed-worker"):
    return subprocess.check_output([BIN,"token","create","--data-dir",root,
                                    "--node",name],env=ENV,text=True).strip()


def registration(name="managed-worker"):
    return {"metadata":{"name":name},"ip":"127.0.0.1","runtimeVersion":"krun://test","ready":False}


def retry_registration(agent,root):
    """Only a complete, authenticated denial may stop the agent."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root/"tls/serving.crt",root/"tls/serving.key")
    tls.num_tickets = 0
    with socket.socket() as listener:
        listener.bind(("127.0.0.1",0))
        listener.settimeout(8)
        routed = agent.copy()
        routed[routed.index("--server")+1] = f"https://127.0.0.1:{listener.getsockname()[1]}"
        routed[routed.index("--token")+1] = "temporary-test-token"
        endpoint = root/"borrowed.sock"
        endpoint.symlink_to(root/"krun/cri.sock")
        # This listener never assigns a subnet. Pin one so the failed
        # pre-registration can proceed to the live CRI heartbeat loop.
        routed.extend(["--container-runtime-endpoint",str(endpoint),
                       "--pod-cidr","10.88.2.0/24"])
        with process(routed) as worker:
            # A bound socket without listen() refuses the initial connection.
            time.sleep(.55)
            listener.listen()
            conn,_ = listener.accept()
            with conn:
                conn.settimeout(4)
                hello = conn.recv(4096)
                assert hello.startswith(b"\x16") and b"temporary-test-token" not in hello
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            # A TLS hello can be pre-registration. Wait for a ready heartbeat
            # before withdrawing the runtime socket, independent of startup time.
            unavailable = b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n"
            for reply in (unavailable, b"HTTP/1.1 403 Forbidden\r\nContent-Len",
                          b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
                          b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"):
                raw,_ = listener.accept()
                raw.settimeout(4)
                with raw, tls.wrap_socket(raw,server_side=True) as peer, peer.makefile("rb") as req:
                    assert req.readline().startswith(b"POST /api/v1/nodes ")
                    headers = http.client.parse_headers(req)
                    assert headers["Authorization"] == "Bearer temporary-test-token"
                    body = json.loads(req.read(int(headers["Content-Length"])))
                    assert body["metadata"]["name"]=="managed-worker"
                    if not endpoint.exists():
                        assert body["ready"] is False and body["runtimeVersion"]=="krun://agent-offline"
                        endpoint.symlink_to(root/"krun/cri.sock")
                    else:
                        assert body["ready"] is True and body["runtimeVersion"]!="krun://agent-offline"
                    if reply == unavailable:
                        endpoint.unlink()
                    peer.sendall(reply)
            assert worker.wait(timeout=6) == 1
        endpoint.unlink()
    assert doctor(root)
    print("  [OK] agent retries refused, plaintext and incomplete registration replies before authenticated denial")


def worker_boundary(root, port, pod, path):
    token = issue(root)
    competitor = issue(root)
    def call(*args, **kw):
        return worker_call(root,port,token,*args,**kw)

    call("/api/v1/pods",status=403)
    with closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
        db.execute("CREATE TRIGGER fail_join BEFORE INSERT ON k3s_nodes "
                   "WHEN NEW.name='managed-worker' BEGIN SELECT RAISE(ABORT,'test'); END")
        try:
            call("/api/v1/nodes","POST",registration(),409)
            assert db.execute("SELECT count(*) FROM k3s_join_tokens WHERE node_uid!=''").fetchone()==(0,)
        finally:
            db.execute("DROP TRIGGER fail_join")
    first = call("/api/v1/nodes","POST",registration())["metadata"]["uid"]
    assert call("/api/v1/nodes","POST",registration())["metadata"]["uid"]==first
    worker_call(root,port,competitor,"/api/v1/nodes","POST",registration(),401)
    call("/api/v1/nodes","POST",dict(registration(),leaseMs=10),422)
    assert call("/api/v1/pods")["items"]==[]
    for target in (path,path+"/log","/api/v1/namespaces/default/configmaps",
                   "/api/v1/watch/namespaces/default/pods","/api/v1/namespaces/default/pods"):
        call(target,status=403)
    local = pod["spec"]["nodeName"]
    call("/api/v1/nodes","POST",{"metadata":{"name":local},"ip":"10.1.2.3"},403)
    call("/api/v1/nodes/"+local,"PUT",{"spec":{"unschedulable":True}},403)
    assignment = {"nodeName":local,"uid":pod["metadata"]["uid"],
                  "expectedVersion":int(pod["metadata"]["resourceVersion"]),"phase":"Failed"}
    call(path+"/status","PUT",assignment,403)
    call(path+"/status","PUT",{"status":{"phase":"Failed"}},403)
    call(path+"/finalize","POST",assignment,403)
    assignment["nodeName"]="managed-worker"
    call(path+"/status","PUT",assignment,409)
    call(path+"/environment","POST",assignment,403)
    call("/api/v1/namespaces/default/secrets/input",status=403)
    return token


def replace_worker(api, root, port):
    nodes = "/api/v1/nodes"
    path = nodes+"/managed-worker"
    uid = api.call(path)["metadata"]["uid"]
    old = issue(root)
    assert worker_call(root,port,old,"/api/v1/pods")["items"]==[]
    with closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
        db.execute("CREATE TRIGGER fail_retire BEFORE DELETE ON k3s_join_tokens "
                   "WHEN OLD.node_name='managed-worker' BEGIN SELECT RAISE(ABORT,'test'); END")
        try:
            api.call(path,"DELETE",{"preconditions":{"uid":uid}},(500,))
            assert api.call(path)["metadata"]["uid"]==uid
            worker_call(root,port,old,"/api/v1/pods")
        finally:
            db.execute("DROP TRIGGER fail_retire")
        api.call(path,"DELETE",{"preconditions":{"uid":uid}})
        assert db.execute("SELECT count(*) FROM k3s_join_tokens WHERE node_name='managed-worker'").fetchone()==(0,)
    worker_call(root,port,old,nodes,"POST",registration(),401)
    new = issue(root)
    replacement = worker_call(root,port,new,nodes,"POST",registration())
    assert replacement["metadata"]["uid"]!=uid
    worker_call(root,port,old,nodes,"POST",registration(),401)
    worker_call(root,port,old,"/api/v1/pods",status=401)
    assert worker_call(root,port,new,"/api/v1/pods")["items"]==[]
    api.call(path,"DELETE")


@contextmanager
def damaged_record(path, key, replacement):
    """Publish and restore whole records so readers never see a partial write."""
    original = path.read_bytes()
    assert key in original
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(original.replace(key,replacement))
    tmp.replace(path)
    try:
        yield
    finally:
        tmp.write_bytes(original)
        tmp.replace(path)


def observation_cases(root,tag,archive):
    """A paused reconciliation clock makes the SQLite failure points deterministic."""
    root.mkdir()
    state = root/"krun"
    sock = str(state/"cri.sock")
    subprocess.run([RUN,"cri","load",archive,"--tag",tag,"--state-dir",state],check=True,env=ENV,timeout=10)
    args = command(root)
    args[args.index("--tick-ms")+1] = "120000"
    port = int(args[args.index("--https-listen-port")+1])
    pods = "/api/v1/namespaces/default/pods"
    path = pods+"/observed"

    with process(args) as proc:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"status API",proc)
        api = Api(port,root/"tls")
        with closing(api.conn), closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
            def tick():
                api.call("/k3s/reconcile","POST")

            def record():
                return db.execute("SELECT id,phase,version,rv,runtime_container_id,pod_ip,exit_code,node_uid "
                                  "FROM k3s_pods WHERE name='observed'").fetchone()

            def events():
                return db.execute("SELECT event_type,aggregate_version,payload_json FROM _kboot_outbox "
                                  "WHERE aggregate_id=? ORDER BY rowid",(uid,)).fetchall()

            def commit_failure(event):
                db.execute("CREATE TRIGGER stop_status BEFORE INSERT ON _kboot_outbox "
                           f"WHEN NEW.event_type='workload.pod.{event}' BEGIN SELECT RAISE(IGNORE); END")
                try:
                    tick()
                finally:
                    db.execute("DROP TRIGGER stop_status")

            for kind,code in (("exit",7),("vanish",137)):
                guest = {"name":"main","image":tag,"command":["/bin/hello"]}
                if kind=="exit":
                    guest["args"]=["exec"]
                created = api.create(pods,"observed",spec={"restartPolicy":"Never","containers":[guest]})
                uid = created["metadata"]["uid"]
                commit_failure("running")
                assert record()[1]=="Scheduled" and count(sock)==0
                assert all(e[0]!="workload.pod.running" for e in events())
                if kind=="vanish":
                    # Admission already rejects this field. Reproduce damaged persisted state.
                    original, = db.execute("SELECT env_json FROM k3s_pods WHERE id=?",(uid,)).fetchone()
                    broken = json.dumps({"ADDRESS":{"fieldPath":"unknown.address"}})
                    db.execute("UPDATE k3s_pods SET env_json=? WHERE id=?",(broken,uid))
                    pending, history = record(), events()
                    tick()
                    assert count(sock)==0 and record()==pending and events()==history
                    db.execute("UPDATE k3s_pods SET env_json=? WHERE id=?",(original,uid))
                tick()
                started = record()
                assert started[1]=="Running" and count(sock)==2,started
                assert events()[-1][:2]==("workload.pod.running",started[2])
                cid = started[4]
                obj = api.call(path)
                binding = dict(uid=uid,nodeName=obj["spec"]["nodeName"],nodeUID=started[7],
                               expectedVersion=started[2],containerID=cid,phase="Failed",exitCode=code)
                baseline = events()
                revision = db.execute("SELECT rv FROM k3s_seq").fetchone()
                for patch,status in (({"containerID":"1"*32},409),({"containerID":cid[:12]},422),
                                     ({"containerID":""},409),({"exitCode":0},422),({"exitCode":256},422),
                                     ({"exitCode":"7"},422),({"phase":"Succeeded"},422),
                                     ({"phase":"Running","exitCode":0},422),({"podIP":"10.42.0.3"},422),
                                     ({"podIP":123},422),({"message":"x"*256},422),({"expectedVersion":started[2]-1},409)):
                    api.call(path+"/status","PUT",dict(binding,**patch),(status,))
                assert db.execute("SELECT rv FROM k3s_seq").fetchone()==revision
                assert record()==started and events()==baseline
                db.execute("CREATE TRIGGER reject_observation BEFORE UPDATE OF phase ON k3s_pods "
                           "BEGIN SELECT RAISE(ABORT,'status rejected'); END")
                try:
                    api.call(path+"/status","PUT",binding,(500,))
                    assert record()==started and events()==baseline
                    assert db.execute("SELECT rv FROM k3s_seq").fetchone()==revision
                finally:
                    db.execute("DROP TRIGGER reject_observation")
                if kind=="vanish":
                    log = state/"logs"/(cid+".log")
                    # krun creates an empty file before the supervisor opens it.
                    # Wait for guest output so a late open cannot undo the removal.
                    until(lambda: log.is_file() and b"LIVE:" in log.read_bytes(),
                          "guest output before simulated log removal", proc)
                    hidden = log.rename(log.with_suffix(".hidden"))
                    try:
                        assert not log.exists()
                        api.call(path+"/log",status=(500,))
                        assert not log.exists()
                        assert record()==started and events()==baseline
                    finally:
                        hidden.rename(log)
                    for directory,status in (("containers_meta",403),("sandboxes",500)):
                        meta, = (state/directory).glob("*.json")
                        with damaged_record(meta,b"k3s.io/uid",b"k3s.io/invalid"):
                            api.call(path+"/log",status=(status,))
                            tick()
                            assert record()==started and events()==baseline and count(sock)==2
                    failed_exec = subprocess.run(
                        [os.getenv("KUBECTL") or "kubectl","--kubeconfig",root/"kubeconfig.yaml","exec","observed","--","/missing"],
                        capture_output=True,timeout=10)
                    assert failed_exec.returncode == 1 and b"entrypoint" in failed_exec.stderr, failed_exec
                    assert record()==started and events()==baseline
                    # Reconstruct a start where CRI had not yet populated the address.
                    db.execute("UPDATE k3s_pods SET pod_ip='' WHERE id=?",(uid,))
                    tick()
                    prior = started
                    started = record()
                    assert started[2]==prior[2]+1 and started[3]>prior[3] and started[5]==prior[5]!=""
                    assert events()[-1][:2]==("workload.pod.address",started[2])
                    tick()
                    assert record()==started
                    cleanup_test_sandboxes(sock)
                    assert count(sock)==0
                else:
                    until(lambda: any(b"guest-exec" in f.read_bytes() for f in (state/"logs").glob("*.log")),
                          "guest exited",proc)
                baseline = events()
                commit_failure("exited")
                assert record()==started and events()==baseline
                failed = wait_for(api,path,"Failed")
                ended = record()
                assert ended[2]==started[2]+1 and ended[3]>started[3] and ended[6]==code
                assert len(events())==len(baseline)+1 and events()[-1][:2]==("workload.pod.exited",ended[2])
                payload = json.loads(events()[-1][2])
                assert payload["container_id"]==cid and payload["exitCode"]==code
                terminal = failed["status"]["containerStatuses"][0]["state"]["terminated"]
                assert terminal["exitCode"]==code and terminal["containerID"]=="krun://"+cid
                assert terminal["reason"]=="Error" and terminal["message"]==failed["status"]["message"]
                tick()
                assert record()==ended and len(events())==len(baseline)+1
                api.call(path,"DELETE")
                wait_for(api,path,None)
                assert count(sock)==0
            claims = "/api/v1/namespaces/default/persistentvolumeclaims"
            guest = {"name":"main","image":tag,"command":["/bin/hello"],
                     "volumeMounts":[{"name":"vol","mountPath":"/data"}]}
            volume = {"name":"vol","persistentVolumeClaim":{"claimName":"late"}}
            api.create(pods,"observed",spec={"containers":[guest],"volumes":[volume]})
            wait_for(api,path,"Pending")
            tick()
            assert record()[1]=="Scheduled" and count(sock)==0
            api.create(claims,"late",spec={"resources":{"requests":{"storage":"32Mi"}}})
            running = wait_for(api,path,"Running")
            def binding_record():
                return db.execute("SELECT phase,version,volume_name,host_path,annotations_json "
                                  "FROM k3s_pvcs WHERE namespace='default' AND name='late'").fetchone()
            bound = binding_record()
            assert bound[0] == "Bound" and bound[2] and Path(bound[3]).is_dir()
            assert json.loads(bound[4])["volume.kubernetes.io/selected-node"] == running["spec"]["nodeName"]
            tick()
            assert binding_record() == bound
            assert count(sock)==2
            api.call(path,"DELETE")
            wait_for(api,path,None)
            api.call(claims+"/late","DELETE")
            assert count(sock)==0

            deps = "/apis/apps/v1/namespaces/default/deployments"
            guest = {"name":"main","image":tag,"command":["/bin/hello"],"args":["exec"]}
            template = {"spec":{"containers":[guest]}}
            api.create(deps,"crash",spec={"replicas":1,"template":template})
            tick()
            first, = api.call(pods)["items"]
            first_path = pods+"/"+first["metadata"]["name"]
            until(lambda: (tick() or True) and api.call(first_path)["status"]["containerStatuses"][0].get("restartCount",0) >= 1,
                  "deployment pod restart after exit 7", proc)
            api.call(deps+"/crash","DELETE")
            until(lambda: (tick() or True) and not api.call(pods)["items"] and count(sock)==0,
                  "deployment crash cleanup", proc)
    print("  [OK] failed replica replaced once and old sandbox reclaimed")
    print("  [OK] damaged environment and missing PVC defer start until repaired")
    print("  [OK] ownership mismatch preserves workload state and ExecSync failure reaches kubectl")
    print("  [OK] local guest exit 7, lost sandbox, late IP, status rollback and terminal replay")


def main(root):
    state = root/"krun"
    sock = state/"cri.sock"
    tag = prepare_image(root)
    observation_cases(root/"observation",tag,root/"demo.tar")
    subprocess.run([RUN,"cri","load",root/"demo.tar","--tag",tag,"--state-dir",state],
                   check=True,env=ENV,timeout=10)
    # No external binary in PATH or runtime overrides can satisfy the managed path.
    ENV.update(KRUN_BIN=str(root/"missing"),KRUN_KNIX_BIN=str(root/"missing"))
    assert not sock.exists()
    reject(command(root,"--dns-port","65536"),b"Invalid --dns-port")
    for invalid in ("0", "65536"):
        reject([BIN, "agent", "--data-dir", root, "--server-dns-port", invalid], b"Invalid --server-dns-port")
    reject(command(root,"--container-runtime-endpoint","relative"),b"external krun unavailable")
    reject(command(root/("x"*105)),b"socket path too long")
    redirected = root/"redirected"
    redirected.mkdir()
    (redirected/"krun").symlink_to(state,target_is_directory=True)
    reject(command(redirected),b"cannot secure runtime directory")
    assert not sock.exists()
    sock.write_text("keep")
    reject(command(root),b"state or socket unavailable")
    assert sock.read_text()=="keep"
    sock.unlink()

    args = command(root,"--dns-port",str(free_port()))
    port = int(args[args.index("--https-listen-port")+1])
    with process(args) as server:
        until(lambda: doctor(root),"gateway startup",server)
        assert sock.is_socket() and sock.stat().st_mode & 0o777 == 0o600
        assert state.stat().st_mode & 0o777 == 0o700
        until(lambda: (root/"kubeconfig.yaml").exists(),"server bootstrap",server)
        original = sock.stat().st_ino
        files = [root/"kubeconfig.yaml",root/"server/token",root/"server/jwt-key"]
        initial = [path.read_bytes() for path in files]
        reject(command(root,"--token","second","--with-node-id"),b"state or socket unavailable")
        assert [path.read_bytes() for path in files] == initial and not (root/"node-id").exists()
        for path, directory in ((sock,root/"different"),(root/"other.sock",state)):
            reject([RUN,"cri","serve","--socket",path,"--state-dir",directory],b"state or socket unavailable")
        assert sock.stat().st_ino == original and doctor(root)
        with process(command(root/"borrower","--container-runtime-endpoint","unix://"+str(sock))) as borrower:
            until(lambda: (root/"borrower"/"kubeconfig.yaml").exists(),"external endpoint",borrower)
        assert doctor(root) and not (root/"borrower"/"krun").exists()
        api = Api(port,root/"tls")
        pods = "/api/v1/namespaces/default/pods"
        path = pods+"/owned"
        try:
            admission_contracts(api,root,port)
            local, = api.call("/api/v1/nodes")["items"]
            node_path = "/api/v1/nodes/"+local["metadata"]["name"]
            api.call(node_path,"PATCH",{"spec":{"unschedulable":True},
                                        "metadata":{"labels":{"maintenance":"drain"}}})
            api.create(pods,"owned",spec={"restartPolicy":"Never","containers":[
                {"name":"guest","image":tag,"command":["/bin/hello"],
                 "envFrom":[{"configMapRef":{"name":"settings"}},{"secretRef":{"name":"input"}}]}]})
            # Three explicit reconciliation passes include lease renewal.
            for _ in range(3):
                api.call("/k3s/reconcile","POST")
                assert api.call(path)["status"]["phase"]=="Pending"
                assert count(str(sock))==0
            api.call(path+"/log",status=(422,))
            exec_contract(api,path,False)
            updated = api.call(node_path,"PATCH",{"spec":{"unschedulable":False}})
            assert updated["metadata"]["labels"]["maintenance"]=="drain"
            base = "/api/v1/namespaces/default"
            for resource, name, payload in (("configmaps","settings",{"data":{"GREET":"managed"}}),
                                             ("secrets","input",{"stringData":{"TOKEN":"test"}})):
                api.call("/k3s/reconcile","POST")
                assert api.call(path)["status"]["phase"]=="Pending"
                assert count(str(sock))==0
                if resource=="secrets":
                    with reject_running(root):
                        api.create(base+"/"+resource,name,**payload)
                        assert_compensated(api,path,state,server)
                else:
                    api.create(base+"/"+resource,name,**payload)
            local_pod = wait_for(api,path,"Running")
            def guest_output():
                api.conn.request("GET",path+"/log")
                response = api.conn.getresponse()
                data = response.read()
                return response.status==200 and data.strip()==b"LIVE:managed:test"
            until(guest_output,"ConfigMap and Secret injection",server)
            token = worker_boundary(root,port,local_pod,path)
            assert api.call(path)["status"]["phase"]=="Running"
            assert count(str(sock))==2
            api.call(path,"DELETE")
            wait_for(api,path,None)
            assert count(str(sock))==0
            worker = root/"worker"
            agent = [BIN,"agent","--server",f"https://127.0.0.1:{port}","--data-dir",worker,
                     "--node","managed-worker","--token",token,
                     "--ca-cert",root/"tls/server-ca.crt","--tick-ms","200"]
            # Registration retries and the crash probe can outlast the API's
            # five-second idle timeout. Reconnect for the next admin request.
            api.conn.close()
            retry_registration(agent,root)
            invalid = agent.copy()
            invalid[invalid.index("managed-worker")] = "wrong-worker"
            reject(invalid,b"node credential rejected")
            assert not (worker/"krun/cri.sock").exists()
            # An explicit CA must work before any image load creates the data directory.
            fresh = root/"fresh"/"node"
            cold = agent.copy()
            cold[cold.index("--data-dir")+1] = fresh
            assert not fresh.parent.exists()
            with process(cold) as joining:
                until(lambda: doctor(fresh),"first join with absent data directory",joining)
            print("PASS first managed join with explicit CA and missing data directory")
            subprocess.run([RUN,"cri","load",root/"demo.tar","--tag",tag,"--state-dir",worker/"krun"],
                           check=True,env=ENV,timeout=10)
            with process(agent) as interrupted:
                until(lambda: doctor(worker),"agent gateway before crash",interrupted)
                os.kill(child_of(interrupted),signal.SIGKILL)
                assert interrupted.wait(8)==1
            with delivery_proxy(agent,root,port) as (routed,writes,observed,scheduled,updates), process(routed) as node:
                until(lambda: doctor(worker),"managed agent",node)
                until(lambda: any(n["metadata"]["name"]=="managed-worker"
                                  for n in api.call("/api/v1/nodes")["items"]),"agent registration",node)
                api.call(node_path,"PATCH",{"spec":{"unschedulable":True}})
                cm = {"configMapRef":{"name":"remote-settings"}}
                sec = {"secretRef":{"name":"remote-input"}}
                for sources in ([{"secretRef":{"name":"s"*254}}],["invalid"],{}):
                    api.call(pods,"POST",{"metadata":{"name":"invalid"},"spec":{"containers":[
                        {"name":"guest","image":tag,"envFrom":sources}]}},status=(422,))
                deployments = "/apis/apps/v1/namespaces/default/deployments"
                template = {"containers":[{"name":"main","image":tag,"envFrom":[cm,sec]}]}
                invalid = {"image":"bad ref"}
                high_port = {"ports":[{"containerPort":65536}]}
                for fields in (invalid,high_port,{}):
                    container = dict(template["containers"][0],**fields)
                    spec = {"template":{"spec":{"containers":[container]}},
                            "replicas":0 if fields else 10001}
                    api.call(deployments,"POST",{"metadata":{"name":"bad"},"spec":spec},(422,))
                api.call(deployments+"/bad",status=(404,))
                for fields in (invalid,high_port,{}):
                    spec = {"containers":[dict(template["containers"][0],**fields)],
                            "restartPolicy":"Never" if fields else "Sometimes"}
                    api.call(pods,"POST",{"metadata":{"name":"bad"},"spec":spec},(422,))
                api.call(pods+"/bad",status=(404,))
                template["containers"][0].update(command=["/bin/hello"],args=["", "a b", '"quoted"'],
                    ports=[{"containerPort":8080}],env=[{"name":"X","value":"literal"}])
                dep = api.create(deployments,"refs",spec={"replicas":0,"template":{"spec":template}})
                got_c0 = dep["spec"]["template"]["spec"]["containers"][0]
                want_c0 = template["containers"][0]
                for k in ("name","image","command","args","env","envFrom"):
                    assert got_c0[k]==want_c0[k], (k, got_c0.get(k), want_c0.get(k))
                assert got_c0["ports"][0]["containerPort"]==8080
                for malformed in ([{"image":tag,"args":["x"*9000]}],[{"image":"bad image"}]):
                    api.call(deployments+"/refs","PATCH",{"spec":{"template":{"spec":{"containers":malformed}}}},(422,))
                api.call(deployments+"/refs/scale","PATCH",{"spec":{"replicas":10001}},(422,))
                api.call(deployments+"/refs","PATCH",{"spec":{"template":{"spec":{"containers":[invalid]}}}},(422,))
                assert api.call(deployments+"/refs")["spec"]==dep["spec"]
                api.call(deployments+"/refs","DELETE")
                api.create(pods,"assigned",spec={"restartPolicy":"Never",
                    "tolerations":[UNREACHABLE_TOLERATION],
                    "securityContext":{"runAsUser":405,"runAsGroup":100},"containers":[
                    {"name":"guest","image":tag,"command":["/bin/hello"],"envFrom":[cm,sec]}]})
                pending = wait_for(api,pods+"/assigned","Pending")
                assert pending["spec"]["containers"][0]["envFrom"]==[cm,sec]
                endpoint = pods+"/assigned/environment"
                binding = {"nodeName":"managed-worker","uid":pending["metadata"]["uid"],
                           "expectedVersion":int(pending["metadata"]["resourceVersion"])}
                def check_waiting():
                    worker_call(root,port,token,endpoint,"POST",binding,403)
                    time.sleep(.45)
                    assert count(str(worker/"krun/cri.sock"))==0
                check_waiting()
                api.create(base+"/configmaps","remote-settings",data={"GREET":"remote","TOKEN":"shadowed"})
                check_waiting()
                node.send_signal(signal.SIGSTOP)
                try:
                    assert os.WIFSTOPPED(os.waitpid(node.pid,os.WUNTRACED)[1])
                    api.create(base+"/secrets","remote-input",stringData={"TOKEN":"worker-value"})
                    other = issue(root,"second-worker")
                    worker_call(root,port,other,"/api/v1/nodes","POST",registration("second-worker"))
                    api.call("/api/v1/nodes/managed-worker","DELETE",status=(409,))
                    with closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
                        uid = api.call("/api/v1/nodes/managed-worker")["metadata"]["uid"]
                        assert db.execute("SELECT node_uid FROM k3s_pods WHERE id=?",(binding["uid"],)).fetchone()==(uid,)
                        db.execute("UPDATE k3s_pods SET node_uid='previous' WHERE id=?",(binding["uid"],))
                        try:
                            assert worker_call(root,port,token,"/api/v1/pods")["items"]==[]
                            worker_call(root,port,token,endpoint,"POST",dict(binding,nodeUID="previous"),403)
                            worker_call(root,port,token,pods+"/assigned/status","PUT",dict(binding,phase="Running"),409)
                            worker_call(root,port,token,pods+"/assigned/finalize","POST",binding,409)
                        finally:
                            db.execute("UPDATE k3s_pods SET node_uid=? WHERE id=?",(uid,binding["uid"]))
                    worker_call(root,port,other,endpoint,"POST",binding,403)
                    worker_call(root,port,other,endpoint,"POST",dict(binding,nodeName="second-worker"),403)
                    for bad in ({"nodeName":"other"},{"uid":"old"},{"expectedVersion":binding["expectedVersion"]-1},{}):
                        worker_call(root,port,token,endpoint,"POST",dict(binding,**bad) if bad else {},403)
                    api.call(endpoint,"POST",binding,status=(403,))
                    for column in ("lease_expires_at_ms","ready"):
                        with stale_worker(root,uid,column):
                            worker_call(root,port,token,endpoint,"POST",binding,403)
                    # SIGSTOP also pauses heartbeats. Renew via the real registration
                    # path after both stale-state probes before checking recovery.
                    renewed = worker_call(root,port,token,"/api/v1/nodes","POST",
                                          dict(registration(),ready=True,leaseMs=15000))
                    assert renewed["metadata"]["uid"] == uid
                    data = worker_call(root,port,token,endpoint,"POST",dict(binding,secretRef="input"))
                    assert data=={"configMap":{"GREET":"remote","TOKEN":"shadowed"},"secret":{"TOKEN":"worker-value"}}
                    for invalid_status in ({"containerID":"xyz"},{"podIP":"999.0.0.1"},{"phase":"Succeeded"}):
                        worker_call(root,port,token,pods+"/assigned/status","PUT",dict(binding,**invalid_status),422)
                    worker_call(root,port,token,pods+"/assigned/finalize","POST",binding,422)
                    with reject_running(root):
                        node.send_signal(signal.SIGCONT)
                        assert_compensated(api,pods+"/assigned",worker/"krun",node)
                        # A real CAS conflict can follow an earlier committed write.
                        # The worker must retry with the same live container.
                        until(lambda: len(updates) >= 3, "status conflict retry", node)
                        assert updates[0][0] == 404 and updates[1][0] == 409, updates
                        assert updates[0][1] != updates[1][1] and updates[2] == updates[1], updates
                finally:
                    node.send_signal(signal.SIGCONT)
                assigned = wait_for(api,pods+"/assigned","Running")
                assert assigned["spec"]["nodeName"]=="managed-worker"
                assert assigned["status"]["containerStatuses"][0]["containerID"] == "krun://"+updates[1][1]
                inventory = worker_call(root,port,token,"/api/v1/pods")
                assert "worker-value" not in json.dumps(inventory)
                binding["expectedVersion"]=int(assigned["metadata"]["resourceVersion"])
                worker_call(root,port,token,endpoint,"POST",binding,403)
                until(lambda: any(b"LIVE:remote:worker-value" in log.read_bytes()
                                  for log in (worker/"krun/logs").glob("*.log")),"worker guest output",node)
                record, = (worker/"krun/containers_meta").glob("*.json")
                assert json.loads(record.read_bytes())["user_spec"] == "405:100"
                assert [p["metadata"]["name"] for p in inventory["items"]]==["assigned"]
                assert count(str(sock))==0 and count(str(worker/"krun/cri.sock"))==2
                finalizer_retry(api,root,port,token,pods+"/assigned",binding,worker)
                assert count(str(worker/"krun/cri.sock"))==0
                lost = pods+"/lost-worker"
                api.create(pods,"lost-worker",spec={"restartPolicy":"Never","containers":[
                    {"name":"guest","image":tag,"command":["/bin/hello"],"envFrom":[cm,sec]}]})
                running = wait_for(api,lost,"Running")
                meta = running["metadata"]
                assert running["spec"]["nodeName"]=="managed-worker"
                guest = running["status"]["containerStatuses"][0]["containerID"]
                ip = running["status"]["podIP"]
                with closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
                    db.execute("UPDATE k3s_pods SET pod_ip='' WHERE id=?",(meta["uid"],))
                    until(lambda: api.call(lost)["status"]["podIP"]==ip!="","worker address",node)
                    cleanup_test_sandboxes(str(worker/"krun/cri.sock"))
                    ended = wait_for(api,lost,"Failed")
                    terminal = ended["status"]["containerStatuses"][0]["state"]["terminated"]
                    assert terminal["exitCode"]==137 and terminal["containerID"]==guest
                    assert terminal["message"]=="container vanished in krun"
                    events = db.execute("SELECT event_type,aggregate_version FROM _kboot_outbox "
                        "WHERE aggregate_id=? ORDER BY rowid",(meta["uid"],)).fetchall()
                    # Outbox versions are per aggregate. API resourceVersions
                    # advance independently across all objects in the cluster.
                    sequence = ("created","scheduled","running","address","exited")
                    assert events == [("workload.pod."+event,i)
                                      for i,event in enumerate(sequence,1)], events
                    version,rv = db.execute("SELECT version,rv FROM k3s_pods WHERE id=?",
                                            (meta["uid"],)).fetchone()
                    assert version == len(sequence)
                    assert int(meta["resourceVersion"]) < rv == int(ended["metadata"]["resourceVersion"])
                api.call(lost,"DELETE")
                wait_for(api,lost,None)
                assert count(str(worker/"krun/cri.sock"))==0
                print("  [OK] worker address and missing container preserve one event per version")
                for name, refs, key, value, expected in (
                    ("cm-only",[cm],"TOKEN","explicit",b"LIVE:remote:explicit"),
                    ("sec-only",[sec],"GREET","literal",b"LIVE:literal:worker-value")):
                    api.create(pods,name,spec={"restartPolicy":"Never","containers":[
                        {"name":"guest","image":tag,"command":["/bin/hello"],"envFrom":refs,
                         "env":[{"name":key,"value":value}]}]})
                    wait_for(api,pods+"/"+name,"Running")
                    until(lambda: any(expected in log.read_bytes() for log in (worker/"krun/logs").glob("*.log")),
                          "single source and explicit env",node)
                    api.call(pods+"/"+name,"DELETE")
                    wait_for(api,pods+"/"+name,None)
                    assert count(str(worker/"krun/cri.sock"))==0
                audit = worker/"krun/audit.jsonl"
                for name, attempts in writes.items():
                    offset = audit.stat().st_size
                    api.create(pods,name,spec={"restartPolicy":"Never","containers":[
                        {"name":"guest","image":tag,"command":["/bin/hello"],"envFrom":[cm,sec],
                         "env":[{"name":"GREET","value":name}]}]})
                    running = wait_for(api,pods+"/"+name,"Running")
                    until(lambda: name in observed,"worker observed commit",node)
                    cid = running["status"]["containerStatuses"][0]["containerID"].removeprefix("krun://")
                    assert attempts == [cid]*(1 if name=="drop-after" else 2), attempts
                    rows = [json.loads(line) for line in audit.read_bytes()[offset:].splitlines()]
                    assert [r["resource_id"] for r in rows if r["event"]=="StartContainer"] == [cid]
                    assert sum(r["event"]=="RunPodSandbox" for r in rows)==1
                    assert not any(r["event"]=="RemovePodSandbox" for r in rows)
                    expected = f"LIVE:{name}:worker-value".encode()
                    until(lambda: any(expected in log.read_bytes() for log in (worker/"krun/logs").glob("*.log")),
                          "guest survived lost receipt",node)
                    api.call(pods+"/"+name,"DELETE")
                    wait_for(api,pods+"/"+name,None)
                    assert count(str(worker/"krun/cri.sock"))==0
                # Simulate a worker interruption before StartContainer on a durable gateway.
                path = pods+"/resume"
                endpoint = str(worker/"krun/cri.sock")
                offset = audit.stat().st_size
                node.send_signal(signal.SIGSTOP)
                try:
                    assert os.WIFSTOPPED(os.waitpid(node.pid,os.WUNTRACED)[1])
                    api.create(pods,"resume",spec={"restartPolicy":"Never","containers":[
                        {"name":"guest","image":tag,"command":["/bin/hello"],
                         "env":[{"name":"GREET","value":"resume"},{"name":"TOKEN","value":"once"}]}]})
                    pending = wait_for(api,path,"Pending")
                    uid = api.call("/api/v1/nodes/managed-worker")["metadata"]["uid"]
                    _,cid = stage_created(endpoint,pending,uid)
                    duplicate,_ = stage_created(endpoint,pending,uid)
                finally:
                    node.send_signal(signal.SIGCONT)
                until(lambda: scheduled.count("resume")>=3,"repeated ambiguous inventory",node)
                assert count(endpoint)==4 and api.call(path)["status"]["phase"]=="Pending"
                assert not any(json.loads(line)["event"]=="StartContainer"
                               for line in audit.read_bytes()[offset:].splitlines())
                def rejected_inventory(reason):
                    before = scheduled.count("resume")
                    until(lambda: scheduled.count("resume")>=before+3,reason,node)
                    assert count(endpoint)==2 and api.call(path)["status"]["phase"]=="Pending"
                    assert not any(json.loads(line)["event"]=="StartContainer"
                                   for line in audit.read_bytes()[offset:].splitlines())

                meta = worker/"krun/containers_meta"/(cid+".json")
                with damaged_record(meta,tag.encode(),b"other:test"):
                    with damaged_record(meta,b"k3s.io/uid",b"k3s.io/invalid"):
                        remove_staged(endpoint,duplicate)
                        rejected_inventory("missing container owner")
                    rejected_inventory("wrong recovery image")
                resumed = wait_for(api,path,"Running")
                assert resumed["status"]["containerStatuses"][0]["containerID"]=="krun://"+cid
                until(lambda: any(b"LIVE:resume:once" in log.read_bytes()
                                  for log in (worker/"krun/logs").glob("*.log")),"resume created guest",node)
                rows = [json.loads(line) for line in audit.read_bytes()[offset:].splitlines()]
                assert [r["resource_id"] for r in rows if r["event"]=="StartContainer"]==[cid]
                assert sum(r["event"]=="RunPodSandbox" for r in rows)==2
                api.call(path,"DELETE")
                wait_for(api,path,None)
                assert count(endpoint)==0
                subprocess.run([BIN,"token","delete","--data-dir",root,token.split(".")[0]],
                               check=True,env=ENV,timeout=8,stdout=subprocess.DEVNULL)
                assert node.wait(8)==1
                worker_call(root,port,token,"/api/v1/pods",status=401)
            assert not (worker/"krun/cri.sock").exists()
            replace_worker(api,root,port)
        finally:
            api.conn.close()
            if sock.exists() and count(str(sock)):
                cleanup_test_sandboxes(str(sock))
    assert not sock.exists()
    bundle, = state.glob("bin-*")
    embedded = bundle/"krun"
    repeated_stop(embedded, 16)
    saved = embedded.read_bytes()
    embedded.unlink()
    embedded.symlink_to(root/"demo.tar")
    reject(command(root),b"cannot install embedded runtime")
    embedded.unlink()
    embedded.write_bytes(b"x"*len(saved))
    with process(args) as server:
        until(lambda: doctor(root),"restart",server)
        until(lambda: serving(root,port),"API after restart",server)
        assert embedded.read_bytes()==saved
        readiness_failures(root)
        os.kill(child_of(server),signal.SIGKILL)
        assert server.wait(8) == 1
    with process(args) as server:
        until(lambda: doctor(root),"recover stale socket",server)
        until(lambda: serving(root,port),"API after recover stale socket",server)
        server.kill()
        server.wait(5)
        until(lambda: not sock.exists(),"gateway after parent death")
    with process(args) as server:
        until(lambda: doctor(root),"recover after parent death",server)
        until(lambda: serving(root,port),"API after recover after parent death",server)
        assert count(str(sock))==0
    assert not sock.exists()
    print("PASS managed server, independent agent gateway, node UID binding, replacement and revocation, cordon, local and worker envFrom, lost and truncated start receipts, exclusive ownership, external endpoint and crash recovery")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="owned-",dir="/tmp") as directory:
        main(Path(directory).resolve())
