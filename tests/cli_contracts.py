"""Check bootstrap, restart, rotation and invalid CLI inputs in disposable data dirs."""
from contextlib import closing
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import subprocess
from tempfile import TemporaryDirectory
import time

BIN = Path(os.environ["K3S_BIN"]).resolve()


def run(root, *args, error=None, env=None):
    r = subprocess.run([BIN, *args], cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=10, text=True)
    if error is None:
        # Classify failures without printing CLI arguments, keys or output.
        if r.returncode and args[0] == "secrets-encrypt":
            labels = ("plaintext cleanup incomplete", "schema migration failed",
                      "missing encryption state", "database is locked", "database is busy")
            reason = next((label for label in labels if label in r.stdout), "unclassified")
            action = args[1] if len(args) > 1 and args[1] in ("enable","disable","prepare","rotate",
                                           "reencrypt","rotate-keys","status") else "other"
            raise AssertionError((args[0],action,r.returncode,reason))
        assert r.returncode == 0, args[0]
    else:
        assert r.returncode != 0 and error in r.stdout, (args[0], error, r.returncode)
    return r.stdout


def credentials(root):
    paths = [root/"server"/name for name in ("token", "jwt-key")]
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in paths)
    with closing(sqlite3.connect(root/"state.db")) as db:
        key, = db.execute("SELECT primary_key FROM k3s_enc_state WHERE id=1").fetchone()
    values = [p.read_text().strip() for p in paths]+[key]
    assert len(set(values)) == 3 and all(len(v) == 64 and bytes.fromhex(v) for v in values)
    return values


def large_rotation(root, conn, path, headers):
    payload = base64.b64encode(os.urandom(4043).hex().encode()).decode()
    body = {"metadata":{"name":"large"},"data":{"payload":payload}}
    conn.request("POST",path,json.dumps(body),headers)
    response = conn.getresponse()
    response.read()
    assert response.status == 201, response.status
    uri = path+"/large"
    with closing(sqlite3.connect(root/"state.db")) as db:
        query = "SELECT id,rv,version,updated_at_ms,encrypted_blob FROM k3s_secrets WHERE name='large'"
        initial = db.execute(query).fetchone()
        assert len(initial[-1]) > 4095
        for action in ("rotate-keys","prepare","rotate","reencrypt","disable","enable"):
            run(root,"secrets-encrypt",action,"--data-dir",root)
            conn.request("GET",uri,headers=headers)
            response = conn.getresponse()
            assert response.status == 200, (action,response.status)
            assert json.loads(response.read())["data"] == body["data"], action
            row = db.execute(query).fetchone()
            assert row[:-1] == initial[:-1], action
            assert row[-1] != initial[-1], action
            assert row[-1].startswith("k3s:plain:v1:" if action == "disable" else "k3s:enc:v2:")
            marker = payload[:64].encode()
            if action == "disable":
                # Force the old page into the main file while the server is live.
                assert db.execute("PRAGMA wal_checkpoint(FULL)").fetchone()[0] == 0
                assert marker in (root/"state.db").read_bytes()
            if action == "enable":
                for name in ("state.db","state.db-wal"):
                    file = root/name
                    if file.exists():
                        assert marker not in file.read_bytes(), name
        run(root,"secrets-encrypt","disable","--data-dir",root)
        db.execute("BEGIN")
        assert marker in db.execute(query).fetchone()[-1].encode()
        try:
            # An active reader pins the plaintext snapshot across the commit.
            result = subprocess.run([BIN,"secrets-encrypt","enable","--data-dir",root],
                                    cwd=root,capture_output=True,timeout=30)
            assert result.returncode != 0 and b"plaintext cleanup incomplete" in result.stderr
            assert b"secrets-encryption enabled" not in result.stdout
        finally:
            db.rollback()
        assert db.execute(query).fetchone()[-1].startswith("k3s:enc:v2:")
        run(root,"secrets-encrypt","enable","--data-dir",root)
        for name in ("state.db","state.db-wal"):
            file = root/name
            if file.exists():
                assert marker not in file.read_bytes(), name
    # The pinned-reader timeout exceeds HTTP idle keepalive.
    conn.close()
    conn.request("GET",uri,headers=headers)
    response = conn.getresponse()
    assert response.status == 200 and json.loads(response.read())["data"] == body["data"]
    conn.request("DELETE",uri,headers=headers)
    response = conn.getresponse()
    response.read()
    assert response.status in (200,202)
    print("  [OK] large Secret survives online rotation, staged promotion and disable/enable")


def online_rotation(root, conn, path, headers):
    before = credentials(root)
    conn.request("GET",path,headers=headers)
    initial = json.loads(conn.getresponse().read())["items"]
    versions = {row["metadata"]["name"]:int(row["metadata"]["resourceVersion"]) for row in initial}
    with subprocess.Popen([BIN,"secrets-encrypt","rotate-keys","--data-dir",root],
                          cwd=root,stdout=subprocess.DEVNULL) as rotate:
        for i in range(12):
            name = ("one","two")[i % 2]
            change = {"metadata":{"resourceVersion":str(versions[name])},"stringData":{"after":str(i)}}
            conn.request("PATCH",path+"/"+name,json.dumps(change),
                         {**headers,"Content-Type":"application/merge-patch+json"})
            response = conn.getresponse()
            data = json.loads(response.read())
            assert response.status == 200, (i,response.status)
            new_rv = int(data["metadata"]["resourceVersion"])
            assert new_rv > versions[name], (name, versions[name], new_rv)
            versions[name] = new_rv
            conn.request("GET",path,headers=headers)
            response = conn.getresponse()
            assert response.status == 200 and len(json.loads(response.read())["items"]) == 2
        assert rotate.wait(timeout=10) == 0
    after = credentials(root)
    assert before[:2] == after[:2] and before[2] != after[2]
    for name in ("one","two"):
        conn.request("PATCH",path+"/"+name,json.dumps({"stringData":{"after":"updated"}}),
                     {**headers,"Content-Type":"application/merge-patch+json"})
        response = conn.getresponse()
        response.read()
        assert response.status == 200


def start(root, previous=None, rotate=False, *, auto_ip=None, env=None):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    bind = [] if auto_ip else ["--bind-address","127.0.0.1"]
    with subprocess.Popen([BIN,"server","--disable-tls",*bind,
                           "--port",str(port),"--data-dir",root,
                           "--container-runtime-endpoint",str(root/"absent.sock")],
                          cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            deadline = time.monotonic()+10
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    conn.request("GET","/readyz")
                    response = conn.getresponse()
                    response.read()
                    assert response.status == 200
                    break
                except OSError:
                    conn.close()
                    time.sleep(.05)
            else:
                raise AssertionError("loopback API failed to start")
            values = credentials(root)
            if previous:
                assert previous == values
            for token, status in (("invalid",401),(values[0],200)):
                conn.request("GET","/api/v1/namespaces", headers={"Authorization":"Bearer "+token})
                response = conn.getresponse()
                data = json.loads(response.read())
                assert response.status == status, (response.status, status)
                if status == 200:
                    assert any(n["metadata"]["name"] == "default" for n in data["items"])
            path = "/api/v1/namespaces/default/secrets"
            headers = {"Authorization":"Bearer "+values[0], "Content-Type":"application/json"}
            if previous is None and not auto_ip:
                rbac_names(conn, headers)
            if auto_ip:
                conn.request("GET","/api/v1/nodes",headers=headers)
                node, = json.loads(conn.getresponse().read())["items"]
                assert {"type":"InternalIP","address":auto_ip} in node["status"]["addresses"]
                return values
            if previous is None:
                conn.request("GET","/api/v1/pods",headers=headers)
                rv = json.loads(conn.getresponse().read())["metadata"]["resourceVersion"]
                conn.request("GET","/api/v1/pods?watch=true&allowWatchBookmarks=true&timeoutSeconds=1&resourceVersion="+rv,headers=headers)
                bookmark = json.loads(conn.getresponse().read())
                assert bookmark["type"] == "BOOKMARK" and bookmark["object"]["kind"] == "Pod"
                conn.request("POST","/k3s/reconcile","",headers)
                r = conn.getresponse(); r.read(); assert r.status == 200
                conn.request("POST","/api/v1/namespaces/default/pods",
                             json.dumps({"metadata":{"name":"held"},"spec":{"containers":[{"name":"c","image":"alpine:3.10"}]}}),headers)
                r = conn.getresponse(); r.read(); assert r.status == 201
                with closing(sqlite3.connect(root/"state.db")) as db:
                    node_name, node_uid = db.execute("SELECT name,id FROM k3s_nodes LIMIT 1").fetchone()
                    db.execute("UPDATE k3s_pods SET phase='Scheduled',node_name=?,node_uid=? WHERE name='held'",(node_name,node_uid))
                    db.commit()
                conn.request("DELETE","/api/v1/namespaces/default/pods/held",headers=headers)
                r = conn.getresponse(); r.read(); assert r.status == 200
                conn.request("POST","/k3s/reconcile","",headers)
                r = conn.getresponse(); r.read(); assert r.status == 200
                conn.request("GET","/api/v1/namespaces/default/pods/held",headers=headers)
                r = conn.getresponse(); held = json.loads(r.read())
                assert r.status == 200 and held["metadata"].get("deletionTimestamp")
                with closing(sqlite3.connect(root/"state.db")) as db:
                    db.execute("DELETE FROM k3s_pods WHERE name='held'")
                    db.commit()
                for name in ("one","two"):
                    conn.request("POST",path,json.dumps({"metadata":{"name":name},"stringData":{"k":"sample"}}),headers)
                    response = conn.getresponse()
                    response.read()
                    assert response.status == 201
                    conn.request("PATCH",path+"/"+name,json.dumps({"stringData":{"after":"updated"}}),
                                 {**headers,"Content-Type":"application/merge-patch+json"})
                    response = conn.getresponse()
                    response.read()
                    assert response.status == 200
            if rotate:
                online_rotation(root,conn,path,headers)
                large_rotation(root,conn,path,headers)
                values = credentials(root)
            for name in ("one","two"):
                conn.request("GET",path+"/"+name,headers=headers)
                response = conn.getresponse()
                assert response.status == 200 and json.loads(response.read())["data"] == {"k":"c2FtcGxl","after":"dXBkYXRlZA=="}
            configmaps = "/api/v1/namespaces/default/configmaps"
            if previous is None:
                fragments = [b'{"metadata":',b'{"name":"stream"}',b',"data":{"text":"payload"}}']
                conn.request("POST",configmaps,iter(fragments),headers,encode_chunked=True)
                response = conn.getresponse()
                assert response.status == 201 and json.loads(response.read())["data"]["text"] == "payload"
            conn.request("GET",configmaps+"/stream",headers=headers)
            response = conn.getresponse()
            assert response.status == 200 and json.loads(response.read())["data"]["text"] == "payload"
            services = "/api/v1/namespaces/default/services"
            if previous is None:
                body = {"metadata":{"name":"state","labels":{"app":"web"},"annotations":{"note":"old"}},
                        "spec":{"ports":[{"port":8080}],"selector":{"app":"web"}}}
                conn.request("POST",services,json.dumps(body),headers)
                response = conn.getresponse()
                assert response.status == 201 and json.loads(response.read())["metadata"]["annotations"]["note"] == "old"
                conn.request("PATCH",services+"/state",json.dumps({"metadata":{"annotations":{"note":"saved"}}}),
                             {**headers,"Content-Type":"application/merge-patch+json"})
                response = conn.getresponse()
                response.read()
                assert response.status == 200
            conn.request("GET",services+"/state",headers=headers)
            response = conn.getresponse()
            assert response.status == 200
            meta = json.loads(response.read())["metadata"]
            assert meta["annotations"] == {"note":"saved"} and meta["labels"] == {"app":"web"}
            return values
        finally:
            conn.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise


def rbac_names(conn, headers):
    base = "/apis/rbac.authorization.k8s.io/v1/"
    subject = {"kind":"ServiceAccount","name":"dns","namespace":"kube-system"}
    for name, valid in (("system:coredns",True),("metrics-server:system:auth-delegator",True),
                        ("Test_1.x",True),("a"*63,True),("a"*64,False),(".",False),("..",False),
                        ("bad/name",False),("bad%2Fname",False),("bad name",False)):
        role = {"metadata":{"name":name},"rules":[{"verbs":["get"],"resources":["pods"]}]}
        binding = {"metadata":{"name":name},"roleRef":{"name":name},"subjects":[subject]}
        for kind, obj in (("clusterroles",role),("clusterrolebindings",binding)):
            conn.request("POST",base+kind,json.dumps(obj),headers)
            response = conn.getresponse()
            data = json.loads(response.read())
            assert response.status == (201 if valid else 422), (kind,name,response.status)
            if valid:
                assert data["metadata"]["name"] == name
    binding["metadata"]["name"] = "valid-binding"
    binding["roleRef"]["name"] = "x"*64
    conn.request("POST",base+"clusterrolebindings",json.dumps(binding),headers)
    response = conn.getresponse()
    response.read()
    assert response.status == 422


def route_selection(root):
    if not Path("/proc/net/route").exists():
        return
    tool = root/"ip"
    env = dict(os.environ, PATH=str(root)+":"+os.environ["PATH"])
    args = ("server","--data-dir",root,"--dns-port","65536")
    tool.write_text("""#!/bin/sh
case "$3" in
  route)
    if [ ! -f seen ]; then : >seen; exit 0; fi
    echo 'default dev lo'
    echo 'default dev gone'
    echo 'default  dev eth0 src 192.0.2.4'
    ;;
  addr)
    [ "$6" = eth0 ] || exit 1
    echo '1: eth0 inet 192.0.2.3/24'
    echo '1: eth0 inet 192.0.2.4/24'
    ;;
esac
""")
    tool.chmod(0o700)
    output = run(root,*args,env=env,error="Invalid --dns-port")
    assert output.count("waiting up to 60 seconds") == 1
    start(root, auto_ip="192.0.2.4", env=env)
    tool.write_text("#!/bin/sh\nexit 0\n")
    with subprocess.Popen([BIN,*args],cwd=root,env=env,stderr=subprocess.PIPE,text=True) as proc:
        try:
            import select
            assert select.select([proc.stderr],[],[],5)[0]
            assert "waiting up to 60 seconds" in proc.stderr.readline()
            proc.terminate()
            assert proc.wait(timeout=3) == 1
        finally:
            if proc.poll() is None:
                proc.kill()
    for body in ("exit 1","exec /bin/sleep 15"):
        before = time.monotonic()
        tool.write_text("#!/bin/sh\n"+body+"\n")
        run(root,*args,env=env,error="cannot detect node IPv4")
        if "sleep" in body:
            assert 1.9 <= time.monotonic()-before < 6
    run(root,*args,"--node-ip","192.0.2.9",env=env,error="Invalid --dns-port")
    run(root,*args,"--bind-address","127.0.0.1",env=env,error="Invalid --dns-port")


def startup_failures(root):
    args = ("server","--data-dir",root,"--bind-address","127.0.0.1",
            "--container-runtime-endpoint",root/"absent.sock")
    for flag in ("--bogus-server-flag","--unknown-option","--force"):
        run(root,*args,flag,error="unknown option")
    run(root,"etcd-snapshot","save","--bogus-snapshot-flag",error="unknown option")
    run(root,*args,"--cluster-reset",error="--cluster-reset-restore-path is required")
    run(root,*args,"--cluster-reset","--cluster-reset-restore-path","missing",error="cluster-reset failed")
    run(root,"check-config","--data-dir",root/"missing",error="cannot resolve runtime endpoint")
    run(root,*args,"--node-ip","256.0.0.1",error="Invalid --node-ip")
    db = root/"state.db"
    db.mkdir()
    run(root,*args,error="failed opening database")
    db.rmdir()
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE VIEW k3s_services AS SELECT 1")
        conn.execute("CREATE VIEW k3s_pods AS SELECT 1")
    run(root,*args,error="schema migration failed")
    db.unlink()
    run(root,*args,"--enc-key","short",error="invalid encryption key")
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("ALTER TABLE k3s_pods RENAME COLUMN run_uid TO missing_identity")
    run(root,*args,error="schema migration failed")
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("ALTER TABLE k3s_pods RENAME COLUMN missing_identity TO run_uid")
    with socket.socket() as listener, socket.socket() as spare:
        listener.bind(("127.0.0.1",0))
        listener.listen()
        port = str(listener.getsockname()[1])
        spare.bind(("127.0.0.1",0))
        free = str(spare.getsockname()[1])
        spare.close()
        run(root,*args,"--https-listen-port",port,error="failed binding pure-K TLS")
        run(root,*args,"--disable-tls","--port",port,error="failed binding HTTP port")
        run(root,*args,"--disable-tls","--port",free,"--dns-port",port,error="failed binding UDP/TCP DNS")
    unsafe_bind = ("server","--data-dir",root,"--bind-address","0.0.0.0",
                   "--container-runtime-endpoint",root/"absent.sock")
    run(root,*unsafe_bind,"--disable-tls",error="plaintext HTTP requires a loopback")
    run(root,*unsafe_bind,"--port","18080",error="plaintext HTTP requires a loopback")
    # These cases must reach node settings even on a host already serving 6443.
    args += ("--https-listen-port", "0")
    run(root,*args,"--node-label","k3s.io/runtime=other",error="invalid node labels")
    run(root,*args,"--node-external-ip","invalid",error="cannot apply node settings")
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("UPDATE k3s_enc_state SET primary_key='short'")
        conn.commit()
    run(root,*args,error="invalid persisted encryption state")


def identity_failures(root):
    tls = root/"tls"
    other = root/"other"
    server = ("server","--data-dir",root,"--bind-address","127.0.0.1",
              "--https-listen-port","0","--container-runtime-endpoint",root/"absent.sock")

    def cert(action,*args,error=None):
        return run(root,"certificate",action,"--data-dir",root,*args,error=error)

    def files():
        return {p.name:p.read_bytes() for p in tls.iterdir()}

    def rejected():
        before = files()
        cert("check",error="invalid or incomplete cluster PKI")
        run(root,*server,error="invalid or incomplete cluster PKI")
        assert files()==before

    tls.touch()
    cert("rotate-ca",error="cannot prepare TLS directory")
    tls.unlink()
    tls.mkdir()
    (tls/"server-ca.key").mkdir()
    cert("rotate-ca",error="cannot persist certificate and key files")
    assert not (tls/"server-ca.crt").exists()
    (tls/"server-ca.key").rmdir()
    cert("rotate-ca")
    run(root,"certificate","rotate-ca","--data-dir",other)
    original = files()
    config = root/"kubeconfig.yaml"
    config.write_text("existing")
    tls.rename(root/"previous")
    run(root,*server,error="invalid or incomplete cluster PKI")
    assert config.read_text()=="existing" and not tls.exists()
    (root/"previous").rename(tls)
    config.unlink()
    assert len(original)==6 and tls.stat().st_mode & 0o777 == 0o700
    for name,content in original.items():
        path = tls/name
        if name.endswith(".key"):
            assert path.stat().st_mode & 0o777 == 0o600
        path.unlink()
        rejected()
        if name.startswith("server-ca"):
            cert("rotate",error="invalid or incomplete server-ca")
            assert not path.exists()
        path.write_bytes(content)
        path.chmod(0o600)
    for name in ("server-ca","serving","client-admin"):
        pair = [name+".key",name+".crt"]
        for filename in pair:
            (tls/filename).write_bytes((other/"tls"/filename).read_bytes())
        rejected()
        for filename in pair:
            (tls/filename).write_bytes(original[filename])

    # Keep the public suffix unchanged while corrupting the private scalar.
    key = tls/"server-ca.key"
    der = bytearray(base64.b64decode(b"".join(key.read_bytes().splitlines()[1:-1])))
    der[12] ^= 1
    key.write_bytes(b"-----BEGIN EC PRIVATE KEY-----\n"+base64.encodebytes(der)+b"-----END EC PRIVATE KEY-----\n")
    rejected()
    key.write_bytes(original[key.name])
    incoming = other/"tls/server-ca.key"
    incoming.write_bytes(original[key.name])
    cert("rotate-ca","--path",other/"tls",error="invalid or incomplete server-ca")
    assert files()==original
    # Matching SEC1 key and a valid self-signature are insufficient for a CA.
    config_path = other/"nonca.cnf"
    config_path.write_text("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=leaf\n"
                           "[dn]\nCN=k3s-ca\n[leaf]\nbasicConstraints=critical,CA:FALSE\n"
                           "keyUsage=critical,digitalSignature\n")
    subprocess.run(["openssl","req","-new","-x509","-sha256","-config",config_path,
                    "-key",incoming,"-out",other/"tls/server-ca.crt","-days","1"],check=True,timeout=10)
    cert("rotate-ca","--path",other/"tls",error="CA cannot issue k3s server and admin certificates")
    assert files()==original
    leaf = tls/"serving.crt"
    for body,error in ((b"broken","invalid PEM"),(b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n","invalid X.509")):
        leaf.write_bytes(body)
        cert("status",error=error)
        rejected()
    cert("rotate")
    cert("check")
    assert (tls/"server-ca.crt").read_bytes()==original["server-ca.crt"]
    assert leaf.read_bytes()!=original["serving.crt"]
    assert key.read_bytes()==original[key.name]


def snapshot_wal(root):
    src = root/"state.db"
    saved = root/"snapshot.db"

    def save(expected):
        run(root,"etcd-snapshot","save","--data-dir",root,"--name",saved)
        with closing(sqlite3.connect(saved)) as snapshot:
            assert snapshot.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
            assert snapshot.execute("SELECT n FROM sample ORDER BY n").fetchall()==expected
        assert saved.stat().st_mode & 0o777 == 0o600

    with closing(sqlite3.connect(src,isolation_level=None)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone()==("wal",)
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE TABLE sample(n INTEGER)")
        writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        writer.execute("INSERT INTO sample VALUES (1)")
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("INSERT INTO sample VALUES (2)")
        assert Path(str(src)+"-wal").stat().st_size>0
        save([(1,)])
        writer.commit()
    # SQLite may retain an empty or checkpointable WAL sidecar on macOS after
    # the last Python connection closes. Validate the source through a fresh
    # connection instead of depending on sidecar unlink timing.
    if Path(str(src)+"-wal").exists():
        with closing(sqlite3.connect(src)) as reopened:
            assert reopened.execute("PRAGMA integrity_check").fetchone()==("ok",)
            assert reopened.execute("SELECT n FROM sample ORDER BY n").fetchall()==[(1,)]
    original = src.read_bytes()
    save([(1,),(2,)])
    assert src.read_bytes()==original
    print("  [OK] active WAL, uncommitted row excluded and closed WAL reopened")


def snapshot_failures(root):
    def restore(src,dst,error):
        run(root,"etcd-snapshot","restore","--data-dir",root,"--name",src,"--db",dst,error=error)

    src = root/"saved'copy.db"
    dst = root/"target.db"
    with closing(sqlite3.connect(src)) as db:
        db.execute("CREATE TABLE one(id INTEGER)")
    original = src.read_bytes()
    restore(src,src,"target must be separate")
    restore(src,str(root)+"/./"+src.name,"target must be separate")
    dst.touch()
    restore(dst,src,"empty or inaccessible")
    dst.write_bytes(b"preserve")
    for suffix in ("-wal","-shm","-journal"):
        sidecar = Path(str(dst)+suffix)
        sidecar.write_bytes(b"pending")
        restore(src,dst,"no SQLite sidecars")
        assert dst.read_bytes()==b"preserve" and sidecar.read_bytes()==b"pending"
        sidecar.unlink()
    restore(dst,src,"VACUUM INTO snapshot failed")
    dst.unlink()
    dst.mkdir()
    restore(src,dst,"failed atomically replacing")
    dst.rmdir()
    assert src.read_bytes()==original and not list(root.glob("*.tmp"))
    run(root,"etcd-snapshot","restore","--data-dir",root,"--name",src,"--db",dst)
    assert src.read_bytes()==original and dst.stat().st_mode & 0o777 == 0o600
    with closing(sqlite3.connect(dst)) as db:
        assert db.execute("SELECT * FROM one").fetchall()==[]
    assert not [p for p in root.iterdir() if p.name.startswith(src.name+"-")]


def maintenance(root):
    def token(action, *args, **kw):
        return run(root,"token",action,"--data-dir",root,*args,**kw)

    initial = credentials(root)
    for value in (" token","tail ","a\rb","a\nb","a"*128):
        token("rotate","--new-token",value,error="failed writing rotated server token")
        assert credentials(root)==initial
    token("create",error="requires --node")
    token("create","--node","BAD",error="requires --node")
    token("create","--role","viewer","--node","worker",error="--node requires")
    token("create","--ttl","invalid",error="invalid --ttl")
    token("delete",error="missing required argument")
    token("create","--node","worker","bad.id",error="bootstrap token")
    token("create","--node","worker","abc",error="token too short")
    for explicit in ("abcd", "userprovided"):
        assert token("create","--node","worker",explicit).strip()==explicit
        assert explicit[:6] in token("delete",explicit[:6])
    for ttl in ("0","1d","5m","30s","45","1h"):
        secret = token("create","--node","worker","--ttl",ttl).strip()
        listing = token("list")
        assert secret not in listing and len(listing.splitlines()) == 2
        key = listing.splitlines()[1].split("\t")[0]
        assert key and key in token("delete",key)
        assert len(token("list").splitlines()) == 1
        token("delete",key,error="fatal")

    def cert(action, *args, **kw):
        return run(root,"certificate",action,"--data-dir",root,*args,**kw)

    tls = root/"tls"
    ca = tls/"server-ca.crt"
    cert("check",error="certificate check")
    cert("rotate-ca","--path",root/"missing",error="certificate rotate-ca")
    cert("rotate-ca")
    original = ca.read_bytes()
    cert("check")
    cert("rotate-ca")
    assert original != ca.read_bytes()
    custom = root/"custom"
    run(root,"certificate","rotate-ca","--data-dir",custom)
    cert("rotate-ca","--path",custom/"tls","--tls-san","DNS:worker.test,IP:127.0.0.2")
    assert ca.read_bytes() == (custom/"tls/server-ca.crt").read_bytes()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1",0))
        port = listener.getsockname()[1]
    context = ssl.create_default_context(cafile=ca)
    context.load_cert_chain(tls/"client-admin.crt",tls/"client-admin.key")
    with subprocess.Popen([BIN,"server","--data-dir",root,"--https-listen-port",str(port),
                           "--container-runtime-endpoint",root/"absent.sock"],
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as proc:
        try:
            for hostname in ("worker.test","127.0.0.2"):
                deadline = time.monotonic()+5
                while True:
                    try:
                        sock = socket.create_connection(("127.0.0.1",port),timeout=3)
                        break
                    except ConnectionRefusedError:
                        if proc.poll() is not None or time.monotonic() > deadline:
                            raise
                        time.sleep(.02)
                with context.wrap_socket(sock,server_hostname=hostname) as conn:
                    conn.sendall(b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    assert b" 200 " in conn.recv(4096).splitlines()[0]
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def snapshot(action,*args):
        return run(root,"etcd-snapshot",action,"--data-dir",root,*args)

    folder = root/"snapshots"
    folder.mkdir(exist_ok=True)
    labels = ["first-longer","first","z","b"] + [f"backup-{n}" for n in range(20,0,-1)]
    for label in labels:
        (folder/label).touch()
    assert [line.split("\t")[0] for line in snapshot("ls").splitlines()[1:]] == sorted(labels)
    for item in folder.iterdir():
        item.unlink()
    # A truncated directory entry must never alias another snapshot in prune.
    exact = folder/("a"*127)
    exact.write_bytes(b"snapshot")
    for label in ("a"*128,"b","ignored.tmp"):
        (folder/label).touch()
    (folder/"link").symlink_to(exact)
    (folder/"directory").mkdir()
    listed = [line.split("\t") for line in snapshot("ls").splitlines()[1:]]
    assert [(row[0], row[2]) for row in listed] == [(exact.name,"8"), ("b","0")], listed
    assert "Pruned 0 snapshot(s), kept 2" in snapshot("prune","--snapshot-retention","2")
    assert exact.read_bytes() == b"snapshot" and (folder/"link").is_symlink()
    (folder/"directory").rmdir()
    for item in folder.iterdir():
        item.unlink()
    if os.geteuid() != 0:
        blocked = folder/"blocked"
        blocked.touch()
        folder.chmod(0o500)
        try:
            run(root,"etcd-snapshot","delete","--data-dir",root,"blocked",error="failed deleting snapshot")
            assert blocked.is_file()
        finally:
            folder.chmod(0o700)
            blocked.unlink()
    for prefix in ("batch-c","batch-b","other","batch-a"):
        snapshot("save","--name",prefix)
    names = sorted(f.name for f in folder.iterdir())
    assert len(names)==4
    assert [s.split("\t")[0] for s in snapshot("ls").splitlines()[1:]]==names
    snapshot("prune","--name","batch-","--snapshot-retention","1")
    assert sorted(f.name for f in folder.iterdir())==names[2:]
    restored = root/"copy.db"
    snapshot("restore","--name",folder/names[2],"--db",restored)
    with closing(sqlite3.connect(restored)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone()==("ok",)
        assert db.execute("SELECT count(*) FROM k3s_secrets").fetchone()==(2,)
    for name in names[2:]:
        snapshot("delete",name)
    assert not list(folder.iterdir())
    snapshot("save")
    saved, = folder.iterdir()
    assert saved.name.startswith("on-demand-")
    saved.rename(folder/"k3s-snapshot.db")
    snapshot("restore","--db",restored)
    with closing(sqlite3.connect(restored)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone()==("ok",)
    snapshot("delete","k3s-snapshot.db")


def passthrough(root):
    # Capture the exact argv handed to the child without reading any host kubeconfig.
    env = dict(os.environ, PATH=str(root), KUBECONFIG="", K3S_KACT_BIN="/bin/echo")
    run(root,"kact","version",env=dict(env,K3S_KACT_BIN=""),error="binary not found")
    invalid = root/"non-executable"
    invalid.touch(mode=0o600)
    failure = subprocess.run([BIN,"kact","version"],cwd=root,env=dict(env,K3S_KACT_BIN=str(invalid)),
                             capture_output=True,text=True,timeout=10)
    assert failure.returncode == 126 and f"failed to execute {invalid}" in failure.stderr, failure
    run(root,"kubectl","get","pods",env=env,error="binary not found")
    assert run(root,"kact","--version-test","arg",env=env).strip()=="--version-test arg"
    (root/"kubectl").write_text('#!/bin/sh\nprintf "%s " "$@"\n')
    (root/"kubectl").chmod(0o700)
    (root/"k3s-data").mkdir()
    (root/"k3s-data/kubeconfig.yaml").touch()
    assert run(root,"kubectl","get","pods",env=env).strip()=="--kubeconfig ./k3s-data/kubeconfig.yaml get pods"
    assert run(root,"kubectl","--kubeconfig=x","get",env=env).strip()=="--kubeconfig=x get"
    assert run(root,"kubectl","get",env=dict(env,KUBECONFIG="x")).strip()=="get"


def corrupt_rotation(root, db):
    state = "SELECT * FROM k3s_enc_state"
    records = "SELECT * FROM k3s_secrets ORDER BY id"
    original = db.execute(state).fetchall()
    ident, blob = db.execute("SELECT id,encrypted_blob FROM k3s_secrets ORDER BY id DESC LIMIT 1").fetchone()
    prefix = "k3s:enc:v1:"
    assert blob.startswith(("k3s:enc:v2:", "k3s:enc:v1:"))
    key = hashlib.sha256(b"k3s-mac-v1:" + credentials(root)[2].encode()).digest()

    # Sign malformed v1 fields with the disposable database key to exercise decoding
    # after authentication, independently of the implementation under test.
    def signed(fields):
        body = prefix + fields
        return body + ":" + hmac.digest(key, body.encode(), "sha256").hex()

    if blob.startswith("k3s:enc:v1:"):
        assert signed(blob[len(prefix):].rsplit(":",1)[0]) == blob
        cases = [
            ("damaged", "missing k3s:enc:v1"),
            (prefix+"k1", "malformed secret envelope"),
            (blob[:-1], "secret MAC length invalid"),
            (blob[:-1]+("1" if blob[-1]=="0" else "0"), "secret MAC authentication failed"),
            (signed("!:00:00"), "invalid key_id in envelope"),
            (signed("k1:00:00"), "invalid nonce or ciphertext hex"),
            (signed("k1:"+"z"*32+":00"), "invalid nonce hex"),
            (signed("k1:"+"0"*32+":zz"), "invalid ciphertext hex"),
        ]
    else:
        cases = [
            ("damaged", "missing k3s:enc:v1"),
            ("k3s:enc:v2:k1", "invalid key_id in v2 envelope"),
            ("k3s:enc:v2:!:00:00", "invalid key_id in v2 envelope"),
            ("k3s:enc:v2:k1:00:00", "invalid v2 nonce or AEAD payload hex"),
            ("k3s:enc:v2:k1:"+"z"*24+":"+"0"*32, "invalid v2 nonce hex"),
            ("k3s:enc:v2:k1:"+"0"*24+":"+"z"*32, "invalid v2 AEAD ciphertext hex"),
            (blob[:-1], "invalid v2 nonce or AEAD payload hex"),
            (blob[:-1]+("1" if blob[-1]=="0" else "0"), "secret AEAD+AAD authentication failed"),
            (signed("!:00:00"), "invalid key_id in envelope"),
            (signed("k1:00:00"), "invalid nonce or ciphertext hex"),
            (signed("k1:"+"z"*32+":00"), "invalid nonce hex"),
            (signed("k1:"+"0"*32+":zz"), "invalid ciphertext hex"),
        ]
    update = "UPDATE k3s_secrets SET encrypted_blob=? WHERE id=?"
    try:
        for damaged, error in cases:
            with db:
                db.execute(update,(damaged,ident))
            before = db.execute(records).fetchall()
            run(root,"secrets-encrypt","rotate-keys","--data-dir",root,error=error)
            assert db.execute(records).fetchall() == before
            assert db.execute(state).fetchall() == original
    finally:
        with db:
            db.execute(update,(blob,ident))
    with db:
        original_id, = db.execute("SELECT key_id FROM k3s_secrets WHERE id=?",(ident,)).fetchone()
    for column, bad, good, error in (("key_id","other",original_id,"Secret key_id mismatch"),
                                    ("encrypted_blob","k3s:plain:v1:{}",blob,"inconsistent Secret encryption state")):
        try:
            with db:
                db.execute(f"UPDATE k3s_secrets SET {column}=? WHERE id=?",(bad,ident))
            before = db.execute(records).fetchall()
            run(root,"secrets-encrypt","rotate-keys","--data-dir",root,error=error)
            assert db.execute(records).fetchall() == before
            assert db.execute(state).fetchall() == original
        finally:
            with db:
                db.execute(f"UPDATE k3s_secrets SET {column}=? WHERE id=?",(good,ident))
    print("  [OK] mismatched key ID and plaintext downgrade rejected atomically")
    print("  [OK] 8 malformed Secret envelopes preserve all records and rotation state")


def reject_registration(root):
    root.mkdir()
    run(root,"token","list","--data-dir",root)
    with closing(sqlite3.connect(root/"state.db")) as db:
        db.execute("""CREATE TRIGGER refuse_registration BEFORE INSERT ON k3s_nodes
                      BEGIN SELECT RAISE(ABORT,'refused registration'); END""")
        revision = db.execute("SELECT rv FROM k3s_seq").fetchall()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            port = listener.getsockname()[1]
        run(root,"server","--disable-tls","--bind-address","127.0.0.1","--port",str(port),
            "--data-dir",root,"--container-runtime-endpoint",root/"absent.sock",error="node registration failed")
        assert db.execute("SELECT rv FROM k3s_seq").fetchall() == revision
        assert db.execute("SELECT COUNT(*) FROM k3s_nodes").fetchone() == (0,)


def reject_old_store(root):
    root.mkdir()
    with closing(sqlite3.connect(root/"state.db")) as db:
        db.executescript("""
            CREATE TABLE k3s_services(id TEXT PRIMARY KEY,namespace TEXT,name TEXT,
                cluster_ip TEXT,node_port INTEGER,service_type TEXT,port INTEGER);
            INSERT INTO k3s_services VALUES('old','default','old','10.43.0.10',0,'ClusterIP',80);
        """)
        schema = "SELECT sql FROM sqlite_master ORDER BY name"
        before = db.execute(schema).fetchall()
        for cmd in (("server",),("token","create","--node","worker"),("token","list"),
                    ("token","delete","abcdef"),("secrets-encrypt","status")):
            run(root,*cmd,"--data-dir",root,error="schema migration failed")
            assert db.execute(schema).fetchall() == before
            assert db.execute("SELECT cluster_ip FROM k3s_services").fetchall() == [("10.43.0.10",)]
    print("  [OK] incompatible Service schema rejected without partial initialization")


def main(root):
    reject_old_store(root/"old-store")
    reject_registration(root/"refused")
    with TemporaryDirectory(dir=root) as directory:
        passthrough(Path(directory))
    with TemporaryDirectory(dir=root) as directory:
        startup_failures(Path(directory))
    for exercise in (route_selection,identity_failures,snapshot_failures,snapshot_wal):
        with TemporaryDirectory(dir=root) as directory:
            exercise(Path(directory))
    run(root,"agent",error="are required")
    agent = ("--ca-cert","missing","--token","test")
    run(root,"agent","--server","https://localhost","--node","BAD",*agent,error="invalid node")
    for server in ("https://localhost:99999","http://localhost","localhost","https://","https://:6443",
                   "https://localhost/path","https://user@localhost"):
        run(root,"agent","--server",server,*agent,error="invalid --server URL")
    run(root,"agent","--server","https://localhost",*agent,"--node-ip","invalid",error="Invalid --node-ip")
    run(root,"agent","--server","https://localhost:6443",*agent,"--node-ip","invalid",error="Invalid --node-ip")
    run(root,"check-config","--container-runtime-endpoint","relative",error="STATUS: fail")
    run(root,"check-config","--container-runtime-endpoint",str(root/"absent.sock"),error="STATUS: fail")
    run(root,"kubeconfig","--data-dir",root,error="missing server token")
    run(root,"kubeconfig","--data-dir",root,"--mtls",error="client cert/key not found")
    run(root,"certificate","status","--data-dir",root,error="certificate status")
    run(root,"etcd-snapshot","delete","--data-dir",root,"../invalid",error="invalid snapshot name")
    run(root,"etcd-snapshot","delete","--data-dir",root,"missing",error="snapshot not found")
    initial = start(root)
    maintenance(root)
    start(root,initial)
    run(root,"token","rotate","--data-dir",root)
    rotated = credentials(root)
    assert rotated[0] != initial[0] and rotated[1:] == initial[1:]
    start(root,rotated)
    with closing(sqlite3.connect(root/"state.db")) as db:
        query = "SELECT id,encrypted_blob,key_id FROM k3s_secrets ORDER BY id"
        before = db.execute(query).fetchall()
        assert len(before) == 2
        corrupt_rotation(root, db)
        db.execute("CREATE TRIGGER fail_blob BEFORE UPDATE OF encrypted_blob ON k3s_secrets "
                   "WHEN OLD.id=(SELECT max(id) FROM k3s_secrets) BEGIN SELECT RAISE(IGNORE); END")
        db.commit()
        run(root,"secrets-encrypt","rotate-keys","--data-dir",root,error="failed updating secret blob")
        assert before == db.execute(query).fetchall() and credentials(root) == rotated
        db.execute("DROP TRIGGER fail_blob")
        db.commit()
        db.execute("CREATE TRIGGER fail_key BEFORE UPDATE ON k3s_enc_state "
                   "BEGIN SELECT RAISE(ABORT,'injected'); END")
        db.commit()
        run(root,"secrets-encrypt","rotate-keys","--data-dir",root,error="failed saving secrets encryption state")
        assert before == db.execute(query).fetchall() and credentials(root) == rotated
        db.execute("DROP TRIGGER fail_key")
        db.commit()
    run(root,"secrets-encrypt","rotate","--data-dir",root)
    for action in ("rotate","prepare"):
        run(root,"secrets-encrypt",action,"--data-dir",root,error="finish re-encryption")
    run(root,"secrets-encrypt","reencrypt","--data-dir",root)
    start(root,credentials(root))
    logical = "SELECT id,rv,version,updated_at_ms FROM k3s_secrets ORDER BY id"
    with closing(sqlite3.connect(root/"state.db")) as db:
        old_values = db.execute(logical).fetchall()
        old_blobs = db.execute(query).fetchall()
        run(root,"secrets-encrypt","rotate-keys","--data-dir",root)
        assert db.execute(logical).fetchall() == old_values
        assert all(a[1] != b[1] for a,b in zip(old_blobs,db.execute(query).fetchall(),strict=True))
    updated = credentials(root)
    assert updated[2] != rotated[2] and updated[:2] == rotated[:2]
    cycles = int(os.environ.get("K3S_ROTATION_RUNS","1"))
    if cycles < 1:
        raise ValueError("K3S_ROTATION_RUNS must be positive")
    live = updated
    for _ in range(cycles):
        live = start(root,live,rotate=True)
    start(root,live)
    (root/"server"/"token").write_text("")
    run(root,"server","--data-dir",root,"--container-runtime-endpoint",root/"absent.sock",error="inaccessible server credentials")
    other = root/"other"
    other.mkdir()
    assert set(initial).isdisjoint(start(other))
    with closing(sqlite3.connect(other/"state.db")) as db:
        db.execute("DELETE FROM k3s_enc_state")
        db.commit()
    run(other,"secrets-encrypt","status","--data-dir",other,error="missing encryption state")
    run(other,"server","--data-dir",other,"--container-runtime-endpoint",other/"absent.sock",error="cannot initialize encryption state")
    print("  [OK] CLI validation, loopback API, independent credentials, restart, PKI integrity and read-only snapshot restore")


if __name__ == "__main__":
    with TemporaryDirectory(dir="/tmp") as directory:
        main(Path(directory))
