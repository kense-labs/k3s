"""Exercise external wrapping keys against a real standalone mTLS server."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import base64
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile

from managed_runtime import Api, BIN, command, process, reject, serving, until

FLAG = "--secrets-encryption-key-file"
PATH = "/api/v1/namespaces/default/secrets"


def server_args(root, key=None):
    extra = [] if key is None else [FLAG,key]
    return command(root,"--container-runtime-endpoint",root/"absent.sock",*extra)


@contextmanager
def serve(root,key):
    args = server_args(root,key)
    port = int(args[args.index("--https-listen-port")+1])
    with process(args) as proc:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"mTLS",proc)
        api = Api(port,root/"tls")
        with closing(api.conn):
            yield api


def check(tmp):
    root = tmp/"cluster"
    root.mkdir()
    key = tmp/"kek"
    wrong = tmp/"wrong"
    for f in (key,wrong):
        f.write_text(os.urandom(32).hex()+"\n")
        f.chmod(0o600)
    secret = os.urandom(48).hex()
    expected = base64.b64encode(secret.encode()).decode()
    db = root/"state.db"
    snap = tmp/"snapshot.db"
    def cli(group,action,*extra,selected=key,fail=False):
        args = [BIN,group,action,"--data-dir",root,FLAG,selected,*extra]
        p = subprocess.run(args,capture_output=True,timeout=12)
        assert p.returncode == int(fail), (action,p.returncode,p.stderr)
        assert key.read_bytes().strip() not in p.stdout+p.stderr
    def inspect(path):
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as conn:
            primary,prev = conn.execute("SELECT primary_key,prev_key FROM k3s_enc_state").fetchone()
            assert primary.startswith("k3s:dek:v1:k3s:enc:v1:")
            assert not prev or prev.startswith("k3s:dek:v1:k3s:enc:v1:")
            row, = conn.execute("SELECT encrypted_blob FROM k3s_secrets WHERE name='wrapped'").fetchone()
            assert row.startswith("k3s:enc:v1:")
        for f in (path,Path(str(path)+"-wal")):
            if f.exists():
                raw = f.read_bytes()
                assert all(v not in raw for v in (secret.encode(),expected.encode(),key.read_bytes().strip(),
                                                   bytes.fromhex(key.read_text())))
        return row
    def get(api):
        assert api.call(PATH+"/wrapped")["data"] == {"value":expected}
    key.chmod(0o644)
    reject(server_args(root,key),b"invalid external Secret key")
    assert not db.exists()
    key.chmod(0o400)
    link = tmp/"linked-key"
    link.symlink_to(key)
    reject(server_args(root,link),b"invalid external Secret key")
    malformed = tmp/"invalid-key"
    for data in (b"0"*63, b"g"*64, b"0"*64+b" "):
        malformed.write_bytes(data)
        malformed.chmod(0o600)
        reject(server_args(root,malformed),b"invalid external Secret key")
    assert not db.exists()
    with serve(root,key) as api:
        api.create(PATH,"wrapped",stringData={"value":secret})
        before = inspect(db)
        cli("secrets-encrypt","rotate-keys",selected=wrong,fail=True)
        cli("secrets-encrypt","disable",fail=True)
        assert inspect(db) == before
        for action in ("prepare","rotate","reencrypt"):
            cli("secrets-encrypt",action)
            get(api)
            inspect(db)
            if action == "rotate":
                api.create(PATH,"second",stringData={"value":secret})
            if action == "reencrypt":
                assert api.call(PATH+"/second")["data"] == {"value":expected}
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(cli,"secrets-encrypt","rotate-keys")
            for _ in range(12):
                get(api)
            future.result()
        assert inspect(db) != before
        cli("etcd-snapshot","save","--name",snap)
        assert inspect(snap) == inspect(db)
        saved = snap.read_bytes()
        cli("etcd-snapshot","save","--name",snap,selected=wrong,fail=True)
        assert snap.read_bytes() == saved
    for source in (db,snap):
        isolated = tmp/("copy-"+source.name)
        isolated.mkdir()
        shutil.copyfile(source,isolated/"state.db")
        for missing in (None,wrong):
            reject(server_args(isolated,missing),b"invalid persisted encryption state")
    damaged = tmp/"damaged"
    damaged.mkdir()
    shutil.copyfile(snap,damaged/"state.db")
    with closing(sqlite3.connect(damaged/"state.db")) as conn:
        conn.execute("UPDATE k3s_enc_state SET primary_key=substr(primary_key,1,length(primary_key)-1)")
        conn.commit()
    reject(server_args(damaged,key),b"invalid persisted encryption state")
    original = db.read_bytes()
    cli("etcd-snapshot","restore","--name",snap,selected=wrong,fail=True)
    assert db.read_bytes() == original
    reset = ["--cluster-reset","--cluster-reset-restore-path",snap]
    reject([*server_args(root,wrong),*reset],b"snapshot Secret key verification failed")
    assert db.read_bytes() == original
    for suffix in ("-wal","-shm","-journal"):
        sidecar = Path(str(db)+suffix)
        sidecar.write_bytes(b"pending")
        reject([*server_args(root,key),*reset],b"no SQLite sidecars")
        assert sidecar.read_bytes() == b"pending" and db.read_bytes() == original
        sidecar.unlink()
    cli("etcd-snapshot","restore","--name",snap)
    for suffix in ("-wal","-shm","-journal"):
        assert not Path(str(db)+suffix).exists(), suffix
    subprocess.run([*server_args(root,key),*reset],check=True,timeout=12)
    with serve(root,key) as api:
        get(api)
    legacy = tmp/"legacy"
    legacy.mkdir()
    target = tmp/"new %23#?"
    target.mkdir()
    output = target/"state.db"
    migrate = [BIN,"secrets-encrypt","migrate","--data-dir",legacy,FLAG,key,"--output",output]
    with serve(legacy,None) as api:
        api.create(PATH,"wrapped",stringData={"value":secret})
        reject(migrate,b"checkpoint SQLite")
        assert not output.exists()
    old = legacy/"state.db"
    with closing(sqlite3.connect(old)) as conn:
        old_key, = conn.execute("SELECT primary_key FROM k3s_enc_state").fetchone()
    reject(server_args(legacy,key),b"invalid persisted encryption state")
    previous = old.read_bytes()
    broken = tmp/"broken"
    broken.mkdir()
    shutil.copyfile(old,broken/"state.db")
    with closing(sqlite3.connect(broken/"state.db")) as conn:
        conn.execute("UPDATE k3s_secrets SET encrypted_blob='invalid'")
        conn.commit()
    damaged_source = (broken/"state.db").read_bytes()
    reject([broken if arg == legacy else arg for arg in migrate],b"cannot migrate Secret records")
    assert not output.exists() and (broken/"state.db").read_bytes() == damaged_source
    subprocess.run(migrate,check=True,timeout=15)
    assert old.read_bytes() == previous
    assert old_key.encode() not in output.read_bytes()
    assert output.stat().st_mode & 0o777 == 0o600
    inspect(output)
    reject(migrate,b"unused --output")
    reject(server_args(target,None),b"invalid persisted encryption state")
    with serve(target,key) as api:
        get(api)
    print("PASS offline legacy rebuild, original preserved and old data key absent")
    print("PASS external KEK, isolated DB and snapshot, wrong key, online rotation and restore")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        check(Path(tmp))
