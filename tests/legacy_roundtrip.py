"""Exercise fresh-store configuration migration across the Kiri/CRI boundary."""
from contextlib import contextmanager, closing
import hashlib
from pathlib import Path
import sqlite3
import ssl
import subprocess
import sys
import tempfile

from managed_runtime import Api, BIN, ENV, command, free_port, process, until

NS = "/api/v1/namespaces/default/"
FIXTURES = {"configmaps": "fixture", "secrets": "Zml4dHVyZQ=="}


@contextmanager
def boot(root, binary):
    args = command(root,"--dns-port",str(free_port()))
    args[0] = binary
    legacy = binary != BIN
    if legacy:
        args.extend(["--kiri-socket",root/"absent.sock"])
    port = int(args[args.index("--https-listen-port")+1])
    with process(args) as server:
        # The key can be published before the certificate on a fresh store.
        required = ("server-ca.crt", "client-admin.key", "client-admin.crt")
        until(lambda: all((root/"tls"/name).is_file() for name in required),"bootstrap",server)
        api = Api(port,root/"tls")
        if legacy:
            # Old test leaves lack AKI. CA signature and hostname remain mandatory.
            api.context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        def ready():
            try:
                return bool(api.call("/version")["gitVersion"])
            except ConnectionRefusedError:
                api.conn.close()
                return False
        with closing(api.conn):
            until(ready,"API",server)
            yield api
    with closing(sqlite3.connect(root/"state.db")) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]


def check(root, old):
    original, target = root/"old", root/"new"
    original.mkdir()
    target.mkdir()
    with boot(original,old) as api:
        print("source",api.call("/version")["gitVersion"])
        before = {}
        for kind, value in FIXTURES.items():
            api.create(NS+kind,"baseline",data={"key":value})
            obj = api.call(NS+kind+"/baseline")
            assert obj["data"] == {"key":value}
            before[kind] = obj

    def digest():
        return hashlib.sha256((original/"state.db").read_bytes()).digest()
    initial = digest()
    # Never run the new binary against the rollback store. Test the rejected
    # in-place path only against a separate SQLite backup.
    probe = root/"probe"
    probe.mkdir()
    with closing(sqlite3.connect(original/"state.db")) as src, closing(sqlite3.connect(probe/"state.db")) as dst:
        src.backup(dst)
        schema = "SELECT sql FROM sqlite_master ORDER BY name"
        prior = dst.execute(schema).fetchall()
        test = subprocess.run([BIN,"token","list","--data-dir",probe],env=ENV,
                              capture_output=True,timeout=15)
        assert test.returncode and b"schema migration failed" in test.stderr
        assert prior == dst.execute(schema).fetchall()
    migrated = {}
    with boot(target,BIN) as api:
        for kind, obj in before.items():
            created = api.create(NS+kind,"baseline",data=obj["data"])
            assert created["metadata"]["uid"] != obj["metadata"]["uid"]
            assert created["data"] == obj["data"]
            migrated[kind] = created
        api.create(NS+"configmaps","candidate-only",data={"key":"new"})
    assert initial == digest()
    with boot(original,old) as api:
        for kind, obj in before.items():
            assert api.call(NS+kind+"/baseline") == obj
        api.call(NS+"configmaps/candidate-only",status=(404,))
    with boot(target,BIN) as api:
        for kind, obj in migrated.items():
            assert api.call(NS+kind+"/baseline") == obj
        assert api.call(NS+"configmaps/candidate-only")["data"] == {"key":"new"}
    print("PASS rejected in-place schema without partial DDL, fresh ConfigMap/Secret replay, "
          "new UIDs, independent rollback and restart")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("expected at least one historic Linux binary")
    for binary in sys.argv[1:]:
        with tempfile.TemporaryDirectory(dir="/tmp",prefix="k3-legacy-") as tmp:
            check(Path(tmp),Path(binary).resolve())
