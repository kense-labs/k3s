"""Require real CLI transactions to fail closed when both entropy sources fail."""
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile


def check(normal, fault, root):
    def invoke(exe, *args, error=None):
        p = subprocess.run([exe,*args,"--data-dir",root], cwd=root, capture_output=True,
                           text=True,timeout=8)
        if error is None:
            assert p.returncode == 0, (args,p.stderr)
        else:
            assert p.returncode == 1 and error in p.stderr, (args,p.returncode,p.stderr)

    server = ("server","--bind-address","127.0.0.1","--container-runtime-endpoint",root/"absent.sock")
    invoke(fault,*server,error="invalid or inaccessible server credentials")
    assert not (root/"server/token").exists()
    invoke(fault,"token","rotate",error="CSPRNG unavailable")
    invoke(fault,"certificate","rotate-ca",error="cannot generate cluster CA")
    invoke(normal,"certificate","rotate-ca")
    tls = root/"tls"
    original = {p.name:p.read_bytes() for p in tls.iterdir()}
    invoke(fault,"certificate","rotate",error="cannot issue server and admin certificates")
    assert original == {p.name:p.read_bytes() for p in tls.iterdir()}
    invoke(normal,*server,"--enc-key","short",error="invalid encryption key")
    invoke(fault,*server,error="CSPRNG unavailable")
    invoke(fault,*server,"--enc-key","1"*64,error="CSPRNG unavailable for TLS internal secret")
    invoke(fault,"token","create","--node","worker",error="system CSPRNG unavailable for join token")
    invoke(fault,"secrets-encrypt","rotate-keys",error="CSPRNG unavailable")
    with sqlite3.connect(root/"state.db") as db:
        assert db.execute("SELECT primary_key FROM k3s_enc_state").fetchall()==[("1"*64,)]
        assert db.execute("SELECT COUNT(*) FROM k3s_join_tokens").fetchone()==(0,)
        db.execute("""INSERT INTO k3s_secrets
            (id,namespace,name,encrypted_blob,key_id,created_at_ms,updated_at_ms)
            VALUES ('s','default','private','k3s:plain:v1:{}','plain',1,1)""")
        db.commit()
        before = db.execute("SELECT * FROM k3s_enc_state").fetchall()
        invoke(fault,"secrets-encrypt","reencrypt",error="CSPRNG unavailable for secret nonce")
        assert db.execute("SELECT * FROM k3s_enc_state").fetchall()==before
        assert db.execute("SELECT encrypted_blob FROM k3s_secrets").fetchone()==("k3s:plain:v1:{}",)
        db.execute("UPDATE k3s_secrets SET encrypted_blob=?", ("k3s:plain:v1:"+"x"*1801,))
        db.commit()
        invoke(normal,"secrets-encrypt","reencrypt",error="secret payload exceeds 1800 byte limit")
        assert db.execute("SELECT * FROM k3s_enc_state").fetchall()==before
    print("  [OK] unavailable OS entropy prevents credential creation, PKI replacement and key rotation")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="entropy-") as tmp:
        check(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve(),Path(tmp))
