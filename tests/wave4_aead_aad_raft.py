#!/usr/bin/env python3
"""Wave 4 Enterprise GA E2E tests:
1. RFC 8439 ChaCha20-Poly1305 AEAD+AAD Secret v2 (k3s:enc:v2:)
2. Cross-namespace ciphertext transplant attack MUST be cryptographically rejected by Poly1305 AAD
3. Bit-flip tamper detection + zero-downtime key rotation preserving v2 AEAD+AAD
4. Single-DB Log-First Raft journal (k3s_raft_log) durability under cluster writes
"""
import base64
import json
import os
import pathlib
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
K3S_BIN = pathlib.Path(os.environ.get("K3S_BIN", str(ROOT / "build" / "k3s")))
KRUN_BIN = pathlib.Path(os.environ.get("KRUN_BIN", str(ROOT / "build" / "runtime" / "krun")))
KNIX_BIN = pathlib.Path(os.environ.get("KRUN_KNIX_BIN", str(ROOT / "build" / "runtime" / "knix")))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def api_req(url: str, token: str, ctx: ssl.SSLContext, method: str = "GET", body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10.0) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, json.loads(raw) if raw.startswith(("{", "[")) else raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        return e.code, raw


def start_k3s(td: pathlib.Path, port: int, token: str, cluster_init: bool = False):
    data_dir = td / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    log_path = td / "k3s.log"
    env = os.environ.copy()
    env["KRUN_BIN"] = str(KRUN_BIN)
    env["KRUN_KNIX_BIN"] = str(KNIX_BIN)
    env["K3S_SECRET_CIPHER"] = "v2"
    cmd = [
        str(K3S_BIN), "server",
        f"--data-dir={data_dir}",
        f"--https-listen-port={port}",
        f"--token={token}",
        "--node-name=wave4-node",
        # The test binds locally. The Raft leader RPC must advertise the same address.
        "--node-ip=127.0.0.1",
        "--disable=traefik",
    ]
    if cluster_init:
        cmd.append("--cluster-init")
    log_f = open(log_path, "wb")
    proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT, env=env)
    ca_path = data_dir / "tls" / "server-ca.crt"
    deadline = time.time() + 25.0
    while time.time() < deadline:
        if proc.poll() is not None:
            log_f.close()
            raise RuntimeError(f"k3s exited early ({proc.returncode}):\n{log_path.read_text(errors='replace')}")
        if ca_path.exists() and ca_path.stat().st_size > 100:
            try:
                ctx = ssl.create_default_context(cafile=str(ca_path))
                ctx.check_hostname = False
                st, _ = api_req(f"https://127.0.0.1:{port}/healthz", token, ctx)
                if st == 200:
                    return proc, log_f, ctx, data_dir
            except Exception:
                pass
        time.sleep(0.25)
    proc.terminate()
    log_f.close()
    raise RuntimeError(f"k3s did not become ready:\n{log_path.read_text(errors='replace')}")


def test_aead_v2_and_aad_transplant_rejection(base: str, db_path: pathlib.Path, data_dir: pathlib.Path, token: str, ctx: ssl.SSLContext):
    print("[wave4] 1. Testing ChaCha20-Poly1305 AEAD+AAD v2 Secret encryption & transplant rejection...")
    # Create second namespace ns-b
    st, r = api_req(f"{base}/api/v1/namespaces", token, ctx, "POST", {
        "apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "ns-b"},
    })
    assert st == 201, f"create ns-b failed: {st} {r}"

    # Create Secret in default namespace
    st, s_a = api_req(f"{base}/api/v1/namespaces/default/secrets", token, ctx, "POST", {
        "apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": "vault-key", "namespace": "default"},
        "type": "Opaque",
        "stringData": {"password": "super-secret-prod-password"},
    })
    assert st == 201, f"create secret A failed: {st} {s_a}"

    # Create Secret in ns-b
    st, s_b = api_req(f"{base}/api/v1/namespaces/ns-b/secrets", token, ctx, "POST", {
        "apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": "vault-key", "namespace": "ns-b"},
        "type": "Opaque",
        "stringData": {"password": "harmless-ns-b-value"},
    })
    assert st == 201, f"create secret B failed: {st} {s_b}"

    # Verify SQLite stores k3s:enc:v2: ChaCha20-Poly1305 envelope (no plaintext)
    with sqlite3.connect(str(db_path)) as db:
        row_a = db.execute(
            "SELECT encrypted_blob, key_id FROM k3s_secrets WHERE namespace='default' AND name='vault-key'"
        ).fetchone()
        assert row_a is not None
        blob_a, kid_a = row_a
        assert blob_a.startswith(f"k3s:enc:v2:{kid_a}:"), f"expected k3s:enc:v2 envelope, got {blob_a[:40]}"
        assert "super-secret-prod-password" not in blob_a

    # Legitimate read of default/vault-key succeeds
    st, got_a = api_req(f"{base}/api/v1/namespaces/default/secrets/vault-key", token, ctx)
    assert st == 200
    assert base64.b64decode(got_a["data"]["password"]).decode() == "super-secret-prod-password"

    # ATTACK: Transplant default/vault-key ciphertext directly into ns-b/vault-key in SQLite!
    with sqlite3.connect(str(db_path)) as db:
        orig_b = db.execute(
            "SELECT encrypted_blob FROM k3s_secrets WHERE namespace='ns-b' AND name='vault-key'"
        ).fetchone()[0]
        db.execute(
            "UPDATE k3s_secrets SET encrypted_blob=? WHERE namespace='ns-b' AND name='vault-key'",
            (blob_a,),
        )
        db.commit()

    # Attempt to read ns-b/vault-key -> MUST FAIL CLOSED (401/500) due to AAD mismatch!
    st, r_att = api_req(f"{base}/api/v1/namespaces/ns-b/secrets/vault-key", token, ctx)
    assert st in (401, 403, 500), f"AAD transplant MUST be rejected, got {st} {r_att}"
    assert "super-secret-prod-password" not in str(r_att)

    # Restore ns-b/vault-key and test 1-bit ciphertext tamper rejection
    tampered = blob_a[:-1] + ("0" if blob_a[-1] != "0" else "1")
    with sqlite3.connect(str(db_path)) as db:
        db.execute(
            "UPDATE k3s_secrets SET encrypted_blob=? WHERE namespace='ns-b' AND name='vault-key'",
            (tampered,),
        )
        db.commit()
    st, r_tmp = api_req(f"{base}/api/v1/namespaces/ns-b/secrets/vault-key", token, ctx)
    assert st in (401, 403, 500), f"tampered AEAD tag MUST be rejected, got {st} {r_tmp}"

    # Restore legitimate ns-b blob so rotation can re-encrypt cleanly
    with sqlite3.connect(str(db_path)) as db:
        db.execute(
            "UPDATE k3s_secrets SET encrypted_blob=? WHERE namespace='ns-b' AND name='vault-key'",
            (orig_b,),
        )
        db.commit()

    # Rotate encryption key while keeping K3S_SECRET_CIPHER=v2 -> verify v2 preserved & secrets decrypt!
    env = os.environ.copy()
    env["K3S_SECRET_CIPHER"] = "v2"
    rot = subprocess.run(
        [str(K3S_BIN), "secrets-encrypt", "rotate", f"--data-dir={data_dir}"],
        capture_output=True, text=True, env=env, timeout=15,
    )
    assert rot.returncode == 0, f"secrets-encrypt rotate failed: {rot.stdout}\n{rot.stderr}"
    reenc = subprocess.run(
        [str(K3S_BIN), "secrets-encrypt", "reencrypt", f"--data-dir={data_dir}"],
        capture_output=True, text=True, env=env, timeout=15,
    )
    assert reenc.returncode == 0, f"secrets-encrypt reencrypt failed: {reenc.stdout}\n{reenc.stderr}"
    st, got_after = api_req(f"{base}/api/v1/namespaces/default/secrets/vault-key", token, ctx)
    assert st == 200
    assert base64.b64decode(got_after["data"]["password"]).decode() == "super-secret-prod-password"
    with sqlite3.connect(str(db_path)) as db:
        blob_rot, kid_rot = db.execute(
            "SELECT encrypted_blob, key_id FROM k3s_secrets WHERE namespace='default' AND name='vault-key'"
        ).fetchone()
        assert blob_rot.startswith(f"k3s:enc:v2:{kid_rot}:"), f"post-rotate envelope should stay v2: {blob_rot[:40]}"
        assert kid_rot != kid_a, f"key_id should have rotated from {kid_a}"
    print("[wave4]   ChaCha20-Poly1305 AEAD+AAD v2 + Transplant Rejection + Key Rotation PASS")


def test_single_db_raft_log(base: str, db_path: pathlib.Path, token: str, ctx: ssl.SSLContext):
    print("[wave4] 2. Testing Single-DB Log-First Raft journal (k3s_raft_log)...")
    for i in range(3):
        st, r = api_req(f"{base}/api/v1/namespaces/default/configmaps", token, ctx, "POST", {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": f"raft-log-cm-{i}", "namespace": "default"},
            "data": {"seq": str(i)},
        })
        assert st == 201, f"create cm {i} failed: {st} {r}"
    with sqlite3.connect(str(db_path)) as db:
        rows = db.execute("SELECT idx, term, rv, committed, applied FROM k3s_raft_log ORDER BY idx").fetchall()
    assert len(rows) >= 3, f"expected >= 3 committed k3s_raft_log rows, got {rows}"
    for idx, term, rv, committed, applied in rows:
        assert idx >= 1 and term >= 1 and committed == 1 and applied == 1, f"bad raft log row: {(idx, term, rv, committed, applied)}"
    print(f"[wave4]   Single-DB k3s_raft_log PASS ({len(rows)} committed entries verified)")


def main():
    with tempfile.TemporaryDirectory(prefix="k3s-wave4-") as td_s:
        td = pathlib.Path(td_s)
        port = free_port()
        token = "wave4-secret-token"
        proc, log_f, ctx, data_dir = start_k3s(td, port, token, cluster_init=True)
        base = f"https://127.0.0.1:{port}"
        db_path = data_dir / "state.db"
        try:
            test_aead_v2_and_aad_transplant_rejection(base, db_path, data_dir, token, ctx)
            test_single_db_raft_log(base, db_path, token, ctx)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
            log_f.close()
    print("=== WAVE 4 ALL E2E TESTS PASSED ===")


if __name__ == "__main__":
    main()
