#!/usr/bin/env python3
"""Wave C adversarial E2E regressions:
1. Default k3s:enc:v2 AEAD+AAD, >64 KiB Secret key rotation (16383B cap raised),
   and --secrets-encryption-reject-v1 enforcement.
2. HA Raft cluster with shared external KEK (--secrets-encryption-key-file):
   wrapped DEK in SQLite, linearizable read from follower, zero plaintext DEK on disk.
3. 3-node Raft leader lease step-down on quorum loss, partitioned linearizable read 503,
   minority /member/remove rejection, and two-phase follower staging isolation
   (Phase 1 stages .raft-staged.db without advancing commitIndex/state.db until Phase 2).
"""
import base64
import http.client
import json
import os
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_ssl_ctx(ca_crt: Path, client_crt: Path = None, client_key: Path = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(ca_crt))
    ctx.check_hostname = False
    if client_crt and client_key:
        ctx.load_cert_chain(str(client_crt), str(client_key))
    return ctx


def https_req(port: int, ctx: ssl.SSLContext, method: str, path: str,
              body=None, token: str = None, timeout: float = 8.0):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=timeout)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    payload = None
    if body is not None:
        payload = body if isinstance(body, (bytes, str)) else json.dumps(body)
    try:
        conn.request(method, path, body=payload, headers=headers)
        r = conn.getresponse()
        raw = r.read().decode("utf-8", errors="replace")
        return r.status, raw
    finally:
        conn.close()


def stop_proc(proc):
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:
        proc.terminate()
    try:
        proc.wait(timeout=6)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            proc.kill()
        proc.wait(timeout=3)


def start_server(binary: str, data_dir: Path, port: int, extra: list[str], env=None):
    log = open(data_dir / "server.log", "wb")
    sup_port = free_port()
    proc = subprocess.Popen(
        [
            binary, "server",
            "--data-dir", str(data_dir),
            "--https-listen-port", str(port),
            "--supervisor-port", str(sup_port),
            "--node-ip", "127.0.0.1",
            "--bind-address", "127.0.0.1",
            "--tls-san", "IP:127.0.0.1",
            "--dns-port", "0",
            "--ingress-port", "0",
            "--tick-ms", "200",
            "--disable-agent",
            "--container-runtime-endpoint", str(data_dir / "absent.sock"),
            *extra,
        ],
        stdout=log, stderr=log, env=env, start_new_session=True,
    )
    ca_p = data_dir / "tls" / "server-ca.crt"
    crt_p = data_dir / "tls" / "client-admin.crt"
    key_p = data_dir / "tls" / "client-admin.key"
    dl = time.monotonic() + 25.0
    while time.monotonic() < dl:
        if proc.poll() is not None:
            raise RuntimeError(f"k3s exited early:\n{(data_dir / 'server.log').read_text(errors='replace')}")
        if ca_p.exists() and crt_p.exists() and key_p.exists():
            try:
                ctx = make_ssl_ctx(ca_p, crt_p, key_p)
                st, _ = https_req(port, ctx, "GET", "/readyz", timeout=2.0)
                if st == 200:
                    return proc, log
            except Exception:
                pass
        time.sleep(0.1)
    raise RuntimeError(f"k3s not ready:\n{(data_dir / 'server.log').read_text(errors='replace')}")


def test_default_v2_large_rotation_and_reject_v1(binary: str):
    print("[waveC] 1. Testing default AEAD v2, 70 KiB Secret rotation, and --secrets-encryption-reject-v1...")
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="k3s-wc-crypto-") as tmp:
        root = Path(tmp)
        dd = root / "s1"
        dd.mkdir()
        p1 = free_port()
        tok = "wavec-crypto-token-123456"

        # 1a. Start with NO K3S_SECRET_CIPHER env -> must default to k3s:enc:v2
        clean_env = {k: v for k, v in os.environ.items() if k not in ("K3S_SECRET_CIPHER", "K3S_SECRETS_ENCRYPTION_REJECT_V1")}
        proc, log = start_server(binary, dd, p1, ["--token", tok], env=clean_env)
        try:
            ctx = make_ssl_ctx(dd / "tls/server-ca.crt", dd / "tls/client-admin.crt", dd / "tls/client-admin.key")
            big_val = ("A" * 70000)
            st, body = https_req(p1, ctx, "POST", "/api/v1/namespaces/default/secrets", {
                "apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "big-secret"},
                "type": "Opaque",
                "data": {"blob": base64.b64encode(big_val.encode()).decode()},
            })
            assert st == 201, f"create 70KiB secret failed: {st} {body}"

            with sqlite3.connect(str(dd / "state.db")) as db:
                blob, kid = db.execute("SELECT encrypted_blob, key_id FROM k3s_secrets WHERE name='big-secret'").fetchone()
            assert blob.startswith(f"k3s:enc:v2:{kid}:"), f"expected default v2 envelope, got {blob[:32]}"
            assert len(blob) > 100000, f"expected large envelope (>100KB), got {len(blob)}"

            # Rotate keys on >64KiB secret (used to fail hard at 16383B limit!)
            rot = subprocess.run(
                [binary, "secrets-encrypt", "rotate-keys", "--data-dir", str(dd)],
                capture_output=True, text=True, env=clean_env, timeout=20,
            )
            assert rot.returncode == 0, f"rotate-keys on 70KiB secret failed: {rot.stdout}\n{rot.stderr}"

            st, body = https_req(p1, ctx, "GET", "/api/v1/namespaces/default/secrets/big-secret")
            assert st == 200, (st, body)
            got_val = base64.b64decode(json.loads(body)["data"]["blob"]).decode()
            assert got_val == big_val, f"70KiB secret corrupted after rotation: len={len(got_val)}"

            with sqlite3.connect(str(dd / "state.db")) as db:
                blob2, kid2 = db.execute("SELECT encrypted_blob, key_id FROM k3s_secrets WHERE name='big-secret'").fetchone()
            assert kid2 != kid and blob2.startswith(f"k3s:enc:v2:{kid2}:"), (kid, kid2, blob2[:32])
        finally:
            stop_proc(proc)
            log.close()

        # 1b. Create a legacy v1 secret under K3S_SECRET_CIPHER=v1, then verify --secrets-encryption-reject-v1 blocks it!
        v1_env = dict(clean_env, K3S_SECRET_CIPHER="v1")
        p2 = free_port()
        proc, log = start_server(binary, dd, p2, ["--token", tok], env=v1_env)
        try:
            ctx = make_ssl_ctx(dd / "tls/server-ca.crt", dd / "tls/client-admin.crt", dd / "tls/client-admin.key")
            st, body = https_req(p2, ctx, "POST", "/api/v1/namespaces/default/secrets", {
                "apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "legacy-v1"},
                "type": "Opaque",
                "stringData": {"k": "legacy-val"},
            })
            assert st == 201, (st, body)
            with sqlite3.connect(str(dd / "state.db")) as db:
                v1_blob, = db.execute("SELECT encrypted_blob FROM k3s_secrets WHERE name='legacy-v1'").fetchone()
            assert v1_blob.startswith("k3s:enc:v1:"), f"expected v1 envelope, got {v1_blob[:32]}"
        finally:
            stop_proc(proc)
            log.close()

        p3 = free_port()
        proc, log = start_server(binary, dd, p3, ["--token", tok, "--secrets-encryption-reject-v1"], env=clean_env)
        try:
            ctx = make_ssl_ctx(dd / "tls/server-ca.crt", dd / "tls/client-admin.crt", dd / "tls/client-admin.key")
            st_v2, _ = https_req(p3, ctx, "GET", "/api/v1/namespaces/default/secrets/big-secret")
            assert st_v2 == 200, f"v2 secret must still succeed under --secrets-encryption-reject-v1: {st_v2}"
            st_v1, b_v1 = https_req(p3, ctx, "GET", "/api/v1/namespaces/default/secrets/legacy-v1")
            assert st_v1 in (401, 403, 500), f"legacy v1 secret MUST be rejected under --secrets-encryption-reject-v1: {st_v1} {b_v1}"
        finally:
            stop_proc(proc)
            log.close()
    print("[waveC]   PASS default AEAD v2 + 70KiB rotation + --secrets-encryption-reject-v1")


def test_ha_shared_external_kek_and_raft_safety(binary: str):
    print("[waveC] 2. Testing 3-node HA Raft: shared external KEK, linearizable reads, 2-phase staging, lease step-down & minority remove...")
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="k3s-wc-raft-") as tmp:
        root = Path(tmp)
        kek = root / "shared-kek.hex"
        kek.write_text(os.urandom(32).hex() + "\n")
        kek.chmod(0o600)

        d1, d2, d3 = root / "s1", root / "s2", root / "s3"
        for d in (d1, d2, d3):
            d.mkdir()
        p1, p2, p3 = free_port(), free_port(), free_port()
        tok = "wavec-raft-secret-token-998877"
        procs, logs = [], []
        try:
            pr1, lg1 = start_server(binary, d1, p1, [
                "--cluster-init", "--node", "raft-1", "--token", tok,
                "--secrets-encryption-key-file", str(kek),
            ])
            procs.append(pr1); logs.append(lg1)
            ca_p = d1 / "tls/server-ca.crt"

            pr2, lg2 = start_server(binary, d2, p2, [
                "--server", f"https://127.0.0.1:{p1}", "--ca-cert", str(ca_p),
                "--node", "raft-2", "--token", tok,
                "--secrets-encryption-key-file", str(kek),
            ])
            procs.append(pr2); logs.append(lg2)

            pr3, lg3 = start_server(binary, d3, p3, [
                "--server", f"https://127.0.0.1:{p1}", "--ca-cert", str(ca_p),
                "--node", "raft-3", "--token", tok,
                "--secrets-encryption-key-file", str(kek),
            ])
            procs.append(pr3); logs.append(lg3)

            ctx = make_ssl_ctx(ca_p, d1 / "tls/client-admin.crt", d1 / "tls/client-admin.key")

            # Verify raft-meta.json mode 0600 & 3 peers converged
            assert (d1 / "raft-meta.json").stat().st_mode & 0o777 == 0o600
            st, rstat = https_req(p1, ctx, "GET", "/_k3s/raft/status", token=tok)
            assert st == 200, (st, rstat)
            st_j = json.loads(rstat)
            assert st_j["role"] == "leader" and len(st_j["peersCsv"].split(",")) == 3, st_j

            # Verify HA shared external KEK wraps DEK in SQLite on BOTH leader and follower
            st, sbody = https_req(p1, ctx, "POST", "/api/v1/namespaces/default/secrets", {
                "apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "ha-kek-secret"},
                "stringData": {"pw": "ha-kek-super-secret"},
            })
            assert st == 201, (st, sbody)

            # Linearizable read from Follower p2 (no resourceVersion=0) must see it immediately!
            st, got = https_req(p2, ctx, "GET", "/api/v1/namespaces/default/secrets/ha-kek-secret")
            assert st == 200, f"linearizable read from follower failed: {st} {got}"
            assert base64.b64decode(json.loads(got)["data"]["pw"]).decode() == "ha-kek-super-secret"

            for dd in (d1, d2, d3):
                with sqlite3.connect(str(dd / "state.db")) as db:
                    pk, = db.execute("SELECT primary_key FROM k3s_enc_state").fetchone()
                assert pk.startswith("k3s:dek:v1:"), f"{dd.name} stored unwrapped DEK: {pk[:24]}"
                assert kek.read_bytes().strip() not in (dd / "state.db").read_bytes()

            # Two-phase commit verification: send Phase 1 AppendEntries (stagedIndex > commitIndex)
            # directly to follower p2 -> must stage .raft-staged.db WITHOUT advancing applied/commitIndex!
            st, fstat_before = https_req(p2, ctx, "GET", "/_k3s/raft/status", token=tok)
            fj = json.loads(fstat_before)
            term_now = fj["term"]
            cidx_before = fj["commitIndex"]
            # Craft a dummy Phase 1 snapshot (re-using s2's own DB gzipped) with stagedIndex = cidx+1, commitIndex = cidx
            import gzip
            raw_db = (d2 / "state.db").read_bytes()
            snap_b64 = base64.b64encode(gzip.compress(raw_db)).decode()
            st, aresp = https_req(p2, ctx, "POST", "/_k3s/raft/append", {
                "term": term_now,
                "leaderName": "raft-1",
                "leaderUrl": f"https://127.0.0.1:{p1}",
                "stagedIndex": cidx_before + 1,
                "stagedTerm": term_now,
                "commitIndex": cidx_before,
                "lastAppliedTerm": term_now,
                "snapGzB64": snap_b64,
            }, token=tok)
            assert st == 200, (st, aresp)
            aj = json.loads(aresp)
            assert aj["ok"] is True and aj["staged"] == cidx_before + 1 and aj["applied"] == cidx_before, \
                f"Follower speculatively applied Phase 1 write before leaderCommit! {aj}"
            assert (d2 / ".raft-staged.db").exists(), "Phase 1 did not persist .raft-staged.db"

            # Now stop BOTH followers (p2 and p3) to isolate Leader p1 (1/3 minority)!
            stop_proc(pr2); stop_proc(pr3)

            # Leader p1 MUST automatically step down to follower once lease expires (~1.2-2.5s)!
            stepped_down = False
            dl = time.monotonic() + 12.0
            while time.monotonic() < dl:
                st, rs = https_req(p1, ctx, "GET", "/_k3s/raft/status", token=tok)
                if st == 200 and json.loads(rs)["role"] == "follower":
                    stepped_down = True
                    break
                time.sleep(0.2)
            assert stepped_down, f"Partitioned leader did NOT step down after lease expiry: {rs}"

            # Partitioned node MUST reject writes (503), minority /member/remove (409/503),
            # AND linearizable GET reads (503)!
            st_w, bw = https_req(p1, ctx, "POST", "/api/v1/namespaces/default/configmaps", {
                "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "split-brain-cm"},
            })
            assert st_w == 503, f"Partitioned node accepted write! {st_w} {bw}"

            st_r, br = https_req(p1, ctx, "GET", "/api/v1/namespaces/default/secrets/ha-kek-secret")
            assert st_r == 503, f"Partitioned node served stale linearizable read! {st_r} {br}"

            st_rm, brm = https_req(p1, ctx, "POST", "/_k3s/raft/member/remove", {"name": "raft-3"}, token=tok)
            assert st_rm in (409, 503), f"Partitioned minority allowed /member/remove! {st_rm} {brm}"

            # Verify resourceVersion=0 explicitly still allows local stale read if needed
            st_rv0, _ = https_req(p1, ctx, "GET", "/api/v1/namespaces/default/secrets/ha-kek-secret?resourceVersion=0")
            assert st_rv0 == 200, f"resourceVersion=0 local read should still work on partitioned node: {st_rv0}"
        finally:
            for p in procs:
                stop_proc(p)
            for lg in logs:
                lg.close()
    print("[waveC]   PASS HA external KEK + 2-phase staging + lease step-down + linearizable read fencing + minority remove guard")


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./build/k3s"
    test_default_v2_large_rotation_and_reject_v1(binary)
    test_ha_shared_external_kek_and_raft_safety(binary)
    print("PASS ALL Wave C Raft consensus, durability & encryption-at-rest regressions!")


if __name__ == "__main__":
    main()
