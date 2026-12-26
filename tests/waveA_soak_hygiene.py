#!/usr/bin/env python3
"""Wave A verification: SQLite auto_vacuum/indexes, deployment revision pruning,
high-concurrency ORM pool headroom, and clean SIGTERM shutdown."""
import concurrent.futures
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
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "k3s"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def api(ctx, port, token, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        f"https://127.0.0.1:{port}{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
        return r.status, r.read().decode()


def main():
    assert BIN.exists(), f"missing binary: {BIN}"
    port = free_port()
    token = "wavea-secret-token"
    with tempfile.TemporaryDirectory(prefix="k3s-waveA-") as tmp:
        data_dir = Path(tmp) / "data"
        proc = subprocess.Popen(
            [
                str(BIN), "server",
                "--data-dir", str(data_dir),
                "--bind-address", "127.0.0.1",
                "--node-ip", "127.0.0.1",
                "--https-listen-port", str(port),
                "--token", token,
                "--node", "wavea-node",
                "--dns-port", "0",
                "--ingress-port", "0",
                "--disable-agent",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ca = data_dir / "tls" / "server-ca.crt"
            deadline = time.time() + 20
            ready = False
            while time.time() < deadline:
                assert proc.poll() is None, f"server exited early: {proc.stderr.read().decode()}"
                if ca.exists() and ca.stat().st_size > 0:
                    ctx = ssl.create_default_context(cafile=str(ca))
                    try:
                        st, body = api(ctx, port, token, "GET", "/readyz")
                        if st == 200 and "ok" in body:
                            ready = True
                            break
                    except Exception:
                        pass
                time.sleep(0.1)
            assert ready, "server did not become ready"
            ctx = ssl.create_default_context(cafile=str(ca))

            # 1. Verify SQLite incremental auto_vacuum and Wave A composite indexes.
            db_path = data_dir / "state.db"
            con = sqlite3.connect(str(db_path))
            av = con.execute("PRAGMA auto_vacuum").fetchone()[0]
            assert av == 2, f"expected auto_vacuum=2 (INCREMENTAL), got {av}"
            idxs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='index'")}
            for expected in ("idx_k3s_wev_lookup", "idx_k3s_events_time", "idx_k3s_events_lookup"):
                assert expected in idxs, f"missing index {expected}"

            # 2. Deployment revision history bounded to <= 10 and cleaned on delete.
            dep = {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "rev-bound", "namespace": "default"},
                "spec": {
                    "replicas": 0,
                    "selector": {"matchLabels": {"app": "rev-bound"}},
                    "template": {
                        "metadata": {"labels": {"app": "rev-bound"}},
                        "spec": {"containers": [{"name": "c", "image": "busybox:1"}]},
                    },
                },
            }
            st, _ = api(ctx, port, token, "POST", "/apis/apps/v1/namespaces/default/deployments", dep)
            assert st == 201, f"create deployment failed: {st}"
            for i in range(2, 16):
                dep["spec"]["template"]["spec"]["containers"][0]["image"] = f"busybox:{i}"
                st, _ = api(ctx, port, token, "PUT", "/apis/apps/v1/namespaces/default/deployments/rev-bound", dep)
                assert st == 200, f"update {i} failed: {st}"
            rev_cnt = con.execute(
                "SELECT count(*) FROM k3s_deployment_revisions WHERE namespace='default' AND name='rev-bound'"
            ).fetchone()[0]
            assert 1 <= rev_cnt <= 10, f"deployment revisions unbounded: {rev_cnt}"

            st, _ = api(ctx, port, token, "DELETE", "/apis/apps/v1/namespaces/default/deployments/rev-bound")
            assert st == 200, f"delete deployment failed: {st}"
            rev_after = con.execute(
                "SELECT count(*) FROM k3s_deployment_revisions WHERE namespace='default' AND name='rev-bound'"
            ).fetchone()[0]
            assert rev_after == 0, f"deployment revisions leaked after delete: {rev_after}"

            # 3. 48 concurrent API writes exercise ORM pool headroom cleanly without 503/pool exhaustion.
            def create_cm(idx):
                return api(
                    ctx, port, token, "POST", "/api/v1/namespaces/default/configmaps",
                    {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": f"cm-conc-{idx}"}, "data": {"k": str(idx)}},
                )[0]

            with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
                codes = list(ex.map(create_cm, range(48)))
            assert all(c == 201 for c in codes), f"concurrent creates failed: {codes}"
            con.close()

            # 4. Graceful SIGTERM shutdown and SQLite integrity_check.
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=15)
            assert rc == 0, f"non-zero exit on SIGTERM: {rc}"
            con2 = sqlite3.connect(str(db_path))
            ic = con2.execute("PRAGMA integrity_check").fetchone()[0]
            con2.close()
            assert ic == "ok", f"integrity_check failed: {ic}"
            print(f"PASS Wave A soak hygiene (auto_vacuum=INCREMENTAL, 3 indexes, revs={rev_cnt}->0, 48 concurrent writes, integrity=ok)")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    main()
