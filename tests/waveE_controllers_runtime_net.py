#!/usr/bin/env python3
"""Wave E Adversarial Controllers, Scheduler, Runtime & Data-Plane Regression Suite.

Tests real live `build/k3s` against Wave E defects:
1. Deployment:
   - `spec.paused: true` persisted and halts rollout until unpaused;
   - Single-replica (`replicas: 1`, `maxUnavailable: 0`, `maxSurge: 1`) rolling update NEVER deletes
     old ready Pod while new Pod is unready, and NEVER resurrects old template;
   - Once new Pod becomes Running+Ready, old Pod is deleted cleanly;
   - Stale UNREADY Pod is deleted immediately during rollout without deadlocking.
2. StatefulSet:
   - VolumeClaimTemplate generating PVC name > 63B rejected with 422;
   - Scale-down of UNREADY excess ordinal (`ord >= replicas`) succeeds without deadlocking;
   - `updateStrategy: OnDelete` does NOT auto-delete pods on template update;
   - Template `extra` change updates StatefulSet revision hash.
3. Job & CronJob:
   - `activeDeadlineSeconds` marks overdue Job Failed and terminates active Pod;
   - `ttlSecondsAfterFinished` auto-purges finished Job;
   - Indexed Job with `completions > 64` (70) creates index 65+ cleanly (no 64-index cap);
   - CronJob preserves `backoffLimit`/`env` and matches owned Jobs strictly by `ownerUid`
     (never hijacking an unrelated Job sharing the same name prefix).
4. RS/RC owner isolation, DaemonSet transient-NotReady preservation & LimitRange/Quota on controllers:
   - Standalone ReplicaSet does NOT adopt, count, or delete Pods owned by a Deployment;
   - DaemonSet does NOT delete existing Pod when its Node goes transiently NotReady;
   - LimitRange defaults and ResourceQuota CPU caps apply to Deployment-created Pods.
5. Scheduler:
   - Multi-container effective Pod requests `max(main + sidecars, initContainers)` + `requests := limits`
     fallback prevents scheduling pods whose combined requests exceed node CPU capacity;
   - Concurrent `/k3s/reconcile` calls serialize `hostPort` binding inside write transaction (at most 1 bound).
6. Data Plane (DNS, EndpointSlice, Ingress, L4 Proxy):
   - Headless Service with 0 endpoints returns DNS `NOERROR` (`rcode=0`, `ANCOUNT=0`, NOT `NXDOMAIN`);
   - Headless Service SRV (`_grpc._tcp.<svc>.default.svc.cluster.local`) returns `NOERROR` with port 9090;
   - UDP DNS response exceeding 512B sets `TC=1` and stays <= 512B;
   - Multi-port Service with 1 Ready + 1 Unready Running pod emits `addresses` + `notReadyAddresses` + 2 `ports`
     in Endpoints AND persists a multi-port `EndpointSlice` with `ready:true` and `ready:false` entries;
   - Ingress wildcard Host (`*.wavee.local`), host/path precedence (`exact > wildcard > catch-all`),
     named Service port (`port.name`), and `spec.defaultBackend` fallback;
   - L4 NodePort binary/silent TCP client receives 0 fake HTTP 503 bytes.
"""
import concurrent.futures
import http.client
import json
import os
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "k3s"


def free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def api(ctx, port, token, method, path, body=None, content_type="application/json", timeout=10):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=timeout)
    try:
        hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        raw = None
        if body is not None:
            raw = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = content_type
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def reconcile(ctx, port, token):
    st, body = api(ctx, port, token, "POST", "/k3s/reconcile", {})
    assert st == 200, f"/k3s/reconcile failed: {st} {body}"
    return body


def wait_ready(proc, ca, port, token):
    deadline = time.time() + 25
    while time.time() < deadline:
        assert proc.poll() is None, f"server exited early: {proc.stderr.read().decode('utf-8', errors='replace')}"
        if ca.exists() and ca.stat().st_size > 0:
            ctx = ssl.create_default_context(cafile=str(ca))
            try:
                st, _ = api(ctx, port, token, "GET", "/readyz", timeout=3)
                if st == 200:
                    return ctx
            except Exception:
                pass
        time.sleep(0.15)
    raise AssertionError("k3s server did not become ready in time")


def build_dns_query(qname: str, txid: int = 0x55AA, qtype: int = 1) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    q = bytearray()
    for lbl in qname.strip(".").split("."):
        b = lbl.encode("ascii")
        q.append(len(b))
        q.extend(b)
    q.append(0)
    q.extend(struct.pack("!HH", qtype, 1))
    return hdr + bytes(q)


def dns_udp(dns_port: int, qname: str, txid: int, qtype: int = 1) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3.0)
        s.sendto(build_dns_query(qname, txid=txid, qtype=qtype), ("127.0.0.1", dns_port))
        resp, _ = s.recvfrom(4096)
        return resp


def raw_http_status(port: int, host: str, path: str) -> int:
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.settimeout(3.0)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        raw = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            raw += chunk
    line = raw.split(b"\r\n", 1)[0].decode("ascii", "replace")
    return int(line.split(" ")[1])


def list_pods(ctx, port, token, ns="default"):
    st, body = api(ctx, port, token, "GET", f"/api/v1/namespaces/{ns}/pods")
    assert st == 200, (st, body)
    return json.loads(body).get("items", [])


def mark_pod_running(db_path: Path, ns: str, name: str, ip: str, ready: bool = True):
    with sqlite3.connect(str(db_path)) as db:
        if ready:
            db.execute(
                "UPDATE k3s_pods SET phase='Running', pod_ip=?, ready=1, runtime_container_id=?, message='ready' "
                "WHERE namespace=? AND name=?",
                (ip, f"cid-{name}", ns, name),
            )
        else:
            db.execute(
                "UPDATE k3s_pods SET phase='Running', pod_ip=?, ready=0, runtime_container_id=?, message='unready' "
                "WHERE namespace=? AND name=?",
                (ip, f"cid-{name}", ns, name),
            )
        db.commit()


def main():
    assert BIN.exists(), f"missing binary: {BIN}"
    api_port = free_tcp_port()
    dns_port = free_udp_port()
    ing_port = free_tcp_port()
    token = "wavee-admin-token"

    with tempfile.TemporaryDirectory(prefix="k3s-waveE-") as tmp:
        data_dir = Path(tmp) / "data"
        proc = subprocess.Popen(
            [
                str(BIN), "server",
                "--data-dir", str(data_dir),
                "--bind-address", "127.0.0.1",
                "--node-ip", "127.0.0.1",
                "--https-listen-port", str(api_port),
                "--dns-port", str(dns_port),
                "--ingress-port", str(ing_port),
                "--token", token,
                "--node", "wavee-node",
                "--disable-agent",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ca = data_dir / "tls" / "server-ca.crt"
            ctx = wait_ready(proc, ca, api_port, token)
            db_path = data_dir / "state.db"

            # Wait briefly for DNS and Ingress listeners
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", ing_port), timeout=0.5):
                        break
                except OSError:
                    time.sleep(0.1)

            # ------------------------------------------------------------------
            # 1. Deployment spec.paused + single-replica rollout safety + unready stale delete
            # ------------------------------------------------------------------
            print("[waveE] 1. Deployment paused, single-replica rollout budget & unready stale delete...")
            st, body = api(ctx, api_port, token, "POST", "/apis/apps/v1/namespaces/default/deployments", {
                "apiVersion": "apps/v1", "kind": "Deployment",
                "metadata": {"name": "dep-pause"},
                "spec": {
                    "replicas": 1,
                    "paused": True,
                    "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 1}},
                    "selector": {"matchLabels": {"app": "dep-pause"}},
                    "template": {
                        "metadata": {"labels": {"app": "dep-pause"}},
                        "spec": {"containers": [{"name": "c", "image": "busybox:v1"}]},
                    },
                },
            })
            assert st == 201, (st, body)
            assert json.loads(body)["spec"].get("paused") is True, f"paused not persisted: {body}"
            reconcile(ctx, api_port, token)
            pods = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"].startswith("dep-pause-")]
            assert len(pods) == 0, f"paused deployment created pods: {[p['metadata']['name'] for p in pods]}"

            # Unpause -> creates 1 v1 pod
            st, body = api(ctx, api_port, token, "PATCH", "/apis/apps/v1/namespaces/default/deployments/dep-pause",
                           {"spec": {"paused": False}}, content_type="application/merge-patch+json")
            assert st == 200, (st, body)
            assert not json.loads(body)["spec"].get("paused"), f"paused not cleared: {body}"
            reconcile(ctx, api_port, token)
            pods = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"].startswith("dep-pause-")]
            assert len(pods) == 1, f"expected 1 v1 pod, got {len(pods)}"
            v1_name = pods[0]["metadata"]["name"]
            mark_pod_running(db_path, "default", v1_name, "10.42.0.10", ready=True)

            # Rollout to v2 with maxUnavailable=0, maxSurge=1: must surge v2 without deleting ready v1
            st, body = api(ctx, api_port, token, "PATCH", "/apis/apps/v1/namespaces/default/deployments/dep-pause",
                           {"spec": {"template": {"metadata": {"labels": {"app": "dep-pause"}},
                                                  "spec": {"containers": [{"name": "c", "image": "busybox:v2"}]}}}},
                           content_type="application/merge-patch+json")
            assert st == 200, (st, body)
            reconcile(ctx, api_port, token)
            reconcile(ctx, api_port, token)
            pods = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"].startswith("dep-pause-")]
            active_names = [p["metadata"]["name"] for p in pods if not p["metadata"].get("deletionTimestamp")]
            assert len(active_names) == 2 and v1_name in active_names, (
                f"single-replica maxUnavailable=0 deleted ready v1 before v2 ready! pods={active_names}"
            )
            v2_name = [n for n in active_names if n != v1_name][0]
            v2_img = [p["spec"]["containers"][0]["image"] for p in pods if p["metadata"]["name"] == v2_name][0]
            assert v2_img == "busybox:v2", f"expected v2 image, got {v2_img}"

            # Mark v2 Running+Ready -> v1 must now be deleted cleanly
            mark_pod_running(db_path, "default", v2_name, "10.42.0.11", ready=True)
            reconcile(ctx, api_port, token)
            pods = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"].startswith("dep-pause-")]
            live_v1 = [p for p in pods if p["metadata"]["name"] == v1_name and not p["metadata"].get("deletionTimestamp")]
            assert len(live_v1) == 0, f"old v1 pod not deleted after v2 became ready: {live_v1}"

            # Now make v2 UNREADY and rollout to v3 -> stale unready v2 must be deleted immediately without deadlock
            mark_pod_running(db_path, "default", v2_name, "", ready=False)
            st, body = api(ctx, api_port, token, "PATCH", "/apis/apps/v1/namespaces/default/deployments/dep-pause",
                           {"spec": {"template": {"metadata": {"labels": {"app": "dep-pause"}},
                                                  "spec": {"containers": [{"name": "c", "image": "busybox:v3"}]}}}},
                           content_type="application/merge-patch+json")
            assert st == 200, (st, body)
            reconcile(ctx, api_port, token)
            pods = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"].startswith("dep-pause-")]
            live_v2 = [p for p in pods if p["metadata"]["name"] == v2_name and not p["metadata"].get("deletionTimestamp")]
            assert len(live_v2) == 0, f"unready stale v2 deadlocked rollout instead of being deleted: {live_v2}"
            print("[waveE]   1. Deployment PASS")

            # ------------------------------------------------------------------
            # 2. StatefulSet >63B PVC rejection, unready excess scale-down & OnDelete
            # ------------------------------------------------------------------
            print("[waveE] 2. StatefulSet PVC>63B, unready scale-down, OnDelete & template extra hash...")
            st, body = api(ctx, api_port, token, "POST", "/apis/apps/v1/namespaces/default/statefulsets", {
                "apiVersion": "apps/v1", "kind": "StatefulSet",
                "metadata": {"name": "very-long-statefulset-name-that-exceeds-pvc-limit-check"},
                "spec": {
                    "serviceName": "hl",
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "longsts"}},
                    "template": {"metadata": {"labels": {"app": "longsts"}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox"}]}},
                    "volumeClaimTemplates": [{"metadata": {"name": "data-volume-template"}, "spec": {"resources": {"requests": {"storage": "1Gi"}}}}],
                },
            })
            assert st == 422, f"expected 422 on >63B generated PVC name, got {st}: {body}"

            st, body = api(ctx, api_port, token, "POST", "/apis/apps/v1/namespaces/default/statefulsets", {
                "apiVersion": "apps/v1", "kind": "StatefulSet",
                "metadata": {"name": "sts-ondel"},
                "spec": {
                    "serviceName": "hl",
                    "replicas": 2,
                    "updateStrategy": {"type": "OnDelete"},
                    "selector": {"matchLabels": {"app": "sts-ondel"}},
                    "template": {"metadata": {"labels": {"app": "sts-ondel"}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox:v1"}]}},
                },
            })
            assert st == 201, (st, body)
            reconcile(ctx, api_port, token)
            mark_pod_running(db_path, "default", "sts-ondel-0", "10.42.0.20", ready=True)
            reconcile(ctx, api_port, token)
            pods = {p["metadata"]["name"]: p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"].startswith("sts-ondel-")}
            assert "sts-ondel-0" in pods and "sts-ondel-1" in pods, f"expected 2 sts pods: {list(pods)}"

            # Leave sts-ondel-1 UNREADY (Pending/Scheduled) and scale down to 1 -> must delete sts-ondel-1!
            st, body = api(ctx, api_port, token, "PATCH", "/apis/apps/v1/namespaces/default/statefulsets/sts-ondel",
                           {"spec": {"replicas": 1}}, content_type="application/merge-patch+json")
            assert st == 200, (st, body)
            reconcile(ctx, api_port, token)
            pods = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"] == "sts-ondel-1" and not p["metadata"].get("deletionTimestamp")]
            assert len(pods) == 0, f"unready excess sts-ondel-1 deadlocked scale-down: {pods}"

            # Update template image + env (extra) -> OnDelete MUST NOT auto-delete sts-ondel-0, and revision must update
            st, before_sts = api(ctx, api_port, token, "GET", "/apis/apps/v1/namespaces/default/statefulsets/sts-ondel")
            rev_before = json.loads(before_sts).get("status", {}).get("updateRevision", "")
            st, body = api(ctx, api_port, token, "PATCH", "/apis/apps/v1/namespaces/default/statefulsets/sts-ondel",
                           {"spec": {"template": {"metadata": {"labels": {"app": "sts-ondel"}},
                                                  "spec": {"containers": [{"name": "c", "image": "busybox:v2",
                                                                           "env": [{"name": "K", "value": "V2"}]}]}}}},
                           content_type="application/merge-patch+json")
            assert st == 200, (st, body)
            reconcile(ctx, api_port, token)
            pods0 = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"] == "sts-ondel-0" and not p["metadata"].get("deletionTimestamp")]
            assert len(pods0) == 1, f"OnDelete wrongly deleted sts-ondel-0: {pods0}"
            st, after_sts = api(ctx, api_port, token, "GET", "/apis/apps/v1/namespaces/default/statefulsets/sts-ondel")
            rev_after = json.loads(after_sts).get("status", {}).get("updateRevision", "")
            assert rev_after != rev_before, f"StatefulSet revision did not change on template update: {rev_before} vs {rev_after}"
            print("[waveE]   2. StatefulSet PASS")

            # ------------------------------------------------------------------
            # 3. Job activeDeadlineSeconds, ttlSecondsAfterFinished, >64 Indexed & CronJob isolation
            # ------------------------------------------------------------------
            print("[waveE] 3. Job activeDeadlineSeconds, TTL, >64 Indexed & CronJob ownerUid isolation...")
            st, body = api(ctx, api_port, token, "POST", "/apis/batch/v1/namespaces/default/jobs", {
                "apiVersion": "batch/v1", "kind": "Job",
                "metadata": {"name": "job-ddl"},
                "spec": {
                    "activeDeadlineSeconds": 1,
                    "backoffLimit": 4,
                    "template": {"spec": {"restartPolicy": "Never", "containers": [{"name": "c", "image": "busybox"}]}},
                },
            })
            assert st == 201, (st, body)
            reconcile(ctx, api_port, token)
            # Backdate job created_at_ms by 5 seconds in DB
            with sqlite3.connect(str(db_path)) as db:
                db.execute("UPDATE k3s_jobs SET created_at_ms = created_at_ms - 5000 WHERE namespace='default' AND name='job-ddl'")
                db.commit()
            reconcile(ctx, api_port, token)
            st, jbody = api(ctx, api_port, token, "GET", "/apis/batch/v1/namespaces/default/jobs/job-ddl")
            assert st == 200, (st, jbody)
            jobj = json.loads(jbody)
            conds = jobj.get("status", {}).get("conditions", [])
            assert any(c.get("type") == "Failed" and c.get("status") == "True" for c in conds), (
                f"Job activeDeadlineSeconds did not fail job: {jbody}"
            )

            # TTL after finished
            st, body = api(ctx, api_port, token, "POST", "/apis/batch/v1/namespaces/default/jobs", {
                "apiVersion": "batch/v1", "kind": "Job",
                "metadata": {"name": "job-ttl"},
                "spec": {
                    "ttlSecondsAfterFinished": 1,
                    "completions": 1,
                    "template": {"spec": {"restartPolicy": "Never", "containers": [{"name": "c", "image": "busybox"}]}},
                },
            })
            assert st == 201, (st, body)
            with sqlite3.connect(str(db_path)) as db:
                old_ts = int(time.time() * 1000) - 5000
                db.execute("UPDATE k3s_jobs SET succeeded=1, status='Complete', updated_at_ms=? WHERE namespace='default' AND name='job-ttl'", (old_ts,))
                db.commit()
            reconcile(ctx, api_port, token)
            st, jbody = api(ctx, api_port, token, "GET", "/apis/batch/v1/namespaces/default/jobs/job-ttl")
            assert st == 404, f"Job ttlSecondsAfterFinished did not purge job: {st} {jbody}"

            # Indexed Job > 64 completions
            st, body = api(ctx, api_port, token, "POST", "/apis/batch/v1/namespaces/default/jobs", {
                "apiVersion": "batch/v1", "kind": "Job",
                "metadata": {"name": "job-idx70"},
                "spec": {
                    "completionMode": "Indexed",
                    "completions": 70,
                    "parallelism": 2,
                    "template": {"spec": {"restartPolicy": "Never", "containers": [{"name": "c", "image": "busybox"}]}},
                },
            })
            assert st == 201, (st, body)
            j70_uid = json.loads(body)["metadata"]["uid"]
            now_ms = int(time.time() * 1000)
            with sqlite3.connect(str(db_path)) as db:
                for idx in range(65):
                    db.execute(
                        "INSERT INTO k3s_pods (id, namespace, name, image, run_uid, run_gid, non_root, deny_escalation, "
                        "read_only_root, labels_json, restart_policy, phase, owner_uid, finalizer, rv, version, created_at_ms, updated_at_ms) "
                        "VALUES (?, 'default', ?, 'busybox', 1000, 1000, 0, 0, 0, ?, 'Never', 'Succeeded', ?, '', 1, 1, ?, ?)",
                        (f"pod-idx70-{idx}", f"job-idx70-{idx}", json.dumps({"job-name": "job-idx70", "batch.kubernetes.io/job-completion-index": str(idx)}),
                         j70_uid, now_ms, now_ms),
                    )
                db.commit()
            reconcile(ctx, api_port, token)
            j70_pods = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"].startswith("job-idx70-")]
            j70_indices = {p["metadata"].get("labels", {}).get("batch.kubernetes.io/job-completion-index") for p in j70_pods}
            assert "65" in j70_indices and "66" in j70_indices, (
                f"Indexed Job capped at 64 instead of creating 65 & 66! indices={sorted(x for x in j70_indices if x and int(x) >= 60)}"
            )

            # CronJob ownerUid isolation + full jobTemplate preservation
            st, body = api(ctx, api_port, token, "POST", "/apis/batch/v1/namespaces/default/jobs", {
                "apiVersion": "batch/v1", "kind": "Job",
                "metadata": {"name": "cj-own-manual"},
                "spec": {"template": {"spec": {"restartPolicy": "Never", "containers": [{"name": "c", "image": "busybox"}]}}},
            })
            assert st == 201, (st, body)
            st, body = api(ctx, api_port, token, "POST", "/apis/batch/v1/namespaces/default/cronjobs", {
                "apiVersion": "batch/v1", "kind": "CronJob",
                "metadata": {"name": "cj-own"},
                "spec": {
                    "schedule": "* * * * *",
                    "successfulJobsHistoryLimit": 1,
                    "jobTemplate": {
                        "spec": {
                            "backoffLimit": 3,
                            "template": {
                                "spec": {
                                    "restartPolicy": "Never",
                                    "containers": [{"name": "c", "image": "busybox", "env": [{"name": "FOO", "value": "bar"}]}],
                                }
                            },
                        }
                    },
                },
            })
            assert st == 201, (st, body)
            reconcile(ctx, api_port, token)
            st, jl_body = api(ctx, api_port, token, "GET", "/apis/batch/v1/namespaces/default/jobs")
            assert st == 200, (st, jl_body)
            jitems = json.loads(jl_body).get("items", [])
            spawned = [j for j in jitems if j["metadata"]["name"].startswith("cj-own-") and j["metadata"]["name"] != "cj-own-manual"]
            assert len(spawned) >= 1, f"CronJob did not spawn owned job: {[j['metadata']['name'] for j in jitems]}"
            assert spawned[0]["spec"].get("backoffLimit") == 3, f"CronJob dropped backoffLimit: {spawned[0]}"
            env_list = spawned[0]["spec"]["template"]["spec"]["containers"][0].get("env", [])
            assert any(e.get("name") == "FOO" and e.get("value") == "bar" for e in env_list), f"CronJob dropped env: {spawned[0]}"
            # Ensure cj-own-manual was NOT hijacked/deleted
            assert any(j["metadata"]["name"] == "cj-own-manual" for j in jitems), "CronJob hijacked/deleted unrelated prefix-matching Job!"
            print("[waveE]   3. Job & CronJob PASS")

            # ------------------------------------------------------------------
            # 4. RS owner isolation, DaemonSet transient-NotReady & LimitRange/Quota on controllers
            # ------------------------------------------------------------------
            print("[waveE] 4. RS owner isolation, DaemonSet NotReady preservation & LimitRange/Quota...")
            st, body = api(ctx, api_port, token, "POST", "/apis/apps/v1/namespaces/default/deployments", {
                "apiVersion": "apps/v1", "kind": "Deployment",
                "metadata": {"name": "dep-iso"},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "shared-iso"}},
                    "template": {"metadata": {"labels": {"app": "shared-iso"}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox"}]}},
                },
            })
            assert st == 201, (st, body)
            reconcile(ctx, api_port, token)
            dep_pods = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"].startswith("dep-iso-")]
            assert len(dep_pods) == 1
            dep_pod_name = dep_pods[0]["metadata"]["name"]

            st, body = api(ctx, api_port, token, "POST", "/apis/apps/v1/namespaces/default/replicasets", {
                "apiVersion": "apps/v1", "kind": "ReplicaSet",
                "metadata": {"name": "rs-iso"},
                "spec": {
                    "replicas": 0,
                    "selector": {"matchLabels": {"app": "shared-iso"}},
                    "template": {"metadata": {"labels": {"app": "shared-iso"}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox"}]}},
                },
            })
            assert st == 201, (st, body)
            reconcile(ctx, api_port, token)
            still_dep = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"] == dep_pod_name and not p["metadata"].get("deletionTimestamp")]
            assert len(still_dep) == 1, f"Standalone RS deleted Deployment-owned Pod! {still_dep}"

            # Register Ready node wavee-node for DaemonSet & Scheduler checks (--disable-agent)
            st, body = api(ctx, api_port, token, "POST", "/api/v1/nodes", {
                "metadata": {"name": "wavee-node"},
                "ip": "127.0.0.1",
                "runtimeVersion": "krun://2.2.0-k",
                "arch": "arm64",
                "ready": True,
            })
            assert st in (200, 201), f"register node failed: {st} {body}"

            # DaemonSet transient NotReady preservation
            st, body = api(ctx, api_port, token, "POST", "/apis/apps/v1/namespaces/default/daemonsets", {
                "apiVersion": "apps/v1", "kind": "DaemonSet",
                "metadata": {"name": "ds-nr"},
                "spec": {
                    "selector": {"matchLabels": {"app": "ds-nr"}},
                    "template": {"metadata": {"labels": {"app": "ds-nr"}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox"}]}},
                },
            })
            assert st == 201, (st, body)
            reconcile(ctx, api_port, token)
            ds_pods = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"].startswith("ds-nr-")]
            if len(ds_pods) != 1:
                node_st, node_body = api(ctx, api_port, token, "GET", "/api/v1/nodes/wavee-node")
                ds_st, ds_body = api(ctx, api_port, token, "GET", "/apis/apps/v1/namespaces/default/daemonsets/ds-nr")
                raise AssertionError(
                    f"DaemonSet did not create exactly one pod: pods={ds_pods} "
                    f"node_status={node_st} {node_body} daemonset_status={ds_st} {ds_body}"
                )
            with sqlite3.connect(str(db_path)) as db:
                db.execute("UPDATE k3s_nodes SET ready=0, lease_expires_at_ms=1 WHERE name='wavee-node'")
                db.commit()
            reconcile(ctx, api_port, token)
            ds_pods_after = [p for p in list_pods(ctx, api_port, token) if p["metadata"]["name"].startswith("ds-nr-") and not p["metadata"].get("deletionTimestamp")]
            assert len(ds_pods_after) == 1, f"DaemonSet deleted existing Pod on transiently NotReady node! {ds_pods_after}"
            with sqlite3.connect(str(db_path)) as db:
                db.execute("UPDATE k3s_nodes SET ready=1, lease_expires_at_ms=? WHERE name='wavee-node'", (int(time.time() * 1000) + 600000,))
                db.commit()

            # LimitRange + ResourceQuota on Deployment-created pods
            st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "ns-lrq"}})
            assert st == 201, (st, body)
            st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/ns-lrq/limitranges", {
                "apiVersion": "v1", "kind": "LimitRange",
                "metadata": {"name": "lr-def"},
                "spec": {"limits": [{"type": "Container", "default": {"cpu": "250m", "memory": "128Mi"}, "defaultRequest": {"cpu": "250m", "memory": "128Mi"}}]},
            })
            assert st == 201, (st, body)
            st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/ns-lrq/resourcequotas", {
                "apiVersion": "v1", "kind": "ResourceQuota",
                "metadata": {"name": "rq-cpu"},
                "spec": {"hard": {"requests.cpu": "500m", "limits.cpu": "500m"}},
            })
            assert st == 201, (st, body)
            st, body = api(ctx, api_port, token, "POST", "/apis/apps/v1/namespaces/ns-lrq/deployments", {
                "apiVersion": "apps/v1", "kind": "Deployment",
                "metadata": {"name": "dep-q"},
                "spec": {
                    "replicas": 3,
                    "selector": {"matchLabels": {"app": "dep-q"}},
                    "template": {"metadata": {"labels": {"app": "dep-q"}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox"}]}},
                },
            })
            assert st == 201, (st, body)
            reconcile(ctx, api_port, token)
            lrq_pods = list_pods(ctx, api_port, token, ns="ns-lrq")
            assert len(lrq_pods) == 2, f"expected Quota+LimitRange to cap at 2 pods (500m/250m), got {len(lrq_pods)}"
            print("[waveE]   4. RS isolation, DaemonSet & LimitRange/Quota PASS")

            # ------------------------------------------------------------------
            # 5. Scheduler multi-container effective requests & concurrent hostPort serialization
            # ------------------------------------------------------------------
            print("[waveE] 5. Scheduler multi-container requests & concurrent hostPort serialization...")
            # Default node capacity is 4000m CPU. Main limits=3000m (requests fallback) + sidecar requests=3000m = 6000m > 4000m -> Pending!
            st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/default/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "pod-mc-over"},
                "spec": {
                    "containers": [
                        {"name": "main", "image": "busybox", "resources": {"limits": {"cpu": "3000m"}}},
                        {"name": "sidecar", "image": "busybox", "resources": {"requests": {"cpu": "3000m"}}},
                    ]
                },
            })
            assert st == 201, (st, body)
            st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/default/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "pod-init-over"},
                "spec": {
                    "initContainers": [{"name": "init", "image": "busybox", "resources": {"requests": {"cpu": "5000m"}}}],
                    "containers": [{"name": "main", "image": "busybox", "resources": {"requests": {"cpu": "100m"}}}],
                },
            })
            assert st == 201, (st, body)
            reconcile(ctx, api_port, token)
            for pn in ("pod-mc-over", "pod-init-over"):
                st, pb = api(ctx, api_port, token, "GET", f"/api/v1/namespaces/default/pods/{pn}")
                po = json.loads(pb)
                assert not po["spec"].get("nodeName"), f"oversubscribed multi-container pod {pn} was scheduled! {pb}"

            # Concurrent hostPort binding
            for pn in ("pod-hp-a", "pod-hp-b"):
                st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/default/pods", {
                    "apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": pn},
                    "spec": {"containers": [{"name": "c", "image": "busybox", "ports": [{"containerPort": 80, "hostPort": 31987}]}]},
                })
                assert st == 201, (st, body)
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                futs = [ex.submit(reconcile, ctx, api_port, token) for _ in range(4)]
                for f in futs:
                    f.result()
            bound_hp = 0
            for pn in ("pod-hp-a", "pod-hp-b"):
                st, pb = api(ctx, api_port, token, "GET", f"/api/v1/namespaces/default/pods/{pn}")
                if json.loads(pb)["spec"].get("nodeName"):
                    bound_hp += 1
            assert bound_hp == 1, f"expected exactly 1 pod bound to conflicting hostPort 31987, got {bound_hp}"
            print("[waveE]   5. Scheduler PASS")

            # ------------------------------------------------------------------
            # 6. Data Plane: DNS Headless NOERROR/SRV/TC, Multi-port EndpointSlice, Ingress & L4 TCP
            # ------------------------------------------------------------------
            print("[waveE] 6. Data Plane: DNS Headless/SRV/TC, EndpointSlice, Ingress & L4 TCP...")
            # 6a. Headless Service with 0 endpoints -> DNS NOERROR (0), ANCOUNT=0 (NOT NXDOMAIN!)
            st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/default/services", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "hl-empty"},
                "spec": {"clusterIP": "None", "selector": {"app": "nobody-here"},
                         "ports": [{"name": "http", "port": 8080, "targetPort": 8080}]},
            })
            assert st == 201, (st, body)
            reconcile(ctx, api_port, token)
            resp = dns_udp(dns_port, "hl-empty.default.svc.cluster.local", 0x1001, qtype=1)
            rcode = resp[3] & 0x0F
            ancount = struct.unpack("!H", resp[6:8])[0]
            assert rcode == 0 and ancount == 0, f"expected NOERROR/0 answers for empty Headless svc, got rcode={rcode} ancount={ancount}"

            # 6b. Headless Service SRV -> NOERROR with port 9090
            st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/default/services", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "hl-srv"},
                "spec": {"clusterIP": "None", "selector": {"app": "srvpod"},
                         "ports": [{"name": "grpc", "port": 9090, "targetPort": 9090}]},
            })
            assert st == 201, (st, body)
            st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/default/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "srvpod-1", "labels": {"app": "srvpod"}},
                "spec": {"containers": [{"name": "c", "image": "busybox"}]},
            })
            assert st == 201, (st, body)
            mark_pod_running(db_path, "default", "srvpod-1", "10.42.0.55", ready=True)
            reconcile(ctx, api_port, token)
            resp_srv = dns_udp(dns_port, "_grpc._tcp.hl-srv.default.svc.cluster.local", 0x1002, qtype=33)
            rcode_srv = resp_srv[3] & 0x0F
            anc_srv = struct.unpack("!H", resp_srv[6:8])[0]
            assert rcode_srv == 0 and anc_srv >= 1, f"Headless SRV failed: rcode={rcode_srv} ancount={anc_srv}"
            assert struct.pack("!H", 9090) in resp_srv[12:], f"Headless SRV missing port 9090: {resp_srv.hex()}"

            # 6c. UDP DNS >512B truncation (TC=1)
            st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/default/services", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "hl-big"},
                "spec": {"clusterIP": "None", "selector": {"app": "big-ep"},
                         "ports": [{"name": "http", "port": 80, "targetPort": 80}]},
            })
            assert st == 201, (st, body)
            big_addrs = json.dumps([{"ip": f"10.42.1.{i}", "uid": f"u{i}"} for i in range(1, 45)])
            with sqlite3.connect(str(db_path)) as db:
                db.execute(
                    "INSERT OR REPLACE INTO k3s_endpoints (id, namespace, name, addresses_json, port, rv, version, updated_at_ms) "
                    "VALUES ('ep_hl_big', 'default', 'hl-big', ?, 80, 1, 1, ?)",
                    (big_addrs, int(time.time() * 1000)),
                )
                db.commit()
            resp_big = dns_udp(dns_port, "hl-big.default.svc.cluster.local", 0x1003, qtype=1)
            tc_bit = (resp_big[2] & 0x02) != 0
            assert tc_bit and len(resp_big) <= 512, f"expected TC=1 and len<=512 for oversized UDP DNS, got tc={tc_bit} len={len(resp_big)}"

            # 6d. Multi-port Endpoints + notReadyAddresses + persisted EndpointSlice
            st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/default/services", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "svc-multi"},
                "spec": {
                    "type": "ClusterIP",
                    "selector": {"app": "multi-ep"},
                    "ports": [
                        {"name": "http", "port": 80, "targetPort": 8080},
                        {"name": "https", "port": 443, "targetPort": 8443},
                    ],
                },
            })
            assert st == 201, (st, body)
            for pn in ("mep-ready", "mep-unready"):
                st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/default/pods", {
                    "apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": pn, "labels": {"app": "multi-ep"}},
                    "spec": {"containers": [{"name": "c", "image": "busybox"}]},
                })
                assert st == 201, (st, body)
            reconcile(ctx, api_port, token)
            mark_pod_running(db_path, "default", "mep-ready", "10.42.0.70", ready=True)
            mark_pod_running(db_path, "default", "mep-unready", "10.42.0.71", ready=False)
            reconcile(ctx, api_port, token)
            st, ep_body = api(ctx, api_port, token, "GET", "/api/v1/namespaces/default/endpoints/svc-multi")
            assert st == 200, (st, ep_body)
            ep_obj = json.loads(ep_body)
            subs = ep_obj.get("subsets", [])
            assert subs and len(subs[0].get("ports", [])) == 2, f"multi-port Endpoints missing 2 ports: {ep_body}"
            assert any(a.get("ip") == "10.42.0.70" for a in subs[0].get("addresses", [])), f"missing ready address: {ep_body}"
            assert any(a.get("ip") == "10.42.0.71" for a in subs[0].get("notReadyAddresses", [])), f"missing notReadyAddresses: {ep_body}"
            st, es_body = api(ctx, api_port, token, "GET", "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices")
            assert st == 200, (st, es_body)
            es_items = [e for e in json.loads(es_body).get("items", []) if e["metadata"]["name"].startswith("svc-multi")]
            assert len(es_items) >= 1, f"EndpointSlice not persisted for svc-multi: {es_body}"
            assert len(es_items[0].get("ports", [])) == 2, f"EndpointSlice missing 2 ports: {es_items[0]}"
            es_eps = es_items[0].get("endpoints", [])
            assert any(ep.get("conditions", {}).get("ready") is True for ep in es_eps), f"missing ready:true in EndpointSlice: {es_items[0]}"
            assert any(ep.get("conditions", {}).get("ready") is False for ep in es_eps), f"missing ready:false in EndpointSlice: {es_items[0]}"

            # 6e. Ingress wildcard host, precedence (exact > wildcard > catch-all), named port & defaultBackend
            # Distinguish matched backend with seeded endpoint (502) vs 0-endpoint backend / unmatched route (404).
            for sn, port_name in (("svc-exact-502", "web"), ("svc-wild-404", "web"), ("svc-wild2-502", "web"), ("svc-def-502", "web")):
                st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/default/services", {
                    "apiVersion": "v1", "kind": "Service",
                    "metadata": {"name": sn},
                    "spec": {"type": "ClusterIP", "selector": {"app": sn},
                             "ports": [{"name": port_name, "port": 8088, "targetPort": 8088}]},
                })
                assert st == 201, (st, body)
            with sqlite3.connect(str(db_path)) as db:
                for eid, sn in (("ep_exact_502", "svc-exact-502"), ("ep_wild2_502", "svc-wild2-502"), ("ep_def_502", "svc-def-502")):
                    db.execute(
                        "INSERT OR REPLACE INTO k3s_endpoints (id, namespace, name, addresses_json, port, rv, version, updated_at_ms) "
                        "VALUES (?, 'default', ?, '[{\"ip\":\"10.42.0.98\",\"uid\":\"p98\"}]', 8088, 1, 1, ?)",
                        (eid, sn, int(time.time() * 1000)),
                    )
                db.commit()
            st, body = api(ctx, api_port, token, "POST", "/apis/networking.k8s.io/v1/namespaces/default/ingresses", {
                "apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
                "metadata": {"name": "ing-wavee"},
                "spec": {
                    "rules": [
                        {
                            "host": "*.wavee.local",
                            "http": {"paths": [{"path": "/", "pathType": "Prefix",
                                                "backend": {"service": {"name": "svc-wild-404", "port": {"name": "web"}}}}]},
                        },
                        {
                            "host": "api.wavee.local",
                            "http": {"paths": [{"path": "/", "pathType": "Prefix",
                                                "backend": {"service": {"name": "svc-exact-502", "port": {"name": "web"}}}}]},
                        },
                        {
                            "host": "*.wildok.local",
                            "http": {"paths": [{"path": "/", "pathType": "Prefix",
                                                "backend": {"service": {"name": "svc-wild2-502", "port": {"name": "web"}}}}]},
                        },
                    ],
                },
            })
            assert st == 201, (st, body)
            # Exact host api.wavee.local beats wildcard *.wavee.local (which has 0 endpoints -> 503) -> routes to svc-exact-502 (502)!
            assert raw_http_status(ing_port, "api.wavee.local", "/hello") == 502
            # Wildcard host foo.wavee.local matches *.wavee.local -> 503 (matched route, 0 endpoints); foo.wildok.local matches *.wildok.local -> 502!
            assert raw_http_status(ing_port, "foo.wavee.local", "/hello") == 503
            assert raw_http_status(ing_port, "foo.wildok.local", "/hello") == 502
            # Unmatched host without defaultBackend -> 404
            assert raw_http_status(ing_port, "unknown.other.local", "/hello") == 404
            # Add Ingress with spec.defaultBackend -> unmatched host now routes to svc-def-502 (502)!
            st, body = api(ctx, api_port, token, "POST", "/apis/networking.k8s.io/v1/namespaces/default/ingresses", {
                "apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
                "metadata": {"name": "ing-default-bk"},
                "spec": {"defaultBackend": {"service": {"name": "svc-def-502", "port": {"name": "web"}}}},
            })
            assert st == 201, (st, body)
            assert raw_http_status(ing_port, "unknown.other.local", "/hello") == 502

            # 6f. L4 NodePort silent/server-first binary TCP client receives 0 fake HTTP 503 bytes
            np = 31988
            st, body = api(ctx, api_port, token, "POST", "/api/v1/namespaces/default/services", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "l4-silent"},
                "spec": {"type": "NodePort", "selector": {"app": "none"},
                         "ports": [{"port": 5432, "targetPort": 5432, "nodePort": np}]},
            })
            assert st == 201, (st, body)
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", np), timeout=0.5):
                        break
                except OSError:
                    time.sleep(0.1)
            with socket.create_connection(("127.0.0.1", np), timeout=3.0) as s:
                s.settimeout(2.0)
                # Server-first protocol (like MySQL/SSH/SMTP) sends nothing first; must receive EOF (b""), NOT HTTP 503!
                data = s.recv(1024)
            assert data == b"", f"silent server-first L4 TCP client received fake HTTP bytes: {data!r}"
            print("[waveE]   6. Data Plane PASS")

            print("PASS: Wave E controllers, scheduler, runtime & data-plane suite")
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


if __name__ == "__main__":
    main()
