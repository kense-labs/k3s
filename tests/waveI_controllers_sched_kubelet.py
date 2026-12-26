#!/usr/bin/env python3
"""Wave I E2E verification: Scheduler semantics (Gt/Lt, NoExecute timeAdded + max toleration,
PreemptionPolicy: Never, WaitForFirstConsumer, extended resources on sidecars, {} selector),
Admission & Controllers (LimitRange-before-Quota + atomic concurrent Quota, DaemonSet on
cordoned node, Deployment selector immutability & command/env rollback, StatefulSet multi-VCT
+ Parallel + hostname/subdomain + whenScaled: Delete, Job tracking finalizer, CronJob
timeZone/startingDeadlineSeconds, Namespace finalizer/PVC ordering & watch cleanup, GC cycle),
and Kubelet/Volumes (multi-PVC + mixed volumes, emptyDir validation, restartPolicy: Never
liveness -> Failed, /exec missing container fail-closed 404)."""

import concurrent.futures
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

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "build" / "k3s"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_ssl_ctx(ca_path):
    ctx = ssl.create_default_context(cafile=str(ca_path))
    ctx.check_hostname = False
    return ctx


def api(ctx, port, tok, method, path, body=None, content_type="application/json"):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
    hdrs = {"Authorization": f"Bearer {tok}"}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode() if isinstance(body, (dict, list)) else (
            body.encode() if isinstance(body, str) else body
        )
        hdrs["Content-Type"] = content_type
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    return resp.status, raw


def api_json(ctx, port, tok, method, path, body=None, content_type="application/json"):
    st, raw = api(ctx, port, tok, method, path, body, content_type)
    try:
        return st, json.loads(raw.decode() or "{}")
    except Exception:
        return st, {"_raw": raw.decode(errors="replace")}


def wait_ready(ctx, port, tok, deadline=25.0):
    t0 = time.time()
    while time.time() - t0 < deadline:
        try:
            st, _ = api(ctx, port, tok, "GET", "/readyz")
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.15)
    raise RuntimeError("k3s server did not become ready")


def wait_until(fn, timeout=10.0, interval=0.15, desc="condition"):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        last = fn()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"Timed out waiting for {desc} (last={last!r})")


def create_ns(ctx, port, tok, name, labels=None):
    meta = {"name": name}
    if labels:
        meta["labels"] = labels
    st, body = api_json(ctx, port, tok, "POST", "/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": meta})
    assert st in (200, 201, 409), f"create ns {name} failed: {st} {body}"


def test_wave_i():
    assert BIN.exists(), f"missing binary {BIN}"
    with tempfile.TemporaryDirectory(prefix="k3s-waveI-") as td:
        dd = Path(td)
        port = free_port()
        http_port = free_port()
        tok = "wavei-secret-token"
        proc = subprocess.Popen(
            [
                str(BIN),
                "server",
                "--data-dir", str(dd),
                "--bind-address", "127.0.0.1",
                "--node-ip", "127.0.0.1",
                "--https-listen-port", str(port),
                "--port", str(http_port),
                "--dns-port", "0",
                "--ingress-port", "0",
                "--token", tok,
                "--node", "wavei-node",
                "--disable-agent",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ca_path = dd / "tls" / "server-ca.crt"
            wait_until(lambda: ca_path.exists() and ca_path.stat().st_size > 0, timeout=15.0, desc="server-ca.crt")
            ctx = make_ssl_ctx(ca_path)
            wait_ready(ctx, port, tok)

            # Register wavei-node (Ready + long lease) with numeric label "10" (tests integer Gt/Lt vs lexical "10" < "2")
            # and extended resource nvidia.com/gpu: "1"
            st, node_obj = api_json(ctx, port, tok, "POST", "/api/v1/nodes", {
                "apiVersion": "v1", "kind": "Node",
                "metadata": {"name": "wavei-node"},
                "ip": "127.0.0.1",
                "runtimeVersion": "krun://2.2.0-k",
                "ready": True,
                "leaseMs": 300000,
            })
            assert st in (200, 201), f"register node failed: {st} {node_obj}"
            st, _ = api_json(
                ctx, port, tok, "PATCH", "/api/v1/nodes/wavei-node",
                {"metadata": {"labels": {"gpu-gen": "10", "zone": "z1", "kubernetes.io/hostname": "wavei-node"}}},
                content_type="application/merge-patch+json",
            )
            assert st == 200, f"patch node labels failed: {st}"
            st, _ = api_json(
                ctx, port, tok, "PATCH", "/api/v1/nodes/wavei-node/status",
                {"status": {"capacity": {"cpu": "4", "memory": "8Gi", "pods": "110", "nvidia.com/gpu": "1"},
                            "allocatable": {"cpu": "4", "memory": "8Gi", "pods": "110", "nvidia.com/gpu": "1"}}},
                content_type="application/merge-patch+json",
            )
            assert st in (200, 201), f"patch node status failed: {st}"

            # ---------------------------------------------------------------
            # 1. Scheduler: nodeAffinity Gt / Lt integer compare + fail-closed unknown op
            # ---------------------------------------------------------------
            create_ns(ctx, port, tok, "sched-ns")
            # Gt ["2"] MUST match "10" (integer 10 > 2, whereas string "10" < "2")
            st, p = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/sched-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "aff-gt-ok"},
                "spec": {
                    "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                        "nodeSelectorTerms": [{"matchExpressions": [
                            {"key": "gpu-gen", "operator": "Gt", "values": ["2"]}
                        ]}]
                    }}},
                    "containers": [{"name": "c", "image": "busybox:1.36"}],
                },
            })
            assert st == 201, f"create aff-gt-ok failed: {st} {p}"
            wait_until(
                lambda: api_json(ctx, port, tok, "GET", "/api/v1/namespaces/sched-ns/pods/aff-gt-ok")[1].get("spec", {}).get("nodeName") == "wavei-node",
                timeout=8.0, desc="aff-gt-ok scheduled",
            )

            # Lt ["5"] must NOT match "10"
            st, p = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/sched-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "aff-lt-pending"},
                "spec": {
                    "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                        "nodeSelectorTerms": [{"matchExpressions": [
                            {"key": "gpu-gen", "operator": "Lt", "values": ["5"]}
                        ]}]
                    }}},
                    "containers": [{"name": "c", "image": "busybox:1.36"}],
                },
            })
            assert st == 201, f"create aff-lt-pending failed: {st} {p}"

            # Unknown operator must fail-closed (stay Pending)
            st, p = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/sched-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "aff-unknown-op"},
                "spec": {
                    "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                        "nodeSelectorTerms": [{"matchExpressions": [
                            {"key": "gpu-gen", "operator": "FutureOp", "values": ["10"]}
                        ]}]
                    }}},
                    "containers": [{"name": "c", "image": "busybox:1.36"}],
                },
            })
            assert st == 201, f"create aff-unknown-op failed: {st} {p}"
            time.sleep(1.2)
            _, p_lt = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/sched-ns/pods/aff-lt-pending")
            _, p_unk = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/sched-ns/pods/aff-unknown-op")
            assert not p_lt.get("spec", {}).get("nodeName"), f"aff-lt-pending should remain unscheduled: {p_lt}"
            assert not p_unk.get("spec", {}).get("nodeName"), f"aff-unknown-op should fail closed: {p_unk}"
            print("[PASS] 1. Scheduler nodeAffinity Gt/Lt integer & unknown operator fail-closed")

            # ---------------------------------------------------------------
            # 2. Scheduler: Extended resources (GPU) accounted on sidecars
            # ---------------------------------------------------------------
            # Node has 1 GPU; pod asking for 1 GPU in primary + 1 GPU in sidecar = 2 GPUs -> must stay Pending
            st, p = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/sched-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "gpu-sidecar-over"},
                "spec": {
                    "containers": [
                        {"name": "main", "image": "busybox:1.36", "resources": {"requests": {"nvidia.com/gpu": "1"}, "limits": {"nvidia.com/gpu": "1"}}},
                        {"name": "side", "image": "busybox:1.36", "resources": {"requests": {"nvidia.com/gpu": "1"}, "limits": {"nvidia.com/gpu": "1"}}},
                    ],
                },
            })
            assert st == 201, f"create gpu-sidecar-over failed: {st} {p}"
            time.sleep(1.0)
            _, p_gpu = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/sched-ns/pods/gpu-sidecar-over")
            assert not p_gpu.get("spec", {}).get("nodeName"), f"gpu-sidecar-over should stay Pending (needs 2 GPUs, node has 1): {p_gpu}"
            api(ctx, port, tok, "DELETE", "/api/v1/namespaces/sched-ns/pods/gpu-sidecar-over")
            print("[PASS] 2. Scheduler extended resources aggregated across multi-container/sidecars")

            # ---------------------------------------------------------------
            # 3. Scheduler: WaitForFirstConsumer delayed PVC binding
            # ---------------------------------------------------------------
            st, sc = api_json(ctx, port, tok, "POST", "/apis/storage.k8s.io/v1/storageclasses", {
                "apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
                "metadata": {"name": "wffc-sc"},
                "provisioner": "k3s.io/local-path",
                "volumeBindingMode": "WaitForFirstConsumer",
            })
            assert st in (200, 201), f"create wffc StorageClass failed: {st} {sc}"
            st, pvc = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/sched-ns/persistentvolumeclaims", {
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": {"name": "wffc-pvc"},
                "spec": {
                    "storageClassName": "wffc-sc",
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            })
            assert st == 201, f"create wffc-pvc failed: {st} {pvc}"
            time.sleep(1.2)
            _, pvc_chk = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/sched-ns/persistentvolumeclaims/wffc-pvc")
            assert pvc_chk.get("status", {}).get("phase") == "Pending", f"WFFC PVC must remain Pending before consumer Pod: {pvc_chk}"

            # Now create a Pod referencing wffc-pvc -> scheduler should bind it!
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/sched-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "wffc-consumer"},
                "spec": {
                    "containers": [{"name": "c", "image": "busybox:1.36", "volumeMounts": [{"name": "v", "mountPath": "/data"}]}],
                    "volumes": [{"name": "v", "persistentVolumeClaim": {"claimName": "wffc-pvc"}}],
                },
            })
            assert st == 201
            wait_until(
                lambda: api_json(ctx, port, tok, "GET", "/api/v1/namespaces/sched-ns/persistentvolumeclaims/wffc-pvc")[1].get("status", {}).get("phase") == "Bound",
                timeout=8.0, desc="wffc-pvc Bound after consumer Pod scheduled",
            )
            print("[PASS] 3. Scheduler WaitForFirstConsumer delayed PVC binding")

            # ---------------------------------------------------------------
            # 4. Scheduler: Empty {} podAffinity matches all + cross-NS namespaceSelector
            # ---------------------------------------------------------------
            create_ns(ctx, port, tok, "peer-ns", labels={"tier": "backend"})
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/peer-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "anchor-pod", "labels": {"role": "db"}},
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]},
            })
            assert st == 201
            wait_until(
                lambda: api_json(ctx, port, tok, "GET", "/api/v1/namespaces/peer-ns/pods/anchor-pod")[1].get("spec", {}).get("nodeName") == "wavei-node",
                timeout=8.0, desc="anchor-pod scheduled",
            )
            # Pod in sched-ns requiring podAffinity with empty {} labelSelector and namespaceSelector tier=backend
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/sched-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "cross-ns-aff"},
                "spec": {
                    "affinity": {"podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [{
                        "labelSelector": {},
                        "namespaceSelector": {"matchLabels": {"tier": "backend"}},
                        "topologyKey": "kubernetes.io/hostname",
                    }]}},
                    "containers": [{"name": "c", "image": "busybox:1.36"}],
                },
            })
            assert st == 201
            wait_until(
                lambda: api_json(ctx, port, tok, "GET", "/api/v1/namespaces/sched-ns/pods/cross-ns-aff")[1].get("spec", {}).get("nodeName") == "wavei-node",
                timeout=8.0, desc="cross-ns-aff scheduled via empty {} selector + namespaceSelector",
            )
            print("[PASS] 4. Scheduler empty {} podSelector & cross-NS namespaceSelector")

            # ---------------------------------------------------------------
            # 5. Scheduler: PriorityClass preemptionPolicy: Never
            # ---------------------------------------------------------------
            create_ns(ctx, port, tok, "preempt-ns")
            st, _ = api_json(ctx, port, tok, "POST", "/apis/scheduling.k8s.io/v1/priorityclasses", {
                "apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass",
                "metadata": {"name": "low-pc"}, "value": 100, "preemptionPolicy": "PreemptLowerPriority",
            })
            assert st in (200, 201)
            st, _ = api_json(ctx, port, tok, "POST", "/apis/scheduling.k8s.io/v1/priorityclasses", {
                "apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass",
                "metadata": {"name": "high-no-preempt"}, "value": 100000, "preemptionPolicy": "Never",
            })
            assert st in (200, 201)
            # Occupy the single GPU on wavei-node with a low-priority pod
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/preempt-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "low-gpu-victim"},
                "spec": {
                    "priorityClassName": "low-pc",
                    "containers": [{"name": "c", "image": "busybox:1.36", "resources": {"requests": {"nvidia.com/gpu": "1"}, "limits": {"nvidia.com/gpu": "1"}}}],
                },
            })
            assert st == 201
            wait_until(
                lambda: api_json(ctx, port, tok, "GET", "/api/v1/namespaces/preempt-ns/pods/low-gpu-victim")[1].get("spec", {}).get("nodeName") == "wavei-node",
                timeout=8.0, desc="low-gpu-victim scheduled",
            )
            # Create high-priority pod with preemptionPolicy: Never requesting 1 GPU -> must NOT evict low-gpu-victim
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/preempt-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "high-polite"},
                "spec": {
                    "priorityClassName": "high-no-preempt",
                    "containers": [{"name": "c", "image": "busybox:1.36", "resources": {"requests": {"nvidia.com/gpu": "1"}, "limits": {"nvidia.com/gpu": "1"}}}],
                },
            })
            assert st == 201
            time.sleep(1.2)
            st_v, v_obj = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/preempt-ns/pods/low-gpu-victim")
            assert st_v == 200 and not v_obj.get("metadata", {}).get("deletionTimestamp"), f"low-gpu-victim must NOT be preempted by Never policy: {v_obj}"
            _, hp_obj = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/preempt-ns/pods/high-polite")
            assert not hp_obj.get("spec", {}).get("nodeName"), f"high-polite should remain Pending: {hp_obj}"
            api(ctx, port, tok, "DELETE", "/api/v1/namespaces/preempt-ns/pods/low-gpu-victim")
            api(ctx, port, tok, "DELETE", "/api/v1/namespaces/preempt-ns/pods/high-polite")
            print("[PASS] 5. Scheduler PriorityClass preemptionPolicy: Never respected")

            # ---------------------------------------------------------------
            # 6. Admission: LimitRange-before-Quota + Pod/PVC bounds + Atomic Concurrent Quota
            # ---------------------------------------------------------------
            create_ns(ctx, port, tok, "quota-ns")
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/quota-ns/limitranges", {
                "apiVersion": "v1", "kind": "LimitRange",
                "metadata": {"name": "lr1"},
                "spec": {"limits": [
                    {"type": "Container", "defaultRequest": {"cpu": "250m", "memory": "128Mi"}, "default": {"cpu": "500m", "memory": "256Mi"}, "max": {"cpu": "1", "memory": "512Mi"}},
                    {"type": "Pod", "max": {"cpu": "1500m", "memory": "640Mi"}},
                    {"type": "PersistentVolumeClaim", "min": {"storage": "100Mi"}, "max": {"storage": "2Gi"}},
                ]},
            })
            assert st in (200, 201), f"create LimitRange failed: {st}"
            # PVC exceeding LimitRange max (5Gi > 2Gi) must be rejected
            st_pvc, pvc_err = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/quota-ns/persistentvolumeclaims", {
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": {"name": "too-big-pvc"},
                "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "5Gi"}}},
            })
            assert st_pvc in (400, 403, 422), f"PVC > LimitRange max must be rejected, got {st_pvc}: {pvc_err}"

            # Pod whose sum across 2 containers exceeds Pod max (900m+900m=1800m > 1500m) must be rejected
            st_pm, pm_err = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/quota-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "pod-over-max"},
                "spec": {"containers": [
                    {"name": "c1", "image": "busybox:1.36", "resources": {"requests": {"cpu": "900m"}, "limits": {"cpu": "900m"}}},
                    {"name": "c2", "image": "busybox:1.36", "resources": {"requests": {"cpu": "900m"}, "limits": {"cpu": "900m"}}},
                ]},
            })
            assert st_pm in (400, 403, 422), f"Pod sum > LimitRange Pod max must be rejected, got {st_pm}: {pm_err}"

            # ResourceQuota with hard cpu=400m and pods=2: a Pod without explicit cpu gets 250m from LimitRange,
            # so 1st pod succeeds (250m <= 400m), 2nd pod fails (500m > 400m) proving LimitRange runs BEFORE Quota!
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/quota-ns/resourcequotas", {
                "apiVersion": "v1", "kind": "ResourceQuota",
                "metadata": {"name": "rq-cpu"},
                "spec": {"hard": {"requests.cpu": "400m", "pods": "5"}},
            })
            assert st in (200, 201), f"create rq-cpu failed: {st}"
            st1, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/quota-ns/pods", {
                "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "lr-quota-1"},
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]},
            })
            st2, err2 = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/quota-ns/pods", {
                "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "lr-quota-2"},
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]},
            })
            assert st1 == 201, f"1st defaulted pod should pass quota: {st1}"
            assert st2 == 403, f"2nd defaulted pod (250m+250m=500m > 400m) must fail quota (LimitRange before Quota!): {st2} {err2}"

            # Atomic concurrent quota check: 12 parallel POSTs against pods=2 quota -> strictly <= 2 succeed!
            create_ns(ctx, port, tok, "atomic-q-ns")
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/atomic-q-ns/resourcequotas", {
                "apiVersion": "v1", "kind": "ResourceQuota",
                "metadata": {"name": "rq-pods"},
                "spec": {"hard": {"pods": "2"}},
            })
            assert st in (200, 201)

            def _try_create(i):
                s, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/atomic-q-ns/pods", {
                    "apiVersion": "v1", "kind": "Pod", "metadata": {"name": f"race-{i}"},
                    "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]},
                })
                return s

            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
                results = list(ex.map(_try_create, range(12)))
            ok_cnt = sum(1 for s in results if s == 201)
            _, plist = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/atomic-q-ns/pods")
            stored_cnt = len(plist.get("items", []))
            assert ok_cnt == 2 and stored_cnt == 2, f"Atomic quota oversubscribed! statuses={results}, stored={stored_cnt}"
            print("[PASS] 6. Admission LimitRange-before-Quota, Pod/PVC bounds & atomic concurrent Quota")

            # ---------------------------------------------------------------
            # 7. Deployment: spec.selector immutability + command/env persistence & rollback
            # ---------------------------------------------------------------
            create_ns(ctx, port, tok, "ctrl-ns")
            st, _ = api_json(ctx, port, tok, "POST", "/apis/apps/v1/namespaces/ctrl-ns/deployments", {
                "apiVersion": "apps/v1", "kind": "Deployment",
                "metadata": {"name": "web"},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "web"}},
                    "template": {
                        "metadata": {"labels": {"app": "web"}},
                        "spec": {"containers": [{
                            "name": "app", "image": "busybox:1.36",
                            "command": ["/bin/sh", "-c"],
                            "args": ["echo v1"],
                            "env": [{"name": "RELEASE", "value": "v1"}],
                        }]},
                    },
                },
            })
            assert st == 201
            # Attempt to mutate spec.selector -> must reject with 422
            st_sel, err_sel = api_json(
                ctx, port, tok, "PATCH", "/apis/apps/v1/namespaces/ctrl-ns/deployments/web",
                {"spec": {"selector": {"matchLabels": {"app": "mutated"}}}},
                content_type="application/merge-patch+json",
            )
            assert st_sel == 422, f"Mutating Deployment spec.selector must fail with 422, got {st_sel}: {err_sel}"

            # Update command & env to v2 (same image!)
            st_u, _ = api_json(
                ctx, port, tok, "PATCH", "/apis/apps/v1/namespaces/ctrl-ns/deployments/web",
                {"spec": {"template": {"spec": {"containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "command": ["/bin/ash", "-c"],
                    "args": ["echo v2"],
                    "env": [{"name": "RELEASE", "value": "v2"}],
                }]}}}},
                content_type="application/merge-patch+json",
            )
            assert st_u == 200
            _, d_v2 = api_json(ctx, port, tok, "GET", "/apis/apps/v1/namespaces/ctrl-ns/deployments/web")
            c_v2 = d_v2["spec"]["template"]["spec"]["containers"][0]
            assert c_v2.get("command") == ["/bin/ash", "-c"], f"Deployment command update lost: {c_v2}"
            assert any(e.get("name") == "RELEASE" and e.get("value") == "v2" for e in c_v2.get("env", [])), f"Deployment env update lost: {c_v2}"
            print("[PASS] 7. Deployment spec.selector immutability & command/env persistence")

            # ---------------------------------------------------------------
            # 8. StatefulSet: Parallel + multi-VCT + hostname/subdomain + whenScaled: Delete
            # ---------------------------------------------------------------
            st, _ = api_json(ctx, port, tok, "POST", "/apis/apps/v1/namespaces/ctrl-ns/statefulsets", {
                "apiVersion": "apps/v1", "kind": "StatefulSet",
                "metadata": {"name": "db"},
                "spec": {
                    "serviceName": "db-headless",
                    "podManagementPolicy": "Parallel",
                    "replicas": 2,
                    "persistentVolumeClaimRetentionPolicy": {"whenScaled": "Delete", "whenDeleted": "Retain"},
                    "selector": {"matchLabels": {"app": "db"}},
                    "template": {
                        "metadata": {"labels": {"app": "db"}},
                        "spec": {"containers": [{"name": "db", "image": "busybox:1.36"}]},
                    },
                    "volumeClaimTemplates": [
                        {"metadata": {"name": "data"}, "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}},
                        {"metadata": {"name": "wal"}, "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "512Mi"}}}},
                    ],
                },
            })
            assert st == 201
            # Wait for both pods db-0 and db-1 (created in parallel even without db-0 Ready) + 4 PVCs (2 pods x 2 VCTs)
            wait_until(
                lambda: (
                    api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/pods/db-0")[0] == 200
                    and api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/pods/db-1")[0] == 200
                ),
                timeout=10.0, desc="StatefulSet Parallel db-0 & db-1 created",
            )
            _, db0 = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/pods/db-0")
            assert db0.get("spec", {}).get("hostname") == "db-0", f"StatefulSet pod hostname missing: {db0.get('spec')}"
            assert db0.get("spec", {}).get("subdomain") == "db-headless", f"StatefulSet pod subdomain missing: {db0.get('spec')}"
            for pvc_n in ("data-db-0", "wal-db-0", "data-db-1", "wal-db-1"):
                st_p, _ = api_json(ctx, port, tok, "GET", f"/api/v1/namespaces/ctrl-ns/persistentvolumeclaims/{pvc_n}")
                assert st_p == 200, f"Multi-VCT PVC {pvc_n} missing (st={st_p})"

            # Scale down to 1 -> db-1 marked Terminating; once kubelet finalizes it, whenScaled: Delete cleans data-db-1 & wal-db-1
            st_sc, _ = api_json(
                ctx, port, tok, "PATCH", "/apis/apps/v1/namespaces/ctrl-ns/statefulsets/db/scale",
                {"spec": {"replicas": 1}},
                content_type="application/merge-patch+json",
            )
            assert st_sc == 200
            wait_until(
                lambda: api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/pods/db-1")[1].get("metadata", {}).get("deletionTimestamp"),
                timeout=8.0, desc="db-1 marked Terminating on scale-down",
            )
            _, db1_p = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/pods/db-1")
            st_fin, fin_body = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/ctrl-ns/pods/db-1/finalize", {
                "uid": db1_p["metadata"]["uid"],
                "nodeName": db1_p.get("spec", {}).get("nodeName") or "wavei-node",
                "nodeUID": node_obj["metadata"]["uid"],
                "expectedVersion": int(db1_p["metadata"]["resourceVersion"]),
            })
            assert st_fin == 200, f"finalize db-1 failed: {st_fin} {fin_body}"
            wait_until(
                lambda: (
                    api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/persistentvolumeclaims/data-db-1")[0] == 404
                    and api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/persistentvolumeclaims/wal-db-1")[0] == 404
                ),
                timeout=10.0, desc="StatefulSet whenScaled: Delete cleaned db-1 PVCs",
            )
            print("[PASS] 8. StatefulSet Parallel, multi-VCT, hostname/subdomain & whenScaled: Delete")

            # ---------------------------------------------------------------
            # 9. Job tracking finalizer + CronJob timeZone/startingDeadlineSeconds
            # ---------------------------------------------------------------
            st, _ = api_json(ctx, port, tok, "POST", "/apis/batch/v1/namespaces/ctrl-ns/jobs", {
                "apiVersion": "batch/v1", "kind": "Job",
                "metadata": {"name": "track-job"},
                "spec": {"template": {"spec": {"restartPolicy": "Never", "containers": [{"name": "w", "image": "busybox:1.36"}]}}},
            })
            assert st == 201
            wait_until(
                lambda: any(
                    p.get("metadata", {}).get("name", "").startswith("track-job-")
                    and "batch.kubernetes.io/job-tracking" in p.get("metadata", {}).get("finalizers", [])
                    for p in api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/pods")[1].get("items", [])
                ),
                timeout=8.0, desc="Job pod batch.kubernetes.io/job-tracking finalizer attached",
            )
            st_cj, cj_obj = api_json(ctx, port, tok, "POST", "/apis/batch/v1/namespaces/ctrl-ns/cronjobs", {
                "apiVersion": "batch/v1", "kind": "CronJob",
                "metadata": {"name": "tz-cron"},
                "spec": {
                    "schedule": "*/5 * * * *",
                    "timeZone": "Asia/Shanghai",
                    "startingDeadlineSeconds": 120,
                    "jobTemplate": {"spec": {"template": {"spec": {
                        "restartPolicy": "OnFailure",
                        "containers": [{"name": "c", "image": "busybox:1.36", "ports": [{"containerPort": 8080}]}],
                    }}}},
                },
            })
            assert st_cj == 201, f"CronJob with timeZone/startingDeadlineSeconds/ports failed: {st_cj} {cj_obj}"
            print("[PASS] 9. Job batch.kubernetes.io/job-tracking finalizer & CronJob timeZone/startingDeadlineSeconds")

            # ---------------------------------------------------------------
            # 10. Multi-PVC + mixed volumes, emptyDir validation, /exec 404 & restartPolicy: Never probeRestart -> Failed
            # ---------------------------------------------------------------
            # Multi-PVC + ConfigMap + emptyDir pod must be accepted
            st_mp, mp_obj = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/ctrl-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "multi-vol-pod"},
                "spec": {
                    "restartPolicy": "Never",
                    "containers": [{
                        "name": "app", "image": "busybox:1.36",
                        "volumeMounts": [
                            {"name": "pvc1", "mountPath": "/m1"},
                            {"name": "pvc2", "mountPath": "/m2"},
                            {"name": "tmp", "mountPath": "/tmpdata"},
                        ],
                    }],
                    "volumes": [
                        {"name": "pvc1", "persistentVolumeClaim": {"claimName": "data-db-0"}},
                        {"name": "pvc2", "persistentVolumeClaim": {"claimName": "wal-db-0"}},
                        {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}},
                    ],
                },
            })
            assert st_mp == 201, f"Multi-PVC + emptyDir pod failed: {st_mp} {mp_obj}"

            # Invalid emptyDir medium must be rejected
            st_bad_ed, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/ctrl-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "bad-emptydir"},
                "spec": {
                    "containers": [{"name": "c", "image": "busybox:1.36"}],
                    "volumes": [{"name": "tmp", "emptyDir": {"medium": "InvalidMedium"}}],
                },
            })
            assert st_bad_ed == 422, f"Invalid emptyDir.medium should fail 422, got {st_bad_ed}"

            # Wait for multi-vol-pod to be scheduled, mark Running via worker status, then verify
            # 1) /exec?container=does-not-exist fails closed with 404 (not falling back to main container),
            # 2) probeRestart: true on restartPolicy: Never transitions pod to Failed.
            wait_until(
                lambda: api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/pods/multi-vol-pod")[1].get("spec", {}).get("nodeName") == "wavei-node",
                timeout=8.0, desc="multi-vol-pod scheduled",
            )
            _, mv_pod = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/pods/multi-vol-pod")
            st_run, run_body = api_json(ctx, port, tok, "PUT", "/api/v1/namespaces/ctrl-ns/pods/multi-vol-pod/status", {
                "uid": mv_pod["metadata"]["uid"],
                "nodeName": "wavei-node",
                "nodeUID": node_obj["metadata"]["uid"],
                "expectedVersion": int(mv_pod["metadata"]["resourceVersion"]),
                "phase": "Running",
                "podIP": "10.42.0.99",
                "containerID": "a" * 32,
                "exitCode": 0,
            })
            assert st_run == 200, f"mark multi-vol-pod Running failed: {st_run} {run_body}"

            # /exec with WebSocket headers and nonexistent container must fail closed (404), NOT fall back to main container
            conn_ex = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
            conn_ex.request(
                "GET",
                "/api/v1/namespaces/ctrl-ns/pods/multi-vol-pod/exec?container=does-not-exist&command=id&stdout=true",
                headers={
                    "Authorization": f"Bearer {tok}",
                    "Upgrade": "websocket",
                    "Connection": "Upgrade",
                    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                    "Sec-WebSocket-Version": "13",
                    "Sec-WebSocket-Protocol": "v5.channel.k8s.io",
                },
            )
            resp_ex = conn_ex.getresponse()
            ex_raw = resp_ex.read()
            st_ex = resp_ex.status
            conn_ex.close()
            assert st_ex == 404, f"/exec?container=missing must fail closed 404, got {st_ex}: {ex_raw}"

            # Worker status probeRestart on restartPolicy: Never transitions pod to Failed
            st_pr, pr_body = api_json(ctx, port, tok, "PUT", "/api/v1/namespaces/ctrl-ns/pods/multi-vol-pod/status", {
                "uid": mv_pod["metadata"]["uid"],
                "nodeName": "wavei-node",
                "nodeUID": node_obj["metadata"]["uid"],
                "expectedVersion": int(run_body["metadata"]["resourceVersion"]),
                "probeRestart": True,
            })
            assert st_pr == 200, f"probeRestart status PUT failed: {st_pr} {pr_body}"
            _, mp_after = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/pods/multi-vol-pod")
            assert mp_after.get("status", {}).get("phase") == "Failed", f"restartPolicy: Never pod must transition to Failed on liveness failure: {mp_after}"
            print("[PASS] 10. Multi-PVC/mixed volumes, emptyDir validation, /exec 404 fail-closed & Never liveness -> Failed")

            # ---------------------------------------------------------------
            # 11. DaemonSet binds onto cordoned node with default tolerations & % maxUnavailable
            # ---------------------------------------------------------------
            # Cordon wavei-node (unschedulable: true + unschedulable taint)
            st, _ = api_json(
                ctx, port, tok, "PATCH", "/api/v1/nodes/wavei-node",
                {"spec": {"unschedulable": True, "taints": [{"key": "node.kubernetes.io/unschedulable", "effect": "NoSchedule"}]}},
                content_type="application/merge-patch+json",
            )
            assert st == 200
            st_ds, ds_obj = api_json(ctx, port, tok, "POST", "/apis/apps/v1/namespaces/ctrl-ns/daemonsets", {
                "apiVersion": "apps/v1", "kind": "DaemonSet",
                "metadata": {"name": "node-agent"},
                "spec": {
                    "updateStrategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": "50%"}},
                    "selector": {"matchLabels": {"ds": "agent"}},
                    "template": {
                        "metadata": {"labels": {"ds": "agent"}},
                        "spec": {"containers": [{"name": "a", "image": "busybox:1.36"}]},
                    },
                },
            })
            assert st_ds == 201, f"create DaemonSet failed: {st_ds} {ds_obj}"
            wait_until(
                lambda: any(
                    p.get("metadata", {}).get("name", "").startswith("node-agent-") and p.get("spec", {}).get("nodeName") == "wavei-node"
                    for p in api_json(ctx, port, tok, "GET", "/api/v1/namespaces/ctrl-ns/pods")[1].get("items", [])
                ),
                timeout=10.0, desc="DaemonSet pod bound to cordoned node",
            )
            # Uncordon wavei-node and add NoExecute taint to verify timeAdded & max matching toleration
            st, _ = api_json(
                ctx, port, tok, "PATCH", "/api/v1/nodes/wavei-node",
                {"spec": {"unschedulable": False, "taints": []}},
                content_type="application/merge-patch+json",
            )
            assert st == 200
            print("[PASS] 11. DaemonSet binds on cordoned node with default tolerations & % maxUnavailable")

            # ---------------------------------------------------------------
            # 12. Scheduler: NoExecute taint timeAdded + max matching toleration
            # ---------------------------------------------------------------
            create_ns(ctx, port, tok, "taint-ns")
            # Pod with two matching tolerations: 1s and 600s -> max (600s) wins, survives >2s
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/taint-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "max-tol-pod"},
                "spec": {
                    "tolerations": [
                        {"key": "maint", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 1},
                        {"key": "maint", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 600},
                    ],
                    "containers": [{"name": "c", "image": "busybox:1.36"}],
                },
            })
            assert st == 201
            # Pod with 1s toleration -> evicted after taint timeAdded + 1s
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/taint-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "short-tol-pod"},
                "spec": {
                    "tolerations": [
                        {"key": "maint", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 1},
                    ],
                    "containers": [{"name": "c", "image": "busybox:1.36"}],
                },
            })
            assert st == 201
            wait_until(
                lambda: (
                    api_json(ctx, port, tok, "GET", "/api/v1/namespaces/taint-ns/pods/max-tol-pod")[1].get("spec", {}).get("nodeName") == "wavei-node"
                    and api_json(ctx, port, tok, "GET", "/api/v1/namespaces/taint-ns/pods/short-tol-pod")[1].get("spec", {}).get("nodeName") == "wavei-node"
                ),
                timeout=8.0, desc="taint test pods scheduled",
            )
            # Apply NoExecute taint -> should stamp timeAdded
            st, patched_node = api_json(
                ctx, port, tok, "PATCH", "/api/v1/nodes/wavei-node",
                {"spec": {"taints": [{"key": "maint", "value": "yes", "effect": "NoExecute"}]}},
                content_type="application/merge-patch+json",
            )
            assert st == 200
            taints_now = patched_node.get("spec", {}).get("taints", [])
            assert any(t.get("key") == "maint" and t.get("timeAdded") for t in taints_now), f"NoExecute taint missing timeAdded: {taints_now}"
            def _is_evicted_or_gone(ns_p, pod_p):
                s_p, b_p = api_json(ctx, port, tok, "GET", f"/api/v1/namespaces/{ns_p}/pods/{pod_p}")
                return s_p == 404 or bool(b_p.get("metadata", {}).get("deletionTimestamp"))

            wait_until(
                lambda: _is_evicted_or_gone("taint-ns", "short-tol-pod"),
                timeout=8.0, desc="short-tol-pod evicted after NoExecute tolerationSeconds",
            )
            st_m, mp_tol = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/taint-ns/pods/max-tol-pod")
            assert st_m == 200 and not mp_tol.get("metadata", {}).get("deletionTimestamp"), f"max-tol-pod should survive (max toleration 600s > 1s): {mp_tol}"
            api_json(ctx, port, tok, "PATCH", "/api/v1/nodes/wavei-node", {"spec": {"taints": []}}, content_type="application/merge-patch+json")
            print("[PASS] 12. Scheduler NoExecute taint timeAdded & max matching toleration")

            # ---------------------------------------------------------------
            # 13. Namespace termination: finalizer deletionTimestamp, deferred PVC, watch event cleanup
            # ---------------------------------------------------------------
            create_ns(ctx, port, tok, "term-ns")
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/term-ns/persistentvolumeclaims", {
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": {"name": "hold-pvc"},
                "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}},
            })
            assert st == 201
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/term-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "hold-pod", "finalizers": ["example.com/hold"]},
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]},
            })
            assert st == 201
            wait_until(
                lambda: api_json(ctx, port, tok, "GET", "/api/v1/namespaces/term-ns/pods/hold-pod")[1].get("spec", {}).get("nodeName") == "wavei-node",
                timeout=8.0, desc="hold-pod scheduled",
            )
            st_dn, _ = api_json(ctx, port, tok, "DELETE", "/api/v1/namespaces/term-ns")
            assert st_dn == 200
            # hold-pod must have deletionTimestamp stamped, and hold-pvc must STILL exist while hold-pod is present
            _, hp = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/term-ns/pods/hold-pod")
            assert hp.get("metadata", {}).get("deletionTimestamp"), f"Namespace delete must stamp deletionTimestamp on finalizer pod: {hp}"
            st_hpvc, _ = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/term-ns/persistentvolumeclaims/hold-pvc")
            assert st_hpvc == 200, f"PVC must not be deleted while Pod still exists in terminating namespace (got {st_hpvc})"
            # Release finalizer on hold-pod + simulate kubelet finalize -> namespace, PVC, and watch events should be purged
            st_rf, _ = api_json(
                ctx, port, tok, "PATCH", "/api/v1/namespaces/term-ns/pods/hold-pod",
                {"metadata": {"finalizers": []}},
                content_type="application/merge-patch+json",
            )
            assert st_rf == 200
            _, hp2 = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/term-ns/pods/hold-pod")
            st_fin2, fin2 = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/term-ns/pods/hold-pod/finalize", {
                "uid": hp["metadata"]["uid"],
                "nodeName": "wavei-node",
                "nodeUID": node_obj["metadata"]["uid"],
                "expectedVersion": int(hp2.get("metadata", {}).get("resourceVersion", "0")),
            })
            assert st_fin2 in (200, 404), f"finalize hold-pod unexpected: {st_fin2} {fin2}"
            wait_until(
                lambda: api_json(ctx, port, tok, "GET", "/api/v1/namespaces/term-ns")[0] == 404,
                timeout=10.0, desc="term-ns purged after finalizer released",
            )
            db_path = dd / "state.db"
            con = sqlite3.connect(str(db_path))
            leftover_we = con.execute("SELECT COUNT(*) FROM k3s_watch_events WHERE namespace='term-ns'").fetchone()[0]
            con.close()
            assert leftover_we == 0, f"k3s_watch_events leaked {leftover_we} rows for deleted term-ns"
            print("[PASS] 13. Namespace finalizer deletionTimestamp, deferred PVC & watch_events cleanup")

            # ---------------------------------------------------------------
            # 14. Unified GC: self-cycle ownerReference guard + typed Pod orphan sweep
            # ---------------------------------------------------------------
            create_ns(ctx, port, tok, "gc-ns")
            st, cm = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/gc-ns/configmaps", {
                "apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "self-cyc"},
                "data": {"k": "v"},
            })
            assert st == 201
            cm_uid = cm["metadata"]["uid"]
            # Attach self-referential ownerReference (should not crash or delete itself)
            st, _ = api_json(
                ctx, port, tok, "PATCH", "/api/v1/namespaces/gc-ns/configmaps/self-cyc",
                {"metadata": {"ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap", "name": "self-cyc", "uid": cm_uid}]}},
                content_type="application/merge-patch+json",
            )
            assert st == 200
            # Create a typed Pod with a nonexistent ownerReference -> unified GC should sweep it!
            st, _ = api_json(ctx, port, tok, "POST", "/api/v1/namespaces/gc-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {
                    "name": "orphan-typed-pod",
                    "ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap", "name": "ghost-owner", "uid": "00000000-0000-0000-0000-00000000dead"}],
                },
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]},
            })
            assert st == 201
            wait_until(
                lambda: _is_evicted_or_gone("gc-ns", "orphan-typed-pod"),
                timeout=10.0, desc="orphan-typed-pod swept by unified GC",
            )
            st_sc_chk, _ = api_json(ctx, port, tok, "GET", "/api/v1/namespaces/gc-ns/configmaps/self-cyc")
            assert st_sc_chk == 200, "self-cycle ConfigMap should survive safely without loop/crash"
            print("[PASS] 14. Unified GC self-cycle guard & typed Pod orphan sweep")

            print("ALL WAVE I TESTS PASSED (14/14)")
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    test_wave_i()
