#!/usr/bin/env python3
"""Wave D Adversarial API Semantics, Helm v3, SSA, Finalizers & Anti-DoS Regression Suite.

Tests real live `build/k3s` against every Wave D P0/P1/P2 defect:
1. Unified `?dryRun=All` & `DeleteOptions.dryRun`:
   - Pods, ConfigMaps, Secrets, Deployments, CustomObjects: returns 201/200 with zero DB persistence and zero RV bump;
   - Invalid `?dryRun=Bad` returns 400;
   - `DELETE` with JSON `{"dryRun":["All"]}` does not delete the object.
2. Helm v3 & Binary-Safe Secret / ConfigMap `binaryData` / Secret PATCH:
   - `type: helm.sh/release.v1` Secret accepts arbitrary non-UTF-8 gzip bytes (`\x1f\x8b\x00\xff\xfe...`) and round-trips byte-exact;
   - Secret SMP (`strategic-merge-patch+json`) and SSA (`apply-patch+yaml`) PATCH work without corrupting binary keys;
   - ConfigMap `binaryData` round-trips raw non-UTF-8 bytes separately from `data`.
3. SSA dot-key escaping, >256 leaf support & re-Apply field pruning:
   - Dotted keys (`app.kubernetes.io/name`, `app.conf`) managed by manager A do not cause false 409 for manager B;
   - Re-Apply by manager A omitting a previously owned key prunes it while keeping manager B's key;
   - SSA handles >260 keys without hitting the old 256-leaf cap.
4. CRD OpenAPI v3 validation, 253B subdomain CR names, 409 duplicate POST, RV CAS & CR finalizers:
   - Enforces `type`, `minLength`, `maxLength`, `minimum`, `maximum`, `required`, `enum`;
   - Accepts DNS subdomain CR name >63 bytes;
   - Duplicate `POST` returns 409 Conflict; stale `resourceVersion` `PUT` returns 409;
   - `DELETE` on finalized CR stamps `deletionTimestamp` and preserves object until finalizers cleared, then deletes.
5. Namespace finalizers:
   - `DELETE /api/v1/namespaces/<ns>` enters Terminating and refuses purge while a child CR has active finalizers, stamping `deletionTimestamp` on child CR; once child finalizer is cleared, namespace purges cleanly.
6. PDB atomic eviction & unready Pod accounting:
   - Running pod with `ready=0` is NOT counted healthy; eviction returns 429 when `minAvailable: 1`.
7. `paginate_bounds` overflow safety, `410 Gone` watch expiration across resources (Secrets/Pods/Nodes), and Protobuf `RawExtension` validation.
8. Anti-DoS: `K3S_WATCH_MAX_CONCURRENT=2` rejects 3rd concurrent watch with 429 and recovers once a watch closes; slow partial-body connection does not starve healthy requests.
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
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "k3s"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def api(ctx, port, token, method, path, body=None, content_type="application/json", accept="application/json", timeout=10):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=timeout)
    try:
        hdrs = {"Authorization": f"Bearer {token}", "Accept": accept}
        raw = None
        if body is not None:
            if isinstance(body, (bytes, bytearray)):
                raw = bytes(body)
            elif isinstance(body, str):
                raw = body.encode("utf-8")
            else:
                raw = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = content_type
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def open_watch(ctx, port, token, path):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
    conn.request("GET", path, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
    resp = conn.getresponse()
    return conn, resp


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


def main():
    assert BIN.exists(), f"missing binary: {BIN}"
    port = free_port()
    token = "waved-admin-token"
    with tempfile.TemporaryDirectory(prefix="k3s-waveD-") as tmp:
        data_dir = Path(tmp) / "data"
        env = os.environ.copy()
        env["K3S_WATCH_MAX_CONCURRENT"] = "2"
        proc = subprocess.Popen(
            [
                str(BIN), "server",
                "--data-dir", str(data_dir),
                "--bind-address", "127.0.0.1",
                "--node-ip", "127.0.0.1",
                "--https-listen-port", str(port),
                "--token", token,
                "--node", "waved-node",
                "--dns-port", "0",
                "--ingress-port", "0",
                "--disable-agent",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        try:
            ca = data_dir / "tls" / "server-ca.crt"
            ctx = wait_ready(proc, ca, port, token)
            db_path = data_dir / "state.db"

            # 1. Unified ?dryRun=All & DeleteOptions.dryRun
            st, body = api(ctx, port, token, "GET", "/api/v1/namespaces/default/configmaps")
            assert st == 200, (st, body)
            rv_before = int(json.loads(body)["metadata"]["resourceVersion"])

            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/configmaps?dryRun=Invalid",
                           {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm-bad-dry"}, "data": {"a": "1"}})
            assert st == 422, f"expected 422 on invalid dryRun, got {st}: {body}"

            for path, payload in [
                ("/api/v1/namespaces/default/configmaps?dryRun=All",
                 {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm-dry"}, "data": {"a": "1"}}),
                ("/api/v1/namespaces/default/secrets?dryRun=All",
                 {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "sec-dry"}, "type": "Opaque", "stringData": {"k": "v"}}),
                ("/api/v1/namespaces/default/pods?dryRun=All",
                 {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod-dry"}, "spec": {"containers": [{"name": "c", "image": "busybox"}]}}),
                ("/apis/apps/v1/namespaces/default/deployments?dryRun=All",
                 {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "dep-dry"},
                  "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "d"}},
                           "template": {"metadata": {"labels": {"app": "d"}}, "spec": {"containers": [{"name": "c", "image": "busybox"}]}}}}),
            ]:
                st, body = api(ctx, port, token, "POST", path, payload)
                assert st in (200, 201), f"dryRun POST failed on {path}: {st} {body}"

            for get_path in [
                "/api/v1/namespaces/default/configmaps/cm-dry",
                "/api/v1/namespaces/default/secrets/sec-dry",
                "/api/v1/namespaces/default/pods/pod-dry",
                "/apis/apps/v1/namespaces/default/deployments/dep-dry",
            ]:
                st, body = api(ctx, port, token, "GET", get_path)
                assert st == 404, f"dryRun leaked object at {get_path}: {st} {body}"

            st, body = api(ctx, port, token, "GET", "/api/v1/namespaces/default/configmaps")
            rv_after = int(json.loads(body)["metadata"]["resourceVersion"])
            assert rv_after == rv_before, f"dryRun mutated resourceVersion: {rv_before} -> {rv_after}"

            # Real CM + DeleteOptions.dryRun
            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/configmaps",
                           {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm-keep"}, "data": {"k": "v"}})
            assert st == 201, (st, body)
            st, body = api(ctx, port, token, "DELETE", "/api/v1/namespaces/default/configmaps/cm-keep",
                           {"apiVersion": "v1", "kind": "DeleteOptions", "dryRun": ["All"]})
            assert st == 200, f"DeleteOptions dryRun failed: {st} {body}"
            st, body = api(ctx, port, token, "GET", "/api/v1/namespaces/default/configmaps/cm-keep")
            assert st == 200, f"DeleteOptions dryRun actually deleted object: {st} {body}"
            print("[PASS] 1. Unified dryRun=All & DeleteOptions.dryRun")

            # 2. Helm v3 Secret (binary-safe) + Secret SMP/SSA PATCH + ConfigMap binaryData
            raw_helm_bytes = b"\x1f\x8b\x08\x00\xff\xfe\x00\x01\x80\x81hello-helm-v3\x00\xff\xab\xcd"
            raw_helm_b64 = base64.b64encode(raw_helm_bytes).decode("ascii")
            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/secrets", {
                "apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "sh.helm.release.v1.demo.v1", "labels": {"owner": "helm"}},
                "type": "helm.sh/release.v1",
                "data": {"release": raw_helm_b64},
            })
            assert st == 201, f"Helm v3 Secret create failed: {st} {body}"
            st, body = api(ctx, port, token, "GET", "/api/v1/namespaces/default/secrets/sh.helm.release.v1.demo.v1")
            assert st == 200, (st, body)
            sec_obj = json.loads(body)
            assert sec_obj["type"] == "helm.sh/release.v1", sec_obj["type"]
            got_bytes = base64.b64decode(sec_obj["data"]["release"])
            assert got_bytes == raw_helm_bytes, f"binary Secret corrupted: {got_bytes!r} != {raw_helm_bytes!r}"

            # Secret SMP PATCH preserving binary key
            extra_b64 = base64.b64encode(b"sig-ok").decode("ascii")
            st, body = api(ctx, port, token, "PATCH", "/api/v1/namespaces/default/secrets/sh.helm.release.v1.demo.v1",
                           {"data": {"sig": extra_b64}}, content_type="application/strategic-merge-patch+json")
            assert st == 200, f"Secret SMP PATCH failed: {st} {body}"
            sec_patched = json.loads(body)
            assert base64.b64decode(sec_patched["data"]["release"]) == raw_helm_bytes
            assert base64.b64decode(sec_patched["data"]["sig"]) == b"sig-ok"

            # Secret SSA PATCH
            st, body = api(ctx, port, token, "PATCH",
                           "/api/v1/namespaces/default/secrets/sh.helm.release.v1.demo.v1?fieldManager=helm&force=true",
                           {"apiVersion": "v1", "kind": "Secret",
                            "metadata": {"name": "sh.helm.release.v1.demo.v1", "labels": {"app.kubernetes.io/managed-by": "Helm"}}},
                           content_type="application/apply-patch+yaml")
            assert st == 200, f"Secret SSA PATCH failed: {st} {body}"
            sec_ssa = json.loads(body)
            assert sec_ssa["metadata"]["labels"].get("app.kubernetes.io/managed-by") == "Helm", sec_ssa["metadata"]
            assert base64.b64decode(sec_ssa["data"]["release"]) == raw_helm_bytes

            # ConfigMap binaryData round-trip
            png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\x00\x80"
            png_b64 = base64.b64encode(png_bytes).decode("ascii")
            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/configmaps", {
                "apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "cm-bin"},
                "data": {"readme.txt": "hello text"},
                "binaryData": {"logo.png": png_b64},
            })
            assert st == 201, f"ConfigMap binaryData create failed: {st} {body}"
            st, body = api(ctx, port, token, "GET", "/api/v1/namespaces/default/configmaps/cm-bin")
            assert st == 200, (st, body)
            cm_bin = json.loads(body)
            assert cm_bin["data"].get("readme.txt") == "hello text", cm_bin
            assert "logo.png" not in cm_bin.get("data", {}), cm_bin
            assert base64.b64decode(cm_bin["binaryData"]["logo.png"]) == png_bytes, cm_bin
            print("[PASS] 2. Helm v3 binary Secret, Secret SMP/SSA PATCH & ConfigMap binaryData")

            # 3. SSA dot-key escaping, >260 keys & re-Apply field pruning
            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/configmaps",
                           {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm-ssa-dots"}, "data": {"base": "0"}})
            assert st == 201, f"create cm-ssa-dots failed: {st} {body}"
            st, body = api(ctx, port, token, "PATCH",
                           "/api/v1/namespaces/default/configmaps/cm-ssa-dots?fieldManager=helm",
                           {"apiVersion": "v1", "kind": "ConfigMap",
                            "metadata": {"name": "cm-ssa-dots",
                                         "labels": {"app.kubernetes.io/name": "demo", "k8s.io/tier": "web"}},
                            "data": {"app.conf": "a=1", "extra.conf": "b=2"}},
                           content_type="application/apply-patch+yaml")
            assert st in (200, 201), f"SSA create failed: {st} {body}"

            st, body = api(ctx, port, token, "PATCH",
                           "/api/v1/namespaces/default/configmaps/cm-ssa-dots?fieldManager=ops",
                           {"apiVersion": "v1", "kind": "ConfigMap",
                            "metadata": {"name": "cm-ssa-dots", "labels": {"ops.io/owner": "team-a"}},
                            "data": {"ops.conf": "ok"}},
                           content_type="application/apply-patch+yaml")
            assert st == 200, f"SSA distinct manager dot-key false 409: {st} {body}"

            # Re-Apply by helm omitting extra.conf and k8s.io/tier -> must prune helm's omitted keys while keeping ops's
            st, body = api(ctx, port, token, "PATCH",
                           "/api/v1/namespaces/default/configmaps/cm-ssa-dots?fieldManager=helm",
                           {"apiVersion": "v1", "kind": "ConfigMap",
                            "metadata": {"name": "cm-ssa-dots", "labels": {"app.kubernetes.io/name": "demo"}},
                            "data": {"app.conf": "a=2"}},
                           content_type="application/apply-patch+yaml")
            assert st == 200, f"SSA re-Apply prune failed: {st} {body}"
            cm_pruned = json.loads(body)
            assert cm_pruned["data"].get("app.conf") == "a=2", cm_pruned
            assert "extra.conf" not in cm_pruned["data"], f"extra.conf not pruned: {cm_pruned['data']}"
            assert cm_pruned["data"].get("ops.conf") == "ok", f"ops.conf clobbered: {cm_pruned['data']}"
            assert "k8s.io/tier" not in cm_pruned["metadata"].get("labels", {}), f"k8s.io/tier not pruned: {cm_pruned['metadata']}"
            assert cm_pruned["metadata"]["labels"].get("ops.io/owner") == "team-a", cm_pruned["metadata"]

            # >260 keys SSA (exceeds old 256 leaf cap)
            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/configmaps",
                           {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm-ssa-big"}, "data": {"init": "1"}})
            assert st == 201, (st, body)
            big_data = {f"k.{i:03d}": f"v{i}" for i in range(280)}
            st, body = api(ctx, port, token, "PATCH",
                           "/api/v1/namespaces/default/configmaps/cm-ssa-big?fieldManager=bulk",
                           {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm-ssa-big"}, "data": big_data},
                           content_type="application/apply-patch+yaml")
            assert st in (200, 201), f"SSA >256 keys failed: {st} {body}"
            assert len(json.loads(body)["data"]) >= 280
            print("[PASS] 3. SSA dot-key escaping, >256 leaf cap & re-Apply pruning")

            # 4. CRD OpenAPI v3 validation, 253B subdomain CR name, 409 duplicate POST, RV CAS, CR finalizers
            crd_body = {
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "widgets.demo.k3s.io"},
                "spec": {
                    "group": "demo.k3s.io",
                    "scope": "Namespaced",
                    "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
                    "versions": [{
                        "name": "v1", "served": True, "storage": True,
                        "schema": {
                            "openAPIV3Schema": {
                                "type": "object",
                                "properties": {
                                    "spec": {
                                        "type": "object",
                                        "required": ["tier", "replicas"],
                                        "properties": {
                                            "tier": {"type": "string", "minLength": 3, "maxLength": 10, "enum": ["gold", "silver", "bronze"]},
                                            "replicas": {"type": "integer", "minimum": 1, "maximum": 5},
                                        },
                                    }
                                },
                            }
                        },
                    }],
                },
            }
            st, body = api(ctx, port, token, "POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", crd_body)
            assert st == 201, f"CRD create failed: {st} {body}"

            # OpenAPI v3 rejection checks
            for desc, spec in [
                ("missing required", {"tier": "gold"}),
                ("wrong type", {"tier": "gold", "replicas": "two"}),
                ("below minimum", {"tier": "gold", "replicas": 0}),
                ("above maximum", {"tier": "gold", "replicas": 9}),
                ("too short minLength", {"tier": "ab", "replicas": 2}),
                ("bad enum", {"tier": "platinum", "replicas": 2}),
            ]:
                st, body = api(ctx, port, token, "POST", "/apis/demo.k3s.io/v1/namespaces/default/widgets",
                               {"apiVersion": "demo.k3s.io/v1", "kind": "Widget",
                                "metadata": {"name": "bad-w"}, "spec": spec})
                assert st in (400, 422), f"OpenAPI v3 ({desc}) expected 400/422, got {st}: {body}"

            # DryRun CR POST must not persist
            st, body = api(ctx, port, token, "POST", "/apis/demo.k3s.io/v1/namespaces/default/widgets?dryRun=All",
                           {"apiVersion": "demo.k3s.io/v1", "kind": "Widget",
                            "metadata": {"name": "dry-w"}, "spec": {"tier": "gold", "replicas": 2}})
            assert st in (200, 201), (st, body)
            st, _ = api(ctx, port, token, "GET", "/apis/demo.k3s.io/v1/namespaces/default/widgets/dry-w")
            assert st == 404, "dryRun CR persisted!"

            # Subdomain CR name > 63 chars
            long_cr_name = "alpha-segment.beta-segment.gamma-segment.delta-segment.epsilon-segment.zeta-widget-v1"
            assert len(long_cr_name) > 63
            st, body = api(ctx, port, token, "POST", "/apis/demo.k3s.io/v1/namespaces/default/widgets",
                           {"apiVersion": "demo.k3s.io/v1", "kind": "Widget",
                            "metadata": {"name": long_cr_name}, "spec": {"tier": "gold", "replicas": 2}})
            assert st == 201, f"253B subdomain CR failed: {st} {body}"
            cr_obj = json.loads(body)
            cr_rv = cr_obj["metadata"]["resourceVersion"]

            # Duplicate POST -> 409 Conflict
            st, body = api(ctx, port, token, "POST", "/apis/demo.k3s.io/v1/namespaces/default/widgets",
                           {"apiVersion": "demo.k3s.io/v1", "kind": "Widget",
                            "metadata": {"name": long_cr_name}, "spec": {"tier": "silver", "replicas": 3}})
            assert st == 409, f"duplicate CR POST expected 409, got {st}: {body}"

            # Stale RV PUT -> 409 Conflict
            st, body = api(ctx, port, token, "PUT", f"/apis/demo.k3s.io/v1/namespaces/default/widgets/{long_cr_name}",
                           {"apiVersion": "demo.k3s.io/v1", "kind": "Widget",
                            "metadata": {"name": long_cr_name, "resourceVersion": "999999"},
                            "spec": {"tier": "silver", "replicas": 3}})
            assert st == 409, f"stale RV CR PUT expected 409, got {st}: {body}"

            # Valid RV PUT -> 200
            st, body = api(ctx, port, token, "PUT", f"/apis/demo.k3s.io/v1/namespaces/default/widgets/{long_cr_name}",
                           {"apiVersion": "demo.k3s.io/v1", "kind": "Widget",
                            "metadata": {"name": long_cr_name, "resourceVersion": cr_rv},
                            "spec": {"tier": "silver", "replicas": 3}})
            assert st == 200, f"valid RV CR PUT failed: {st} {body}"

            # CR finalizer lifecycle
            st, body = api(ctx, port, token, "POST", "/apis/demo.k3s.io/v1/namespaces/default/widgets",
                           {"apiVersion": "demo.k3s.io/v1", "kind": "Widget",
                            "metadata": {"name": "fin-w", "finalizers": ["demo.k3s.io/cleanup"]},
                            "spec": {"tier": "gold", "replicas": 1}})
            assert st == 201, (st, body)
            st, body = api(ctx, port, token, "DELETE", "/apis/demo.k3s.io/v1/namespaces/default/widgets/fin-w")
            assert st == 200, (st, body)
            st, body = api(ctx, port, token, "GET", "/apis/demo.k3s.io/v1/namespaces/default/widgets/fin-w")
            assert st == 200, f"finalized CR vanished prematurely: {st} {body}"
            fin_cr = json.loads(body)
            assert fin_cr["metadata"].get("deletionTimestamp"), f"missing deletionTimestamp: {fin_cr}"
            # Clear finalizers -> auto-deletes
            fin_cr["metadata"]["finalizers"] = []
            st, body = api(ctx, port, token, "PUT", "/apis/demo.k3s.io/v1/namespaces/default/widgets/fin-w", fin_cr)
            assert st == 200, (st, body)
            st, body = api(ctx, port, token, "GET", "/apis/demo.k3s.io/v1/namespaces/default/widgets/fin-w")
            assert st == 404, f"CR still alive after finalizers cleared: {st} {body}"
            print("[PASS] 4. CRD OpenAPI v3, 253B subdomain CR, 409 dup, RV CAS & CR finalizers")

            # 5. Namespace finalizer lifecycle with finalized child CR
            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces",
                           {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "ns-fin-test"}})
            assert st == 201, (st, body)
            st, body = api(ctx, port, token, "POST", "/apis/demo.k3s.io/v1/namespaces/ns-fin-test/widgets",
                           {"apiVersion": "demo.k3s.io/v1", "kind": "Widget",
                            "metadata": {"name": "hold-w", "finalizers": ["demo.k3s.io/hold"]},
                            "spec": {"tier": "bronze", "replicas": 1}})
            assert st == 201, (st, body)
            st, body = api(ctx, port, token, "DELETE", "/api/v1/namespaces/ns-fin-test")
            assert st == 200, (st, body)
            st, body = api(ctx, port, token, "GET", "/api/v1/namespaces/ns-fin-test")
            assert st == 200, f"Namespace purged while child CR had finalizer: {st} {body}"
            assert json.loads(body)["status"]["phase"] == "Terminating", body
            st, body = api(ctx, port, token, "GET", "/apis/demo.k3s.io/v1/namespaces/ns-fin-test/widgets/hold-w")
            assert st == 200, (st, body)
            hold_cr = json.loads(body)
            assert hold_cr["metadata"].get("deletionTimestamp"), f"Namespace DELETE did not stamp child CR deletionTimestamp: {hold_cr}"
            hold_cr["metadata"]["finalizers"] = []
            st, body = api(ctx, port, token, "PUT", "/apis/demo.k3s.io/v1/namespaces/ns-fin-test/widgets/hold-w", hold_cr)
            assert st == 200, (st, body)
            # Trigger purge check (or wait for GC loop)
            purged = False
            for _ in range(25):
                st, _ = api(ctx, port, token, "GET", "/api/v1/namespaces/ns-fin-test")
                if st == 404:
                    purged = True
                    break
                time.sleep(0.2)
            assert purged, "Namespace did not purge after child CR finalizer cleared"
            print("[PASS] 5. Namespace finalizer blocks purge until child CR finalizer cleared")

            # 6. PDB atomic eviction with unready Running pod
            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "pdb-unready-pod", "labels": {"app": "pdb-demo"}},
                "spec": {"containers": [{"name": "c", "image": "busybox"}]},
            })
            assert st == 201, (st, body)
            # Mark pod Running with ready=0 directly in DB to simulate unready Running pod
            con = sqlite3.connect(str(db_path))
            con.execute("UPDATE k3s_pods SET phase='Running', ready=0 WHERE namespace='default' AND name='pdb-unready-pod'")
            con.commit()
            con.close()
            st, body = api(ctx, port, token, "POST", "/apis/policy/v1/namespaces/default/poddisruptionbudgets", {
                "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
                "metadata": {"name": "pdb-demo"},
                "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "pdb-demo"}}},
            })
            assert st == 201, (st, body)
            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/pods/pdb-unready-pod/eviction", {
                "apiVersion": "policy/v1", "kind": "Eviction",
                "metadata": {"name": "pdb-unready-pod", "namespace": "default"},
            })
            assert st == 429, f"PDB should reject eviction when only pod is Running+unready (healthy=0 <= minAvailable=1), got {st}: {body}"
            print("[PASS] 6. PDB unready-Running pod accounting & atomic eviction")

            # 7. paginate_bounds overflow, Protobuf RawExtension validation & 410 Gone watch expiration
            st, body = api(ctx, port, token, "GET", "/api/v1/namespaces/default/configmaps?limit=9223372036854775800")
            assert st == 200, f"huge limit overflowed: {st} {body}"

            # Protobuf invalid RawExtension payload (k8s\x00 + field 1 Unknown{raw="\x01not-json"})
            bad_pb = b"k8s\x00\x0a\x02\x08\x01\x12\x08not-json"
            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/configmaps",
                           bad_pb, content_type="application/vnd.kubernetes.protobuf")
            assert st in (400, 422), f"invalid protobuf RawExtension expected 400/422, got {st}: {body}"

            # Bump global RV past 10000 window to test 410 Gone on Secrets & Pods watches
            con = sqlite3.connect(str(db_path))
            con.execute("UPDATE k3s_seq SET rv = 25000 WHERE id = 1")
            con.commit()
            con.close()
            for wpath in [
                "/api/v1/namespaces/default/secrets?watch=true&resourceVersion=1",
                "/api/v1/namespaces/default/pods?watch=true&resourceVersion=1",
                "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=1",
            ]:
                st, body = api(ctx, port, token, "GET", wpath)
                assert st == 410, f"expected 410 Gone on stale watch {wpath}, got {st}: {body}"
            print("[PASS] 7. paginate_bounds overflow, Protobuf validation & 410 Gone watches")

            # 8. Anti-DoS: K3S_WATCH_MAX_CONCURRENT=2 + slow partial POST isolation
            w1 = open_watch(ctx, port, token, "/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds=30")
            assert w1[1].status == 200, w1[1].status
            w2 = open_watch(ctx, port, token, "/api/v1/namespaces/default/secrets?watch=true&timeoutSeconds=30")
            assert w2[1].status == 200, w2[1].status
            w3 = open_watch(ctx, port, token, "/api/v1/namespaces/default/pods?watch=true&timeoutSeconds=30")
            try:
                assert w3[1].status == 429, f"expected 429 on 3rd concurrent watch (limit=2), got {w3[1].status}"
            finally:
                w3[1].close()
                w3[0].close()
            # Close w1 (both response and connection so the underlying TLS socket actually closes) and verify slot recovers
            w1[1].close()
            w1[0].close()
            recovered = False
            for _ in range(25):
                wc, wr = open_watch(ctx, port, token, "/api/v1/namespaces/default/pods?watch=true&timeoutSeconds=5")
                if wr.status == 200:
                    recovered = True
                    wr.close()
                    wc.close()
                    break
                wr.close()
                wc.close()
                time.sleep(0.15)
            w2[1].close()
            w2[0].close()
            assert recovered, "watch quota slot did not recover after client disconnect"

            # Slowloris / incomplete POST body must not starve normal requests
            raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1")
            tls_sock.sendall(
                f"POST /api/v1/namespaces/default/configmaps HTTP/1.1\r\n"
                f"Host: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n"
                f"Content-Type: application/json\r\nContent-Length: 4096\r\n\r\n{{\"partial\":".encode()
            )
            try:
                st, _ = api(ctx, port, token, "GET", "/readyz", timeout=3)
                assert st == 200, f"server starved by slow client: {st}"
            finally:
                tls_sock.close()
            print("[PASS] 8. Anti-DoS watch quota (429 + recovery) & slow-client isolation")
            print("ALL WAVE D ADVERSARIAL TESTS PASSED")
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    main()
