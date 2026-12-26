#!/usr/bin/env python3
"""Wave H E2E verification: Atomic Watch, Secrets metadata, Universal SSA/FieldsV1,
SMP/JSON-Patch, Multi-version CRD + OpenAPI v3 + Table, State-Machine YAML,
HTTP/1.1 (100-continue/HEAD/OPTIONS), Protobuf PATCH/406, /attach, and Anti-DoS."""

import base64
import hashlib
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
import threading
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


def api(ctx, port, tok, method, path, body=None, content_type="application/json", extra_headers=None):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
    hdrs = {"Authorization": f"Bearer {tok}"}
    if body is not None:
        if isinstance(body, (dict, list)):
            payload = json.dumps(body).encode()
        elif isinstance(body, str):
            payload = body.encode()
        else:
            payload = body
        hdrs["Content-Type"] = content_type
    else:
        payload = None
    if extra_headers:
        hdrs.update(extra_headers)
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    hdr_map = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, raw, hdr_map


def wait_ready(ctx, port, tok, deadline=20.0):
    t0 = time.time()
    while time.time() - t0 < deadline:
        try:
            st, _, _ = api(ctx, port, tok, "GET", "/readyz")
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.15)
    raise RuntimeError("k3s server did not become ready")


def pb_varint(n):
    out = bytearray()
    if n < 0:
        n &= (1 << 64) - 1
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def pb_bytes(field, data):
    return pb_varint((field << 3) | 2) + pb_varint(len(data)) + data


def pb_str(field, s):
    return pb_bytes(field, s.encode())


def pb_varint_field(field, val):
    return pb_varint((field << 3) | 0) + pb_varint(val)


def pb_k8s_envelope(api_ver, kind, raw_obj_bytes):
    type_meta = pb_str(1, api_ver) + pb_str(2, kind)
    return b"k8s\x00" + pb_bytes(1, type_meta) + pb_bytes(2, raw_obj_bytes)


def test_wave_h():
    assert BIN.exists(), f"missing binary {BIN}"
    with tempfile.TemporaryDirectory(prefix="k3s-waveH-") as td:
        dd = Path(td)
        # Pre-seed a manifest exercising state-machine YAML: block scalar containing `---`,
        # folded scalar `>-`, anchors/aliases/merge `<<`, and floats.
        manifests_dir = dd / "server" / "manifests"
        manifests_dir.mkdir(parents=True, exist_ok=True)
        (manifests_dir / "yaml-sm.yaml").write_text(
            "apiVersion: v1\n"
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: yaml-block-sep\n"
            "  namespace: default\n"
            "  labels: &base_lbl\n"
            "    env: prod\n"
            "    tier: web\n"
            "data:\n"
            "  script: |\n"
            "    line1\n"
            "    ---\n"
            "    line2\n"
            "  folded: >-\n"
            "    hello\n"
            "    folded\n"
            "    world\n"
            "---\n"
            "apiVersion: v1\n"
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: yaml-merged\n"
            "  namespace: default\n"
            "  labels: &doc2_lbl\n"
            "    env: prod\n"
            "    tier: api\n"
            "data:\n"
            "  <<: *doc2_lbl\n"
            "  note: ok\n"
        )
        https_port = free_port()
        http_port = free_port()
        dns_port = free_port()
        tok = "waveh-admin-tok"
        proc = subprocess.Popen(
            [
                str(BIN), "server",
                "--data-dir", str(dd),
                "--bind-address", "127.0.0.1",
                "--node-ip", "127.0.0.1",
                "--https-listen-port", str(https_port),
                "--port", str(http_port),
                "--dns-port", "0",
                "--ingress-port", "0",
                "--token", tok,
                "--disable-agent",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ca = dd / "tls" / "server-ca.crt"
            t0 = time.time()
            while not ca.exists() and time.time() - t0 < 15:
                time.sleep(0.1)
            assert ca.exists(), "server-ca.crt not generated"
            ctx = make_ssl_ctx(ca)
            wait_ready(ctx, https_port, tok)

            # -----------------------------------------------------------------
            # 1. State-Machine YAML verification (manifest auto-deploy + SSA YAML)
            # -----------------------------------------------------------------
            t0 = time.time()
            cm_blk = None
            while time.time() - t0 < 10:
                st, raw, _ = api(ctx, https_port, tok, "GET", "/api/v1/namespaces/default/configmaps/yaml-block-sep")
                if st == 200:
                    cm_blk = json.loads(raw)
                    break
                time.sleep(0.2)
            assert cm_blk is not None, "yaml-block-sep manifest was not applied"
            assert cm_blk["data"]["script"] == "line1\n---\nline2\n", f"block scalar split on ---: {cm_blk['data']}"
            assert cm_blk["data"]["folded"] == "hello folded world", f"folded scalar mismatch: {cm_blk['data']}"

            st, raw, _ = api(ctx, https_port, tok, "GET", "/api/v1/namespaces/default/configmaps/yaml-merged")
            assert st == 200, f"second YAML doc missing: {st} {raw}"

            # Anchors + merge + float via SSA YAML on a ConfigMap/CRD + tab & dup-key rejection
            ssa_yaml_ok = (
                "apiVersion: v1\n"
                "kind: ConfigMap\n"
                "metadata:\n"
                "  name: ssa-yaml-anc\n"
                "  labels: &l1\n"
                "    a: one\n"
                "    b: two\n"
                "data:\n"
                "  <<: *l1\n"
                "  b: override\n"
                "  desc: >-\n"
                "    alpha\n"
                "    beta\n"
            )
            st, raw, _ = api(ctx, https_port, tok, "PATCH",
                             "/api/v1/namespaces/default/configmaps/ssa-yaml-anc?fieldManager=mgr-a",
                             ssa_yaml_ok, content_type="application/apply-patch+yaml")
            assert st in (200, 201), f"SSA YAML upsert failed: {st} {raw}"
            obj_anc = json.loads(raw)
            assert obj_anc["data"]["a"] == "one" and obj_anc["data"]["b"] == "override", obj_anc["data"]
            assert obj_anc["data"]["desc"] == "alpha beta", obj_anc["data"]

            # Tab indentation rejected
            st, _, _ = api(ctx, https_port, tok, "PATCH",
                           "/api/v1/namespaces/default/configmaps/bad-tab?fieldManager=m",
                           "apiVersion: v1\nkind: ConfigMap\ndata:\n\tk: v\n",
                           content_type="application/apply-patch+yaml")
            assert st in (400, 422), f"leading tab YAML should fail, got {st}"

            # Duplicate explicit key rejected
            st, _, _ = api(ctx, https_port, tok, "PATCH",
                           "/api/v1/namespaces/default/configmaps/bad-dup?fieldManager=m",
                           "apiVersion: v1\nkind: ConfigMap\ndata:\n  k: a\n  k: b\n",
                           content_type="application/apply-patch+yaml")
            assert st in (400, 422), f"duplicate key YAML should fail, got {st}"
            print("  [OK] H-3 State-machine YAML (block ---, folded >-, anchors/aliases/<<, reject tabs/dups)")

            # -----------------------------------------------------------------
            # 2. Secrets Metadata + Immutable PUT + Zero-Plaintext Watch Events
            # -----------------------------------------------------------------
            secret_val = "super-top-secret-waveH-plaintext-never-in-watch"
            st, raw, _ = api(ctx, https_port, tok, "POST", "/api/v1/namespaces/default/secrets", {
                "apiVersion": "v1", "kind": "Secret",
                "metadata": {
                    "name": "meta-sec",
                    "labels": {"app": "certmgr"},
                    "annotations": {"cert-manager.io/issuer": "letsencrypt"},
                    "finalizers": ["example.io/keep"],
                    "ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap", "name": "yaml-block-sep", "uid": "u-1"}],
                },
                "immutable": True,
                "stringData": {"tok": secret_val},
            })
            assert st == 201, f"Secret POST failed: {st} {raw}"
            sec_obj = json.loads(raw)
            assert sec_obj["metadata"]["annotations"]["cert-manager.io/issuer"] == "letsencrypt", sec_obj
            assert sec_obj["metadata"]["finalizers"] == ["example.io/keep"], sec_obj
            assert sec_obj["metadata"]["ownerReferences"][0]["name"] == "yaml-block-sep", sec_obj
            sec_rv = int(sec_obj["metadata"]["resourceVersion"])
            assert sec_rv > 0

            # Immutable Secret PUT omitting immutable: true -> 422
            st, _, _ = api(ctx, https_port, tok, "PUT", "/api/v1/namespaces/default/secrets/meta-sec", {
                "apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "meta-sec", "resourceVersion": str(sec_rv)},
                "data": sec_obj["data"],
            })
            assert st == 422, f"immutable Secret PUT omitting immutable should be 422, got {st}"

            # Check SQLite k3s_watch_events directly: zero plaintext Secret bytes!
            conn_db = sqlite3.connect(str(dd / "state.db"))
            rows = conn_db.execute(
                "SELECT ev_type, obj_json FROM k3s_watch_events WHERE gvk_key='core/v1/secrets' AND name='meta-sec'"
            ).fetchall()
            conn_db.close()
            assert len(rows) >= 1, "Secret watch event not atomically recorded"
            for _, oj in rows:
                assert secret_val not in oj, "PLAINTEXT SECRET LEAKED INTO k3s_watch_events!"
                assert base64.b64encode(secret_val.encode()).decode() not in oj, "B64 SECRET LEAKED INTO k3s_watch_events!"
                assert "__k3s_secret_ref__" in oj, f"Expected metadata-only ref sentinel, got: {oj}"

            # Watch Secrets via API -> hydrated on read with decrypted data + annotations!
            st, raw, _ = api(ctx, https_port, tok, "GET",
                             f"/api/v1/namespaces/default/secrets?watch=true&resourceVersion={sec_rv - 1}&timeoutSeconds=1")
            assert st == 200, (st, raw)
            evs = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
            sec_evs = [e for e in evs if e.get("object", {}).get("metadata", {}).get("name") == "meta-sec"]
            assert sec_evs, f"missing hydrated Secret watch event: {evs}"
            assert base64.b64decode(sec_evs[0]["object"]["data"]["tok"]).decode() == secret_val
            assert sec_evs[0]["object"]["metadata"]["annotations"]["cert-manager.io/issuer"] == "letsencrypt"
            print("  [OK] H-1/H-2 Secrets metadata, immutable PUT 422, zero-plaintext watch storage + live hydration")

            # -----------------------------------------------------------------
            # 3. Atomic Pod Watch, Terminating ADDED, resourceVersionMatch, WatchList, Plain-HTTP Watch
            # -----------------------------------------------------------------
            st, raw, _ = api(ctx, https_port, tok, "GET", "/api/v1/namespaces/default/pods")
            assert st == 200
            base_rv = int(json.loads(raw)["metadata"]["resourceVersion"])

            # Create a Pod with a finalizer, then DELETE it (becomes Terminating)
            st, raw, _ = api(ctx, https_port, tok, "POST", "/api/v1/namespaces/default/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "term-watch-pod", "finalizers": ["example.io/hold"]},
                "spec": {"containers": [{"name": "app", "image": "busybox:1.36"}]},
            })
            assert st == 201, (st, raw)
            pod_obj = json.loads(raw)
            pod_rv = int(pod_obj["metadata"]["resourceVersion"])
            assert pod_rv > base_rv, f"Pod RV {pod_rv} not using global RV > {base_rv}"

            # Watch from base_rv -> catches ADDED event cleanly!
            st, raw, _ = api(ctx, https_port, tok, "GET",
                             f"/api/v1/namespaces/default/pods?watch=true&resourceVersion={base_rv}&timeoutSeconds=1")
            assert st == 200
            pevs = [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
            assert any(e["type"] == "ADDED" and e["object"]["metadata"]["name"] == "term-watch-pod" for e in pevs), pevs

            # Delete -> marks Terminating (deletionTimestamp set)
            st, _, _ = api(ctx, https_port, tok, "DELETE", "/api/v1/namespaces/default/pods/term-watch-pod")
            assert st == 200
            # Initial watch (resourceVersion=0) must emit Terminating Pod as ADDED (with deletionTimestamp), NOT DELETED!
            st, raw, _ = api(ctx, https_port, tok, "GET",
                             "/api/v1/namespaces/default/pods?watch=true&resourceVersion=0&timeoutSeconds=1")
            assert st == 200
            init_evs = [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
            term_ev = [e for e in init_evs if e.get("object", {}).get("metadata", {}).get("name") == "term-watch-pod"]
            assert term_ev and term_ev[0]["type"] == "ADDED" and term_ev[0]["object"]["metadata"].get("deletionTimestamp"), term_ev

            # resourceVersionMatch=Exact & NotOlderThan
            st, raw, _ = api(ctx, https_port, tok, "GET", "/api/v1/namespaces/default/configmaps")
            cur_rv = int(json.loads(raw)["metadata"]["resourceVersion"])
            st, _, _ = api(ctx, https_port, tok, "GET",
                           f"/api/v1/namespaces/default/configmaps?resourceVersion={cur_rv}&resourceVersionMatch=Exact")
            assert st == 200, f"Exact match current RV expected 200, got {st}"
            st, _, _ = api(ctx, https_port, tok, "GET",
                           f"/api/v1/namespaces/default/configmaps?resourceVersion={max(1, cur_rv - 1)}&resourceVersionMatch=Exact")
            assert st == 410, f"Exact match stale RV expected 410, got {st}"
            st, _, _ = api(ctx, https_port, tok, "GET",
                           "/api/v1/namespaces/default/configmaps?resourceVersionMatch=NotOlderThan")
            assert st == 422, f"resourceVersionMatch without resourceVersion expected 422, got {st}"
            st, _, _ = api(ctx, https_port, tok, "GET",
                           f"/api/v1/namespaces/default/configmaps?resourceVersion={cur_rv + 99999}&resourceVersionMatch=NotOlderThan")
            assert st == 504, f"NotOlderThan future RV expected 504, got {st}"

            # KEP-3157 WatchList: sendInitialEvents=true with non-zero RV must emit ADDED + BOOKMARK(initial-events-end)
            st, raw, _ = api(ctx, https_port, tok, "GET",
                             f"/api/v1/namespaces/default/configmaps?watch=true&resourceVersion={cur_rv}&sendInitialEvents=true&allowWatchBookmarks=true&timeoutSeconds=1")
            assert st == 200, (st, raw)
            wl_evs = [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
            assert any(e["type"] == "ADDED" for e in wl_evs), f"WatchList missing initial ADDED: {wl_evs}"
            assert any(
                e["type"] == "BOOKMARK" and
                e.get("object", {}).get("metadata", {}).get("annotations", {}).get("k8s.io/initial-events-end") == "true"
                for e in wl_evs
            ), f"WatchList missing initial-events-end BOOKMARK: {wl_evs}"

            # Plain-HTTP chunked streaming Watch
            p_events = []
            def plain_watcher():
                pc = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10)
                pc.request("GET", f"/api/v1/namespaces/default/configmaps?watch=true&resourceVersion={cur_rv}&timeoutSeconds=3",
                           headers={"Authorization": f"Bearer {tok}", "Accept": "application/json;stream=watch"})
                pr = pc.getresponse()
                while True:
                    line = pr.readline()
                    if not line:
                        break
                    s = line.decode().strip()
                    if s:
                        p_events.append(json.loads(s))
                        if len(p_events) >= 1:
                            break
                pc.close()
            wt = threading.Thread(target=plain_watcher, daemon=True)
            wt.start()
            time.sleep(0.25)
            st, _, _ = api(ctx, https_port, tok, "POST", "/api/v1/namespaces/default/configmaps", {
                "apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "plain-watch-hit"},
                "data": {"ok": "1"},
            })
            assert st == 201
            wt.join(timeout=4)
            assert any(e.get("object", {}).get("metadata", {}).get("name") == "plain-watch-hit" for e in p_events), p_events

            # Cluster-scoped GET /api/v1/services?labelSelector=...
            st, _, _ = api(ctx, https_port, tok, "POST", "/api/v1/namespaces/default/services", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "svc-sel-a", "labels": {"tier": "backend"}},
                "spec": {"ports": [{"port": 8080, "targetPort": 8080}]},
            })
            assert st == 201
            st, raw, _ = api(ctx, https_port, tok, "GET", "/api/v1/services?labelSelector=tier=backend")
            assert st == 200
            svcs = [s["metadata"]["name"] for s in json.loads(raw)["items"]]
            assert svcs == ["svc-sel-a"], f"cluster /api/v1/services selector failed: {svcs}"
            print("  [OK] H-1 Atomic Pod Watch, Terminating ADDED, resourceVersionMatch, WatchList, Plain-HTTP Watch, /api/v1/services selector")

            # -----------------------------------------------------------------
            # 4. Universal SSA Upsert + Nested FieldsV1 + SMP + RFC 6902 JSON Patch
            # -----------------------------------------------------------------
            # Universal SSA upsert on Secret (previously returned 404!)
            st, raw, _ = api(ctx, https_port, tok, "PATCH",
                             "/api/v1/namespaces/default/secrets/ssa-upsert-sec?fieldManager=ctrl-a",
                             "apiVersion: v1\nkind: Secret\nmetadata:\n  name: ssa-upsert-sec\nstringData:\n  k1: v1\n",
                             content_type="application/apply-patch+yaml")
            assert st in (200, 201), f"Secret SSA upsert failed: {st} {raw}"
            usec = json.loads(raw)
            mf = usec["metadata"].get("managedFields", [])
            assert mf and "f:stringData" in mf[0].get("fieldsV1", {}) and "f:k1" in mf[0]["fieldsV1"]["f:stringData"], f"expected nested FieldsV1, got: {mf}"

            # Universal SSA upsert on Deployment + nested FieldsV1
            st, raw, _ = api(ctx, https_port, tok, "PATCH",
                             "/apis/apps/v1/namespaces/default/deployments/ssa-upsert-dep?fieldManager=helm",
                             "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: ssa-upsert-dep\nspec:\n  replicas: 2\n  selector:\n    matchLabels:\n      app: ssa-dep\n  template:\n    metadata:\n      labels:\n        app: ssa-dep\n    spec:\n      containers:\n        - name: web\n          image: nginx:1.25\n",
                             content_type="application/apply-patch+yaml")
            assert st in (200, 201), f"Deployment SSA upsert failed: {st} {raw}"

            # SMP: composite (containerPort, protocol) merge key, atomic tolerations, $deleteFromPrimitiveList, $setElementOrder
            st, raw, _ = api(ctx, https_port, tok, "POST", "/api/v1/namespaces/default/configmaps", {
                "apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "smp-cm"},
                "data": {"a": "1"},
            })
            assert st == 201
            # Test SMP directly on a generic Deployment (tolerations, ports TCP+UDP, $setElementOrder)
            st, raw, _ = api(ctx, https_port, tok, "POST", "/apis/apps/v1/namespaces/default/replicasets", {
                "apiVersion": "apps/v1", "kind": "ReplicaSet",
                "metadata": {"name": "smp-rs", "finalizers": ["f1", "f2", "f3"]},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "smp"}},
                    "template": {
                        "metadata": {"labels": {"app": "smp"}},
                        "spec": {
                            "tolerations": [{"key": "old", "operator": "Exists"}],
                            "containers": [
                                {
                                    "name": "c1", "image": "busybox:1.36",
                                    "ports": [{"containerPort": 8080, "protocol": "TCP"}],
                                },
                                {"name": "c2", "image": "busybox:1.36"},
                            ],
                        },
                    },
                },
            })
            assert st == 201, (st, raw)
            st, raw, _ = api(ctx, https_port, tok, "PATCH", "/apis/apps/v1/namespaces/default/replicasets/smp-rs", {
                "metadata": {"$deleteFromPrimitiveList/finalizers": ["f2"]},
                "spec": {
                    "template": {
                        "spec": {
                            "tolerations": [{"key": "new", "operator": "Exists"}],
                            "$setElementOrder/containers": [{"name": "c2"}, {"name": "c1"}],
                            "containers": [{
                                "name": "c1",
                                "ports": [{"containerPort": 8080, "protocol": "UDP"}],
                            }],
                        }
                    }
                },
            }, content_type="application/strategic-merge-patch+json")
            assert st == 200, (st, raw)
            rs_after = json.loads(raw)
            assert rs_after["metadata"]["finalizers"] == ["f1", "f3"], rs_after["metadata"]
            tols = rs_after["spec"]["template"]["spec"]["tolerations"]
            assert len(tols) == 1 and tols[0]["key"] == "new", f"tolerations not atomic: {tols}"
            ctrs = rs_after["spec"]["template"]["spec"]["containers"]
            assert [c["name"] for c in ctrs] == ["c2", "c1"], f"$setElementOrder failed: {ctrs}"
            c1_ports = ctrs[1]["ports"]
            assert len(c1_ports) == 2 and {p["protocol"] for p in c1_ports} == {"TCP", "UDP"}, c1_ports

            # RFC 6902 JSON Patch: move, copy, structural test, reject missing parent, reject leading zero
            st, raw, _ = api(ctx, https_port, tok, "PATCH", "/api/v1/namespaces/default/configmaps/smp-cm", [
                {"op": "add", "path": "/data/src", "value": "hello"},
                {"op": "copy", "from": "/data/src", "path": "/data/copied"},
                {"op": "move", "from": "/data/src", "path": "/data/moved"},
                {"op": "test", "path": "/data", "value": {"moved": "hello", "copied": "hello", "a": "1"}},
            ], content_type="application/json-patch+json")
            assert st == 200, f"JSON Patch move/copy/test failed: {st} {raw}"
            jp_cm = json.loads(raw)
            assert "src" not in jp_cm["data"] and jp_cm["data"]["moved"] == "hello" and jp_cm["data"]["copied"] == "hello"

            # JSON Patch add on missing parent -> 422
            st, _, _ = api(ctx, https_port, tok, "PATCH", "/api/v1/namespaces/default/configmaps/smp-cm", [
                {"op": "add", "path": "/data/nonexistent/child", "value": "x"},
            ], content_type="application/json-patch+json")
            assert st in (400, 422), f"JSON Patch missing parent should fail, got {st}"

            # JSON Patch leading-zero array index -> 422
            st, _, _ = api(ctx, https_port, tok, "PATCH", "/apis/apps/v1/namespaces/default/replicasets/smp-rs", [
                {"op": "replace", "path": "/metadata/finalizers/01", "value": "bad"},
            ], content_type="application/json-patch+json")
            assert st in (400, 422), f"JSON Patch leading zero index should fail, got {st}"
            print("  [OK] H-2 Universal SSA Upsert, Nested FieldsV1, SMP directives/composite ports, RFC 6902 JSON Patch")

            # -----------------------------------------------------------------
            # 5. Multi-Version CRD, /status & /scale Gating, Custom Scale Paths, OpenAPI v3, Table, generateName
            # -----------------------------------------------------------------
            # CRD A: no subresources -> /status and /scale must return 404
            st, raw, _ = api(ctx, https_port, tok, "POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", {
                "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
                "metadata": {"name": "nosubs.waveh.io"},
                "spec": {
                    "group": "waveh.io", "scope": "Namespaced",
                    "names": {"plural": "nosubs", "kind": "NoSub"},
                    "versions": [{"name": "v1", "served": True, "storage": True, "schema": {"openAPIV3Schema": {"type": "object"}}}],
                },
            })
            assert st == 201, (st, raw)
            st, _, _ = api(ctx, https_port, tok, "POST", "/apis/waveh.io/v1/namespaces/default/nosubs", {
                "apiVersion": "waveh.io/v1", "kind": "NoSub", "metadata": {"name": "n1"},
            })
            assert st == 201
            st, _, _ = api(ctx, https_port, tok, "GET", "/apis/waveh.io/v1/namespaces/default/nosubs/n1/status")
            assert st == 404, f"disabled /status expected 404, got {st}"
            st, _, _ = api(ctx, https_port, tok, "GET", "/apis/waveh.io/v1/namespaces/default/nosubs/n1/scale")
            assert st == 404, f"disabled /scale expected 404, got {st}"

            # CRD B: Multi-version (v1 storage, v2 served) + custom scale paths + OpenAPI v3 combinators + additionalPrinterColumns
            st, raw, _ = api(ctx, https_port, tok, "POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", {
                "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
                "metadata": {"name": "gadgets.waveh.io"},
                "spec": {
                    "group": "waveh.io", "scope": "Namespaced",
                    "names": {"plural": "gadgets", "kind": "Gadget"},
                    "versions": [
                        {
                            "name": "v1", "served": True, "storage": True,
                            "subresources": {
                                "status": {},
                                "scale": {
                                    "specReplicasPath": ".spec.workers",
                                    "statusReplicasPath": ".status.readyWorkers",
                                    "labelSelectorPath": ".status.selector",
                                },
                            },
                            "additionalPrinterColumns": [
                                {"name": "Workers", "type": "integer", "jsonPath": ".spec.workers"},
                                {"name": "Tag", "type": "string", "jsonPath": ".spec.tag"},
                            ],
                            "schema": {
                                "openAPIV3Schema": {
                                    "type": "object",
                                    "properties": {
                                        "spec": {
                                            "type": "object",
                                            "properties": {
                                                "workers": {"type": "integer", "multipleOf": 2},
                                                "tag": {"type": "string", "pattern": "^release-[0-9]{4}-[a-z]{3,}$"},
                                                "port": {"x-kubernetes-int-or-string": True},
                                                "items": {"type": "array", "minItems": 1, "maxItems": 3, "uniqueItems": True},
                                                "choice": {
                                                    "oneOf": [
                                                        {"type": "integer", "minimum": 10},
                                                        {"type": "integer", "maximum": 5},
                                                    ],
                                                },
                                                "forbidden": {"not": {"enum": ["banned"]}},
                                            },
                                        },
                                        "status": {"type": "object", "x-kubernetes-preserve-unknown-fields": True},
                                    },
                                }
                            },
                        },
                        {
                            "name": "v2", "served": True, "storage": False,
                            "subresources": {
                                "status": {},
                                "scale": {
                                    "specReplicasPath": ".spec.workers",
                                    "statusReplicasPath": ".status.readyWorkers",
                                    "labelSelectorPath": ".status.selector",
                                },
                            },
                            "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}},
                        },
                    ],
                },
            })
            assert st == 201, (st, raw)

            # OpenAPI v3 rejections
            for label, bad_spec in [
                ("multipleOf", {"workers": 3}),
                ("pattern >15 chars", {"tag": "bad-tag"}),
                ("int-or-string bool", {"port": True}),
                ("minItems", {"items": []}),
                ("uniqueItems", {"items": ["a", "a"]}),
                ("oneOf 0 matches", {"choice": 7}),
                ("not banned", {"forbidden": "banned"}),
            ]:
                st, b, _ = api(ctx, https_port, tok, "POST", "/apis/waveh.io/v1/namespaces/default/gadgets", {
                    "apiVersion": "waveh.io/v1", "kind": "Gadget",
                    "metadata": {"name": "bad-g"}, "spec": bad_spec,
                })
                assert st in (400, 422), f"OpenAPI v3 ({label}) expected 400/422, got {st} {b}"

            # Multi-version single-row storage: create via v2, read via v1, duplicate via v1 -> 409
            st, raw, _ = api(ctx, https_port, tok, "POST", "/apis/waveh.io/v2/namespaces/default/gadgets", {
                "apiVersion": "waveh.io/v2", "kind": "Gadget",
                "metadata": {"name": "mv-1"},
                "spec": {"workers": 4, "tag": "release-2026-alpha", "port": "8080", "items": ["x", "y"], "choice": 12, "forbidden": "ok"},
            })
            assert st == 201, (st, raw)
            assert json.loads(raw)["apiVersion"] == "waveh.io/v2"
            st, raw, _ = api(ctx, https_port, tok, "GET", "/apis/waveh.io/v1/namespaces/default/gadgets/mv-1")
            assert st == 200 and json.loads(raw)["spec"]["workers"] == 4
            # RFC 6901 empty key "" via JSON Patch on CR spec
            st, raw, _ = api(ctx, https_port, tok, "PATCH", "/apis/waveh.io/v2/namespaces/default/gadgets/mv-1", [
                {"op": "add", "path": "/spec/", "value": "empty-key-ok"},
            ], content_type="application/json-patch+json")
            assert st == 200 and json.loads(raw)["spec"][""] == "empty-key-ok", (st, raw)
            st, _, _ = api(ctx, https_port, tok, "POST", "/apis/waveh.io/v1/namespaces/default/gadgets", {
                "apiVersion": "waveh.io/v1", "kind": "Gadget",
                "metadata": {"name": "mv-1"}, "spec": {"workers": 2},
            })
            assert st == 409, f"multi-version duplicate CR expected 409, got {st}"

            # PATCH /status merges rather than clobbering, and custom /scale paths + selector
            st, raw, _ = api(ctx, https_port, tok, "PUT", "/apis/waveh.io/v1/namespaces/default/gadgets/mv-1/status", {
                "status": {"readyWorkers": 4, "selector": "app=mv-1", "keep": "yes"},
            })
            assert st == 200, (st, raw)
            st, raw, _ = api(ctx, https_port, tok, "PATCH", "/apis/waveh.io/v1/namespaces/default/gadgets/mv-1/status", {
                "status": {"phase": "Active"},
            })
            assert st == 200, (st, raw)
            st_obj = json.loads(raw)["status"]
            assert st_obj["keep"] == "yes" and st_obj["phase"] == "Active", f"PATCH /status clobbered fields: {st_obj}"

            st, raw, _ = api(ctx, https_port, tok, "PATCH", "/apis/waveh.io/v1/namespaces/default/gadgets/mv-1/scale", {
                "spec": {"replicas": 6},
            })
            assert st == 200, (st, raw)
            sc_obj = json.loads(raw)
            assert sc_obj["spec"]["replicas"] == 6 and sc_obj["status"]["replicas"] == 4 and sc_obj["status"]["selector"] == "app=mv-1", sc_obj

            # Table response with additionalPrinterColumns + generateName on CR POST
            st, raw, _ = api(ctx, https_port, tok, "POST", "/apis/waveh.io/v1/namespaces/default/gadgets", {
                "apiVersion": "waveh.io/v1", "kind": "Gadget",
                "metadata": {"generateName": "gen-g-"},
                "spec": {"workers": 2, "tag": "release-2026-beta"},
            })
            assert st == 201 and json.loads(raw)["metadata"]["name"].startswith("gen-g-"), (st, raw)

            st, raw, _ = api(ctx, https_port, tok, "GET", "/apis/waveh.io/v1/namespaces/default/gadgets",
                             extra_headers={"Accept": "application/json;as=Table;v=v1;g=meta.k8s.io"})
            assert st == 200, (st, raw)
            tbl = json.loads(raw)
            assert tbl["kind"] == "Table", tbl
            col_names = [c["name"] for c in tbl["columnDefinitions"]]
            assert "Workers" in col_names and "Tag" in col_names, col_names
            mv_row = [r for r in tbl["rows"] if r["cells"][0] == "mv-1"][0]
            assert mv_row["cells"][1] == 6 and mv_row["cells"][2] == "release-2026-alpha", mv_row["cells"]
            print("  [OK] H-3 Multi-version CRD storage, /status+/scale gating & custom paths, OpenAPI v3, Table, generateName")

            # -----------------------------------------------------------------
            # 6. HTTP/1.1 (Expect: 100-continue, HEAD, OPTIONS, HTTP/1.0), Protobuf PATCH/406, /attach, Anti-DoS
            # -----------------------------------------------------------------
            # HEAD suppresses body while preserving Content-Length
            st, raw, hdrs = api(ctx, https_port, tok, "HEAD", "/api/v1/namespaces/default/configmaps/yaml-block-sep")
            assert st == 200 and len(raw) == 0 and int(hdrs.get("content-length", "0")) > 20, (st, len(raw), hdrs)

            # OPTIONS
            st, _, hdrs = api(ctx, https_port, tok, "OPTIONS", "/api/v1/namespaces/default/configmaps")
            assert st == 200 and "GET" in hdrs.get("allow", ""), (st, hdrs)

            # Accept: application/vnd.kubernetes.protobuf only -> 406
            st, _, _ = api(ctx, https_port, tok, "GET", "/api/v1/namespaces/default/configmaps",
                           extra_headers={"Accept": "application/vnd.kubernetes.protobuf"})
            assert st == 406, f"Accept protobuf-only expected 406, got {st}"

            # Protobuf POST with duplicate scalar tag (last-wins) + Protobuf PATCH
            # ConfigMap: field 1 = ObjectMeta (field 1=name, field 3=namespace), field 2 = map data (1=key, 2=val)
            om_pb = pb_str(1, "pb-dup-first") + pb_str(1, "pb-dup-cm") + pb_str(3, "default")
            map_entry = pb_str(1, "k") + pb_str(2, "v1")
            cm_pb = pb_k8s_envelope("v1", "ConfigMap", pb_bytes(1, om_pb) + pb_bytes(2, map_entry))
            st, raw, _ = api(ctx, https_port, tok, "POST", "/api/v1/namespaces/default/configmaps",
                             cm_pb, content_type="application/vnd.kubernetes.protobuf")
            assert st == 201 and json.loads(raw)["metadata"]["name"] == "pb-dup-cm", (st, raw)
            # Protobuf PATCH
            map_entry2 = pb_str(1, "k") + pb_str(2, "v2")
            cm_patch_pb = pb_k8s_envelope("v1", "ConfigMap", pb_bytes(2, map_entry2))
            st, raw, _ = api(ctx, https_port, tok, "PATCH", "/api/v1/namespaces/default/configmaps/pb-dup-cm",
                             cm_patch_pb, content_type="application/merge-patch+json")
            assert st == 200 and json.loads(raw)["data"]["k"] == "v2", (st, raw)

            # Expect: 100-continue over raw TLS socket
            with socket.create_connection(("127.0.0.1", https_port), timeout=10) as raw_s:
                with ctx.wrap_socket(raw_s, server_hostname="localhost") as ts:
                    body_100 = json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm-100c"}, "data": {"a": "b"}}).encode()
                    req_hdr = (
                        f"POST /api/v1/namespaces/default/configmaps HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{https_port}\r\n"
                        f"Authorization: Bearer {tok}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Expect: 100-continue\r\n"
                        f"Content-Length: {len(body_100)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode()
                    ts.sendall(req_hdr)
                    interim = ts.recv(1024)
                    assert b"100 Continue" in interim, f"missing 100 Continue interim response: {interim!r}"
                    ts.sendall(body_100)
                    final = b""
                    while True:
                        chunk = ts.recv(4096)
                        if not chunk:
                            break
                        final += chunk
                    assert b"201 Created" in final, f"100-continue final response failed: {final[:200]!r}"

            # Pre-auth body > 1.5 MiB -> 413 Payload Too Large
            with socket.create_connection(("127.0.0.1", http_port), timeout=10) as s413:
                hdr_413 = (
                    f"POST /api/v1/namespaces/default/configmaps HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{http_port}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: 2000000\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode()
                s413.sendall(hdr_413)
                r413 = s413.recv(4096)
                assert b"413 Payload Too Large" in r413, f"expected 413 for >1.5MiB pre-auth body, got {r413!r}"

            # Deep JSON (> 64 levels) -> 400 Bad Request
            deep_json = ('{"a":' * 70) + "1" + ("}" * 70)
            st, _, _ = api(ctx, https_port, tok, "POST", "/api/v1/namespaces/default/configmaps", deep_json)
            assert st == 400, f"deep JSON (>64 levels) expected 400, got {st}"

            # /attach WebSocket upgrade route wired (returns 422 "container not running in krun" instead of 404 route missing!)
            ws_key = base64.b64encode(os.urandom(16)).decode()
            st, raw, _ = api(ctx, https_port, tok, "GET",
                             "/api/v1/namespaces/default/pods/term-watch-pod/attach?stdout=true",
                             extra_headers={"Upgrade": "websocket", "Connection": "Upgrade",
                                            "Sec-WebSocket-Key": ws_key, "Sec-WebSocket-Version": "13"})
            assert st == 422 and b"container not running" in raw, f"/attach route should reach pod check, got {st} {raw}"
            print("  [OK] H-4 HTTP/1.1 (100-continue/HEAD/OPTIONS), Protobuf PATCH/last-wins/406, /attach, Anti-DoS (413 + JSON depth)")

            print("PASS: Wave H API Semantics, Watch, SSA/SMP/JSON-Patch, Multi-Version CRD, YAML & Anti-DoS")
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    test_wave_h()
