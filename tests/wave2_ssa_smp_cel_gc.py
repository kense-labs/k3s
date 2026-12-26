#!/usr/bin/env python3
"""Wave 2 Enterprise GA E2E tests:
1. Real Server-Side Apply (managedFields ownership, 409 Conflict, force=true transfer, YAML + JSON)
2. Strategic Merge Patch (keyed list merge by name + $patch: delete)
3. Complete Bounded Fail-Closed CEL (oldObject, has, size, in, matches, all, exists, ternary, fail-closed)
4. Generic Cross-GVK Garbage Collector (ownerReferences cascade + finalizer preservation)
"""
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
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


def make_ssl_ctx(ca_path: pathlib.Path) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(ca_path))
    ctx.check_hostname = False
    return ctx


def api_req(url: str, token: str, ctx: ssl.SSLContext, method: str = "GET",
            body=None, content_type: str = "application/json", timeout: float = 10.0):
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode()
        elif isinstance(body, str):
            data = body.encode()
        else:
            data = body
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, json.loads(raw) if raw.startswith(("{", "[")) else raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def start_k3s(td: pathlib.Path, port: int, token: str):
    data_dir = td / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    log_path = td / "k3s.log"
    env = os.environ.copy()
    env["KRUN_BIN"] = str(KRUN_BIN)
    env["KRUN_KNIX_BIN"] = str(KNIX_BIN)
    cmd = [
        str(K3S_BIN), "server",
        f"--data-dir={data_dir}",
        f"--https-listen-port={port}",
        f"--token={token}",
        "--node-name=wave2-node",
        "--disable=traefik",
    ]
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
                ctx = make_ssl_ctx(ca_path)
                st, _ = api_req(f"https://127.0.0.1:{port}/healthz", token, ctx, timeout=2.0)
                if st == 200:
                    return proc, log_f, ctx
            except Exception:
                pass
        time.sleep(0.25)
    proc.terminate()
    log_f.close()
    raise RuntimeError(f"k3s did not become ready:\n{log_path.read_text(errors='replace')}")


def test_ssa_conflicts_and_force(base: str, token: str, ctx: ssl.SSLContext):
    print("[wave2] 1. Testing Server-Side Apply (managedFields + 409 Conflict + force=true)...")
    cm_url = f"{base}/api/v1/namespaces/default/configmaps"
    st, cm = api_req(cm_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "ssa-cm", "namespace": "default"},
        "data": {"init": "v0"},
    })
    assert st == 201, f"create cm failed: {st} {cm}"

    # Manager A applies data.k1 via YAML SSA
    st, r1 = api_req(
        f"{cm_url}/ssa-cm?fieldManager=mgr-a", token, ctx, "PATCH",
        "data:\n  k1: from-a\n", content_type="application/apply-patch+yaml"
    )
    assert st == 200, f"mgr-a SSA failed: {st} {r1}"
    assert r1["data"]["k1"] == "from-a" and r1["data"]["init"] == "v0", f"unexpected data: {r1}"
    mfs = r1["metadata"].get("managedFields", [])
    assert any(m.get("manager") == "mgr-a" and ("f:data.k1" in m.get("fieldsV1", {}) or "f:k1" in m.get("fieldsV1", {}).get("f:data", {})) for m in mfs), f"missing mgr-a managedFields: {mfs}"

    # Manager B applies disjoint data.k2 via JSON SSA -> succeeds cleanly
    st, r2 = api_req(
        f"{cm_url}/ssa-cm?fieldManager=mgr-b", token, ctx, "PATCH",
        {"data": {"k2": "from-b"}}, content_type="application/apply-patch+json"
    )
    assert st == 200, f"mgr-b disjoint SSA failed: {st} {r2}"
    assert r2["data"]["k1"] == "from-a" and r2["data"]["k2"] == "from-b"

    # Manager B applies SAME value for k1 without force -> no conflict (value_changed=false)
    st, r_same = api_req(
        f"{cm_url}/ssa-cm?fieldManager=mgr-b", token, ctx, "PATCH",
        {"data": {"k1": "from-a"}}, content_type="application/apply-patch+json"
    )
    assert st == 200, f"same-value SSA should succeed: {st} {r_same}"

    # Manager B attempts to overwrite mgr-a's k1 WITHOUT force=true -> 409 Conflict!
    st, r_conf = api_req(
        f"{cm_url}/ssa-cm?fieldManager=mgr-b", token, ctx, "PATCH",
        {"data": {"k1": "hijack"}}, content_type="application/apply-patch+json"
    )
    assert st == 409, f"expected 409 Conflict on SSA ownership collision, got {st} {r_conf}"
    assert "mgr-a" in json.dumps(r_conf), f"conflict message should name owner mgr-a: {r_conf}"

    # Verify k1 was NOT modified
    st, chk = api_req(f"{cm_url}/ssa-cm", token, ctx)
    assert st == 200 and chk["data"]["k1"] == "from-a", f"k1 mutated on conflict: {chk}"

    # Manager B applies k1 WITH force=true -> 200 OK & ownership transfers to mgr-b!
    st, r_force = api_req(
        f"{cm_url}/ssa-cm?fieldManager=mgr-b&force=true", token, ctx, "PATCH",
        {"data": {"k1": "forced-b"}}, content_type="application/apply-patch+json"
    )
    assert st == 200, f"force=true SSA failed: {st} {r_force}"
    assert r_force["data"]["k1"] == "forced-b"

    # Now mgr-a modifying k1 without force must get 409 Conflict against mgr-b!
    st, r_conf2 = api_req(
        f"{cm_url}/ssa-cm?fieldManager=mgr-a", token, ctx, "PATCH",
        {"data": {"k1": "back-to-a"}}, content_type="application/apply-patch+json"
    )
    assert st == 409, f"expected 409 after ownership transfer to mgr-b, got {st} {r_conf2}"
    assert "mgr-b" in json.dumps(r_conf2), f"expected owner mgr-b in conflict: {r_conf2}"
    print("[wave2]   SSA PASS (managedFields + 409 Conflict + force=true transfer)")


def test_strategic_merge_patch(base: str, token: str, ctx: ssl.SSLContext):
    print("[wave2] 2. Testing Strategic Merge Patch (keyed array merge + $patch: delete)...")
    rs_url = f"{base}/apis/apps/v1/namespaces/default/replicasets"
    st, rs = api_req(rs_url, token, ctx, "POST", {
        "apiVersion": "apps/v1", "kind": "ReplicaSet",
        "metadata": {"name": "smp-rs", "namespace": "default"},
        "spec": {
            "replicas": 0,
            "selector": {"matchLabels": {"app": "smp"}},
            "template": {
                "metadata": {"labels": {"app": "smp"}},
                "spec": {
                    "containers": [
                        {
                            "name": "app", "image": "nginx:1",
                            "env": [
                                {"name": "A", "value": "1"},
                                {"name": "B", "value": "2"},
                            ],
                        },
                        {"name": "sidecar", "image": "busybox:1"},
                    ]
                },
            },
        },
    })
    assert st == 201, f"create rs failed: {st} {rs}"

    # SMP updates container 'app' by name, preserves 'sidecar', merges env by name, deletes env 'B'
    st, patched = api_req(
        f"{rs_url}/smp-rs", token, ctx, "PATCH",
        {
            "spec": {
                "template": {
                    "spec": {
                        "containers": [
                            {
                                "name": "app",
                                "image": "nginx:2",
                                "env": [
                                    {"name": "C", "value": "3"},
                                    {"name": "B", "$patch": "delete"},
                                ],
                            }
                        ]
                    }
                }
            }
        },
        content_type="application/strategic-merge-patch+json",
    )
    assert st == 200, f"SMP patch failed: {st} {patched}"
    ctrs = patched["spec"]["template"]["spec"]["containers"]
    assert [c["name"] for c in ctrs] == ["app", "sidecar"], f"expected both containers preserved, got {ctrs}"
    assert ctrs[0]["image"] == "nginx:2"
    envs = {e["name"]: e["value"] for e in ctrs[0]["env"]}
    assert envs == {"A": "1", "C": "3"}, f"expected env A=1,C=3 (B deleted), got {envs}"

    # SMP deletes 'sidecar' container via $patch: delete
    st, patched2 = api_req(
        f"{rs_url}/smp-rs", token, ctx, "PATCH",
        {"spec": {"template": {"spec": {"containers": [{"name": "sidecar", "$patch": "delete"}]}}}},
        content_type="application/strategic-merge-patch+json",
    )
    assert st == 200, f"SMP delete item failed: {st} {patched2}"
    ctrs2 = patched2["spec"]["template"]["spec"]["containers"]
    assert [c["name"] for c in ctrs2] == ["app"], f"expected sidecar deleted, got {ctrs2}"
    print("[wave2]   SMP PASS (keyed list merge + $patch: delete)")


def test_complete_cel_admission(base: str, token: str, ctx: ssl.SSLContext):
    print("[wave2] 3. Testing Complete Bounded Fail-Closed CEL in ValidatingAdmissionPolicy...")
    pol_url = f"{base}/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies"
    bnd_url = f"{base}/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings"

    # Policy 1: ConfigMap rules testing has(), in, matches(), ternary ?:, and oldObject immutability
    st, r = api_req(pol_url, token, ctx, "POST", {
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": "cel-cm-policy"},
        "spec": {
            "matchConstraints": {
                "resourceRules": [{"operations": ["CREATE", "UPDATE"], "resources": ["configmaps"]}]
            },
            "validations": [
                {"expression": "has(object.metadata.labels) && 'env' in object.metadata.labels && object.metadata.labels['env'] in ['prod', 'staging']"},
                {"expression": "object.metadata.name.matches('^[a-z][a-z0-9-]*$')"},
                {"expression": "(object.metadata.labels['env'] == 'prod') ? has(object.metadata.annotations['owner']) : true"},
                {"expression": "request.operation != 'UPDATE' || !has(oldObject.data.locked) || object.data.locked == oldObject.data.locked"},
            ],
        },
    })
    assert st == 201, f"create VAP cm policy failed: {st} {r}"
    st, r = api_req(bnd_url, token, ctx, "POST", {
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": "cel-cm-binding"},
        "spec": {"policyName": "cel-cm-policy", "validationActions": ["Deny"]},
    })
    assert st == 201, f"create VAP cm binding failed: {st} {r}"

    cm_url = f"{base}/api/v1/namespaces/default/configmaps"
    # Missing env label -> denied (has + in)
    st, r = api_req(cm_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "bad-no-env", "namespace": "default", "labels": {"tier": "web"}},
        "data": {"a": "1"},
    })
    assert st == 422, f"expected 422 for missing env label: {st} {r}"

    # Invalid env value ('dev' not in ['prod', 'staging']) -> denied
    st, r = api_req(cm_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "bad-env-val", "namespace": "default", "labels": {"env": "dev"}},
        "data": {"a": "1"},
    })
    assert st == 422, f"expected 422 for env=dev: {st} {r}"

    # Ternary: env=prod without annotations.owner -> denied
    st, r = api_req(cm_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "bad-prod-owner", "namespace": "default", "labels": {"env": "prod"}},
        "data": {"locked": "immutable-v1"},
    })
    assert st == 422, f"expected 422 for prod without owner annotation: {st} {r}"

    # Valid env=prod with owner annotation -> allowed (201)
    st, r = api_req(cm_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {
            "name": "good-prod-cm", "namespace": "default",
            "labels": {"env": "prod"},
            "annotations": {"owner": "platform"},
        },
        "data": {"locked": "immutable-v1", "mutable": "v1"},
    })
    assert st == 201, f"expected 201 for valid prod cm: {st} {r}"

    # UPDATE changing 'mutable' while preserving 'locked' -> allowed (oldObject check passes)
    st, r = api_req(f"{cm_url}/good-prod-cm", token, ctx, "PATCH", {
        "metadata": {"labels": {"env": "prod"}, "annotations": {"owner": "platform"}},
        "data": {"locked": "immutable-v1", "mutable": "v2"},
    }, content_type="application/merge-patch+json")
    assert st == 200, f"expected 200 updating mutable field: {st} {r}"

    # UPDATE changing 'locked' -> denied by oldObject.data.locked comparison!
    st, r = api_req(f"{cm_url}/good-prod-cm", token, ctx, "PATCH", {
        "metadata": {"labels": {"env": "prod"}, "annotations": {"owner": "platform"}},
        "data": {"locked": "tampered"},
    }, content_type="application/merge-patch+json")
    assert st == 422, f"expected 422 when mutating locked field (oldObject check): {st} {r}"

    # Policy 2: Pod rules testing size() on arrays, .all(), .exists()
    st, r = api_req(pol_url, token, ctx, "POST", {
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": "cel-pod-policy"},
        "spec": {
            "matchConstraints": {
                "resourceRules": [{"operations": ["CREATE"], "resources": ["pods"]}]
            },
            "validations": [
                {"expression": "size(object.spec.containers) >= 1 && object.spec.containers.all(c, !c.image.endsWith(':latest')) && object.spec.containers.exists(c, c.name == 'app')"},
            ],
        },
    })
    assert st == 201, f"create VAP pod policy failed: {st} {r}"
    st, r = api_req(bnd_url, token, ctx, "POST", {
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": "cel-pod-binding"},
        "spec": {"policyName": "cel-pod-policy", "validationActions": ["Deny"]},
    })
    assert st == 201, f"create VAP pod binding failed: {st} {r}"

    pod_url = f"{base}/api/v1/namespaces/default/pods"
    # Pod with :latest image -> denied by .all()
    st, r = api_req(pod_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "bad-latest-pod", "namespace": "default"},
        "spec": {"containers": [{"name": "app", "image": "nginx:latest"}]},
    })
    assert st == 422, f"expected 422 for :latest image: {st} {r}"

    # Pod without 'app' container -> denied by .exists()
    st, r = api_req(pod_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "bad-name-pod", "namespace": "default"},
        "spec": {"containers": [{"name": "worker", "image": "nginx:1.27"}]},
    })
    assert st == 422, f"expected 422 for missing app container: {st} {r}"

    # Valid pod -> allowed
    st, r = api_req(pod_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "good-cel-pod", "namespace": "default"},
        "spec": {"containers": [{"name": "app", "image": "nginx:1.27"}, {"name": "sidecar", "image": "busybox:1.36"}]},
    })
    assert st == 201, f"expected 201 for valid pod: {st} {r}"

    # Fail-closed check: unknown CEL function denies request
    st, _ = api_req(pol_url, token, ctx, "POST", {
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": "cel-failclosed"},
        "spec": {
            "matchConstraints": {"resourceRules": [{"operations": ["CREATE"], "resources": ["pods"]}]},
            "validations": [{"expression": "unsupportedCustomMacro(object)"}],
        },
    })
    assert st == 201
    st, _ = api_req(bnd_url, token, ctx, "POST", {
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": "cel-failclosed-bind"},
        "spec": {"policyName": "cel-failclosed", "validationActions": ["Deny"]},
    })
    assert st == 201
    st, r = api_req(pod_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "failclosed-pod", "namespace": "default"},
        "spec": {"containers": [{"name": "app", "image": "nginx:1.27"}]},
    })
    assert st == 422, f"expected fail-closed 422 for unknown CEL func: {st} {r}"

    # Clean up policies so GC test can create ConfigMaps freely
    for p in ["cel-cm-binding", "cel-pod-binding", "cel-failclosed-bind"]:
        api_req(f"{bnd_url}/{p}", token, ctx, "DELETE")
    for p in ["cel-cm-policy", "cel-pod-policy", "cel-failclosed"]:
        api_req(f"{pol_url}/{p}", token, ctx, "DELETE")
    print("[wave2]   CEL PASS (oldObject, has, size, in, matches, all, exists, ternary, fail-closed)")


def test_generic_gc_cascade(base: str, token: str, ctx: ssl.SSLContext):
    print("[wave2] 4. Testing Generic Cross-GVK Garbage Collector (ownerReferences + finalizers)...")
    cm_url = f"{base}/api/v1/namespaces/default/configmaps"
    es_url = f"{base}/apis/discovery.k8s.io/v1/namespaces/default/endpointslices"

    st, parent = api_req(cm_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "gc-parent", "namespace": "default"},
        "data": {"role": "owner"},
    })
    assert st == 201, f"create parent failed: {st} {parent}"
    owner_uid = parent["metadata"]["uid"]

    oref = [{"apiVersion": "v1", "kind": "ConfigMap", "name": "gc-parent", "uid": owner_uid}]
    st, c1 = api_req(es_url, token, ctx, "POST", {
        "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
        "addressType": "IPv4",
        "metadata": {"name": "gc-child-plain", "namespace": "default", "ownerReferences": oref},
        "endpoints": [], "ports": [],
    })
    assert st == 201, f"create child plain failed: {st} {c1}"
    st, c2 = api_req(es_url, token, ctx, "POST", {
        "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
        "addressType": "IPv4",
        "metadata": {
            "name": "gc-child-fin", "namespace": "default",
            "ownerReferences": oref,
            "finalizers": ["example.com/hold"],
        },
        "endpoints": [], "ports": [],
    })
    assert st == 201, f"create child fin failed: {st} {c2}"

    # Delete parent ConfigMap
    st, _ = api_req(f"{cm_url}/gc-parent", token, ctx, "DELETE")
    assert st == 200

    # Wait for controller GC loop to reap plain child and mark finalizer child with deletionTimestamp
    deadline = time.time() + 12.0
    plain_gone = False
    fin_marked = False
    while time.time() < deadline:
        st1, _ = api_req(f"{es_url}/gc-child-plain", token, ctx)
        st2, d2 = api_req(f"{es_url}/gc-child-fin", token, ctx)
        if st1 == 404:
            plain_gone = True
        if st2 == 200 and d2.get("metadata", {}).get("deletionTimestamp"):
            fin_marked = True
        if plain_gone and fin_marked:
            break
        time.sleep(0.3)
    assert plain_gone, "gc-child-plain was not garbage-collected after parent deletion"
    assert fin_marked, "gc-child-fin did not receive deletionTimestamp while holding finalizer"

    # Remove finalizer -> child disappears immediately
    st, _ = api_req(f"{es_url}/gc-child-fin", token, ctx, "PATCH",
                    {"metadata": {"finalizers": []}}, content_type="application/merge-patch+json")
    assert st == 200
    st, _ = api_req(f"{es_url}/gc-child-fin", token, ctx)
    assert st == 404, f"gc-child-fin should be deleted once finalizer cleared, got {st}"
    print("[wave2]   Generic GC PASS (orphan cascade + finalizer preservation)")


def main():
    with tempfile.TemporaryDirectory(prefix="k3s-wave2-") as td_s:
        td = pathlib.Path(td_s)
        port = free_port()
        token = "wave2-secret-token"
        proc, log_f, ctx = start_k3s(td, port, token)
        base = f"https://127.0.0.1:{port}"
        try:
            test_ssa_conflicts_and_force(base, token, ctx)
            test_strategic_merge_patch(base, token, ctx)
            test_complete_cel_admission(base, token, ctx)
            test_generic_gc_cascade(base, token, ctx)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
            log_f.close()
    print("=== WAVE 2 ALL E2E TESTS PASSED ===")


if __name__ == "__main__":
    main()
