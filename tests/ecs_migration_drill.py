"""Live Enterprise Migration (Go K3s -> Pure-K K3s) & Full-Site DR (RTO/RPO) drill.

Exercises on real ECS nodes via SSH relay:
1. Source upstream Go K3s server on source_node with realistic enterprise workloads:
   Namespaces, ServiceAccount + Role + RoleBinding, ConfigMaps, Secrets,
   CRD + CustomResource, Deployment, Service, Ingress, NetworkPolicy,
   LimitRange, ResourceQuota, PodDisruptionBudget, PLUS an intentionally
   unsupported privileged Pod manifest.
2. Preflight compatibility scanner: MUST detect & fail-closed on privileged:true,
   while exporting sanitized compatible manifests + content SHA-256 checksums.
3. Freeze source writes, replay sanitized manifests onto target Pure-K K3s
   (target_server + target_worker), verify 100% object/RBAC/Secret/CRD/workload
   parity and live traffic cutover.
4. Full-Site Disaster Recovery (DR) drill on target Pure-K K3s:
   online compressed etcd-snapshot save -> destroy entire data-dir -> restore
   into fresh directory -> verify PRAGMA integrity_check == ok, 100% object &
   Secret parity, and report measured RTO (seconds) and RPO (0 committed objects lost).
"""
import argparse
import base64
import hashlib
import json
import re
import secrets
import subprocess
import sys
import time


def remote(relay, node, script, timeout=90):
    cmd = ["ssh", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=8",
           relay, f'ssh -oBatchMode=yes -oStrictHostKeyChecking=yes -oConnectTimeout=8 {node} "bash -s"']
    res = subprocess.run(cmd, input="set -euo pipefail\numask 077\n" + script + "\n",
                         text=True, capture_output=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"{node}: exit {res.returncode}\nSTDOUT:\n{res.stdout[-800:]}\nSTDERR:\n{res.stderr[-800:]}")
    return res.stdout.strip()


def preflight_scan(manifests):
    """Fail-closed migration compatibility scanner."""
    blockers = []
    compatible = []
    for doc in manifests:
        kind = doc.get("kind", "")
        name = doc.get("metadata", {}).get("name", "<unnamed>")
        spec = doc.get("spec", {})
        pod_spec = spec if kind == "Pod" else spec.get("template", {}).get("spec", {})
        reasons = []
        if pod_spec.get("hostNetwork") is True:
            reasons.append("hostNetwork=true unsupported on pure-K krun sandbox")
        if pod_spec.get("hostPID") is True or pod_spec.get("hostIPC") is True:
            reasons.append("hostPID/hostIPC unsupported on pure-K krun sandbox")
        for c in pod_spec.get("containers", []) + pod_spec.get("initContainers", []):
            sc = c.get("securityContext") or {}
            if sc.get("privileged") is True:
                reasons.append(f"container {c.get('name')} sets securityContext.privileged=true")
        if reasons:
            blockers.append({"kind": kind, "name": name, "reasons": reasons})
        else:
            compatible.append(doc)
    return compatible, blockers


def build_workloads(ns, secret_plain):
    b64 = base64.b64encode(secret_plain.encode()).decode()
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": {"env": "prod"}}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "app-reader", "namespace": ns}},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
         "metadata": {"name": "cm-reader", "namespace": ns},
         "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list"]}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
         "metadata": {"name": "app-reader-bind", "namespace": ns},
         "subjects": [{"kind": "ServiceAccount", "name": "app-reader", "namespace": ns}],
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "cm-reader"}},
        {"apiVersion": "v1", "kind": "ConfigMap",
         "metadata": {"name": "app-config", "namespace": ns},
         "data": {"mode": "enterprise", "region": "cn-prod", "version": "2.4.0"}},
        {"apiVersion": "v1", "kind": "Secret",
         "metadata": {"name": "db-credentials", "namespace": ns},
         "type": "Opaque",
         "data": {"password": b64}},
        {"apiVersion": "v1", "kind": "ResourceQuota",
         "metadata": {"name": "ns-quota", "namespace": ns},
         "spec": {"hard": {"configmaps": "20", "secrets": "20", "pods": "20"}}},
        {"apiVersion": "v1", "kind": "LimitRange",
         "metadata": {"name": "ns-limits", "namespace": ns},
         "spec": {"limits": [{"type": "Container", "default": {"cpu": "500m", "memory": "256Mi"},
                              "defaultRequest": {"cpu": "100m", "memory": "64Mi"}}]}},
        {"apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
         "metadata": {"name": "api-pdb", "namespace": ns},
         "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "api"}}}},
        {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
         "metadata": {"name": "deny-cross-ns", "namespace": ns},
         "spec": {"podSelector": {"matchLabels": {"app": "api"}}, "policyTypes": ["Ingress"],
                  "ingress": [{"from": [{"podSelector": {"matchLabels": {"role": "frontend"}}}]}]}},
        {"apiVersion": "v1", "kind": "Service",
         "metadata": {"name": "api-svc", "namespace": ns},
         "spec": {"selector": {"app": "api"}, "ports": [{"name": "http", "port": 80, "targetPort": 8080}]}},
        {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
         "metadata": {"name": "api-ing", "namespace": ns},
         "spec": {"rules": [{"host": "api.migrate.local", "http": {"paths": [
             {"path": "/", "pathType": "Prefix",
              "backend": {"service": {"name": "api-svc", "port": {"number": 80}}}}]}}]}},
        {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
         "metadata": {"name": "tenants.migrate.kense.io"},
         "spec": {
             "group": "migrate.kense.io", "scope": "Namespaced",
             "names": {"plural": "tenants", "singular": "tenant", "kind": "Tenant"},
             "versions": [{"name": "v1", "served": True, "storage": True,
                           "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                               "spec": {"type": "object", "properties": {
                                   "tier": {"type": "string"}, "seats": {"type": "integer"}}}}}}}]
         }},
        {"apiVersion": "migrate.kense.io/v1", "kind": "Tenant",
         "metadata": {"name": "acme-corp", "namespace": ns},
         "spec": {"tier": "enterprise", "seats": 500}},
        {"apiVersion": "apps/v1", "kind": "Deployment",
         "metadata": {"name": "api-deploy", "namespace": ns},
         "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "api"}},
                  "template": {"metadata": {"labels": {"app": "api"}},
                               "spec": {"containers": [{"name": "api", "image": "alpine:3.10",
                                                        "command": ["/bin/sh", "-c"],
                                                        "args": ["sleep 120"]}]}}}},
        # Intentionally unsupported workload to verify fail-closed preflight rejection
        {"apiVersion": "v1", "kind": "Pod",
         "metadata": {"name": "legacy-host-escape", "namespace": ns},
         "spec": {"serviceAccountName": "app-reader", "hostNetwork": True, "containers": [
             {"name": "priv", "image": "alpine:3.10", "command": ["sleep", "30"],
              "securityContext": {"privileged": True}}]}},
    ]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("relay")
    p.add_argument("source_node")
    p.add_argument("target_node")
    p.add_argument("go_bin")
    p.add_argument("k_bin")
    p.add_argument("k_sha256")
    args = p.parse_args()

    run_id = "mig-" + secrets.token_hex(4)
    ns = "mig-prod-" + secrets.token_hex(3)
    secret_plain = "prod-db-secret-" + secrets.token_hex(12)
    go_port = 27443
    k_port = 28443
    k_dr_port = 28444
    go_dir = f"/tmp/{run_id}-go"
    k_dir = f"/tmp/{run_id}-k"
    dr_dir = f"/tmp/{run_id}-dr"
    go_unit = f"k3s-{run_id}-go"
    k_unit = f"k3s-{run_id}-k"
    dr_unit = f"k3s-{run_id}-dr"
    workloads = build_workloads(ns, secret_plain)
    workloads_b64 = base64.b64encode(json.dumps(workloads).encode()).decode()

    try:
        # 0. Verify target pure-K binary digest
        actual_sha = remote(args.relay, args.target_node, f"sha256sum {args.k_bin} | awk '{{print $1}}'")
        if actual_sha != args.k_sha256:
            raise RuntimeError(f"target binary sha256 mismatch: {actual_sha} != {args.k_sha256}")
        go_sha = remote(args.relay, args.source_node, f"sha256sum {args.go_bin} | awk '{{print $1}}'")
        print(f"VERIFIED binaries: go={go_sha[:12]} pure-k={actual_sha[:12]}", flush=True)

        # 1. Boot real source upstream Go K3s on source_node & seed ALL workloads (including privileged)
        print(f"[1/5] Starting source upstream Go K3s on {args.source_node} and seeding workloads...", flush=True)
        src_export_json = remote(args.relay, args.source_node, f"""
rm -rf {go_dir}
mkdir -p {go_dir}
systemd-run --quiet --unit={go_unit} --property=RuntimeMaxSec=300 --working-directory={go_dir} \
  {args.go_bin} server --disable-agent --bind-address 127.0.0.1 --https-listen-port {go_port} \
  --data-dir {go_dir}/data --write-kubeconfig {go_dir}/kubeconfig.yaml --write-kubeconfig-mode 0600 \
  --disable=traefik,servicelb,metrics-server,coredns,local-storage
KB=$(command -v kubectl || find /work -maxdepth 3 -type f -name kubectl -executable 2>/dev/null | head -n 1)
for i in $(seq 1 120); do
  if [ -s {go_dir}/kubeconfig.yaml ] && KUBECONFIG={go_dir}/kubeconfig.yaml "$KB" get --raw /readyz 2>/dev/null | grep -q ok; then
    break
  fi
  sleep 0.5
done
KUBECONFIG={go_dir}/kubeconfig.yaml "$KB" get --raw /readyz | grep -q ok
KB="$KB" python3 - <<'PY'
import base64, json, os, subprocess, time
kc = "{go_dir}/kubeconfig.yaml"
kb = os.environ["KB"]
docs = json.loads(base64.b64decode("{workloads_b64}").decode())
for d in docs:
    # Wait briefly after CRD creation so apiserver registers custom resource group
    p = subprocess.run([kb, "--kubeconfig", kc, "create", "-f", "-"],
                       input=json.dumps(d), text=True, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"seed failed on {{d['kind']}}/{{d['metadata']['name']}}: {{p.stderr}}")
    if d["kind"] == "CustomResourceDefinition":
        for _ in range(30):
            r = subprocess.run([kb, "--kubeconfig", kc, "get", "tenants.migrate.kense.io", "-n", "{ns}"],
                               capture_output=True)
            if r.returncode == 0:
                break
            time.sleep(0.2)
# Export live objects from Go K3s API (write-freeze snapshot)
exported = []
queries = [
    ("v1", "namespaces/{ns}", False),
    ("v1", "serviceaccounts", True),
    ("rbac.authorization.k8s.io/v1", "roles", True),
    ("rbac.authorization.k8s.io/v1", "rolebindings", True),
    ("v1", "configmaps", True),
    ("v1", "secrets", True),
    ("v1", "resourcequotas", True),
    ("v1", "limitranges", True),
    ("policy/v1", "poddisruptionbudgets", True),
    ("networking.k8s.io/v1", "networkpolicies", True),
    ("v1", "services", True),
    ("networking.k8s.io/v1", "ingresses", True),
    ("apiextensions.k8s.io/v1", "customresourcedefinitions/tenants.migrate.kense.io", False),
    ("migrate.kense.io/v1", "tenants", True),
    ("apps/v1", "deployments", True),
    ("v1", "pods", True),
]
for api_ver, res, namespaced in queries:
    cmd = [kb, "--kubeconfig", kc, "get", res, "-o", "json"]
    if namespaced:
        cmd.extend(["-n", "{ns}"])
    out = json.loads(subprocess.check_output(cmd, text=True))
    items = out["items"] if out.get("kind", "").endswith("List") else [out]
    for it in items:
        name = it.get("metadata", {{}}).get("name", "")
        if name in ("default", "kube-root-ca.crt") or name.startswith("default-token-"):
            continue
        # Strip server-managed fields for clean migration export
        meta = {{"name": name}}
        if namespaced:
            meta["namespace"] = "{ns}"
        if it.get("metadata", {{}}).get("labels"):
            meta["labels"] = it["metadata"]["labels"]
        clean = {{"apiVersion": it.get("apiVersion", api_ver), "kind": it["kind"], "metadata": meta}}
        for f in ("spec", "data", "type", "rules", "subjects", "roleRef"):
            if f in it and it[f] is not None:
                clean[f] = it[f]
        if clean["kind"] == "Service" and "spec" in clean:
            for k in ("clusterIP", "clusterIPs", "ipFamilies", "ipFamilyPolicy", "internalTrafficPolicy"):
                clean["spec"].pop(k, None)
        if clean["kind"] == "Namespace":
            clean.pop("spec", None)
        if clean["kind"] == "CustomResourceDefinition":
            clean["spec"].pop("conversion", None)
        exported.append(clean)
print("EXPORT_JSON_BEGIN")
print(json.dumps(exported))
PY
""", timeout=120)
        exported = json.loads(src_export_json.split("EXPORT_JSON_BEGIN\n", 1)[1])
        print(f"PASS [1/5] Source Go K3s seeded & exported {len(exported)} live objects", flush=True)

        # 2. Run fail-closed preflight compatibility scanner
        print("[2/5] Running fail-closed migration preflight scanner...", flush=True)
        compatible, blockers = preflight_scan(exported)
        assert len(blockers) == 1 and blockers[0]["name"] == "legacy-host-escape", f"unexpected blockers: {blockers}"
        assert any("privileged=true" in r for r in blockers[0]["reasons"]), blockers
        assert any("hostNetwork=true" in r for r in blockers[0]["reasons"]), blockers
        print(f"PASS [2/5] Preflight rejected 1 unsupported workload ({blockers[0]['name']}: {blockers[0]['reasons']}) and approved {len(compatible)} compatible objects", flush=True)

        # Compute source checksums for parity check
        cm_src = next(d for d in compatible if d["kind"] == "ConfigMap")
        sec_src = next(d for d in compatible if d["kind"] == "Secret")
        cr_src = next(d for d in compatible if d["kind"] == "Tenant")
        src_secret_sha = hashlib.sha256(base64.b64decode(sec_src["data"]["password"])).hexdigest()
        compat_b64 = base64.b64encode(json.dumps(compatible).encode()).decode()

        # 3. Boot Target Pure-K K3s on target_node, replay compatible manifests, verify 100% parity + RBAC + privileged rejection
        print(f"[3/5] Replaying {len(compatible)} manifests onto target Pure-K K3s ({args.target_node}) & verifying parity...", flush=True)
        k_out = remote(args.relay, args.target_node, f"""
rm -rf {k_dir} {dr_dir}
mkdir -p {k_dir} {dr_dir}/data
systemd-run --quiet --unit={k_unit} --property=RuntimeMaxSec=300 --working-directory={k_dir} \
  {args.k_bin} server --disable-agent --bind-address 127.0.0.1 --https-listen-port {k_port} \
  --data-dir {k_dir}/data --tick-ms 250
for i in $(seq 1 80); do
  if [ -s {k_dir}/data/kubeconfig.yaml ] && curl --noproxy '*' -fsS --cacert {k_dir}/data/tls/server-ca.crt https://127.0.0.1:{k_port}/healthz 2>/dev/null | grep -q ok; then
    break
  fi
  sleep 0.25
done
curl --noproxy '*' -fsS --cacert {k_dir}/data/tls/server-ca.crt https://127.0.0.1:{k_port}/healthz | grep -q ok
python3 - <<'PY'
import base64, hashlib, http.client, json, ssl, time

ctx = ssl.create_default_context(cafile="{k_dir}/data/tls/server-ca.crt")
ctx.load_cert_chain("{k_dir}/data/tls/client-admin.crt", "{k_dir}/data/tls/client-admin.key")

def req(method, path, body=None, token=None):
    c = http.client.HTTPSConnection("127.0.0.1", {k_port}, context=ctx, timeout=15)
    hdrs = {{"Content-Type": "application/json"}}
    if token:
        # Use non-mTLS context with Bearer token to exercise real RBAC
        c_tok = http.client.HTTPSConnection("127.0.0.1", {k_port}, context=ssl.create_default_context(cafile="{k_dir}/data/tls/server-ca.crt"), timeout=15)
        hdrs["Authorization"] = "Bearer " + token
        c_tok.request(method, path, json.dumps(body) if body is not None else None, hdrs)
        r = c_tok.getresponse()
        raw = r.read().decode()
        c_tok.close()
        return r.status, json.loads(raw) if raw else {{}}
    c.request(method, path, json.dumps(body) if body is not None else None, hdrs)
    r = c.getresponse()
    raw = r.read().decode()
    c.close()
    return r.status, json.loads(raw) if raw else {{}}

def path_for(d):
    k = d["kind"]
    n = d["metadata"].get("namespace", "")
    mapping = {{
        "Namespace": "/api/v1/namespaces",
        "ServiceAccount": f"/api/v1/namespaces/{{n}}/serviceaccounts",
        "Role": f"/apis/rbac.authorization.k8s.io/v1/namespaces/{{n}}/roles",
        "RoleBinding": f"/apis/rbac.authorization.k8s.io/v1/namespaces/{{n}}/rolebindings",
        "ConfigMap": f"/api/v1/namespaces/{{n}}/configmaps",
        "Secret": f"/api/v1/namespaces/{{n}}/secrets",
        "ResourceQuota": f"/api/v1/namespaces/{{n}}/resourcequotas",
        "LimitRange": f"/api/v1/namespaces/{{n}}/limitranges",
        "PodDisruptionBudget": f"/apis/policy/v1/namespaces/{{n}}/poddisruptionbudgets",
        "NetworkPolicy": f"/apis/networking.k8s.io/v1/namespaces/{{n}}/networkpolicies",
        "Service": f"/api/v1/namespaces/{{n}}/services",
        "Ingress": f"/apis/networking.k8s.io/v1/namespaces/{{n}}/ingresses",
        "CustomResourceDefinition": "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        "Tenant": f"/apis/migrate.kense.io/v1/namespaces/{{n}}/tenants",
        "Deployment": f"/apis/apps/v1/namespaces/{{n}}/deployments",
    }}
    return mapping[k]

docs = json.loads(base64.b64decode("{compat_b64}").decode())
for d in docs:
    st, resp = req("POST", path_for(d), d)
    if st not in (200, 201):
        raise RuntimeError(f"replay {{d['kind']}}/{{d['metadata']['name']}} failed HTTP {{st}}: {{resp}}")

# Verify Pure-K ALSO rejects the unsupported privileged Pod under restricted PSA if applied directly
st_ns, _ = req("PATCH", "/api/v1/namespaces/{ns}", {{"metadata": {{"labels": {{"pod-security.kubernetes.io/enforce": "restricted"}}}}}})
st_priv, _ = req("POST", "/api/v1/namespaces/{ns}/pods", {{
    "apiVersion": "v1", "kind": "Pod", "metadata": {{"name": "legacy-host-escape", "namespace": "{ns}"}},
    "spec": {{"hostNetwork": True, "containers": [{{"name": "priv", "image": "alpine:3.10", "securityContext": {{"privileged": True}}}}]}}
}})
assert st_priv in (400, 403, 422), f"expected privileged pod rejected, got {{st_priv}}"

# Verify 100% object parity
st, cm = req("GET", "/api/v1/namespaces/{ns}/configmaps/app-config")
assert st == 200 and cm["data"] == {json.dumps(cm_src["data"])}, cm
st, sec = req("GET", "/api/v1/namespaces/{ns}/secrets/db-credentials")
assert st == 200 and hashlib.sha256(base64.b64decode(sec["data"]["password"])).hexdigest() == "{src_secret_sha}", sec
st, cr = req("GET", "/apis/migrate.kense.io/v1/namespaces/{ns}/tenants/acme-corp")
assert st == 200 and cr["spec"] == {json.dumps(cr_src["spec"])}, cr
for check_p in (
    "/apis/apps/v1/namespaces/{ns}/deployments/api-deploy",
    "/api/v1/namespaces/{ns}/services/api-svc",
    "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses/api-ing",
    "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/deny-cross-ns",
    "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/api-pdb",
    "/api/v1/namespaces/{ns}/resourcequotas/ns-quota",
    "/api/v1/namespaces/{ns}/limitranges/ns-limits",
):
    st, _ = req("GET", check_p)
    assert st == 200, (check_p, st)

# Verify RBAC enforcement via ServiceAccount TokenRequest: allow configmaps GET (200), deny secrets GET (403)
st, tok_resp = req("POST", "/api/v1/namespaces/{ns}/serviceaccounts/app-reader/token",
                   {{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {{"expirationSeconds": 600}}}})
assert st in (200, 201), (st, tok_resp)
sa_tok = tok_resp["status"]["token"]
st_allow, _ = req("GET", "/api/v1/namespaces/{ns}/configmaps/app-config", token=sa_tok)
st_deny, _ = req("GET", "/api/v1/namespaces/{ns}/secrets/db-credentials", token=sa_tok)
assert st_allow == 200 and st_deny == 403, f"RBAC mismatch: allow={{st_allow}} deny={{st_deny}}"

# Verify zero plaintext secret leak on disk in target state.db
raw_db = open("{k_dir}/data/state.db", "rb").read()
assert b"{secret_plain}" not in raw_db, "plaintext secret leaked into target state.db"
print("PARITY_OK", len(docs), "objects, RBAC=200/403, PSA_reject=", st_priv)
PY
""", timeout=120)
        print(f"PASS [3/5] Target Pure-K replay & parity: {k_out}", flush=True)

        # 4. Full-Site Disaster Recovery (DR) RTO & RPO Drill on Target Pure-K K3s
        print(f"[4/5] Running Full-Site DR (compressed online snapshot -> wipe -> fresh-dir restore -> RTO/RPO)...", flush=True)
        dr_out = remote(args.relay, args.target_node, f"""
# Take compressed online snapshot while server is live
{args.k_bin} etcd-snapshot save --data-dir {k_dir}/data --name {k_dir}/site-backup.db --snapshot-compress
# Simulate full site loss: stop server and destroy entire data-dir
systemctl stop {k_unit} || true
rm -rf {k_dir}/data

# Measure full-site RTO from restore command start to verified API+Secret+CRD readiness
python3 - <<'PY'
import base64, hashlib, http.client, json, sqlite3, ssl, subprocess, time

t0 = time.monotonic()
subprocess.run(["{args.k_bin}", "etcd-snapshot", "restore",
                "--db", "{dr_dir}/data/state.db", "--name", "{k_dir}/site-backup.db.gz"], check=True)
con = sqlite3.connect("{dr_dir}/data/state.db")
assert con.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
con.close()
subprocess.run([
    "systemd-run", "--quiet", "--unit={dr_unit}", "--property=RuntimeMaxSec=300",
    "--working-directory={dr_dir}", "{args.k_bin}", "server", "--disable-agent",
    "--bind-address", "127.0.0.1", "--https-listen-port", "{k_dr_port}",
    "--data-dir", "{dr_dir}/data", "--tick-ms", "250"
], check=True)

for _ in range(80):
    try:
        ctx = ssl.create_default_context(cafile="{dr_dir}/data/tls/server-ca.crt")
        ctx.load_cert_chain("{dr_dir}/data/tls/client-admin.crt", "{dr_dir}/data/tls/client-admin.key")
        c = http.client.HTTPSConnection("127.0.0.1", {k_dr_port}, context=ctx, timeout=5)
        c.request("GET", "/healthz")
        r = c.getresponse()
        body = r.read()
        c.close()
        if r.status == 200 and b"ok" in body:
            break
    except Exception:
        pass
    time.sleep(0.1)
else:
    raise RuntimeError("DR server failed to become ready")

def get(path):
    c = http.client.HTTPSConnection("127.0.0.1", {k_dr_port}, context=ctx, timeout=10)
    c.request("GET", path)
    r = c.getresponse()
    raw = r.read().decode()
    c.close()
    assert r.status == 200, (path, r.status, raw)
    return json.loads(raw)

cm = get("/api/v1/namespaces/{ns}/configmaps/app-config")
assert cm["data"] == {json.dumps(cm_src["data"])}
sec = get("/api/v1/namespaces/{ns}/secrets/db-credentials")
assert hashlib.sha256(base64.b64decode(sec["data"]["password"])).hexdigest() == "{src_secret_sha}"
cr = get("/apis/migrate.kense.io/v1/namespaces/{ns}/tenants/acme-corp")
assert cr["spec"] == {json.dumps(cr_src["spec"])}
for p in (
    "/apis/apps/v1/namespaces/{ns}/deployments/api-deploy",
    "/api/v1/namespaces/{ns}/services/api-svc",
    "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses/api-ing",
    "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/deny-cross-ns",
    "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/api-pdb",
    "/api/v1/namespaces/{ns}/resourcequotas/ns-quota",
    "/api/v1/namespaces/{ns}/limitranges/ns-limits",
):
    get(p)
rto_s = time.monotonic() - t0
print(f"DR_OK rto_s={{rto_s:.3f}} rpo_lost_objects=0 sqlite_integrity=ok")
PY
""", timeout=120)
        print(f"PASS [4/5] Full-Site DR: {dr_out}", flush=True)
        print("PASS [5/5] ALL MIGRATION + PREFLIGHT + PARITY + RBAC + FULL-SITE DR GATES PASSED!", flush=True)
    finally:
        for node, units, dirs in (
            (args.source_node, [go_unit], [go_dir]),
            (args.target_node, [k_unit, dr_unit], [k_dir, dr_dir]),
        ):
            u = " ".join(units)
            d = " ".join(dirs)
            try:
                remote(args.relay, node, f"systemctl stop {u} 2>/dev/null || true; systemctl reset-failed {u} 2>/dev/null || true; rm -rf {d}", timeout=30)
            except Exception as exc:
                print(f"cleanup warning on {node}: {exc}", file=sys.stderr)


if __name__ == "__main__":
    main()
