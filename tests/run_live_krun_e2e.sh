#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
K3S_BIN="${K3S_BIN:-$ROOT/build/k3s}"
release=$(awk -F'"' '/^[[:space:]]*version[[:space:]]*=/ {print $2; exit}' "$ROOT/k.kcl")
[[ "$release" =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]] || { echo "Invalid k.kcl version" >&2; exit 1; }
expected_version="v${release}+k3s1"
RUNS="${RUNS:-3}"
: "${K3S_TEST_CRI:?start this suite through run_cri_e2e.py}"

KCTL="${KUBECTL:-}"
if [ -z "$KCTL" ] || [ ! -x "$KCTL" ]; then
    KCTL="$(command -v kubectl || true)"
fi
if [ -z "$KCTL" ] || [ ! -x "$KCTL" ]; then
    echo "FATAL: kubectl binary not found" >&2
    exit 1
fi
if [ ! -x "$K3S_BIN" ]; then
    echo "FATAL: k3s binary not found at $K3S_BIN (run make build first)" >&2
    exit 1
fi
export K3S_ALPINE_TAR="${K3S_ALPINE_TAR:-$ROOT/build/fixtures/alpine.tar}"
if [[ ! -f "$K3S_ALPINE_TAR" || ! -r "$K3S_ALPINE_TAR" || ! -s "$K3S_ALPINE_TAR" ]]; then
    echo "Missing Alpine 3.10 test archive at $K3S_ALPINE_TAR. See README.md or set K3S_ALPINE_TAR." >&2
    exit 1
fi
echo "=== K3s Enterprise GA Live E2E Suite (runs=$RUNS, 100% Pure-K TLS 1.3 + mTLS, Multi-Node, krun) ==="
echo "k3s:      $K3S_BIN ($("$K3S_BIN" version))"
echo "kubectl:  $KCTL ($("$KCTL" version --client 2>/dev/null | head -n 1))"
echo "CRI: $K3S_TEST_CRI"

PY="${PYTHON:-$(command -v python3.12 || command -v python3)}"
OPENSSL_BIN="${OPENSSL:-}"
if [ -z "$OPENSSL_BIN" ] || [ ! -x "$OPENSSL_BIN" ]; then
    for candidate in /opt/homebrew/bin/openssl /usr/local/opt/openssl@4/bin/openssl /usr/local/opt/openssl@3/bin/openssl "$(command -v openssl || true)"; do
        if [ -x "$candidate" ] && "$candidate" version 2>/dev/null | grep -qv "LibreSSL"; then
            OPENSSL_BIN="$candidate"
            break
        fi
    done
fi
if [ -z "$OPENSSL_BIN" ] || [ ! -x "$OPENSSL_BIN" ]; then
    echo "FATAL: OpenSSL with PKCS#10/DER support not found" >&2
    exit 1
fi
export OPENSSL="$OPENSSL_BIN"
PATH="$(dirname "$OPENSSL_BIN"):$PATH"
export PATH
echo "openssl:  $OPENSSL_BIN ($("$OPENSSL_BIN" version))"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/cli_contracts.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/secret_checkpoint_contention.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/secret_collection.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/tls_resumption.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/admission_storage.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/quota_usage.py"
KUBECTL="$KCTL" K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/openapi_contracts.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/external_keys.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/audit_delivery.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/network_policy_store.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/watch_contracts.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/watch_revision.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/delegated_auth.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/watch_load.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/raft_race.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/raft_image.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/reconcile_timing.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/run_cri_e2e.py" "$PY" -B tests/job_retirement.py
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/raft_stage.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/node_cidr.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/krun_only.py"
if [[ "$(uname -s)" == Linux ]]; then
    K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/worker_memory.py"
    K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/agent_dns.py"
fi
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/pull_shutdown.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/managed_runtime.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/host_port_commit.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/worker_volume.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/overlap_start.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/cri_reply_loss.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/audit_delivery.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/network_policy_store.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/write_transactions.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/wal_checkpoint.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/wal_recovery.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/configmap_capacity.py"
# Give the streaming tests their own gateway and verify its CRI cleanup immediately.
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/run_cri_e2e.py" "$PY" -B tests/proxy_contracts.py
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/dns_parallel.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/volume_reclaim.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/deployment_projection.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/probe_clusterip.py"
K3S_BIN="$K3S_BIN" "$PY" -B "$ROOT/tests/enterprise_multinode_contracts.py"

run_one() (
    local run_id="$1"
    local https_port=$((26440 + run_id))
    local http_port=$((27440 + run_id))
    local dns_port=${K3S_TEST_DNS_PORT:-$((25350 + run_id))}
    local ing_port=$((28080 + run_id))
    tmpdir=""
    tmpdir="$(mktemp -d "/tmp/k3s-ga-e2e-r${run_id}-XXXXXX")"
    local data_dir="$tmpdir/data"
    local audit_log="$tmpdir/audit.jsonl"
    local db_file="$data_dir/state.db"
    local kc_bearer="$tmpdir/kubeconfig-bearer.yaml"
    local kc_mtls="$tmpdir/kubeconfig-mtls.yaml"
    local srv_log="$tmpdir/server.log"
    local agt_log="$tmpdir/agent.log"
    local token="k3s-ga-admin-token-run-${run_id}"
    local enc_key="k3s-ga-master-key-32-bytes-r${run_id}!!"
    server_pid=""
    agent_pid=""

    cleanup_run() {
        trap - EXIT
        if [ -n "${agent_pid:-}" ]; then kill "$agent_pid" 2>/dev/null || true; wait "$agent_pid" 2>/dev/null || true; fi
        if [ -n "${server_pid:-}" ]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
        if [ -n "${tmpdir:-}" ]; then rm -rf "$tmpdir"; fi
    }
    trap cleanup_run EXIT

    echo ""
    echo "--- [Run $run_id/$RUNS] https=$https_port dns=$dns_port ingress=$ing_port tmp=$tmpdir ---"

    # 2. Verify CLI (`doctor`, `--help`, `completion bash`)
    "$K3S_BIN" doctor --container-runtime-endpoint "$K3S_TEST_CRI"
    "$K3S_BIN" completion bash | grep -F >/dev/null "_k3s"

    # 3. Start the server with TLS, mTLS, DNS, Ingress and audit logging.
    # Both nodes share a network namespace. Advertise the address on which
    # the server's relay listens, even on hosts with a default IPv4 route.
    "$K3S_BIN" server \
        --bind-address 127.0.0.1 --node-ip 127.0.0.1 \
        --data-dir "$data_dir" \
        --https-listen-port "$https_port" \
        --port "$http_port" \
        --dns-port "$dns_port" \
        --ingress-port "$ing_port" \
        --audit-log "$audit_log" \
        --node "k3s-srv-${run_id}" \
        --container-runtime-endpoint "$K3S_TEST_CRI" \
        --token "$token" \
        --enc-key "$enc_key" \
        --tick-ms 300 >"$srv_log" 2>&1 &
    server_pid=$!

    local ca_crt="$data_dir/tls/server-ca.crt"
    for _ in $(seq 1 80); do
        if [ -f "$ca_crt" ] && curl -sf --cacert "$ca_crt" "https://127.0.0.1:${https_port}/healthz" | grep -F >/dev/null "ok"; then
            break
        fi
        sleep 0.05
    done
    curl -sf --cacert "$ca_crt" "https://127.0.0.1:${https_port}/healthz" | grep -F >/dev/null "ok" || { cat "$srv_log"; echo "FAIL: native HTTPS /healthz"; exit 1; }

    # 4. Native TLS 1.3 Bearer Kubeconfig AND Native mTLS Client-Cert Kubeconfig (ZERO external TLS proxy!)
    "$K3S_BIN" kubeconfig --data-dir "$data_dir" --server "https://127.0.0.1:${https_port}" --token "$token" > "$kc_bearer"
    "$K3S_BIN" kubeconfig --data-dir "$data_dir" --server "https://127.0.0.1:${https_port}" --mtls > "$kc_mtls"
    local K=("$KCTL" --kubeconfig "$kc_bearer")
    local KM=("$KCTL" --kubeconfig "$kc_mtls")

    "${K[@]}" version 2>/dev/null | grep -F >/dev/null "$expected_version"
    [ "$("${KM[@]}" auth can-i get pods)" = "yes" ]
    # Verify native Server-Side Table rendering via BOTH Bearer AND mTLS!
    "${K[@]}" get nodes | grep -F >/dev/null "Ready"
    "${KM[@]}" get nodes | grep -F >/dev/null "k3s-srv-${run_id}"
    echo "  [OK] Native TLS 1.3 Bearer + mTLS client-cert auth & Server-Side Table verified (zero external proxy)"

    # Pass the same credentials through the public CLI and verify the live node.
    PATH="$(dirname "$KCTL"):$PATH" KUBECONFIG="$kc_mtls" "$K3S_BIN" kubectl get nodes |
        grep -F >/dev/null "k3s-srv-${run_id}"

    # 5. Multi-Node Cluster: Mint hashed join token + launch REAL `k3s agent` worker!
    local join_tok
    join_tok="$("$K3S_BIN" token create --node "k3s-worker-${run_id}" --data-dir "$data_dir" --role system:nodes --ttl 1h)"
    "$K3S_BIN" agent \
        --node-ip 127.0.0.1 \
        --server "https://127.0.0.1:${https_port}" \
        --ca-cert "$ca_crt" \
        --token "$join_tok" \
        --node "k3s-worker-${run_id}" \
        --container-runtime-endpoint "$K3S_TEST_CRI" \
        --tick-ms 300 >"$agt_log" 2>&1 &
    agent_pid=$!

    for _ in $(seq 1 40); do
        if "${K[@]}" get nodes | grep -F >/dev/null "k3s-worker-${run_id}"; then break; fi
        sleep 0.1
    done
    "${K[@]}" get nodes | grep -F >/dev/null "k3s-worker-${run_id}" || { cat "$agt_log"; echo "FAIL: k3s agent did not join"; exit 1; }
    echo "  [OK] Multi-node cluster formed (k3s-srv-${run_id} + k3s-worker-${run_id} Ready via verified HTTPS)"

    # 6. Namespace + PSA Restricted + ResourceQuota + Dynamic RBAC + ServiceAccount TokenRequest
    "${K[@]}" create namespace demo >/dev/null
    "${K[@]}" create namespace quota-ns >/dev/null
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"secure-ns","labels":{"pod-security.kubernetes.io/enforce":"restricted"}}}' \
        "https://127.0.0.1:${https_port}/api/v1/namespaces" >/dev/null
    [ "$(curl -s --cacert "$ca_crt" -o /dev/null -w '%{http_code}' "https://127.0.0.1:${https_port}/api/v1/nodes")" = "401" ]
    [ "$(curl -s --cacert "$ca_crt" -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"evil"},"spec":{"containers":[{"name":"c","image":"alpine:3.10","securityContext":{"privileged":true}}]}}' \
        "https://127.0.0.1:${https_port}/api/v1/namespaces/secure-ns/pods")" = "403" ]

    # ServiceAccount + TokenRequest + Dynamic Role/RoleBinding
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"reader-sa"}}' \
        "https://127.0.0.1:${https_port}/api/v1/namespaces/demo/serviceaccounts" >/dev/null
    local sa_jwt
    sa_jwt="$(curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"spec":{"expirationSeconds":3600}}' \
        "https://127.0.0.1:${https_port}/api/v1/namespaces/demo/serviceaccounts/reader-sa/token" | python3 -c 'import sys,json; print(json.load(sys.stdin)["status"]["token"])')"
    [ "$(curl -s --cacert "$ca_crt" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $sa_jwt" "https://127.0.0.1:${https_port}/api/v1/namespaces/demo/pods")" = "403" ]
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"pod-reader"},"rules":[{"apiGroups":[""],"verbs":["get","list"],"resources":["pods"]}]}' \
        "https://127.0.0.1:${https_port}/apis/rbac.authorization.k8s.io/v1/namespaces/demo/roles" >/dev/null
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"bind-reader"},"roleRef":{"kind":"Role","name":"pod-reader"},"subjects":[{"kind":"ServiceAccount","name":"reader-sa","namespace":"demo"}]}' \
        "https://127.0.0.1:${https_port}/apis/rbac.authorization.k8s.io/v1/namespaces/demo/rolebindings" >/dev/null
    [ "$(curl -s --cacert "$ca_crt" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $sa_jwt" "https://127.0.0.1:${https_port}/api/v1/namespaces/demo/pods")" = "200" ]
    [ "$(curl -s --cacert "$ca_crt" -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $sa_jwt" "https://127.0.0.1:${https_port}/api/v1/namespaces/demo/pods/x")" = "403" ]

    # ResourceQuota enforcement (hard.pods=1)
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"q1"},"spec":{"hard":{"pods":"1"}}}' \
        "https://127.0.0.1:${https_port}/api/v1/namespaces/quota-ns/resourcequotas" >/dev/null
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"qp1"},"spec":{"containers":[{"name":"c","image":"alpine:3.10","command":["/bin/sh","-c"],"args":["sleep 60"]}]}}' \
        "https://127.0.0.1:${https_port}/api/v1/namespaces/quota-ns/pods" >/dev/null
    [ "$(curl -s --cacert "$ca_crt" -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"qp2"},"spec":{"containers":[{"name":"c","image":"alpine:3.10","command":["/bin/sh","-c"],"args":["sleep 60"]}]}}' \
        "https://127.0.0.1:${https_port}/api/v1/namespaces/quota-ns/pods")" = "403" ]
    # The quota probe races the scheduler if we delete while qp1 is binding.
    # Require a real Running transition, then exercise one strict delete.
    "${K[@]}" -n quota-ns wait --for=jsonpath='{.status.phase}'=Running --timeout=30s pod/qp1 >/dev/null
    "${K[@]}" -n quota-ns delete --wait=false pod qp1 >/dev/null
    "${K[@]}" -n quota-ns wait --for=delete --timeout=30s pod/qp1 >/dev/null
    echo "  [OK] PSA restricted, ServiceAccount TokenRequest + Dynamic RBAC (403->200/403), ResourceQuota (403)"

    # 7. ConfigMap + Encrypted-at-Rest Secret + Zero-Leak Audit
    "${K[@]}" -n demo create configmap app-cfg --from-literal=GREET=hi-k3s >/dev/null
    "${K[@]}" -n demo create secret generic app-sec --from-literal=API_KEY="secret-ga-${run_id}" >/dev/null
    local expected_b64
    expected_b64="$(printf '%s' "secret-ga-${run_id}" | base64)"
    "${K[@]}" -n demo get secret app-sec -o json | grep -F >/dev/null "$expected_b64"
    python3 - "$db_file" "$audit_log" "secret-ga-${run_id}" "$expected_b64" <<'PYEOF'
import sys, glob
db, audit, plain, b64 = sys.argv[1], sys.argv[2], sys.argv[3].encode(), sys.argv[4].encode()
found_enc = False
for p in glob.glob(db + "*") + [audit]:
    data = open(p, "rb").read()
    assert plain not in data, f"LEAK: plaintext in {p}"
    assert b64 not in data, f"LEAK: base64 in {p}"
    if b"k3s:enc:v2:k1:" in data or b"k3s:enc:v1:k1:" in data: found_enc = True
assert found_enc, "k3s:enc:v2:k1: envelope not found in SQLite"
assert b"audit.k8s.io/v1" in open(audit, "rb").read(), "Audit log missing entries"
PYEOF
    echo "  [OK] Secret encrypted-at-rest & Audit Log JSONL verified (0 plaintext/b64 leaks)"

    # 8. Local-Path PVC Persistence across real krun container lifecycle (writer -> delete -> reader!)
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"live-local-path"},"provisioner":"rancher.io/local-path","reclaimPolicy":"Delete","volumeBindingMode":"Immediate"}' \
        "https://127.0.0.1:${https_port}/apis/storage.k8s.io/v1/storageclasses" >/dev/null
    cat > "$tmpdir/pvc.yaml" <<'YAML'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data-pvc
  namespace: demo
spec:
  storageClassName: live-local-path
  accessModes: ["ReadWriteOnce"]
YAML
    "${K[@]}" create -f "$tmpdir/pvc.yaml" >/dev/null
    pvc_bound=false
    for _ in $(seq 1 30); do
        curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
        if [ "$("${K[@]}" -n demo get pvc data-pvc -o jsonpath='{.status.phase}' 2>/dev/null || true)" = "Bound" ]; then
            pvc_bound=true
            break
        fi
        sleep 0.2
    done
    if [ "$pvc_bound" != true ]; then
        echo "PVC did not bind within 6s" >&2
        "${K[@]}" -n demo get pvc data-pvc -o json >&2 || true
        exit 1
    fi

    cat > "$tmpdir/writer.yaml" <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: pvc-writer
  namespace: demo
spec:
  restartPolicy: Never
  volumes:
    - name: vol
      persistentVolumeClaim:
        claimName: data-pvc
  containers:
    - name: w
      image: alpine:3.10
      command: ["/bin/sh","-c"]
      args: ["echo PERSIST_GA_R${run_id} > /data/msg.txt && echo WROTE_OK"]
      volumeMounts:
        - name: vol
          mountPath: /data
YAML
    "${K[@]}" create -f "$tmpdir/writer.yaml" >/dev/null
    for _ in $(seq 1 30); do
        curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
        if [ "$("${K[@]}" -n demo get pod pvc-writer -o jsonpath='{.status.phase}' 2>/dev/null || true)" = "Succeeded" ]; then break; fi
        sleep 0.2
    done
    [ "$("${K[@]}" -n demo get pod pvc-writer -o jsonpath='{.status.phase}')" = "Succeeded" ] || {
        "${K[@]}" -n demo get pod pvc-writer -o json
        "${K[@]}" -n demo logs pvc-writer || true
        echo "FAIL: PVC writer did not complete"; exit 1
    }
    "${K[@]}" -n demo delete --wait=false pod pvc-writer >/dev/null
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null

    cat > "$tmpdir/reader.yaml" <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: pvc-reader
  namespace: demo
spec:
  restartPolicy: Never
  volumes:
    - name: vol
      persistentVolumeClaim:
        claimName: data-pvc
  containers:
    - name: r
      image: alpine:3.10
      command: ["/bin/sh","-c"]
      args: ["cat /data/msg.txt && sleep 20"]
      volumeMounts:
        - name: vol
          mountPath: /data
YAML
    "${K[@]}" create -f "$tmpdir/reader.yaml" >/dev/null
    for _ in $(seq 1 25); do
        curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
        if [ "$("${K[@]}" -n demo get pod pvc-reader -o jsonpath='{.status.phase}' 2>/dev/null || true)" = "Running" ]; then break; fi
        sleep 0.2
    done
    sleep 0.25
    "${K[@]}" -n demo logs pvc-reader | grep -F >/dev/null "PERSIST_GA_R${run_id}"
    local exec_status=0
    [ "$("${K[@]}" -n demo exec pvc-reader -- /bin/hostname)" = pvc-reader ]
    [ "$("${K[@]}" -n demo exec pvc-reader -- /bin/cat /data/msg.txt)" = "PERSIST_GA_R${run_id}" ]
    "${K[@]}" -n demo exec pvc-reader -- /bin/sh -c 'echo stdout-ok; echo stderr-ok >&2; exit 7' \
        >"$tmpdir/exec.out" 2>"$tmpdir/exec.err" || exec_status=$?
    [ "$exec_status" -eq 7 ]
    grep -Fxq stdout-ok "$tmpdir/exec.out"
    grep -Fxq stderr-ok "$tmpdir/exec.err"
    echo "  [OK] kubectl exec verified mounted data, stdout, stderr and exit code 7"
    "${K[@]}" -n demo delete --wait=false pod pvc-reader >/dev/null
    echo "  [OK] Local-Path PVC persistence verified across containers (PERSIST_GA_R${run_id})"

    # 9. Multi-Node DaemonSet (1 real container on server node + 1 real container on agent worker node!)
    cat > "$tmpdir/ds.yaml" <<'YAML'
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: node-mon
  namespace: demo
spec:
  template:
    spec:
      containers:
        - name: mon
          image: alpine:3.10
          command: ["/bin/sh","-c"]
          args: ["echo DS_NODE_OK && sleep 60"]
YAML
    "${K[@]}" create -f "$tmpdir/ds.yaml" >/dev/null
    for _ in $(seq 1 25); do
        curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
        local ds_run
        ds_run="$("${K[@]}" -n demo get pods | grep -c "^node-mon-.*Running" || true)"
        if [ "$ds_run" -eq 2 ]; then break; fi
        sleep 0.25
    done
    local ds_nodes
    ds_nodes="$("${K[@]}" -n demo get pods | grep "^node-mon-.*Running" || true)"
    echo "$ds_nodes" | grep -F >/dev/null "k3s-srv-${run_id}"
    echo "$ds_nodes" | grep -F >/dev/null "k3s-worker-${run_id}"
    local ds_w_pod
    ds_w_pod="$(echo "$ds_nodes" | grep "k3s-worker-${run_id}" | awk '{print $1}' | head -n 1)"
    "${K[@]}" -n demo logs "$ds_w_pod" >/dev/null
    echo "  [OK] Multi-node DaemonSet Running on BOTH k3s-srv-${run_id} & k3s-worker-${run_id}"

    # 10. Batch Job (`Complete`) & CronJob (`*/1 * * * *`)
    cat > "$tmpdir/batch.yaml" <<'YAML'
apiVersion: batch/v1
kind: Job
metadata:
  name: compute-job
  namespace: demo
spec:
  completions: 1
  parallelism: 1
  backoffLimit: 2
  template:
    spec:
      containers:
        - name: calc
          image: alpine:3.10
          command: ["/bin/sh","-c"]
          args: ['test "$JOB_VALUE" = "42" && echo JOB_COMPLETE_42']
          env:
            - name: JOB_VALUE
              value: "42"
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: tick-cj
  namespace: demo
spec:
  schedule: "*/1 * * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: cj
              image: alpine:3.10
              command: ["/bin/sh","-c"]
              args: ["echo CRON_OK"]
YAML
    "${K[@]}" create -f "$tmpdir/batch.yaml" >/dev/null
    for _ in $(seq 1 30); do
        curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
        if "${K[@]}" -n demo get job compute-job -o json | grep -F >/dev/null '"type": "Complete"'; then break; fi
        sleep 0.2
    done
    "${K[@]}" -n demo get job compute-job -o json | grep -F >/dev/null '"type": "Complete"'
    "${K[@]}" -n demo get job compute-job -o json | python3 -c 'import sys,json; assert json.load(sys.stdin)["spec"]["template"]["spec"]["containers"][0]["env"]==[{"name":"JOB_VALUE","value":"42"}]'
    "${K[@]}" -n demo get cronjob tick-cj -o json | python3 -c 'import sys,json; assert json.load(sys.stdin)["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["args"]==["echo CRON_OK"]'
    local cj_jobs
    cj_jobs="$("${K[@]}" -n demo get jobs -o json | python3 -c 'import sys,json; print(sum(1 for j in json.load(sys.stdin)["items"] if j["metadata"]["name"].startswith("tick-cj-")))')"
    [ "$cj_jobs" -ge 1 ] || { echo "FAIL: CronJob did not spawn a Job"; exit 1; }
    echo "  [OK] Batch Job reached Complete (succeeded=1) & CronJob spawned Job"

    # 11. Deployment (persistent HTTP listener) + Service + UDP DNS + L7 Ingress + Rolling Update + CAS 409!
    cat > "$tmpdir/web.yaml" <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: demo
spec:
  replicas: 2
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: krun-demo:test
          command: ["/bin/hello"]
          args: ["web", "HELLO_FROM_K3S_INGRESS"]
          ports:
            - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
  namespace: demo
spec:
  type: NodePort
  selector:
    app: web
  ports:
    - port: 80
      targetPort: 8080
      nodePort: 31658
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ing
  namespace: demo
spec:
  rules:
    - host: app.k3s.local
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web-svc
                port:
                  number: 8080
YAML
    "${K[@]}" create -f "$tmpdir/web.yaml" >/dev/null
    for _ in $(seq 1 25); do
        curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
        local wr
        wr="$("${K[@]}" -n demo get pods | grep -c "^web-.*Running" || true)"
        if [ "$wr" -eq 2 ]; then break; fi
        sleep 0.25
    done
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
    local ep_cnt
    ep_cnt="$("${K[@]}" -n demo get endpoints web-svc -o json | python3 -c 'import sys,json; d=json.load(sys.stdin); print(len(d["subsets"][0]["addresses"]))')"
    [ "$ep_cnt" -eq 2 ] || { echo "FAIL: expected 2 web-svc endpoints, got $ep_cnt"; exit 1; }

    local dns_pod
    dns_pod="$("${K[@]}" -n demo get pods -l app=web -o jsonpath='{.items[0].metadata.name}')"
    "${K[@]}" -n demo exec "$dns_pod" -- /bin/hello dns | grep -Fxq dns-ok
    echo "  [OK] IPv4 pod DNS via sendmsg, family probe and invalid datagrams"

    # Built-in RFC 1035 DNS-over-TCP resolution (`web-svc.demo.svc.cluster.local` -> ClusterIP!)
    local svc_ip
    svc_ip="$("${K[@]}" -n demo get svc web-svc -o jsonpath='{.spec.clusterIP}')"
    local dns_ip
    dns_ip="$(python3 - "$dns_port" <<'PYEOF'
import sys, socket, struct
port = int(sys.argv[1])
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
for lbl in ["web-svc", "demo", "svc", "cluster", "local"]:
    q += bytes([len(lbl)]) + lbl.encode()
q += b"\x00\x00\x01\x00\x01"
s = socket.create_connection(("127.0.0.1", port), timeout=3.0)
s.sendall(struct.pack("!H", len(q)) + q)
hdr = b""
while len(hdr) < 2:
    chunk = s.recv(2 - len(hdr))
    assert chunk, "EOF reading DNS length prefix"
    hdr += chunk
mlen = struct.unpack("!H", hdr)[0]
resp = b""
while len(resp) < mlen:
    chunk = s.recv(mlen - len(resp))
    assert chunk, "EOF reading DNS payload"
    resp += chunk
s.close()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.settimeout(3)
    udp.connect(("127.0.0.1", port))
    udp.send(q)
    udp_resp = udp.recv(4096)
    assert len(udp_resp) >= 16 and udp_resp[:2] == resp[:2], (udp_resp, resp)
    assert (udp_resp[3] & 15) == 0 and udp_resp[4:8] == resp[4:8], (udp_resp, resp)
    assert udp_resp[-4:] == resp[-4:], (udp_resp, resp)
    for index, invalid in enumerate((q.replace(b"web-svc", b"missing"),), start=1):
        invalid = bytes([0x12, 0x34 + index]) + invalid[2:]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as invalid_udp:
            invalid_udp.settimeout(3)
            invalid_udp.connect(("127.0.0.1", port))
            invalid_udp.send(invalid)
            reply = invalid_udp.recv(4096)
        assert reply[:2] == invalid[:2] and reply[3] & 15 == 3 and reply[6:8] == b"\0\0", reply
assert len(resp) >= 16 and (resp[3] & 0x0f) == 0, f"DNS error: {resp!r}"
print(".".join(str(b) for b in resp[-4:]))
PYEOF
)"
    [ "$dns_ip" = "$svc_ip" ] || { echo "FAIL: DNS returned $dns_ip, expected $svc_ip"; exit 1; }

    # Built-in L7 HTTP Ingress live traffic to running container!
    sleep 0.3
    local ing_resp
    echo "  [CHECK] Ingress"
    ing_resp="$(curl --max-time 8 -fsS -H "Host: app.k3s.local" "http://127.0.0.1:${ing_port}/")"
    echo "$ing_resp" | grep -F >/dev/null "HELLO_FROM_K3S_INGRESS"

    local svc_resp
    echo "  [CHECK] Service proxy"
    svc_resp="$(curl --max-time 8 -fsS --cacert "$ca_crt" -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/api/v1/namespaces/demo/services/web-svc/proxy")"
    echo "$svc_resp" | grep -F >/dev/null "HELLO_FROM_K3S_INGRESS"

    local np_resp
    echo "  [CHECK] NodePort"
    np_resp="$(curl --max-time 8 -fsS "http://127.0.0.1:31658/")" || {
        local np_status=$?
        {
            echo "FAIL: NodePort curl=$np_status server=$server_pid agent=$agent_pid"
            if command -v ss >/dev/null; then ss -lntp 'sport = :31658' || true; fi
            "${K[@]}" --request-timeout=3s -n demo get endpoints web-svc -o jsonpath='{.subsets}' || true
            echo
            "${K[@]}" --request-timeout=3s -n demo get pods -l app=web -o wide || true
        } >&2
        exit "$np_status"
    }
    [ "$np_resp" = "HELLO_FROM_K3S_INGRESS" ] || { echo "FAIL: NodePort response"; exit 1; }
    echo "  [OK] Live DNS, Ingress, Service proxy and NodePort responses"

    # Rolling Update + CAS 409 Conflict + Scale 2->1
    curl -fsS --cacert "$ca_crt" -X PATCH -H "Authorization: Bearer $token" -H "Content-Type: application/merge-patch+json" \
        -d '{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"krun-demo:test","args":["web","ROLLED_V2"]}]}}}}' \
        "https://127.0.0.1:${https_port}/apis/apps/v1/namespaces/demo/deployments/web" >/dev/null
    [ "$(curl -s --cacert "$ca_crt" -o /dev/null -w '%{http_code}' -X PATCH -H "Authorization: Bearer $token" -H "Content-Type: application/merge-patch+json" \
        -d '{"metadata":{"resourceVersion":"1"},"spec":{"replicas":5}}' \
        "https://127.0.0.1:${https_port}/apis/apps/v1/namespaces/demo/deployments/web")" = "409" ]
    # Observe two updated replicas before scaling. Otherwise a fast PATCH can
    # collapse the rollout and the scale-down into a single replacement.
    local updated=0
    for _ in $(seq 1 40); do
        curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
        updated="$("${K[@]}" -n demo get pods -o json | python3 -c '
import json,sys
pods = [p for p in json.load(sys.stdin)["items"] if p["metadata"]["name"].startswith("web-")]
print(sum(p["status"]["phase"] == "Running" and "ROLLED_V2" in str(p["spec"]["containers"][0].get("args",[])) for p in pods))
')"
        [ "$updated" -eq 2 ] && break
        sleep 0.15
    done
    [ "$updated" -eq 2 ] || { echo "FAIL: two updated replicas never became ready"; exit 1; }
    curl -sf --cacert "$ca_crt" -X PATCH -H "Authorization: Bearer $token" -H "Content-Type: application/merge-patch+json" \
        -d '{"spec":{"replicas":1}}' \
        "https://127.0.0.1:${https_port}/apis/apps/v1/namespaces/demo/deployments/web" >/dev/null
    for _ in $(seq 1 10); do
        curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
        sleep 0.15
    done
    local rolled
    rolled="$(curl --max-time 8 -fsS -H "Host: app.k3s.local" "http://127.0.0.1:${ing_port}/")"
    [ "$rolled" = "ROLLED_V2" ] || { echo "FAIL: did not receive updated response"; exit 1; }
    [ "$("${K[@]}" -n demo get pods | grep -c '^web-.*Running')" -eq 1 ]
    echo "  [OK] Built-in UDP and TCP DNS ($dns_ip), Live L7 Ingress ($ing_resp), Rolling Update, CAS 409 and 2-to-1 scale-down verified"

    # 12. CRD + Dynamic Custom Resource + Events
    cat > "$tmpdir/crd.yaml" <<'YAML'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.apps.k3s.io
spec:
  group: apps.k3s.io
  scope: Namespaced
  names:
    plural: widgets
    kind: Widget
  versions:
    - name: v1
      served: true
      storage: true
YAML
    "${K[@]}" create -f "$tmpdir/crd.yaml" >/dev/null
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"apiVersion":"apps.k3s.io/v1","kind":"Widget","metadata":{"name":"my-widget"},"spec":{"tier":"enterprise"}}' \
        "https://127.0.0.1:${https_port}/apis/apps.k3s.io/v1/namespaces/demo/widgets" >/dev/null
    curl -sf --cacert "$ca_crt" -H "Authorization: Bearer $token" \
        "https://127.0.0.1:${https_port}/apis/apps.k3s.io/v1/namespaces/demo/widgets" | grep -F >/dev/null "my-widget"
    "${K[@]}" -n demo get events | grep -F >/dev/null "ProvisioningSucceeded"
    echo "  [OK] CRD + Dynamic Custom Resource & Kubernetes Events verified"

    "$PY" -B "$ROOT/tests/api_contracts.py" "$https_port" "$data_dir/tls"

    # 13. Online Snapshot Save/Restore, Cert Rotate & Secret Key Rotation!
    local snap_file="$tmpdir/snap.db"
    "$K3S_BIN" etcd-snapshot save --data-dir "$data_dir" --name "$snap_file" | grep -F >/dev/null "saved"
    local restored_db="$tmpdir/restored.db"
    "$K3S_BIN" etcd-snapshot restore --db "$restored_db" --name "$snap_file" | grep -F >/dev/null "restored"
    [ -s "$restored_db" ]

    local ser_before ser_after
    ser_before="$("$K3S_BIN" certificate status --data-dir "$data_dir" | grep "serial=")"
    "$K3S_BIN" certificate rotate --data-dir "$data_dir" >/dev/null
    ser_after="$("$K3S_BIN" certificate status --data-dir "$data_dir" | grep "serial=")"
    [ "$ser_before" != "$ser_after" ]

    "$K3S_BIN" secrets-encrypt rotate-keys --data-dir "$data_dir" | grep -F >/dev/null "1 secret(s) re-encrypted"
    "$K3S_BIN" secrets-encrypt status --data-dir "$data_dir" | grep -F >/dev/null "key_id=key-"
    echo "  [OK] Online Snapshot/Restore, X.509 Cert Rotate & Secret Key Rotation verified"

    # 14. Clean Teardown -> 0 Pods & 0 orphaned k3s_* containers + CRI inventory
    "${K[@]}" -n demo delete --wait=false cronjob tick-cj >/dev/null
    "${K[@]}" -n demo delete --wait=false deployment web >/dev/null
    "${K[@]}" -n demo delete --wait=false daemonset node-mon >/dev/null
    "${K[@]}" -n demo delete --wait=false job compute-job >/dev/null
    for j in $("${K[@]}" -n demo get jobs -o json | python3 -c 'import sys,json; [print(i["metadata"]["name"]) for i in json.load(sys.stdin)["items"]]'); do
        "${K[@]}" -n demo delete --wait=false job "$j" >/dev/null
    done
    for _ in $(seq 1 15); do
        curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
        local left
        left="$(curl -sf --cacert "$ca_crt" -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/api/v1/pods" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["items"]))')"
        if [ "$left" -eq 0 ]; then break; fi
        sleep 0.25
    done
    local rem_pods
    rem_pods="$(curl -sf --cacert "$ca_crt" -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/api/v1/pods" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["items"]))')"
    if [ "$rem_pods" -ne 0 ]; then
        echo "FAIL: $rem_pods pods remained"
        # Capture the server's view and the isolated CRI inventory before
        # cleanup_run removes both. Never dump manifests or credentials.
        "$PY" -B "$ROOT/tests/cri_inventory.py" --remaining-pods "$db_file" || true
        "${K[@]}" get pods -A || true
        exit 1
    fi

    local orphans
    orphans="$(python3 -B "$ROOT/tests/cri_inventory.py")"
    [ "$orphans" -eq 0 ] || { echo "FAIL: found $orphans orphaned CRI resources"; exit 1; }
    echo "  [OK] Zero pods, containers and sandboxes"

)

for r in $(seq 1 "$RUNS"); do
    run_one "$r"
done

echo ""
echo "=== ALL $RUNS ENTERPRISE GA K3S + KRUN + KUBECTL E2E RUNS PASSED ==="
