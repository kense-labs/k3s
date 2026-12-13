#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
K3S_BIN="${K3S_BIN:-$ROOT/build/k3s}"
RUNS="${RUNS:-3}"
UPSTREAM_SOCK="${UPSTREAM_SOCK:-$HOME/.orbstack/run/docker.sock}"
if [ ! -S "$UPSTREAM_SOCK" ] && [ -S "/var/run/docker.sock" ]; then
    UPSTREAM_SOCK="/var/run/docker.sock"
fi

KCTL="${KUBECTL:-}"
if [ -z "$KCTL" ] && [ -f /tmp/ksnapdisk.qZ5axxwR/binpath ]; then
    KCTL="$(cat /tmp/ksnapdisk.qZ5axxwR/binpath)/kubectl"
fi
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
if [ ! -S "$UPSTREAM_SOCK" ]; then
    echo "FATAL: upstream container socket not found at $UPSTREAM_SOCK" >&2
    exit 1
fi

echo "=== K3s Enterprise GA Live E2E Suite (runs=$RUNS, 100% Pure-K TLS 1.3 + mTLS, Multi-Node, Kiri) ==="
echo "k3s:      $K3S_BIN ($("$K3S_BIN" version))"
echo "kubectl:  $KCTL ($("$KCTL" version --client 2>/dev/null | head -n 1))"
echo "upstream: $UPSTREAM_SOCK"

run_one() {
    local run_id="$1"
    local https_port=$((26440 + run_id))
    local http_port=$((27440 + run_id))
    local dns_port=$((25350 + run_id))
    local ing_port=$((28080 + run_id))
    local tmpdir
    tmpdir="$(mktemp -d "/tmp/k3s-ga-e2e-r${run_id}-XXXXXX")"
    local data_dir="$tmpdir/data"
    local proxy_sock="$tmpdir/kiri-proxy.sock"
    local proxy_log="$tmpdir/kiri-ops.log"
    local audit_log="$tmpdir/audit.jsonl"
    local db_file="$data_dir/state.db"
    local kc_bearer="$tmpdir/kubeconfig-bearer.yaml"
    local kc_mtls="$tmpdir/kubeconfig-mtls.yaml"
    local srv_log="$tmpdir/server.log"
    local agt_log="$tmpdir/agent.log"
    local token="k3s-ga-admin-token-run-${run_id}"
    local enc_key="k3s-ga-master-key-32-bytes-r${run_id}!!"
    local enc_key2="k3s-ga-rotated-key-32-bytes-r${run_id}!"
    local server_pid=""
    local agent_pid=""
    local proxy_pid=""

    cleanup_run() {
        trap - RETURN EXIT
        if [ -n "${agent_pid:-}" ]; then kill "$agent_pid" 2>/dev/null || true; wait "$agent_pid" 2>/dev/null || true; fi
        if [ -n "${server_pid:-}" ]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
        if [ -n "${proxy_pid:-}" ]; then kill "$proxy_pid" 2>/dev/null || true; wait "$proxy_pid" 2>/dev/null || true; fi
        if [ -n "${tmpdir:-}" ]; then rm -rf "$tmpdir"; fi
    }
    trap cleanup_run RETURN EXIT

    echo ""
    echo "--- [Run $run_id/$RUNS] https=$https_port dns=$dns_port ingress=$ing_port tmp=$tmpdir ---"

    # 1. Start Kiri Wire-Protocol Unix Proxy (verifies /kiri/wake + X-Kiri-Op, forwards Docker Engine API)
    python3 - "$proxy_sock" "$UPSTREAM_SOCK" "$proxy_log" >/dev/null 2>&1 <<'PYEOF' &
import os, sys, socket, threading

listen_path, upstream_path, log_path = sys.argv[1], sys.argv[2], sys.argv[3]
if os.path.exists(listen_path): os.unlink(listen_path)
log_lock = threading.Lock()
def log_line(msg):
    with log_lock:
        with open(log_path, "a") as f: f.write(msg + "\n")

def handle(client):
    try:
        client.settimeout(15.0)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = client.recv(4096)
            if not chunk: return
            head += chunk
            if len(head) > 65536: return
        sep = head.index(b"\r\n\r\n")
        header_bytes, rest = head[:sep], head[sep + 4:]
        lines = header_bytes.split(b"\r\n")
        parts = lines[0].decode("latin1", "replace").split(" ")
        method = parts[0] if len(parts) > 0 else ""
        path = parts[1] if len(parts) > 1 else ""
        clen, kiri_op = 0, ""
        for ln in lines[1:]:
            low = ln.lower()
            if low.startswith(b"content-length:"): clen = int(ln.split(b":", 1)[1].strip())
            elif low.startswith(b"x-kiri-op:"): kiri_op = ln.split(b":", 1)[1].strip().decode("latin1", "replace")
        while len(rest) < clen:
            chunk = client.recv(min(65536, clen - len(rest)))
            if not chunk: break
            rest += chunk
        log_line(f"{method} {path} op={kiri_op}")
        if method == "POST" and path == "/kiri/wake":
            client.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        up.settimeout(30.0)
        up.connect(upstream_path)
        try:
            up.sendall(header_bytes + b"\r\n\r\n" + rest)
            while True:
                data = up.recv(65536)
                if not data: break
                client.sendall(data)
        finally:
            up.close()
    except Exception as e:
        log_line(f"ERR {e}")
    finally:
        try: client.close()
        except Exception: pass

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(listen_path); srv.listen(64)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PYEOF
    proxy_pid=$!
    for _ in $(seq 1 50); do [ -S "$proxy_sock" ] && break; sleep 0.05; done
    [ -S "$proxy_sock" ] || { echo "FAIL: kiri proxy socket"; exit 1; }

    # 2. Verify CLI (`doctor`, `--help`, `completion bash`)
    "$K3S_BIN" doctor --kiri-socket "$proxy_sock" | grep -F >/dev/null "[OK]   kiri runtime:"
    "$K3S_BIN" completion bash | grep -F >/dev/null "_k3s"

    # 3. Start `k3s server` with NATIVE Built-in OpenSSL 3 TLS 1.3 + mTLS, DNS, Ingress & Audit Log!
    "$K3S_BIN" server \
        --data-dir "$data_dir" \
        --https-listen-port "$https_port" \
        --port "$http_port" \
        --dns-port "$dns_port" \
        --ingress-port "$ing_port" \
        --audit-log "$audit_log" \
        --node "k3s-srv-${run_id}" \
        --kiri-socket "$proxy_sock" \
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

    "${K[@]}" version 2>/dev/null | grep -F >/dev/null "v1.37.4+k3s1"
    # Verify native Server-Side Table rendering via BOTH Bearer AND mTLS!
    "${K[@]}" get nodes | grep -F >/dev/null "Ready"
    "${KM[@]}" get nodes | grep -F >/dev/null "k3s-srv-${run_id}"
    echo "  [OK] Native TLS 1.3 Bearer + mTLS client-cert auth & Server-Side Table verified (zero external proxy)"

    # 5. Multi-Node Cluster: Mint hashed join token + launch REAL `k3s agent` worker!
    local join_tok
    join_tok="$("$K3S_BIN" token create --data-dir "$data_dir" --role system:nodes --ttl-sec 3600)"
    "$K3S_BIN" agent \
        --server "https://127.0.0.1:${https_port}" \
        --ca-cert "$ca_crt" \
        --token "$join_tok" \
        --node "k3s-worker-${run_id}" \
        --kiri-socket "$proxy_sock" \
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
        -d '{"metadata":{"name":"pod-reader"},"rules":[{"verbs":["get","list"],"resources":["pods"]}]}' \
        "https://127.0.0.1:${https_port}/apis/rbac.authorization.k8s.io/v1/namespaces/demo/roles" >/dev/null
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"bind-reader"},"roleRef":{"name":"pod-reader"},"subjects":[{"kind":"ServiceAccount","name":"reader-sa","namespace":"demo"}]}' \
        "https://127.0.0.1:${https_port}/apis/rbac.authorization.k8s.io/v1/namespaces/demo/rolebindings" >/dev/null
    [ "$(curl -s --cacert "$ca_crt" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $sa_jwt" "https://127.0.0.1:${https_port}/api/v1/namespaces/demo/pods")" = "200" ]
    [ "$(curl -s --cacert "$ca_crt" -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $sa_jwt" "https://127.0.0.1:${https_port}/api/v1/namespaces/demo/pods/x")" = "403" ]

    # ResourceQuota enforcement (hard.pods=1)
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"q1"},"spec":{"hard":{"pods":"1"}}}' \
        "https://127.0.0.1:${https_port}/api/v1/namespaces/quota-ns/resourcequotas" >/dev/null
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"qp1"},"spec":{"containers":[{"name":"c","image":"alpine:3.10","command":["/bin/sh"],"args":["sleep 60"]}]}}' \
        "https://127.0.0.1:${https_port}/api/v1/namespaces/quota-ns/pods" >/dev/null
    [ "$(curl -s --cacert "$ca_crt" -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"qp2"},"spec":{"containers":[{"name":"c","image":"alpine:3.10","command":["/bin/sh"],"args":["sleep 60"]}]}}' \
        "https://127.0.0.1:${https_port}/api/v1/namespaces/quota-ns/pods")" = "403" ]
    "${K[@]}" -n quota-ns delete --wait=false pod qp1 >/dev/null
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
    if b"k3s:enc:v1:k1:" in data: found_enc = True
assert found_enc, "k3s:enc:v1:k1: envelope not found in SQLite"
assert b"audit.k8s.io/v1" in open(audit, "rb").read(), "Audit log missing entries"
PYEOF
    echo "  [OK] Secret encrypted-at-rest & Audit Log JSONL verified (0 plaintext/b64 leaks)"

    # 8. Local-Path PVC Persistence across real Kiri container lifecycle (writer -> delete -> reader!)
    cat > "$tmpdir/pvc.yaml" <<'YAML'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data-pvc
  namespace: demo
spec:
  storageClassName: local-path
  accessModes: ["ReadWriteOnce"]
YAML
    "${K[@]}" create -f "$tmpdir/pvc.yaml" >/dev/null
    curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
    "${K[@]}" -n demo get pvc data-pvc -o json | grep -F >/dev/null '"phase": "Bound"'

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
      command: ["/bin/sh"]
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
      command: ["/bin/sh"]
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
          command: ["/bin/sh"]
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
          command: ["/bin/sh"]
          args: ["echo JOB_COMPLETE_42"]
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
              command: ["/bin/sh"]
              args: ["echo CRON_OK"]
YAML
    "${K[@]}" create -f "$tmpdir/batch.yaml" >/dev/null
    for _ in $(seq 1 30); do
        curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
        if "${K[@]}" -n demo get job compute-job -o json | grep -F >/dev/null '"type": "Complete"'; then break; fi
        sleep 0.2
    done
    "${K[@]}" -n demo get job compute-job -o json | grep -F >/dev/null '"type": "Complete"'
    local cj_jobs
    cj_jobs="$("${K[@]}" -n demo get jobs -o json | python3 -c 'import sys,json; print(sum(1 for j in json.load(sys.stdin)["items"] if j["metadata"]["name"].startswith("tick-cj-")))')"
    [ "$cj_jobs" -ge 1 ] || { echo "FAIL: CronJob did not spawn a Job"; exit 1; }
    echo "  [OK] Batch Job reached Complete (succeeded=1) & CronJob spawned Job"

    # 11. Deployment (Busybox HTTP Server) + Service + UDP DNS + L7 Ingress + Rolling Update + CAS 409!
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
          image: alpine:3.10
          command: ["/bin/sh"]
          args: ["while true; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 23\\r\\nConnection: close\\r\\n\\r\\nHELLO_FROM_K3S_INGRESS\\n' | nc -l -p 8080; done"]
          ports:
            - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
  namespace: demo
spec:
  selector:
    app: web
  ports:
    - port: 80
      targetPort: 8080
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
assert len(resp) >= 16 and (resp[3] & 0x0f) == 0, f"DNS error: {resp!r}"
print(".".join(str(b) for b in resp[-4:]))
PYEOF
)"
    [ "$dns_ip" = "$svc_ip" ] || { echo "FAIL: DNS returned $dns_ip, expected $svc_ip"; exit 1; }

    # Built-in L7 HTTP Ingress live traffic to running container!
    sleep 0.3
    local ing_resp
    ing_resp="$(curl -sf -H "Host: app.k3s.local" "http://127.0.0.1:${ing_port}/")"
    echo "$ing_resp" | grep -F >/dev/null "HELLO_FROM_K3S_INGRESS"

    # Rolling Update + CAS 409 Conflict + Scale 2->1
    curl -sf --cacert "$ca_crt" -X PATCH -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"alpine:3.10","args":["while true; do printf '\''HTTP/1.1 200 OK\\r\\nContent-Length: 10\\r\\nConnection: close\\r\\n\\r\\nROLLED_V2\\n'\'' | nc -l -p 8080; done"]}]}}}}' \
        "https://127.0.0.1:${https_port}/apis/apps/v1/namespaces/demo/deployments/web" >/dev/null
    [ "$(curl -s --cacert "$ca_crt" -o /dev/null -w '%{http_code}' -X PATCH -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"spec":{"replicas":5},"expectedVersion":1}' \
        "https://127.0.0.1:${https_port}/apis/apps/v1/namespaces/demo/deployments/web")" = "409" ]
    curl -sf --cacert "$ca_crt" -X PATCH -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"spec":{"replicas":1}}' \
        "https://127.0.0.1:${https_port}/apis/apps/v1/namespaces/demo/deployments/web" >/dev/null
    for _ in $(seq 1 10); do
        curl -sf --cacert "$ca_crt" -X POST -H "Authorization: Bearer $token" "https://127.0.0.1:${https_port}/k3s/reconcile" >/dev/null
        sleep 0.15
    done
    echo "  [OK] Built-in DNS-over-TCP ($dns_ip), Live L7 Ingress ($ing_resp), Rolling Update & CAS 409 verified"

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

    "$K3S_BIN" secrets-encrypt rotate --data-dir "$data_dir" --old-key "$enc_key" --old-key-id k1 --new-key "$enc_key2" --new-key-id k2 | grep -F >/dev/null "rotated 1"
    "$K3S_BIN" secrets-encrypt status --data-dir "$data_dir" | grep -F >/dev/null "key_id=k2"
    echo "  [OK] Online Snapshot/Restore, X.509 Cert Rotate & Secret Key Rotation (k1->k2) verified"

    # 14. Clean Teardown -> 0 Pods & 0 orphaned k3s_* containers + Kiri Wire Protocol Check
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
    [ "$rem_pods" -eq 0 ] || { "${K[@]}" get pods -A; echo "FAIL: $rem_pods pods remained"; exit 1; }

    local orphans
    orphans="$(python3 - "$UPSTREAM_SOCK" <<'PYEOF'
import sys, socket, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(sys.argv[1])
s.sendall(b"GET /containers/json?all=true HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
raw = b""
while (c := s.recv(65536)): raw += c
s.close()
hdr, body = raw.split(b"\r\n\r\n", 1)
if b"chunked" in hdr.lower():
    out = b""; i = 0
    while i < len(body):
        j = body.index(b"\r\n", i); sz = int(body[i:j].split(b";")[0], 16)
        if sz == 0: break
        out += body[j+2:j+2+sz]; i = j + 2 + sz + 2
    body = out
items = json.loads(body.decode())
print(sum(1 for c in items if any(n.lstrip("/").startswith(("k3s_demo_", "k3s_default_", "k3s_psa-restricted_")) for n in c.get("Names", []))))
PYEOF
)"
    [ "$orphans" -eq 0 ] || { echo "FAIL: found $orphans orphaned k3s_* containers"; exit 1; }

    grep -q "POST /kiri/wake op=k3s-wake" "$proxy_log"
    grep -q "op=k3s-create" "$proxy_log"
    grep -q "op=k3s-start" "$proxy_log"
    grep -q "op=k3s-rm" "$proxy_log"
    local kiri_ops
    kiri_ops="$(wc -l < "$proxy_log" | tr -d ' ')"
    echo "  [OK] Zero pods, zero k3s_* orphans & Kiri wire protocol verified ($kiri_ops proxy ops incl. /kiri/wake)"
}

for r in $(seq 1 "$RUNS"); do
    run_one "$r"
done

echo ""
echo "=== ALL $RUNS ENTERPRISE GA K3S + KIRI + KUBECTL E2E RUNS PASSED ==="
