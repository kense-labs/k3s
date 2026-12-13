#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KK3S_BIN="${KK3S_BIN:-$ROOT/build/kk3s}"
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
if [ ! -x "$KK3S_BIN" ]; then
    echo "FATAL: kk3s binary not found at $KK3S_BIN (run make build first)" >&2
    exit 1
fi
if [ ! -S "$UPSTREAM_SOCK" ]; then
    echo "FATAL: upstream container socket not found at $UPSTREAM_SOCK" >&2
    exit 1
fi

echo "=== KK3s Live E2E Suite (runs=$RUNS) ==="
echo "kk3s:     $KK3S_BIN ($("$KK3S_BIN" version))"
echo "kubectl:  $KCTL ($("$KCTL" version --client 2>/dev/null | head -n 1))"
echo "upstream: $UPSTREAM_SOCK"

run_one() {
    local run_id="$1"
    local port=$((16440 + run_id))
    local tls_port=$((17440 + run_id))
    local tmpdir
    tmpdir="$(mktemp -d "/tmp/kk3s-e2e-r${run_id}-XXXXXX")"
    local proxy_sock="$tmpdir/kiri-proxy.sock"
    local proxy_log="$tmpdir/kiri-ops.log"
    local db_file="$tmpdir/kk3s.db"
    local kubeconfig="$tmpdir/kubeconfig.yaml"
    local server_log="$tmpdir/server.log"
    local token="kk3s-e2e-token-run-${run_id}"
    local enc_key="kk3s-e2e-master-key-32-bytes-${run_id}!!"
    local server_pid=""
    local proxy_pid=""
    local tls_pid=""

    cleanup_run() {
        trap - RETURN EXIT
        if [ -n "${tls_pid:-}" ]; then kill "$tls_pid" 2>/dev/null || true; wait "$tls_pid" 2>/dev/null || true; fi
        if [ -n "${server_pid:-}" ]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
        if [ -n "${proxy_pid:-}" ]; then kill "$proxy_pid" 2>/dev/null || true; wait "$proxy_pid" 2>/dev/null || true; fi
        if [ -n "${tmpdir:-}" ]; then rm -rf "$tmpdir"; fi
    }
    trap cleanup_run RETURN EXIT

    echo ""
    echo "--- [Run $run_id/$RUNS] port=$port tmp=$tmpdir ---"

    # 1. Start Kiri Wire-Protocol Unix Proxy (handles /kiri/wake + logs X-Kiri-Op, forwards Docker Engine API)
    python3 - "$proxy_sock" "$UPSTREAM_SOCK" "$proxy_log" >/dev/null 2>&1 <<'PYEOF' &
import os, sys, socket, threading

listen_path, upstream_path, log_path = sys.argv[1], sys.argv[2], sys.argv[3]
if os.path.exists(listen_path):
    os.unlink(listen_path)
log_lock = threading.Lock()

def log_line(msg):
    with log_lock:
        with open(log_path, "a") as f:
            f.write(msg + "\n")

def handle(client):
    try:
        client.settimeout(15.0)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = client.recv(4096)
            if not chunk:
                return
            head += chunk
            if len(head) > 65536:
                return
        sep = head.index(b"\r\n\r\n")
        header_bytes = head[:sep]
        rest = head[sep + 4:]
        lines = header_bytes.split(b"\r\n")
        req_line = lines[0].decode("latin1", "replace")
        parts = req_line.split(" ")
        method = parts[0] if len(parts) > 0 else ""
        path = parts[1] if len(parts) > 1 else ""
        clen = 0
        kiri_op = ""
        for ln in lines[1:]:
            low = ln.lower()
            if low.startswith(b"content-length:"):
                clen = int(ln.split(b":", 1)[1].strip())
            elif low.startswith(b"x-kiri-op:"):
                kiri_op = ln.split(b":", 1)[1].strip().decode("latin1", "replace")
        while len(rest) < clen:
            chunk = client.recv(min(65536, clen - len(rest)))
            if not chunk:
                break
            rest += chunk

        log_line(f"{method} {path} op={kiri_op}")

        # Kiri-native wake endpoint (crates/kiri/src/daemon/api.rs)
        if method == "POST" and path == "/kiri/wake":
            client.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return

        # Forward Docker Engine API request to live container socket
        up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        up.settimeout(30.0)
        up.connect(upstream_path)
        try:
            up.sendall(header_bytes + b"\r\n\r\n" + rest)
            while True:
                data = up.recv(65536)
                if not data:
                    break
                client.sendall(data)
        finally:
            up.close()
    except Exception as e:
        log_line(f"ERR {e}")
    finally:
        try:
            client.close()
        except Exception:
            pass

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(listen_path)
srv.listen(64)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PYEOF
    proxy_pid=$!

    for _ in $(seq 1 50); do
        [ -S "$proxy_sock" ] && break
        sleep 0.05
    done
    [ -S "$proxy_sock" ] || { echo "FAIL: kiri proxy socket did not appear"; exit 1; }

    # 2. Verify `kk3s doctor` through Kiri proxy
    "$KK3S_BIN" doctor --kiri-socket "$proxy_sock" | grep -F >/dev/null "[OK]   kiri runtime:"

    # 3. Start kk3s server
    "$KK3S_BIN" server \
        --port "$port" \
        --db "$db_file" \
        --node "kk3s-e2e-n${run_id}" \
        --kiri-socket "$proxy_sock" \
        --token "$token" \
        --enc-key "$enc_key" \
        --tick-ms 300 >"$server_log" 2>&1 &
    server_pid=$!

    for _ in $(seq 1 60); do
        if curl -sf "http://127.0.0.1:${port}/healthz" | grep -F >/dev/null "ok"; then
            break
        fi
        sleep 0.05
    done
    curl -sf "http://127.0.0.1:${port}/healthz" | grep -F >/dev/null "ok" || { cat "$server_log"; echo "FAIL: server /healthz"; exit 1; }
    curl -sf "http://127.0.0.1:${port}/readyz" | grep -F >/dev/null "ok"

    # 4. Ephemeral loopback TLS terminator (kubectl v1.37 only sends Bearer tokens over HTTPS)
    openssl req -x509 -newkey rsa:2048 -keyout "$tmpdir/tls.key" -out "$tmpdir/tls.crt" \
        -days 1 -nodes -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" 2>/dev/null
    local ca_b64
    ca_b64="$(base64 < "$tmpdir/tls.crt" | tr -d '\r\n')"
    python3 - "$tls_port" "$port" "$tmpdir/tls.crt" "$tmpdir/tls.key" >/dev/null 2>&1 <<'PYEOF' &
import sys, socket, ssl, threading
listen_port, backend_port, cert, key = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port))
srv.listen(64)

def pipe(src, dst):
    try:
        while True:
            d = src.recv(65536)
            if not d: break
            dst.sendall(d)
    except Exception:
        pass
    finally:
        try: dst.shutdown(socket.SHUT_WR)
        except Exception: pass

def handle(raw_cli):
    cli = None
    up = None
    try:
        cli = ctx.wrap_socket(raw_cli, server_side=True)
        up = socket.create_connection(("127.0.0.1", backend_port), timeout=10.0)
        t1 = threading.Thread(target=pipe, args=(cli, up), daemon=True)
        t2 = threading.Thread(target=pipe, args=(up, cli), daemon=True)
        t1.start(); t2.start()
        t1.join(); t2.join()
    except Exception:
        pass
    finally:
        for s in (cli, up, raw_cli):
            if s:
                try: s.close()
                except Exception: pass

while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PYEOF
    tls_pid=$!
    for _ in $(seq 1 40); do
        if curl -sf --cacert "$tmpdir/tls.crt" "https://127.0.0.1:${tls_port}/healthz" | grep -F >/dev/null "ok"; then
            break
        fi
        sleep 0.05
    done

    # Generate verified TLS kubeconfig & test real kubectl v1.37.0
    "$KK3S_BIN" kubeconfig --server "https://127.0.0.1:${tls_port}" --token "$token" --ca-data "$ca_b64" > "$kubeconfig"
    local K=("$KCTL" --kubeconfig "$kubeconfig")

    "${K[@]}" version 2>/dev/null | grep -F >/dev/null "v1.37.4+kk3s1"
    "${K[@]}" get nodes | grep -F >/dev/null "kk3s-e2e-n${run_id}"
    "${K[@]}" get nodes -o json | grep -F >/dev/null "kiri://"
    echo "  [OK] kubectl version & get nodes (Ready, kiri://)"

    # 5. Auth & RBAC checks (401 unauth, viewer JWT 200 GET pods / 403 GET secrets / 403 DELETE pods)
    local st_unauth
    st_unauth="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port}/api/v1/nodes")"
    [ "$st_unauth" = "401" ] || { echo "FAIL: expected 401 unauth, got $st_unauth"; exit 1; }

    local viewer_jwt
    viewer_jwt="$(python3 - "$token" <<'PYEOF'
import sys, json, base64, hmac, hashlib, time
sec = sys.argv[1].encode()
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
h = b64u(json.dumps({"alg":"HS256","typ":"JWT"}, separators=(",",":")).encode())
p = b64u(json.dumps({"sub":"alice","role":"viewer","exp":int(time.time())+3600}, separators=(",",":")).encode())
sig = b64u(hmac.new(sec, f"{h}.{p}".encode(), hashlib.sha256).digest())
print(f"{h}.{p}.{sig}")
PYEOF
)"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $viewer_jwt" "http://127.0.0.1:${port}/api/v1/pods")" = "200" ]
    [ "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $viewer_jwt" "http://127.0.0.1:${port}/api/v1/namespaces/default/secrets")" = "403" ]
    [ "$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $viewer_jwt" "http://127.0.0.1:${port}/api/v1/namespaces/default/pods/nonexistent")" = "403" ]
    echo "  [OK] Auth 401 & RBAC viewer JWT 200/403/403"

    # 6. Namespaces + PodSecurity Admission (restricted namespace blocks privileged pod)
    "${K[@]}" create namespace demo >/dev/null
    "${K[@]}" get namespaces | grep "demo" >/dev/null

    curl -sf -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"secure-ns","labels":{"pod-security.kubernetes.io/enforce":"restricted"}}}' \
        "http://127.0.0.1:${port}/api/v1/namespaces" >/dev/null
    local st_priv
    st_priv="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"metadata":{"name":"evil-pod"},"spec":{"containers":[{"name":"c","image":"alpine:3.10","securityContext":{"privileged":true}}]}}' \
        "http://127.0.0.1:${port}/api/v1/namespaces/secure-ns/pods")"
    [ "$st_priv" = "403" ] || { echo "FAIL: expected 403 PSA restricted, got $st_priv"; exit 1; }
    echo "  [OK] Namespace demo & PSA restricted rejection (403)"

    # 7. ConfigMap + Encrypted-at-Rest Secret via real kubectl
    "${K[@]}" -n demo create configmap app-cfg --from-literal=GREET=hi-kboot >/dev/null
    "${K[@]}" -n demo create secret generic app-sec --from-literal=API_KEY="secret-r${run_id}-9988" >/dev/null

    local expected_b64
    expected_b64="$(printf '%s' "secret-r${run_id}-9988" | base64)"
    "${K[@]}" -n demo get secret app-sec -o json | grep -F >/dev/null "$expected_b64"

    # Prove 0 plaintext or raw base64 secret bytes in SQLite DB/WAL files!
    python3 - "$db_file" "secret-r${run_id}-9988" "$expected_b64" <<'PYEOF'
import sys, os, glob
db, plain, b64 = sys.argv[1], sys.argv[2].encode(), sys.argv[3].encode()
found_enc = False
for p in glob.glob(db + "*"):
    data = open(p, "rb").read()
    assert plain not in data, f"LEAK: plaintext secret found in {p}"
    assert b64 not in data, f"LEAK: base64 secret found in {p}"
    if b"kk3s:enc:v1:k1:" in data:
        found_enc = True
assert found_enc, "Encrypted envelope kk3s:enc:v1:k1: not found in SQLite DB!"
PYEOF
    echo "  [OK] Secret encrypted-at-rest verified (0 plaintext/b64 leaks in SQLite + WAL)"

    # 8. Real alpine:3.10 Pod via kubectl consuming ConfigMap + decrypted Secret
    cat > "$tmpdir/pod.yaml" <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: live-pod
  namespace: demo
  labels:
    app: live
spec:
  containers:
    - name: main
      image: alpine:3.10
      command: ["/bin/sh"]
      args: ["echo LIVE_E2E:$GREET:$API_KEY && sleep 60"]
      envFrom:
        - configMapRef:
            name: app-cfg
        - secretRef:
            name: app-sec
      ports:
        - containerPort: 8080
YAML
    "${K[@]}" create --validate=false -f "$tmpdir/pod.yaml" >/dev/null
    curl -sf -X POST -H "Authorization: Bearer $token" "http://127.0.0.1:${port}/kk3s/reconcile" >/dev/null

    for _ in $(seq 1 20); do
        if [ "$("${K[@]}" -n demo get pod live-pod -o jsonpath='{.status.phase}' 2>/dev/null || true)" = "Running" ]; then
            break
        fi
        sleep 0.2
    done
    "${K[@]}" -n demo get pod live-pod -o custom-columns=NAME:.metadata.name,STATUS:.status.phase --no-headers | grep -F >/dev/null "Running"

    sleep 0.3
    local pod_logs
    pod_logs="$("${K[@]}" -n demo logs live-pod)"
    echo "$pod_logs" | grep -F >/dev/null "LIVE_E2E:hi-kboot:secret-r${run_id}-9988"

    local exec_out
    exec_out="$(curl -sf -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" -d '{"cmd":"uname -s"}' "http://127.0.0.1:${port}/api/v1/namespaces/demo/pods/live-pod/exec")"
    echo "$exec_out" | grep -F >/dev/null "Linux"
    echo "  [OK] Live alpine:3.10 Pod Running, logs verified ($pod_logs), exec uname=$(echo "$exec_out" | tr -d '\r\n')"

    # 9. Deployment (replicas=2) + Service + Endpoints + CAS 409 + Scale 2->1
    cat > "$tmpdir/deploy.yaml" <<'YAML'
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
          args: ["echo WEB_OK && sleep 60"]
          ports:
            - containerPort: 80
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
      targetPort: 80
YAML
    "${K[@]}" create --validate=false -f "$tmpdir/deploy.yaml" >/dev/null
    curl -sf -X POST -H "Authorization: Bearer $token" "http://127.0.0.1:${port}/kk3s/reconcile" >/dev/null
    curl -sf -X POST -H "Authorization: Bearer $token" "http://127.0.0.1:${port}/kk3s/reconcile" >/dev/null

    local web_running
    web_running="$("${K[@]}" -n demo get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase --no-headers | grep -c "^web-.*Running" || true)"
    [ "$web_running" -eq 2 ] || { "${K[@]}" -n demo get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase; echo "FAIL: expected 2 Running web pods, got $web_running"; exit 1; }

    local ep_json
    ep_json="$("${K[@]}" -n demo get endpoints web-svc -o json)"
    local ip_count
    ip_count="$(python3 -c 'import sys,json; d=json.loads(sys.argv[1]); ss=d.get("subsets",[]); print(len(ss[0].get("addresses",[])) if ss else 0)' "$ep_json")"
    [ "$ip_count" -eq 2 ] || { echo "FAIL: expected 2 Endpoint IPs, got $ip_count ($ep_json)"; exit 1; }

    # Scale 2 -> 1 via PATCH, then verify stale CAS expectedVersion returns 409 Conflict!
    curl -sf -X PATCH -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"spec":{"replicas":1}}' \
        "http://127.0.0.1:${port}/apis/apps/v1/namespaces/demo/deployments/web" >/dev/null
    local st_cas
    st_cas="$(curl -s -o /dev/null -w '%{http_code}' -X PATCH -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"spec":{"replicas":3},"expectedVersion":1}' \
        "http://127.0.0.1:${port}/apis/apps/v1/namespaces/demo/deployments/web")"
    [ "$st_cas" = "409" ] || { echo "FAIL: expected 409 CAS conflict, got $st_cas"; exit 1; }

    curl -sf -X POST -H "Authorization: Bearer $token" "http://127.0.0.1:${port}/kk3s/reconcile" >/dev/null
    curl -sf -X POST -H "Authorization: Bearer $token" "http://127.0.0.1:${port}/kk3s/reconcile" >/dev/null
    web_running="$("${K[@]}" -n demo get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase --no-headers | grep -c "^web-.*Running" || true)"
    [ "$web_running" -eq 1 ] || { "${K[@]}" -n demo get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase; echo "FAIL: expected 1 Running web pod after scale, got $web_running"; exit 1; }
    echo "  [OK] Deployment 2->1 scale, 2 real Endpoint IPs, CAS 409 Conflict verified"

    # 10. Watch NDJSON + Observability (/metrics, /kk3s/ddd)
    curl -sf -H "Authorization: Bearer $token" "http://127.0.0.1:${port}/api/v1/watch/namespaces/demo/pods" | grep -F >/dev/null '"type":"ADDED"'
    curl -sf "http://127.0.0.1:${port}/metrics" | grep -F >/dev/null "kk3s_apiserver_requests_total"
    curl -sf "http://127.0.0.1:${port}/kk3s/ddd" | grep -F >/dev/null '"bounded_contexts"'
    echo "  [OK] Watch NDJSON, /metrics, and /kk3s/ddd verified"

    # 11. Delete Pod & Deployment -> Finalizer-gated Kiri container removal -> 0 Pods & 0 orphaned kk3s_* containers
    "${K[@]}" -n demo delete --wait=false pod live-pod >/dev/null
    "${K[@]}" -n demo delete --wait=false deployment web >/dev/null
    curl -sf -X POST -H "Authorization: Bearer $token" "http://127.0.0.1:${port}/kk3s/reconcile" >/dev/null
    curl -sf -X POST -H "Authorization: Bearer $token" "http://127.0.0.1:${port}/kk3s/reconcile" >/dev/null

    local rem_pods
    rem_pods="$(curl -sf -H "Authorization: Bearer $token" "http://127.0.0.1:${port}/api/v1/namespaces/demo/pods" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["items"]))')"
    [ "$rem_pods" -eq 0 ] || { echo "FAIL: expected 0 pods in demo after cleanup, got $rem_pods"; exit 1; }

    local orphans
    orphans="$(python3 - "$UPSTREAM_SOCK" <<'PYEOF'
import sys, socket, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(b"GET /containers/json?all=true HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
raw = b""
while True:
    c = s.recv(65536)
    if not c: break
    raw += c
s.close()
body = raw.split(b"\r\n\r\n", 1)[1]
# handle chunked if present
if b"Transfer-Encoding: chunked" in raw.split(b"\r\n\r\n", 1)[0]:
    out = b""
    i = 0
    while i < len(body):
        j = body.index(b"\r\n", i)
        sz = int(body[i:j].split(b";")[0], 16)
        if sz == 0: break
        out += body[j+2:j+2+sz]
        i = j + 2 + sz + 2
    body = out
items = json.loads(body.decode())
kk = [c["Names"][0] for c in items if any(n.lstrip("/").startswith("kk3s_") for n in c.get("Names", []))]
print(len(kk))
PYEOF
)"
    [ "$orphans" -eq 0 ] || { echo "FAIL: found $orphans orphaned kk3s_* containers!"; exit 1; }

    # 12. Verify Kiri wire protocol (/kiri/wake + X-Kiri-Op headers)
    grep -q "POST /kiri/wake op=kk3s-wake" "$proxy_log"
    grep -q "op=kk3s-create" "$proxy_log"
    grep -q "op=kk3s-start" "$proxy_log"
    grep -q "op=kk3s-logs" "$proxy_log"
    grep -q "op=kk3s-exec-create" "$proxy_log"
    grep -q "op=kk3s-rm" "$proxy_log"
    local kiri_calls
    kiri_calls="$(wc -l < "$proxy_log" | tr -d ' ')"
    echo "  [OK] Finalizer cleanup (0 pods, 0 kk3s_* orphans) & Kiri wire protocol verified ($kiri_calls proxy ops incl. /kiri/wake)"
}

for r in $(seq 1 "$RUNS"); do
    run_one "$r"
done

echo ""
echo "=== ALL $RUNS LIVE KIRI + KUBECTL E2E RUNS PASSED ==="
