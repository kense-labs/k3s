#!/usr/bin/env bash
# Eight local integration scenarios use unmodified upstream manifests.
# Running the upstream Go test code is a separate validation step.
#   1. validatecluster   (2-node server+agent, ClusterIP, NodePort, LoadBalancer, Ingress, DaemonSet, DNS, kubectl exec, Local-Path PVC/PV)
#   2. basics+storage    (version, check-config, k3s kubectl, StorageClass, PV, volume-test.yaml, auth can-i)
#   3. token+bootstrap   (create --ttl=0/2s/10m, list, delete, auto-expiry, rotate, agent auth)
#   4. secretsencryption (secrets.yaml, zero-plaintext SQLite, prepare/rotate/reencrypt/rotate-keys, disable/enable)
#   5. snapshotrestore   (etcd-snapshot save/ls/delete/prune + traversal block + server --cluster-reset restore)
#   6. cacerts+rotation  (certificate check, rotate preserving CA, rotate-ca replacing CA & leaves)
#   7. hardened          (PSA restricted, audit-log, hardened-ingress.yaml Downward API + named port + NodePort + Ingress, hardened-netpol.yaml)
#   8. startup+scale     (--config YAML, --with-node-id, --node-label, --node-taint, --node-external-ip, --write-kubeconfig, multi-ns scale + GC)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
K3S_GO_ROOT="${K3S_GO_ROOT:-$ROOT_DIR/../k3s-go}"
K3S_GO_RES="$(cd "$K3S_GO_ROOT/tests/docker/resources" && pwd)"
K3S_GO_E2E_RES="$(cd "$K3S_GO_ROOT/tests/e2e/amd64_resource_files" && pwd)"
K3S_BIN="${K3S_BIN:-$ROOT_DIR/build/k3s}"
release=$(awk -F'"' '/^[[:space:]]*version[[:space:]]*=/ {print $2; exit}' "$ROOT_DIR/k.kcl")
[[ "$release" =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]] || { echo "Invalid k.kcl version" >&2; exit 1; }
expected_version="v${release}+k3s1"
RUNS="${RUNS:-1}"

if [[ ! -x "$K3S_BIN" ]]; then
  echo "Building $K3S_BIN ..."
  (cd "$ROOT_DIR" && make build)
fi

if ! command -v kubectl >/dev/null 2>&1; then
  echo "FAIL: kubectl not found on PATH" >&2
  exit 1
fi

PIDS=()
WORK_DIRS=()

cleanup_all() {
  for p in "${PIDS[@]:-}"; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  PIDS=()
  for d in "${WORK_DIRS[@]:-}"; do
    rm -rf "$d" 2>/dev/null || true
  done
  WORK_DIRS=()
}
trap cleanup_all EXIT

stop_procs() {
  for p in "${PIDS[@]:-}"; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  PIDS=()
}

assert_grep() {
  local pat="$1"
  shift
  local out
  out="$("$@")"
  if ! grep -qE "$pat" <<<"$out"; then
    echo "FAIL: pattern '$pat' not found in output of: $*" >&2
    printf "%s\n" "$out" >&2
    return 1
  fi
}

wait_ready() {
  local kc="$1"
  for _ in $(seq 1 60); do
    if kubectl --kubeconfig "$kc" get --raw /readyz 2>/dev/null | grep -q "^ok$"; then
      return 0
    fi
    sleep 0.25
  done
  echo "FAIL: API server did not become ready ($kc)" >&2
  if [[ -f "${kc%/*}/server.log" ]]; then tail -20 "${kc%/*}/server.log" >&2; fi
  return 1
}

# A cold OCI blob fetch can take up to 300 seconds. Allow time for
# unpacking and scheduling. Stop waiting for a named Pod when it terminates.
readonly cold_start_seconds=360

wait_pods_running() {
  local kc="$1" ns="$2" sel="$3" want="$4"
  local deadline=$((SECONDS + cold_start_seconds))
  while (( SECONDS < deadline )); do
    local cnt
    cnt=$(kubectl --kubeconfig "$kc" -n "$ns" get pods -l "$sel" --field-selector=status.phase=Running -o name 2>/dev/null | grep -c "^pod/" || true)
    if [[ "$cnt" -ge "$want" ]]; then
      return 0
    fi
    sleep 0.5
  done
  echo "FAIL: expected $want Running pods for $ns/$sel, got:" >&2
  kubectl --kubeconfig "$kc" -n "$ns" get pods -o wide >&2 || true
  return 1
}

wait_pod_running() {
  local kc="$1" ns="$2" name="$3"
  local deadline=$((SECONDS + cold_start_seconds))
  while (( SECONDS < deadline )); do
    local ph
    ph=$(kubectl --kubeconfig "$kc" -n "$ns" get pod "$name" -o jsonpath='{.status.phase}' 2>/dev/null || true)
    case "$ph" in
      Running) return 0 ;;
      Failed|Succeeded) break ;;
    esac
    sleep 0.5
  done
  echo "FAIL: pod $ns/$name did not reach Running" >&2
  kubectl --kubeconfig "$kc" -n "$ns" get pod "$name" -o json >&2 || true
  return 1
}

wait_pod_gone() {
  local kc="$1" ns="$2" name="$3"
  for _ in $(seq 1 60); do
    if ! kubectl --kubeconfig "$kc" -n "$ns" get pod "$name" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "FAIL: pod $ns/$name was not finalized/purged" >&2
  return 1
}

cri_remaining() {
  python3 -B "$ROOT_DIR/tests/cri_inventory.py" "$1"
}

"$K3S_BIN" doctor --container-runtime-endpoint "${K3S_TEST_CRI:?use run_cri_e2e.py}"

run_one_pass() {
  local pass="$1"
  local base_port=$((28440 + pass * 20))
  echo "================================================================="
  echo "=== k3s-go Enterprise GA Parity E2E — Run $pass / $RUNS ==="
  echo "================================================================="

  # -------------------------------------------------------------------------
  # SUITE 1 & 2: validatecluster + basics + localstorage (2-node cluster!)
  # -------------------------------------------------------------------------
  echo "[Suite 1 & 2] validatecluster + basics + localstorage (multi-node + real k3s-go YAMLs)..."
  local d1
  d1="$(mktemp -d /tmp/k3s-ga-s1-XXXXXX)"
  WORK_DIRS+=("$d1")
  local srv_node="ga-srv-p${pass}"
  local agt_node="ga-agt-p${pass}"
  local p_https=$((base_port + 1))
  local p_dns=${K3S_TEST_DNS_PORT:-$((base_port + 2))}
  local p_ing=$((base_port + 3))
  local tok="ga-secret-token-${pass}"
  local kc="$d1/kubeconfig.yaml"

  "$K3S_BIN" --version | grep -Fq "k3s $expected_version " || {
    echo "Expected k3s $expected_version from k.kcl" >&2
    return 1
  }
  assert_grep "STATUS: pass" "$K3S_BIN" check-config --container-runtime-endpoint "$K3S_TEST_CRI"

  # This local fixture asserts the loopback LoadBalancer address below.
  "$K3S_BIN" server --node-ip 127.0.0.1 --container-runtime-endpoint "$K3S_TEST_CRI" \
    --data-dir "$d1" \
    --https-listen-port "$p_https" \
    --dns-port "$p_dns" \
    --ingress-port "$p_ing" \
    --node "$srv_node" \
    --token "$tok" \
    --tick-ms 250 \
    >"$d1/server.log" 2>&1 &
  PIDS+=($!)
  wait_ready "$kc"

  # Join second worker node (`k3s agent`) using a generated join token!
  local join_tok
  join_tok="$("$K3S_BIN" token create --node "$agt_node" --data-dir "$d1" --ttl=10m --description="s1-agent")"
  "$K3S_BIN" agent --node-ip 127.0.0.1 --container-runtime-endpoint "$K3S_TEST_CRI" \
    --server "https://127.0.0.1:${p_https}" \
    --token "$join_tok" \
    --ca-cert "$d1/tls/server-ca.crt" \
    --node "$agt_node" \
    --tick-ms 250 \
    >"$d1/agent.log" 2>&1 &
  PIDS+=($!)

  for _ in $(seq 1 40); do
    if [[ "$(kubectl --kubeconfig "$kc" get nodes -o name | wc -l | tr -d ' ')" -ge 2 ]]; then
      break
    fi
    sleep 0.25
  done
  assert_grep "$srv_node" kubectl --kubeconfig "$kc" get nodes
  assert_grep "$agt_node" kubectl --kubeconfig "$kc" get nodes

  # Basics: `k3s kubectl`, StorageClass `local-path`, `auth can-i`
  assert_grep "local-path" env KUBECONFIG="$kc" "$K3S_BIN" kubectl get sc
  [[ "$(kubectl --kubeconfig "$kc" auth can-i get pods)" == "yes" ]]

  # Apply REAL unmodified k3s-go manifests!
  kubectl --kubeconfig "$kc" apply -f "$K3S_GO_RES/clusterip.yaml" >/dev/null
  kubectl --kubeconfig "$kc" apply -f "$K3S_GO_RES/nodeport.yaml" >/dev/null
  kubectl --kubeconfig "$kc" apply -f "$K3S_GO_E2E_RES/loadbalancer.yaml" >/dev/null
  kubectl --kubeconfig "$kc" apply -f "$K3S_GO_RES/ingress.yaml" >/dev/null
  kubectl --kubeconfig "$kc" apply -f "$K3S_GO_RES/daemonset.yaml" >/dev/null
  kubectl --kubeconfig "$kc" apply -f "$K3S_GO_RES/dnsutils.yaml" >/dev/null
  kubectl --kubeconfig "$kc" apply -f "$K3S_GO_E2E_RES/local-path-provisioner.yaml" >/dev/null
  kubectl --kubeconfig "$kc" apply -f "$K3S_GO_RES/volume-test.yaml" >/dev/null

  wait_pods_running "$kc" default "k8s-app=nginx-app-clusterip" 2
  wait_pods_running "$kc" default "k8s-app=nginx-app-nodeport" 2
  wait_pods_running "$kc" default "k8s-app=nginx-app-loadbalancer" 2
  wait_pods_running "$kc" default "k8s-app=nginx-app-ingress" 2
  wait_pods_running "$kc" default "k8s-app=test-daemonset" 2
  wait_pod_running "$kc" default "dnsutils"
  wait_pod_running "$kc" default "volume-test"
  wait_pod_running "$kc" kube-system "volume-test"

  # kubectl wait --for=condition=Available on Deployment
  kubectl --kubeconfig "$kc" wait --for=condition=Available --timeout=10s deployment/test-clusterip >/dev/null

  # Wait briefly for endpoints + L4 proxy listener sync
  sleep 1

  # 1a. ClusterIP traffic via K8s Service Proxy + DNS resolution
  local cip_body cip_host
  cip_body="$(kubectl --kubeconfig "$kc" get --raw /api/v1/namespaces/default/services/nginx-clusterip-svc:80/proxy/index.html)"
  if ! grep -q "Welcome to nginx!" <<<"$cip_body"; then
    echo "FAIL: ClusterIP proxy returned unexpected index.html" >&2
    kubectl --kubeconfig "$kc" logs -l k8s-app=nginx-app-clusterip --tail=8 >&2 || true
    return 1
  fi
  cip_host="$(kubectl --kubeconfig "$kc" get --raw /api/v1/namespaces/default/services/nginx-clusterip-svc:80/proxy/name.html | tr -d '\r\n')"
  if ! grep -q "test-clusterip-" <<<"$cip_host"; then
    echo "FAIL: ClusterIP proxy returned an unexpected Pod hostname" >&2
    return 1
  fi

  # 1b. NodePort live TCP traffic on :30096 hitting BOTH pod hostnames round-robin!
  local np_port
  np_port="$(kubectl --kubeconfig "$kc" get svc nginx-nodeport-svc -o jsonpath='{.spec.ports[0].nodePort}')"
  [[ "$np_port" == "30096" ]]
  local seen_hosts=""
  for _ in $(seq 1 8); do
    local h
    h="$(curl -sf --max-time 3 "http://127.0.0.1:${np_port}/name.html" | tr -d '\r\n')"
    echo "$h" | grep -q "test-nodeport-"
    seen_hosts+="$h"$'\n'
  done
  local uniq_np
  uniq_np="$(printf "%s" "$seen_hosts" | sort -u | grep -c "test-nodeport-")"
  [[ "$uniq_np" -ge 2 ]]

  # 1c. LoadBalancer status & live traffic through its allocated NodePort
  local lb_ip lb_np
  lb_ip="$(kubectl --kubeconfig "$kc" get svc nginx-loadbalancer-svc -o jsonpath='{.status.loadBalancer.ingress[0].ip}')"
  lb_np="$(kubectl --kubeconfig "$kc" get svc nginx-loadbalancer-svc -o jsonpath='{.spec.ports[0].nodePort}')"
  [[ "$lb_ip" == "127.0.0.1" ]]
  assert_grep "Welcome to nginx!" curl -sf --max-time 3 "http://127.0.0.1:${lb_np}/index.html"

  # 1d. L7 Ingress (`Host: foo1.bar.com`)
  assert_grep "Welcome to nginx!" curl -sf --max-time 3 -H "Host: foo1.bar.com" "http://127.0.0.1:${p_ing}/index.html"

  # 1e. DaemonSet scheduled 1 pod on EACH of the 2 nodes!
  assert_grep "^2$" kubectl --kubeconfig "$kc" get ds test-daemonset -o jsonpath='{.status.numberReady}'
  local ds_nodes
  ds_nodes="$(kubectl --kubeconfig "$kc" get pods -l k8s-app=test-daemonset -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort -u | wc -l | tr -d ' ')"
  [[ "$ds_nodes" -eq 2 ]]

  # 1f. Native Pure-K WebSocket `kubectl exec` + DNS lookup (`kubernetes.default` & Service ClusterIP)!
  assert_grep "10\.43\.0\.1" kubectl --kubeconfig "$kc" exec dnsutils -- getent hosts kubernetes.default
  local cip_svc
  cip_svc="$(kubectl --kubeconfig "$kc" get svc nginx-clusterip-svc -o jsonpath='{.spec.clusterIP}')"
  assert_grep 'kubernetes[.]default[.]svc[.]cluster[.]local' kubectl --kubeconfig "$kc" exec dnsutils -- nslookup kubernetes.default
  resolved="$(kubectl --kubeconfig "$kc" exec dnsutils -- getent hosts nginx-clusterip-svc)"
  [[ "${resolved%% *}" == "$cip_svc" ]]
  local missing_rc=0
  kubectl --kubeconfig "$kc" exec dnsutils -- getent hosts missing.default.svc.cluster.local. 2>"$d1/missing.log" || missing_rc=$?
  [[ "$missing_rc" == 2 ]] || { cat "$d1/missing.log" >&2; return 1; }
  python3 - "$p_dns" "$cip_svc" <<'PY'
import socket, struct, sys
port, want_ip = int(sys.argv[1]), sys.argv[2]
# RFC 1035 DNS-over-TCP query for nginx-clusterip-svc.default.svc.cluster.local (Type A)
labels = b"".join(bytes([len(p)]) + p.encode() for p in "nginx-clusterip-svc.default.svc.cluster.local".split(".")) + b"\x00"
q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack(">HH", 1, 1)
s = socket.create_connection(("127.0.0.1", port), timeout=3)
s.sendall(struct.pack(">H", len(q)) + q)
n = struct.unpack(">H", s.recv(2))[0]
ans = b""
while len(ans) < n:
    ans += s.recv(n - len(ans))
s.close()
got_ip = ".".join(str(b) for b in ans[-4:])
assert got_ip == want_ip, f"DNS mismatch: {got_ip} != {want_ip}"
PY

  # 1g. Local-Path PVC + PV persistence across Pod delete & recreate (via real `kubectl exec`!)
  kubectl --kubeconfig "$kc" get pvc local-path-pvc -o jsonpath='{.status.phase}' | grep -q "^Bound$"
  kubectl --kubeconfig "$kc" -n kube-system get pvc local-path-pvc -o jsonpath='{.status.phase}' | grep -q "^Bound$"
  local pv_name
  pv_name="$(kubectl --kubeconfig "$kc" get pvc local-path-pvc -o jsonpath='{.spec.volumeName}')"
  kubectl --kubeconfig "$kc" get pv "$pv_name" -o jsonpath='{.status.phase}' | grep -q "^Bound$"

  kubectl --kubeconfig "$kc" exec volume-test -- sh -c 'echo local-path-test > /data/test'
  kubectl --kubeconfig "$kc" delete pod volume-test >/dev/null
  wait_pod_gone "$kc" default "volume-test"
  kubectl --kubeconfig "$kc" apply -f "$K3S_GO_E2E_RES/local-path-provisioner.yaml" >/dev/null
  wait_pod_running "$kc" default "volume-test"
  local persisted
  persisted="$(kubectl --kubeconfig "$kc" exec volume-test -- cat /data/test | tr -d '\r\n')"
  [[ "$persisted" == "local-path-test" ]]

  # Clean up Suite 1 & 2 workloads cleanly via kubectl delete
  kubectl --kubeconfig "$kc" delete pod volume-test >/dev/null
  wait_pod_gone "$kc" default "volume-test"
  kubectl --kubeconfig "$kc" delete pvc local-path-pvc >/dev/null
  kubectl --kubeconfig "$kc" -n kube-system delete pod volume-test >/dev/null
  wait_pod_gone "$kc" kube-system "volume-test"
  kubectl --kubeconfig "$kc" -n kube-system delete pvc local-path-pvc >/dev/null
  kubectl --kubeconfig "$kc" delete pod dnsutils >/dev/null
  kubectl --kubeconfig "$kc" delete ds test-daemonset >/dev/null
  kubectl --kubeconfig "$kc" delete deploy test-clusterip test-nodeport test-loadbalancer test-ingress >/dev/null
  kubectl --kubeconfig "$kc" delete svc nginx-clusterip-svc nginx-nodeport-svc nginx-loadbalancer-svc nginx-ingress-svc >/dev/null
  kubectl --kubeconfig "$kc" delete ing test-ingress >/dev/null
  for _ in $(seq 1 60); do
    local rem_s rem_a
    rem_s="$(cri_remaining "$srv_node")"
    rem_a="$(cri_remaining "$agt_node")"
    if [[ "$rem_s" -eq 0 && "$rem_a" -eq 0 ]]; then
      break
    fi
    sleep 0.5
  done
  stop_procs
  for nd in "$srv_node" "$agt_node"; do
    local rem
    rem="$(cri_remaining "$nd")"
    [[ "$rem" -eq 0 ]] || { echo "FAIL: Suite 1 leaked $rem containers on $nd" >&2; return 1; }
  done
  echo "  [PASS] Suite 1 & 2 (validatecluster + basics + localstorage)"

  # -------------------------------------------------------------------------
  # SUITE 3: token & bootstraptoken
  # -------------------------------------------------------------------------
  echo "[Suite 3] token & bootstraptoken..."
  local d3
  d3="$(mktemp -d /tmp/k3s-ga-s3-XXXXXX)"
  WORK_DIRS+=("$d3")
  local p3=$((base_port + 4))
  local n3="ga-tok-p${pass}"

  "$K3S_BIN" server --container-runtime-endpoint "$K3S_TEST_CRI" --data-dir "$d3" --https-listen-port "$p3" --node "$n3" --token "initial-tok" --tick-ms 250 >"$d3/s.log" 2>&1 &
  PIDS+=($!)
  wait_ready "$d3/kubeconfig.yaml"

  local t_perm t_short t_custom t_perm_id tlist
  t_perm="$("$K3S_BIN" token create --node worker-three --data-dir "$d3" --ttl=0 --description="perm-desc")"
  t_perm_id="${t_perm%%.*}"
  assert_grep "${t_perm_id}.*<forever>.*<never>.*perm-desc" "$K3S_BIN" token list --data-dir "$d3"
  assert_grep "deleted" "$K3S_BIN" token delete --data-dir "$d3" "$t_perm_id"
  tlist="$("$K3S_BIN" token list --data-dir "$d3")"
  if grep -q "$t_perm_id" <<<"$tlist"; then
    echo "FAIL: deleted token still listed" >&2; return 1
  fi

  t_short="$("$K3S_BIN" token create --node worker-three --data-dir "$d3" --ttl=2s --description="short-ttl")"
  assert_grep "${t_short%%.*}" "$K3S_BIN" token list --data-dir "$d3"
  sleep 3
  tlist="$("$K3S_BIN" token list --data-dir "$d3")"
  if grep -q "${t_short%%.*}" <<<"$tlist"; then
    echo "FAIL: expired 2s token was not auto-purged" >&2; return 1
  fi

  t_custom="$("$K3S_BIN" token create --node worker-three --data-dir "$d3" --ttl=10m --description="custom-bt" abcdef.0123456789abcdef)"
  [[ "$t_custom" == "abcdef.0123456789abcdef" ]]
  assert_grep "abcdef.*custom-bt" "$K3S_BIN" token list --data-dir "$d3"

  assert_grep "Token rotated" "$K3S_BIN" token rotate --data-dir "$d3" --new-token="rotated-token-ga-${pass}"
  stop_procs
  # Restart WITHOUT --token -> must load rotated token from <data-dir>/server/token!
  "$K3S_BIN" server --container-runtime-endpoint "$K3S_TEST_CRI" --data-dir "$d3" --https-listen-port "$p3" --node "$n3" --tick-ms 250 >"$d3/s2.log" 2>&1 &
  PIDS+=($!)
  wait_ready "$d3/kubeconfig.yaml"
  assert_grep "$n3" kubectl --kubeconfig "$d3/kubeconfig.yaml" get nodes
  # Old token must be rejected (401)!
  local old_code
  old_code="$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer initial-tok" "https://127.0.0.1:${p3}/api/v1/nodes")"
  [[ "$old_code" == "401" ]]
  stop_procs
  echo "  [PASS] Suite 3 (token & bootstraptoken)"

  # -------------------------------------------------------------------------
  # SUITE 4: secretsencryption (real k3s-go secrets.yaml + full rotation lifecycle)
  # -------------------------------------------------------------------------
  echo "[Suite 4] secretsencryption..."
  local d4
  d4="$(mktemp -d /tmp/k3s-ga-s4-XXXXXX)"
  WORK_DIRS+=("$d4")
  local p4=$((base_port + 5))
  local n4="ga-sec-p${pass}"

  "$K3S_BIN" server --container-runtime-endpoint "$K3S_TEST_CRI" --data-dir "$d4" --https-listen-port "$p4" --node "$n4" --token "sec-tok" --tick-ms 250 >"$d4/s.log" 2>&1 &
  PIDS+=($!)
  wait_ready "$d4/kubeconfig.yaml"

  kubectl --kubeconfig "$d4/kubeconfig.yaml" apply -f "$K3S_GO_RES/secrets.yaml" >/dev/null
  local s3_dec
  s3_dec="$(kubectl --kubeconfig "$d4/kubeconfig.yaml" get secret docker-secret3 -o jsonpath='{.data.config\.yaml}' | base64 -d)"
  grep -q "top-secret" <<<"$s3_dec"
  # Zero plaintext in SQLite at rest!
  local db_str0
  db_str0="$(strings "$d4/state.db" || true)"
  if grep -q "top-secret" <<<"$db_str0"; then
    echo "FAIL: plaintext secret leaked into SQLite!" >&2; return 1
  fi

  assert_grep "Encryption Status: Enabled" "$K3S_BIN" secrets-encrypt status --data-dir "$d4"
  assert_grep "prepare completed" "$K3S_BIN" secrets-encrypt prepare --data-dir "$d4"
  assert_grep "Current Rotation Stage: prepare" "$K3S_BIN" secrets-encrypt status --data-dir "$d4"
  assert_grep "rotate completed" "$K3S_BIN" secrets-encrypt rotate --data-dir "$d4"
  assert_grep "reencryption finished" "$K3S_BIN" secrets-encrypt reencrypt --data-dir "$d4"
  assert_grep "Current Rotation Stage: reencrypt_finished" "$K3S_BIN" secrets-encrypt status --data-dir "$d4"
  assert_grep "keys rotated successfully" "$K3S_BIN" secrets-encrypt rotate-keys --data-dir "$d4"

  # All 5 secrets decrypt cleanly after multi-stage + rotate-keys!
  for i in 1 2 3 4 5; do
    local sdec
    sdec="$(kubectl --kubeconfig "$d4/kubeconfig.yaml" get secret "docker-secret${i}" -o jsonpath='{.data.config\.yaml}' | base64 -d)"
    grep -q "key:" <<<"$sdec"
  done

  # Disable -> Enable roundtrip
  assert_grep "disabled" "$K3S_BIN" secrets-encrypt disable --data-dir "$d4"
  assert_grep "Encryption Status: Disabled" "$K3S_BIN" secrets-encrypt status --data-dir "$d4"
  kubectl --kubeconfig "$d4/kubeconfig.yaml" create secret generic plain-check --from-literal=pw=during-disable >/dev/null
  assert_grep "enabled" "$K3S_BIN" secrets-encrypt enable --data-dir "$d4"
  assert_grep "Encryption Status: Enabled" "$K3S_BIN" secrets-encrypt status --data-dir "$d4"
  local db_str
  db_str="$(strings "$d4/state.db" || true)"
  if grep -q "during-disable" <<<"$db_str"; then
    echo "FAIL: secret remained plaintext after secrets-encrypt enable!" >&2; return 1
  fi
  # Persist across restart
  stop_procs
  "$K3S_BIN" server --container-runtime-endpoint "$K3S_TEST_CRI" --data-dir "$d4" --https-listen-port "$p4" --node "$n4" --token "sec-tok" --tick-ms 250 >"$d4/s2.log" 2>&1 &
  PIDS+=($!)
  wait_ready "$d4/kubeconfig.yaml"
  kubectl --kubeconfig "$d4/kubeconfig.yaml" get secret plain-check -o jsonpath='{.data.pw}' | base64 -d | grep -q "^during-disable$"
  local s5_dec
  s5_dec="$(kubectl --kubeconfig "$d4/kubeconfig.yaml" get secret docker-secret5 -o jsonpath='{.data.config\.yaml}' | base64 -d)"
  grep -q "last" <<<"$s5_dec"
  stop_procs
  echo "  [PASS] Suite 4 (secretsencryption)"

  # -------------------------------------------------------------------------
  # SUITE 5: snapshotrestore (etcd-snapshot save/ls/delete/prune + --cluster-reset)
  # -------------------------------------------------------------------------
  echo "[Suite 5] snapshotrestore..."
  local d5
  d5="$(mktemp -d /tmp/k3s-ga-s5-XXXXXX)"
  WORK_DIRS+=("$d5")
  local p5=$((base_port + 6))
  local n5="ga-snap-p${pass}"

  "$K3S_BIN" server --container-runtime-endpoint "$K3S_TEST_CRI" --data-dir "$d5" --https-listen-port "$p5" --node "$n5" --token "snap-tok" --tick-ms 250 >"$d5/s.log" 2>&1 &
  PIDS+=($!)
  wait_ready "$d5/kubeconfig.yaml"

  kubectl --kubeconfig "$d5/kubeconfig.yaml" create configmap before-snap --from-literal=state=pre >/dev/null
  "$K3S_BIN" etcd-snapshot save --data-dir "$d5" --name snap-before >/dev/null
  local snap_before
  snap_before="$(ls "$d5/snapshots"/snap-before-* | head -n1)"
  [[ -f "$snap_before" ]]
  assert_grep "snap-before-" "$K3S_BIN" etcd-snapshot ls --data-dir "$d5"

  # Path traversal must be rejected!
  if "$K3S_BIN" etcd-snapshot delete --data-dir "$d5" "../state.db" >/dev/null 2>&1; then
    echo "FAIL: snapshot delete allowed path traversal!" >&2; return 1
  fi

  # Prune retention test
  "$K3S_BIN" etcd-snapshot save --data-dir "$d5" --name "$d5/snapshots/extra-1.db" >/dev/null
  "$K3S_BIN" etcd-snapshot save --data-dir "$d5" --name "$d5/snapshots/extra-2.db" >/dev/null
  "$K3S_BIN" etcd-snapshot save --data-dir "$d5" --name "$d5/snapshots/extra-3.db" >/dev/null
  assert_grep "Pruned 2" "$K3S_BIN" etcd-snapshot prune --data-dir "$d5" --name extra --snapshot-retention 1

  # Create post-snapshot resource, then --cluster-reset restore!
  kubectl --kubeconfig "$d5/kubeconfig.yaml" create configmap after-snap --from-literal=state=post >/dev/null
  kubectl --kubeconfig "$d5/kubeconfig.yaml" get cm after-snap >/dev/null
  stop_procs

  assert_grep "Managed etcd cluster membership has been reset" "$K3S_BIN" server --container-runtime-endpoint "$K3S_TEST_CRI" --data-dir "$d5" --cluster-reset --cluster-reset-restore-path="$snap_before"

  "$K3S_BIN" server --container-runtime-endpoint "$K3S_TEST_CRI" --data-dir "$d5" --https-listen-port "$p5" --node "$n5" --token "snap-tok" --tick-ms 250 >"$d5/s2.log" 2>&1 &
  PIDS+=($!)
  wait_ready "$d5/kubeconfig.yaml"
  kubectl --kubeconfig "$d5/kubeconfig.yaml" get cm before-snap -o jsonpath='{.data.state}' | grep -q "^pre$"
  if kubectl --kubeconfig "$d5/kubeconfig.yaml" get cm after-snap >/dev/null 2>&1; then
    echo "FAIL: post-snapshot configmap survived cluster-reset restore!" >&2; return 1
  fi
  stop_procs
  echo "  [PASS] Suite 5 (snapshotrestore)"

  # -------------------------------------------------------------------------
  # SUITE 6: cacerts & certrotation
  # -------------------------------------------------------------------------
  echo "[Suite 6] cacerts & certrotation..."
  local d6
  d6="$(mktemp -d /tmp/k3s-ga-s6-XXXXXX)"
  WORK_DIRS+=("$d6")
  local p6=$((base_port + 7))
  local n6="ga-cert-p${pass}"

  "$K3S_BIN" server --container-runtime-endpoint "$K3S_TEST_CRI" --data-dir "$d6" --https-listen-port "$p6" --node "$n6" --token "cert-tok" --tick-ms 250 >"$d6/s.log" 2>&1 &
  PIDS+=($!)
  wait_ready "$d6/kubeconfig.yaml"
  stop_procs

  assert_grep "serving.crt is ok" "$K3S_BIN" certificate check --data-dir "$d6"
  local ca_hash_1 srv_ser_1
  ca_hash_1="$(shasum -a 256 "$d6/tls/server-ca.crt" | awk '{print $1}')"
  srv_ser_1="$("$K3S_BIN" certificate status --data-dir "$d6" | grep '^serial=')"

  # Leaf rotation preserves CA, updates leaf serial
  "$K3S_BIN" certificate rotate --data-dir "$d6" >/dev/null
  local ca_hash_2 srv_ser_2
  ca_hash_2="$(shasum -a 256 "$d6/tls/server-ca.crt" | awk '{print $1}')"
  srv_ser_2="$("$K3S_BIN" certificate status --data-dir "$d6" | grep '^serial=')"
  [[ "$ca_hash_1" == "$ca_hash_2" ]]
  [[ "$srv_ser_1" != "$srv_ser_2" ]]

  # Save old kubeconfig before CA rotation
  cp "$d6/kubeconfig.yaml" "$d6/old-ca.kubeconfig"

  # Full CA rotation replaces CA & re-signs leaves
  assert_grep "certificates saved" "$K3S_BIN" certificate rotate-ca --data-dir "$d6"
  local ca_hash_3
  ca_hash_3="$(shasum -a 256 "$d6/tls/server-ca.crt" | awk '{print $1}')"
  [[ "$ca_hash_1" != "$ca_hash_3" ]]

  "$K3S_BIN" server --container-runtime-endpoint "$K3S_TEST_CRI" --data-dir "$d6" --https-listen-port "$p6" --node "$n6" --token "cert-tok" --tick-ms 250 >"$d6/s2.log" 2>&1 &
  PIDS+=($!)
  wait_ready "$d6/kubeconfig.yaml"
  # New CA kubeconfig works; old CA kubeconfig fails TLS verification!
  assert_grep "$n6" kubectl --kubeconfig "$d6/kubeconfig.yaml" get nodes
  if kubectl --kubeconfig "$d6/old-ca.kubeconfig" get nodes >/dev/null 2>&1; then
    echo "FAIL: old CA kubeconfig should have failed TLS verification after rotate-ca!" >&2; return 1
  fi
  stop_procs
  echo "  [PASS] Suite 6 (cacerts & certrotation)"

  # -------------------------------------------------------------------------
  # SUITE 7: hardened (PSA restricted, audit-log, hardened-ingress.yaml, hardened-netpol.yaml)
  # -------------------------------------------------------------------------
  echo "[Suite 7] hardened (PSA + audit + hardened-ingress.yaml + hardened-netpol.yaml)..."
  local d7
  d7="$(mktemp -d /tmp/k3s-ga-s7-XXXXXX)"
  WORK_DIRS+=("$d7")
  local p7=$((base_port + 8))
  local p7_ing=$((base_port + 9))
  local n7="ga-hard-p${pass}"

  "$K3S_BIN" server --container-runtime-endpoint "$K3S_TEST_CRI" \
    --data-dir "$d7" \
    --https-listen-port "$p7" \
    --ingress-port "$p7_ing" \
    --node "$n7" \
    --token "hard-tok" \
    --audit-log "$d7/audit.jsonl" \
    --tick-ms 250 \
    >"$d7/s.log" 2>&1 &
  PIDS+=($!)
  wait_ready "$d7/kubeconfig.yaml"

  # PSA restricted namespace rejects privileged pod!
  kubectl --kubeconfig "$d7/kubeconfig.yaml" apply -f - >/dev/null <<'YAML'
apiVersion: v1
kind: Namespace
metadata:
  name: restricted-ns
  labels:
    pod-security.kubernetes.io/enforce: restricted
YAML
  if kubectl --kubeconfig "$d7/kubeconfig.yaml" -n restricted-ns apply -f - >/dev/null 2>&1 <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: priv-bad
spec:
  containers:
  - name: c
    image: ghcr.io/k3s-io/mirrored-library-busybox:1.38.0
    securityContext:
      privileged: true
YAML
  then
    echo "FAIL: PSA restricted namespace allowed privileged Pod!" >&2; return 1
  fi

  # Apply REAL unmodified k3s-go hardened-ingress.yaml & hardened-netpol.yaml!
  kubectl --kubeconfig "$d7/kubeconfig.yaml" apply -f "$K3S_GO_RES/hardened-netpol.yaml" >/dev/null
  kubectl --kubeconfig "$d7/kubeconfig.yaml" apply -f "$K3S_GO_RES/hardened-ingress.yaml" >/dev/null
  wait_pods_running "$d7/kubeconfig.yaml" default "app.kubernetes.io/name=example" 1
  # Running can precede both the readiness probe and endpoint publication.
  local endpoint_deadline=$((SECONDS + 60)) address=""
  while (( SECONDS < endpoint_deadline )); do
    address="$(kubectl --kubeconfig "$d7/kubeconfig.yaml" -n default get endpoints example \
      -o jsonpath='{.subsets[0].addresses[0].ip}' 2>/dev/null || true)"
    if [[ -n "$address" ]]; then break; fi
    sleep 0.25
  done
  if [[ -z "$address" ]]; then
    echo "FAIL: no ready address for default/example" >&2
    kubectl --kubeconfig "$d7/kubeconfig.yaml" -n default get endpoints example -o json >&2
    return 1
  fi

  # Verify Downward API + named targetPort `http`->8080 + NodePort :30096 + Ingress `example.com`!
  local host_ip expected
  host_ip="$(kubectl --kubeconfig "$d7/kubeconfig.yaml" get node "$n7" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')"
  expected="$(python3 -c 'import ipaddress,re,sys; print("^"+re.escape(str(ipaddress.IPv4Address(sys.argv[1])))+" default/example-")' "$host_ip")"
  assert_grep "$expected" curl -sfS --max-time 3 "http://127.0.0.1:30096/"
  assert_grep "$expected" curl -sfS --max-time 3 -H "Host: example.com" "http://127.0.0.1:${p7_ing}/"
  local np_cnt
  np_cnt="$(kubectl --kubeconfig "$d7/kubeconfig.yaml" get netpol -A -o name | wc -l | tr -d ' ')"
  [[ "$np_cnt" -ge 9 ]]
  kubectl --kubeconfig "$d7/kubeconfig.yaml" -n kube-system get netpol allow-all-traefik -o json | python3 -c '
import json, sys
spec = json.load(sys.stdin)["spec"]
assert spec["podSelector"]["matchLabels"]["app.kubernetes.io/name"] == "traefik"
assert spec["policyTypes"] == ["Ingress"]
assert [(p["port"], p["protocol"]) for p in spec["ingress"][0]["ports"]] == [(8000, "TCP"), (8443, "TCP")]
'
  [[ -s "$d7/audit.jsonl" ]]

  kubectl --kubeconfig "$d7/kubeconfig.yaml" delete ds example >/dev/null
  for _ in $(seq 1 30); do
    if [[ "$(cri_remaining "$n7")" -eq 0 ]]; then
      break
    fi
    sleep 0.5
  done
  stop_procs
  [[ "$(cri_remaining "$n7")" -eq 0 ]]
  echo "  [PASS] Suite 7 (hardened)"

  # -------------------------------------------------------------------------
  # SUITE 8: startup & scale (--config, --with-node-id, --node-label/taint/external-ip, 12-pod scale + GC)
  # -------------------------------------------------------------------------
  echo "[Suite 8] startup & scale (--config YAML + flags + 12-pod multi-ns scale)..."
  local d8
  d8="$(mktemp -d /tmp/k3s-ga-s8-XXXXXX)"
  WORK_DIRS+=("$d8")
  local p8=$((base_port + 10))
  local kc8="$d8/custom-k3s.yaml"

  cat >"$d8/config.yaml" <<YAML
data-dir: "$d8"
https-listen-port: $p8
node-name: ga-scale-p${pass}
with-node-id: true
write-kubeconfig: "$kc8"
token: "cfg-yaml-token-${pass}"
node-label: "env=prod,tier=enterprise"
node-taint: "dedicated=ga:NoSchedule"
YAML

  "$K3S_BIN" server --container-runtime-endpoint "$K3S_TEST_CRI" --config "$d8/config.yaml" --node-external-ip "203.0.113.10" --tick-ms 250 >"$d8/s.log" 2>&1 &
  PIDS+=($!)
  wait_ready "$kc8"

  local actual_node
  actual_node="$(kubectl --kubeconfig "$kc8" get nodes -o jsonpath='{.items[0].metadata.name}')"
  echo "$actual_node" | grep -qE "^ga-scale-p${pass}-[0-9a-f]{8}$"
  kubectl --kubeconfig "$kc8" get node "$actual_node" -o jsonpath='{.metadata.labels.tier}' | grep -q "^enterprise$"
  kubectl --kubeconfig "$kc8" get node "$actual_node" -o jsonpath='{.spec.taints[0].effect}' | grep -q "^NoSchedule$"
  kubectl --kubeconfig "$kc8" get node "$actual_node" -o jsonpath='{.status.addresses[?(@.type=="ExternalIP")].address}' | grep -q "^203\.0\.113\.10$"

  # Scale: 3 namespaces x 2 deployments x 2 replicas = 12 live krun pods!
  for ns in scale-a scale-b scale-c; do
    kubectl --kubeconfig "$kc8" create ns "$ns" >/dev/null
    for d in d1 d2; do
      kubectl --kubeconfig "$kc8" -n "$ns" apply -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${d}
spec:
  replicas: 2
  selector:
    matchLabels:
      app: ${ns}-${d}
  template:
    metadata:
      labels:
        app: ${ns}-${d}
    spec:
      tolerations:
      - key: "dedicated"
        operator: "Equal"
        value: "ga"
        effect: "NoSchedule"
      containers:
      - name: pause
        image: ghcr.io/k3s-io/mirrored-pause:3.10.2
YAML
    done
  done

  local deadline=$((SECONDS + cold_start_seconds))
  while (( SECONDS < deadline )); do
    local rcnt
    rcnt="$(kubectl --kubeconfig "$kc8" get pods -A --field-selector=status.phase=Running -o name | grep -c "^pod/" || true)"
    if [[ "$rcnt" -ge 12 ]]; then
      break
    fi
    sleep 0.5
  done
  local final_rcnt
  final_rcnt="$(kubectl --kubeconfig "$kc8" get pods -A --field-selector=status.phase=Running -o name | grep -c "^pod/" || true)"
  [[ "$final_rcnt" -ge 12 ]]

  # Clean delete of all 3 namespaces + deployments & verify zero container leaks
  for ns in scale-a scale-b scale-c; do
    kubectl --kubeconfig "$kc8" -n "$ns" delete deploy d1 d2 >/dev/null
  done
  for _ in $(seq 1 60); do
    local rem
    rem="$(cri_remaining "$actual_node")"
    if [[ "$rem" -eq 0 ]]; then
      break
    fi
    sleep 0.5
  done
  [[ "$(cri_remaining "$actual_node")" -eq 0 ]]
  stop_procs
  echo "  [PASS] Suite 8 (startup & 12-pod scale + 0 leaks)"
}

for r in $(seq 1 "$RUNS"); do
  run_one_pass "$r"
  cleanup_all
done

echo "================================================================="
echo "ALL 8 k3s-go ENTERPRISE GA E2E PARITY SUITES PASSED ($RUNS/$RUNS RUNS)!"
echo "================================================================="
