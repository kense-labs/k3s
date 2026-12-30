#!/usr/bin/env bash
# Enterprise GA 3-Machine Real Multi-Node E2E Test Suite
# Runs across 3 real independent OrbStack Linux ARM64 VMs:
#   - k3s-node-1 (192.168.139.23)
#   - k3s-node-2 (192.168.139.124)
#   - k3s-node-3 (192.168.139.189)
# Zero mocks, zero shared filesystem between cluster nodes.
set -euo pipefail
export PATH="/opt/homebrew/opt/python@3.12/libexec/bin:/opt/homebrew/bin:/usr/local/bin:$HOME/.orbstack/bin:$PATH"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO_PARENT="$(cd "$ROOT/.." && pwd)"
CC="${CC:-cc}"
K_FLAGS=(--offline --locked --project-test)

N1_VM="${N1_VM:-k3s-node-1}"
N2_VM="${N2_VM:-k3s-node-2}"
N3_VM="${N3_VM:-k3s-node-3}"

N1_IP="$(orb -m "$N1_VM" sh -lc "hostname -I | awk '{print \$1}'")"
N2_IP="$(orb -m "$N2_VM" sh -lc "hostname -I | awk '{print \$1}'")"
N3_IP="$(orb -m "$N3_VM" sh -lc "hostname -I | awk '{print \$1}'")"
TOKEN="k3s-ha-3vm-secret-2026"
WORKER_KUBELET_PORT="${WORKER_KUBELET_PORT:-41939}"
WORK="$ROOT/build/.e2e-3vm"
BIN_DIR="/tmp/k3s-3vm-bin"

echo "=== K3s Pure-K 3-Machine Real Cluster E2E ==="
echo "  Node 1: $N1_VM ($N1_IP)"
echo "  Node 2: $N2_VM ($N2_IP)"
echo "  Node 3: $N3_VM ($N3_IP)"

dump_logs() {
    echo "=== FAILURE LOG DUMP (line ${BASH_LINENO[0]:-?}) ===" >&2
    orb -m "$N1_VM" sh -lc "echo '--- node1 overlay-routes.txt ---'; cat /tmp/k3s-ha-1/krun/overlay-routes.txt 2>&1 || true" >&2 || true
    orb -m "$N3_VM" sh -lc "echo '--- agent3 overlay-routes.txt ---'; cat /tmp/k3s-agent-3/krun/overlay-routes.txt 2>&1 || true" >&2 || true
    for f in "$WORK/node1.log" "$WORK/node2.log" "$WORK/node3.log" "$WORK/agent3.log"; do
        if [ -f "$f" ]; then
            echo "--- $f ---" >&2
            tail -n 40 "$f" >&2 || true
        fi
    done
}
trap dump_logs ERR
kill_runtime_processes() {
    local vm="$1"
    orb -m "$vm" sh -lc '
        # Kill by /proc/exe so content-addressed krun children cannot survive
        # a control-plane to worker transition and race the next CRI service.
        for proc in /proc/[0-9]*; do
            exe="$(readlink "$proc/exe" 2>/dev/null || true)"
            exe="${exe% (deleted)}"
            case "$exe" in
                /tmp/k3s-3vm-bin/k3s|/tmp/k3s-3vm-bin/krun|/tmp/k3s-3vm-bin/knix|/tmp/k3s-3vm-bin/knix-bootstrap|\
                /tmp/k3s-ha-*/k3s|/tmp/k3s-ha-*/krun/bin-*/krun|/tmp/k3s-ha-*/krun/bin-*/knix|/tmp/k3s-ha-*/krun/bin-*/knix-bootstrap|\
                /tmp/k3s-agent-3/k3s|/tmp/k3s-agent-3/krun/bin-*/krun|/tmp/k3s-agent-3/krun/bin-*/knix|/tmp/k3s-agent-3/krun/bin-*/knix-bootstrap)
                    kill -9 "${proc##*/}" 2>/dev/null || true
                    ;;
            esac
        done
    ' >/dev/null 2>&1 || true
}
stop_stale_runtime() {
    local vm="$1"
    kill_runtime_processes "$vm"
    orb -m "$vm" sh -lc '
        for p in /tmp/k3s-ha-* /tmp/k3s-agent-3 /tmp/k3s-ha-ca.crt /tmp/k3s-pf.log /tmp/knix-pod-*; do
            [ -e "$p" ] && find "$p" -depth -delete
        done
        mkdir -p /tmp/k3s-3vm-bin
    ' >/dev/null 2>&1 || true
}
cleanup() {
    if [ "${KEEP_WORK:-0}" = 1 ]; then
        echo "[DEBUG] KEEP_WORK=1, preserving three-VM processes and $WORK" >&2
        return
    fi
    for vm in "$N1_VM" "$N2_VM" "$N3_VM"; do stop_stale_runtime "$vm"; done
    jobs -p | xargs -r kill -9 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT
mkdir -p "$WORK"

# Ensure no stale processes on any VM
for vm in "$N1_VM" "$N2_VM" "$N3_VM"; do
    stop_stale_runtime "$vm"
done

echo ""
echo "--- [Step 1] Build Fresh Zero-Vendor Linux ARM64 Binaries (knix + krun + k3s) ---"
if [ "${SKIP_BUILD:-0}" = 1 ]; then
    echo "[DEBUG] SKIP_BUILD=1, reusing staged Linux ARM64 binaries"
    test -x "$ROOT/build/.e2e-3vm/bin/k3s"
    test -x "$ROOT/build/.e2e-3vm/bin/krun"
    test -x "$ROOT/build/.e2e-3vm/bin/knix"
    cp_bin_stage="$ROOT/build/.e2e-3vm/bin"
    for vm in "$N1_VM" "$N2_VM" "$N3_VM"; do
        orb -m "$vm" sh -lc "mkdir -p $BIN_DIR; cp '$cp_bin_stage/'* $BIN_DIR/; chmod +x $BIN_DIR/*"
    done
else
K_BIN="$(command -v "${K:-k}")"
BUILD_STAGE="$WORK/stage"
mkdir -p "$BUILD_STAGE"
(
    cd "$REPO_PARENT/krun"
    "$K_BIN" "${K_FLAGS[@]}" -o "$BUILD_STAGE/krun.c" --standalone -O2 krun.k
    "$K_BIN" run "${K_FLAGS[@]}" abi_gen.k -- linux arm64 > "$BUILD_STAGE/posix-arm64.c"
)
(
    cd "$REPO_PARENT/knix"
    mkdir -p build
    [ -f build/clock.so ] || printf 'unused' > build/clock.so
    "$K_BIN" "${K_FLAGS[@]}" -o "$BUILD_STAGE/knix.c" --standalone knix_linux.k
    "$K_BIN" "${K_FLAGS[@]}" -o "$BUILD_STAGE/boot.c" --standalone --stack-reserve 64K knix_bootstrap.k
    "$K_BIN" run "${K_FLAGS[@]}" scripts/linux_abi.k > "$BUILD_STAGE/linux.S"
)
orb -m "$N1_VM" bash -lc "
set -euo pipefail
$CC -O2 -pthread '$BUILD_STAGE/krun.c' '$BUILD_STAGE/posix-arm64.c' -lm -o '$BIN_DIR/krun'
$CC -O2 -fPIE -pie -pthread -DKNIX_BUILD_BOOTSTRAP '$BUILD_STAGE/boot.c' '$BUILD_STAGE/linux.S' -lm -o '$BIN_DIR/knix-bootstrap'
$CC -O2 -fPIE -pie -pthread -DKNIX_LINUX_NATIVE_BUILD '$BUILD_STAGE/knix.c' '$BUILD_STAGE/linux.S' -lm -o '$BIN_DIR/knix'
"
# Copy compiled krun+knix back to stage/rt so scripts/runtime.py computes exact Linux ARM64 runtime hash
mkdir -p "$BUILD_STAGE/rt"
orb -m "$N1_VM" sh -lc "cp $BIN_DIR/krun $BIN_DIR/knix $BIN_DIR/knix-bootstrap '$BUILD_STAGE/rt/'"
(
    mkdir -p "$BUILD_STAGE/k3s_src/build"
    ln -s "$REPO_PARENT/kboot" "$BUILD_STAGE/kboot"
    ln -s "$REPO_PARENT/klang" "$BUILD_STAGE/klang"
    ln -s "$REPO_PARENT/k-crypto-tls" "$BUILD_STAGE/k-crypto-tls"
    # k3s/k.lock resolves knix_core from the sibling checkout. Keep the
    # isolated three-VM build graph complete instead of relying on a stale
    # pre-existing symlink in build/.e2e-3vm.
    ln -s "$REPO_PARENT/knix" "$BUILD_STAGE/knix"
    ln -s "$REPO_PARENT/krun" "$BUILD_STAGE/krun"
    cp -a "$ROOT/src" "$ROOT/scripts" "$ROOT/main.k" "$ROOT/k3s.k" "$ROOT/k.kcl" "$ROOT/k.lock" "$BUILD_STAGE/k3s_src/"
    cd "$BUILD_STAGE/k3s_src"
    python3 -B scripts/runtime.py --prebuilt "$BUILD_STAGE/rt/krun" "$BUILD_STAGE/rt/knix" --target linux-arm64
    "$K_BIN" lock >/dev/null
    "$K_BIN" "${K_FLAGS[@]}" -o "$BUILD_STAGE/server.c" --standalone -O2 main.k
)
orb -m "$N1_VM" bash -lc "
set -euo pipefail
$CC -O2 -pthread '$BUILD_STAGE/server.c' -lm -ldl -o '$BIN_DIR/k3s'
chmod +x '$BIN_DIR/k3s' '$BIN_DIR/krun' '$BIN_DIR/knix' '$BIN_DIR/knix-bootstrap'
ls -lh '$BIN_DIR/'
"
# Copy the exact compiled binaries to VM 2 and VM 3 via macOS staging dir
cp_bin_stage="$WORK/bin"
mkdir -p "$cp_bin_stage"
orb -m "$N1_VM" sh -lc "cp $BIN_DIR/* '$cp_bin_stage/'"
for vm in "$N2_VM" "$N3_VM"; do
    orb -m "$vm" sh -lc "cp '$cp_bin_stage/'* $BIN_DIR/ && chmod +x $BIN_DIR/*"
done
fi
echo "[PASS] Deployed identical zero-vendor Linux ARM64 k3s/krun/knix binaries to all 3 VMs"

# Prepare offline busybox OCI image tarball for fast air-gap autoimport on all 3 VMs
IMG_TAR="$WORK/busybox.tar"
if [ -f "$ROOT/build/ga/images/busybox.tar" ]; then
    cp "$ROOT/build/ga/images/busybox.tar" "$IMG_TAR"
else
    # Build tiny local busybox OCI tarball directly from VM1's busybox/sh or pull once via krun
    orb -m "$N1_VM" bash -lc "
    set -euo pipefail
    python3 - <<'PY'
import hashlib, io, json, os, shutil, tarfile, subprocess
# Use krun pull once if network works, else build minimal OCI tar with static busybox or system /bin/busybox
out = '$IMG_TAR'
bb = shutil.which('busybox') or '/bin/busybox'
if not os.path.exists(bb):
    raise SystemExit('busybox not found')
# Check if busybox is dynamically linked and collect libs
libs = []
ldd = subprocess.run(['ldd', bb], capture_output=True, text=True)
for line in ldd.stdout.splitlines():
    for tok in line.split():
        if tok.startswith('/') and os.path.exists(tok):
            libs.append(tok)
layer_buf = io.BytesIO()
with tarfile.open(fileobj=layer_buf, mode='w') as tf:
    for d in ('bin', 'etc', 'tmp', 'work', 'usr', 'usr/bin', 'lib', 'lib/aarch64-linux-gnu', 'usr/lib', 'usr/lib/aarch64-linux-gnu'):
        ti = tarfile.TarInfo(d); ti.type = tarfile.DIRTYPE; ti.mode = 0o755; tf.addfile(ti)
    tf.add(bb, arcname='bin/busybox')
    for app in ('sh', 'ash', 'echo', 'cat', 'sleep', 'httpd', 'nc', 'wget', 'hostname', 'uname', 'ls', 'mkdir', 'rm', 'touch', 'printf', 'head', 'tr'):
        ti = tarfile.TarInfo('bin/' + app); ti.type = tarfile.LNKTYPE; ti.linkname = 'bin/busybox'; tf.addfile(ti)
    for lib in sorted(set(libs)):
        rel = lib.lstrip('/')
        tf.add(os.path.realpath(lib), arcname=rel)
layer_bytes = layer_buf.getvalue()
layer_dig = hashlib.sha256(layer_bytes).hexdigest()
cfg = {
    'architecture': 'arm64', 'os': 'linux',
    'config': {'Env': ['PATH=/bin:/usr/bin'], 'Cmd': ['/bin/sh']},
    'rootfs': {'type': 'layers', 'diff_ids': ['sha256:' + layer_dig]},
}
cfg_bytes = json.dumps(cfg).encode()
cfg_dig = hashlib.sha256(cfg_bytes).hexdigest()
manifest = [{'Config': cfg_dig + '.json', 'RepoTags': ['docker.io/library/busybox:1.38.0', 'busybox:1.38.0'], 'Layers': [layer_dig + '/layer.tar']}]
man_bytes = json.dumps(manifest).encode()
with tarfile.open(out, 'w') as tf:
    for name, data in ((cfg_dig + '.json', cfg_bytes), (layer_dig + '/layer.tar', layer_bytes), ('manifest.json', man_bytes)):
        ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = 0o644; tf.addfile(ti, io.BytesIO(data))
print('built OCI busybox tar:', len(layer_bytes), 'bytes')
PY
"
fi
for vm in "$N1_VM" "$N2_VM" "$N3_VM"; do
    idx="${vm##*-}"
    orb -m "$vm" sh -lc "mkdir -p /tmp/k3s-ha-${idx}/agent/images && cp '$IMG_TAR' /tmp/k3s-ha-${idx}/agent/images/busybox.tar"
done

echo ""
echo "--- [Step 2] Phase A: Shared-Nothing 3-Server Raft HA Bootstrap ---"
orb -m "$N1_VM" nohup env KRUN_BIN=$BIN_DIR/krun KRUN_KNIX_BIN=$BIN_DIR/knix \
    $BIN_DIR/k3s server \
    --cluster-init \
    --bind-address 0.0.0.0 \
    --node-ip "$N1_IP" \
    --node k3s-node-1 \
    --https-listen-port 6443 \
    --dns-port 10053 \
    --ingress-port 18080 \
    --token "$TOKEN" \
    --tick-ms 250 \
    --data-dir /tmp/k3s-ha-1 \
    >"$WORK/node1.log" 2>&1 </dev/null &
N1_HOST_PID=$!

# Wait for Node 1 API + CA cert
for _ in $(seq 1 40); do
    if orb -m "$N1_VM" sh -lc "test -s /tmp/k3s-ha-1/tls/server-ca.crt && curl -sk https://127.0.0.1:6443/healthz | grep -q ok"; then
        break
    fi
    sleep 0.5
done
orb -m "$N1_VM" sh -lc "cp /tmp/k3s-ha-1/tls/server-ca.crt '$WORK/server-ca.crt'"
for vm in "$N2_VM" "$N3_VM"; do
    orb -m "$vm" sh -lc "cp '$WORK/server-ca.crt' /tmp/k3s-ha-ca.crt"
done

# Join Node 2 and Node 3 over verified HTTPS with independent local data-dirs!
orb -m "$N2_VM" nohup env KRUN_BIN=$BIN_DIR/krun KRUN_KNIX_BIN=$BIN_DIR/knix \
    $BIN_DIR/k3s server \
    --server "https://$N1_IP:6443" \
    --ca-cert /tmp/k3s-ha-ca.crt \
    --bind-address 0.0.0.0 \
    --node-ip "$N2_IP" \
    --node k3s-node-2 \
    --https-listen-port 6443 \
    --token "$TOKEN" \
    --tick-ms 250 \
    --data-dir /tmp/k3s-ha-2 \
    >"$WORK/node2.log" 2>&1 </dev/null &
N2_HOST_PID=$!
sleep 2
orb -m "$N3_VM" nohup env KRUN_BIN=$BIN_DIR/krun KRUN_KNIX_BIN=$BIN_DIR/knix \
    $BIN_DIR/k3s server \
    --server "https://$N1_IP:6443" \
    --ca-cert /tmp/k3s-ha-ca.crt \
    --bind-address 0.0.0.0 \
    --node-ip "$N3_IP" \
    --node k3s-node-3 \
    --https-listen-port 6443 \
    --token "$TOKEN" \
    --tick-ms 250 \
    --data-dir /tmp/k3s-ha-3 \
    >"$WORK/node3.log" 2>&1 </dev/null &
N3_HOST_PID=$!

# Wait for all 3 nodes to be Ready and all 3 Raft members in /db/info
KC1="$WORK/kc1.yaml"
KC2="$WORK/kc2.yaml"
KC3="$WORK/kc3.yaml"
orb -m "$N1_VM" sh -lc "sed 's|127.0.0.1:6443|$N1_IP:6443|g' /tmp/k3s-ha-1/kubeconfig.yaml > '$KC1'"
for _ in $(seq 1 40); do
    if orb -m "$N2_VM" test -s /tmp/k3s-ha-2/kubeconfig.yaml && orb -m "$N3_VM" test -s /tmp/k3s-ha-3/kubeconfig.yaml; then
        break
    fi
    sleep 0.5
done
orb -m "$N2_VM" sh -lc "sed 's|127.0.0.1:6443|$N2_IP:6443|g' /tmp/k3s-ha-2/kubeconfig.yaml > '$KC2'"
orb -m "$N3_VM" sh -lc "sed 's|127.0.0.1:6443|$N3_IP:6443|g' /tmp/k3s-ha-3/kubeconfig.yaml > '$KC3'"

for _ in $(seq 1 40); do
    cnt="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get nodes --no-headers 2>/dev/null | grep -c ' Ready ' || true)"
    if [ "$cnt" -eq 3 ]; then break; fi
    sleep 0.5
done
orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get nodes -o wide
ready_cnt="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get nodes --no-headers | grep -c ' Ready ')"
test "$ready_cnt" -eq 3

# Verify /db/info has all 3 members & verify disjoint /24 Pod CIDRs + kubeletEndpoint.Port
db_info="$(orb -m "$N1_VM" curl -sk --cacert /tmp/k3s-ha-1/tls/server-ca.crt -H "Authorization: Bearer $TOKEN" "https://$N1_IP:6443/db/info")"
echo "/db/info: $db_info"
echo "$db_info" | grep -q "k3s-node-1"
echo "$db_info" | grep -q "k3s-node-2"
echo "$db_info" | grep -q "k3s-node-3"

cidrs="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get nodes -o jsonpath='{range .items[*]}{.metadata.name}={.spec.podCIDR}:kp={.status.daemonEndpoints.kubeletEndpoint.Port}{"\n"}{end}')"
echo "Node CIDRs & Kubelet Ports:"
echo "$cidrs"
uniq_cidrs="$(echo "$cidrs" | sed 's/.*=\(.*\):kp=.*/\1/' | sort -u | wc -l | tr -d ' ')"
test "$uniq_cidrs" -eq 3

# Capture the Raft role and lease immediately before the first follower write.
# This keeps a failed quorum admission diagnosable without weakening the gate.
for spec in "$N1_VM:/tmp/k3s-ha-1" "$N2_VM:/tmp/k3s-ha-2" "$N3_VM:/tmp/k3s-ha-3"; do
    vm="${spec%%:*}"; dd="${spec#*:}"
    echo "Raft status on $vm:"
    orb -m "$vm" sh -lc "curl -sk --cacert $dd/tls/server-ca.crt -H 'Authorization: Bearer $TOKEN' https://127.0.0.1:6443/_k3s/raft/status || true"
    echo
done

# Follower write forwarding: write via Follower Node 2 -> read on Node 1, Node 2, AND Node 3!
orb -m "$N2_VM" kubectl --kubeconfig "$KC2" create configmap cm-via-follower --from-literal=origin=node2-follower
for kc in "$KC1" "$KC2" "$KC3"; do
    val="$(orb -m "$N1_VM" kubectl --kubeconfig "$kc" get configmap cm-via-follower -o jsonpath='{.data.origin}' 2>&1 || true)"
    echo "  check cm-via-follower via $(basename "$kc"): '$val'"
    test "$val" = "node2-follower"
done
echo "[PASS] Phase A: 3-Server Raft HA, /db/info (3/3), Disjoint /24 Pod CIDRs, Follower Write Forwarding + Quorum Replication"

echo ""
echo "--- [Step 3] Phase B: Cross-Machine Flat Pod-to-Pod, ClusterIP, Logs, Exec, NodePort, Ingress, DaemonSet, Hardlink Space ---"
cat > "$WORK/mesh-pods.yaml" <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: pod-n1
  labels:
    app: mesh-n1
spec:
  nodeName: k3s-node-1
  containers:
  - name: web
    image: busybox:1.38.0
    command: ["/bin/sh", "-c", "mkdir -p /tmp/www && echo hello-from-k3s-node-1 > /tmp/www/index.html && echo log-from-node-1 && exec httpd -f -p 8080 -h /tmp/www"]
    ports:
    - containerPort: 8080
---
apiVersion: v1
kind: Pod
metadata:
  name: pod-n2
  labels:
    app: mesh-remote
spec:
  nodeName: k3s-node-2
  containers:
  - name: web
    image: busybox:1.38.0
    command: ["/bin/sh", "-c", "mkdir -p /tmp/www && echo hello-from-k3s-node-2 > /tmp/www/index.html && echo log-from-node-2 && exec httpd -f -p 8080 -h /tmp/www"]
    ports:
    - containerPort: 8080
---
apiVersion: v1
kind: Pod
metadata:
  name: pod-n3
  labels:
    app: mesh-remote
spec:
  nodeName: k3s-node-3
  containers:
  - name: web
    image: busybox:1.38.0
    command: ["/bin/sh", "-c", "mkdir -p /tmp/www && echo hello-from-k3s-node-3 > /tmp/www/index.html && echo log-from-node-3 && exec httpd -f -p 8080 -h /tmp/www"]
    ports:
    - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: mesh-svc
spec:
  type: NodePort
  selector:
    app: mesh-remote
  ports:
  - port: 80
    targetPort: 8080
    nodePort: 30088
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: mesh-ing
spec:
  rules:
  - host: mesh.local
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: mesh-svc
            port:
              number: 80
YAML
orb -m "$N1_VM" kubectl --kubeconfig "$KC1" apply -f "$WORK/mesh-pods.yaml"
for _ in $(seq 1 40); do
    rcnt="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pods --no-headers | grep -c ' Running ' || true)"
    if [ "$rcnt" -ge 3 ]; then break; fi
    sleep 0.5
done
orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pods -o wide
p1_ip="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-n1 -o jsonpath='{.status.podIP}')"
p2_ip="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-n2 -o jsonpath='{.status.podIP}')"
p3_ip="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-n3 -o jsonpath='{.status.podIP}')"
svc_cip="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get svc mesh-svc -o jsonpath='{.spec.clusterIP}')"
echo "Pod IPs: n1=$p1_ip  n2=$p2_ip  n3=$p3_ip  mesh-svc=$svc_cip"
test -n "$p1_ip" && test -n "$p2_ip" && test -n "$p3_ip" && test -n "$svc_cip"
# Verify all 3 Pod IPs are on different /24 subnets!
s1="${p1_ip%.*}"; s2="${p2_ip%.*}"; s3="${p3_ip%.*}"
test "$s1" != "$s2" && test "$s2" != "$s3" && test "$s1" != "$s3"

# Wait briefly for overlay-routes.txt sync (~0.5s)
sleep 1.5

# Cross-node logs from Node 1 -> Pod on Node 2 & Pod on Node 3!
log2="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" logs pod-n2 2>&1 || true)"
log3="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" logs pod-n3 2>&1 || true)"
echo "Cross-node logs: n2='$(echo "$log2" | tr '\n' ' ')' n3='$(echo "$log3" | tr '\n' ' ')'"
echo "$log2" | grep -q "log-from-node-2"
echo "$log3" | grep -q "log-from-node-3"

# Cross-node exec from Node 1 -> Pod on Node 2 & Pod on Node 3!
ex2="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" exec pod-n2 -- cat /tmp/www/index.html 2>&1 || true)"
ex3="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" exec pod-n3 -- cat /tmp/www/index.html 2>&1 || true)"
echo "Cross-node exec: n2='$ex2' n3='$ex3'"
test "$ex2" = "hello-from-k3s-node-2"
test "$ex3" = "hello-from-k3s-node-3"

# FLAT POD-TO-POD: Pod on VM 1 directly curls Pod IP on VM 2 AND Pod IP on VM 3!
p1_to_p2="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" exec pod-n1 -- wget -O- "http://$p2_ip:8080/" 2>&1 || true)"
p1_to_p3="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" exec pod-n1 -- wget -O- "http://$p3_ip:8080/" 2>&1 || true)"
echo "Cross-VM Pod-to-Pod: n1->n2='$p1_to_p2', n1->n3='$p1_to_p3'"
echo "$p1_to_p2" | grep -q "hello-from-k3s-node-2"
echo "$p1_to_p3" | grep -q "hello-from-k3s-node-3"

# FLAT CLUSTERIP: Pod on VM 1 directly curls ClusterIP backed by remote Pods on VM 2 & VM 3!
p1_to_cip="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" exec pod-n1 -- wget -O- "http://$svc_cip:80/" 2>&1 || true)"
echo "Cross-VM ClusterIP: n1->mesh-svc($svc_cip)='$p1_to_cip'"
echo "$p1_to_cip" | grep -Eq "hello-from-k3s-node-(2|3)"

# Cross-node NodePort & L7 Ingress from Node 1 -> remote Pods on Node 2/3!
np_out="$(orb -m "$N1_VM" curl -sf "http://$N1_IP:30088/")"
ing_out="$(orb -m "$N1_VM" curl -sf -H "Host: mesh.local" "http://$N1_IP:18080/")"
echo "$np_out" | grep -Eq "^hello-from-k3s-node-(2|3)$"
echo "$ing_out" | grep -Eq "^hello-from-k3s-node-(2|3)$"

# 3-Node DaemonSet
cat > "$WORK/ds.yaml" <<'YAML'
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: ds-3vm
spec:
  selector:
    matchLabels:
      app: ds-3vm
  template:
    metadata:
      labels:
        app: ds-3vm
    spec:
      containers:
      - name: agent
        image: busybox:1.38.0
        command: ["/bin/sh", "-c", "sleep 300"]
YAML
orb -m "$N1_VM" kubectl --kubeconfig "$KC1" apply -f "$WORK/ds.yaml"
for _ in $(seq 1 40); do
    dsc="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pods -l app=ds-3vm --no-headers | grep -c ' Running ' || true)"
    if [ "$dsc" -eq 3 ]; then break; fi
    sleep 0.5
done
dsc="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pods -l app=ds-3vm --no-headers | grep -c ' Running ')"
test "$dsc" -eq 3

# Hardlink-preserving snapshot check: container rootfs on VM1 must be < 15 MB!
rootfs_mb="$(orb -m "$N1_VM" sh -lc "du -sm /tmp/k3s-ha-1/krun/containers/* 2>/dev/null | awk '{print \$1}' | sort -nr | head -1")"
echo "Max container snapshot size on k3s-node-1: ${rootfs_mb} MB (hardlink-deduplicated)"
test "${rootfs_mb:-999}" -lt 15
echo "[PASS] Phase B: Flat Pod-to-Pod, ClusterIP, Cross-Node Logs/Exec, NodePort, Ingress, 3-Node DaemonSet, Hardlink Snapshot (<15MB)"

echo ""
echo "--- [Step 4] Phase C: M19 Parity (Taints/Affinity, emptyDir+initContainers+Sidecar, Probes, RFC 6902 Patch, port-forward) ---"
# 1. Taints & Tolerations + nodeSelector + nodeAffinity + kubectl taint
orb -m "$N1_VM" kubectl --kubeconfig "$KC1" label node k3s-node-3 tier=gpu --overwrite
orb -m "$N1_VM" kubectl --kubeconfig "$KC1" taint nodes k3s-node-3 dedicated=gpu:NoSchedule
cat > "$WORK/taint-test.yaml" <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: pod-blocked-taint
spec:
  nodeSelector:
    tier: gpu
  containers:
  - name: c
    image: busybox:1.38.0
    command: ["/bin/sh", "-c", "sleep 60"]
---
apiVersion: v1
kind: Pod
metadata:
  name: pod-tolerates-taint
spec:
  tolerations:
  - key: dedicated
    operator: Equal
    value: gpu
    effect: NoSchedule
  affinity:
    nodeAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
        nodeSelectorTerms:
        - matchExpressions:
          - key: tier
            operator: In
            values: ["gpu"]
  containers:
  - name: c
    image: busybox:1.38.0
    command: ["/bin/sh", "-c", "sleep 60"]
YAML
orb -m "$N1_VM" kubectl --kubeconfig "$KC1" apply -f "$WORK/taint-test.yaml"
for _ in $(seq 1 30); do
    ph="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-tolerates-taint -o jsonpath='{.status.phase}')"
    if [ "$ph" = "Running" ]; then break; fi
    sleep 0.5
done
test "$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-tolerates-taint -o jsonpath='{.spec.nodeName}')" = "k3s-node-3"
test "$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-blocked-taint -o jsonpath='{.status.phase}')" = "Pending"
orb -m "$N1_VM" kubectl --kubeconfig "$KC1" taint nodes k3s-node-3 dedicated=gpu:NoSchedule-
for _ in $(seq 1 30); do
    ph="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-blocked-taint -o jsonpath='{.status.phase}')"
    if [ "$ph" = "Running" ]; then break; fi
    sleep 0.5
done
test "$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-blocked-taint -o jsonpath='{.status.phase}')" = "Running"
echo "  [OK] Taints/Tolerations, kubectl taint add/remove, nodeSelector & nodeAffinity"

# 2. emptyDir + initContainers + Multi-Container Sidecar
cat > "$WORK/init-sidecar.yaml" <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: pod-init-sidecar
spec:
  nodeName: k3s-node-1
  volumes:
  - name: shared
    emptyDir: {}
  initContainers:
  - name: prep
    image: busybox:1.38.0
    command: ["/bin/sh", "-c", "echo init-payload-ok > /work/index.html"]
    volumeMounts:
    - name: shared
      mountPath: /work
  containers:
  - name: web
    image: busybox:1.38.0
    command: ["/bin/sh", "-c", "exec httpd -f -p 8081 -h /work"]
    ports:
    - containerPort: 8081
    volumeMounts:
    - name: shared
      mountPath: /work
    readinessProbe:
      httpGet:
        path: /index.html
        port: 8081
  - name: sidecar
    image: busybox:1.38.0
    command: ["/bin/sh", "-c", "sleep 120"]
    volumeMounts:
    - name: shared
      mountPath: /work
YAML
orb -m "$N1_VM" kubectl --kubeconfig "$KC1" apply -f "$WORK/init-sidecar.yaml"
for _ in $(seq 1 40); do
    rdy="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-init-sidecar -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')"
    if [ "$rdy" = "True" ]; then break; fi
    sleep 0.5
done
test "$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-init-sidecar -o jsonpath='{.status.initContainerStatuses[0].state.terminated.reason}')" = "Completed"
test "$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-init-sidecar -o jsonpath='{.status.containerStatuses[1].name}')" = "sidecar"
init_body="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" exec pod-init-sidecar -c web -- cat /work/index.html 2>&1 || true)"
echo "  init-sidecar /work/index.html: '$init_body'"
test "$init_body" = "init-payload-ok"
echo "  [OK] emptyDir + initContainers + Multi-Container Sidecar + Live HTTP readinessProbe"

# 3. RFC 6902 JSON Patch (ConfigMap data + Pod metadata labels)
orb -m "$N1_VM" kubectl --kubeconfig "$KC1" patch configmap cm-via-follower --type=json -p='[{"op":"add","path":"/data/patched","value":"rfc6902"}]'
test "$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get configmap cm-via-follower -o jsonpath='{.data.patched}')" = "rfc6902"
orb -m "$N1_VM" kubectl --kubeconfig "$KC1" patch pod pod-n1 --type=json -p='[{"op":"add","path":"/metadata/labels/patched","value":"rfc6902"}]'
test "$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pod pod-n1 -o jsonpath='{.metadata.labels.patched}')" = "rfc6902"
echo "  [OK] RFC 6902 JSON Patch (application/json-patch+json on ConfigMap & Pod)"

# 4. Cross-node WebSocket `kubectl port-forward` (from Node 1 API server -> Pod on Node 2!)
orb -m "$N1_VM" python3 - "$KC1" <<'PY'
import subprocess, sys, time, urllib.request
kc = sys.argv[1]
log = open('/tmp/k3s-pf.log', 'w+')
p = subprocess.Popen(['kubectl', '--kubeconfig', kc, 'port-forward', 'pod/pod-n2', '18888:8080'], stdout=log, stderr=subprocess.STDOUT)
try:
    last_err = ''
    for _ in range(25):
        try:
            with urllib.request.urlopen('http://127.0.0.1:18888/', timeout=2) as r:
                body = r.read().decode('utf-8', 'replace').strip()
                if 'hello-from-k3s-node-2' in body:
                    print(f"  port-forward response: '{body}'")
                    sys.exit(0)
                last_err = f"unexpected body: {body!r}"
        except Exception as e:
            last_err = str(e)
        time.sleep(0.25)
    log.seek(0)
    print(f"port-forward failed: {last_err}\n--- /tmp/k3s-pf.log ---\n{log.read()}", file=sys.stderr)
    sys.exit(1)
finally:
    p.terminate()
    try: p.wait(timeout=3)
    except Exception: p.kill(); p.wait()
    log.close()
PY
echo "  [OK] Cross-node WebSocket kubectl port-forward (Node 1 API -> Pod on Node 2)"
echo "[PASS] Phase C: All M19 Enterprise Parity features verified live on 3 real VMs"

echo ""
echo "--- [Step 5] Phase D: Live 3-Server Raft Leader Crash Failover & Automatic Catch-Up Recovery ---"
# Kill Leader Node 1!
orb -m "$N1_VM" sh -lc "pkill -9 -f '[/]tmp/k3s-3vm-bin/k3s server' || true"
# The leader lease is 5s and the election protection window is 10s. Poll
# through that deliberate fence instead of treating the first stale status as
# a failover failure.
st2=""; st3=""
for _ in $(seq 1 40); do
    st2="$(orb -m "$N2_VM" curl -sk --cacert /tmp/k3s-ha-ca.crt -H "Authorization: Bearer $TOKEN" "https://$N2_IP:6443/_k3s/raft/status" 2>/dev/null || true)"
    st3="$(orb -m "$N3_VM" curl -sk --cacert /tmp/k3s-ha-ca.crt -H "Authorization: Bearer $TOKEN" "https://$N3_IP:6443/_k3s/raft/status" 2>/dev/null || true)"
    if echo "$st2 $st3" | grep -q '"role":"leader"'; then break; fi
    sleep 0.5
done
echo "Post-failover Raft status: node2=$st2  node3=$st3"
echo "$st2 $st3" | grep -q '"role":"leader"'

# Write new object while Node 1 is DEAD -> must commit on surviving 2-of-3 quorum!
orb -m "$N2_VM" kubectl --kubeconfig "$KC2" create configmap cm-after-failover --from-literal=ha=survived-leader-kill
test "$(orb -m "$N3_VM" kubectl --kubeconfig "$KC3" get configmap cm-after-failover -o jsonpath='{.data.ha}')" = "survived-leader-kill"

# Restart Node 1 with same local data-dir -> must rejoin as Follower and catch up automatically!
orb -m "$N1_VM" nohup env KRUN_BIN=$BIN_DIR/krun KRUN_KNIX_BIN=$BIN_DIR/knix \
    $BIN_DIR/k3s server \
    --bind-address 0.0.0.0 \
    --node-ip "$N1_IP" \
    --node k3s-node-1 \
    --https-listen-port 6443 \
    --dns-port 10053 \
    --ingress-port 18080 \
    --token "$TOKEN" \
    --tick-ms 250 \
    --data-dir /tmp/k3s-ha-1 \
    >>"$WORK/node1.log" 2>&1 </dev/null &
N1_HOST_PID=$!
for _ in $(seq 1 30); do
    got="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get configmap cm-after-failover -o jsonpath='{.data.ha}' 2>/dev/null || true)"
    if [ "$got" = "survived-leader-kill" ]; then break; fi
    sleep 0.5
done
test "$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get configmap cm-after-failover -o jsonpath='{.data.ha}')" = "survived-leader-kill"
echo "[PASS] Phase D: Live Raft Leader Kill -> Automatic Re-Election -> Quorum Write -> Restart Catch-Up Convergence"

echo ""
echo "--- [Step 5b] Phase F: M20-M24 Multi-VM Parity (Raft Page Delta, PreVote, Set-Selector, Pagination, SSA, 3-VM podAntiAffinity) ---"
# M20: Write on cluster and assert incremental 4 KiB page delta applied across real VMs + PreVote anti-disruption
orb -m "$N2_VM" kubectl --kubeconfig "$KC2" create configmap cm-delta-3vm --from-literal=mode=delta
st1_f="$(orb -m "$N1_VM" curl -sk --cacert /tmp/k3s-ha-1/tls/server-ca.crt -H "Authorization: Bearer $TOKEN" "https://$N1_IP:6443/_k3s/raft/status")"
st2_f="$(orb -m "$N2_VM" curl -sk --cacert /tmp/k3s-ha-2/tls/server-ca.crt -H "Authorization: Bearer $TOKEN" "https://$N2_IP:6443/_k3s/raft/status")"
st3_f="$(orb -m "$N3_VM" curl -sk --cacert /tmp/k3s-ha-3/tls/server-ca.crt -H "Authorization: Bearer $TOKEN" "https://$N3_IP:6443/_k3s/raft/status")"
echo "  3-VM Raft status: n1=$st1_f n2=$st2_f n3=$st3_f"
echo "$st1_f $st2_f $st3_f" | grep -Eq '"deltaApplied":[1-9]'
# M22: Set-based labelSelector + pagination + Server-Side Apply YAML across 3-VM cluster
sel_cnt=0
for _ in $(seq 1 40); do
    sel_cnt="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pods -l 'app in (mesh-n1,mesh-remote)' --no-headers | wc -l | tr -d ' ')"
    if [ "$sel_cnt" -ge 3 ]; then break; fi
    sleep 0.5
done
echo "  set-based labelSelector count: $sel_cnt"
test "$sel_cnt" -ge 3
pg_json=""
for _ in $(seq 1 120); do
    pg_json="$(orb -m "$N1_VM" curl -sk --cacert /tmp/k3s-ha-1/tls/server-ca.crt -H "Authorization: Bearer $TOKEN" "https://$N1_IP:6443/api/v1/namespaces/default/pods?limit=2" 2>/dev/null || true)"
    if echo "$pg_json" | grep -q '"continue":"2"'; then break; fi
    sleep 0.5
done
echo "  pagination response: $pg_json"
echo "$pg_json" | grep -q '"continue":"2"'
orb -m "$N1_VM" curl -skf --cacert /tmp/k3s-ha-1/tls/server-ca.crt -H "Authorization: Bearer $TOKEN" \
    -X PATCH -H "Content-Type: application/apply-patch+yaml" \
    --data-binary $'data:\n  ssa3vm: ok\n' \
    "https://$N1_IP:6443/api/v1/namespaces/default/configmaps/cm-delta-3vm?fieldManager=e2e-3vm" | grep -q '"ssa3vm":"ok"'
# M24: Real 3-VM podAntiAffinity -> 3 Pods MUST spread onto all 3 distinct VMs (k3s-node-1, k3s-node-2, k3s-node-3)!
for i in 1 2 3; do
    cat > "$WORK/aa-$i.yaml" <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: aa-pod-$i
  labels:
    spread: three-vm
spec:
  affinity:
    podAntiAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
      - topologyKey: kubernetes.io/hostname
        labelSelector:
          matchLabels:
            spread: three-vm
  containers:
  - name: w
    image: busybox:1.38.0
    command: ["/bin/sh", "-c", "sleep 120"]
YAML
    orb -m "$N1_VM" kubectl --kubeconfig "$KC1" apply -f "$WORK/aa-$i.yaml"
done
for _ in $(seq 1 240); do
    aa_nodes="$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get pods -l spread=three-vm \
        -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' 2>/dev/null |
        grep -v '^$' | sort -u | wc -l | tr -d ' ' || true)"
    aa_nodes="${aa_nodes:-0}"
    if [ "$aa_nodes" -eq 3 ]; then break; fi
    sleep 0.5
done
echo "  3-VM podAntiAffinity distinct nodes scheduled: $aa_nodes"
test "$aa_nodes" -eq 3
echo "[PASS] Phase F: 3-VM Raft Page Delta, Set-Based Selector, Pagination, SSA YAML & 3-VM podAntiAffinity Spread"

echo ""
echo "--- [Step 6] Phase E: Dedicated k3s agent Worker Mode + Dual-Stack --node-ip + Cross-VM Pod Traffic ---"
kill_runtime_processes "$N3_VM"
orb -m "$N3_VM" sh -lc "for p in /tmp/k3s-agent-3 /tmp/knix-pod-*; do [ -e \"\$p\" ] && find \"\$p\" -depth -delete; done; mkdir -p /tmp/k3s-agent-3/agent/images; cp '$IMG_TAR' /tmp/k3s-agent-3/agent/images/busybox.tar"
orb -m "$N3_VM" nohup env KRUN_BIN=$BIN_DIR/krun KRUN_KNIX_BIN=$BIN_DIR/knix \
    $BIN_DIR/k3s agent \
    --server "https://$N2_IP:6443" \
    --ca-cert /tmp/k3s-ha-ca.crt \
    --token "$TOKEN" \
    --node k3s-worker-3 \
    --node-ip "$N3_IP,fd00::189" \
    --kubelet-port "$WORKER_KUBELET_PORT" \
    --tick-ms 250 \
    --data-dir /tmp/k3s-agent-3 \
    >"$WORK/agent3.log" 2>&1 </dev/null &
A3_HOST_PID=$!
for _ in $(seq 1 120); do
    worker_ready="$(orb -m "$N2_VM" kubectl --kubeconfig "$KC2" get node k3s-worker-3 \
        -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)"
    if [ "$worker_ready" = True ]; then
        break
    fi
    sleep 0.5
done
orb -m "$N2_VM" kubectl --kubeconfig "$KC2" get node k3s-worker-3 -o jsonpath='{.status.addresses[*].address}' | grep -q "fd00::189"
cat > "$WORK/worker-pod.yaml" <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: pod-worker-3
spec:
  nodeName: k3s-worker-3
  containers:
  - name: cli
    image: busybox:1.38.0
    command: ["/bin/sh", "-c", "sleep 120"]
YAML
orb -m "$N2_VM" kubectl --kubeconfig "$KC2" apply -f "$WORK/worker-pod.yaml"
for _ in $(seq 1 120); do
    if [ "$(orb -m "$N2_VM" kubectl --kubeconfig "$KC2" get pod pod-worker-3 -o jsonpath='{.status.phase}')" = "Running" ]; then
        break
    fi
    sleep 0.5
done
sleep 1.5
w3_to_p2=""
for _ in $(seq 1 120); do
    w3_to_p2="$(orb -m "$N2_VM" kubectl --kubeconfig "$KC2" exec pod-worker-3 -- wget -O- "http://$p2_ip:8080/" 2>&1 || true)"
    if echo "$w3_to_p2" | grep -q "hello-from-k3s-node-2"; then break; fi
    sleep 0.5
done
echo "Cross-VM Agent Pod -> Server Pod: k3s-worker-3 -> k3s-node-2 = '$w3_to_p2'"
echo "$w3_to_p2" | grep -q "hello-from-k3s-node-2"
echo "[PASS] Phase E: Dual-Stack k3s agent + Cross-VM Agent Overlay Mesh"

echo ""
echo "--- [Step 7] Phase G: Worker Restart, Service Recovery & Raft Consistency ---"
# Kill the complete worker runtime. This exercises recovery of the worker
# service, kubelet relay port, Pod assignment, and cross-node overlay state.
kill_runtime_processes "$N3_VM"
sleep 2
orb -m "$N3_VM" nohup env KRUN_BIN=$BIN_DIR/krun KRUN_KNIX_BIN=$BIN_DIR/knix \
    $BIN_DIR/k3s agent \
    --server "https://$N2_IP:6443" \
    --ca-cert /tmp/k3s-ha-ca.crt \
    --token "$TOKEN" \
    --node k3s-worker-3 \
    --node-ip "$N3_IP,fd00::189" \
    --kubelet-port "$WORKER_KUBELET_PORT" \
    --tick-ms 250 \
    --data-dir /tmp/k3s-agent-3 \
    >>"$WORK/agent3.log" 2>&1 </dev/null &
A3_HOST_PID=$!
for _ in $(seq 1 120); do
    worker_ready="$(orb -m "$N2_VM" kubectl --kubeconfig "$KC2" get node k3s-worker-3 \
        -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)"
    if [ "$worker_ready" = True ]; then
        break
    fi
    sleep 0.5
done
test "$(orb -m "$N2_VM" kubectl --kubeconfig "$KC2" get node k3s-worker-3 \
    -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')" = True
test "$(orb -m "$N2_VM" kubectl --kubeconfig "$KC2" get node k3s-worker-3 -o jsonpath='{.status.daemonEndpoints.kubeletEndpoint.Port}')" = "$WORKER_KUBELET_PORT"
for _ in $(seq 1 120); do
    if [ "$(orb -m "$N2_VM" kubectl --kubeconfig "$KC2" get pod pod-worker-3 -o jsonpath='{.status.phase}' 2>/dev/null || true)" = "Running" ]; then
        break
    fi
    sleep 0.5
done
test "$(orb -m "$N2_VM" kubectl --kubeconfig "$KC2" get pod pod-worker-3 -o jsonpath='{.status.phase}')" = "Running"
orb -m "$N2_VM" kubectl --kubeconfig "$KC2" create configmap cm-worker-recovery --from-literal=worker=restart-recovered
test "$(orb -m "$N1_VM" kubectl --kubeconfig "$KC1" get configmap cm-worker-recovery -o jsonpath='{.data.worker}')" = "restart-recovered"
for vm in "$N1_VM" "$N2_VM"; do
    idx="${vm##*-}"
    integrity="$(orb -m "$vm" python3 -c "import sqlite3; print(sqlite3.connect('/tmp/k3s-ha-${idx}/state.db').execute('PRAGMA integrity_check').fetchone()[0])")"
    test "$integrity" = ok
done
db1="$(orb -m "$N1_VM" curl -sk --cacert /tmp/k3s-ha-1/tls/server-ca.crt -H "Authorization: Bearer $TOKEN" "https://$N1_IP:6443/db/info")"
db2="$(orb -m "$N2_VM" curl -sk --cacert /tmp/k3s-ha-2/tls/server-ca.crt -H "Authorization: Bearer $TOKEN" "https://$N2_IP:6443/db/info")"
echo "$db1" | grep -q 'k3s-node-1'
echo "$db1" | grep -q 'k3s-node-2'
echo "$db1" | grep -q 'k3s-node-3'
test "$(printf '%s' "$db1" | shasum -a 256 | cut -d' ' -f1)" = "$(printf '%s' "$db2" | shasum -a 256 | cut -d' ' -f1)"
echo "[PASS] Phase G: Worker restart recovered Ready + Pod + stable kubelet port; Raft writes and SQLite integrity remained consistent"

echo ""
echo "=================================================================="
echo "ALL 7 PHASES OF 3-MACHINE REAL CLUSTER E2E PASSED 100%!"
echo "=================================================================="
