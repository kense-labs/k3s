#!/bin/sh
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/bin" "$root/tls"
printf '#!/bin/sh\nexit 0\n' >"$root/bin/k3s"
chmod 0755 "$root/bin/k3s"
printf 'test-ca\n' >"$root/tls/server-ca.crt"
printf 'sqlite\n' >"$root/libsqlite3.so.0"

K3S_DEPLOY_ROOT="$root/stage" \
    sh deploy/install-worker-service.sh \
      --server 'https://10.0.0.1:6443,https://10.0.0.2:6443' \
      --token 'K10abcdef::agent:worker-1' \
      --node worker-1 --node-ip 10.0.0.4 \
      --kubelet-port 41939 --ca-cert "$root/tls/server-ca.crt" \
      --data-dir /var/lib/k3s-worker --binary "$root/bin/k3s" \
      --sqlite-lib "$root/libsqlite3.so.0"

test -s "$root/stage/etc/systemd/system/k3s-worker.service"
test -n "$(find "$root/stage/etc/default/k3s-worker" -perm 0600 -print)"
grep -F -- '--kubelet-port ${K3S_KUBELET_PORT}' "$root/stage/etc/systemd/system/k3s-worker.service" >/dev/null
grep -Fx 'K3S_KUBELET_PORT=41939' "$root/stage/etc/default/k3s-worker" >/dev/null
test -x "$root/stage/usr/local/bin/k3s"
test -s "$root/stage/usr/local/lib/k3s/libsqlite3.so"
grep -F 'Environment=LD_LIBRARY_PATH=/usr/local/lib/k3s:/usr/lib/x86_64-linux-gnu' \
    "$root/stage/etc/systemd/system/k3s-worker.service" >/dev/null

K3S_DEPLOY_ROOT="$root/stage" \
    sh deploy/install-worker-service.sh \
      --server 'https://10.0.0.1:6443' --token 'K10abcdef::agent:worker-1' \
      --node worker-1 --node-ip 10.0.0.4 --kubelet-port 41940 \
      --ca-cert "$root/tls/server-ca.crt" --data-dir /var/lib/k3s-worker \
      --binary "$root/bin/k3s" --sqlite-lib "$root/libsqlite3.so.0"
grep -Fx 'K3S_KUBELET_PORT=41940' "$root/stage/etc/default/k3s-worker" >/dev/null

if K3S_DEPLOY_ROOT="$root/stage" sh deploy/install-worker-service.sh \
      --server https://10.0.0.1:6443 --token token --node worker-1 \
      --node-ip 10.0.0.4 --kubelet-port 0 --binary "$root/bin/k3s"; then
    echo 'invalid kubelet port accepted' >&2
    exit 1
fi
echo 'PASS worker deployment renders stable kubelet port and rejects invalid port'
