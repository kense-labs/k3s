#!/usr/bin/env bash
# Test a release layout and a real krun node without changing host policy or services.
set -euo pipefail
umask 077
root=$(dirname "$(dirname "$(realpath "$0")")")
work=$(mktemp -d)
cleanup() {
    if [[ -n ${pid:-} ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT
mkdir "$work/release"
cp "$root/install.sh" "$work/release/"
cp "${1:?Linux K binary}" "$work/release/k3s"
cd "$work"
unset INSTALL_K3S_SKIP_DOWNLOAD
export INSTALL_K3S_SKIP_SELINUX_RPM=true INSTALL_K3S_BIN_DIR="$work/bin"
reject() {
    if sh release/install.sh "$@" >error.log 2>&1; then
        echo 'Installer unexpectedly succeeded' >&2
        exit 1
    fi
}
reject agent
INSTALL_K3S_BIN_DIR=relative reject server
INSTALL_K3S_SKIP_DOWNLOAD=binary reject server
mkdir bin
ln -s "$work/absent" bin/k3s
reject server
test -L bin/k3s && test ! -e absent || exit 1
rm bin/k3s
sh release/install.sh server
test -x bin/k3s
cmp release/k3s bin/k3s
reject server
cmp release/k3s bin/k3s
test "$(find bin -type f | wc -l)" -eq 1
port=$(python3 -c 'import socket; s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
export KUBECONFIG="$work/data/kubeconfig.yaml"
bin/k3s server --node-ip 127.0.0.1 --https-listen-port "$port" --data-dir "$work/data" >server.log 2>&1 &
pid=$!
for _ in {1..100}; do
    if ! kill -0 "$pid" 2>/dev/null; then cat server.log >&2; exit 1; fi
    if [[ -s "$KUBECONFIG" ]] && bin/k3s kubectl get nodes -o json >nodes.json 2>/dev/null; then
        if python3 - <<'CHECK'
import json
with open("nodes.json") as stream:
    node, = json.load(stream)["items"]
status = node["status"]
runtime = status["nodeInfo"]["containerRuntimeVersion"]
ready = any(c["type"] == "Ready" and c["status"] == "True" for c in status["conditions"])
if not (ready and runtime.startswith("krun://")):
    raise SystemExit(1)
print("PASS installed K server", node["metadata"]["name"], "Ready", runtime)
CHECK
        then exit 0; fi
    fi
    sleep .2
done
cat server.log >&2
exit 1
