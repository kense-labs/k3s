#!/usr/bin/env bash
# Diagnostic only. Never use the caller's cluster or count accepted YAML as readiness.
set -euo pipefail
umask 077
binary=$(realpath "${1:?Linux K binary}")
src=$(realpath "${2:?pinned upstream manifests directory}")
out=$(realpath -m "${3:?new evidence directory}")
mkdir "$out"
work=$(mktemp -d)
cleanup() {
    if [[ -n ${pid:-} ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
if [[ -n ${K3S_ADDON_IMAGE_STORE:-} ]]; then
    mkdir -p "$work/data/krun"
    cp -R "$K3S_ADDON_IMAGE_STORE" "$work/data/krun/images"
fi
cd "$work"
port=$(python3 -c 'import socket; s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
export KUBECONFIG="$work/data/kubeconfig.yaml"
"$binary" server --bind-address 127.0.0.1 --https-listen-port "$port" --data-dir "$work/data" >"$out/server.log" 2>&1 &
pid=$!
for _ in {1..100}; do
    if [[ -s "$KUBECONFIG" ]] && kubectl --request-timeout=3s get --raw /readyz >/dev/null 2>&1; then break; fi
    sleep .2
done
kubectl --request-timeout=5s get nodes
failed=0
# Apply the pullable workload last so a slow registry cannot mask the
# admission results for unrelated resource kinds.
for file in "$src/coredns.yaml" "$src"/metrics-server/*.yaml "$src/traefik.yaml" "$src/local-storage.yaml"; do
    name=$(basename "$file")
    sha256sum "$file" >>"$out/inputs.sha256"
    sed -e 's|%{SYSTEM_DEFAULT_REGISTRY}%||g;s|%{SYSTEM_DEFAULT_REGISTRY_RAW}%||g' \
        -e 's|%{CLUSTER_DOMAIN}%|cluster.local|g;s|%{CLUSTER_DNS}%|10.43.0.10|g' \
        -e 's|%{CLUSTER_DNS_LIST}%|[10.43.0.10]|g;s|%{CLUSTER_DNS_IPFAMILYPOLICY}%|SingleStack|g' \
        -e 's|%{PREFERRED_ADDRESS_TYPES}%|InternalIP,ExternalIP,Hostname|g' \
        -e "s|%{DEFAULT_LOCAL_STORAGE_PATH}%|$work/storage|g;s|%{KUBERNETES_API}%|127.0.0.1:$port|g" \
        "$file" >"$name"
    if grep -q '%{' "$name"; then echo "Unresolved placeholder in $name" >&2; exit 2; fi
    echo "Applying $name"
    timeout 30 kubectl --request-timeout=8s apply -f "$name" || failed=1
done
for sample in {1..6}; do
    sleep 3
    for kind in deployments pods; do
        timeout 15 kubectl --request-timeout=8s -n kube-system get "$kind" -o json >"$out/$kind-$sample.json"
    done
done
python3 - "$out" <<'PY'
import sys,json
from pathlib import Path
root=Path(sys.argv[1])
expected={"coredns","metrics-server","traefik","local-path-provisioner"}
previous=None
healthy=True
for step in range(1,7):
    def items(kind):
        return json.loads((root/f"{kind}-{step}.json").read_text())["items"]
    deps={d["metadata"]["name"]:d["status"].get("readyReplicas",0) for d in items("deployments")}
    pods={}
    for pod in items("pods"):
        meta,status=pod["metadata"],pod["status"]
        ready=any(c["type"]=="Ready" and c["status"]=="True" for c in status["conditions"])
        pods[meta["uid"]]=(meta["name"],status["phase"],ready)
    print(step,deps,pods)
    if not all(deps.get(name,0)>0 for name in expected) or not pods or not all(p[2] for p in pods.values()):
        healthy=False
    if previous is not None and previous!=pods:
        healthy=False
    previous=pods
if not healthy:
    raise SystemExit("System deployments missing, unstable or not Ready")
PY
exit "$failed"
