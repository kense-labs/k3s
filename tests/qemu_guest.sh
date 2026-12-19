#!/bin/busybox sh
# PID 1 in a disposable, network-isolated x86_64 Linux initramfs.
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /dev/shm
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /dev/shm
ip link set lo up
export KRUN_KNIX_BIN=/bin/knix
api() {
    curl --max-time 10 -fsS --cacert /state/tls/server-ca.crt --cert /state/tls/client-admin.crt \
        --key /state/tls/client-admin.key -H "Content-Type: application/json" "$@"
}
check() {
    set -e
    /bin/krun cri load /demo.tar --tag krun-demo:test --state-dir /state/krun
    /bin/k3s server --data-dir /state --node-ip 127.0.0.1 --tick-ms 200 --https-listen-port 6443 &
    server=$!
    for i in $(seq 1 90); do
        kill -0 "$server"
        if test -f /state/kubeconfig.yaml && api https://127.0.0.1:6443/version >/dev/null; then break; fi
        sleep 1
    done
    pods=https://127.0.0.1:6443/api/v1/namespaces/default/pods
    api -d '{"metadata":{"name":"native"},"spec":{"restartPolicy":"Never","containers":[{"name":"main","image":"krun-demo:test","command":["/bin/hello","serve"],"securityContext":{"runAsUser":405,"runAsGroup":100},"ports":[{"containerPort":8040,"hostPort":18040}]}]}}' "$pods" >/dev/null
    for i in $(seq 1 30); do
        api "$pods/native" >/pod.json
        grep -q '"Running"' /pod.json && break
        sleep 1
    done
    cat /pod.json
    grep -q '"Running"' /pod.json
    test "$(curl --http0.9 -fsS --max-time 10 http://127.0.0.1:18040/raw)" = raw-proxy
    api -X DELETE "$pods/native" >/dev/null
    for i in $(seq 1 30); do
        api "$pods" >/pods.json
        grep -q '"native"' /pods.json || break
        sleep 1
    done
    if grep -q '"native"' /pods.json; then exit 1; fi
    kill -TERM "$server"
    wait "$server"
    echo 'PASS x86_64 TLS, managed CRI, Pod Running, hostPort echo and delete'
}
(check)
echo "guest exit $?"
poweroff -f
