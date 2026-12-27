# Reproducible worker deployment

The checked-in `deploy/k3s-worker.service` unit runs an agent with a stable
kubelet relay port. `deploy/install-worker-service.sh` writes the node-specific
values to `/etc/default/k3s-worker`, installs the unit atomically, reloads
systemd, and enables the service.

```sh
sudo sh deploy/install-worker-service.sh \
  --binary /usr/local/src/k3s \
  --server https://cp-1.example:6443,https://cp-2.example:6443 \
  --ca-cert /etc/k3s/server-ca.crt \
  --token 'K10...::agent:worker-1' \
  --node worker-1 \
  --node-ip 10.0.0.21 \
  --kubelet-port 41939 \
  --data-dir /var/lib/k3s-worker
```

The installer rejects a missing or invalid port, unsafe values, relative paths,
and non-service unit names. Set `K3S_DEPLOY_ROOT` to render the same files into
a staging root for image builds and deployment tests without touching the host
systemd instance.

K builds load SQLite dynamically. The installer discovers the system
`libsqlite3` by default or accepts `--sqlite-lib PATH`, copies it to
`/usr/local/lib/k3s/libsqlite3.so`, and adds that directory to `LD_LIBRARY_PATH`.
