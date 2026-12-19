# K3s

**English** | [简体中文](README.zh-CN.md) · [Releases](https://github.com/kense-labs/k3s/releases/latest) · [Release Actions](https://github.com/kense-labs/k3s/actions/workflows/release.yml)

This K implementation stores desired state in SQLite WAL (SQLite 3.35 or later) and uses the krun CRI v1 gateway to manage sandboxes and containers. On Linux and macOS, knix executes the Linux ELF workloads. The k3s executable embeds krun and knix. Both server and agent start and supervise a local krun by default.

**K3s supports krun only.** The default is a managed krun process. `--container-runtime-endpoint` accepts a local Unix socket served by a separately managed krun. K3s checks the runtime name and CRI v1 on each connection before sending operations. Omit `spec.runtimeClassName` or use `krun`. Node registration and renewal require `runtimeVersion` in the form `krun://<version>`.

## Deployment scope

- Start with a fresh data directory. Protect credentials, database files and backups. The database contains both encrypted Secrets and their keys.
- The server rejects databases missing the new identity columns. Reapply the original manifests in a new directory. Container settings override Pod defaults. A non-root request requires an explicit positive UID. Restricted namespaces require both `runAsNonRoot: true` and `allowPrivilegeEscalation: false`. See [execution identity](ARCHITECTURE.md) for the supported subset.
- The Alpine example targets Linux ARM64. On macOS ARM64, v1.37.9 passes the Alpine 3.10 BusyBox volume test, a static Linux guest and a glibc 2.43 shared-library smoke test. Test other images before deployment. See [tested scope](CRI-AUDIT.zh-CN.md#darwin-elf).
- The two logical nodes in the live test share one host and one krun instance. Pod IP routing is local to this network. Cross-host routing, transparent ClusterIP forwarding and NetworkPolicy traffic filtering remain unavailable.
- The [audit](CRI-AUDIT.zh-CN.md) records control-plane comparisons with the original K and upstream Go builds, [per-file coverage](benchmarks/coverage-linux-arm64.json), tested workloads and remaining gaps. The Pod benchmark includes runtime processes.

## Linux installation

Extract the Linux release and run `sudo sh ./install.sh server` beside the bundled executable. The installer copies the K binary to `/usr/local/bin/k3s`, refuses to replace an existing file and leaves startup manual. Set `INSTALL_K3S_BIN_DIR` to an absolute path for a different destination. No systemd unit is created.

On supported RPM distributions with `/usr/share/selinux`, the installer configures the Rancher stable repository and requests k3s-selinux. The repository publishes unsigned metadata. RPM package signature checking stays enabled. Set `INSTALL_K3S_SKIP_SELINUX_RPM=true` to manage policy separately. Test your host policy before deployment.

## Local build and startup

### Prerequisites

- Sibling source trees for krun, knix and kcli, Python 3, Make, a C compiler and Zig.
- K v0.8.3 with UDP support in both the standard library and embedded runtime. Use native tests via `k test --build`.
- Live API tests need Python with TLS 1.3 support. Check with `python3 -c 'import ssl; print(ssl.HAS_TLSv1_3)'`. The release workflow uses Python 3.12 and `kubectl` v1.32.0.

### 1. Build the executable

Use fresh sibling checkouts at the commits in [runtime revisions](.github/runtime/revisions). The preparation script applies the same krun and knix changes as the release workflow. It leaves already applied patches in place.

```bash
bash scripts/prepare_runtime_sources.sh
make audit test build
umask 077
```

Use a writable data directory that permits execution. Image pulls require curl. Reserve UDP port 15353 for local DNS. After startup, run `./build/k3s doctor --data-dir ./k3s-data` in another terminal to check guest execution and networking.

### 2. Start the Control Plane (`k3s server`)

```bash
./build/k3s server \
  --data-dir ./k3s-data \
  --https-listen-port 6443 \
  --dns-port 15353 \
  --ingress-port 18080 \
  --audit-log ./k3s-data/audit.jsonl \
  --node k3s-srv-1
```

On first boot, `k3s server` automatically creates the SQLite WAL database, generates a pure-K ECDSA P-256 X.509v3 cluster CA (`server-ca.crt`), server leaf cert, and admin mTLS client cert under `./k3s-data/tls/`, and binds pure-K RFC 8446 TLS 1.3 on `127.0.0.1:6443`.

Startup generates a new CA only when both the TLS directory and the default kubeconfig are absent. If a certificate or key is missing or inconsistent, restore the original TLS directory from backup. Use `k3s certificate check` to verify it. With a valid CA, `k3s certificate rotate` can renew both leaves. An explicit `certificate rotate-ca` replaces the trust root and requires redistributing client credentials.

### 3. Connect with Standard `kubectl` (Bearer or mTLS)

In a second terminal:

```bash
# Option A: TLS-verified Bearer token kubeconfig
umask 077
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 > kubeconfig.yaml

# Option B: Mutual TLS (mTLS) client-certificate kubeconfig (no bearer token needed)
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --mtls > kubeconfig-mtls.yaml

kubectl --kubeconfig kubeconfig-mtls.yaml get nodes
```

Output (rendered natively via Server-Side `meta.k8s.io/v1` `Table`):

```text
NAME        STATUS   ROLES                  VERSION        RUNTIME
k3s-srv-1   Ready       control-plane,worker   v1.37.9+k3s1   krun://2.2.0-k
```

### 4. Deploy a Real App + Service + DNS-over-TCP + L7 Ingress

```bash
cat <<'YAML' | kubectl --kubeconfig kubeconfig.yaml create -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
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
          command: ["/bin/sh","-c"]
          args: ["while true; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 23\\r\\nConnection: close\\r\\n\\r\\nHELLO_FROM_K3S_INGRESS\\n' | nc -l -p 8080; done"]
          ports:
            - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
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
```

Verify Pods, built-in DNS-over-TCP, and live L7 HTTP Ingress traffic hitting the running containers:

```bash
kubectl --kubeconfig kubeconfig.yaml get pods
# Query built-in RFC 1035 DNS-over-TCP (returns Service ClusterIP, e.g. 10.43.0.10)
dig +tcp +short @127.0.0.1 -p 15353 web-svc.default.svc.cluster.local

# Send real HTTP request through built-in L7 Ingress -> running container
curl -H "Host: app.k3s.local" http://127.0.0.1:18080/
# -> HELLO_FROM_K3S_INGRESS
```

### 5. Add a worker on the same host (`k3s agent`)

Use a fresh data directory and a new worker token for this schema. Pass an HTTPS server URL with a host and optional port. A token issued before registration can only register its named node. Registration binds it to the new node UID. For an existing node, issuance binds the token immediately. Deleting a node revokes all its worker tokens. Delete assigned Pods and wait for cleanup first. The API returns 409 while assignments remain. An expired or revoked credential stops the agent at the next rejected heartbeat.

This example shares the local server gateway. To give an agent its own gateway, omit the endpoint and set a separate `--data-dir`. Pod routing between gateways is unavailable.

```bash
# Mint a time-limited SHA-256 hashed join token
JOIN_TOK=$(./build/k3s token create --node k3s-worker-1 --data-dir ./k3s-data --role system:nodes --ttl 24h)

# Start a worker node joining over verified HTTPS
./build/k3s agent --container-runtime-endpoint "$PWD/k3s-data/krun/cri.sock" \
  --server https://127.0.0.1:6443 \
  --ca-cert ./k3s-data/tls/server-ca.crt \
  --token "$JOIN_TOK" \
  --node k3s-worker-1 &

# Both nodes appear Ready; DaemonSets schedule 1 pod onto each node automatically
kubectl --kubeconfig kubeconfig.yaml get nodes
```

---

## K3s · Control plane and execution

![K3s · Control plane and execution](docs/k3s-architecture.png)

[Vector diagram](docs/k3s-architecture.svg) · [Architecture details](ARCHITECTURE.md)

### On-Disk State Layout (`--data-dir ./k3s-data`)

krun stores images and sandbox state separately. The following tree shows the k3s data directory.

```text
k3s-data/
├── krun/                    # cri.sock, bin-*, images and sandboxes
├── state.db                 # SQLite WAL datastore (all K8s resources, RBAC, outbox, leases)
├── server/                  # token, jwt-key
├── tls/
│   ├── server-ca.crt        # Cluster Root CA certificate (ECDSA P-256, X.509v3)
│   ├── server-ca.key        # Cluster Root CA private key
│   ├── serving.crt / .key   # API server leaf cert (SANs: localhost, 127.0.0.1, --tls-san)
│   └── client-admin.crt/.key# Admin mTLS client cert (CN=system:admin, O=system:masters)
├── storage/                 # Local-Path PVC host directories (<ns>_<pvc>_<uid>/)
├── snapshots/               # Online crash-consistent SQLite backups (etcd-snapshot save)
└── audit.jsonl              # Optional append-only Kubernetes Audit Log (--audit-log)
```

---

## Supported Kubernetes APIs & Concrete Behavior

The table summarizes implemented features. See the [audit](CRI-AUDIT.zh-CN.md) for the tested subset. The OpenAPI endpoints provide minimal responses and lack complete validation schemas.

| API Group | Resources | What Actually Works |
| :--- | :--- | :--- |
| **`v1`** | `Namespace`, `Node` | Namespace PodSecurity Admission (`privileged\|baseline\|restricted`), NodeLease registration & TTL expiry, Server-Side `Table` (`kubectl get nodes`) |
| **`v1`** | `Pod`, `pods/log`, `pods/status` | Single-container lifecycle (`Pending -> Scheduled -> Running -> Succeeded\|Failed -> Terminating -> Purged`), `k3s.io/runtime-cleanup` finalizer, container logs, PVC mounts, remote agent CAS status updates |
| **`v1`** | `ConfigMap`, `Secret` | Local and agent `envFrom` supports one ConfigMap followed by one Secret. Either may be omitted. Explicit `env` takes precedence. Secrets use encryption by default. Protect snapshots because keys and ciphertext share the database. |
| `networking.k8s.io/v1` | `NetworkPolicy` | Persists specs and supports PUT and JSON Merge Patch. Traffic filtering is unavailable. |
| **`v1`** | `Service`, `Endpoints` | ClusterIP allocation (`10.43.0.x`), automatic label-selector Endpoint sync (incl. remote agent pods), built-in UDP and TCP DNS resolution |
| v1 | PersistentVolumeClaim | local-path → CRI Mount |
| **`v1`** | `ServiceAccount`, `TokenRequest`, `ResourceQuota`, `Event` | Per-namespace `default` SA, `POST .../serviceaccounts/{name}/token` JWT minting, hard quotas (`pods`, `secrets`, `configmaps`, `persistentvolumeclaims` → `403`), `kubectl get events` Table |
| **`apps/v1`** | `Deployment`, `deployments/scale`, `DaemonSet` | Lease-fenced replica reconciliation, template-hash rolling updates, CAS `409 Conflict`, multi-node DaemonSet (1 pod per Ready node) |
| **`batch/v1`** | `Job`, `CronJob` | `completions`, `parallelism`, `backoffLimit` (`Complete`/`Failed` conditions), 5-field cron schedule evaluation |
| **`networking.k8s.io/v1`** | `Ingress` | Built-in L7 HTTP reverse proxy routing `Host` + `Path` prefix to local Pod sockets |
| **`rbac.authorization.k8s.io/v1`** | `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding` | Dynamic SQLite-backed RBAC enforced on ServiceAccount JWTs, join tokens, and mTLS identities |
| **`apiextensions.k8s.io/v1`** | `CustomResourceDefinition` + Custom Objects | Register a CRD and immediately discover/CRUD `/apis/<group>/<ver>/namespaces/<ns>/<plural>` |

---

## Day-2 Operations Cookbook

All CLI commands use the typed declarative **`cordis_cli`** engine (`./build/k3s help <command>`):

```bash
# 1. Inspect or rotate the X.509 server leaf certificate (new serial, same cluster CA)
./build/k3s certificate status --data-dir ./k3s-data
./build/k3s certificate rotate --data-dir ./k3s-data

# 2. Rotate Secret encryption-at-rest master keys (re-encrypts all rows atomically k1 -> k2)
./build/k3s secrets-encrypt status --data-dir ./k3s-data
./build/k3s secrets-encrypt rotate-keys --data-dir ./k3s-data

# 3. Take a crash-consistent online backup while k3s server is running, or restore it
./build/k3s etcd-snapshot save --data-dir ./k3s-data --name ./backup.db
./build/k3s etcd-snapshot restore --db ./restored.db --name ./backup.db

```

## Verification

See the [Linux x86_64 and ARM64 E2E acceptance plan (Chinese)](docs/linux-e2e.zh-CN.md) for the test matrix, separate coverage reports and formal checks.

Run make test for the static Linux guest against an isolated krun gateway. On Linux ARM64, make e2e uses kubectl and Alpine. For make e2e-parity, point K3S_GO_ROOT to the upstream manifest tree. See the [audit](CRI-AUDIT.zh-CN.md) for prerequisites and limits.

On macOS ARM64, run `python3.12 -B tests/darwin_elf.py` after building. Set `K3S_GLIBC_LIB` to a Linux ARM64 library directory containing the loader and libc to include 25 shared-library load and unload cycles. To test the embedded runtime, set `K3S_ALPINE_TAR` to the ARM64 Alpine 3.10 image archive and run `KRUN_BIN="$PWD/build/runtime/krun" python3.12 -B tests/volume_reclaim.py --managed`. The test uses the external krun binary only to import the image.

[Go K3s parity](docs/go-parity.zh-CN.md) tracks 432 upstream Ginkgo cases per Linux architecture. The unmodified docker/network suite passed 5/5 on both x86_64 and ARM64. The Linux installer passed docker/selinux 22/22 on both platforms. The docker/basics fixture brings up two Ready krun nodes, but the default deployment check still fails. Full parity remains open. The eight local manifest scenarios and GCC line coverage are separate measures. Ten upstream assertions run separately on a K fixture, including version skew and DNS before and after rollback and re-upgrade.

`make coverage` measures GCC-mapped lines in `main.k` and `src/` on Linux ARM64. It reports live and manifest coverage separately from lines added by fault injection. CI checks the [report](benchmarks/coverage-linux-arm64.json) against source digests before release. The metric excludes knix, krun and third-party libraries.

Run make verify with Python 3, Z3, Java, TLA2TOOLS_JAR and the verification scripts under TLA_SKILL configured in the Makefile. TLC checks six frozen models and twenty-five additional models covering incomplete inventory reads, Service listener ownership, execution identity, runtime, certificate publication, storage, node writes, worker access, status delivery, container exit handling and bidirectional TCP forwarding, with mutation tests. Z3 checks Poly1305 arithmetic, API invariants, AArch64 branch displacement, address encoding and register substitution. Results apply within the specified bounds and assumptions. See [architecture](ARCHITECTURE.md) and [license](LICENSE).

### Local Service discovery

An opt-in PVC with `storageClassName: k3s-endpoints` receives an atomic `endpoints.json` snapshot after endpoint reconciliation. The file contains the namespace's v1 EndpointsList under `endpoints` and an epoch-millisecond `expiresMs`. Reject missing, invalid or expired snapshots. Snapshots are capped at 1 MiB and expire after 10–15 seconds. Deleting a Service removes its entry on the next successful refresh.

Use an exclusive volume for a trusted local workload and reserve this file for the controller. Routing remains local to one KRun network. Transparent ClusterIP routing and NetworkPolicy remain unsupported.
