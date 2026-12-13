# K3s (K Edition)

**English** | [简体中文](README.zh-CN.md)

**A lightweight, single-binary Kubernetes distribution written in the [K language](https://github.com/kense-labs) — 938 KiB binary, ~9 MiB RAM, 277 ms cold start (including X.509 PKI), native OpenSSL 3 TLS 1.3 & mTLS, SQLite WAL, and the Kiri container runtime.**

No garbage collector. No etcd cluster. No external TLS proxy. Point standard `kubectl` directly at `:6443` and run real containers.

---

## Why K3s in K? (First-Principles Comparison)

Traditional Kubernetes distributions carry tens of megabytes of Go runtime, embedded etcd, and background GC overhead even on a 1-node or edge cluster. K3s (K Edition) rebuilds the control plane and worker agent from first principles on **KBoot 4-Layer DDD**, **SQLite WAL**, **OpenSSL 3**, and **Kiri**:

| Dimension | K3s (K Edition) | Upstream Go K3s (reference) |
| :--- | :--- | :--- |
| **Binary size** | **938.2 KiB** (single native binary, `-O2`) | ~70+ MiB |
| **Memory footprint (RSS)** | **8.86 MiB idle / 9.06 MiB under load** | ~400–600 MiB |
| **Cold start to ready HTTPS** | **276.9 ms** (incl. generating 2048-bit RSA CA + server/client certs) | ~3–8 s |
| **API latency (TLS 1.3 HTTPS)** | **1.46 ms p50** / **2.18 ms p99** (**671 req/s** fresh TLS per req) | — |
| **API latency (loopback HTTP)** | **0.16 ms p50** / **0.32 ms p99** (**5,702 req/s**) | — |
| **State store** | SQLite WAL + monotonic `k3s_seq` + optimistic CAS + transactional outbox | etcd / kine |
| **TLS / PKI** | Built-in OpenSSL 3 (`dlopen`) TLS 1.3 + optional mTLS + auto X.509v3 PKI | Go `crypto/tls` + dynamiclistener |
| **CLI engine** | Declarative `cordis_cli` (`--help`, `doctor`, `bash`/`zsh`/`fish` completions) | `urfave/cli` |
| **Container runtime** | Kiri Unix-socket wire protocol (`/kiri/wake` + `X-Kiri-Op` + OCI/Docker API) | embedded `containerd` |
| **Correctness proof** | **6 code-anchored TLA+ specs** (20/20 invariants, 20/20 mutants killed) | Unit/E2E tests |

> **Honest boundary upfront:** K3s (K Edition) includes built-in UDP Service DNS and L7 HTTP Ingress routing directly to container IPs, but intentionally does **not** implement kernel-level CNI/VXLAN/iptables cross-host overlay networking or multi-master Raft etcd. See [Scope & Non-Goals](#scope--intentional-non-goals) for the full trade-off list.

---

## 60-Second Quick Start

### Prerequisites

- **K compiler** (`k` toolchain, default `/Volumes/GXF-Q-8T/kense/kcl/build/k` or pass `K=/path/to/k`)
- **OpenSSL 3** shared libraries (`libssl` / `libcrypto`, loaded dynamically at runtime via `dlopen`)
- **Container runtime socket**: Kiri daemon socket, Docker Engine, or OrbStack on macOS (`~/.orbstack/run/docker.sock`)
- **`kubectl`** (verified against `kubectl v1.37.0`)

### 1. Build & Run Preflight Diagnostics

```bash
make lock audit test build
./build/k3s doctor
```

Expected output:

```text
k3s doctor — v1.37.4+k3s1 (KBoot DDD Enterprise GA + Native TLS 1.3 + Kiri Runtime)
  [OK]   kiri socket: /Users/roylin/.orbstack/run/docker.sock
  [OK]   kiri runtime: kiri-docker://29.8.2
  [OK]   sqlite3 WAL + KBoot DDD schema migrated
```

### 2. Start the Control Plane (`k3s server`)

```bash
./build/k3s server \
  --data-dir ./k3s-data \
  --https-listen-port 6443 \
  --dns-port 15353 \
  --ingress-port 18080 \
  --audit-log ./k3s-data/audit.jsonl \
  --node k3s-srv-1 \
  --token "my-admin-token" \
  --enc-key "0123456789abcdef0123456789abcdef"
```

On first boot, `k3s server` automatically creates the SQLite WAL database, generates an X.509v3 cluster CA (`server-ca.crt`), server leaf cert, and admin mTLS client cert under `./k3s-data/tls/`, and binds native OpenSSL 3 TLS 1.3 on `127.0.0.1:6443`.

### 3. Connect with Standard `kubectl` (Bearer or mTLS)

In a second terminal:

```bash
# Option A: TLS-verified Bearer token kubeconfig
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --token my-admin-token > kubeconfig.yaml

# Option B: Mutual TLS (mTLS) client-certificate kubeconfig (no bearer token needed)
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --mtls > kubeconfig-mtls.yaml

kubectl --kubeconfig kubeconfig-mtls.yaml get nodes
```

Output (rendered natively via Server-Side `meta.k8s.io/v1` `Table`):

```text
NAME        STATUS   ROLES                  VERSION        RUNTIME
k3s-srv-1   Ready    control-plane,worker   v1.37.4+k3s1   kiri-docker://29.8.2
```

### 4. Deploy a Real App + Service + UDP DNS + L7 Ingress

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
          command: ["/bin/sh"]
          args: ["while true; do printf 'HTTP/1.1 200 OK\r\nContent-Length: 23\r\nConnection: close\r\n\r\nHELLO_FROM_K3S_INGRESS\n' | nc -l -p 8080; done"]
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

Verify Pods, built-in UDP DNS, and live L7 HTTP Ingress traffic hitting the running containers:

```bash
kubectl --kubeconfig kubeconfig.yaml get pods
# Query built-in RFC 1035 UDP DNS (returns Service ClusterIP, e.g. 10.43.0.10)
dig +short @127.0.0.1 -p 15353 web-svc.default.svc.cluster.local

# Send real HTTP request through built-in L7 Ingress -> running container
curl -H "Host: app.k3s.local" http://127.0.0.1:18080/
# -> HELLO_FROM_K3S_INGRESS
```

### 5. Join a Remote Worker Node (`k3s agent`)

```bash
# Mint a time-limited SHA-256 hashed join token
JOIN_TOK=$(./build/k3s token create --data-dir ./k3s-data --role system:nodes --ttl-sec 86400 | awk '{print $2}')

# Start a worker node joining over verified HTTPS
./build/k3s agent \
  --server https://127.0.0.1:6443 \
  --ca-cert ./k3s-data/tls/server-ca.crt \
  --token "$JOIN_TOK" \
  --node k3s-worker-1

# Both nodes appear Ready; DaemonSets schedule 1 pod onto each node automatically
kubectl --kubeconfig kubeconfig.yaml get nodes
```

---

## How It Actually Works

```mermaid
flowchart LR
    KCTL["kubectl / k3s agent<br/>(Bearer, SA JWT, mTLS)"] -->|TLS 1.3 :6443| TLS["Native OpenSSL 3 TLS Terminator<br/>strips X-K3s-* / injects verified CN+Org"]
    DIG["DNS Clients"] -->|UDP :15353| DNS["RFC 1035 UDP DNS<br/>*.svc.cluster.local -> ClusterIP"]
    HTTP["HTTP Clients"] -->|HTTP :18080| ING["L7 HTTP Ingress Proxy<br/>Host + Path -> Live Pod IP"]

    TLS -->|Loopback HTTP + internal secret| IF["Interfaces Layer<br/>k8s_router + enterprise_router<br/>auth_middleware + k8s_format"]
    IF --> APP["Application Layer (CQRS)<br/>apiserver · enterprise · controller<br/>scheduler · kubelet · agent"]
    APP --> DOM["Domain Layer (Zero I/O)<br/>cluster · workload · config<br/>runtime · enterprise aggregates"]
    APP --> DB[("SQLite WAL<br/>k3s-data/state.db<br/>CAS + Outbox + k3s_seq")]
    DNS -.read.-> DB
    ING -.read.-> DB
    APP -->|Unix socket /kiri/wake + OCI| KIRI["Kiri Container Runtime"]
    KIRI --> PODS["Live Containers<br/>k3s_&lt;ns&gt;_&lt;pod&gt;_&lt;uid8&gt;"]
    ING -->|TCP proxy| PODS
```

### On-Disk State Layout (`--data-dir ./k3s-data`)

Everything a cluster owns lives cleanly inside one directory:

```text
k3s-data/
├── state.db                 # SQLite WAL datastore (all K8s resources, RBAC, outbox, leases)
├── tls/
│   ├── server-ca.crt        # Cluster Root CA certificate (2048-bit RSA, X.509v3)
│   ├── server-ca.key        # Cluster Root CA private key
│   ├── serving.crt / .key   # API server leaf cert (SANs: localhost, 127.0.0.1, --tls-san)
│   └── client-admin.crt/.key# Admin mTLS client cert (CN=system:admin, O=system:masters)
├── storage/                 # Local-Path PVC host directories (<ns>_<pvc>_<uid>/)
├── snapshots/               # Online crash-consistent SQLite backups (etcd-snapshot save)
└── audit.jsonl              # Optional append-only Kubernetes Audit Log (--audit-log)
```

---

## Supported Kubernetes APIs & Concrete Behavior

Every resource below is tested live with `kubectl v1.37.0` (OpenAPI v2 protobuf & v3 served natively — **no `--validate=false` needed**):

| API Group | Resources | What Actually Works |
| :--- | :--- | :--- |
| **`v1`** | `Namespace`, `Node` | Namespace PodSecurity Admission (`privileged\|baseline\|restricted`), NodeLease registration & TTL expiry, Server-Side `Table` (`kubectl get nodes`) |
| **`v1`** | `Pod`, `pods/log`, `pods/status` | Full lifecycle (`Pending -> Scheduled -> Running -> Succeeded\|Failed -> Terminating -> Purged`), `k3s.io/kiri-cleanup` finalizer, container logs, PVC mounts, remote agent CAS status updates |
| **`v1`** | `ConfigMap`, `Secret` | Env injection (`envFrom`), Secrets encrypted at rest (`k3s:enc:v1:<kid>:<nonce>:<ct>:<hmac>`) with zero plaintext/base64 written to SQLite, WAL, or audit logs |
| **`v1`** | `Service`, `Endpoints` | ClusterIP allocation (`10.43.0.x`), automatic label-selector Endpoint sync (incl. remote agent pods), built-in UDP DNS resolution |
| **`v1`** | `PersistentVolumeClaim` | Built-in `local-path` dynamic provisioner binding PVCs 1-to-1 to isolated host directories mounted via Kiri `HostConfig.Binds` |
| **`v1`** | `ServiceAccount`, `TokenRequest`, `ResourceQuota`, `Event` | Per-namespace `default` SA, `POST .../serviceaccounts/{name}/token` JWT minting, hard quotas (`pods`, `secrets`, `configmaps`, `persistentvolumeclaims` → `403`), `kubectl get events` Table |
| **`apps/v1`** | `Deployment`, `deployments/scale`, `DaemonSet` | Lease-fenced replica reconciliation, template-hash rolling updates, CAS `409 Conflict`, multi-node DaemonSet (1 pod per Ready node) |
| **`batch/v1`** | `Job`, `CronJob` | `completions`, `parallelism`, `backoffLimit` (`Complete`/`Failed` conditions), 5-field cron schedule evaluation |
| **`networking.k8s.io/v1`** | `Ingress` | Built-in L7 HTTP reverse proxy routing `Host` + `Path` prefix directly to live container IPs |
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
./build/k3s secrets-encrypt rotate --data-dir ./k3s-data \
  --old-key "0123456789abcdef0123456789abcdef" --old-key-id k1 \
  --new-key "fedcba9876543210fedcba9876543210" --new-key-id k2

# 3. Take a crash-consistent online backup while k3s server is running, or restore it
./build/k3s etcd-snapshot save --data-dir ./k3s-data --name ./backup.db
./build/k3s etcd-snapshot restore --db ./restored.db --name ./backup.db

# 4. Generate shell tab-completion (bash, zsh, or fish)
./build/k3s completion zsh > _k3s
```

---

## Failure-Mode Guarantees & Formal Verification

Instead of relying only on happy-path tests, every critical concurrency and security invariant is formally modeled in **TLA+**, anchored directly to source lines at commit `ddc5a0a1f0af`, exhaustively checked by TLC at **base** and **`+1` larger** sizes, and verified with **planted mutants** (`able-to-fail`) proving each invariant actually catches bugs:

| Real Failure Scenario | How K3s Prevents It in Code | TLA+ Spec & Proven Invariants |
| :--- | :--- | :--- |
| **`kubectl delete pod` races with Kubelet starting a container** | SQLite CAS checks `version = loaded AND phase = 'Scheduled' AND deletion_timestamp_ms = 0`; on CAS failure Kubelet stops & removes the container immediately | [`PodLifecycleFinalizer.tla`](specs/tla/PodLifecycleFinalizer.tla) — `NoDoubleBind`, `NoOrphanedLiveContainer`, `NoZombieResurrection`, `FinalizerRequiredBeforePurge` (4/4 mutants) |
| **Two controllers reconcile a Deployment across a lease timeout** | `kboot_orm::lock_acquire` + `lock_fence_check` before every replica mutation; terminating pods excluded from `readyReplicas` | [`DeploymentReconcile.tla`](specs/tla/DeploymentReconcile.tla) — `SingleLeaderReconcile`, `ReplicaUpperBound`, `NoTerminatingCountedAsReady` (3/3 mutants) |
| **Two concurrent `PATCH`/`scale` API calls collide** | Optimistic `WHERE id = ? AND version = ?` rolls back SQLite tx, `k3s_seq`, and outbox cleanly, returning HTTP `409 Conflict` | [`ResourceVersionCAS.tla`](specs/tla/ResourceVersionCAS.tla) — `NoLostUpdate`, `MonotonicResourceVersion`, `OutboxMatchesCommittedWrites` (3/3 mutants) |
| **Disk tampering on `state.db` or Secret key rotation** | Constant-time HMAC-SHA256 verified before decryption; `k3s:enc:v1` prefix enforced at domain boundary across creates & `k1 -> k2` rotation | [`SecretEncryptionAtRest.tla`](specs/tla/SecretEncryptionAtRest.tla) — `NoPlaintextPersisted`, `TamperAlwaysRejected`, `WrongKeyRejected`, `DecryptMatchesPlaintext` (4/4 mutants) |
| **Unauthenticated worker join or stale agent status update** | SHA-256 join token verification; remote `PUT .../pods/{name}/status` enforces `expectedVersion` CAS and triggers Kiri container rollback on `409` | [`AgentJoinAndLeaseFailover.tla`](specs/tla/AgentJoinAndLeaseFailover.tla) — `NoUnauthenticatedAgentJoin`, `NoSplitBrainDualContainer`, `StaleAgentCasRejected` (3/3 mutants) |
| **Two PVCs race for one volume, or Job spawns past parallelism** | Atomic `WHERE id = ? AND phase = 'Pending'` 1-to-1 claim binding; `job_reconcile_evaluate` caps `active <= parallelism` and freezes terminal Jobs | [`PvcBindingAndJobCompletion.tla`](specs/tla/PvcBindingAndJobCompletion.tla) — `PvcBoundAtMostOnce`, `JobActiveWithinParallelism`, `JobTerminalConvergence` (3/3 mutants) |

**Total formal verification result ([`specs/tla/tlc_report.txt`](specs/tla/tlc_report.txt)):**
- **6/6 specs** anchored (`ANCHORS OK`), **7,349 distinct states** explored across base + `+1` sizes, **0 deadlocks**, **100% actions enabled**, **20/20 mutant proofs (`ABLE TO FAIL`)**, **6/6 frozen invariant digests**, **`escape hatches: 0`**.

**Total live E2E verification result ([`tests/e2e_runs.txt`](tests/e2e_runs.txt)):**
- **3/3 consecutive isolated runs** with real `kubectl v1.37.0` + 2-node cluster (`k3s server` + `k3s agent`) + live containers + PVC persistence + UDP DNS + L7 Ingress + Rolling Update + CAS 409 + CRD + Snapshot/Restore + Cert/Secret Rotation → **0 pods left**, **0 orphaned `k3s_*` containers**, **0 secret leaks**, **220–241 Kiri proxy ops/run**.

---

## Repository Layout & Developer Commands

```text
k3s/
├── main.k                      # 6-line entrypoint delegating to cli::main_cli()
├── src/
│   ├── domain/                 # Pure DDD aggregates & invariants (ZERO I/O, audited by k audit)
│   ├── infrastructure/         # SQLite WAL schema, Secret cipher, Kiri client, TLS/PKI FFI
│   ├── application/            # CQRS handlers, controllers, scheduler, kubelet, remote agent
│   └── interfaces/             # Cordis CLI (cli.k), K8s REST routers, auth/RBAC/audit, formatters
├── packages/k3s-native/        # C runtime shim (OpenSSL 3 dlopen TLS/PKI, UDP DNS, L7 Ingress, SQLite backup)
├── vendor/cordis/              # Vendored declarative Cordis CLI library
├── specs/tla/                  # 6 code-anchored TLA+ specs, .cfg, .frozen digests & tlc_report.txt
├── tests/                      # 4 K test suites + 3-run live E2E harness + verify_tla.sh
├── ARCHITECTURE.md             # Deep-dive into 4-layer DDD boundaries & concurrency mechanics
└── Makefile                    # lock, audit, test, build, e2e, verify, all
```

Run the full verification gate locally:

```bash
make lock      # Verify dependency lockfile
make audit     # Enforce 4-layer DDD dependency purity (zero I/O in src/domain/)
make test      # Run all 4 K unit/integration/live-Kiri test suites (~3.5 s)
make build     # Compile optimized native binary -> build/k3s (938 KiB)
make e2e       # Run 3-run isolated live multi-node E2E with kubectl + real containers
make verify    # Run all 6 TLA+ specs (base + +1 size + 20/20 mutants + escape-hatch audit)
make all       # Run everything above end-to-end
```

---

## Scope & Intentional Non-Goals

To keep the binary under 1 MiB and the control plane formally verifiable, the following boundaries are explicit:

1. **No kernel CNI / kube-proxy overlay networking**: Service DNS (`k3s_dns_server_start`) and L7 HTTP Ingress (`k3s_ingress_server_start`) resolve Services and route directly to running container IPs. Cross-host VXLAN/WireGuard pod overlays and `iptables`/`nftables` kube-proxy rules are out of scope.
2. **Container runtime on macOS vs Linux**: On macOS, Kiri wire-protocol calls (`/kiri/wake` + `X-Kiri-Op` + Docker Engine API) are verified via a Unix-socket proxy bridged to OrbStack containers; on Linux hosts running Kiri, Docker Engine, or compatible CRI/Engine sockets, pass `--kiri-socket` directly.
3. **Single-primary SQLite WAL**: Designed for edge, single-primary control plane + multi-worker clusters with online atomic snapshots (`etcd-snapshot`), not multi-master Raft consensus.
4. **Software Secret encryption**: Uses HMAC-SHA256 CTR + Encrypt-then-MAC (`k3s:enc:v1`) with online key rotation rather than external hardware KMS/HSM providers.

For architectural internals, see [ARCHITECTURE.md](ARCHITECTURE.md). Licensed under [Apache-2.0](LICENSE).
