# K3s — Enterprise GA Lightweight Kubernetes in K

**K3s (K Edition)** is a single-binary, Enterprise GA lightweight Kubernetes distribution written in the **K language** on top of the **KBoot 4-Layer DDD** framework, backed by **SQLite WAL**, **Native OpenSSL 3 TLS 1.3 + mTLS**, **Cordis CLI**, and the **Kiri** container runtime.

---

## Key Capabilities

- **Single Native Binary (`938 KiB`, ~9 MiB RSS)**: Zero runtime GC, ~277 ms cold start including fresh X.509 PKI bootstrap.
- **Native OpenSSL 3 TLS 1.3 & mTLS**: Built-in X.509v3 CA + Server + Client PKI (`k3s certificate status|rotate`), optional mTLS client-certificate authentication alongside Bearer & ServiceAccount JWTs — zero external TLS proxy required.
- **Multi-Node Control Plane & Worker Agent**: `k3s server` + `k3s agent` joining over verified HTTPS with SHA-256 hashed join tokens (`k3s token create`), NodeLease heartbeats, remote Kiri container execution, and CAS-guarded status updates with rollback compensation.
- **Full Enterprise Kubernetes Workloads & APIs (`kubectl v1.37.0` native)**:
  - **Core `v1`**: Namespaces, Nodes, Pods (with `pods/log`, `pods/status`, finalizers, PSA `privileged|baseline|restricted`), ConfigMaps, Encrypted-at-Rest Secrets (`k3s:enc:v1` + online key rotation), Services, Endpoints, ServiceAccounts (`TokenRequest`), PersistentVolumeClaims (local-path dynamic provisioner), ResourceQuotas, Events.
  - **`apps/v1`**: Rolling Deployments (template-hash diffing, scale, CAS `409 Conflict`), Multi-Node DaemonSets.
  - **`batch/v1`**: Jobs (`completions`, `parallelism`, `backoffLimit`), CronJobs (5-field cron evaluator).
  - **`networking.k8s.io/v1`**: Built-in L7 HTTP Ingress reverse proxy + RFC 1035 UDP DNS (`<svc>.<ns>.svc.cluster.local`).
  - **`rbac.authorization.k8s.io/v1`**: Dynamic Roles, ClusterRoles, RoleBindings, ClusterRoleBindings + append-only Audit Log JSONL.
  - **`apiextensions.k8s.io/v1`**: CRDs + dynamic Custom Resource discovery and CRUD (`/apis/<group>/<ver>/namespaces/<ns>/<plural>`).
  - **Server-Side `meta.k8s.io/v1` Table** rendering (`kubectl get nodes|pods|deployments|events`) + OpenAPI v2 protobuf & v3 discovery (zero `--validate=false`).
- **Day-2 Operations via Declarative Cordis CLI (`cordis_cli`)**: Online crash-consistent SQLite WAL snapshots (`etcd-snapshot save|restore`), certificate rotation, Secret master-key rotation (`k1 -> k2`), health diagnostics (`doctor`), and shell completions (`bash|zsh|fish`).

---

## Measured Benchmarks (Apple Silicon macOS, `-O2`)

| Metric | Measured Value |
| :--- | :--- |
| Native binary size (`build/k3s`) | **938.2 KiB** (960,672 bytes) |
| Source footprint | **9,637 LOC K** + **1,188 LOC C** (`k3s-native`) + **722 LOC TLA+** |
| Cold start (fresh X.509 PKI + SQLite WAL + TLS 1.3 bind) | **276.9 ms** |
| Resident memory (idle / under load) | **8.86 MiB / 9.06 MiB RSS** |
| Native OpenSSL 3 TLS 1.3 HTTPS (`GET /api/v1/nodes`) | **671 req/s** (`p50 1.46 ms`, `p95 1.80 ms`, `p99 2.18 ms`) |
| Loopback HTTP (`GET /api/v1/nodes`) | **5,702 req/s** (`p50 0.16 ms`, `p95 0.24 ms`, `p99 0.32 ms`) |
| K test suite (`make test`, 4 suites incl. live Kiri) | **4/4 PASS** in **3.16 s** |

---

## Quick Start

### Build & Test

```bash
make lock audit test build
./build/k3s --help
./build/k3s doctor
```

### Start an Enterprise Server

```bash
./build/k3s server \
  --data-dir ./k3s-data \
  --https-listen-port 6443 \
  --dns-port 15353 \
  --ingress-port 18080 \
  --audit-log ./k3s-data/audit.jsonl \
  --token "my-admin-token" \
  --enc-key "0123456789abcdef0123456789abcdef"
```

### Connect with `kubectl` (Bearer or mTLS)

```bash
# Bearer token kubeconfig (TLS 1.3 verified with server-ca.crt)
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --token my-admin-token > kubeconfig.yaml

# Or mutual TLS (mTLS) client-certificate kubeconfig
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --mtls > kubeconfig-mtls.yaml

kubectl --kubeconfig kubeconfig.yaml get nodes
```

### Join a Remote Worker Node (`k3s agent`)

```bash
JOIN_TOK=$(./build/k3s token create --data-dir ./k3s-data --role system:nodes --ttl-sec 86400 | awk '{print $2}')
./build/k3s agent \
  --server https://127.0.0.1:6443 \
  --ca-cert ./k3s-data/tls/server-ca.crt \
  --token "$JOIN_TOK" \
  --node k3s-worker-1
```

### Day-2 Operations CLI

```bash
./build/k3s certificate status --data-dir ./k3s-data
./build/k3s certificate rotate --data-dir ./k3s-data
./build/k3s secrets-encrypt status --data-dir ./k3s-data
./build/k3s secrets-encrypt rotate --data-dir ./k3s-data --old-key "$K1" --old-key-id k1 --new-key "$K2" --new-key-id k2
./build/k3s etcd-snapshot save --data-dir ./k3s-data --name ./backup.db
./build/k3s etcd-snapshot restore --db ./restored.db --name ./backup.db
./build/k3s completion zsh
```

---

## Verification Evidence

### 1. Live Multi-Node Enterprise E2E (`tests/e2e_runs.txt`)

`RUNS=3 ./tests/run_live_kiri_e2e.sh` executes **3 consecutive fully isolated runs** against real `kubectl v1.37.0` (no `--validate=false`, no external TLS proxy) and live containers through the Kiri Unix-socket wire protocol (`/kiri/wake` + `X-Kiri-Op` headers):

- **3/3 runs PASSED**:
  - Native TLS 1.3 Bearer + mTLS client-cert auth & Server-Side `Table` rendering
  - Multi-node `k3s server` + `k3s agent` join via SHA-256 join token over verified HTTPS
  - PodSecurity `restricted`, ServiceAccount `TokenRequest` + Dynamic RBAC (`403 -> 200 / 403`), ResourceQuota (`403`)
  - Secret encryption-at-rest (`0` plaintext/base64 leaks in SQLite, WAL, SHM, or audit log) + Audit JSONL
  - Local-Path PVC persistence across real container delete & recreate
  - Multi-node DaemonSet running simultaneously on both server and worker nodes
  - Batch Job (`Complete`) & CronJob spawning Jobs
  - Built-in RFC 1035 UDP DNS (`web-svc.demo.svc.cluster.local -> 10.43.0.10`), live L7 HTTP Ingress routing to container, Rolling Update, and CAS `409 Conflict`
  - CRD + Dynamic Custom Resource CRUD + Kubernetes Events
  - Online SQLite WAL Snapshot save/restore, X.509 certificate rotation, and Secret key rotation (`k1 -> k2`)
  - Clean teardown: **0 remaining pods**, **0 orphaned `k3s_*` containers**, **227–243 Kiri wire-protocol ops per run**

### 2. Formal Verification — 6 Code-Anchored TLA+ Specs (`specs/tla/tlc_report.txt`)

Verified exhaustively with TLC at **base** and **`+1` larger** model sizes, anchored to commit `ddc5a0a1f0af`, with **20/20 planted mutant proofs (`ABLE TO FAIL`)**, **6/6 frozen invariant digests**, and **`escape hatches: 0`**:

| Spec | Invariants Verified | Base Distinct States | `+1` Distinct States | Mutants Killed |
| :--- | :--- | ---: | ---: | :---: |
| `PodLifecycleFinalizer` | `NoDoubleBind`, `NoOrphanedLiveContainer`, `NoZombieResurrection`, `FinalizerRequiredBeforePurge` | 25 | 36 | 4/4 |
| `DeploymentReconcile` | `SingleLeaderReconcile`, `ReplicaUpperBound`, `NoTerminatingCountedAsReady` | 211 | 646 | 3/3 |
| `ResourceVersionCAS` | `NoLostUpdate`, `MonotonicResourceVersion`, `OutboxMatchesCommittedWrites` | 21 | 309 | 3/3 |
| `SecretEncryptionAtRest` | `NoPlaintextPersisted`, `TamperAlwaysRejected`, `WrongKeyRejected`, `DecryptMatchesPlaintext` (incl. `RotateSecretKey`) | 514 | 3,620 | 4/4 |
| `AgentJoinAndLeaseFailover` | `NoUnauthenticatedAgentJoin`, `NoSplitBrainDualContainer`, `StaleAgentCasRejected` | 88 | 256 | 3/3 |
| `PvcBindingAndJobCompletion` | `PvcBoundAtMostOnce`, `JobActiveWithinParallelism`, `JobTerminalConvergence` | 161 | 1,462 | 3/3 |
| **Total** | **20 Invariants (0 deadlocks, 100% actions enabled)** | **1,020** | **6,329** | **20/20** |

Run the entire verification gate locally with:

```bash
make all   # lock + audit + test + build + 3-run live E2E + 6-spec TLA+ verification
```

---

## Architecture & Scope Boundaries

See [ARCHITECTURE.md](ARCHITECTURE.md) for the 4-layer DDD boundary map, bounded contexts, native OpenSSL 3 / DNS / Ingress shim design, and explicit operational boundaries (including macOS Kiri VM proxy bridging and absence of kernel CNI/iptables overlay networking).

## License

Apache License 2.0 — see [LICENSE](LICENSE).
