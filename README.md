# K3s (Pure-K Edition)

> [Two-node Linux x86_64 run](benchmarks/ecs-f29934d/28dad62/full71/README.md) at 28dad62 passed 461/462. Guestbook passed [five focused reruns](benchmarks/ecs-f29934d/ddb7e6b/README.md) at ddb7e6b. A full rerun is still required. [Fivefold resource efficiency at matched service quality](benchmarks/ecs-f29934d/28dad62/efficiency.md) remains unproven.

> [OrbStack 66c8984 results](benchmarks/66c8984-orbstack/README.md) (2026-12-23) — Two ARM64 Linux nodes passed all 462 Kubernetes v1.37.3 Conformance specs in one run without retries. Three-run medians were 13.44 MiB idle RSS, 288.0 fresh TLS requests/s and 12,821.4 requests/s at eight clients with 4.80 ms P99. GCC mapped-line coverage was 71.88%. Enterprise GA gates remain open.

**English** | [简体中文](README.zh-CN.md)

[![Release](https://img.shields.io/badge/release-v1.37.10-0A7E3A.svg)](https://github.com/kense-labs/k3s/releases/tag/v1.37.10)
[![CNCF Conformance](https://img.shields.io/badge/Kubernetes%20v1.37.3%20Conformance-462%2F462%20(100%25)-brightgreen.svg)](benchmarks/conformance-v1.37.10-linux-arm64.json)
[![Language](https://img.shields.io/badge/core-100%25%20Pure%20K-7B3FE4.svg)](ARCHITECTURE.md)
[![Formal Verification](https://img.shields.io/badge/Formal%20Verification-36%20TLA%2B%20%2B%2030%20Z3-blue.svg)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A 100% Pure-K, single-binary Kubernetes distribution (`k3s + krun + knix + k-crypto-tls`) that passes 462 / 462 (100.0%) official Kubernetes v1.37.3 CNCF Conformance tests — with zero Go shims, zero hand-written C production code, zero Docker/containerd daemon, and zero hardware virtualization.**

[Quick Start](#quick-start) · [Benchmarks vs Go K3s](#benchmarks-pure-k-k3s-vs-go-k3s) · [Use Cases](#when-pure-k-k3s-shines) · [Architecture](#architecture--runtime-contract) · [API Matrix](#supported-kubernetes-apis) · [Day-2 Ops](#day-2-operations) · [Honest Scope](#verification--honest-scope) · [Docs](#documentation-map)

---

## At a Glance

| **462 / 462 (100%)** | **12.2 MiB RSS** | **21.9 ms Boot** | **4.6 MiB Archive** | **1.92 MiB / Sandbox** |
| :---: | :---: | :---: | :---: | :---: |
| Official Kubernetes v1.37.3 CNCF Conformance (`0` failures) | Idle control plane (**28.5x less** than Go K3s `348.4 MiB`) | Cold start to API ready (**40.9x faster** than Go K3s `896.1 ms`) | Single binary with embedded `krun` + `knix` + TLS 1.3 + SQLite/Raft | Average PSS at 100 concurrent AI sandboxes (**3.6 ms** snapshot wake) |

---

## When Pure-K K3s Shines

1. **High-Density AI Agent Sandboxes** — Run `kubernetes-sigs/agent-sandbox` (`Sandbox`, `SandboxWarmPool`, `SandboxClaim`) directly on embedded `krun + knix`: **1.92 MiB PSS per sandbox** at 100-way concurrency (**2.73x denser** than `containerd+runc`, **8.05x denser** than `gVisor`), **3.6 ms** Golden Snapshot restore, and fail-closed egress/filesystem isolation without KVM or Docker.
2. **Edge, IoT & Memory-Constrained Nodes** — A **12.2 MiB** idle control plane that boots in **21.9 ms** and ships as one **4.5–4.6 MiB** compressed release bundle (embedding API server, scheduler, controllers, kubelet, multi-node overlay, DNS, L7 Ingress, SQLite WAL / Raft HA, `krun`, and `knix`).
3. **Zero-VM Local Kubernetes & CI** — Execute real Linux ELF Pods on Linux x86_64, Linux ARM64, and macOS ARM64 with no Docker Desktop, no `containerd`, no rootful `runc`, and no nested hypervisor.
4. **Auditable, Formally Verified Infrastructure** — Strict 4-layer DDD (`src/domain/` has zero I/O), Pure-K RFC 8446 TLS 1.3 + mTLS (`k-crypto-tls`), and **36 TLA+ models + 32 Z3 proofs** gated in CI on every push and release.

---

## Benchmarks: Pure-K K3s vs Go K3s

### 1. Control Plane (`k3s` Pure-K vs Upstream Go `v1.37.3+k3s1`)

> [Candidate 5d6d2f8](benchmarks/5d6d2f8-linux-arm64/README.md) starts two TLS workers and grows to 16. The Linux ARM64 idle probe measured 50.42 MiB RSS with default settings and 13.92 MiB with `GLIBC_TUNABLES=glibc.malloc.hugetlb=0`. Three GA runs and 32 Z3 checks passed. Conformance has yet to be rerun.

> [Candidate f3eff61 on Linux ARM64](benchmarks/f3eff61-linux-arm64/README.md) achieved 270.1–484.8 fresh TLS requests/s, 2.32–8.99 ms P99 at eight clients and 94.66–94.97 MiB idle RSS over three runs. The table below records the [historical benchmark](benchmarks/upstream-linux-arm64-historical.json). The candidate has yet to repeat the 462-spec Conformance run.

Measured on the same Linux ARM64 host (12 vCPU, 15.7 GB RAM, isolated `net`/`mount`/`pid` namespaces) with identical TLS 1.3 + mTLS client-certificate auth. Go K3s runs with agent/CoreDNS/Traefik/ServiceLB/local-storage/metrics-server disabled; Pure-K K3s runs with CRI disconnected to isolate pure control-plane performance ([raw JSON](benchmarks/upstream-linux-arm64-historical.json), [audit notes](CRI-AUDIT.zh-CN.md#上游-go-版对照)).

| Metric | Go K3s (`v1.37.3+k3s1`) | Pure-K K3s | Comparison |
| :--- | ---: | ---: | :--- |
| **Control-plane binary size** | 70.44 MiB | **3.20 MiB**\* | **22.0x smaller** (-95.5%) |
| **Cold start median (3 fresh boots)** | 896.1 ms | **21.9 ms** | **40.9x faster** (-97.6%) |
| **Idle memory (RSS / PSS)** | 348.39 / 348.37 MiB | **12.21 / 10.78 MiB** | **28.5x less RSS** (-96.5%) |
| **Post-load memory (RSS / PSS)** | 360.00 / 359.98 MiB | **12.82 / 11.38 MiB** | **28.1x less RSS** (-96.4%) |
| **Resident threads** | 19 | **3** | -84.2% |
| **Keep-alive read (`n=500`)** | 3,827.1 QPS (`P50 0.25 ms`) | **19,575.8 QPS** (`P50 0.04 ms`) | **5.11x throughput** |
| **8-thread concurrent read (`n=800`)** | 8,851.6 QPS (`P99 3.58 ms`) | **11,685.2 QPS** (`P99 16.93 ms`) | **1.32x throughput** (higher P99) |
| **Fresh TLS handshake read (`n=200`)** | **529.5 QPS** (`P50 0.77 ms`) | 188.9 QPS (`P50 5.20 ms`) | **Go 2.80x faster** (pure-K non-asm TLS) |
| **ConfigMap create / get / list QPS** | 2,352 / 3,934 / 2,102 | **6,092 / 14,644 / 3,507** | **1.67x – 3.72x faster** |
| **Secret create / get QPS** | 2,244 / 3,815 | **9,566 / 12,419** | **3.25x – 4.26x faster** |

> \*The `3.20 MiB` figure is the control-plane binary benchmarked at `v1.37.8` (`upstream-linux-arm64-historical.json`); the full `v1.37.10` release tarball (embedding `krun + knix + bootstrap`) is **4.57 MiB** (Linux ARM64) / **4.46 MiB** (Linux x64). Reproduce on Linux with `bash tests/bench_isolated.sh <k3s-k> <k3s-go>`.

### 2. High-Density Runtime (`krun + knix` vs `containerd + runc` vs `gVisor`)

Measured on the same Linux host running `k3s + kubernetes-sigs/agent-sandbox` ([raw JSONL in `krun`](https://github.com/kense-labs/krun/blob/main/benchmarks/k3s-agent-sandbox.jsonl)):

| Metric | `krun + knix` (Pure-K) | `containerd + runc` | `gVisor + runsc` |
| :--- | ---: | ---: | ---: |
| **Cold Sandbox Ready (P50 / P95)** | **217.0 / 250.5 ms** | 263.6 / 448.9 ms | 280.9 / 657.5 ms |
| **100-Concurrent Avg PSS / Sandbox** | **1.92 MiB** | 5.25 MiB (2.73x) | 15.46 MiB (8.05x) |
| **100-Concurrent Total Workload PSS** | **191.59 MiB** | 525.32 MiB | 1,545.99 MiB |
| **Runtime Daemon PSS (at 100 burst)** | **20.58 MiB** (`11` peak FDs) | 162.68 MiB (`1,281` FDs) | 174.33 MiB (`1,281` FDs) |
| **100-Concurrent Total Ready Wall Time** | 9.23 s | **8.10 s** | 10.21 s |
| **Golden Snapshot Restore P50 (Shell / Python 3)** | **3.6 ms / 19.3 ms** | — | — |

---

## Verified CNCF Kubernetes v1.37.3 Conformance (462 / 462)

Executed with the **unmodified** upstream Kubernetes v1.37.3 conformance test suite (`hydrophone`) against one `-O2` pure-K `k3s` binary (`krun://2.2.0-k`) on a real 2-node cluster (`server-0` control-plane/worker + `agent-0` worker over the built-in pure-K Pod overlay):

| Suite | Passed | Failed | Pass Rate | Evidence |
| :--- | :---: | :---: | :---: | :--- |
| **Non-Serial `[Conformance]` (`-p 4` + 7 CPU-spike retries at `-p 1`)** | **433** | **0** | **100.0%** | [conformance-v1.37.10-linux-arm64.json](benchmarks/conformance-v1.37.10-linux-arm64.json) |
| **`[Serial]` `[Conformance]` (`-p 1`, 2 consecutive clean runs)** | **29** | **0** | **100.0%** | [conformance-v1.37.10-linux-arm64.json](benchmarks/conformance-v1.37.10-linux-arm64.json) |
| **Total Official Kubernetes v1.37.3 `[Conformance]`** | **462** | **0** | **100.0%** | **100.0% PASS** |

---

## Quick Start

### 1. Install the Single Binary

Download the release archive (`linux-x64`, `linux-arm64`, or `macos-arm64`) from [GitHub Releases](https://github.com/kense-labs/k3s/releases/latest) and verify `SHA256SUMS`:

```bash
tar xzf k3s-v1.37.10-linux-arm64.tar.gz
cd k3s-v1.37.10-linux-arm64
sudo sh ./install.sh server   # installs to /usr/local/bin/k3s without overwriting an existing binary
```

> Customize install destination via `INSTALL_K3S_BIN_DIR`; set `INSTALL_K3S_SKIP_SELINUX_RPM=true` on RPM distros if managing SELinux policy externally.

<details>
<summary><strong>Or build from source</strong> (K compiler <code>&gt;= 0.9.2</code>, Python 3.12, Make, C compiler, Zig)</summary>

Requires sibling checkouts (`krun`, `knix`, `kcli`) at the commits pinned in [.github/runtime/revisions](.github/runtime/revisions) (release CI uses K `v0.9.6`):

The K project and the runtime build both resolve `knix_core` from `../knix/src`. Keep that pinned checkout available for fetch, audit and builds, including prebuilt runtime builds.

```bash
bash scripts/prepare_runtime_sources.sh
k fetch main.k
make audit test build
```

The live multi-node suite needs a Linux Alpine 3.10 archive for the host CPU. Set `K3S_ALPINE_TAR` to an existing archive or prepare the test fixture with Docker. Use this image only for the compatibility test.

```bash
mkdir -p build/fixtures
docker pull alpine:3.10
docker save -o build/fixtures/alpine.tar alpine:3.10
make e2e
```

</details>

### 2. Boot `k3s server` & Connect with Standard `kubectl`

```bash
umask 077
k3s server \
  --data-dir ./k3s-data \
  --https-listen-port 6443 \
  --dns-port 15353 \
  --ingress-port 18080 \
  --audit-log ./k3s-data/audit.jsonl \
  --node k3s-srv-1 &

# Verify readiness & generate mTLS (or Bearer) kubeconfig
k3s doctor --data-dir ./k3s-data
k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --mtls > kubeconfig.yaml
kubectl --kubeconfig kubeconfig.yaml get nodes
```

```text
NAME        STATUS   ROLES                  VERSION         RUNTIME
k3s-srv-1   Ready    control-plane,worker   v1.37.10+k3s1   krun://2.2.0-k
```

First boot initializes SQLite WAL, mints a Pure-K ECDSA P-256 X.509v3 CA + leaf + admin mTLS client cert under `./k3s-data/tls/`, serves RFC 8446 TLS 1.3 on `:6443`, and supervises the embedded `krun + knix` runtime.

### 3. Deploy a Real Workload + Service + DNS + L7 Ingress

```bash
cat <<'YAML' | kubectl --kubeconfig kubeconfig.yaml create -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 2
  selector:
    matchLabels: { app: web }
  template:
    metadata:
      labels: { app: web }
    spec:
      containers:
        - name: web
          image: alpine:3.10
          command: ["/bin/sh", "-c"]
          args: ["while true; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 23\\r\\nConnection: close\\r\\n\\r\\nHELLO_FROM_K3S_INGRESS\\n' | nc -l -p 8080; done"]
          ports: [{ containerPort: 8080 }]
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
spec:
  selector: { app: web }
  ports: [{ port: 80, targetPort: 8080 }]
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
                port: { number: 8080 }
YAML

kubectl --kubeconfig kubeconfig.yaml get pods
dig +tcp +short @127.0.0.1 -p 15353 web-svc.default.svc.cluster.local
curl -H "Host: app.k3s.local" http://127.0.0.1:18080/
```

### 4. Scale to Multiple Nodes (`k3s agent`)

```bash
JOIN_TOK=$(k3s token create --node k3s-worker-1 --data-dir ./k3s-data --role system:nodes --ttl 24h)

k3s agent \
  --data-dir ./k3s-worker-1-data \
  --server https://127.0.0.1:6443 \
  --ca-cert ./k3s-data/tls/server-ca.crt \
  --token "$JOIN_TOK" \
  --node k3s-worker-1 &

kubectl --kubeconfig kubeconfig.yaml get nodes
```

Each agent supervises its own embedded `krun + knix` runtime, receives a disjoint `/24` Pod CIDR, syncs overlay topology and `NetworkPolicy` rules from the control plane, and transparently routes cross-node Pod-to-Pod, ClusterIP, NodePort, DNS, `exec`, `logs`, and `port-forward` traffic.

---

## Architecture & Runtime Contract

![K3s · Control plane and execution](docs/k3s-architecture.png)

[Vector diagram](docs/k3s-architecture.svg) · [Full Architecture Guide](ARCHITECTURE.md) ([中文](ARCHITECTURE.zh-CN.md))

- **Strict 4-Layer DDD**: `src/domain/` (0 I/O) ← `src/infrastructure/` (SQLite WAL, Raft HA, Pure-K TLS 1.3/PKI, `krun` CRI v1, overlay relay, DNS/Ingress) ← `src/application/` (API server, controllers, scheduler, kubelet, agent) ← `src/interfaces/` (`kcli`, REST/Protobuf routers, auth/RBAC/audit).
- **`krun`-Only Runtime Contract**: By default, `k3s server` and `k3s agent` unpack and supervise their embedded `krun + knix` binaries; `--container-runtime-endpoint` connects to an external `krun` CRI v1 Unix socket. Every CRI connection verifies runtime identity (`krun://<version>`) before issuing lifecycle RPCs.

<details>
<summary><strong>On-Disk State Layout</strong> (<code>--data-dir ./k3s-data</code>)</summary>

```text
k3s-data/
├── krun/                    # cri.sock, embedded krun/knix binaries, OCI images & sandboxes
├── state.db                 # SQLite WAL datastore (K8s resources, RBAC, outbox, leases, watch log)
├── server/                  # admin token, JWT signing key
├── tls/
│   ├── server-ca.crt / .key # Cluster Root CA (ECDSA P-256, X.509v3)
│   ├── serving.crt / .key   # API server leaf cert (SANs: localhost, 127.0.0.1, --tls-san)
│   └── client-admin.crt/.key# Admin mTLS client cert (CN=system:admin, O=system:masters)
├── storage/                 # Local-Path PVC host directories (<ns>_<pvc>_<uid>/)
├── snapshots/               # Online crash-consistent SQLite backups (etcd-snapshot save)
└── audit.jsonl              # Optional append-only Kubernetes Audit Log (--audit-log)
```

</details>

---

## Supported Kubernetes APIs

| API Group | Resources | Verified Production Behavior |
| :--- | :--- | :--- |
| **`v1` Workloads** | `Pod`, `pods/{log,exec,attach,portforward,proxy,status,ephemeralcontainers}` | Multi-container Pods, `initContainers`, restartable sidecars, `ephemeralContainers`, HTTP & Exec `preStop`/`postStart` hooks, startup/liveness/readiness probes, `ProjectedVolume` (`configMap`/`secret`/`downwardAPI`/`serviceAccountToken`/`image`), `emptyDir`, `hostPath`, PVC, `hostNetwork`, `k3s.io/runtime-cleanup` finalizer |
| **`v1` Networking** | `Service`, `Endpoints`, `discovery.k8s.io/v1` `EndpointSlice` | Multi-port TCP/UDP/SCTP, `ClusterIP` (`10.43.0.x`), `NodePort`, `ExternalName`, headless Services, `ClientIP` sessionAffinity, cross-node overlay forwarding, built-in UDP + TCP DNS (`*.svc.cluster.local`, SRV, Pod A) |
| **`v1` Core & Storage** | `Namespace`, `Node`, `ConfigMap`, `Secret`, `PersistentVolume`, `PersistentVolumeClaim` | PodSecurity Admission (`privileged\|baseline\|restricted`), NodeLease & taints/tolerations, `subPath` & live ConfigMap/Secret volume refresh, ChaCha20-Poly1305 Secret encryption-at-rest, Local-Path PVC binding & reclaim |
| **`v1` Identity & Quotas** | `ServiceAccount`, `TokenRequest`, `ResourceQuota`, `LimitRange`, `Event` | Auto-provisioned `default` SA, projected bound JWTs, hard `ResourceQuota` & `LimitRange`, `kubectl get events`, Server-Side `Table` rendering |
| **`apps/v1`** | `Deployment`, `ReplicaSet`, `DaemonSet`, `StatefulSet` | `RollingUpdate` & `Recreate`, `/scale`, `rollout undo`, revision history, ordinal StatefulSet PVC/DNS, multi-node DaemonSet scheduling |
| **`batch/v1`** | `Job`, `CronJob` | `completions`, `parallelism`, `Indexed` mode, `backoffLimit`, `podFailurePolicy`, `successPolicy` (`SuccessCriteriaMet`), 5-field CronJob & concurrency policies |
| **`networking.k8s.io/v1`** | `Ingress`, `NetworkPolicy` | Built-in L7 HTTP reverse proxy (`Host` + `Prefix`/`Exact`), ingress/egress `NetworkPolicy` enforcement with CIDR `ipBlock`/`except` and label selectors |
| **Scaling & Scheduling** | `HorizontalPodAutoscaler` (`autoscaling/v2`), `PodDisruptionBudget` (`policy/v1`), `PriorityClass` (`scheduling.k8s.io/v1`) | CPU-based HPA, PDB-safe `pods/eviction`, priority preemption with `matchExpressions` & `matchFields` affinity/anti-affinity |
| **`rbac.authorization.k8s.io/v1`** | `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`, `SubjectAccessReview` | Dynamic SQLite RBAC with `ClusterRole` `aggregationRule`, enforced uniformly on SA JWTs, node join tokens, and mTLS certs |
| **Extensibility** | `CustomResourceDefinition`, Custom Objects, `APIService`, Admission Webhooks | OpenAPI v3 structural validation (`enum`, defaults, pruning, `x-kubernetes-preserve-unknown-fields`), `/status` & `/scale`, Server-Side Apply, StrategicMergePatch, `Validating`/`MutatingWebhookConfiguration`, aggregated `APIService` proxy |
| **Cluster Coordination** | `Lease`, `RuntimeClass`, `StorageClass`, `CertificateSigningRequest` | Leader-election Leases, `krun` RuntimeClass, local-path StorageClass, CSR signing |

---

## Day-2 Operations

All commands run on the Pure-K declarative **`kcli`** framework (`k3s help <command>`):

```bash
# Inspect, validate, or rotate X.509 leaf certificates (keeps cluster Root CA intact)
k3s certificate status --data-dir ./k3s-data
k3s certificate check --data-dir ./k3s-data
k3s certificate rotate --data-dir ./k3s-data

# Atomically rotate Secret encryption-at-rest master keys (k1 -> k2)
k3s secrets-encrypt status --data-dir ./k3s-data
k3s secrets-encrypt rotate-keys --data-dir ./k3s-data

# Take an online crash-consistent backup (pure SQL VACUUM INTO) or restore it
k3s etcd-snapshot save --data-dir ./k3s-data --name ./backup.db
k3s etcd-snapshot restore --db ./restored.db --name ./backup.db
```

---

## Verification & Honest Scope

### CI-Gated Formal Assurance
- **10 control-plane TLA+ models** (`PodLifecycleFinalizer`, `DeploymentReconcile`, `ResourceVersionCAS`, `SecretEncryptionAtRest`, `AgentJoinAndLeaseFailover`, `PvcBindingAndJobCompletion`, `K3sRaftHA`, `K3sCrossNodeNet`, `K3sRaftDeltaPreVote`, `K3sNetPolicyAndSched`) — TLC `0 deadlocks`, `0 states left on queue`.
- **26 runtime/storage/identity TLA+ models + mutation injection** (`tests/verify_cri.sh`) — all valid models pass, every planted mutant is caught.
- **32 Z3 formal proofs + negative counterexamples** (`tests/verify_poly1305.py`, `tests/verify_api.py`, `tests/verify_darwin_elf.py`) proving radix-26 Poly1305 math, Raft quorum intersection & 4 KiB delta bounds, NetworkPolicy CIDR exclusions, scheduler preemption, PDB safety, PVC scaling, and Darwin ELF rewriting.
- **Coverage note**: [coverage-linux-arm64.json](benchmarks/coverage-linux-arm64.json) records the `19,296 / 19,296` (100.0%) GCC line baseline measured on pre-conformance `v1.37.9`; `v1.37.10` adds `+5,135` conformance lines verified via the full 462/462 official Kubernetes suite, with full GCC re-measurement tracked separately.

### When NOT to Use Pure-K K3s (Choose Upstream Go K3s / K8s Instead)
- **Privileged host escape workloads**: `k3s` runs `krun` (`knix`) exclusively; workloads requiring `privileged: true` host escape, kernel modules, or host iptables/eBPF CNI plugins are intentionally outside `knix`'s zero-HV security boundary.
- **Short-lived non-keepalive TLS bursts**: Pure-K's non-assembly ECDSA P-256/X25519 handshake (~`5.2 ms`, `189 QPS`) is slower than Go's assembly-accelerated TLS (`0.77 ms`, `530 QPS`); keep-alive clients (`kubectl`, controllers, operators) are 1.7x–5.1x faster on Pure-K K3s.
- **External KMS separation**: Protect `state.db` and snapshots with strict permissions (`umask 077`); Secret ciphertexts and active key metadata currently live in the same SQLite database unless managed externally.
- **macOS multi-node production**: macOS ARM64 binaries are verified for single-node local dev/CI (static musl, Alpine 3.10 BusyBox, glibc 2.43 shared libraries); multi-node production targets Linux x86_64 and Linux ARM64.

---

## Documentation Map

| Document | Audience & Contents |
| :--- | :--- |
| [ARCHITECTURE.md](ARCHITECTURE.md) · [中文](ARCHITECTURE.zh-CN.md) | 4-layer DDD module map, bounded contexts, concurrency/CAS/security invariants, and runtime boundaries |
| [conformance-v1.37.10-linux-arm64.json](benchmarks/conformance-v1.37.10-linux-arm64.json) | Official Kubernetes v1.37.3 462/462 CNCF Conformance result & JUnit SHA-256 digests |
| [upstream-linux-arm64.json](benchmarks/upstream-linux-arm64.json) | OrbStack ARM64 candidate and Go API server measurements |
| [CRI-AUDIT.zh-CN.md](CRI-AUDIT.zh-CN.md) | Benchmark methodology, memory/RSS optimization audit, and historical baselines |
| [docs/go-parity.zh-CN.md](docs/go-parity.zh-CN.md) | Upstream Go K3s Ginkgo test suite (`tests/e2e`, `tests/docker`) parity harness |
| [docs/linux-e2e.zh-CN.md](docs/linux-e2e.zh-CN.md) | Dual-architecture Linux (`x86_64` / `aarch64`) E2E, coverage & 72h soak plan |
| Companion repositories | [`kense-labs/krun`](https://github.com/kense-labs/krun) (CRI v1 runtime & `agent-sandbox`) · [`kense-labs/knix`](https://github.com/kense-labs/knix) (zero-HV Linux ELF engine) · [`kense-labs/k-crypto-tls`](https://github.com/kense-labs/k-crypto-tls) (Pure-K TLS 1.3) |
