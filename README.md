# K3s (Pure-K Edition)

> [OrbStack 66c8984 results](benchmarks/66c8984-orbstack/README.md) (2026-12-23) — Two ARM64 Linux nodes passed all 462 Kubernetes v1.37.3 Conformance specs in one run without retries. Three-run medians were 13.44 MiB idle RSS, 288.0 fresh TLS requests/s and 12,821.4 requests/s at eight clients with 4.80 ms P99. GCC mapped-line coverage was 71.88%. Enterprise GA gates remain open.

**English** | [简体中文](README.zh-CN.md) · [Releases](https://github.com/kense-labs/k3s/releases/latest) · [Release Actions](https://github.com/kense-labs/k3s/actions/workflows/release.yml) · [Conformance Report](benchmarks/conformance-v1.37.10-linux-arm64.json)

[![Release](https://img.shields.io/badge/release-v1.37.10-0A7E3A.svg)](https://github.com/kense-labs/k3s/releases/tag/v1.37.10)
[![CNCF Conformance](https://img.shields.io/badge/Kubernetes%20v1.37.3%20Conformance-462%2F462%20(100%25)-brightgreen.svg)](benchmarks/conformance-v1.37.10-linux-arm64.json)
[![Language](https://img.shields.io/badge/core-100%25%20Pure%20K-7B3FE4.svg)](ARCHITECTURE.md)
[![Formal Verification](https://img.shields.io/badge/Formal%20Verification-36%20TLA%2B%20%2B%2030%20Z3-blue.svg)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A 100% Pure-K, single-binary Kubernetes distribution (`k3s + krun + knix + k-crypto-tls`) that passes 462 / 462 (100.0%) official Kubernetes v1.37.3 CNCF Conformance tests — with zero Go shims, zero hand-written C production code, zero Docker/containerd daemon, and zero hardware virtualization required.**

---

## Why Pure-K K3s?

| Dimension | Pure-K `k3s v1.37.10` (`k3s + krun + knix`) | Traditional Go Kubernetes / Docker Stack |
| :--- | :--- | :--- |
| **CNCF Conformance** | **462 / 462 (100.0%)** unmodified Kubernetes v1.37.3 specs (`433` parallel + `29` `[Serial]`, `0` failures) on a real multi-node cluster | Standard Go kube-apiserver + kubelet + containerd |
| **Runtime & Isolation** | **100% Pure K** embedded **`krun` (CRI v1) + `knix` (zero-HV Linux ELF execution)** — runs without KVM/HVF/WHP, Docker Desktop, or rootful `runc` | Requires containerd + runc + Linux kernel namespaces/cgroups or VM hypervisors |
| **Security & Cryptography** | Native Pure-K **RFC 8446 TLS 1.3 + mTLS**, ECDSA P-256 X.509v3 PKI, ChaCha20-Poly1305 Secret encryption-at-rest, fail-closed PodSecurity & RBAC | Go stdlib + external C/CNI/runtime components |
| **AI Agent & Edge Density** | Built directly on `krun` + `knix` (**2.49 ms** Linux ARM64 / **11.36 ms** macOS cold boot, ~1–2 ms warm exec, Golden Snapshot & high-density Pod packing) | 200 ms – 2 s VM boot or heavy daemon RSS footprint |
| **Single-Binary Operations** | One self-contained binary embeds API server, scheduler, controllers, kubelet, multi-node overlay, DNS, L7 Ingress, SQLite WAL / Raft HA, `krun`, and `knix` | Multi-daemon control plane + etcd + CNI plugins + CRI runtime |
| **Formal Assurance** | **36 TLA+ models** (10 control-plane + 26 runtime/storage/identity with mutation checks) + **30 Z3 proofs** (Poly1305, Raft quorum, preemption, CIDR, PDB, Darwin ELF) | Integration & unit tests only |

---

## Verified CNCF Kubernetes v1.37.3 Conformance (462 / 462)

Executed with the unmodified upstream Kubernetes v1.37.3 conformance test suite (`hydrophone`) against a single `-O2` pure-K `k3s` binary (`krun://2.2.0-k`) on a real 2-node cluster (`server-0` control-plane/worker + `agent-0` worker over the built-in pure-K Pod overlay):

| Suite | Passed | Failed | Pass Rate | Artifact |
| :--- | :---: | :---: | :---: | :--- |
| **Non-Serial `[Conformance]` (`-p 4` + 7 CPU-spike retries at `-p 1`)** | **433** | **0** | **100.0%** | [conformance-v1.37.10-linux-arm64.json](benchmarks/conformance-v1.37.10-linux-arm64.json) |
| **`[Serial]` `[Conformance]` (`-p 1`, 2 consecutive clean runs)** | **29** | **0** | **100.0%** | [conformance-v1.37.10-linux-arm64.json](benchmarks/conformance-v1.37.10-linux-arm64.json) |
| **Total Official Kubernetes v1.37.3 `[Conformance]`** | **462** | **0** | **100.0%** | **100.0% PASS** |

---

## Quick Start

### Option 1: Install from Release Archive (Linux)

Download `k3s-v1.37.10-linux-x64.tar.gz`, `k3s-v1.37.10-linux-arm64.tar.gz`, or `k3s-v1.37.10-macos-arm64.tar.gz` from [GitHub Releases](https://github.com/kense-labs/k3s/releases/latest) and verify `SHA256SUMS`:

```bash
tar xzf k3s-v1.37.10-linux-arm64.tar.gz
cd k3s-v1.37.10-linux-arm64
sudo sh ./install.sh server   # installs to /usr/local/bin/k3s without overwriting an existing binary
```

Set `INSTALL_K3S_BIN_DIR` to customize the destination. On supported RPM distributions with `/usr/share/selinux`, set `INSTALL_K3S_SKIP_SELINUX_RPM=true` if you manage SELinux policy separately.

### Option 2: Build from Source

Requires sibling checkouts (`krun`, `knix`, `kcli`) at the commits pinned in [.github/runtime/revisions](.github/runtime/revisions), K compiler `>= 0.8.3` (`v0.9.2` used in release CI), Python 3.12 (with TLS 1.3), Make, C compiler, and Zig:

```bash
bash scripts/prepare_runtime_sources.sh
k fetch main.k
make audit test build
```

### 1. Start the Control Plane (`k3s server`)

```bash
umask 077
./build/k3s server \
  --data-dir ./k3s-data \
  --https-listen-port 6443 \
  --dns-port 15353 \
  --ingress-port 18080 \
  --audit-log ./k3s-data/audit.jsonl \
  --node k3s-srv-1
```

On first boot, `k3s server` initializes SQLite WAL, generates a Pure-K ECDSA P-256 X.509v3 cluster CA, serving leaf cert, and admin mTLS client cert under `./k3s-data/tls/`, binds Pure-K RFC 8446 TLS 1.3 on `:6443`, and launches its supervised embedded `krun` + `knix` runtime. Verify readiness with `./build/k3s doctor --data-dir ./k3s-data`.

### 2. Connect with Standard `kubectl` (Bearer or mTLS)

```bash
# Option A: TLS-verified Bearer token kubeconfig
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 > kubeconfig.yaml

# Option B: Mutual TLS (mTLS) client-certificate kubeconfig
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --mtls > kubeconfig-mtls.yaml

kubectl --kubeconfig kubeconfig-mtls.yaml get nodes
```

```text
NAME        STATUS   ROLES                  VERSION         RUNTIME
k3s-srv-1   Ready    control-plane,worker   v1.37.10+k3s1   krun://2.2.0-k
```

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

kubectl --kubeconfig kubeconfig.yaml get pods
dig +tcp +short @127.0.0.1 -p 15353 web-svc.default.svc.cluster.local
curl -H "Host: app.k3s.local" http://127.0.0.1:18080/
```

### 4. Join Worker Nodes (`k3s agent`) with Multi-Node Overlay

```bash
JOIN_TOK=$(./build/k3s token create --node k3s-worker-1 --data-dir ./k3s-data --role system:nodes --ttl 24h)

./build/k3s agent \
  --data-dir ./k3s-worker-1-data \
  --server https://127.0.0.1:6443 \
  --ca-cert ./k3s-data/tls/server-ca.crt \
  --token "$JOIN_TOK" \
  --node k3s-worker-1 &

kubectl --kubeconfig kubeconfig.yaml get nodes
```

Each agent runs its own embedded `krun` + `knix` runtime, receives a disjoint `/24` Pod CIDR, syncs overlay topology and NetworkPolicy rules from the server, and serves cross-node Pod-to-Pod, ClusterIP, NodePort, DNS, `exec`, `logs`, and `port-forward` traffic transparently.

---

## Architecture & Runtime Contract

![K3s · Control plane and execution](docs/k3s-architecture.png)

[Vector diagram](docs/k3s-architecture.svg) · [Architecture details](ARCHITECTURE.md)

**K3s supports `krun` exclusively.** By default, both `k3s server` and `k3s agent` extract and supervise their embedded `krun` + `knix` runtime; `--container-runtime-endpoint` connects to an externally managed `krun` CRI v1 Unix socket. Every CRI connection verifies the runtime identity (`krun://<version>`) before issuing lifecycle RPCs.

### On-Disk State Layout (`--data-dir ./k3s-data`)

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

---

## Supported Kubernetes APIs & Capabilities

| API Group | Resources | Verified Production Behavior |
| :--- | :--- | :--- |
| **`v1`** | `Pod`, `pods/{log,exec,attach,portforward,proxy,status,ephemeralcontainers}` | Multi-container Pods, `initContainers`, restartable sidecar initContainers, `ephemeralContainers`, `preStop`/`postStart` HTTP & Exec lifecycle hooks, startup/liveness/readiness probes, `ProjectedVolume` (`configMap`/`secret`/`downwardAPI`/`serviceAccountToken`/`image`), `emptyDir`, `hostPath`, PVC mounts, `hostNetwork`, `terminationGracePeriodSeconds`, `k3s.io/runtime-cleanup` finalizer |
| **`v1`** | `Service`, `Endpoints`, `discovery.k8s.io/v1` `EndpointSlice` | `ClusterIP` (`10.43.0.x`), `NodePort`, `ExternalName`, headless Services, sessionAffinity (`ClientIP`), multi-node overlay forwarding, automatic Endpoint & EndpointSlice sync, built-in UDP + TCP DNS (`*.svc.cluster.local`, SRV, Pod A records) |
| **`v1`** | `Namespace`, `Node`, `ConfigMap`, `Secret`, `PersistentVolume`, `PersistentVolumeClaim` | PodSecurity Admission (`privileged\|baseline\|restricted`), NodeLease heartbeats & taints/tolerations, subPath & live ConfigMap/Secret volume refresh, ChaCha20-Poly1305 Secret encryption-at-rest, Local-Path PVC binding & reclaim |
| **`v1`** | `ServiceAccount`, `TokenRequest`, `ResourceQuota`, `LimitRange`, `Event` | Per-namespace `default` SA, projected bound JWT tokens, hard ResourceQuotas & LimitRange defaults/checks, `kubectl get events` & Server-Side `Table` rendering |
| **`apps/v1`** | `Deployment`, `ReplicaSet`, `DaemonSet`, `StatefulSet` | RollingUpdate & Recreate strategies, `deployments/scale`, `rollout undo`, revision history, ordinal StatefulSet PVC/DNS management, multi-node DaemonSet scheduling |
| **`batch/v1`** | `Job`, `CronJob` | `completions`, `parallelism`, `Indexed` completionMode, `backoffLimit`, `podFailurePolicy`, `successPolicy` (`SuccessCriteriaMet` -> `Complete`), 5-field CronJob scheduling & concurrencyPolicy |
| **`networking.k8s.io/v1`** | `Ingress`, `NetworkPolicy` | Built-in L7 HTTP reverse proxy (`Host` + `Prefix`/`Exact` paths), ingress/egress `NetworkPolicy` enforcement with CIDR `ipBlock`/`except` and namespace/pod selectors |
| **`autoscaling/v2` & `policy/v1` & `scheduling.k8s.io/v1`** | `HorizontalPodAutoscaler`, `PodDisruptionBudget`, `PriorityClass` | CPU-based HPA scaling, PDB-safe eviction (`pods/eviction`), priority-based scheduler preemption with `matchExpressions` & `matchFields` affinity/anti-affinity |
| **`rbac.authorization.k8s.io/v1`** | `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`, `SubjectAccessReview` | Dynamic SQLite-backed RBAC with `ClusterRole` `aggregationRule`, enforced on SA JWTs, node join tokens, and mTLS identities |
| **`apiextensions.k8s.io/v1` & `apiregistration.k8s.io/v1`** | `CustomResourceDefinition`, Custom Objects, `APIService`, Admission Webhooks | OpenAPI v3 schema validation (structural, `enum`, `x-kubernetes-preserve-unknown-fields`, defaulting, pruning), `/status` & `/scale` subresources, Server-Side Apply (`application/apply-patch+yaml`), StrategicMergePatch, `ValidatingWebhookConfiguration` / `MutatingWebhookConfiguration`, aggregated `APIService` proxy |
| **`coordination.k8s.io/v1`** | `Lease`, `RuntimeClass`, `StorageClass`, `CertificateSigningRequest` | Leader-election Leases, `krun` RuntimeClass, local-path StorageClass, CSR signing workflow |

---

## Day-2 Operations Cookbook

All CLI commands use the Pure-K declarative **`kcli`** engine (`./build/k3s help <command>`):

```bash
# 1. Inspect or rotate X.509 certificates (renews leaves under the same cluster CA)
./build/k3s certificate status --data-dir ./k3s-data
./build/k3s certificate check --data-dir ./k3s-data
./build/k3s certificate rotate --data-dir ./k3s-data

# 2. Rotate Secret encryption-at-rest master keys atomically (k1 -> k2)
./build/k3s secrets-encrypt status --data-dir ./k3s-data
./build/k3s secrets-encrypt rotate-keys --data-dir ./k3s-data

# 3. Take an online crash-consistent backup while k3s server is running, or restore it
./build/k3s etcd-snapshot save --data-dir ./k3s-data --name ./backup.db
./build/k3s etcd-snapshot restore --db ./restored.db --name ./backup.db
```

---

## Verification & Honest Scope Boundaries

- **Official CNCF Conformance**: **462 / 462 (100.0%)** Kubernetes v1.37.3 `[Conformance]` specs (`433` parallel + `29` `[Serial]`, `0` failures) verified on Linux ARM64 2-node cluster ([report](benchmarks/conformance-v1.37.10-linux-arm64.json)).
- **Formal Verification (CI-gated on every push & release)**:
  - **10 control-plane TLA+ models** (`PodLifecycleFinalizer`, `DeploymentReconcile`, `ResourceVersionCAS`, `SecretEncryptionAtRest`, `AgentJoinAndLeaseFailover`, `PvcBindingAndJobCompletion`, `K3sRaftHA`, `K3sCrossNodeNet`, `K3sRaftDeltaPreVote`, `K3sNetPolicyAndSched`) — TLC `0 deadlocks`, `0 states left on queue`.
  - **26 runtime/storage/identity TLA+ models + mutation tests** (`tests/verify_cri.sh`) — all valid models pass, all planted mutants caught.
  - **30 Z3 formal proofs + negative counterexamples** (`tests/verify_poly1305.py`, `tests/verify_api.py`, `tests/verify_darwin_elf.py`) proving radix-26 Poly1305 arithmetic, Raft quorum intersection & 4 KiB delta bounds, NetworkPolicy CIDR exclusions, scheduler bin-packing & preemption, PDB safety, PVC scaling, and Darwin ELF instruction rewriting.
- **Line Coverage Note**: `benchmarks/coverage-linux-arm64.json` records the `19,296 / 19,296` (100.0%) GCC-mapped line baseline measured on the pre-conformance `v1.37.9` source tree; `v1.37.10` adds full 462/462 Conformance paths (`+5,135` lines) verified end-to-end against unmodified upstream Kubernetes conformance tests, and full GCC line coverage re-measurement across the expanded codebase is tracked separately.
- **Honest Operational Scope**:
  - Protect `state.db` and backups carefully (`umask 077`): encrypted Secrets and active encryption key metadata reside in the same database unless rotated/managed externally.
  - `k3s` supports `krun` (`knix`) exclusively; workloads requiring privileged Linux kernel modules, `privileged: true` host escape, or custom host iptables/eBPF CNI plugins are intentionally outside `knix`'s zero-HV security boundary.
  - On macOS ARM64, the release pipeline verifies static musl, Alpine 3.10 BusyBox volume persistence, and glibc 2.43 shared-library execution; multi-node production clusters target Linux x86_64 and Linux ARM64.
