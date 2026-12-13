# K3s

**English** | [简体中文](README.zh-CN.md) · [Releases](https://github.com/kense-labs/k3s/releases/latest) · [Release Actions](https://github.com/kense-labs/k3s/actions/workflows/release.yml)

**A lightweight, single-binary Kubernetes distribution based on K.**

> **100% Pure K (0 C files · 0 OpenSSL) · 1.0 MiB binary · 22–25 MiB RAM · 57 ms cold start · Pure-K TLS 1.3 & mTLS · Formally verified in TLA+ · Zero GC**

Standard Kubernetes control planes require hundreds of megabytes of RAM and tens of megabytes of binaries before running a single workload. **K3s** is built from first principles in **100% pure K** on **KBoot 4-Layer DDD**, **SQLite WAL**, **pure-K RFC 8446 TLS 1.3 / ECDSA P-256 PKI**, and **Kiri** — delivering a single 1 MiB native binary with **zero C files and zero OpenSSL runtime dependency** that speaks standard `kubectl`, boots with fresh ECDSA P-256 X.509v3 certs & TLS 1.3/mTLS in **57 ms**, and mathematically proves its concurrency safety with **6 code-anchored TLA+ specifications**.

---

## Core Value

### 1. 70× Smaller, 15× Lighter, 43× Faster Cold Start — 100% Pure K
- **1.00 MiB** stripped Linux ARM64 binary (**1.16 MiB** x86_64, linking **only `libc.so.6` + `libm.so.6`** — zero `libssl`/`libcrypto`!), **22–25 MiB RAM**, and **zero runtime GC pauses**, compared to 70–78 MiB binaries and 345–439 MiB RAM for upstream Go K3s.
- **56.7 ms cold start** on ARM64 (**78.5 ms** on x86_64) from an empty directory to a live TLS 1.3 API server — including generating a fresh ECDSA P-256 root CA, API server leaf cert, and admin mTLS client cert in pure K!
- **Result:** Run a real `kubectl`-compatible cluster on **64–128 MiB edge gateways, industrial boxes, dense multi-tenant dev hosts, or per-test CI sandboxes** without OOMs, OpenSSL version headaches, or multi-second startup waits.

### 2. Mathematically Proven Safety — Not Just Happy-Path Tests
- Control-plane bugs live in rare races: `kubectl delete` colliding with Kubelet startup, dual controllers reconciling across a lease timeout, concurrent `PATCH` lost updates, stale worker status creating zombie containers, or Secret leaks on disk.
- Every critical state machine is **formally verified in TLA+**, anchored directly to source lines (`ddc5a0a1f0af`), checked exhaustively at base + `+1` scales, and validated with **20/20 planted mutants (`able-to-fail`)** and **0 escape hatches**.
- **Result:** Hard guarantees against orphaned containers, split-brain replicas, lost updates, and plaintext Secret leaks — verified by model checking, not hope.

### 3. True All-in-One Pure-K Binary — Zero Sidecar Tax, Zero OpenSSL
- No etcd cluster. No OpenSSL `libssl.so`. No external TLS reverse proxy. No CoreDNS pod burning 50 MiB. No Ingress controller pod burning 150 MiB.
- One pure-K binary natively embeds **RFC 8446 TLS 1.3 + mTLS (`TLS_CHACHA20_POLY1305_SHA256`, X25519, ECDSA P-256)**, **auto X.509v3 PKI & cert rotation**, **encrypted-at-rest Secrets (`k1 -> k2` online key rotation)**, **RFC 1035 DNS-over-TCP Service DNS**, **L7 HTTP Ingress**, **Local-Path PVCs**, **multi-node `k3s agent`**, and **crash-consistent online SQLite WAL snapshots (`VACUUM INTO`)** inside a single `--data-dir`.
- **Result:** Copy one ~1 MiB binary (zero shared library deps beyond libc/libm), run one command, get a complete cluster with Day-2 operations built in.

### 4. Readable, Auditable, Compiler-Enforced Architecture
- Only **10,724 LOC of K** (`src/` + `tests/`, plus 3,100 LOC vendored pure-K `cordis_cli` & `k-crypto-tls`, **0 `.c` files**) organized into strict **KBoot 4-Layer DDD** — `k audit` enforces **zero I/O** in `src/domain/` on every build.
- Built with idiomatic declarative **`cordis_cli`**, K structured concurrency (`task_scope` + `channel`), and native **Kiri** container runtime integration (`/kiri/wake` + `X-Kiri-Op`).
- **Result:** A systems engineer can read, audit, formally verify, and safely extend the entire Kubernetes control plane in an afternoon instead of months.

### Best-Fit Use Cases

| Scenario | Why K3s (K Edition) Wins |
| :--- | :--- |
| **Edge / IoT / Industrial Hardware (64–256 MiB RAM)** | Leaves >85% of device memory for actual workloads, with zero OpenSSL or runtime dependency hell. |
| **Ephemeral CI & Integration Test Clusters** | Spins up an isolated, TLS 1.3 + mTLS multi-node cluster in **57 ms** and tears down with **0 orphan containers**. |
| **Security-Sensitive & Auditable Deployments** | 100% pure-K memory-safe TLS 1.3/mTLS, zero-plaintext-at-rest Secrets, append-only Audit JSONL, and TLA+-proven invariants. |
| **K-Ecosystem Production Reference** | End-to-end pure-K blueprint combining K language, KBoot 4-Layer DDD, Cordis CLI, pure-K TLS 1.3, and Kiri runtime. |

---

## Comprehensive Comparison: K3s (100% Pure K) vs Go K3s (`v1.37.3+k3s1`)

All benchmark numbers below were measured head-to-head on **real Linux hardware** across two architectures using the identical reproducible harness [`tests/bench_vs_go_k3s.py`](tests/bench_vs_go_k3s.py):
- **Protocol parity**: Both servers authenticated via **native TLS 1.3 + mTLS client certificates** with **Secret encryption-at-rest enabled** (`--secrets-encryption` on Go K3s).
- **Conservative baseline (favoring Go K3s)**: Go K3s ran in its **lightest possible control-plane-only SQLite mode** (`--disable-agent --disable coredns --disable traefik --disable servicelb --disable local-storage --disable metrics-server`), whereas K3s (100% Pure K) ran with **all enterprise subsystems active** (pure-K TLS 1.3/mTLS, built-in DNS-over-TCP, built-in L7 Ingress, and Audit JSONL).

### 1. Linux x86_64 Server Benchmark (`Ubuntu 24.04.5 LTS`, Intel Xeon Gold 5418Y · 96 vCPU · 503 GiB RAM)

Raw JSON: [`tests/bench_toyou_x86_64.json`](tests/bench_toyou_x86_64.json)

| Metric (`linux/x86_64`) | K3s (100% Pure K) | Go K3s `v1.37.3+k3s1` (lightest mode) | Improvement |
| :--- | ---: | ---: | :---: |
| **Stripped binary size** | **1.16 MiB** (`1,218,928 B`, `libc+libm` only) | **77.9 MiB** (`81,653,922 B`) | **67.0× smaller** |
| **Cold start (median, fresh PKI + HTTPS 200)** | **78.5 ms** (min **77.8 ms**) | **3,389.9 ms** | **43.2× faster** |
| **Idle memory (PSS / RSS)** | **22.31 MiB / 25.18 MiB** | **370.15 MiB / 370.16 MiB** | **16.6× less PSS / 14.7× less RSS** |
| **Post-load peak memory (PSS / HWM)** | **23.02 MiB / 25.89 MiB** | **438.74 MiB / 438.75 MiB** | **19.1× less PSS / 16.9× less HWM** |
| **OS threads** | **6** | **102** | **17.0× fewer** |
| **On-disk `--data-dir` size** | **4.90 MiB** | **3.14 GiB** (`3,366 MiB`) | **655× smaller** |
| **Keep-Alive Read (1T, 500× `GET /namespaces`)** | **1,550.5 req/s** (`p50 0.50 ms`, `p99 0.71 ms`) | **268.9 req/s** (`p50 3.02 ms`, `p99 29.97 ms`) | **5.8× QPS · 42.2× lower p99** |
| **Concurrent Read (8T, 800× `GET /namespaces`)** | **2,516.6 req/s** (`p50 2.14 ms`, `p99 5.02 ms`) | **545.7 req/s** (`p50 3.93 ms`, `p99 109.20 ms`) | **4.6× QPS · 21.8× lower p99** |
| **Fresh-TLS Read (1T, 200× `GET /namespaces`)** | **54.8 req/s** (`p50 18.82 ms`, `p99 21.46 ms`) | **90.9 req/s** (`p50 6.71 ms`, `p99 100.33 ms`) | **4.7× lower p99** (pure-K software P-256 vs AVX2 asm) |
| **ConfigMap Create (100 POSTs, persistent TLS)** | **1,250.7 req/s** (`p50 0.63 ms`, `p99 0.80 ms`) | **227.7 req/s** (`p50 4.15 ms`, `p99 9.55 ms`) | **5.5× QPS · 11.9× lower p99** |
| **ConfigMap Get (100 GETs, persistent TLS)** | **2,182.5 req/s** (`p50 0.46 ms`, `p99 0.54 ms`) | **329.6 req/s** (`p50 3.03 ms`, `p99 3.59 ms`) | **6.6× QPS · 6.6× lower p99** |
| **ConfigMap List (50 LISTs of 100 items)** | **372.9 req/s** (`p50 2.34 ms`, `p99 3.34 ms`) | **239.2 req/s** (`p50 4.18 ms`, `p99 4.81 ms`) | **1.6× QPS · 1.4× lower p99** |
| **Encrypted Secret Create (50 POSTs)** | **1,069.7 req/s** (`p50 0.69 ms`) | **241.4 req/s** (`p50 4.09 ms`) | **4.4× QPS · 5.9× lower p50** |
| **Encrypted Secret Get (50 GETs)** | **2,157.9 req/s** (`p50 0.46 ms`, `p99 0.57 ms`) | **335.5 req/s** (`p50 2.96 ms`, `p99 3.24 ms`) | **6.4× QPS · 5.7× lower p99** |

### 2. Linux ARM64 VM Benchmark (`openKylin Server 3.0`, UTM Apple Virtualization · 4 vCPU · 7.7 GiB RAM)

Raw JSON: [`tests/bench_utm_arm64.json`](tests/bench_utm_arm64.json)

| Metric (`linux/arm64`) | K3s (100% Pure K) | Go K3s `v1.37.3+k3s1` (lightest mode) | Improvement |
| :--- | ---: | ---: | :---: |
| **Stripped binary size** | **1.00 MiB** (`1,052,200 B`, `libc+libm` only) | **70.4 MiB** (`73,859,234 B`) | **70.2× smaller** |
| **Cold start (median, fresh PKI + HTTPS 200)** | **56.7 ms** (min **29.9 ms**) | **1,452.0 ms** | **25.6× faster** |
| **Idle memory (PSS / RSS)** | **22.63 MiB / 24.24 MiB** | **345.60 MiB / 345.61 MiB** | **15.3× less PSS / 14.3× less RSS** |
| **Post-load peak memory (PSS / HWM)** | **23.19 MiB / 24.80 MiB** | **404.74 MiB / 404.93 MiB** | **17.5× less PSS / 16.3× less HWM** |
| **OS threads** | **6** | **12** | **2.0× fewer** |
| **On-disk `--data-dir` size** | **4.90 MiB** | **2.95 GiB** (`3,170 MiB`) | **617× smaller** |
| **Keep-Alive Read (1T, 500× `GET /namespaces`)** | **3,431.1 req/s** (`p50 0.26 ms`, `p99 0.50 ms`) | **860.3 req/s** (`p50 1.15 ms`, `p99 1.77 ms`) | **4.0× QPS · 3.5× lower p99** |
| **Concurrent Read (8T, 800× `GET /namespaces`)** | **5,678.7 req/s** (`p50 0.89 ms`, `p99 3.34 ms`) | **2,119.9 req/s** (`p50 1.79 ms`, `p99 67.83 ms`) | **2.7× QPS · 20.3× lower p99** |
| **Fresh-TLS Read (1T, 200× `GET /namespaces`)** | **143.2 req/s** (`p50 6.98 ms`, `p99 7.10 ms`) | **138.6 req/s** (`p50 4.49 ms`, `p99 100.36 ms`) | **1.03× QPS · 14.1× lower p99** |
| **ConfigMap Create (100 POSTs, persistent TLS)** | **2,036.8 req/s** (`p50 0.41 ms`, `p99 0.52 ms`) | **538.3 req/s** (`p50 1.74 ms`, `p99 3.23 ms`) | **3.8× QPS · 6.2× lower p99** |
| **ConfigMap Get (100 GETs, persistent TLS)** | **3,942.6 req/s** (`p50 0.24 ms`, `p99 0.32 ms`) | **866.2 req/s** (`p50 1.12 ms`, `p99 2.22 ms`) | **4.6× QPS · 6.9× lower p99** |
| **ConfigMap List (50 LISTs of 100 items)** | **832.8 req/s** (`p50 1.19 ms`, `p99 1.29 ms`) | **146.0 req/s** (`p50 1.76 ms`, `p99 100.22 ms`) | **5.7× QPS · 77.7× lower p99** |
| **Encrypted Secret Create (50 POSTs)** | **2,394.4 req/s** (`p50 0.39 ms`, `p99 0.55 ms`) | **648.1 req/s** (`p50 1.55 ms`, `p99 2.17 ms`) | **3.7× QPS · 3.9× lower p99** |
| **Encrypted Secret Get (50 GETs)** | **3,865.0 req/s** (`p50 0.24 ms`, `p99 0.35 ms`) | **930.3 req/s** (`p50 1.11 ms`, `p99 1.44 ms`) | **4.2× QPS · 4.1× lower p99** |

> **Key architectural takeaway from the data:** Even with **100% pure-K TLS 1.3 + ECDSA P-256 cryptography (zero OpenSSL, zero assembly)**, K3s boots **25.6×–43.2× faster** (**56.7–78.5 ms**), uses **15×–19× less RAM** (**22–25 MiB** vs 345–439 MiB), takes **67×–70× less binary space**, and outperforms Go K3s across persistent-TLS reads, concurrent reads, ConfigMaps, and encrypted Secrets by **1.6×–6.6×** with **zero GC tail-latency spikes**.

### 3. Supply Chain, Architecture & Feature Trade-Offs

| Dimension | K3s (100% Pure K) | Upstream Go K3s (`k3s-go`) |
| :--- | :--- | :--- |
| **Source footprint** | **26 `.k` files (10,724 LOC)** + **0 `.c` files** + **6 `.tla` specs (722 LOC)** (+ 3,100 LOC pure-K vendored `cordis` & `k-crypto-tls`) | **345 `.go` files (62,115 LOC)** + full upstream `k8s.io/kubernetes` |
| **External dependencies** | **3 pure-K packages** (`kboot`, `cordis_cli`, `crypto_tls`); **zero OpenSSL**, links only `libc` + `libm` | **470 `go.mod` modules** |
| **Architecture** | Strict **KBoot 4-Layer DDD** (`k audit` enforces **0 I/O** in `src/domain/`) | Monolithic Go packages wrapping upstream Kubernetes |
| **State store** | **SQLite WAL** + monotonic `k3s_seq` + optimistic CAS + transactional outbox + pure SQL `VACUUM INTO` snapshots | Embedded **etcd** (HA Raft) or **kine** (SQLite/MySQL/Postgres) |
| **TLS & PKI** | **100% pure-K RFC 8446 TLS 1.3 + optional mTLS** (`TLS_CHACHA20_POLY1305_SHA256`, X25519, ECDSA P-256) + auto X.509v3 PKI (`cert status\|rotate`) | Go `crypto/tls` + `dynamiclistener` + `k3s certificate rotate` |
| **Secret encryption at rest** | Always-on `k3s:enc:v1` HMAC-CTR+EtM + atomic online key rotation (`k1 -> k2`) | Optional `--secrets-encryption` (AES-CBC / Secretbox) |
| **DNS & L7 Ingress** | **In-process pure-K** RFC 1035 DNS-over-TCP + L7 HTTP Ingress (**0 extra pods**) | Separate **CoreDNS** + **Traefik** system pods |
| **Container runtime** | **Kiri** Unix-socket wire protocol (`/kiri/wake` + `X-Kiri-Op` + OCI/Docker API) | Embedded **`containerd`** + CRI |
| **CLI engine** | Typed declarative **`cordis_cli`** (`--help`, `doctor`, `bash`/`zsh`/`fish`) | `urfave/cli` |
| **Workloads & APIs** | Pods, Deployments (rolling), DaemonSets, Jobs, CronJobs, Services, Endpoints, Local-Path PVCs, Ingress, SA `TokenRequest`, Dynamic RBAC, ResourceQuotas, CRDs, Events, PSA, Audit JSONL | Full upstream Kubernetes API surface (StatefulSets, NetworkPolicies, CSI, Helm controller, etc.) |
| **Multi-node & HA** | Single-primary `k3s server` + multi-node `k3s agent` (pure-K verified TLS 1.3 + SHA-256 join token) + online `VACUUM INTO` snapshots | Multi-master embedded etcd HA + multi-node agents |
| **Cross-host networking** | Built-in DNS-over-TCP + L7 Ingress direct to container IPs (**no kernel CNI/VXLAN/iptables**) | Full CNI (**Flannel** VXLAN/WireGuard) + `kube-proxy` iptables/ipvs |
| **Correctness assurance** | **6 code-anchored TLA+ specs** (20/20 invariants, 20/20 mutants killed, 0 escape hatches) + 3-run live E2E | Go unit, integration & E2E tests (no formal TLA+ proofs) |
| **License** | **MIT** | Apache-2.0 |

**When to choose K3s (K) vs Go K3s:**
- Choose **K3s (K Edition)** when binary size (~1 MiB), RAM (~25 MiB), 57 ms cold start, zero OpenSSL/C dependencies, predictable sub-ms p99 latency, zero sidecar pods, auditable pure-K code, and mathematically proven concurrency invariants matter most (edge/IoT, ephemeral CI clusters, high-assurance embedded control planes, K-ecosystem infrastructure).
- Choose **Go K3s** when you need multi-master Raft HA, full cross-host Flannel/Calico CNI overlay networking, Helm chart controller, StatefulSets, or third-party CSI plugins out of the box.

---

## 60-Second Quick Start

### Install a Prebuilt Release (`k3s v1.37.6` + bundled `kact v0.3.2`)

Download the matching archive (`macos-arm64`, `linux-x64`, or `linux-arm64`) and `SHA256SUMS` from [Releases](https://github.com/kense-labs/k3s/releases/latest):

```bash
bundle=k3s-v1.37.6-macos-arm64
grep -F "  $bundle.tar.gz" SHA256SUMS | shasum -a 256 -c -
tar -xzf "$bundle.tar.gz"
install -m 755 "$bundle/k3s" "$bundle/kact" "$HOME/.local/bin/"
k3s version && kact --version && k3s kact --version
```

### Prerequisites

- **K compiler** (`>= 0.4.0`, tested with [K v0.4.1](https://github.com/kense-labs/klang/releases/tag/v0.4.1); pass `K=/path/to/k` if not on `PATH`). All pure-K dependencies (`kboot-*`, `cordis_cli`, `k-crypto-tls`) are vendored under `vendor/` so the repo builds completely standalone — **no OpenSSL required!**
- **Container runtime socket**: Kiri daemon socket, Docker Engine, or OrbStack on macOS (`~/.orbstack/run/docker.sock`)
- **`kubectl`** (verified against `kubectl v1.37.0`)

### 1. Build & Run Preflight Diagnostics

```bash
make lock audit test build
# Optional: bundle the independent kact companion CLI (v0.3.2, SHA-256 verified) beside build/k3s
make bundle-kact
./build/k3s doctor
```

Once bundled (`build/k3s` + `build/kact`), you can run `kact` either directly (`./build/kact up` / `./build/kact down`) or through K3s (`./build/k3s kact up` / `./build/k3s kact --version`, passing all flags transparently).

Expected output:

```text
k3s doctor — v1.37.6+k3s1 (KBoot DDD Enterprise GA + Native TLS 1.3 + Kiri Runtime)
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

On first boot, `k3s server` automatically creates the SQLite WAL database, generates a pure-K ECDSA P-256 X.509v3 cluster CA (`server-ca.crt`), server leaf cert, and admin mTLS client cert under `./k3s-data/tls/`, and binds pure-K RFC 8446 TLS 1.3 on `127.0.0.1:6443`.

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
k3s-srv-1   Ready    control-plane,worker   v1.37.6+k3s1   kiri-docker://29.8.2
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

Verify Pods, built-in DNS-over-TCP, and live L7 HTTP Ingress traffic hitting the running containers:

```bash
kubectl --kubeconfig kubeconfig.yaml get pods
# Query built-in RFC 1035 DNS-over-TCP (returns Service ClusterIP, e.g. 10.43.0.10)
dig +tcp +short @127.0.0.1 -p 15353 web-svc.default.svc.cluster.local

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
    KCTL["kubectl / k3s agent<br/>(Bearer, SA JWT, mTLS)"] -->|TLS 1.3 :6443| TLS["Pure-K RFC 8446 TLS 1.3 + mTLS<br/>8-worker task_scope · strips X-K3s-* / injects verified CN+Org"]
    DIG["DNS Clients"] -->|TCP :15353| DNS["Pure-K RFC 1035 DNS-over-TCP<br/>*.svc.cluster.local -> ClusterIP"]
    HTTP["HTTP Clients"] -->|HTTP :18080| ING["Pure-K L7 HTTP Ingress Proxy<br/>Host + Path -> Live Pod IP"]

    TLS -->|Direct in-process dispatch (0 loopback hop)| IF["Interfaces Layer<br/>k8s_router + enterprise_router<br/>auth_middleware + k8s_format"]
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

Every resource below is tested live with `kubectl v1.37.0` (OpenAPI v2 protobuf & v3 served natively — **no `--validate=false` needed**):

| API Group | Resources | What Actually Works |
| :--- | :--- | :--- |
| **`v1`** | `Namespace`, `Node` | Namespace PodSecurity Admission (`privileged\|baseline\|restricted`), NodeLease registration & TTL expiry, Server-Side `Table` (`kubectl get nodes`) |
| **`v1`** | `Pod`, `pods/log`, `pods/status` | Full lifecycle (`Pending -> Scheduled -> Running -> Succeeded\|Failed -> Terminating -> Purged`), `k3s.io/kiri-cleanup` finalizer, container logs, PVC mounts, remote agent CAS status updates |
| **`v1`** | `ConfigMap`, `Secret` | Env injection (`envFrom`), Secrets encrypted at rest (`k3s:enc:v1:<kid>:<nonce>:<ct>:<hmac>`) with zero plaintext/base64 written to SQLite, WAL, or audit logs |
| **`v1`** | `Service`, `Endpoints` | ClusterIP allocation (`10.43.0.x`), automatic label-selector Endpoint sync (incl. remote agent pods), built-in DNS-over-TCP resolution |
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

## Comprehensive End-to-End & Integration Testing

Every release candidate must pass **4 K test suites (`make test`)** plus **3 consecutive isolated live multi-node E2E runs (`make e2e`)** against real `kubectl v1.37.0` (no `--validate=false`, no external TLS proxy) and live containers via Kiri.

### 1. Automated K Test Suites (`make test` — 4/4 PASS in 3.55 s)

| Test Suite | Scope & Assertions | Result |
| :--- | :--- | :---: |
| [`tests/test_domain.k`](tests/test_domain.k) | Pure DDD invariants (zero I/O): RFC 1123 DNS labels, PSA `restricted` rejection, Pod finalizer & state transitions, Deployment delta math, Secret `k3s:enc:v1:` guard, Kiri container naming & payload builder | PASS (148 ms) |
| [`tests/test_application.k`](tests/test_application.k) | Full SQLite WAL CQRS flows: Namespace/Node/Pod/Deployment/ConfigMap/Secret/Service CRUD, optimistic CAS `409 Conflict`, lease-fenced reconciliation, HMAC-SHA256 Secret encryption + tamper rejection | PASS (412 ms) |
| [`tests/test_enterprise.k`](tests/test_enterprise.k) | Enterprise capabilities: Dynamic RBAC roles/bindings, ServiceAccount JWT `TokenRequest`, ResourceQuota `403`, DaemonSet, Job `Complete`/`Failed` + `backoffLimit`, 5-field CronJob matcher, 1-to-1 PVC bind, CRD + CustomObject, online Secret key rotation (`k1 -> k2`), pure-K ECDSA P-256 PKI generation & cert rotation | PASS (151 ms) |
| [`tests/test_kiri_live.k`](tests/test_kiri_live.k) | Live Kiri Unix-socket container lifecycle: `/kiri/wake`, container create, start, inspect IP/status, log retrieval, stop & force remove with zero leftover containers | PASS (2,812 ms) |

### 2. Live Multi-Node Enterprise E2E Suite (`tests/run_live_kiri_e2e.sh` — 14 Stages × 3 Isolated Runs)

Each run starts fresh isolated ports (`https`, `http`, `dns`, `ingress`), a fresh `--data-dir`, a Kiri wire-protocol audit proxy, a live `k3s server`, and a remote `k3s agent` joining over verified HTTPS:

| Stage | What Is Tested Live Against `kubectl v1.37.0` & Real Containers | Pass Criteria |
| :---: | :--- | :--- |
| **1–2** | Kiri wire-protocol proxy + `k3s doctor` + `k3s completion bash` | Proxy ready, `doctor` `[OK]`, completion script emitted |
| **3–4** | Pure-K RFC 8446 TLS 1.3 `k3s server` + Bearer & `--mtls` kubeconfigs | `kubectl version` (`v1.37.6+k3s1`), `kubectl get nodes` Server-Side Table via **both** Bearer and mTLS (zero external TLS proxy, zero OpenSSL) |
| **5** | Multi-node `k3s token create` + remote `k3s agent` join over verified HTTPS | Both `k3s-srv-<r>` and `k3s-worker-<r>` reach `Ready` |
| **6** | Security controls: PSA `restricted`, SA `TokenRequest` + Dynamic RBAC, ResourceQuota | Privileged pod rejected; SA JWT `403 ->` bind Role `-> 200 GET / 403 DELETE`; 2nd pod in `hard.pods=1` namespace returns `403` |
| **7** | Secret encryption-at-rest + Kubernetes Audit Log JSONL | `kubectl get secret` decodes exact value; raw binary scan of `state.db`, `-wal`, `-shm`, and `audit.jsonl` proves **0 plaintext & 0 base64 leaks** + `k3s:enc:v1:k1:` envelope + `audit.k8s.io/v1` events |
| **8** | Local-Path PVC persistence across real container lifecycle | `pvc-writer` writes `PERSIST_GA_R<r>` to `/data/msg.txt` and exits -> deleted -> `pvc-reader` mounts same PVC and logs `PERSIST_GA_R<r>` |
| **9** | Multi-node `DaemonSet` scheduling | `node-mon` runs 2 live containers simultaneously — 1 on `k3s-srv-<r>` and 1 on `k3s-worker-<r>` |
| **10** | Batch `Job` & `CronJob` (`*/1 * * * *`) | `compute-job` reaches `Complete` (`succeeded=1`); `tick-cj` spawns at least 1 child Job |
| **11** | `Deployment` (2 replicas) + `Service` + **DNS-over-TCP** + **L7 Ingress** + Rolling Update + CAS `409` | 2 live endpoints synced; DNS-over-TCP resolves `web-svc.demo.svc.cluster.local -> 10.43.0.10`; `curl -H "Host: app.k3s.local"` returns `HELLO_FROM_K3S_INGRESS` from live container; rolling `PATCH` succeeds; stale `expectedVersion: 1` returns `409` |
| **12** | `CRD` (`widgets.apps.k3s.io`) + Dynamic Custom Resource + `kubectl get events` | `kubectl create -f crd.yaml` (no `--validate=false`), POST/GET `/apis/apps.k3s.io/v1/namespaces/demo/widgets`, `kubectl get events` renders `ProvisioningSucceeded` |
| **13** | Day-2 ops: `etcd-snapshot save/restore`, `certificate rotate`, `secrets-encrypt rotate` | Non-empty restored snapshot DB; leaf cert serial changes under same CA; `rotated 1` secret `k1 -> k2` verified by `secrets-encrypt status` |
| **14** | Full teardown & Kiri wire-protocol audit | Delete CronJob/Deployment/DaemonSet/Jobs -> **0 pods remaining**, **0 orphaned `k3s_*` containers** on Docker/OrbStack socket, proxy log confirms `POST /kiri/wake op=k3s-wake`, `k3s-create`, `k3s-start`, `k3s-rm` |

**Recorded 3-Run Matrix ([`tests/e2e_runs.txt`](tests/e2e_runs.txt)):**

| Run | Ports (`https` / `dns` / `ingress`) | Multi-Node + PVC + DNS + Ingress + Day-2 | Secret Leaks | Remaining Pods / `k3s_*` Orphans | Kiri Wire-Protocol Ops | Verdict |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Run 1/3** | `16441` / `15351` / `18081` | All 14 stages `[OK]` | **0** | **0 / 0** | **223** (incl. `/kiri/wake`) | **PASS** |
| **Run 2/3** | `16442` / `15352` / `18082` | All 14 stages `[OK]` | **0** | **0 / 0** | **220** (incl. `/kiri/wake`) | **PASS** |
| **Run 3/3** | `16443` / `15353` / `18083` | All 14 stages `[OK]` | **0** | **0 / 0** | **223** (incl. `/kiri/wake`) | **PASS** |

### 3. Upstream `k3s-go` E2E Functional Parity Suite (`tests/run_k3s_go_parity_e2e.sh` — 8 Suites × 3 Runs)

Runs unmodified upstream `k3s-go` manifests (`clusterip.yaml`, `nodeport.yaml`, `loadbalancer.yaml`, `ingress.yaml`, `daemonset.yaml`, `dnsutils.yaml`, `local-path-provisioner.yaml`, `volume-test.yaml`, `secrets.yaml`, `hardened-ingress.yaml`, `hardened-netpol.yaml`) and Day-2 CLI workflows directly against pure-K `k3s`:

| Suite | Upstream `k3s-go` Scope Verified Against Live `kubectl v1.37.0` & Kiri Containers | Result (3/3 Runs) |
| :--- | :--- | :---: |
| **1–2. `validatecluster` + `basics` + `localstorage`** | 2-node cluster (`server` + `agent`), `ClusterIP` proxy, live L4 `NodePort :30096` round-robin across 2 Pods, `LoadBalancer`, L7 `Ingress`, 2/2 `DaemonSet`, native pure-K RFC 6455 WebSocket `kubectl exec` (`v5.channel.k8s.io`), RFC 1035 DNS, `StorageClass` (`local-path`), `PV`/`PVC` persistence across Pod delete & recreate, `k3s kubectl`, `check-config`, `auth can-i` | **3/3 PASS** |
| **3. `token` + `bootstraptoken`** | `token create --ttl=0|2s|10m`, `list` (`<forever>`/`<never>`), `delete`, auto-expiry GC, custom `<6>.<16>` token, `token rotate` + restart + old-token `401` | **3/3 PASS** |
| **4. `secretsencryption`** | `secrets.yaml` (5 multiline Secrets, 0 plaintext in SQLite), `status`/`prepare`/`rotate`/`reencrypt`/`rotate-keys`/`disable`/`enable` + restart persistence | **3/3 PASS** |
| **5. `snapshotrestore`** | `etcd-snapshot save/ls/delete/prune`, path-traversal rejection (`../state.db`), `server --cluster-reset --cluster-reset-restore-path` | **3/3 PASS** |
| **6. `cacerts` + `certrotation`** | `certificate check`, `rotate` (CA preserved, leaf serial rotated), `rotate-ca` (new CA + re-signed leaves, old CA kubeconfig rejected) | **3/3 PASS** |
| **7. `hardened`** | PSA `restricted` rejection, JSONL audit log, `hardened-ingress.yaml` (Downward API `$(NODE_IP) $(POD_NAMESPACE)/$(POD_NAME)` + named port `http:8080` + `:30096` + Ingress `example.com`) + `hardened-netpol.yaml` (9 `NetworkPolicy` objects) | **3/3 PASS** |
| **8. `startup` + `scale`** | `--config <yaml>`, `--with-node-id`, `--node-label`, `--node-taint`, `--node-external-ip`, `--write-kubeconfig`, 3 namespaces × 2 deployments × 2 replicas (12 live pods) + 0 container leaks | **3/3 PASS** |

---

## Comprehensive Formal Verification (TLA+ / TLC)

Instead of treating formal methods as a detached paper exercise, K3s enforces a **5-stage fail-closed TLA+ verification pipeline** ([`tests/verify_tla.sh`](tests/verify_tla.sh)) on every release:

1. **Code Anchor Audit (`anchors.sh`)**: Verifies every variable and action in all 6 `.tla` specs points to existing lines in production K source at commit `ddc5a0a1f0af` (**6/6 `ANCHORS OK`**).
2. **Base-Size Exhaustive TLC Check**: Explores 100% of reachable states with deadlock checking **ON**, requiring `0 left on queue` and **every action in `Next` enabled at least once**.
3. **`+1` Scaled Exhaustive TLC Check**: Re-verifies every spec with enlarged constants (3 nodes, 3 controllers, 3 concurrent API actors, 3 keys/key-IDs/plaintexts, 3 agents/tokens, 3 PVCs/volumes & 4 completions) to catch 3-party interleaving bugs that 2-party models hide.
4. **Planted Mutant Proofs (`able-to-fail.sh`)**: Injects 1 targeted bug per invariant (**20 mutants total**) and verifies TLC catches a concrete counterexample for **20/20 invariants** (`ABLE TO FAIL`) — proving no invariant is vacuous or masked by another guard.
5. **Frozen Invariant Digests & Escape-Hatch Audit (`freeze.sh` + `escape-hatches.sh`)**: Verifies SHA-256 digests of all 20 invariants, constants, and actions against committed `.frozen` manifests and asserts **`escape hatches: 0`** (no silently weakened invariants, disabled deadlock checks, or shrunk bounds).

### 1. Quantitative TLC State-Space & Mutant-Kill Matrix ([`specs/tla/tlc_report.txt`](specs/tla/tlc_report.txt))

| TLA+ Specification | Code Anchors (`ddc5a0a1f0af`) | Base States (Gen / Distinct / Depth) | `+1` States (Gen / Distinct / Depth) | Actions Covered | Invariants Proven | Mutants Killed |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| [`PodLifecycleFinalizer.tla`](specs/tla/PodLifecycleFinalizer.tla) | `workload_ctx.k`, `scheduler_service.k`, `kubelet_service.k`, `apiserver_service.k` | 32 / **25** / d=7 | 46 / **36** / d=7 | 7/7 (100%) | 4/4 | **4/4** |
| [`DeploymentReconcile.tla`](specs/tla/DeploymentReconcile.tla) | `controller_service.k`, `kubelet_service.k` | 511 / **211** / d=14 | 1,777 / **646** / d=15 | 8/8 (100%) | 3/3 | **3/3** |
| [`ResourceVersionCAS.tla`](specs/tla/ResourceVersionCAS.tla) | `apiserver_service.k`, `schema.k` | 28 / **21** / d=8 | 497 / **309** / d=14 | 5/5 (100%) | 3/3 | **3/3** |
| [`SecretEncryptionAtRest.tla`](specs/tla/SecretEncryptionAtRest.tla) | `config_ctx.k`, `secret_cipher.k`, `apiserver_service.k`, `enterprise_service.k` | 1,938 / **514** / d=6 | 27,056 / **3,620** / d=6 | 6/6 (100%) | 4/4 | **4/4** |
| [`AgentJoinAndLeaseFailover.tla`](specs/tla/AgentJoinAndLeaseFailover.tla) | `enterprise_service.k`, `scheduler_service.k`, `agent_service.k`, `apiserver_service.k` | 177 / **88** / d=9 | 841 / **256** / d=10 | 8/8 (100%) | 3/3 | **3/3** |
| [`PvcBindingAndJobCompletion.tla`](specs/tla/PvcBindingAndJobCompletion.tla) | `enterprise_ctx.k`, `controller_service.k` | 419 / **161** / d=11 | 4,996 / **1,462** / d=16 | 6/6 (100%) | 3/3 | **3/3** |
| **Total** | **6/6 `ANCHORS OK` · 6/6 `FROZEN OK` · `escape hatches: 0`** | **3,105 / 1,020** | **35,213 / 6,329** | **40/40 (100%)** | **20/20** | **20/20** |

### 2. Real Failure Modes Mapped to Proven Invariants

| Real Production Failure Mode | Enforcement Mechanism in K3s Code | Proven TLA+ Invariants |
| :--- | :--- | :--- |
| **`kubectl delete pod` races with Kubelet starting a container** | SQLite CAS checks `version = loaded AND phase = 'Scheduled' AND deletion_timestamp_ms = 0`; on CAS failure Kubelet stops & removes the container immediately | `NoDoubleBind`, `NoOrphanedLiveContainer`, `NoZombieResurrection`, `FinalizerRequiredBeforePurge` |
| **Two controllers reconcile a Deployment across a lease timeout** | `kboot_orm::lock_acquire` + `lock_fence_check` before every replica mutation; terminating pods excluded from `readyReplicas` | `SingleLeaderReconcile`, `ReplicaUpperBound`, `NoTerminatingCountedAsReady` |
| **Two concurrent `PATCH` / `scale` API calls collide** | Optimistic `WHERE id = ? AND version = ?` rolls back SQLite tx, `k3s_seq`, and outbox cleanly, returning HTTP `409 Conflict` | `NoLostUpdate`, `MonotonicResourceVersion`, `OutboxMatchesCommittedWrites` |
| **Disk tampering on `state.db` or online Secret key rotation (`k1 -> k2`)** | Constant-time HMAC-SHA256 verified before decryption; `k3s:enc:v1:` prefix enforced at domain boundary across creates & key rotation | `NoPlaintextPersisted`, `TamperAlwaysRejected`, `WrongKeyRejected`, `DecryptMatchesPlaintext` |
| **Unauthenticated worker join or stale agent status update** | SHA-256 join token verification; remote `PUT .../pods/{name}/status` enforces `expectedVersion` CAS and triggers Kiri container rollback on `409` | `NoUnauthenticatedAgentJoin`, `NoSplitBrainDualContainer`, `StaleAgentCasRejected` |
| **Two PVCs race for one volume, or Job spawns past parallelism** | Atomic `WHERE id = ? AND phase = 'Pending'` 1-to-1 claim binding; `job_reconcile_evaluate` caps `active <= parallelism` and freezes terminal Jobs | `PvcBoundAtMostOnce`, `JobActiveWithinParallelism`, `JobTerminalConvergence` |

---

## Repository Layout & Developer Commands

```text
k3s/
├── main.k                      # 6-line entrypoint delegating to cli::main_cli()
├── src/
│   ├── domain/                 # Pure DDD aggregates & invariants (ZERO I/O, audited by k audit)
│   ├── infrastructure/         # SQLite WAL schema, Secret cipher, Kiri client, pure-K PKI/TLS/DNS/Ingress
│   ├── application/            # CQRS handlers, controllers, scheduler, kubelet, remote agent
│   └── interfaces/             # Cordis CLI (cli.k) + task_scope server, K8s REST routers, auth/RBAC/audit
├── scripts/
│   └── bundle_kact.sh          # Downloads & SHA-256 verifies independent kact v0.3.2 companion binary
├── vendor/
│   ├── kboot-{ddd,config,validation,auth,http,orm,realtime}/ # Vendored pure-K KBoot packages
│   ├── cordis/                 # Vendored pure-K declarative Cordis CLI library
│   └── k-crypto-tls/           # Vendored pure-K RFC 8446 TLS 1.3 + X25519 + ECDSA P-256 + X.509v3 library
├── specs/tla/                  # 6 code-anchored TLA+ specs, .cfg, .frozen digests & tlc_report.txt
├── tests/                      # 4 K test suites + 3-run live E2E harness + verify_tla.sh
├── ARCHITECTURE.md             # Deep-dive into 4-layer DDD boundaries & concurrency mechanics
└── Makefile                    # lock, audit, test, build, bundle-kact, bundle, e2e, verify, all
```

Run the full verification gate locally:

```bash
make lock        # Verify dependency lockfile
make audit       # Enforce 4-layer DDD dependency purity (zero I/O in src/domain/)
make test        # Run all 4 K unit/integration/live-Kiri test suites (~3.5 s)
make build       # Compile optimized 100% pure-K native binary -> build/k3s (~1.0 MiB)
make bundle-kact # Download & SHA-256 verify companion kact v0.3.2 -> build/kact (~1.4 MiB)
make bundle      # Build k3s + bundle independent kact together
make e2e         # Run 3-run isolated live multi-node E2E with kubectl + real containers
make e2e-parity  # Run all 8 upstream k3s-go E2E parity suites against unmodified k3s-go YAMLs
make verify      # Run all 6 TLA+ specs (base + +1 size + 20/20 mutants + escape-hatch audit)
make all         # Run everything above end-to-end
```

---

## Scope & Intentional Non-Goals

To keep the binary under 1 MiB and the control plane formally verifiable, the following boundaries are explicit:

1. **No kernel CNI / iptables overlay networking**: Built-in pure-K RFC 1035 DNS-over-TCP, L4 TCP `NodePort`/`LoadBalancer` Service Proxy, and L7 HTTP Ingress (`net_services.k`) route directly to running container IPs. Cross-host Flannel/VXLAN/WireGuard overlays, UDP DNS, and `iptables`/`nftables` kube-proxy rules are out of scope.
2. **Container runtime on macOS vs Linux**: On macOS, Kiri wire-protocol calls (`/kiri/wake` + `X-Kiri-Op` + Docker Engine API) are verified via a Unix-socket proxy bridged to OrbStack containers; on Linux hosts running Kiri, Docker Engine, or compatible CRI/Engine sockets, pass `--kiri-socket` directly.
3. **Single-primary SQLite WAL**: Designed for edge, single-primary control plane + multi-worker clusters with online atomic snapshots (`etcd-snapshot`), not multi-master Raft consensus.
4. **Software Secret encryption**: Uses HMAC-SHA256 CTR + Encrypt-then-MAC (`k3s:enc:v1`) with online key rotation rather than external hardware KMS/HSM providers.

For architectural internals, see [ARCHITECTURE.md](ARCHITECTURE.md). Licensed under the [MIT License](LICENSE).
