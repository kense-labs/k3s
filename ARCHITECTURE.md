# K3s Control Plane and Runtime Architecture

> [Two-node Linux x86_64 run](benchmarks/ecs-f29934d/28dad62/full71/README.md) at 28dad62 passed 461/462. Guestbook passed [five focused reruns](benchmarks/ecs-f29934d/ddb7e6b/README.md) at ddb7e6b. A full rerun is still required. [Fivefold resource efficiency at matched service quality](benchmarks/ecs-f29934d/28dad62/efficiency.md) remains unproven.

> [OrbStack 66c8984 results](benchmarks/66c8984-orbstack/README.md) (2026-12-23) — Two ARM64 Linux nodes passed all 462 Kubernetes v1.37.3 Conformance specs in one run without retries. Three-run medians were 13.44 MiB idle RSS, 288.0 fresh TLS requests/s and 12,821.4 requests/s at eight clients with 4.80 ms P99. GCC mapped-line coverage was 71.88%. Enterprise GA gates remain open.

**English** | [简体中文](ARCHITECTURE.zh-CN.md) · [README](README.md)

> [Candidate 5d6d2f8](benchmarks/5d6d2f8-linux-arm64/README.md) starts two TLS workers and grows to 16. The Linux ARM64 idle probe measured 50.42 MiB RSS with default settings and 13.92 MiB with `GLIBC_TUNABLES=glibc.malloc.hugetlb=0`. Three GA runs and 32 Z3 checks passed. Conformance has yet to be rerun.

> [Linux ARM64 validation for f3eff61](benchmarks/f3eff61-linux-arm64/README.md) covered both TLS listeners, five enterprise scenarios and three GA runs with krun. TLS workers wait for channel delivery. Idle RSS remained above 94 MiB. The multi-node checks used one host.

![K3s control plane and krun execution](docs/k3s-architecture.png)

[Vector diagram](docs/k3s-architecture.svg) · [中文架构图](docs/k3s-architecture.zh-CN.svg)

K3s (`v1.37.10`) is implemented in **100% Pure K** — zero Go shims, zero hand-written C production code, and zero OpenSSL dependency — following strict **KBoot 4-Layer Domain-Driven Design (DDD)**. A single binary embeds the Kubernetes API server, controllers, scheduler, kubelet, multi-node overlay & DNS/Ingress data plane, SQLite WAL + Raft HA storage, Pure-K RFC 8446 TLS 1.3 + mTLS (`kense-labs/k-crypto-tls`), and the `krun` (CRI v1) + `knix` (zero-HV Linux ELF) runtime.

---

## 1. Strict 4-Layer DDD Dependency Graph

Every production module under `src/` (33 `.k` files) obeys one-way layer dependencies verified automatically by `k audit --locked`.

```mermaid
flowchart TD
    IF["Interfaces Layer (src/interfaces/ — 7 modules)<br/>cli.k (kcli), k8s_router.k, enterprise_router.k, api_write.k,<br/>auth_middleware.k, k8s_format.k, k8s_proto.k"]
    APP["Application Layer (src/application/ — 10 modules)<br/>apiserver_service.k, enterprise_service.k, generic_store.k,<br/>controller_service.k, scheduler_service.k, kubelet_service.k,<br/>agent_service.k, configmap_projection.k, endpoint_view.k, service_routes.k"]
    INF["Infrastructure Layer (src/infrastructure/ — 11 modules)<br/>schema.k (SQLite WAL), raft_cluster.k (Raft HA), secret_cipher.k,<br/>cri_runtime.k, runtime_host.k, pod_wire.k, tls_pki.k,<br/>net_services.k (HTTP/1.1, DNS, L7 Ingress), node_relay.k, snapshot_io.k, yaml_parser.k"]
    DOM["Domain Layer (src/domain/ — 5 modules, ZERO I/O)<br/>cluster_ctx.k, workload_ctx.k, config_ctx.k, runtime_ctx.k, enterprise_ctx.k"]
    CRYPTO["Pure-K Cryptography (kense-labs/k-crypto-tls)<br/>RFC 8446 TLS 1.3 + mTLS, X25519, ECDSA P-256, ChaCha20-Poly1305, SHA-256, X.509v3"]

    IF --> APP
    IF --> DOM
    IF --> INF
    APP --> DOM
    APP --> INF
    INF --> DOM
    INF --> CRYPTO
    IF --> WIRE["krun_client.wire"]
    INF --> CLIENT["krun_client"] --> KRUN["krun CRI v1"] --> KNIX["knix (Linux & macOS)"]
```

### Layer Contracts

| Layer | Path | Modules & Purity Contract |
| :--- | :--- | :--- |
| **Domain** | `src/domain/` | `cluster_ctx.k`, `workload_ctx.k`, `config_ctx.k`, `runtime_ctx.k`, `enterprise_ctx.k`. Pure aggregates, value objects, `@kboot_ddd::Invariant` / `@Policy` / `@DomainEvent` rules. **Zero I/O, zero SQL, zero HTTP, zero `os`/FFI.** |
| **Infrastructure** | `src/infrastructure/` | `schema.k` (SQLite WAL + monotonic `k3s_seq`), `raft_cluster.k` (Pre-Vote Raft HA with 4 KiB page deltas), `secret_cipher.k` (ChaCha20-Poly1305 / HMAC envelope encryption), `cri_runtime.k` & `runtime_host.k` & `pod_wire.k` (embedded/external `krun` CRI v1 client & process supervisor), `tls_pki.k` (ECDSA P-256 X.509v3 PKI + TLS 1.3 client + `VACUUM INTO` snapshots), `net_services.k` (HTTP/1.1, UDP+TCP RFC 1035 DNS, L7 Ingress), `node_relay.k` (cross-node overlay forwarding), `snapshot_io.k`, `yaml_parser.k`. |
| **Application** | `src/application/` | `apiserver_service.k` & `enterprise_service.k` & `generic_store.k` (CQRS handlers, CRD/OpenAPI v3 validation, SSA, StrategicMergePatch), `controller_service.k` (Deployment/ReplicaSet/DaemonSet/StatefulSet/Job/CronJob/HPA/PVC/EndpointSlice reconciliation with lease fencing), `scheduler_service.k` (bin-packing, affinity/anti-affinity, taints/tolerations, priority preemption), `kubelet_service.k` & `agent_service.k` (local & remote runtime reconciliation, probes, lifecycle hooks), `configmap_projection.k` (ProjectedVolume & live hot-refresh), `endpoint_view.k`, `service_routes.k`. |
| **Interfaces** | `src/interfaces/` | `cli.k` (declarative `kcli` tree + structured-concurrency `task_scope` server loop), `k8s_router.k` & `enterprise_router.k` & `api_write.k` (`kubectl`-compatible REST routers & conditional writes), `auth_middleware.k` (mTLS + Bearer + JoinToken + SA JWT + Dynamic RBAC + Audit JSONL), `k8s_format.k` (JSON & Server-Side `Table`), `k8s_proto.k` (Kubernetes Protobuf wire codec). |
| **Pure-K Crypto** | `kense-labs/k-crypto-tls` | 100% pure-K MIT-licensed RFC 8446 TLS 1.3 server/client (`TLS_CHACHA20_POLY1305_SHA256`, X25519, ECDSA P-256, optional mTLS) and ASN.1 DER X.509v3 parser/verifier — zero C, zero OpenSSL. |

---

## 2. Bounded Contexts

1. **Cluster Context (`cluster_ctx.k`)**: RFC 1123 DNS label value objects, Namespace PodSecurity Admission (`privileged|baseline|restricted`), Node lease registration/expiry, taints/tolerations, and schedulability rules.
2. **Workload Context (`workload_ctx.k`)**: Pod lifecycle state machine (`Pending -> Scheduled -> Running -> Succeeded|Failed -> Terminating -> Purged`), multi-container / `initContainers` / restartable sidecar / `ephemeralContainers` projection, `k3s.io/runtime-cleanup` finalizer invariants, Deployment/StatefulSet/DaemonSet reconciliation, and template-hash rolling updates.
3. **Config & Security Context (`config_ctx.k`, `secret_cipher.k`)**: ConfigMaps, Encrypted-at-Rest Secrets (`k3s:enc:v1:<kid>:<nonce>:<ct>:<hmac>`), zero-downtime key rotation fallback, ClusterIP (`10.43.0.x`) / NodePort / multi-port Service allocation.
4. **Runtime Context (`runtime_ctx.k`, `cri_runtime.k`, `runtime_host.k`)**:
   - The release embeds `krun`, `knix`, and Linux bootstrap binaries. Each `k3s server` or `k3s agent` owns one local `krun` gateway unless `--container-runtime-endpoint` points to an externally managed `krun` CRI v1 Unix socket.
   - Managed startup verifies embedded digests in a private directory, launches a direct child, and awaits a private pipe handshake before checking CRI `Version` and `Status`. Every new HTTP/2 connection verifies runtime identity (`krun://<version>` and `v1` API) before dispatching lifecycle RPCs.
   - Reconciliation fences on `(Pod UID, node UID, resourceVersion)` to reject stale status and cleanup acknowledgements; local kubelet and remote agents share the same final deletion transaction.
5. **Enterprise & Extensibility Context (`enterprise_ctx.k`)**: Dynamic RBAC (`Role`, `ClusterRole` with `aggregationRule`, `RoleBinding`, `ClusterRoleBinding`, `SubjectAccessReview`), `ServiceAccount` + `TokenRequest`, `ResourceQuota`, `LimitRange`, `Job` (`Indexed`, `podFailurePolicy`, `successPolicy`), `CronJob`, `PersistentVolume` / `PersistentVolumeClaim`, `Ingress`, `NetworkPolicy`, `HorizontalPodAutoscaler`, `PodDisruptionBudget`, `PriorityClass`, `CRD` + OpenAPI v3 validation, Admission Webhooks, aggregated `APIService`, `Lease`, `RuntimeClass`, `StorageClass`, `CSR`, and SHA-256 `JoinToken`.

---

## 3. Concurrency, Consistency & Security Invariants

- **Compare-and-Swap (CAS) & Identity Fencing**: Object names are reusable; a `UID` identifies one lifetime and `resourceVersion` identifies one observed state. Conditional writes re-verify `(UID, resourceVersion, deletionTimestamp)` inside a single SQLite write transaction and atomically advance the object version, monotonic `k3s_seq`, and outbox event (rolling back completely on conflict). Requires SQLite `>= 3.35` for `UPDATE ... RETURNING`.
- **Execution Security Context & PodSecurity Admission**: Container-level `securityContext` overrides Pod defaults per field (`runAsUser`, `runAsGroup`, `runAsNonRoot`, `allowPrivilegeEscalation`, `readOnlyRootFilesystem`). `baseline` and `restricted` namespaces enforce fail-closed rejection (HTTP `403`) on `privileged: true`, `hostNetwork`, host namespaces, and privilege escalation.
- **Volume Projection & Hot Refresh (`configmap_projection.k`)**: Supports `ProjectedVolume` (`configMap`, `secret`, `downwardAPI`, `serviceAccountToken`, `image`), `subPath`, `emptyDir`, `hostPath`, and Local-Path PVCs. ConfigMap, Secret, and Projected volumes refresh live inside running sandboxes without container restart.
- **Worker Credentials & Start Confirmation**: Bootstrap tokens bind exclusively to their named node's `UID` on first registration. Workers verify their live `krun` container inventory before starting scheduled Pods and fence status/finalize API calls with authenticated `nodeUID`.
- **Direct In-Process Pure-K TLS 1.3 + mTLS Header Isolation**: `cli.k` runs a structured-concurrency `task_scope` with concurrent `tls_worker_task` workers dispatching directly into `k8s_router::dispatch` with **zero loopback hop**. Untrusted client `X-K3s-*` headers are stripped unconditionally; verified `X-K3s-Client-CN` / `X-K3s-Client-Org` headers are injected only after cryptographic ECDSA P-256 client-cert verification bound to a per-process 128-bit random `X-K3s-TLS-Secret`.
- **Distributed Leader Lease Fencing & Raft HA**: Controller loops acquire and re-check TTL leases (`lock_fence_check`) before mutations. Multi-server HA uses Pre-Vote Raft (`raft_cluster.k`) with bounded 4 KiB page deltas formally checked by `K3sRaftHA.tla`, `K3sRaftDeltaPreVote.tla`, and Z3 quorum proofs.
- **Online Crash-Consistent Snapshots**: `VACUUM INTO` opens `state.db` read-only and writes atomically to a distinct temporary path. Secrets, TLS PKI files, and PVC host directories should be backed up alongside database snapshots under `umask 077`.

---

## 4. Networking & Operational Boundaries

- **Multi-Node Overlay & Service Forwarding**:
  - `ClusterIP` allocates from `10.43.0.10`–`10.43.255.254` (`10.43.0.1` reserved for `default/kubernetes`), supporting multi-port TCP, UDP, and SCTP Services, headless Services (`clusterIP: None`), `NodePort`, `ExternalName`, and `ClientIP` `sessionAffinity`.
  - Each node receives a disjoint `/24` Pod CIDR and synchronizes overlay peers (`node_relay.k`) and `NetworkPolicy` ingress/egress rules (CIDR `ipBlock`/`except` + namespace/pod selectors) from the control plane for cross-node Pod-to-Pod, ClusterIP, NodePort, DNS, `exec`, `logs`, and `port-forward` traffic.
  - Built-in UDP + TCP DNS answers `*.svc.cluster.local`, SRV, and Pod A records through dedicated SQLite read connections without blocking on synchronous CRI RPCs.
  - Built-in L7 HTTP Ingress (`net_services.k`) routes `Host` + `Prefix`/`Exact` paths with a 16 MiB decoded body ceiling.
- **Zero-HV Isolation Boundary (`krun` + `knix`)**:
  - Isolation is enforced by `knix`'s user-space Linux ELF engine, virtual filesystem/network policies, and host user permissions — requiring zero KVM/HVF/WHP and zero rootful `runc`.
  - Workloads requiring `privileged: true` host escape, kernel modules, or host iptables/eBPF CNI plugins are intentionally rejected (fail-closed).
- **Key Custody**: `secret_cipher.k` stores encrypted Secret envelopes and active key metadata in the same SQLite database (`state.db`). Formal models verify state-transition invariants under bounded assumptions; operators must protect `state.db` and snapshots with strict filesystem permissions (`umask 077`) or manage external KMS separation if required.
- **Formal Verification Coverage**: Every push and release runs **36 TLA+ models** (10 control-plane + 26 runtime/storage/identity with planted-mutant verification) and **32 Z3 theorem proofs** via `make verify`. See [CRI-AUDIT.zh-CN.md](CRI-AUDIT.zh-CN.md) for benchmark and audit records.
