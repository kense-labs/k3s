# K3s (K Edition) — Enterprise GA Architecture

K3s is implemented in **100% pure K** (zero `.c` files in this repository, zero OpenSSL dependency) following strict **KBoot 4-Layer Domain-Driven Design (DDD)** — including pure-K RFC 8446 TLS 1.3 + mTLS, ECDSA P-256 X.509v3 PKI (`vendor/k-crypto-tls/`), RFC 1035 DNS-over-TCP, L7 HTTP Ingress (`net_services.k`), and atomic SQLite online snapshots via pure SQL `VACUUM INTO`.

---

## 1. Strict 4-Layer DDD Dependency Graph

Enforced automatically on every build by `make audit` (`kboot_ddd_audit`):

```mermaid
flowchart TD
    IF["Interfaces Layer (src/interfaces/)<br/>cli.k (cordis_cli), k8s_router.k, enterprise_router.k,<br/>auth_middleware.k, k8s_format.k"]
    APP["Application Layer (src/application/)<br/>apiserver_service.k, enterprise_service.k, controller_service.k,<br/>scheduler_service.k, kubelet_service.k, agent_service.k"]
    INF["Infrastructure Layer (src/infrastructure/)<br/>schema.k (SQLite WAL), secret_cipher.k, kiri_runtime.k,<br/>tls_pki.k (X.509v3 PKI, TLS client, VACUUM INTO), net_services.k (HTTP/1.1, DNS-over-TCP, L7 Ingress)"]
    DOM["Domain Layer (src/domain/) — ZERO I/O<br/>cluster_ctx.k, workload_ctx.k, config_ctx.k, runtime_ctx.k, enterprise_ctx.k"]
    CRYPTO["Pure-K Cryptography (vendor/k-crypto-tls/)<br/>RFC 8446 TLS 1.3 + mTLS, X25519, ECDSA P-256, ChaCha20-Poly1305, SHA-256, X.509v3"]

    IF --> APP
    IF --> DOM
    IF --> INF
    APP --> DOM
    APP --> INF
    INF --> DOM
    INF --> CRYPTO
```

### Layer Contracts

| Layer | Path | Responsibility & Purity Rule |
| :--- | :--- | :--- |
| **Domain** | `src/domain/*.k` | Pure aggregates, value objects, `@kboot_ddd::Invariant` / `@Policy` / `@DomainEvent` rules. **Zero I/O, zero SQL, zero HTTP, zero `os`/FFI.** |
| **Infrastructure** | `src/infrastructure/*.k` | SQLite WAL schema & monotonic `k3s_seq` (`schema.k`), Secret envelope AEAD/HMAC cipher (`secret_cipher.k`), Kiri Unix-socket HTTP client (`kiri_runtime.k`), pure-K ECDSA P-256 X.509v3 PKI + TLS 1.3 HTTPS client + `VACUUM INTO` online snapshots (`tls_pki.k`), and pure-K HTTP/1.1 + RFC 1035 DNS-over-TCP + L7 Ingress (`net_services.k`). |
| **Application** | `src/application/*.k` | CQRS command/query handlers (`apiserver_service.k`, `enterprise_service.k`), lease-fenced controller-manager (`controller_service.k`), least-loaded scheduler (`scheduler_service.k`), local kubelet (`kubelet_service.k`), remote multi-node worker daemon (`agent_service.k`). |
| **Interfaces** | `src/interfaces/*.k` | Declarative `cordis_cli` command/flag tree (`cli.k`) + structured-concurrency `task_scope` server loop, `kubectl`-compatible REST routers (`k8s_router.k`, `enterprise_router.k`), mTLS + Bearer + JoinToken + SA JWT + Dynamic RBAC + Audit JSONL (`auth_middleware.k`), K8s JSON & Server-Side `Table` serializers (`k8s_format.k`). |
| **Pure-K Crypto** | `vendor/k-crypto-tls/` | 100% pure-K MIT-licensed RFC 8446 TLS 1.3 server/client (`TLS_CHACHA20_POLY1305_SHA256`, X25519, ECDSA P-256, optional mTLS) and ASN.1 DER X.509v3 parser/verifier — zero C, zero OpenSSL. |

---

## 2. Bounded Contexts

1. **Cluster Context (`cluster_ctx.k`)**: RFC 1123 DNS label value objects, Namespace PSA levels (`privileged|baseline|restricted`), Node lease registration/expiry, schedulability specifications.
2. **Workload Context (`workload_ctx.k`)**: Pod lifecycle state machine (`Pending -> Scheduled -> Running -> Succeeded|Failed -> Terminating -> Purged`), `k3s.io/kiri-cleanup` finalizer invariants, Deployment desired/actual reconciliation & template-hash rolling updates.
3. **Config & Security Context (`config_ctx.k`, `secret_cipher.k`)**: ConfigMaps, Encrypted-at-Rest Secrets (`k3s:enc:v1:<kid>:<nonce>:<ct>:<hmac>`), zero-downtime key rotation fallback, ClusterIP Service allocation.
4. **Runtime Context (`runtime_ctx.k`, `kiri_runtime.k`)**: Kiri container naming (`k3s_<ns>_<pod>_<uid8>`), OCI create payload builder with local-path PVC bind mounts, state-to-Pod-phase mapping, `/kiri/wake` + `X-Kiri-Op` wire protocol.
5. **Enterprise Context (`enterprise_ctx.k`)**: Dynamic RBAC (`Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`), `ServiceAccount`, `ResourceQuota`, `DaemonSet`, `Job` (`job_reconcile_evaluate`), `CronJob` (5-field cron matcher), `PersistentVolumeClaim` (1-to-1 `pvc_bind`), `Ingress`, `CRD` + `CustomObject`, Kubernetes `Event`, and SHA-256 `JoinToken`.

---

## 3. Concurrency, Consistency & Security Design

- **Optimistic Concurrency (CAS) & Transactional Outbox**: Every mutable aggregate uses SQLite `WHERE id = ? AND version = ?` inside a `kboot_ddd::UnitOfWork` transaction. Losing writers roll back cleanly and surface HTTP `409 Conflict` without advancing `k3s_seq` or publishing outbox events.
- **Kubelet & Remote Agent Split-Brain Compensation**: Container startup happens outside the SQLite transaction; the subsequent status commit checks `version = loaded_version AND phase = 'Scheduled' AND deletion_timestamp_ms = 0`. If a concurrent delete wins the race, both local kubelet and remote `k3s agent` immediately stop and remove the container so zero zombies or orphans leak.
- **Distributed Leader Lease Fencing**: `reconcile_controllers_ext` acquires a TTL lease (`k3s-controller-leader`) and re-checks `lock_fence_check` before every Deployment, DaemonSet, Job, or CronJob mutation.
- **Direct In-Process Pure-K TLS 1.3 + mTLS Header Isolation**: `cli.k` runs a `task_scope` with 8 concurrent `tls_worker_task` workers dispatching directly into `k8s_router::dispatch` with **zero loopback hop**. `net_services::try_parse_http_request` strips any untrusted client-supplied `X-K3s-*` headers and injects verified `X-K3s-Client-CN` / `X-K3s-Client-Org` only when pure-K `crypto_tls::tls13_server_handshake_async` cryptographically verifies a CA-signed ECDSA P-256 client certificate, bound to a per-process 128-bit random `X-K3s-TLS-Secret`.
- **Crash-Consistent Snapshots**: `k3s etcd-snapshot save|restore` executes pure SQL `VACUUM INTO '<dst>'` via SQLite WAL while `k3s server` stays online (zero C backup shim).

---

## 4. Explicit Operational Boundaries

- **Container Runtime on macOS**: The Kiri wire protocol (`/kiri/wake` + `X-Kiri-Op` + Docker Engine API over Unix socket) is verified end-to-end against real containers via an OrbStack Unix-socket bridge on macOS; on Linux hosts running native `kiri` or `containerd`/Docker Engine, point `--kiri-socket` directly at the daemon socket.
- **Networking Model**: Service DNS (`net_services::handle_dns_tcp_client`, RFC 1035 DNS-over-TCP, since K `stdlib/net.k` exposes TCP/Unix sockets without UDP `SOCK_DGRAM`) and L7 HTTP Ingress (`net_services::handle_ingress_client`) resolve Services and route directly to running container IPs from SQLite `k3s_services` / `k3s_endpoints` / `k3s_ingresses`. Kernel-level CNI / kube-proxy `iptables`/`nftables` cluster overlay networking (pod-to-pod cross-host VXLAN/WireGuard) is intentionally out of scope for this single-binary control plane.
- **Secret Cipher**: Uses HKDF-like HMAC-SHA256 CTR stream encryption + Encrypt-then-MAC HMAC-SHA256 (`secret_cipher.k`) verified by unit tests and `SecretEncryptionAtRest.tla`, rather than hardware KMS/HSM envelopes.
