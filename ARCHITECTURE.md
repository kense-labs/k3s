# K3s (K Edition) — Enterprise GA Architecture

K3s is implemented in the **K language** following strict **KBoot 4-Layer Domain-Driven Design (DDD)**, with a minimal C native runtime subpackage (`packages/k3s-native`) for OpenSSL 3 TLS 1.3/mTLS, X.509 PKI, RFC 1035 UDP DNS, L7 HTTP Ingress, and atomic SQLite online backup.

---

## 1. Strict 4-Layer DDD Dependency Graph

Enforced automatically on every build by `make audit` (`kboot_ddd_audit`):

```mermaid
flowchart TD
    IF["Interfaces Layer (src/interfaces/)<br/>cli.k (cordis_cli), k8s_router.k, enterprise_router.k,<br/>auth_middleware.k, k8s_format.k"]
    APP["Application Layer (src/application/)<br/>apiserver_service.k, enterprise_service.k, controller_service.k,<br/>scheduler_service.k, kubelet_service.k, agent_service.k"]
    INF["Infrastructure Layer (src/infrastructure/)<br/>schema.k (SQLite WAL), secret_cipher.k, kiri_runtime.k, tls_pki.k"]
    DOM["Domain Layer (src/domain/) — ZERO I/O<br/>cluster_ctx.k, workload_ctx.k, config_ctx.k, runtime_ctx.k, enterprise_ctx.k"]
    NAT["Native Runtime Subpackage (packages/k3s-native/)<br/>OpenSSL 3 dlopen TLS 1.3/mTLS, X.509 PKI, UDP DNS, L7 Ingress, SQLite Backup"]

    IF --> APP
    IF --> DOM
    IF --> INF
    APP --> DOM
    APP --> INF
    INF --> DOM
    INF --> NAT
```

### Layer Contracts

| Layer | Path | Responsibility & Purity Rule |
| :--- | :--- | :--- |
| **Domain** | `src/domain/*.k` | Pure aggregates, value objects, `@kboot_ddd::Invariant` / `@Policy` / `@DomainEvent` rules. **Zero I/O, zero SQL, zero HTTP, zero `os`/FFI.** |
| **Infrastructure** | `src/infrastructure/*.k` | SQLite WAL schema & monotonic `k3s_seq` (`schema.k`), Secret envelope AEAD/HMAC cipher (`secret_cipher.k`), Kiri Unix-socket HTTP client (`kiri_runtime.k`), FFI wrapper over `k3s_native` (`tls_pki.k`). |
| **Application** | `src/application/*.k` | CQRS command/query handlers (`apiserver_service.k`, `enterprise_service.k`), lease-fenced controller-manager (`controller_service.k`), least-loaded scheduler (`scheduler_service.k`), local kubelet (`kubelet_service.k`), remote multi-node worker daemon (`agent_service.k`). |
| **Interfaces** | `src/interfaces/*.k` | Declarative `cordis_cli` command/flag tree (`cli.k`), `kubectl`-compatible REST routers (`k8s_router.k`, `enterprise_router.k`), mTLS + Bearer + JoinToken + SA JWT + Dynamic RBAC + Audit JSONL (`auth_middleware.k`), K8s JSON & Server-Side `Table` serializers (`k8s_format.k`). |
| **Native Subpackage** | `packages/k3s-native/` | Self-contained C shim linked cleanly for both `k build` and `k test`. Dynamically loads OpenSSL 3 (`libssl`/`libcrypto`) via `dlopen` for macOS & Linux portability. |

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
- **Native TLS 1.3 + mTLS Header Isolation**: `k3s_tls_server_start` strips any untrusted client-supplied `X-K3s-*` headers before forwarding to loopback HTTP, injecting verified `X-K3s-Client-CN` / `X-K3s-Client-Org` only when OpenSSL 3 verifies a CA-signed client certificate, authenticated to the internal HTTP server via a per-process 128-bit random `X-K3s-TLS-Secret`.
- **Crash-Consistent Snapshots**: `k3s etcd-snapshot save|restore` uses the SQLite Online Backup API (`sqlite3_backup_init/step/finish` with WAL `SQLITE_BUSY` retry backoff) while `k3s server` stays online.

---

## 4. Explicit Operational Boundaries

- **Container Runtime on macOS**: The Kiri wire protocol (`/kiri/wake` + `X-Kiri-Op` + Docker Engine API over Unix socket) is verified end-to-end against real containers via an OrbStack Unix-socket bridge on macOS; on Linux hosts running native `kiri` or `containerd`/Docker Engine, point `--kiri-socket` directly at the daemon socket.
- **Networking Model**: Service DNS (`k3s_dns_server_start` over UDP) and L7 HTTP Ingress (`k3s_ingress_server_start`) resolve Services and route directly to running container IPs from SQLite `k3s_services` / `k3s_endpoints` / `k3s_ingresses`. Kernel-level CNI / kube-proxy `iptables`/`nftables` cluster overlay networking (pod-to-pod cross-host VXLAN/WireGuard) is intentionally out of scope for this single-binary control plane.
- **Secret Cipher**: Uses HKDF-like HMAC-SHA256 CTR stream encryption + Encrypt-then-MAC HMAC-SHA256 (`secret_cipher.k`) verified by unit tests and `SecretEncryptionAtRest.tla`, rather than hardware KMS/HSM envelopes.
