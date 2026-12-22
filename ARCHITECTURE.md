# K3s control plane and runtime architecture

> [OrbStack 66c8984 results](benchmarks/66c8984-orbstack/README.md) (2026-12-23) — Two ARM64 Linux nodes passed all 462 Kubernetes v1.37.3 Conformance specs in one run without retries. Three-run medians were 13.44 MiB idle RSS, 288.0 fresh TLS requests/s and 12,821.4 requests/s at eight clients with 4.80 ms P99. GCC mapped-line coverage was 71.88%. Enterprise GA gates remain open.

![K3s control plane and krun execution](docs/k3s-architecture.png)

[Vector diagram](docs/k3s-architecture.svg) · [中文架构图](docs/k3s-architecture.zh-CN.svg)

K3s is implemented in **100% pure K** (the server and agent have no OpenSSL dependency) following strict **KBoot 4-Layer Domain-Driven Design (DDD)** — including pure-K RFC 8446 TLS 1.3 + mTLS, ECDSA P-256 X.509v3 PKI (`kense-labs/k-crypto-tls`), RFC 1035 DNS over UDP and TCP, L7 HTTP Ingress (`net_services.k`), and atomic SQLite online snapshots via pure SQL `VACUUM INTO`.

---

## 1. Strict 4-Layer DDD Dependency Graph

The dependency graph below describes the source layers. The package audit runs separately.

```mermaid
flowchart TD
    IF["Interfaces Layer (src/interfaces/)<br/>cli.k (kcli), k8s_router.k, enterprise_router.k,<br/>auth_middleware.k, k8s_format.k"]
    APP["Application Layer (src/application/)<br/>apiserver_service.k, enterprise_service.k, controller_service.k,<br/>scheduler_service.k, kubelet_service.k, agent_service.k"]
    INF["Infrastructure Layer (src/infrastructure/)<br/>schema.k (SQLite WAL), secret_cipher.k, cri_runtime.k,<br/>tls_pki.k (X.509v3 PKI, TLS client, VACUUM INTO), net_services.k (HTTP/1.1, DNS over UDP and TCP, L7 Ingress)"]
    DOM["Domain Layer (src/domain/) — ZERO I/O<br/>cluster_ctx.k, workload_ctx.k, config_ctx.k, runtime_ctx.k, enterprise_ctx.k"]
    CRYPTO["Pure-K Cryptography (kense-labs/k-crypto-tls)<br/>RFC 8446 TLS 1.3 + mTLS, X25519, ECDSA P-256, ChaCha20-Poly1305, SHA-256, X.509v3"]

    IF --> APP
    IF --> DOM
    IF --> INF
    APP --> DOM
    APP --> INF
    INF --> DOM
    INF --> CRYPTO
    IF --> WIRE["krun_client.wire"]
    INF --> CLIENT["krun_client"] --> KRUN["krun CRI v1"] --> KNIX["knix on Linux and macOS"]
```

### Layer Contracts

| Layer | Path | Responsibility & Purity Rule |
| :--- | :--- | :--- |
| **Domain** | `src/domain/*.k` | Pure aggregates, value objects, `@kboot_ddd::Invariant` / `@Policy` / `@DomainEvent` rules. **Zero I/O, zero SQL, zero HTTP, zero `os`/FFI.** |
| **Infrastructure** | `src/infrastructure/*.k` | SQLite WAL schema & monotonic `k3s_seq` (`schema.k`), Secret envelope encryption with HMAC authentication (`secret_cipher.k`), krun CRI v1 client (`cri_runtime.k`), pure-K ECDSA P-256 X.509v3 PKI + TLS 1.3 HTTPS client + `VACUUM INTO` online snapshots (`tls_pki.k`), and pure-K HTTP/1.1 + RFC 1035 DNS over UDP and TCP + L7 Ingress (`net_services.k`). |
| **Application** | `src/application/*.k` | CQRS command/query handlers (`apiserver_service.k`, `enterprise_service.k`), lease-fenced controller-manager (`controller_service.k`), least-loaded scheduler (`scheduler_service.k`), local kubelet (`kubelet_service.k`), remote multi-node worker daemon (`agent_service.k`). |
| **Interfaces** | `src/interfaces/*.k` | Declarative `kcli` command/flag tree (`cli.k`) + structured-concurrency `task_scope` server loop, `kubectl`-compatible REST routers (`k8s_router.k`, `enterprise_router.k`), mTLS + Bearer + JoinToken + SA JWT + Dynamic RBAC + Audit JSONL (`auth_middleware.k`), K8s JSON & Server-Side `Table` serializers (`k8s_format.k`). |
| **Pure-K Crypto** | `kense-labs/k-crypto-tls` | 100% pure-K MIT-licensed RFC 8446 TLS 1.3 server/client (`TLS_CHACHA20_POLY1305_SHA256`, X25519, ECDSA P-256, optional mTLS) and ASN.1 DER X.509v3 parser/verifier — zero C, zero OpenSSL. |

---

## 2. Bounded Contexts

1. **Cluster Context (`cluster_ctx.k`)**: RFC 1123 DNS label value objects, Namespace PSA levels (`privileged|baseline|restricted`), Node lease registration/expiry, schedulability specifications.
2. **Workload Context (`workload_ctx.k`)**: Pod lifecycle state machine (`Pending -> Scheduled -> Running -> Succeeded|Failed -> Terminating -> Purged`), `k3s.io/runtime-cleanup` finalizer invariants, Deployment desired/actual reconciliation & template-hash rolling updates.
3. **Config & Security Context (`config_ctx.k`, `secret_cipher.k`)**: ConfigMaps, Encrypted-at-Rest Secrets (`k3s:enc:v1:<kid>:<nonce>:<ct>:<hmac>`), zero-downtime key rotation fallback, ClusterIP Service allocation.
4. **Runtime**. The release embeds krun, knix and the Linux bootstrap on Linux. Each server or agent owns one local gateway unless given the socket of a separately managed krun instance. Managed startup checks the embedded files in a private digest directory, launches a direct child and waits for its private pipe handshake before checking CRI Version and Status. The child holds separate locks for the state directory and socket and checks its parent periodically. Child failure stops the owner. Shutdown only signals the owned process. An external krun stays under operator control. Each new HTTP/2 connection checks a single krun name, runtime version and v1 API version on stream 1 before dispatching the operation on stream 3. A missing socket can leave the server offline. A responding incompatible runtime fails startup. Runtime identity is self-reported. Operators must control access to the local socket. Reconciliation uses Pod UID, node and version to reject stale status and cleanup acknowledgements. The local and remote paths share the final deletion transaction.
5. **Enterprise Context (`enterprise_ctx.k`)**: Dynamic RBAC (`Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`), `ServiceAccount`, `ResourceQuota`, `DaemonSet`, `Job` (`job_reconcile_evaluate`), `CronJob` (5-field cron matcher), `PersistentVolumeClaim` (1-to-1 `pvc_bind`), `Ingress`, `CRD` + `CustomObject`, Kubernetes `Event`, and SHA-256 `JoinToken`.

---

## 3. Concurrency, Consistency & Security Design

- **Writes and identity.** A name is reusable. A UID identifies one lifetime, and a version identifies one observed state within that lifetime. The API validates requested identity before merging. ConfigMap and Secret updates and metadata changes on Pods, Services, DaemonSets, PVCs and Ingresses recheck identity and version in SQLite. A failed compare-and-swap rolls back the sequence and outbox changes. Pod metadata updates also require a clear deletion marker.
- **Deployment transactions.** A single patch can change both the template and replica count. It consumes one object version, one cluster revision and one outbox event. A controller creating a child checks the observed parent UID, namespace, version and template hash inside the write transaction. Deletion marks every remaining active child for cleanup before removing the parent. Each changed child and the parent receive separate events in the same transaction. The revision allocator requires SQLite 3.35 or later for UPDATE RETURNING.
- **Storage encryption.** A Secret write selects the key after acquiring the SQLite write transaction. Reads join ciphertext and key state in one statement. Key rotation updates the storage envelope without changing the API version, timestamp or logical data. This preserves conditional updates while still rejecting competing data writes.
- **Container fields.** Pod, Deployment, DaemonSet, Job, CronJob and agent decoding share the same single-container projection. The API accepts command and arguments as string arrays and stores their JSON encoding. CRI receives one field per argument, including empty strings. Flat Pod and Deployment requests, scalar commands and unsupported extra containers are rejected. Only Pod supports hostPort. Pod and Deployment support environment references, and Job and DaemonSet support explicit environment entries. CronJob stores neither environment entries nor ports. Container names are rendered as main.
- **Execution identity.** Container values override Pod defaults per field. The store keeps numeric UID and GID, the non-root requirement, explicit denial of privilege escalation and read-only root state for Pods and all four controllers. A missing ID uses the internal sentinel -1. The CRI boundary omits missing wrappers and sends an explicit wrapper for ID 0. A numeric UID without a group uses the same numeric GID in krun. A missing UID allows the image identity. Non-root admission requires an explicit positive effective UID. Restricted namespaces additionally require explicit `runAsNonRoot: true` and `allowPrivilegeEscalation: false`. Unsupported security context fields, host namespaces, privileged mode and independent GID overrides are rejected. Existing stores without the identity columns fail server startup. Provision a fresh store and reapply the original manifests because older rows cannot recover discarded security contexts.
- **Pod configuration.** Pod and Deployment responses carry source names. A worker with a bound node credential sends the observed Pod UID, node name and resource version over HTTPS to `POST /api/v1/namespaces/{ns}/pods/{name}/environment`. The API reads the current assignment, namespace and referenced data in one SQLite snapshot. It only serves a Scheduled Pod in an active namespace with no deletion timestamp. The API selects the names from the stored Pod and sends the result with `Cache-Control: no-store`. A missing source blocks startup until a later reconciliation. This is a point-in-time check. A change after delivery cannot recall a value already sent. Protect worker state and workload logs as sensitive data.
- **Inventory reads.** The API, scheduler and kubelet require SQLite to report SQLITE_DONE for a successful Node or Pod list. If the Pod scan fails, orphan collection leaves the sandboxes intact. Deployment, DaemonSet and Job controllers skip an owner when the child list is incomplete. Deletion also stops before acting on a partial list. Each read covers one SQLite snapshot. It does not make separate CRI calls atomic with database writes.
- **Container status.** The local kubelet and remote worker use the same status command. Each update checks the Pod UID, node UID, assignment, version and deletion marker in a SQLite transaction. The start binds a full krun container ID. Only that container may report a missing address or an exit. Each committed change advances the object version and cluster revision and writes one outbox event. A confirmed ContainerStatus NotFound maps to Failed with synthetic exit code 137. Transport errors leave the last observation intact. The API reports the last container ID, exit code, reason and message in state.terminated.
- **Worker start confirmation.** A worker reads its krun container inventory once per pass with scheduled work. Recovery requires a single matching Pod UID, node name and UID, sandbox ID and image. A failed inventory read blocks new starts. A complete rejection of a fresh status write (404, 409 or 422) permits rollback. Missing, truncated or ambiguous responses leave the sandbox intact. A later pass can report the same container or observe the committed status. A conflict on a recovered container cannot authorize removal because a previous write may still commit. This assumes one serialized worker per assignment and durable CRI records. It does not guarantee exactly-once guest side effects.
- **Worker credentials.** A token issued for an existing node stores its UID. A bootstrap token can register only its named node. The first successful registration binds the presenting credential to that node UID in the node creation transaction. Other bootstrap tokens for that name cannot take over. The scheduler and DaemonSet controller persist the node UID with each Pod. Worker list, environment, status and cleanup requests use the authenticated UID. Privileged callers of the status and finalize APIs must supply the target `nodeUID`. Deletion requires an empty assignment set and removes all credentials for the name in the same transaction. A failed deletion leaves both the node and its grants intact. A bearer token identifies a grant. Anyone with a copy of a valid token can impersonate that worker.
- **Node writes.** Node edits merge against a single snapshot. One transaction checks UID and version, changes scheduling and metadata, increments the collection revision and records one outbox event. Deletion uses the same checks. Lease renewal preserves the scheduling switch and custom labels. An edit based on an earlier lease or an old incarnation fails with HTTP 409. The scheduler checks the current schedulability flag before binding a pending Pod.
- **Runtime reconciliation.** Creating a container and committing its status cannot share one SQLite transaction. Scheduling, status and cleanup use identity checks to avoid applying a stale result to a replacement Pod. A failed cleanup keeps the finalizer for retry. The tests cover two logical nodes sharing a gateway and two separate gateways on one host. They do not establish recovery from an independent host failure.
- **Distributed Leader Lease Fencing**: `reconcile_controllers_ext` acquires a TTL lease (`k3s-controller-leader`) and re-checks `lock_fence_check` before every Deployment, DaemonSet, Job, or CronJob mutation.
- **Direct In-Process Pure-K TLS 1.3 + mTLS Header Isolation**: `cli.k` runs a `task_scope` with 8 concurrent `tls_worker_task` workers dispatching directly into `k8s_router::dispatch` with **zero loopback hop**. `net_services::try_parse_http_request` strips any untrusted client-supplied `X-K3s-*` headers and injects verified `X-K3s-Client-CN` / `X-K3s-Client-Org` only when pure-K `crypto_tls::tls13_server_handshake_async` cryptographically verifies a CA-signed ECDSA P-256 client certificate, bound to a per-process 128-bit random `X-K3s-TLS-Secret`.
- **TLS identity.** First boot creates the CA and both leaf pairs when neither the TLS directory nor the default kubeconfig exists. A restart checks the CA self-signature, both leaf signatures, key usage, subjects and the public points derived from the three private scalars. Leaf renewal requires a valid CA. A custom CA must use server-ca.crt and server-ca.key, the supported P-256 SEC1 format and the k3s-ca issuer identity. Each PEM file is replaced atomically. Concurrent writers and recovery of an interrupted six-file rotation require operational coordination.
- **Snapshots.** VACUUM INTO opens its source read-only and writes to a unique temporary path. The destination must be distinct and free of SQLite sidecars. Restore to a separate database before switching a stopped server to that copy. Back up credentials, TLS files and PVC contents separately.

---

### Service allocation and forwarding

One SQLite write transaction allocates the lowest free address slot, checks every requested listener, persists the Service and publishes its event. Slot 0 belongs to default/kubernetes at 10.43.0.1. The 65,015 dynamic addresses run from 10.43.0.10 through 10.43.255.254, skipping last octets 0 and 255. DNS and API responses derive the address from the same slot. Schema initialization and system records commit together. An older database containing a text cluster_ip requires a fresh data directory. Preserve a backup before changing versions.

The create API accepts a single TCP port in spec.ports and assigns the ClusterIP. NodePort and LoadBalancer share the host listener space. A LoadBalancer requesting the same port for both roles uses one socket. A sorted merge every 250 ms reconciles the live sockets with the database view, closing sockets on owner changes. A queued request resolves endpoints by the UID observed at accept. Existing streams keep their selected upstream. Bind failures are retried on the next scan. File descriptor limits, port conflicts outside this process and four relay workers constrain capacity. A reservation alone does not establish reachability.

## 4. Explicit Operational Boundaries

- **Readiness** requires both RuntimeReady and NetworkReady. krun validates guest execution and TCP and UDP delivery between isolated endpoints. The network result is cached for ten seconds using a monotonic clock.
- **Networking** supports Pod IPs within one krun network. The Service API proxy, Ingress and NodePort load endpoint candidates from SQLite and check UID, node, container and IP against CRI. They connect to a generation-specific Unix socket from verbose PodSandboxStatus. A failed connection can be retried against another endpoint before writing request bytes. Cross-host routing and transparent ClusterIP forwarding are unavailable. The server answers UDP and TCP queries. A separate UDP worker reads committed Service records through its own SQLite connection, including during synchronous CRI exec. CRI DNSConfig sets 10.43.0.2 and namespace search domains. KRUN_DNS_PROXY=10.43.0.2:15353 publishes the loopback UDP listener to that Pod network. Guest DNS over TCP and upstream recursion are unavailable.
- **Ingress** and the API share HTTP/1.1 message framing. Ingress decodes one request, replaces transfer framing with a computed Content-Length, and closes the upstream connection after the response. The decoded body limit is 16 MiB. Request trailers and protocol upgrades are unsupported.
- **NodePort** forwards both TCP directions independently. Each direction holds up to 16 KiB of pending data and forwards EOF after the pending bytes drain. Four service workers each handle one connection, with a 30-second idle timeout. `tests/guest.c` is a static Linux workload used only in tests. Its echo service verifies the exact byte stream that reaches a Pod through krun and knix.
- **Isolation** relies on the host user and permissions of private directories. Supervisors launch knix per container. ExecSync uses a new process on the same snapshot. Read-only executable directories and virtual root restrictions affect which images can run. See the [audit and test matrix](CRI-AUDIT.zh-CN.md).
- **Key custody.** The local encryption envelope uses HMAC-SHA256 in secret_cipher.k. SQLite holds the keys and encrypted values together. The models check abstract state transitions under bounded assumptions. They provide no proof of cryptographic strength or protection against theft of a full snapshot.

### Local runtime endpoint projection

The opt-in `k3s-runtime-endpoints` claim includes a namespaced `runtime` array
alongside the Service endpoints in `endpoints.json`. Each local reconciliation
starts with an empty collection. Only running containers confirmed through
ContainerStatus and PodSandboxStatus for that pass contribute a Pod UID,
node UID, IP, raw container ID and resolved image ID. A failed inspection or
a different node contributes no record. The snapshot expires within five
seconds of the start of the pass. Remote workers require a separate source
of runtime observations. The ordinary `k3s-endpoints` claim and public API
do not include this array. Treat the projected volume as controller-owned
and give it a single trusted reader.
