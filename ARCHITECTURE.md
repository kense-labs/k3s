# KK3s Architecture — KBoot DDD + Kiri Runtime

KK3s implements a lightweight, single-binary Kubernetes distribution (K3s) in the K language on top of the **KBoot** Domain-Driven Design framework, using **Kiri** (Docker Engine API over Unix socket with `/kiri/wake` & `X-Kiri-Op`) as the underlying container runtime.

## Four Strict DDD Layers

1. **Domain Layer (`src/domain/`)** — Zero HTTP, SQL, or Unix-socket dependencies:
   - `cluster_ctx.k` (`@BoundedContext("cluster")`): `NodeAggregate`, `NamespaceAggregate`, DNS label validation, schedulability/namespace `Specification`s, RBAC policy gates.
   - `workload_ctx.k` (`@BoundedContext("workload")`): `PodAggregate`, `DeploymentAggregate`, strict Pod phase state machine, `kk3s.io/kiri-cleanup` finalizer invariants, PodSecurity Admission (`privileged`/`baseline`/`restricted`).
   - `config_ctx.k` (`@BoundedContext("configuration")`): `ConfigMapAggregate` (with immutability guard), `SecretAggregate` (with `@Sensitive` redaction & authenticated encryption-at-rest contract), `ServiceAggregate` (deterministic `10.43.0.0/16` ClusterIP IPAM).
   - `runtime_ctx.k` (`@BoundedContext("runtime")`): Kiri Container Runtime Anti-Corruption Layer (deterministic `kk3s_<ns>_<pod>_<uid8>` naming, `kk3s.io/managed-by=kk3s` ownership labels, protection against touching `kiri.plugin` or user containers, container spec sanitization, Docker→K8s phase mapping).

2. **Application Layer (`src/application/`)**:
   - `apiserver_service.k`: CQRS `@CommandHandler` / `@QueryHandler` backed by `kboot_ddd::UnitOfWork`, `kboot_orm::db_cas_version` optimistic locking (`409 Conflict` on stale `resourceVersion`), `kboot_orm::flush_uow_outbox` transactional outbox, and `kboot_realtime::WakeHub` watch fan-out.
   - `scheduler_service.k`: Atomic CAS Pod-to-Node scheduling (`Pending → Scheduled`).
   - `controller_service.k`: Lease-fenced (`kboot_orm::lock_acquire`) Deployment replica reconciler, Node heartbeat lease expiration monitor, and Service Endpoints controller.
   - `kubelet_service.k`: K3s Agent / Kubelet loop driving Kiri (`Scheduled → Running` via Kiri create+start, liveness/exit inspection, restart policy, `Terminating` stop+remove before finalizer release, and managed-label-only orphan GC).

3. **Infrastructure Layer (`src/infrastructure/`)**:
   - `schema.k`: Kine-style SQLite3 WAL persistence + KBoot framework tables (`kboot_outbox`, `kboot_locks`, `kboot_jobs`, monotonic `kk3s_seq` resourceVersion).
   - `secret_cipher.k`: Pure-K authenticated encryption-at-rest (`kk3s:enc:v1:<key_id>:<nonce>:<ct>:<mac>`, SHA-256 CTR + HMAC-SHA256 encrypt-then-MAC) so raw SQLite never stores plaintext Secrets.
   - `kiri_runtime.k`: Pure-K HTTP/1.1 over Unix domain socket (`net::connect_unix`) speaking Kiri's Docker Engine API (`KIRI_SOCKET` → `~/.kiri/run/docker.sock` → `/run/kiri/docker.sock` → `~/.orbstack/run/docker.sock` → `/var/run/docker.sock`), including `POST /kiri/wake`, `X-Kiri-Op`, chunked decoding, and Docker multiplexed log demuxing.

4. **Interfaces Layer (`src/interfaces/`)**:
   - `k8s_format.k`: Authentic Kubernetes `v1` & `apps/v1` JSON responses and `/api` + `/apis` discovery for real `kubectl`.
   - `auth_middleware.k`: HS256 JWT + static K3s bearer token auth, RBAC policy enforcement, and `kk3s kubeconfig` YAML generation.
   - `k8s_router.k`: Native `kboot_http` K8s API server endpoints, Watch NDJSON stream, `/metrics` Prometheus exposition, and `/kk3s/ddd` introspection.
