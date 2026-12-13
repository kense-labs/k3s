# KK3s — K-Language K3s on KBoot (4-Layer DDD) + Kiri Container Runtime

Single-binary lightweight Kubernetes (`v1.37.4+kk3s1`) written in **K**, built on **KBoot** (`kboot`, `kboot-ddd`, `kboot-config`, `kboot-auth`, `kboot-http`, `kboot-orm`, `kboot-realtime`) following KBoot's strict **4-layer Domain-Driven Design architecture**, using **Kiri** (Docker Engine API over Unix domain socket + `POST /kiri/wake` & `X-Kiri-Op`) as its container runtime.

## Architecture (Strict 4-Layer KBoot DDD)

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the full context map and dependency rules.

| Layer | Modules | Responsibilities |
| :--- | :--- | :--- |
| **Domain** (`src/domain/`, zero I/O) | `cluster_ctx.k`, `workload_ctx.k`, `config_ctx.k`, `runtime_ctx.k` | Aggregates (`Node`, `Namespace`, `Pod`, `Deployment`, `ConfigMap`, `Secret`, `Service`), RFC 1123 `DnsLabel`, PodSecurity Admission (`privileged`/`baseline`/`restricted`), RBAC policy gate, finalizer `kk3s.io/kiri-cleanup`, `10.43.0.0/16` IPAM, Kiri Anti-Corruption Layer (`kk3s_<ns>_<pod>_<uid8>` isolation) |
| **Application** (`src/application/`) | `apiserver_service.k`, `scheduler_service.k`, `controller_service.k`, `kubelet_service.k` | CQRS `@CommandHandler`/`@QueryHandler`, SQLite `BEGIN IMMEDIATE` + KBoot `UnitOfWork` + CAS 409 + Transactional Outbox, least-loaded scheduler, lease-fenced Deployment/Node/Endpoints controllers, Kubelet sync with CAS-failure container rollback & `kk3s_*`-only orphan GC |
| **Infrastructure** (`src/infrastructure/`) | `schema.k`, `secret_cipher.k`, `kiri_runtime.k` | SQLite3 WAL Kine-style schema + monotonic `kk3s_seq` `resourceVersion`, pure-K SHA-256 CTR + HMAC-SHA256 Encrypt-then-MAC (`kk3s:enc:v1:...`), pure-K HTTP/1.1 over Unix domain socket (`net::connect_unix`) with Kiri `/kiri/wake`, `X-Kiri-Op`, chunked decoding & Docker log demuxing |
| **Interfaces** (`src/interfaces/`) | `k8s_format.k`, `auth_middleware.k`, `k8s_router.k` | Kubernetes `v1` & `apps/v1` JSON + discovery + Watch NDJSON + `k8s\0` protobuf decoder (`Namespace`, `ConfigMap`, `Secret`) for `kubectl v1.37.0`, constant-time Bearer token & HS256 JWT auth, `/healthz`, `/readyz`, `/metrics`, `/kk3s/ddd` |

## Quick Start

```bash
make build
./build/kk3s version
./build/kk3s doctor
./build/kk3s server --port 6443 --db kk3s.db --token dev-secret --tick-ms 500
./build/kk3s kubeconfig --server https://127.0.0.1:7443 --token dev-secret --ca-data <base64-ca> > kubeconfig.yaml
```

## Verification (`make all`)

1. **Unit, Application & Live Kiri Integration Tests (`make test`)**:
   - `tests/test_domain.k`: Domain aggregates, PSA policies, RBAC, IPAM, Kiri ACL, Encrypt-then-MAC tamper/wrong-key checks.
   - `tests/test_application.k`: SQLite WAL, `UnitOfWork`, Outbox, Scheduler, Lease-fenced Controllers, CAS `409 Conflict`.
   - `tests/test_kiri_live.k`: Boots a real `alpine:3.10` container over Unix socket, injects ConfigMap + decrypted Secret env vars, verifies stdout logs & `exec uname -s` (`Linux`), and verifies finalizer-gated removal.
2. **3-Run Isolated Live `kubectl v1.37.0` + Kiri E2E Suite (`make e2e`)**:
   - Logged in `tests/e2e_runs.txt` across 3 clean isolated runs (unique ports, temp DBs, ephemeral TLS CA + Kiri wire-protocol proxy).
   - Verifies real `kubectl` (`version`, `get nodes`, `create namespace`, `create configmap`, `create secret`, `create -f` Pod/Deployment/Service, `get pods`, `logs`, `get endpoints`, `delete`), RBAC (`401`/`403`), PSA `restricted` (`403`), `0` plaintext/base64 Secret bytes in SQLite + WAL, `2 -> 1` scale + CAS `409`, `POST /kiri/wake` + `X-Kiri-Op`, and `0` orphaned `kk3s_*` containers.
3. **Code-Anchored TLA+ Formal Verification (`make verify`)**:
   - Full proof log in `specs/tla/tlc_report.txt` anchored to commit `e2718a0d7835` (`anchors.sh` `ANCHORS OK`, `freeze.sh check` `FROZEN OK`, `escape-hatches.sh` `escape hatches: 0`).

| Spec | Invariants (All 14 `ABLE TO FAIL`) | Base States | +1 Size States | Verdict |
| :--- | :--- | ---: | ---: | :--- |
| `PodLifecycleFinalizer.tla` | `NoDoubleBind`, `NoOrphanedLiveContainer`, `NoZombieResurrection`, `FinalizerRequiredBeforePurge` | 25 | 36 | `PASS` |
| `DeploymentReconcile.tla` | `SingleLeaderReconcile`, `ReplicaUpperBound`, `NoTerminatingCountedAsReady` | 211 | 646 | `PASS` |
| `ResourceVersionCAS.tla` | `NoLostUpdate`, `MonotonicResourceVersion`, `OutboxMatchesCommittedWrites` | 21 | 309 | `PASS` |
| `SecretEncryptionAtRest.tla` | `NoPlaintextPersisted`, `TamperAlwaysRejected`, `WrongKeyRejected`, `DecryptMatchesPlaintext` | 226 | 1,568 | `PASS` |

## Honest Scope & Environment Boundaries

- **TLS Termination**: `kboot-http` serves HTTP/1.1; because `kubectl v1.37+` only transmits `Authorization: Bearer` tokens over HTTPS, production deployments (and `tests/run_live_kiri_e2e.sh`) place a TLS terminator in front of `kk3s server` and pass `--ca-data` to `kk3s kubeconfig`.
- **Kiri on macOS**: The signed Kiri Virtualization.framework VM binary is not pre-installed on this macOS host's `PATH`; `tests/run_live_kiri_e2e.sh` verifies Kiri's exact Unix-socket wire protocol (`POST /kiri/wake`, `X-Kiri-Op`, Docker Engine API) via a local Unix proxy forwarding real Linux container operations (`alpine:3.10`) to OrbStack's container daemon.
- **Networking**: ClusterIP allocation (`10.43.0.0/16`) and Endpoints reconciliation are implemented in the control plane; kernel `iptables`/CNI pod overlay routing is out of scope.
