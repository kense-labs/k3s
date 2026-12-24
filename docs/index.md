# Pure-K K3s Documentation Hub

Welcome to the documentation for **Pure-K K3s v1.37.10** — a 100% Pure-K single-binary Kubernetes distribution (`k3s + krun + knix + k-crypto-tls`) verified for **Linux `x86_64` Enterprise GA** on frozen candidate `07c86d3` (`SHA-256: e4dc534af8f0fc335b9a25950633d67499f55d73e50929eeccd49fa44801f750`).

## Start Here

- **[Project Overview](../README.md)** — Highlights, single-binary metrics, and quick commands.
- **[4-Layer DDD Architecture](../ARCHITECTURE.md)** — Strict 38-module boundary (`src/domain/` zero I/O), SQLite WAL, Pure-K TLS 1.3, Raft HA, and embedded `krun://2.2.0-k`.
- **[07c86d3 Single-Binary GA Scorecard](../benchmarks/ecs-f29934d/07c86d3/README.md)** — Single-run **462/462** official Kubernetes v1.37.3 CNCF Conformance, Xeon/EPYC efficiency (`12.8×–28.3×`), 10-round HA failover (`≤4.76 s`, `0/250` loss), `217 ms` Full-Site DR RTO, `81.83%` GCC coverage, and CycloneDX 1.5 SBOM.

## Operations, Security & Migration

- **[Enterprise GA Operations, DR & K8s Migration Runbook](enterprise-ga-runbook.zh-CN.md)** — Release verification, certificate/KEK rotation, online compressed snapshots, 3-node Raft HA drills, and upstream K8s cutover.
- **[External Secret KEK Guide](external-secret-keys.zh-CN.md)** — Standalone out-of-band wrapping keys (`--secrets-encryption-key-file`), fail-closed startup checks, and rotation.
- **[CRI Security Audit](../CRI-AUDIT.zh-CN.md)** — Zero-HV sandbox isolation boundary (`krun + knix`).

## Verification & Engineering Plans

- **[Conformance Evidence Specification](conformance-evidence.zh-CN.md)** — Single-run 462/462 rules, JUnit digests, and anti-splicing policy.
- **[Go K3s Parity Suites](go-parity.zh-CN.md)** — Upstream parity suites (`validatecluster`, `token`, `secretsencryption`, `snapshotrestore`, `certrotation`, `hardened`, `startup`).
- **[4-Node ECS GA Acceptance Plan](ecs-ga-plan.zh-CN.md)** — Full hardware topology, performance gates, and soak criteria.
- **[Linux E2E Guide](linux-e2e.zh-CN.md)** & **[Linux Worker Memory Analysis](linux-worker-memory.zh-CN.md)**.
- **[Documentation Site Generator](site/README.md)** — How this KUI site is built and link-checked.
