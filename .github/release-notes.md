## K3s v1.37.10 — Linux x86_64 Enterprise GA (Single-Run 462/462 Kubernetes v1.37.3 CNCF Conformance)

**K3s v1.37.10** delivers the **100% Pure-K single-binary Kubernetes distribution (`k3s + krun + knix + k-crypto-tls`)** verified end-to-end on native Linux `x86_64` against **one single frozen `-O2` binary** (`07c86d3`, SHA-256 `e4dc534af8f0fc335b9a25950633d67499f55d73e50929eeccd49fa44801f750`) with **zero Go shims, zero hand-written C production code, zero `vendor/` copies, and zero hardware virtualization**.

### Linux x86_64 Enterprise GA Highlights (Single Frozen Binary `e4dc534a...`)

- **Single-Run 462 / 462 (100.0%) Official Kubernetes v1.37.3 CNCF Conformance**: Passed in a single uninterrupted multi-node run (`k3s-node1` + `k3s-node2`, `433` parallel + `29` `[Serial]`, `0` failed, `0` retries, `0` splicing, `5,200.734 s`).
- **≥ 5× Efficiency Over Go K3s (Intel Xeon & AMD EPYC)**:
  - **Idle & Cold Start**: `12.50–14.00 MiB RSS` / `12.09–12.63 MiB PSS` (**28.9×–29.4× lower PSS** than Go `349.9–371.0 MiB`); cold start `104.9–135.7 ms` (**19.4×–20.0× faster**).
  - **Pure-K TLS 1.3**: Fresh TLS 1T `467.4 QPS` / P50 `2.12 ms` on Intel Xeon; TLS 1.3 Session Resumption `200/200` at `751.5 QPS` / P50 `1.10 ms`.
  - **High-Concurrency Read Tail**: `22,527.9 QPS` / P99 `0.629 ms` (`proc-8` Xeon) and `52,481.4 QPS` / P99 `0.991 ms` (`proc-32` EPYC, **53.23× QPS / 55.27× lower P99** vs Go), `0` errors.
  - **250 QPS Mixed Workload (`--write-every 10`)**: **`15.42×` CPU / `27.18×` memory efficiency** on Intel Xeon (read P99 `0.627 ms`, write P99 `1.918 ms`); **`12.82×–15.34×` CPU / `27.29×–28.35×` memory** across 5 rounds on AMD EPYC.
  - **Real `krun+knix` Pod Scaling (`10 -> 50 -> 100`)**: `0.786 s` / `2.623 s` / `6.194 s` (100-Pod 3-round median `5.741 s < 8.0 s`, `1.187 MiB/Pod ≤ 2.0 MiB`, `fd_delta = 0`).
- **High Availability, Disaster Recovery & Upstream Migration**:
  - **3-Node Raft Quorum & 10-Round Leader Failover**: 10/10 consecutive SIGKILL leader failovers passed with worst-case election `4.76 s` (SLA ≤ 30 s), worst-case rejoin `1.80 s`, and **`0 / 250` confirmed writes lost**.
  - **Live Go K3s -> Pure-K Migration & Full-Site DR**: Automated preflight blocks `privileged: true` / `hostNetwork: true`, replays 15/15 compatible enterprise workloads with 100% parity + RBAC `200/403` + zero plaintext Secret bytes on disk; full-site compressed snapshot wipe-and-restore measured **RTO = `0.217 s` (`217 ms`), RPO = `0`**.
  - **Upgrade/Rollback & External KEK**: 5-stage `release90 <-> 07c86d3` upgrade/downgrade/re-upgrade/snapshot restore + PVC continuity passed; standalone external KEK fail-closed rotation/recovery passed.
- **Supply Chain, Formal Verification & Coverage**:
  - Release bundle includes **CycloneDX 1.5 SBOM (`sbom.cdx.json`)**, **Build Provenance (`provenance.json`)**, `SHA256SUMS`, and `docs/enterprise-ga-runbook.zh-CN.md`.
  - **51/51** uncached native K proofs (`k v0.9.3`), **5/5** pure-K/TLC state matches, **36 TLA+ models**, all **Z3 SMT** & StartOwnership proofs (11 mutants), strict 38-module 4-layer DDD, and **81.83% Linux x86_64 GCC line coverage** (`32,862 / 40,161`).

### Scope, Boundaries & Upgrade Notes

- Verify release archives against `SHA256SUMS`, `sbom.cdx.json`, and `provenance.json`. Back up `state.db` and PVC directories separately (`umask 077`).
- This GA evidence certifies **Linux `x86_64`**; native Linux `aarch64` single-run 462/462 and GCC coverage are tracked separately.
- K3s exclusively supports `krun` (`knix`); `privileged: true` host-escape workloads and host iptables/eBPF CNI plugins remain outside the zero-HV security boundary. External KEK is currently standalone-only (not Raft-replicated or KMS v2).
- See `benchmarks/ecs-f29934d/07c86d3/README.md` and `docs/enterprise-ga-runbook.zh-CN.md` for full evidence digests, Day-2 runbooks, and migration procedures.
