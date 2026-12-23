# Pure-K K3s Enterprise GA Candidate Verification (`fcf5494`)

- **Date**: 2026-12-24
- **Candidate Commit**: `fcf5494c15929ae47e6f1d694dc4a909cdca7508` (`perf/tls-resumption-95`)
- **Linux x86_64 Release Binary SHA-256**: `54eae9068557d96b5832a0f87177dcb4e69ccb759daff0bae34f288d36ba361f` (10.29 MiB)
- **Go K3s Baseline SHA-256**: `ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107` (77.70 MiB)
- **Pinned Pure-K Dependencies**:
  - `k-crypto-tls`: `9c6e47e36e4dde0d24b6977461d4690da0ced807` (`perf/p256-resumption`)
  - `krun`: `4cb6dbe9cf373945f4262160a3f235208eba9272` (`perf/async-create-container`, embedded SHA-256 `302c010ec99e...`)
  - `knix`: `655c31253818f93645e8efe3e9bae20db88e3b03` (`perf/pod-pss-2mb`, embedded SHA-256 `5dbc3e98...`)
- **Compiler**: `k v0.9.3 (runtime 2cc3ef25422c)`
- **Benchmark Host (`k3s-node1`)**: Linux 6.8.0-49-generic x86_64, Intel Xeon (Icelake) 8 vCPU / 31.3 GiB RAM

## 1. P0 Gate Results (All From Single Frozen Binary `54eae906...`)

| Gate | Metric | Target | Pure-K K3s (`fcf5494`) | Go K3s Baseline | Ratio / Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Baseline** | Idle Control-Plane Memory | RSS ≤ 15 MiB | **14.00 MiB RSS / 11.79 MiB PSS** | 360.38 MiB RSS / 360.73 MiB PSS | **25.7× RSS / 30.6× PSS — PASS** |
| **Baseline** | Cold Start Median | — | **127.2 ms** | 2,099.3 ms | **16.5× faster** |
| **P0-1 TLS** | `read_fresh_tls_1t` | ≥ 450 QPS, P50 ≤ 2.20 ms | **458.6 QPS / P50 2.12 ms / P99 2.63 ms** | 171.0 QPS / P50 2.88 ms / P99 100.16 ms | **2.68× QPS / 38.1× lower P99 — PASS** |
| **P0-1 TLS** | `read_tls_resumption_1t` | RFC 8446 Session Ticket | **750.0 QPS / P50 1.09 ms (200/200)** | 458.4 QPS / P50 1.94 ms | **1.64× QPS / 1.78× lower P50 — PASS** |
| **P0-1 TLS** | `read_keepalive_1t` | — | **8,168.2 QPS** | 745.1 QPS | **10.96× QPS** |
| **P0-2 API** | `read_concurrent_8t` (`proc-8`) | ≥ 12,000 QPS, P99 < 3.5 ms | **21,303.5 QPS / P99 0.684 ms / P99.9 1.660 ms** | 1,782.2 QPS / P99 8.294 ms | **11.95× QPS / 12.13× lower P99 — PASS** |
| **P0-2 API** | `read_concurrent_32t` (`proc-32`) | 0 errors | **27,418.1 QPS / P99 2.806 ms / P99.9 4.526 ms** | 1,928.8 QPS / P99 40.742 ms | **14.22× QPS / 14.52× lower P99 — PASS** |
| **P0-2 Eff.** | Mixed 250 QPS (`--write-every 10`) | ≥ 5× CPU & Mem, write P99 < 3.5 ms | **1.834 s CPU / 18.54 MiB PSS / write P99 1.787 ms** | 27.093 s CPU / 497.15 MiB PSS / write P99 11.476 ms | **14.77× CPU / 26.82× Mem / 6.42× write P99 — PASS** |
| **P0-3 KEK** | External Secret KEK | Fail-closed, rotate, rebuild | `tests/external_keys.py` PASS + TLA+ `WrappedOnly`/`ExternalRequired` | — | **PASS** |
| **P0-4 Burst** | 100-Concurrent Pod Burst (3 rounds) | < 8.0 s ready, ≤ 2.0 MiB/Pod | **4.762 s median** (`5.043 / 4.762 / 4.567 s`), **1.185 MiB/Pod** (`1.226 / 1.185 / 1.156`) | 12.00 s / 2.46 MiB/Pod (prior Pure-K baseline) | **2.52× faster / 2.08× lower PSS, `fd_delta=0` — PASS** |
| **P0-5 Cov.** | Linux x86_64 GCC Mapped Lines | Expand real-path coverage | **32,284 / 40,110 (80.49%)** (`live=32,196`, `fault=88`) | 29,122 / 38,452 (75.74% on `ddb7e6b`) | **+3,162 lines (+4.75%), 3/3 live + 8/8 parity + 3/3 faults PASS** |

## 2. Cluster, HA, Upgrade, and Formal Verification (`54eae906...`)

- **3-Server Raft Quorum (`tests/ecs_quorum.py`, `k3s-node1/2/3`)**: PASS (write/read on all 3, failed join kept 3 voters, 2/3 writable, minority write HTTP 503 / read 404).
- **3-Server Leader Failover & Rejoin (`tests/ecs_ha_failover.py`, `k3s-node1/2/3`)**: PASS (old leader `k3s-node1` killed -> new leader `k3s-node3` elected in **4.90 s** (SLA ≤ 30 s), first 10 post-failover writes done in **13.22 s**, **0/20** confirmed writes lost, old leader rejoined as follower in **1.53 s** and replicated **25/25** writes).
- **Upgrade / Downgrade / Snapshot Roundtrip (`tests/upgrade_roundtrip.py`, `release90` `50c67f79...` <-> `fcf5494` `54eae906...`)**: PASS all 5 stages (upgrade, downgrade, re-upgrade, `etcd-snapshot` restore, PVC continuity & in-use 409 guard, guest `kubectl exec`, CRI cleanup, SQLite integrity).
- **2-VM Cross-Node (`tests/ecs_two_vm.py`, `k3s-node1` control + `k3s-node2` worker)**: PASS (TLS registration, non-root ConfigMap RO mount, remote `hostPort` echo, lease expiry, endpoint withdrawal, pending admission, same UID/CID recovery, 0 CRI leaks).
- **Formal Verification & Architecture (`make K=k audit`, `make K=k verify`)**:
  - `k audit --locked` + `tests/architecture.py` (38 modules, 0 domain I/O) + `tests/runtime_pins.py`: **PASS**
  - Native K contracts (`tests/verify_native.py k --no-cache`, `k v0.9.3`): **51/51 uncached (`cached=0`) PASS**
  - Pure-K models (`verify_models.k`) + TLC parity: **5/5 models, 10/10 exact state-count matches PASS**
  - Z3 SMT (`verify_poly1305.py`, `verify_api.py`, `verify_crc.py`, `verify_darwin_elf.py`): **PASS**
  - TLA+/TLC (`verify_raft_admission.py`, Raft/CRI/Pod/Service specs, all 10 core TLA+ specs — **38/38 invariants**, mutant-kill proofs, **0 escape hatches**): **PASS**
  - `krun` & `knix` `tests/architecture.py`: **PASS**

## 3. 5-Round AMD EPYC 32C64G Efficiency Series (`k3s-node4`, `54eae906...`)

Archived under `node4-efficiency/` (`executables.sha256`, `candidate-isolated.json`, `candidate-read-{1..5}.json`, `candidate-mixed-{1..5}.json`, `read-tail.json.gz`; host: AMD EPYC 7H12 32 vCPU / 62.8 GiB RAM):

- **Idle Control-Plane**: Pure-K **13.00 MiB RSS / 12.95 MiB PSS** vs Go 366.97 MiB RSS / 372.16 MiB PSS (**28.2× RSS / 28.7× PSS lower**); cold start **134.7 ms** vs Go 2,638.3 ms (**19.6× faster**).
- **Read Tail (`--read-tail --seconds 10`, `0` errors / `0` reconnects)**:
  - `process-8`: Pure-K **28,294.4 QPS / P50 0.282 ms / P99 0.389 ms / P99.9 0.524 ms** vs Go 1,438.9 QPS / P99 7.609 ms (**19.66× QPS / 19.56× lower P99**).
  - `process-32`: Pure-K **54,774.5 QPS / P50 0.565 ms / P99 0.968 ms / P99.9 1.168 ms** vs Go 966.6 QPS / P99 57.294 ms (**56.67× QPS / 59.19× lower P99**).
- **5-Round Pure Read 250 QPS (`candidate-read-{1..5}.json`)**: Pure-K CPU `1.683–1.918 s`, PSS `18.50–18.87 MiB`, P99 **`0.562–0.661 ms`** vs Go CPU `28.589–29.319 s`, PSS `488.40–500.50 MiB`, P99 `2.071–12.823 ms` → **5/5 rounds `14.90×–17.23×` CPU & `25.88×–27.04×` Memory efficiency**.
- **5-Round Mixed 250 QPS (`--write-every 10`, `candidate-mixed-{1..5}.json`)**: Pure-K CPU `2.195–2.442 s`, PSS `19.37–19.73 MiB`, P99 **`0.861–1.011 ms`**, Write P99 **`2.229–2.607 ms`** (5/5 rounds < 3.5 ms SLO) vs Go CPU `32.345–34.108 s`, PSS `542.46–552.90 MiB`, P99 `7.924–14.411 ms`, Write P99 `15.985–23.056 ms` → **5/5 rounds `13.40×–14.74×` CPU & `27.58×–28.22×` Memory efficiency** (note: `bench_efficiency.py` marked `slo_met=false` on mixed rounds solely because Go K3s exceeded the 3.5 ms P99 SLO).

## 4. Remaining Asynchronous / Hardware-Bound Items

1. **Single-Run 462/462 CNCF Conformance**: `full105-fcf5494` surfaced a Pod `PUT` label-clearing regression in `src/interfaces/k8s_router.k` (`job.go:1127` adopt-release), fixed in the next candidate commit with regression test in `tests/api_contracts.py` for clean 462/462 single-run re-verification.
2. **72-Hour Continuous Soak (`k3s-node3`)**: Active (`RSS ~58.5 MiB` steady; requires 72h wall-clock completion + `tests/check_soak.py`).
3. **Native Linux ARM64 (`aarch64`) Verification & Coverage**: All 4 provisioned ECS hosts (`k3s-node1`..`k3s-node4`) are `x86_64`; native Linux `aarch64` Conformance and GCC coverage require a Linux `aarch64` host.
4. **100% GCC Line Coverage (`missed == 0`)**: Currently at `80.49%` (`7,826` remaining lines across error/rare paths, up from `75.74%` / `9,330` missed).
