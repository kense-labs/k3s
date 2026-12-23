# Managed stack page reclamation on node1

K3s b616237 calls K trim_memory after TLS connection completion and during reconciliation checkpoint maintenance. It skips standalone requests and limits attempts to once per second per OS worker. Failure to discard unused pages is not proof of reclaimed memory. The production clock predicate is frozen and verified over signed i64, including reversed timestamps. The proof does not cover kernel behavior, scheduler interleavings or latency.

## Two rounds with the same managed server

Same krun and knix checksums as 70345cf. The new run uses tests/bench_burst_memory.py, adding smaps reads outside of the timed exercise. The original benchmark checks for every Pod, CRI identity, immediate Running, deletion and surviving processes are unchanged.

| Round | Last HTTP reply (s) | Server PSS before / populated / after (KiB) | Server and gateway FD changes | Guest MiB / Pod |
|---|---:|---:|---:|---:|
| 1 | 11.632 | 31739 / 93931 / 68430 | 0 / 0 | 2.460 |
| 2 | 12.759 | 50626 / 62303 / 71276 | 0 / 0 | 2.470 |

At the same sampling point after round 2, 70345cf recorded 126,057 KiB of PSS. These single sessions do not establish a stable reduction. The separate post-drain.jsonl samples follow closing the benchmark API connection. Server RSS was 32,496 KiB initially, 53,656 and 55,964 after each round and 55,956 ten seconds later. There is retained memory. No absolute memory recovery or leak-free claim follows from these observations.

## Rotating mTLS experiment

All three builds used the same external krun and knix shown in runtime.sha256, including the earlier 6dd0860 control. Each revision started three times in rotating order. The table shows median server RSS in KiB. FD counts returned to their initial values on all nine runs.

| Revision | Idle | 128 connected | After reads and close |
|---|---:|---:|---:|
| 6dd0860 | 34184 | 45552 | 42940 |
| 70345cf | 34232 | 45664 | 42992 |
| b616237 | 34184 | 45596 | 42016 |

Recompute managed-summary.json using tests/report_managed_idle.py with managed.jsonl and the three SHA-256 keys in the order shown in the JSON summary. The idle measurement includes the managed runtime configuration and is over 15 MiB.

## Five fixed-runtime pairs failed the immediate Running gate

Five alternating fresh-server pairs used the same krun and knix digests. Control 70345cf passed 4/5. Candidate b616237 passed 3/5. Trials 79-1, 79-3 and 78-4 failed the immediate Running assertion. They have no valid after-deletion PSS. All seven completed trials returned both FD counts to baseline. The observed after-deletion PSS ranges were 108,055–108,178 KiB for the four completed controls and 68,186–69,742 KiB for the three completed candidates. This is incomplete evidence. No paired performance verdict is valid.

Run `python3 -B tests/report_runtime_pairs.py --fixed-runtime benchmarks/ecs-f29934d/b616237/paired` from the repository root. It emits pairs.json and exits 1 because of the failed trials. The original two-build comparison continues to require different krun digests.

The local macOS build passed make audit test build verify check-start-recovery with K v0.9.3-3-g3b7fb1f-dirty. The native run used --no-cache and checked 52 named clauses across 36 production functions. The ten unified models checked 38 invariants and matched state counts across native and TLC. PodStartOwnership exhausted 26 states and caught all four mutants. The node2 Linux release suite passed. These checks do not establish hostPort publication order or a fivefold efficiency gain.
