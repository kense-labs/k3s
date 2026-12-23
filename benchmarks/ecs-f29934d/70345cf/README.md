# K3s with krun fd0dc97

Linux x86_64 K3s at 70345cf pins the published krun package through k.kcl and k.lock. Runtime digests match node2's embedded build inputs and the isolated node1 tests. The previous build 6dd0860 uses fd44045. K3s production source and knix are identical in this pair.

## Two rounds on the same managed server

| Round | Last HTTP reply (s) | Create after sandbox, summed (s) | Launch after create, summed (s) | Workload PSS / Pod (MiB) | Server PSS after deletion (KiB) |
|---|---:|---:|---:|---:|---:|
| 1 | 12.119 | 4.088 | 4.425 | 2.460 | 106661 |
| 2 | 12.784 | 4.082 | 4.921 | 2.470 | 126057 |

Both immediate LISTs reported all 100 Pods Running. The server and gateway returned to their original FD counts in both rounds. Server PSS grew from 30,475 KiB before the first round. The retained memory requires investigation. The last two audit intervals of adjacent Pods did not overlap. HTTP replies preceded the runtime StartContainer audit event by over 3 ms for 24 and 30 guests. This test does not establish publication order for every Pod.

Recompute with tests/report_pod_burst.py using pods-100.jsonl and the SHA-256 of the Linux executable, 981c7811babe10f7bb6c6e4294d0be5570fbbc5ccd683168a81b329a796f016f. Do not compare this Pod-only test with the upstream agent-sandbox controller benchmark.

## Alternating fresh-server comparison

On node1, tests/bench_pod_burst.py ran once per dedicated unit with 100 guests, CPUQuota 400%, private networking, one image and a new server and state directory. Five pairs alternate control first and candidate first. Both binaries passed all five immediate Running, identity and cleanup checks. FD deltas were zero for both server and gateway in all ten runs.

| Build | Mean wall s | Worst wall s | Mean sandbox to create sum s | Mean create to launch sum s | Mean workload MiB / Pod |
|---|---:|---:|---:|---:|---:|
| 6dd0860 | 12.7329 | 13.1002 | 4.8308 | 4.3526 | 2.4598 |
| 70345cf | 12.6354 | 13.1290 | 4.1468 | 4.6477 | 2.4603 |

Candidate minus control wall time in milliseconds was +17.43, −376.71, −162.23, +171.47 and −137.31. The median paired difference was −137.31 ms. The isolated CreateContainer improvement translated into a small, inconsistent change in total wall time. No adjacent sandbox-to-launch intervals overlapped in either build. These are diagnostics on a shared ECS, with conformance also running.

Recompute with `python3 -B tests/report_runtime_pairs.py benchmarks/ecs-f29934d/70345cf/paired`. It checks trial order, digests, guest identities, exit statuses and resource data. A failed trial makes the comparison fail and suppresses the paired timing statistic.

A separate instrumented run following the ten trials failed its immediate Running assertion after 11.615 s. See memory-failure.txt. The observer ran before the burst. No post-deletion snapshot exists for this failed run. This failure prevents promotion.

The next two memory runs also failed. guest-56 replied before its StartContainer audit event and guest-74 did so in round 2 of the third run. The immediate API phase was Pending in all three failed samples. A subsequent SQLite read found Running. Only the third run reached a complete first drain. Its server RSS grew from 32,828 to 110,844 KiB. Anonymous mappings of size 2,095,104 KiB accounted for 37,992 resident KiB after drain, and the 2,048 KiB mapping group grew from 3,884 to 32,500 KiB. Both samples showed zero anonymous huge pages and 71 server FDs. There is no ten-second quiescent sample from these failures.

On macOS K v0.9.3-3-g3b7fb1f-dirty, make audit test build verify check-start-recovery passed. The uncached native gate covered 35 functions and 51 named clauses. The ten unified models matched native and TLC state counts. Linux node2 passed the release suite. These gates do not certify the failed concurrent publication boundary.

## Coverage with a direct UDP overlay probe

ea3b2f7 has the same production code and lockfile plus the relay probe. The Linux x86_64 coverage run passed the three live and three parity runs. GCC counted 28,882 of 38,320 mapped lines (75.37%), leaving 9,438, so the zero-miss gate exited 1. The prior 00357bd measurement missed 9,531. Comparing identical source digests and line numbers restored all 77 previously lost net_services.k lines and 39 cri_runtime.k lines. Other misses changed too. This recovery does not prove that every earlier miss had the same cause.
