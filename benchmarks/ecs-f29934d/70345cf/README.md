# K3s with krun fd0dc97

Linux x86_64 K3s at 70345cf pins the published krun package through k.kcl and k.lock. Runtime digests match node2's embedded build inputs and the isolated node1 tests. The previous build 6dd0860 uses fd44045. K3s production source and knix are identical in this pair.

## Two rounds on the same managed server

| Round | Last HTTP reply (s) | Create after sandbox, summed (s) | Launch after create, summed (s) | Workload PSS / Pod (MiB) | Server PSS after deletion (KiB) |
|---|---:|---:|---:|---:|---:|
| 1 | 12.119 | 4.088 | 4.425 | 2.460 | 106661 |
| 2 | 12.784 | 4.082 | 4.921 | 2.470 | 126057 |

Both immediate LISTs reported all 100 Pods Running. The server and gateway returned to their original FD counts in both rounds. Server PSS grew from 30,475 KiB before the first round. The retained memory requires investigation. The last two audit intervals of adjacent Pods did not overlap. HTTP replies preceded the runtime StartContainer audit event by over 3 ms for 24 and 30 guests. This test does not establish publication order for every Pod.

Recompute with tests/report_pod_burst.py using pods-100.jsonl and the SHA-256 of the Linux executable, 981c7811babe10f7bb6c6e4294d0be5570fbbc5ccd683168a81b329a796f016f. Do not compare this Pod-only test with the upstream agent-sandbox controller benchmark.
