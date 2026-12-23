# Linux sync trace, node1

The 16-Pod diagnostic used release 7679e54, a private loopback network and a dedicated cgroup with CPUQuota 400% and MemoryMax 8G. The benchmark records CLOCK_MONOTONIC at the POST barrier. The end of the interval is the last unique HTTP reply. The original immediate LIST, CRI identity and complete drain checks passed. An earlier attempt to follow forks with strace interfered with guest execution, so its timings are excluded.

Start the unit with a waiting shell, then attach the observer outside the unit with the numeric cgroup v2 inode as the sole script argument. Run `stdbuf -oL bpftrace -q tests/pod_sync.bt "$id"`, wait for the ready line, then exec `python3 -B tests/bench_pod_burst.py --count 16 --rounds 1` inside the unit. Stop the observer after the unit exits. The archived run had empty bpftrace stderr. The trace contains timestamps, command names, sync calls, durations and return codes only.

Recompute from this directory with `python3 -B ../../../../tests/report_pod_sync.py profilee.out profilee.trace 16 98e5b9efe8e9df8b9557e2566f36f4677892a77ead38a8d96f8b3690908e2af7`.

The union of successful sync calls overlaps 1.873 of 2.150 seconds. Durations may overlap across processes and threads. A call can coexist with useful work. This is neither a causal attribution of all latency to disk nor permission to skip durability barriers. It is a single diagnostic sample, separate from the 100-Pod and sandbox gates.

Trailing blank lines from bpftrace were trimmed. The original stdout SHA-256 was `5ea52aff9dee97cfc188991e978fdd33a40a87af903af88564a8bddfd8998cc2`.
