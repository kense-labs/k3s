# Managed hostPort publication · node1 x86_64

Both sides used krun 87c7843 and the same knix. Server 79 is b616237, server 80 is 72efcc4. Only the latter asks the private gateway to reserve the host port immediately but defer the guest route until the Running transaction commits. The ordinary CRI path and remote Agent path retain their previous behavior. The acknowledgement is trusted only on the private kubelet socket. Replay on subsequent inspections costs an additional RPC per managed hostPort Pod. The Pod IP path used for lifecycle hooks is independent.

## Correctness

Five fresh-server pairs alternated control and candidate. The unchanged immediate LIST and runtime checks passed 4/5 controls and 5/5 candidates. Control 79-2 returned Pending and remains a failed trial. Among the four completed controls, 145 of 400 replies preceded the start audit by more than 3 ms. No such reply was observed in the 500 candidate requests. All completed trials had zero final server and gateway FD delta. This is a finite observation. It does not establish a speedup or guarantee crash recovery under arbitrary faults.

Run `python3 tests/report_runtime_pairs.py --fixed-runtime benchmarks/ecs-f29934d/72efcc4/paired`. Exit 1 is expected because of the failed control. The report was regenerated and checked byte-for-byte. Raw timeline and build digests are in paired/.

## Two successive bursts on one server

Both passed, with the last unique HTTP reply at 13.096 and 14.334 seconds. Server RSS after 10 seconds of quiescence was 56,832 KiB. Guest PSS was 2.46 and 2.47 MiB per Pod. Neither round had overlapping adjacent sandbox-to-launch intervals. These are Pod bursts with an HTTP guest. The separate agent-sandbox goal remains open.

## Scope of verification

K builtin checks the publication predicates. The bounded HostPortPublication model covers two sandbox generations, one lost acknowledgement, delayed delivery and fair reconciliation. Its base exhausted 23 states. The four mutants each exhibited the required counterexamples. The model abstracts away the socket and filesystem. The krun live TCP and UDP test checks the forwarding gate, stale UID, duplicate acknowledgement and teardown directly. The first Linux krun test invocation lacked Zig on PATH. The full rerun with Zig passed.
