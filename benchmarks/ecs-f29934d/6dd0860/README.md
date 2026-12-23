# Delaying the eight coroutine frames

The Linux x86_64 worker prologue in 7679e54 probes 0x4a000 bytes before the SQLite connection opens. In 6dd0860 the idle function reserves 0x1000 + 0x898 bytes. The larger frame is in serve_tls_lanes, entered only after receiving the first descriptor. Active workers own their certificate buffers through join. The startup ACK and worker count are unchanged.

Node1 managed server median RSS (KiB) from three rotating runs per build, 128 simultaneous mTLS clients. The separate smaps samples follow the same revision order.

| Revision | Idle | Connected | Drained | Idle RSS in 8 MiB anonymous mappings |
|---|---:|---:|---:|---:|
| 94c56df | 39100 | 45844 | 43180 | 5872 |
| 7679e54 | 38436 | 45148 | 42564 | 5872 |
| 6dd0860 | 34244 | 45676 | 43004 | 1556 |

Idle RSS fell by 4,192 KiB vs 7679e54 but connected and drained medians increased by 528 and 440 KiB. Median server FD counts were 71, 199 and 71 throughout the comparison. Node2 passed the release suite, including the authenticated stream tests.

The first 100-Pod round on node1 failed after 13.143 s. guest-97 was Pending in the immediate LIST and Running in the later database observation. The original assertion stopped the trial before the second round. Do not promote this candidate based on the memory change.
