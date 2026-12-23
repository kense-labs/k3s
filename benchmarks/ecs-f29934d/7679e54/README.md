# Managed TLS and Pod measurements on node1

The release binary at 7679e54 passed the node2 Linux x86_64 release suite. On Linux K 0.9.2 and macOS K v0.9.3-3-g3b7fb1f-dirty the production protobuf reader matched 505 ranges and 1,890 field descriptors from the pre-change decoder. Native checks cover the row offset bounds and exactness. The generated data now uses read-only strings. A change in the mapped-line denominator after regeneration is not new test coverage.

The following are server median RSS in KiB from tests/bench_managed_idle.py. Three fresh starts per binary rotate order. Each run uses an isolated network with krun and knix. The middle column holds 128 simultaneous mTLS connections. The last column follows a namespace read on every connection, close and two seconds of quiescence.

| Revision | Idle | Connected | After close | Server FD idle / after |
|---|---:|---:|---:|---:|
| a2746f0 | 34924 | 55748 | 53084 | 91 / 119 |
| 94c56df | 39120 | 45796 | 43108 | 71 / 71 |
| 7679e54 | 38484 | 45188 | 42528 | 71 / 71 |

The median idle saving vs 94c56df is 636 KiB. The managed server is still over 15 MiB. A separate single idle smaps sample per binary in the same order found no anonymous huge pages and identical RSS of 5,872 KiB in anonymous 8 MiB mappings for both 94c56df and 7679e54. Mapping size is not proof of stack ownership. On 7679e54 the Linux worker function prologue probes 0x4a000 bytes before opening SQLite.

Two sequential 100-Pod rounds passed the immediate Running and cleanup checks with zero FD delta. HTTP readiness took 12.132 and 13.688 seconds. Server PSS after deletion reached 107,693 and 125,669 KiB. Neither full memory recovery nor elimination of the previously observed publication race is established. These measurements do not validate the separate agent-sandbox target.

In 19 and 27 cases out of 100, the first guest response preceded the StartContainer audit timestamp by more than 3 ms. The audit event is written after the runtime state is saved. Timing this gap does not establish the API phase of each Pod at its first reply. The existing immediate LIST remains mandatory.

The 00357bd Linux x86_64 coverage run used the same production source. Three E2E runs and all three parity runs passed, then the zero-miss gate failed at 28,786 / 38,317 (75.13%). Compared with ae76f2a, mapped lines decreased by 1,828, including 1,881 fewer in k8s_proto.k as the field rows became packed data. The missed count increased by 120 to 9,531. In unchanged source 49 new misses were in udp_service_roundtrip, 20 in dial_udp_backend, 39 in udp_pod_roundtrip and 8 in overlay_sync_thread. A follow-up probe checks the loopback UDP relay independently of the guest client.
