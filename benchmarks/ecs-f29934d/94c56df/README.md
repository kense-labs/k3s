# TLS worker readiness and a failed burst

Linux x86_64 release 94c56df passed the node2 release suite including 128 simultaneous mTLS streams. On node1, FD limits 28/32 prevented overlay startup and 48/56 prevented TLS startup. All four cases reaped the children.

The second 100-Pod round failed the immediate API Running assertion after all 100 guests replied. Repeating with the diagnostic observer from 00357bd and the same binary reproduced this on attempt 5. The first four exit codes and the failed sample are in probe.txt. No retry of the assertion was allowed.

For guest-89 the first HTTP response arrived at 13.362646 s. The krun StartContainer audit event followed at 13.374743 s. The immediate LIST still showed Pending (rv 2) at 13.381976 s. A later independent read at 13.400612 s showed Running (rv 410) with the observed container ID. The database timestamp has millisecond resolution and does not establish COMMIT time.

krun binds hostPort during RunPodSandbox. The guest may serve before krun persists its running state and writes the StartContainer event. K3s then checks container identity and state before publishing via a conditional update. This ordering explains why guest reachability cannot certify published readiness. Do not report either failed burst as a successful startup time or conflate Pod timings with the standalone sandbox benchmark.
