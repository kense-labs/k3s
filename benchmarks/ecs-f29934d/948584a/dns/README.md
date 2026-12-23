# DNS regression on Linux amd64

Run dns23-0df1d75c02 selected the eight sig-network DNS Conformance tests from Kubernetes v1.37.3. Node2 ran the server and official e2e.test. Node1 ran the worker. Both nodes ran the same K3s binary. The run passed 8/8 selected tests and skipped 3,198. This is a focused functional check.

| Test | State | Seconds |
| --- | --- | ---: |
| should resolve DNS of partial qualified names for services [LinuxOnly] [Conformance] | passed | 85.287 |
| should provide /etc/hosts entries for the cluster [Conformance] | passed | 2.048 |
| should provide DNS for pods for Hostname [Conformance] | passed | 2.058 |
| should support configurable pod DNS nameservers [Conformance] | passed | 2.390 |
| should provide DNS for the cluster [Conformance] | passed | 2.049 |
| should provide DNS for pods for Subdomain [Conformance] | passed | 2.075 |
| should provide DNS for ExternalName services [Conformance] | passed | 6.080 |
| should provide DNS for services [Conformance] | passed | 7.133 |

## SHA-256 digests before compression

| File | Digest |
| --- | --- |
| k3s | cceeddaf29aef2015ae31bfec9a34057c39365c0768f24bb99ba8ef022980479 |
| e2e.test | 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671 |
| ginkgo.json | e762b2ad830701d684867dd16f25ea651b8177748432648824611cec97ab0cdf |
| junit.xml | 1821d21b2ab92c271234bdb9fcef4fb62c50f468d0066b61e3d6c775fbf3bfa8 |

The missing glibc-dns-testing:2.1.1 image was loaded on both hosts during the first case, after failed sidecar starts. The worker retried without a manual Pod restart. The Linux amd64 manifest digest was sha256:1f8c3c0db029812ce0aae5a4281a27b1a2197a7906d6b9e115c4914691950497. This run measures functionality only.

The 8 passed It names and the 10 in the parent directory are disjoint subsets of tests/conformance-v1.37.3.txt. These two runs cannot be combined into an unfiltered conformance result.
