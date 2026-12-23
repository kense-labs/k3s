# ServiceAccount regression on Linux amd64

Run ga22-ca3606b02d selected the eight ServiceAccounts Conformance tests plus the Secret mode and CustomResourceConversionWebhook regressions from Kubernetes v1.37.3. Node2 ran the server and official e2e.test. Node1 ran the worker. Both nodes ran the same K3s binary. The run passed 9/10 selected tests and skipped 3,196. This is a focused functional check.

| Test | State | Seconds |
| --- | --- | ---: |
| should allow opting out of API token automount [Conformance] | passed | 0.042 |
| should be consumable from pods in volume with mappings and Item Mode set [LinuxOnly] [Conformance] [NodeConformance] | passed | 4.033 |
| should run through the lifecycle of a ServiceAccount [Conformance] | passed | 0.041 |
| should guarantee kube-root-ca.crt exist in any namespace [Conformance] | passed | 1.030 |
| should create a serviceAccountToken and ensure a successful TokenReview [Conformance] | passed | 0.024 |
| should be able to convert a non homogeneous list of CRs [Conformance] | passed | 3.236 |
| should mount an API token into pods [Conformance] | passed | 2.386 |
| should update a ServiceAccount [Conformance] | passed | 0.027 |
| ServiceAccountIssuerDiscovery should support OIDC discovery of service account issuer [Conformance] | failed | 32.043 |
| should mount projected service account token [Conformance] | passed | 4.029 |

## SHA-256 digests before compression

| File | Digest |
| --- | --- |
| k3s | 4420cb6359b6d0913812f677fec5734f1a969cbfc726d047276c1e73b6d66a69 |
| e2e.test | 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671 |
| ginkgo.json | 89985d2711d6e096ee37820429a7fe85da917d326e846fd5861a46917c007d5e |
| junit.xml | 271eb4fa44c8a561e4a85061893d36dcc978307615afd5c0211dd9a44235f00f |

## Failure boundary

The projected token mount passed. The OIDC validator read the expected issuer and then failed DNS lookup on 10.43.0.10. The worker could not bind loopback port 10053 while an older test cluster held it. See the failed spec in the raw reports.

In a separate private network on node2, the same binary passed the eight upstream manifest parity suites once, including 12-Pod scale and cleanup. These suites use the upstream YAML fixtures. They do not cover every Ginkgo scenario in the upstream repositories.

The local macOS arm64 build used K 0.9.3-3-g3b7fb1f-dirty. The audit, tests, build, verify and start ownership gates passed. Native verification checked 24 frozen clauses across 17 functions without cache. ProjectionScope explored 128 and 288 distinct states with six caught mutants. PodIdentity explored 288 and 1,971 distinct states with six caught mutants. These bounded models do not establish live OIDC discovery.
