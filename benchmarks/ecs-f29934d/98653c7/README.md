# Remote worker credential regression, 2026-12-23

The v1.37.3 e2e.test process ran on ECS node2 against an isolated server on node2 and a worker on node1, both Linux amd64. Run ga20-72f9450b93 selected two Conformance specs. Both passed and 3,204 specs were skipped. This run cannot establish full conformance, resource efficiency or GA readiness.

| Spec | 0c6c47c (s) | 98653c7 (s) |
| --- | ---: | ---: |
| Secrets volume mappings and Item Mode | 4.032 pass | 4.039 pass |
| CustomResourceConversionWebhook non homogeneous list of CRs | 300.29 timeout | 3.379 pass |

Times are single observations, including fixture setup. The worker now requests a Pod-bound identity. The prior timeout is a failure, so no speedup ratio is inferred. The raw reports include skipped tests and hooks. Count passed It nodes with the Conformance tag.

SHA-256 digests refer to uncompressed files.

| File | Digest |
| --- | --- |
| k3s | ed44360f90658dc55740a918cb9cc68aaa27956cc2c7f6121fa5f9c7b4c5a171 |
| e2e.test | 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671 |
| ginkgo.json | 2ec15b5ab4693b077dc25fac1ab62270531033d0b2e6d378e7d95db7a4d2f05c |
| junit.xml | 179bc8105329a54384a2534992ab006317126e469ed10d040c923aba4a1f2369 |
