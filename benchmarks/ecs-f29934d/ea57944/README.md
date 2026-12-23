# ServiceAccount regression on Linux amd64

Run ga21-bb5999abd6 selected the eight ServiceAccounts Conformance tests plus the Secret mode and CustomResourceConversionWebhook regressions from Kubernetes v1.37.3. Node2 ran the server and official e2e.test. Node1 ran the worker. Both nodes ran the same K3s binary. The run passed 8/10 selected tests and skipped 3,196. This is a focused functional check.

| Test | State | Seconds |
| --- | --- | ---: |
| should be consumable from pods in volume with mappings and Item Mode set [LinuxOnly] [Conformance] [NodeConformance] | passed | 4.040 |
| should mount an API token into pods [Conformance] | passed | 2.326 |
| should mount projected service account token [Conformance] | failed | 4.035 |
| should run through the lifecycle of a ServiceAccount [Conformance] | passed | 0.041 |
| should update a ServiceAccount [Conformance] | passed | 0.029 |
| should be able to convert a non homogeneous list of CRs [Conformance] | passed | 3.371 |
| should create a serviceAccountToken and ensure a successful TokenReview [Conformance] | passed | 0.020 |
| should guarantee kube-root-ca.crt exist in any namespace [Conformance] | passed | 1.028 |
| should allow opting out of API token automount [Conformance] | passed | 0.030 |
| ServiceAccountIssuerDiscovery should support OIDC discovery of service account issuer [Conformance] | failed | 32.033 |

## SHA-256 digests before compression

| File | Digest |
| --- | --- |
| k3s | 4377ac663fb23e0404010aebe553dac032aee2aef6ed19490f3ecbf6e6ebf858 |
| e2e.test | 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671 |
| ginkgo.json | 9f03d1a706c6cc48629133e7cec7083c186ea3f04bd67d50fd9bbfc2a3e699a7 |
| junit.xml | c36af1d9e184f4b3d65465274992f32ccc831faf458e15f975e0ac19548efb69 |
