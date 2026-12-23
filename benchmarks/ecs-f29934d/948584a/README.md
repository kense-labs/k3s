# ServiceAccount regression on Linux amd64

Run ga23-0df1d75c02 selected the eight ServiceAccounts Conformance tests plus the Secret mode and CustomResourceConversionWebhook regressions from Kubernetes v1.37.3. Node2 ran the server and official e2e.test. Node1 ran the worker. Both nodes ran the same K3s binary. The run passed 10/10 selected tests and skipped 3,196. This is a focused functional check.

| Test | State | Seconds |
| --- | --- | ---: |
| should mount projected service account token [Conformance] | passed | 4.050 |
| should guarantee kube-root-ca.crt exist in any namespace [Conformance] | passed | 1.025 |
| should be able to convert a non homogeneous list of CRs [Conformance] | passed | 3.263 |
| should run through the lifecycle of a ServiceAccount [Conformance] | passed | 0.046 |
| should be consumable from pods in volume with mappings and Item Mode set [LinuxOnly] [Conformance] [NodeConformance] | passed | 4.038 |
| should create a serviceAccountToken and ensure a successful TokenReview [Conformance] | passed | 0.020 |
| should update a ServiceAccount [Conformance] | passed | 0.019 |
| ServiceAccountIssuerDiscovery should support OIDC discovery of service account issuer [Conformance] | passed | 32.030 |
| should allow opting out of API token automount [Conformance] | passed | 0.025 |
| should mount an API token into pods [Conformance] | passed | 2.317 |

## SHA-256 digests before compression

| File | Digest |
| --- | --- |
| k3s | cceeddaf29aef2015ae31bfec9a34057c39365c0768f24bb99ba8ef022980479 |
| e2e.test | 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671 |
| ginkgo.json | 99485eda4c5db4da20a42240c6ff1828b34e5bc93229432535933ba45cca6a7f |
| junit.xml | 5aeb2c0998a4dd139f7dcf0a815686caf3edff1b88f07f3781fe05d520347b66 |

## Isolated DNS regression

Node1 already had an independent agent bound to TCP and UDP 10053. In the previous run b7db51d, the new agent registered but failed to supply a DNS proxy to its runtime. In this run the two loopback endpoints were 10053 and 41347. The OIDC validator completed in 32.030 seconds.

A second experiment used tests/agent_dns.py on Linux node2 in an isolated network, with two real managed agents and a server on 127.0.0.2. The previous binary failed the second gateway proxy assertion. The new binary resolved kubernetes.default.svc.cluster.local to 10.43.0.1 over both TCP and UDP on both agents. The preflight now identifies the managed gateway of the specified agent before checking DNS.

Native K verification on macOS arm64 used compiler v0.9.3-3-g3b7fb1f-dirty with 18 production functions and 25 uncached frozen clauses. The new dns_proxy_ready contract checks equality and port bounds. The live test checks socket ownership and forwarding.
