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

## node4 同机效率对照

Linux x86_64，32 vCPU。每轮使用 8 个客户端，预热 30 秒，以 250 QPS 采样 60 秒。奇数轮 Go 先跑，偶数轮 K 先跑。每端完成 15,000 个请求，混合轮含 1,500 次 ConfigMap 创建。两端都需达到 247.5 QPS，总 P99 和写入 P99 均不得超过 3.5 ms。表中延迟单位为 ms，倍率只列入双方满足服务质量的轮次。CPU 效率按每 CPU 秒完成请求数计算，内存效率按单位进程树 PSS 的吞吐计算。

| 场景 | 轮次 | K P99 | Go P99 | K 写 P99 | Go 写 P99 | CPU 倍率 | PSS 倍率 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 只读 | 1 | 0.501 | 2.005 | — | — | 17.15× | 25.63× |
| 只读 | 2 | 0.647 | 13.226 | — | — | — | — |
| 只读 | 3 | 0.628 | 10.605 | — | — | — | — |
| 只读 | 4 | 0.566 | 11.113 | — | — | — | — |
| 只读 | 5 | 0.579 | 13.091 | — | — | — | — |
| 混合 | 1 | 1.009 | 9.559 | 6.508 | 18.254 | — | — |
| 混合 | 2 | 0.752 | 9.273 | 3.140 | 22.488 | — | — |
| 混合 | 3 | 0.901 | 15.459 | 3.647 | 22.032 | — | — |
| 混合 | 4 | 0.883 | 9.445 | 2.051 | 17.393 | — | — |
| 混合 | 5 | 0.837 | 8.390 | 2.394 | 16.039 | — | — |

同等服务质量下两项效率均达到 5 倍的轮次为只读 1/5、混合 0/5。两个场景均未通过五轮门禁。复核命令为 `python3 tests/check_efficiency.py benchmarks/ecs-f29934d/948584a`，预期退出码为 1。

## 独立短测

| 负载 | K QPS | Go QPS | K P50 ms | Go P50 ms | K P99 ms | Go P99 ms |
|---|---:|---:|---:|---:|---:|---:|
| read_fresh_tls_1t | 185.9 | 188.0 | 5.36 | 2.85 | 5.71 | 99.99 |
| read_keepalive_1t | 5223.7 | 797.2 | 0.18 | 1.24 | 0.22 | 1.48 |
| read_concurrent_8t | 4948.7 | 1459.7 | 0.86 | 5.54 | 17.07 | 9.21 |
| read_concurrent_32t | 5132.6 | 744.3 | 3.88 | 32.78 | 28.88 | 126.41 |
