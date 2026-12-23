# 聚合 API 示例的镜像依赖对照

固定 753ad3d、Kubernetes v1.37.3 e2e.test 和两台 ECS。node2 运行 Server，node1 运行 Agent。聚合 API 使用独立集群和端口，两次均预载 sample-apiserver:1.29.2。第二组额外按完整镜像名预载 registry.k8s.io/etcd:3.7.0-0。只选择 Aggregator 的一项 Conformance，用例结果不计入全量 462 项。

| 环境 | 结果 | 秒 | Ginkgo JSON SHA256 | JUnit XML SHA256 |
|---|---|---:|---|---|
| without-etcd | failed | 300.534 | 0be6b3f99c1e6a5093d7b1fc0950d80336fa0fc7b77227a02fe9188735303e45 | 7ecbc18762cb33e37d7bee9f80efe71c75b45b7d34c41d7105754395fac00990 |
| with-etcd | passed | 23.888 | f9bf50cdf7c6ada34d5c36a9ff14acc7e707db5271d8e5a2b9f5fa1001b12f0c | b75d4e848b72f5709b4050adcb9084f3f68c742781510171be2f6fad7e2ca4c6 |

SHA256 按解压后的文件计算。首组中 Pod 已调度到 agent-0，但没有运行容器 ID，节点日志报告 sidecar failed。第二组中 Pod 已运行并通过测试。这说明预载能解决该环境下的启动问题，未证明在线拉取可靠。两个运行时间段有重叠，只比较功能结果。

etcd 的 amd64 manifest 摘要为 sha256:1f445fa5dd06b08f3c0cf9f46e2891e9bc66cbf7e0b9c66627c40658edf4bc98。配置和各层逐项校验摘要与字节数。两端导入的归档 SHA256 为 10249578e56284237bb3092481b5346259af2d417011a41f0195dc60746737dd。
