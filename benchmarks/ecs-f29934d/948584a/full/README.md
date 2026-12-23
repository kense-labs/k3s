# 948584a 双机全量复验未通过

2026-12-23，node1 Server 和 node2 Agent 在 Linux x86_64 执行 Kubernetes v1.37.3 官方套件。Ginkgo 用时 8,376.22 秒。按 tests/conformance-v1.37.3.txt 逐名核对，462 项各执行一次，452 项通过、10 项失败。另有 2,744 项未选中，7 个套件钩子不计入通过数。JUnit 的 10 项失败名称与 Ginkgo 一致。原始门禁 tests/check_conformance.py 返回 FAIL incomplete log，不能发布。

cases.json 从原始 Ginkgo 提取名称、状态和纳秒耗时。separate_pass 是按完整用例名匹配的独立复测目录，均相对于 benchmarks/ecs-f29934d。证书投影与信任包共 9 项在 f112bf4 专项通过，Aggregator 在 753ad3d 预载 etcd 镜像后通过。不能合并不同版本和轮次计算一致性成绩。

原始日志包含内部地址，原件保留在 node1 的 /work/k3s-ga-f29934d/full23-9b1dbd8067/x86_64 以及管理工作区的 rawfull23 目录。report.sums 可在原始执行目录使用 sha256sum -c 校验。campaign.json 记录该轮提交、架构和二进制摘要。
