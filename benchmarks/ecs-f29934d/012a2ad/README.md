# Linux x86_64 GCC 覆盖率回归

2026-12-23，node2，K 0.9.3 编译器提交 059841a，运行 `python3 -B tests/linux_coverage.py --collect --run ecs-012a2ad-01`。此前 aa6582b 在模拟节点租约过期时中断。012a2ad 在每次故障后一起恢复原租约和 Ready，不延长租约。三轮多节点真实 E2E 和三轮上游对等测试的八组场景全部通过。摘要、源代码提交和未压缩报告的 SHA256 见 summary.txt。

该提交的 coverage_live.validate 校验了源码哈希、映射和计数。39,939 行中，真实 E2E 命中 29,658 行，故障注入额外命中 84 行，合计 29,742 行，覆盖率 74.47%。漏测 10,197 行，其中 k8s_router.k 有 2,533 行，enterprise_router.k 有 2,508 行。四次采集都在 agent_service.k 第 1886 行发现负计数 -3，按漏测处理。相较 b9253e9，漏测减少 438 行，分母减少 7 行。两版源码和映射不同。

门禁失败，未写入通过版 CI 报告。本轮尚未包含后续 OpenAPI 与 LimitRange 回归用例。
