# Linux x86_64 覆盖率失败记录

2026-12-23，node2 私有网络，运行编号 ecs-b9253e9-01。使用 b9253e9 源码与 K 0.9.3 的 059841a 编译器。测试命令为 `python3 -B tests/linux_coverage.py --collect --run ecs-b9253e9-01`。原始 live-coverage.json 的 SHA256 为 7b97bb2e86247756f0c628949b120162074dead55443f5717de102f4a8dbcbf0。使用该版本 coverage_live.validate 复核源文件哈希及覆盖统计，返回 10635。

三轮多节点 E2E 及三轮 Go 对等套件的 8 组场景均通过，包括之前失败的 DaemonSet 清理和禁用加密再启用。覆盖率门禁以非零退出。39,946 个 GCC 映射行中，真实场景命中 29,231 行，故障注入额外命中 80 行，合计 29,311 行，73.38%。未命中 10,635 行，其中 enterprise_router.k 有 2,828 行，k8s_router.k 有 2,533 行。

四次读取 gcov 时，agent_service.k 第 1973 行均报告计数 -5，保留为未命中。此处只有一个异常位置，不能解释其余缺口。该次失败未生成可用于 CI 摘要的双架构验收报告。
