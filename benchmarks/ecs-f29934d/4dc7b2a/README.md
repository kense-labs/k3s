# Agent 代理线程退出与 Linux 覆盖率

候选代码 `4dc7b2a6f2b442a2aed5ba68d5431211bb79909d`，Linux x86_64。发布二进制 SHA-256 为 `930488afcbf77b8ca9ea99bfb67af3432588b8f5cf4816d5fb2fe1108b5003ba`。覆盖率使用相同源码独立插桩。

K 运行时允许第一个线程使用编号 0。前一候选将其误判为启动失败，导致 Agent 无法注册。修复后用负值标记未启动线程，停止代理后等待线程退出。双 Agent 测试检查各自的 mTLS 请求、DNS 和关闭端口。

2026-12-23，node2 的 krun 实测套件通过 3 轮，8 组上游清单对等测试通过 3 轮。GCC 行覆盖率为 30,394 / 40,036（75.92%），仍缺 9,642 行，验收失败。此前 753ad3d 为 75.57%，缺 9,768 行。此次日志未出现此前代理路径的负计数。压缩报告解压后的 SHA-256 见 coverage-summary.txt。

本机 K v0.9.3-3-g3b7fb1f-dirty（runtime 2cc3ef25422c）执行 `make audit test build verify` 和 `make verify-start-ownership` 通过。内置求解器检查 29 个函数、40 个冻结性质，包括线程编号和转发条件。单独保留 PodStartOwnership 的 Z3、TLC 和变异结果。此处的模型结果仅覆盖 verification.txt 所列范围。官方全量 Conformance 和同机效率验收另计。
