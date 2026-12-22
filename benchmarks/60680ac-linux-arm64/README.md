# 外置密钥与 ARM64 复验

2026-12-22，纯 K v1.37.10+k3s1，源码 `60680ac`，Linux ARM64 OrbStack。优化构建 SHA-256 为 `0dc81ad4f658c18adb25b623e80db8201e304f7ec64da72784741e97c8bb2f21`。使用 klang 0.9.2 和锁定的包生成独立程序，GCC -O2 编译。Go 对照为 v1.37.4+k3s1。

## 同机性能

按顺序执行三轮 `bash tests/bench_isolated.sh <候选文件> /usr/local/bin/k3s`。保留[第一轮](trial1.json)、[第二轮](trial2.json)、[第三轮](trial3.json)，公共基准文件使用第一轮。表内本轮数据取各列中位数。前次记录取自 [d6f9a0c](../d6f9a0c-linux-arm64/tls-25b.json)，并非交替配对实验。旧版长稳任务同时运行，跨轮次差异不能归因于密钥改动。

| 指标 | 前次 K | 本轮 K | 本轮 Go |
|---|---:|---:|---:|
| 新连接 QPS / P50 ms | 275.7 / 3.52 | 406.4 / 2.29 | 451.2 / 1.05 |
| 8 并发 QPS / P99 ms | 12677.8 / 3.42 | 17618.8 / 3.34 | 2045.5 / 41.91 |
| 32 并发 QPS / P99 ms | 10166.5 / 14.88 | 16431.4 / 11.08 | 1597.7 / 102.02 |
| 空闲 RSS MiB | 50.14 | 48.43 | 345.92 |

三轮 K 新连接均未达标。8 并发 P99 分别为 4.50、3.34、2.94 ms。32 并发首轮最长 36.38 ms。K 未取得会话票据，Go 每轮恢复 200/200。API 性能测试使用不存在的 CRI socket 和默认密钥模式，未测外置密钥的 Secret 读写开销。

[独立空闲采样](idle.jsonl)使用 tests/idle_memory.py。默认 RSS 50,600 KiB，其中匿名大页 40,960 KiB。仅对探针进程树禁用 THP 后 RSS 13,612 KiB。默认配置超出 15 MiB，未改动主机设置。

## 安全与验证

[操作说明](../../docs/external-secret-keys.zh-CN.md)适用于单机显式启用的外置 KEK。未启用时仍保留同库模式。新测试验证副本缺少 KEK、错误 KEK、密钥损坏和旧库迁移失败时拒绝操作。在线轮转期间真实 API 持续可读。连续恢复检查 SQLite 旁文件，拒绝直接删除待处理数据。测试只迁移临时数据库。

[检查输出节选](checks.txt)包含 Linux ARM64 三轮真实 krun 与 kubectl E2E、macOS ARM64 固定依赖工作树的 make audit test build 和 make verify。五项 K 测试、32 项 Z3 检查、36 个 TLA+ 模型通过。121 加 38 个变异体均产生预期反例，节选中的不变量违反来自变异体。krun 和 knix 架构检查通过。中间构建一次 12 路 Watch 断言失败，独立诊断十次、最终套件及[最终版额外十次](watch.txt)均通过，原因尚未确认。

本轮未复验官方 462 项、双架构覆盖率、跨主机组网、上游 Ginkgo 或 100 沙箱突发。aster 在 SSH 登录前断开。

[16 副本短测](owners.jsonl)使用 tests/cluster_soak.py --seconds 120 --pause 0.05，完成 1,355 轮，最慢 267 ms，清理后剩余为零，SQLite integrity_check 为 ok。另行启动 72 小时单机服务 k3s-local-soak-60680ac。归档时 check_soak.py --resources 仍返回 incomplete，未验证长期资源回收。
