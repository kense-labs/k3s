# Secret 轮转与命名空间并发写入回归

2026-12-22，Linux ARM64 OrbStack，纯 K v1.37.10+k3s1，源码 `825384a`。最终优化构建 SHA-256 为 `7f8a4d12ed75d7ae2a5cd285da99017eab3cd5dc85c664b145f144cab1fb4d1d`。

| 场景 | 修复前 | 最终结果 |
|---|---|---|
| 8,100 字节序列化 Secret | 写入成功，轮转因密文截断报 MAC 长度错误 | rotate-keys、分阶段轮转、disable/enable 后逐字节一致，逻辑版本和时间戳不变 |
| SQLite 第二行读取或更新故障 | 缺少逐行读故障验证 | 行号扫描、逐行读和更新三个注入点均回滚 |
| 命名空间终止与 LimitRange 创建竞争 | 旧请求返回 201 | 返回 404，版本与事务快照保持一致 |
| StorageClass 投影写入失败 | 路由忽略错误 | 返回 500，无文档、事件或版本残留，同名重试成功 |

[关键检查输出](checks.txt)包含优化版真实服务测试和单独链接的测试专用 SQLite、熵源故障注入结果。最终版完整 GA E2E 三轮通过。中间构建曾各出现一次资源版本递增断言失败和 kubectl WebSocket 流关闭异常，原因未确定。最终版额外五次独立运行 observation_cases 均通过，仍需长期观察。

[16 副本原始采样](owners.jsonl)来自 `tests/cluster_soak.py --seconds 120 --pause 0.05`。共 1,538 轮，最慢 138 ms，清理剩余为零，SQLite 完整性为 ok。72 小时单机任务另行运行，不计入本次短测。

固定发布依赖的 macOS ARM64 工作树通过 make audit test build 和 make verify。5 项 K 测试、32 项 Z3 检查、36 个 TLA+ 模型通过，120 个运行时变异体和 36 个控制面变异体均产生反例。NamespaceCleanup 和 SecretRotation 各新增一个变异体。模型只抽象了命名空间阶段和固定载荷长度，未证明密码算法或密钥托管安全性。

主密钥仍与 Secret 同库。本轮未完成外置 KEK、双架构覆盖率、跨主机长稳或最新 CNCF Conformance 复验。
