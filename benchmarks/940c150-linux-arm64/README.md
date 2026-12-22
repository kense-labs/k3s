# 本地 kubelet 启动竞态回归

2026-12-22 在 Linux ARM64 OrbStack 上运行纯 K v1.37.10+k3s1，生产代码为 `940c150`，归属核对脚本为 `8c2b0c4`。两份 JSONL 均保留原始采样与二进制 SHA-256。

旧版 `d6f9a0c` 长稳最后一次正常采样为 1,383 秒、93 轮，随后 16 个 Running Pod 仅对应 15 对 CRI 资源。该次日志无法唯一确定故障原因。独立的 `tests/overlap_start.py` 在旧版复现了 postStart 尚未完成便发布 Running 的竞态。另一次反向交错中，API 显示 Running 时 CRI 资源已归零。修复版独立用例连续通过三次，完整 Linux E2E 中再通过一次。

| 原始记录 | 16 副本替换参数 | 轮数 | 最慢一轮 | 回收后剩余 | SQLite |
|---|---|---:|---:|---:|---|
| [基础检查](churn.jsonl) | `--seconds 120 --pause 0.12` | 800 | 134 ms | 0 | ok |
| [附加 UID 和容器 ID 核对](owners.jsonl) | `--seconds 90 --pause 0.05` | 1,163 | 137 ms | 0 | ok |

两次均使用 `python3 -Bu tests/cluster_soak.py`，同机有其他测试负载。不同暂停间隔下的轮数不能用于推断加速比。单机短测无法证明跨主机稳定性、72 小时无泄漏或官方 Conformance 通过。单独启动的 72 小时任务使用基础检查。

固定发布依赖的 macOS ARM64 工作树通过 `make audit test build verify`，5 项 K 测试、32 项 Z3 检查、36 个 TLA+ 模型通过，154 个变异体均触发预期反例。其中 StartReceipt 覆盖两种规模及四个变异体。Linux ARM64 通过三轮 GA E2E，每轮清理后 Pod、容器、沙箱均为零。
