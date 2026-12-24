# Pure-K K3s Enterprise GA 单二进制验收证据归档（`07c86d3`）

本目录归档了冻结候选版本 `07c86d3dbc756b98360117acb08f4a2eadb64f07`（分支 `perf/tls-resumption-95`）在**同一份 Linux x86_64 冻结二进制**上完成的全部企业 GA 核心门禁实测证据，无拼接、无重试、全链路 SHA-256 一致。

## 1. 冻结构建物与依赖锁

| 项目 | 固定版本 / 摘要 |
| :--- | :--- |
| **代码提交 (`HEAD` of `src/`)** | `07c86d3dbc756b98360117acb08f4a2eadb64f07` |
| **Linux x86_64 冻结二进制 SHA-256** | `e4dc534af8f0fc335b9a25950633d67499f55d73e50929eeccd49fa44801f750`（`10,802,616 B`，`k v0.9.2 -O2`） |
| **Go K3s 对照基线 SHA-256** | `ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107`（`81,477,794 B`） |
| **`k-crypto-tls`** | `9c6e47e36e4dde0d24b6977461d4690da0ced807`（`perf/p256-resumption`） |
| **`krun`** | `4cb6dbe9cf373945f4262160a3f235208eba9272`（`perf/async-create-container`） |
| **`knix`** | `655c31253818f93645e8efe3e9bae20db88e3b03`（`perf/pod-pss-2mb`） |

---

## 2. 单二进制门禁实测总览

| 门禁 | 实测结果（均绑定 `e4dc534a...`） | 证据文件 |
| :--- | :--- | :--- |
| **CNCF Conformance (v1.37.3)** | **单轮 462 / 462 PASS**（`0` Failed / `0` Pending / `2744` Skipped / `5,200.734 s`，零重试零拼接，双机 `k3s-node1` + `k3s-node2`） | `full108/campaign.json`, `full108/junit_01.xml.gz`, `full108/ginkgo.json.gz`, `full108/e2e.log.gz`, `full108/nodes.json`, `full108/inventory.txt.gz` |
| **P0-1 纯 K TLS 1.3 (Intel Xeon)** | Fresh TLS 1T **`467.4 QPS` / P50 `2.12 ms`**（门禁 ≥ 450 QPS 且 ≤ 2.20 ms；Go `163.9 QPS` / P99 `100.1 ms`）；TLS Resumption `200/200` 达 **`751.5 QPS` / P50 `1.10 ms`** | `node1-xeon/bench-isolated.json` |
| **冷启动与空闲内存 (Intel / AMD)** | Intel Xeon：冷启动 **`104.9 ms`**（Go `2,038.7 ms`，**19.4×**），空闲 **`14.00 MiB RSS / 12.09 MiB PSS`**（Go `349.91 MiB PSS`，**28.9×**）；AMD EPYC：冷启动 **`135.7 ms`**（**20.0×**），空闲 **`12.50 MiB RSS / 12.63 MiB PSS`**（**29.4×**） | `node1-xeon/bench-isolated.json`, `node4-efficiency/candidate-isolated.json` |
| **P0-2 高并发读尾延迟 (`--read-tail`)** | Intel Xeon 8C32G：`proc-8` **`22,527.9 QPS` / P99 `0.629 ms` / P99.9 `1.035 ms`**（**13.29× QPS**）；`proc-32` **`27,491.4 QPS` / P99 `2.486 ms`**（**15.32× QPS**）。AMD EPYC 32C64G：`proc-8` **`28,542.0 QPS` / P99 `0.411 ms`**（**19.89× QPS**）；`proc-32` **`52,481.4 QPS` / P99 `0.991 ms`**（**53.23× QPS / 55.27× 低 P99**），全部 `0` 错误 | `node1-xeon/read-tail.json.gz`, `node4-efficiency/read-tail.json.gz` |
| **P0-2 ≥5× CPU/内存效率 (250 QPS)** | Intel Xeon 混合（`--write-every 10`）：**`15.42×` CPU / `27.18×` 内存**（纯 K 读 P99 `0.627 ms`、写 P99 `1.918 ms`）。AMD EPYC 5 轮纯读：**`15.48×–17.50×` CPU / `25.67×–26.53×` 内存**；5 轮混合：**`12.82×–15.34×` CPU / `27.29×–28.35×` 内存**（纯 K P99 `0.872–1.054 ms`，Go P99 `8.46–15.51 ms`） | `node1-xeon/efficiency-mixed-w10.json`, `node4-efficiency/candidate-{read,mixed}-{1..5}.json` |
| **P0-3 外置 Secret KEK** | `tests/external_keys.py`（`k3s-node4`）全绿（独立 KEK 文件 Fail-Closed 校验、密钥轮转、快照恢复） | `k3s-node4` 实测通过 |
| **P0-4 100 并发 Pod 突发 (3 轮)** | 3 轮全就绪耗时 `5.741 / 6.204 / 5.321 s`（中位 **`5.741 s` < 8.0 s**），单 Pod 增量内存 `1.226 / 1.187 / 1.166 MiB/Pod`（中位 **`1.187 MiB/Pod` ≤ 2.0 MiB**），3 轮 `fd_delta = {srv: 0, gw: 0}`，`burst_audit.py` PASS | `pods-100.jsonl` |
| **3 节点 Raft 仲裁与 HA 主备切换** | `k3s-node1 + k3s-node2 + k3s-node4`：`ecs_quorum.py`（3 节点复制、失败 Join 不破坏成员、2/3 可写、1/3 拒绝 `503`/`404`）PASS；`ecs_ha_failover.py` Leader 强杀后 **`4.80 s`** 选主（SLA ≤ 30 s）、**`0/20`** 确认写入丢失、旧主 **`1.57 s`** 重入追平全部 `25/25` 写入 | `multinode-drills.txt` |
| **跨 VM 控制面 + Worker 演练** | `ecs_two_vm.py`（`k3s-node1` -> `k3s-node2`）：跨机 TLS 注册、非 root ConfigMap 只读挂载、远端 `hostPort` 回显、租约超时摘除、同 UID/CID 恢复、0 CRI 残留 PASS | `multinode-drills.txt` |
| **在线升降级与快照恢复闭环** | `tests/upgrade_roundtrip.py`（`release90 50c67f79... <-> 07c86d3 e4dc534a...`）：5/5 阶段全绿（升级 -> 降级 -> 再升级 -> 快照恢复、PVC 持久性与回收、SQLite `integrity_check ok`、0 CRI 残留） | `k3s-node2` 实测通过 |
| **Linux x86_64 GCC 行覆盖率** | **`80.71%`**（`32,414 / 40,161`，39 个源文件），3/3 企业 E2E + 8/8 Go K3s 对等套件 + 3/3 故障注入（熵源 `+9`、SQLite `+76`、Gateway `+5` 行）全绿 | `coverage-linux-x86_64-summary.json`, `coverage-linux-x86_64.json.gz` |
| **形式化验证与架构审计** | `make K=k audit` PASS（`k audit --locked` + 38 模块 DDD 零 I/O + 依赖锁）；`make K=k verify` + `specs/ownership/verify.py` PASS：**51/51** 禁用缓存原生 K 证明（`k v0.9.3`, `cached=0`）、**5/5** 纯 K 模型与 TLC 10/10 状态精确一致、**36** 套 TLA+ 与全部 Z3 SMT + 11 变异体全绿；macOS `make K=k test check-start-recovery` 全绿 | 本地与 CI 复现命令见下 |

---

## 3. 诚实未闭合外部边界（不虚报）

1. **72 小时连续长稳（墙钟约束）**：`k3s-node3` 上已有独立单机 72 小时 soak（`k3s-local-soak-f8cd0f6.service`，截至 `2026-12-24 02:27 UTC` 已无错连续运行 **21.85 小时 / 5,169 轮**，RSS 稳定 `61,028 KiB`，FD 稳定 `93`，`worst_s = 0.795 s`），剩余 ~50 小时墙钟及基于 `07c86d3` 的跨机 72 小时 soak 仍需完整墙钟周期验收。
2. **原生 Linux `aarch64` 实机验证（硬件约束）**：本轮可用 4 台 ECS 均为 `x86_64`（Intel Xeon + AMD EPYC），原生 Linux `aarch64` 的单轮 462/462 Conformance 与 GCC 行覆盖率需在配备 ARM64 ECS 节点后补齐。
3. **100% GCC 行覆盖率目标**：当前 Linux x86_64 实测覆盖率为 **`80.71%`**（剩余 `7,747` 行未命中，主要集中在极端错误、网络/磁盘冷门分支与离线维护子命令）。
