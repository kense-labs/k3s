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
| **P0-4 100 并发 Pod 突发与容量曲线** | 100 Pod 3 轮全就绪 `5.741 / 6.204 / 5.321 s`（中位 **`5.741 s` < 8.0 s**），单 Pod 增量 **`1.187 MiB/Pod` ≤ 2.0 MiB**；容量递增曲线：`10` Pod **`0.786 s / 1.995 MiB`** -> `50` Pod **`2.623 s / 1.395 MiB`** -> `100` Pod **`6.194 s / 1.207 MiB`**，全阶梯 `fd_delta = {srv: 0, gw: 0}` | `pods-100.jsonl`, `capacity-scaling-10-50-100.jsonl` |
| **3 节点 Raft 仲裁与 10 轮 HA 切主** | `node1 + node2 + node4`：`ecs_quorum.py`（3 节点复制、失败 Join 保持、2/3 可写、1/3 拒绝 `503`/`404`）PASS；**10 轮连续 Leader SIGKILL 强杀切主 10/10 PASS**：选主 `4.22–4.76 s`（最坏 **`4.76 s` ≤ 30 s**），切主后首批 10 次写入 `12.94–14.59 s`，旧主重入 `1.44–1.80 s`，**`0 / 250` 确认写入丢失** | `multinode-drills.txt`, `ha-failover-10rounds.txt` |
| **跨 VM 控制面 + Worker 演练** | `ecs_two_vm.py`（`k3s-node1` -> `k3s-node2`）：跨机 TLS 注册、非 root ConfigMap 只读挂载、远端 `hostPort` 回显、租约超时摘除、同 UID/CID 恢复、0 CRI 残留 PASS | `multinode-drills.txt` |
| **上游 Go K3s -> 纯 K 迁移与全站 DR** | `tests/ecs_migration_drill.py`（真实 Go K3s `node1` -> 纯 K `node4`）：迁移预检 Fail-Closed 拦截 `privileged:true` + `hostNetwork:true` 负载，15/15 兼容对象/CRD/Secret 校验和 100% 一致，RBAC `200/403` 与 PSA `403` 生效、0 明文落盘；**全站清盘压缩快照恢复实测 RTO = `0.217 s`（`217 ms`），RPO = `0` 对象丢失** | `migration-and-dr.txt` |
| **发行包、SBOM、来源证明与跨机审计** | `k3s-v1.37.10-linux-x64.tar.gz`（SHA-256 `0fee28c0...`）+ CycloneDX 1.5 SBOM（`12` 个纯 K 固定组件）+ `provenance.json` + `SHA256SUMS`；独立宿主 `k3s-node1` 校验 `SHA256SUMS`/SBOM/篡改拒绝/跨架构拒绝/`install.sh`/`k3s check-config`/`k3s doctor`/`krun://2.2.0-k Ready` 全绿 | `SHA256SUMS`, `sbom.cdx.json`, `provenance.json`, `release-bundle-and-observability-audit.txt`, `release-pkg-and-capacity.txt` |
| **集群外观测与告警演练** | `tests/ecs_observability_drill.py`：`/healthz`/`/readyz`/`/metrics`/UDP DNS/证书有效期/备份新鲜度/磁盘余量外部巡检 PASS；真实停服与陈旧备份注入 -> 外部 Webhook `firing` 送达 -> 恢复后 `resolved` 解除全闭环 PASS | `release-bundle-and-observability-audit.txt` |
| **在线升降级与快照恢复闭环** | `tests/upgrade_roundtrip.py`（`release90 50c67f79... <-> 07c86d3 e4dc534a...`）：5/5 阶段全绿（升级 -> 降级 -> 再升级 -> 快照恢复、PVC 持久性与回收、SQLite `integrity_check ok`、0 CRI 残留） | `k3s-node2` 实测通过 |
| **Linux x86_64 GCC 行覆盖率** | **`81.83%`**（`32,862 / 40,161`，39 个源文件，含 20 组企业生态契约：VAP+CEL/Webhook 校验/CRD 剪枝与严格字段/Protobuf/Watch Bookmarks/Auth Reviews），3/3 企业 E2E + 8/8 Go 对等 + 3/3 故障注入（熵源 `+9`、SQLite `+76`、Gateway `+4` 行）全绿 | `coverage-linux-x86_64-summary.json`, `coverage-linux-x86_64.json.gz` |
| **形式化验证与架构审计** | `make K=k audit` PASS（`k audit --locked` + 38 模块 DDD 零 I/O + 依赖锁）；`make K=k verify` + `specs/ownership/verify.py` PASS：**51/51** 禁用缓存原生 K 证明（`k v0.9.3`, `cached=0`）、**5/5** 纯 K 模型与 TLC 10/10 状态精确一致、**36** 套 TLA+ 与全部 Z3 SMT + 11 变异体全绿；macOS `make K=k test check-start-recovery` 全绿 | 本地与 CI 复现命令见下 |

---

## 3. 诚实未闭合外部边界（不虚报）

1. **72 小时连续长稳（墙钟约束）**：`k3s-node4` 已部署并启动基于冻结二进制 `07c86d3`（`e4dc534a...`）的 72 小时持久长稳任务 `k3s-soak-07c86d3.service`（运行稳定，16 副本 `1.176 s` 就绪，`worst_s = 0.26 s`，RSS 稳态 `~66 MiB`，FD 稳态 `73`，满 72h 自动触发 `check_soak.py` 终判）；同时 `k3s-node3` 的独立长稳 `k3s-local-soak-f8cd0f6.service` 已无错运行超过 22.5 小时。完整 72 小时验收需等待墙钟自然完成。
2. **原生 Linux `aarch64` 实机验证（硬件约束）**：本轮可用 4 台 ECS 均为 `x86_64`（Intel Xeon + AMD EPYC），原生 Linux `aarch64` 的单轮 462/462 Conformance 与 GCC 行覆盖率需在配备 ARM64 ECS 节点后补齐。
3. **100% GCC 行覆盖率目标**：当前 Linux x86_64 实测覆盖率为 **`81.83%`**（`32,862 / 40,161`，剩余 `7,299` 行未命中，主要集中在极端错误、网络/磁盘冷门分支与离线维护子命令）。
