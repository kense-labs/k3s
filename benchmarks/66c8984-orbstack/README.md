# 2026-12-23 本机 OrbStack 验收报告

**结论：Linux ARM64 双节点单轮通过 462/462。企业 GA 门禁未全部通过，尚不能承诺原地替换任意 Kubernetes 集群。**

候选为纯 K v1.37.10+k3s1，提交 `66c89840e63172e2b7e3928974e8ab0f6b8e20a5`。发布二进制使用 K v0.9.2 和 GCC -O2 构建。所有虚拟机共享一台 Apple Silicon 主机。

| Linux 目标 | 字节 | SHA-256 |
|---|---:|---|
| ARM64 | 9,071,280 | `317c9697d7d7da74f16012053b5f05b4a2922b4e62390f37b49270d4a05d138d` |
| amd64 转译 | 10,252,768 | `61e50fe15d2febb43582e12cf6cdfab2cf00b4fe90e207033a9a75d33958a5d9` |

## 一致性和迁移

[逐项结果和摘要哈希](conformance-arm64.json)记录了 localrv4 整轮结果。固定镜像索引和 ARM64 e2e.test，启用唯一的 Conformance 选择条件。共发现 3,206 条，选中 462 条，含 29 条 Serial。每条仅执行一次，0 失败、0 待定，另外 2,744 条在选取范围外。用时 5,444.125 秒。原始报告在本机 k3s/build/orb40/localrv4/aarch64/，保留 Ginkgo、JUnit、日志和二进制，未将完整集群日志提交到 Git。

```sh
d=build/orb40/localrv4/aarch64
python3 -B tests/check_conformance.py "$d" --binary "$d/k3s" \
  --commit 66c89840e63172e2b7e3928974e8ab0f6b8e20a5 --arch aarch64 --run localrv4
```

前版 11cadd6 在同一主机的 ga42 运行通过 460 条。修复了 Deployment 对象游标与全局事件修订号混用、聚合 API 委托权限缺失。localrv2 暴露出 Agent 固定向 10053 转发而服务器监听 19153 的配置问题。localrv3 在旧候选被替换时中止。localrv4 使用服务端 `--dns-port 19153` 和 Agent `--server-dns-port 19153`，两端通过 UDP 和 TCP 预检。最终成绩只取 localrv4。

[发布版真实 E2E](live.txt)三轮通过，三轮均清空 Pod、容器和沙箱。另有 8 套上游清单各通过 3 轮。[5 份 Ginkgo 原始 JSON](go-assertions/)对应上游 77c47460 的 11 条未修改断言，覆盖 basics、skew、validatecluster、upgrade，使用 K 测试环境，未覆盖完整 37 套 432 条。回滚时校验新的 worker 租约和 CRI 连接。[五阶段升级](upgrade.txt)验证 11cadd6 和 66c8984 之间的升级、回退、再升级、快照恢复、PVC 连续性及 SQLite 完整性。尚未验证导入其他发行版的 etcd 数据、CNI、CSI、准入插件及业务切换回滚。

## 同机性能

最新组为官方套件结束后的 [第 1 轮](arm4-after-1.json)、[第 2 轮](arm4-after-2.json)、[第 3 轮](arm4-after-3.json)，每个指标单独取中位数。各轮用 tests/bench_isolated.sh 隔离网络、进程和运行目录，宿主机仍有长稳负载。历史数据未在相同负载下同步重放，不能据此归因性能变化。

| 环境 | 空闲 RSS MiB | 新连接 QPS | P50 ms | 8 并发 QPS | P99 ms | 32 并发 P99 ms |
|---|---:|---:|---:|---:|---:|---:|
| [前版 11cadd6](../11cadd6-orbstack/arm64.json) 单轮 | 13.31 | 169.0 | 5.38 | 5223.9 | 14.12 | 29.88 |
| ARM64 K | 13.44 | 288.0 | 3.44 | 12821.4 | 4.80 | 16.16 |
| ARM64 Go v1.37.3+k3s1 | 340.70 | 410.3 | 1.08 | 3103.8 | 22.44 | 102.08 |
| [amd64 转译 K](amd4-bench.json) 单轮 | 22.47 | 112.8 | 5.26 | 1834.1 | 22.48 | 54.48 |
| amd64 转译 Go v1.37.4+k3s1 | 441.65 | 78.5 | 5.25 | 693.2 | 50.90 | 240.13 |

ARM64 三轮中仅第 2 轮同时满足 8 并发 12,000 QPS 和 P99 小于 3.5 ms。新连接未达 450 QPS 和 2.2 ms。K 端无票据，无法报告恢复性能，Go 每轮均恢复 200/200。arm4-bench、arm4-post 和 arm4-final 三组各三轮是套件执行期间的对照，部分与 GCC 编译重叠。两份 upstream-linux 文件保留最新单轮，和这里的中位数口径不同。

## 验证与剩余门禁

- macOS 通过 make audit test build verify。krun、knix 的 architecture.py 通过。K 内置求解器禁用缓存复核 4 个冻结契约入口，[5 个 K 模型](native.txt)的 10 组状态数与 [TLC](tlc.txt) 一致。36 套 TLA+ 各跑两组规模，捕获 121 + 38 个变异，逃逸项为零。[32 项 Z3 检查](formal.txt)通过。SecretEncryptionAtRest 的 WrappedOnly 和 ExternalRequired 已检查，尚未加入冻结基线。模型计数相同不能证明实现完全等价。
- 外置密钥通过旧库离线重建、错误密钥拒绝、隔离数据库和快照、轮转与恢复测试。HPA 只统计目标所有者的样本，新增同命名空间无关 Pod 和重复调谐回归。CPU 输入仍来自注解，使用 100m 基准。
- [ARM64 覆盖率原始报告](coverage-arm64-incomplete.json)来自 38670a2 的测试工具和同一生产源码，运行编号 orb-armcov06b。klang 059841a 修正全局数组源码映射。真实场景命中 28,118 行，故障注入新增 81 行，合计 28,199 / 39,228，71.88%。agent_service.k 第 2010 行负计数按未命中处理。11,029 行未命中，门禁失败。历史 100% 报告不可用于本版。
- [长稳采样](soak-partial.jsonl)截取到 5,532 秒和 369 次轮换。完整门禁需 259,200 秒、回收清零、SQLite 完整性、cgroup 清空及持续采样。资源趋势仅能发现异常，不能单独证明无泄漏。
- 转译 amd64 的 Watch、委托鉴权和外置密钥通过。匹配架构的 knix 客体执行返回 errno 8，托管 krun 未通过 CRI 就绪检查，服务拒绝启动。缺少原生 x86_64 实机、跨物理主机长稳、双架构覆盖率与全量一致性证据。原 agent-sandbox 三方基准依赖 krun-arm64 和独立的上游集群，当前没有该拓扑，100 并发低于 8 秒、PSS 和完全回收尚未验收。
