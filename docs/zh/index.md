# 纯 K 版 K3s 文档总览

欢迎来到 **纯 K 版 K3s v1.37.10** 官方文档中心——100% 纯 K 单二进制 Kubernetes 发行版（`k3s + krun + knix + k-crypto-tls`），已完成冻结候选 `07c86d3`（Linux `x86_64` 单二进制 SHA-256 `e4dc534af8f0fc335b9a25950633d67499f55d73e50929eeccd49fa44801f750`）的企业 GA 实测闭环。

## 快速导航

- **[项目概览](../../README.zh-CN.md)** — 核心特性、单二进制实测指标与快速上手命令。
- **[四层 DDD 架构设计](../../ARCHITECTURE.zh-CN.md)** — 38 模块单向依赖（`src/domain/` 零 I/O）、SQLite WAL、纯 K TLS 1.3、3 节点 Raft HA 与嵌入式 `krun://2.2.0-k`。
- **[07c86d3 单二进制企业 GA 验收总账](../../benchmarks/ecs-f29934d/07c86d3/README.md)** — 单轮 **462/462** CNCF 兼容性、Xeon/EPYC 12.8×–28.3× 效率、10 轮 HA 切主 `0/250` 丢失、`217 ms` 全站 DR、81.83% GCC 覆盖率与 CycloneDX 1.5 SBOM。

## 运维、安全与平滑迁移

- **[企业 GA 运维、灾备与 K8s 平滑迁移手册](../enterprise-ga-runbook.zh-CN.md)** — 发行包验签、证书/密钥轮转、压缩热快照、3 节点 Raft 故障演练与从上游 K8s 迁移切流。
- **[外置 Secret 加密密钥指南](../external-secret-keys.zh-CN.md)** — 独立 KEK 文件（`--secrets-encryption-key-file`）隔离、Fail-Closed 拒绝与在线轮转。
- **[CRI 运行时安全审计](../../CRI-AUDIT.zh-CN.md)** — 零硬件虚拟化（`krun + knix`）沙箱边界说明。

## 验收规范与工程文档

- **[462/462 一致性证据规范](../conformance-evidence.zh-CN.md)** — 单轮零重试、JUnit/Ginkgo 校验与禁止拼接规则。
- **[Go K3s 企业级对等套件](../go-parity.zh-CN.md)** — 8 大上游对等测试套件与覆盖说明。
- **[四机企业 GA 验收计划](../ecs-ga-plan.zh-CN.md)** — 硬件拓扑、性能门禁、灾备演练与 72 小时长稳标准。
- **[Linux 端到端实测指南](../linux-e2e.zh-CN.md)** 与 **[Linux Worker 内存与 PSS 分析](../linux-worker-memory.zh-CN.md)**。
- **[文档站生成器说明](../site/README.md)** — 了解 KUI 风格静态文档站的本地构建与断链检查。
