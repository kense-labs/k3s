# 2026-12-22 本机 OrbStack 候选验收记录

生产代码 11cadd6991b3546d9c9d7d6e79f1afc7c24569fa，klang 0.9.2，GCC -O2，单二进制。两台 ARM64 Conformance 实例的运行中 ELF 均与下列 ARM64 哈希一致。

|平台|SHA-256|
|---|---|
|Linux ARM64|8a67b9a18a92ff679822a647298eada1115b05f0e0d93644feed1491c0d14969|
|Linux amd64 转译|075bcf001b7ddd4c868263218d6f20e91ea1e61ba1326b411cb1415520e1401b|

## API 性能

原始数据见 [ARM64](arm64.json)、[amd64 转译](amd64-translated.json) 和 [前次 ARM64](../df21328-linux-arm64/trial1.json)。每组来自一次 tests/bench_isolated.sh，同组 K 与 Go 在同一实例运行。宿主机另有并行负载，各批次负载不同，无法据此将差异归因于代码。API 隔离基准使用外部 CRI 端点，不验证本地 Pod 执行。

|平台与实现|空闲 RSS MiB|新连接 QPS|P50 ms|8 并发 QPS|P99 ms|32 并发 P99 ms|
|---|---:|---:|---:|---:|---:|---:|
|ARM64 前次 K df21328|13.32|264.6|3.67|11105.1|3.15|16.67|
|ARM64 前次 Go|357.08|166.7|2.61|2358.6|8.11|121.78|
|ARM64 本次 K|13.31|169.0|5.38|5223.9|14.12|29.88|
|ARM64 本次 Go|364.01|174.6|2.90|1684.6|17.48|109.27|
|amd64 转译 K|22.38|149.8|6.10|5168.6|9.37|52.32|
|amd64 转译 Go|453.43|121.3|4.64|1254.2|87.88|110.86|

本次两组均未达到新连接和并发读目标。ARM64 的 K 空闲 RSS 低于 15 MiB。K 未获得可复用会话，ARM64 Go 恢复连接为 221.4 QPS、P50 2.10 ms。

## 验证范围

- [检查摘录](checks.txt) 中 ARM64 的三个完整集成轮次均回收到零 Pod、容器和沙箱。显式 CA 和空数据目录首次入群通过。df21328 升级、回滚、再次升级和快照恢复保持对象身份、PVC 数据及 SQLite 完整性。该测试只覆盖纯 K 版本间迁移。
- macOS 首次单测中 test_application.k 超时，原门禁复跑通过 5/5。make audit、build、verify 及 krun、knix 架构检查通过。[证明摘录](formal.txt) 含 32 条 PASS。[变异摘录](mutations.txt) 记录两组预期反例 121 和 38，36 套 TLA+ 模型均检查两种规模。有限状态验证无法证明全场景下的系统行为。
- [清单适配](parity.txt) 在 7eb0306 使用上游 77c474604bef328a4fd421fd5161c9ab3acedf32 清单，显式配置同机两个节点回环地址后通过 8 组一次。原始 Ginkgo 套件仍需独立验证。
- [混合架构](mixed.txt) 由转译 amd64 控制面关闭本地 Agent，ARM64 Agent 运行 BusyBox、exec 并删除。两台实例共享物理宿主机。转译 amd64 的 mTLS 与外部 KEK 测试通过，但 [knix 探针](amd64-knix.json) 失败，[独立 CRI](amd64-cri.json) 运行时和网络均未就绪，托管模式两次拒绝启动。原生 x86_64 待验。
- [长稳启动样本](soak-start.jsonl) 仅供追溯。72 小时长稳、v1.37.3 官方完整套件、双架构 GCC 零遗漏和 100 沙箱突发均未在本记录中验收。不得据此宣布认证、企业 GA 或通用集群可直接替换。

### 容器内升级回滚复验

[五阶段实测](upgrade.txt) 使用 tests/upgrade_roundtrip.py、K3S_ALPINE_TAR 和托管 krun。每次启动都创建新 Alpine Pod，读取卷中初始文件和上一个阶段写入的标记，再写入本阶段标记。最后一次恢复旧数据库后，Pod 仍能读取再升级阶段写入的标记。各阶段都拒绝删除使用中的 PVC，删除 Pod 后 CRI 清零。该结果依赖原有本地卷目录持续可用，数据库快照本身不备份卷数据。
