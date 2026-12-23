# 官方 LimitRange 和 OpenAPI 专项

2026-12-23，node2 为 Server，node1 为 Agent，均为 Linux x86_64。两台机器均 Ready 后运行 Kubernetes v1.37.3 e2e.test。Ginkgo 用时 36.649 秒，LimitRange 2/2、CustomResourcePublishOpenAPI 9/9 通过。过滤掉 3195 项，未计作全量验收。

选择表达式为 `(LimitRange|CustomResourcePublishOpenAPI).*\[Conformance\]`。以下 SHA256 按解压后的原始文件计算。

| 文件 | SHA256 |
|---|---|
| k3s | e44fe7fb331c7b2aeda8f99ff8f04ca6e4af3a85aa2eac8522cff121b0b5bdc4 |
| e2e.test | 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671 |
| ginkgo.json | 5264e574f6d62a0968c301b88aba72f8b8ad588752bf1363fd5e99787f926c5f |
| junit.xml | daed0e9676e51d083d7ee252c13fd49121f5711df3a0bb1e8f82a8ffef820ab2 |

## LimitRange 拒绝路径

旧版在配置损坏时仍然接受 Pod 创建。当前版要求读取到完整游标，使用同一校验函数检查新建、合并后的更新和准入时的存量配置。默认值合并超出 65,535 字节时返回 422。并发命名空间终止与重复名称分别保留 404 和 409。Linux 真实 SQLite 注入覆盖两个参数绑定、首行和游标结束错误，并核对失败后未写入。其他专项包含三服务节点 Raft、跨节点转发、S3、双 TLS 监听器和 128 个并发请求。linux-checks.txt 为定向摘录。suite41.log 对应发行二进制，sql41.log 对应同一生产源码加数据库故障注入链接选项的测试二进制。

本机使用 K v0.9.3-3-g3b7fb1f-dirty，执行 make audit test build verify 和 make verify-start-ownership 均通过。verification.txt 汇集 26 个原生证明范围内的 37 项冻结条件，均未命中缓存。新增 cluster_ctx::admitted_extra_fits 直接来自生产代码。单独执行 `k verify verify_workload.k --solver builtin --stats --only cluster_ctx::admitted_extra_fits --no-cache --check-freeze specs/admitted_extra.lock`，1 项义务通过，见证可满足，变异被检出。该条件仅证明可接受长度范围，数据库读写和 HTTP 状态由实测检查。10 项原生模型与 TLC 的状态数一致，不据此扩大声明到全部 Kubernetes 行为。

## Linux x86_64 GCC 覆盖率回归

node2 三轮真实集群 E2E 和三轮八套 Go 对等测试均通过。GCC 映射 39,982 行，正常路径命中 30,127 行，故障注入新增 87 行，合计 30,214 行，覆盖率 75.57%。相对 90ce2be 的 9,835 行，未命中降至 9,768 行。agent_service.k 第 1886 行计数为 -3，按未命中处理。门禁失败，不能用此报告更新通过状态。coverage-summary.txt 记录执行摘要和未压缩原始 JSON 对应的 SHA-256，live-coverage.json.gz 保留完整报告。
