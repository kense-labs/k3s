# 双机证书投影回归

2026-12-23 在 Linux x86_64 的 node2 Server 和 node1 Agent 上启动独立集群，两端使用相同的 6ac098e 发行构建及预载测试镜像。两节点就绪后，Kubernetes v1.37.3 官方 e2e.test 执行 948584a 全量运行中已观察到失败的三个用例。Ginkgo 报告为 3 通过、0 失败，用时 18.266 秒。其余用例未在此轮执行。

| 用例 | 结果 |
|---|---|
| 未指定 MaxExpirationSeconds 时默认签发 24 小时证书 | 通过 |
| 按 signerName 和标签选择并合并多个 ClusterTrustBundle | 通过 |
| 服务端与客户端 Pod 建立双向 TLS 连接 | 通过 |

现场只读查询 k3s_watch_events，默认时长请求位于 agent-0，双向 TLS 的两份请求分别位于 server-0 与 agent-0，三份请求的 maxExpirationSeconds 均为 86400。测试结束后停止两个单元并清理私有数据目录。默认 systemd 停止整个进程组时 Server 返回 1，需单独验证优雅退出。

| 文件 | SHA256，报告按解压后字节计算 |
|---|---|
| K3s | 9f6d3011b8621c41b42e58840c41037d289a02c4647342198228c4d32099b452 |
| e2e.test | 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671 |
| ginkgo.json | fc354d0368a99d784d13be825479bd3a0b73f2998bc4f5d57170fd2efcbf24ad |
| junit.xml | 36fffe60eaa1d655c3b6b1316d47b264a58b0ee86af4c29c3ddbeff13f442a92 |

Linux 和 macOS 的 worker_volume.py 另行验证节点无权列举全集、挂载范围、更新和删除。K 原生验证覆盖 23 个生产函数的 34 条契约，其中 valid_trust_projection 检查命名方式与签发者选择互斥。选择器解析、证书内容、文件更新和网络交互由实际测试覆盖。该版本仍有租约过期后的挂载数据授权缺口，后续修复需要重新验收。

## 关联安全回归

b9253e9 的 Linux 专项套件通过。cli_contracts.py 在明确关闭加密后将大 Secret 所在页刷入主文件，重新启用后分别检查主文件和 WAL。固定读快照使清理无法完成时，命令必须报错，释放后重试并通过 API 读回相同内容。此检查针对独立 SQLite 实例当前文件，无法消除旧备份、底层介质或其他节点的副本。

K builtin 无缓存验证 secret_wal_cleared 的一条后置条件。77b7896 新增的 SecretWalCleanup 模型检查 2、3 个读者，分别得到 35、45 个不同状态。两轮无死锁且队列清空，提前确认、忽略读者、主文件残留、未截断、未提交和停滞六个变异全部检出。活性依赖中断最终停止、释放读者和持续重试的公平性。模型假设 SQLite 遵守检查点语义。
