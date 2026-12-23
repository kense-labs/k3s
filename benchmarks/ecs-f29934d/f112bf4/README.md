# 节点租约与证书投影

2026-12-23，node2 为 Server，node1 为 Agent，均为 Linux x86_64。用同一发行二进制创建临时集群。两节点 Ready 后，Kubernetes v1.37.3 官方 e2e.test 选择正则 `(Projected PodCertificate|ClusterTrustBundle).*\[Conformance\]`。清单中 projected_podcertificate.go 有 6 项，projected_clustertrustbundle.go 有 10 项。Ginkgo 在 120.316 秒内通过 16/16，其他 3190 个规格跳过。这个结果只覆盖这两个功能组。

只读检查 k3s_watch_events 发现 5 个新增签发请求，包含默认 86400 秒和显式 3600 秒。双向 TLS 用例在 server-0 与 agent-0 上各签发一份。两台机器都使用预载测试镜像，未计作在线镜像仓库可靠性验证。

| 工件 | SHA256，报告按解压后的字节计算 |
|---|---|
| K3s | 5480b822155c264bfce69887ef9010f5a383f2df0317718c107189170cc053f3 |
| e2e.test | 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671 |
| ginkgo.json | 40717312d62e14d13bfa00b34e3183d5800264c0715371d7e5a780497743ad8e |
| junit.xml | d4afcf313cc35661310ea2384c14207dda2480739a303a02b3ecb63d30e7efc0 |

## 节点授权

6ac098e 在测试中将节点租约置为过期后，原令牌仍返回 HTTP 200 和挂载的 Secret。f112bf4 在读取数据的事务内重新检查 UID、Ready 与租约。Linux 的 worker_volume.py 和 managed_runtime.py 通过租约过期、节点未就绪、恢复以及错误节点测试。覆盖新读取，不承诺远程擦除已经交付的数据。

K builtin 无缓存证明 cluster_ctx::may_read_pod_source 的 live 后置条件。WorkerScope 增加令牌仍有效、租约失效的环境和卷请求，分别移除检查时 TLC 均发现 PrivateEnvironment 违反。测试使用故障注入，不改变生产节点租约。

## 进程退出

6ac098e 单独进行控制组停止对照，顺序为 control-group、mixed、mixed、control-group，Server 退出码分别为 1、0、0、1。f112bf4 两台机器配置 KillMode=mixed，先通知主进程停止，超时后由 systemd 清理整个控制组。停止时两端 Result 均为 success，MainPID 均为 0，临时目录已清理。独立私有网络测试另行验证正常停止、强制结束托管 krun 后 Server 以 1 退出，以及相同数据目录重新启动和正常停止。
