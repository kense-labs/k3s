# 远端卷授权回归

2026-12-23，node2 Server，node1 Agent，Linux x86_64。生产代码对应 0c6c47c440392614c7b1fb3d281e04ca93aaa64a。K v0.9.2 使用锁定依赖离线构建，GCC 13.3.0，-O2。两台机器均校验 K3s SHA-256 为 8eba825c8052609092e266dcf7e767be0cfaedf5aa3e86c8f434bb9c8d833dcb。

旧候选 f8cd0f6 的双机全量测试 ga7-48ebd9bcb3 出现失败。节点凭据直接 GET 实际引用的 ConfigMap 返回 403。保留直接读取限制，改为 TLS 节点专用查询。在同一读事务核对节点身份及 UID、Pod UID 和版本、命名空间状态、Pod 阶段、删除状态、实际挂载和存储的来源及键。仅已授权且资源确实缺失时返回 404。可选卷在拒绝、网络错误或解密失败时也不能当作正常缺失。

## 上游官方用例专项复验

各次运行都使用 v1.37.3 的 amd64 e2e.test，SHA-256 为 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671。专项运行 ga9-26d1d5564b 和 ga9-0341efa211 使用独立数据目录和端口，预载官方测试镜像。在原有全量测试运行期间进行。仅用于行为复验，不计入性能对比。

| 官方用例 | f8cd0f6 全量中的结果 | 0c6c47c 专项结果 | 尝试次数 |
|---|---|---|---:|
| ConfigMap should be consumable from pods in volume with mappings as non-root | 超时 302.031 s | 通过 4.037 s | 1 |
| Subpath Atomic writer volumes should support subpaths with configmap pod with mountPath of existing file | 超时 302.029 s | 通过 24.048 s | 1 |
| AdmissionWebhook should be able to deny custom resource creation, update and deletion | 准备阶段超时 300.257 s | 通过 3.347 s | 1 |

[Ginkgo JSON](ginkgo.json.gz) 与 [JUnit XML](junit.xml.gz) 为原始报告的无损压缩，解压后校验 [SHA-256](raw.sha256)。首轮专项选中 2 项，跳过 3,204 项。另一独立集群仅复验 Webhook 用例，跳过 3,205 项，见 [JSON](webhook.json.gz) 和 [XML](webhook.xml.gz)。该候选没有完整 462 项通过的证据。

## 补充门禁

[实测及证明摘要](checks.txt)包含双机非 root 只读挂载、真实回显、租约过期及相同 UID/CID 恢复。Linux 独立 cgroup 复验包括 ConfigMap 更新、可选对象延迟创建、Secret 键过滤、外部节点和过期请求拒绝、删除后拒绝、零 CRI 对象及进程退出。历史异常退出曾遗留两组共 6 个进程，已定向回收。ECS 测试可用 `python3 -B tests/ecs_isolated.py python3 -Bu tests/worker_volume.py` 执行。检查发生在 systemd 回收之前，发现幸存进程会失败。

隔离副本通过 `make audit test build verify` 和独立 `make verify-start-ownership`。K v0.9.3-3-g3b7fb1f-dirty 与 Linux K v0.9.2 均使用 builtin、关闭缓存，9 个生产函数、10 个后置条件。新增 may_project_volume 证明授权布尔条件。解析和身份绑定通过真实请求验证。WorkerScope 在 2 和 3 个节点边界检查，新增 7 个变异体全部捕获。生产代码与模型在验收副本逐文件比对。尚未在本候选完成 72 小时长稳、全量一致性或五轮资源验收。
