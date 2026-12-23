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

## 单机 Pod 突发诊断（失败）

node1，独立 systemd cgroup，PrivateNetwork 和 PrivateTmp，CPUQuota 400%，MemoryMax 8G，Nice 10。同机还有另一隔离的一致性任务，仅用于定位。运行 `tests/bench_pod_burst.py --count 100 --rounds 2`，同一服务、预载本地测试镜像。100 个客户端同时经独立 mTLS 连接创建 Pod，以各自 hostPort 收到唯一预期响应为准。[逐 Pod 原始数据](pod-burst.jsonl)记录请求、UID、进程、PSS 和 FD。未含上游 Sandbox 控制器和 WarmPool，无 runc 配对。

| 轮次 | 全部接收 s | 全部响应 s | 工作负载 PSS MiB/Pod | 删除至清空 s | 控制面 FD |
|---|---:|---:|---:|---:|---:|
| 1 | 0.399 | 17.374 | 2.459 | 6.594 | 92 → 120 |
| 2 | 0.295 | 18.169 | 2.465 | 6.644 | 120 → 120 |

两轮均核对 Running、UID/CID、CRI 沙箱归属、删除后 CRI 和客体进程归零，网关 FD 保持 21。首轮控制面增加 14 个线程，以及 state.db 和 WAL 各 14 个 FD，与 TLS 池从 2 增至 16 个线程一致。第二轮未继续增加 FD，但控制面回收后 PSS 从 120006 KiB 增至 138198 KiB。进程停止后无残留，运行期间 FD 未恢复冷启动水平，脚本退出 1。两轮无法排除长时泄漏。

## 第二组回归 · ga9-becb320135

在 node2 Server 与 node1 Agent 新建的独立集群上，官方 v1.37.3 用例选中 2 项，通过 1 项，失败 1 项，跳过 3204 项。[Ginkgo JSON](conversion-ginkgo.json.gz) 和 [JUnit XML](conversion-junit.xml.gz) 的原始摘要已核对。

* Secrets 映射及条目权限通过，耗时 4.032 秒。
* CustomResourceConversionWebhook 非同构列表转换在准备阶段超时 300.290 秒。远端 agnhost 的 config.go:31 报告无法读取 /var/run/secrets/kubernetes.io/serviceaccount/token，Agent 投影目录为空。节点授权规则拒绝普通 serviceaccounts/token 请求，project_remote_sa 收到拒绝后允许无令牌启动。需要独立验证绑定 Pod 的最小授权、禁用自动挂载、令牌失效和文件回收。保留节点通用签发禁令。

## node4 同机效率复测

Linux x86_64，32 CPU，8 个客户端，250 QPS，30 秒预热，60 秒采样。每组交替启动顺序，双方各完成 15000 个请求。混合负载每十个请求创建一次 ConfigMap。表中给出五轮的最小和最大 P99，单位为毫秒。

| 场景 | K | Go | 双方满足延迟和吞吐门槛且 CPU 与 PSS 效率均达到 5 倍 |
|---|---:|---:|---:|
| 纯读 | 0.56–0.65 | 2.12–13.94 | 2/5 |
| 混合 | 0.89–1.01 | 8.65–16.43 | 0/5 |
| 混合中的写入 | 2.14–8.91 | 21.14–30.73 | 计入混合门槛 |

纯读第 3、5 轮每 CPU 秒的请求数分别为 Go 的 17.13 和 17.32 倍，每 MiB PSS 的 QPS 分别为 25.28 和 25.75 倍。混合第 3 轮 K 写入 P99 超标。全组判定失败。仓库根目录运行 `python3 tests/check_efficiency.py benchmarks/ecs-f29934d/0c6c47c` 可复核，预期退出 1。

| 原始隔离测试 | K | Go |
|---|---:|---:|
| 空闲 RSS，MiB | 12.25 | 363.28 |
| 新建 TLS，QPS / P50 ms | 186.9 / 5.33 | 180.0 / 2.82 |
| 会话恢复 | 未获票据 | 200/200 |
| 8 线程，QPS / P99 ms | 4878 / 14.23 | 1432.1 / 10.08 |
| 32 线程，QPS / P99 ms | 5153.4 / 34.35 | 689.7 / 135.49 |

另测 10 秒稳态读取。K 的 8 线程为 5022 QPS、P99 6.485 ms，8 进程为 30734 QPS、P99 0.425 ms。32 进程为 44192 QPS、P99 1.073 ms、最大 6.319 ms。客户端执行方式对结果有明显影响。此诊断保留独立的每秒直方图，不计入原始门禁。
