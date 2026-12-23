# K3s 控制面与运行时架构

> [Linux x86_64 双节点实测](benchmarks/ecs-f29934d/28dad62/full71/README.md)（28dad62）通过 461/462。Guestbook 在 [ddb7e6b 定向复测](benchmarks/ecs-f29934d/ddb7e6b/README.md)中连续通过 5 次。新版本仍需全量复验，[同等服务质量下的 5 倍资源效率](benchmarks/ecs-f29934d/28dad62/efficiency.md)尚未证实。

> [OrbStack 66c8984 验收报告](benchmarks/66c8984-orbstack/README.md)（2026-12-23）｜双节点 Linux ARM64 单轮通过 Kubernetes v1.37.3 Conformance 462/462，无重试。三轮中位数为空闲 RSS 13.44 MiB、新连接 288.0 QPS、8 并发 12,821.4 QPS 和 P99 4.80 ms。GCC 映射行覆盖率 71.88%。企业 GA 尚未通过。

[English](ARCHITECTURE.md) | **简体中文** · [README](README.zh-CN.md)

> [候选版 5d6d2f8](benchmarks/5d6d2f8-linux-arm64/README.md) 的 TLS 工作线程从 2 个按需增长至 16 个。Linux ARM64 默认空闲 RSS 为 50.42 MiB，单独设置 `GLIBC_TUNABLES=glibc.malloc.hugetlb=0` 后为 13.92 MiB。三轮 GA 和 32 项 Z3 检查通过，Conformance 尚待复验。

> [f3eff61 的 Linux ARM64 验证](benchmarks/f3eff61-linux-arm64/README.md)覆盖双 TLS 监听、五组企业场景及三轮 krun GA 测试。TLS 工作线程等待通道投递。空闲 RSS 仍超过 94 MiB。多节点测试在同一主机上运行。

![K3s · 控制面与执行路径](docs/k3s-architecture.zh-CN.png)

[查看矢量图](docs/k3s-architecture.zh-CN.svg) · [English Diagram](docs/k3s-architecture.svg)

K3s（`v1.37.10`）采用 **100% 纯 K 语言**实现——零 Go shim、零手写 C 生产源码、零 OpenSSL 依赖——严格遵循 **KBoot 4 层领域驱动设计（DDD）**。单二进制内置 Kubernetes API Server、全套控制器、调度器、Kubelet、多节点 Overlay 与 DNS/Ingress 数据面、SQLite WAL + Raft HA 存储、纯 K 原生 RFC 8446 TLS 1.3 + 双向 mTLS（`kense-labs/k-crypto-tls`），以及内嵌 `krun`（CRI v1）+ `knix`（零 HV Linux ELF）运行时。

---

## 1. 严格 4 层 DDD 依赖拓扑

`src/` 下全部 33 个核心 `.k` 模块遵守单向依赖规则，每次构建与 CI 均通过 `k audit --locked` 自动校验。

```mermaid
flowchart TD
    IF["Interfaces 接口层（src/interfaces/ — 7 个模块）<br/>cli.k (kcli)、k8s_router.k、enterprise_router.k、api_write.k、<br/>auth_middleware.k、k8s_format.k、k8s_proto.k"]
    APP["Application 应用层（src/application/ — 10 个模块）<br/>apiserver_service.k、enterprise_service.k、generic_store.k、<br/>controller_service.k、scheduler_service.k、kubelet_service.k、<br/>agent_service.k、configmap_projection.k、endpoint_view.k、service_routes.k"]
    INF["Infrastructure 基础设施层（src/infrastructure/ — 11 个模块）<br/>schema.k (SQLite WAL)、raft_cluster.k (Raft HA)、secret_cipher.k、<br/>cri_runtime.k、runtime_host.k、pod_wire.k、tls_pki.k、<br/>net_services.k (HTTP/1.1、DNS、L7 Ingress)、node_relay.k、snapshot_io.k、yaml_parser.k"]
    DOM["Domain 领域层（src/domain/ — 5 个模块，零 I/O）<br/>cluster_ctx.k、workload_ctx.k、config_ctx.k、runtime_ctx.k、enterprise_ctx.k"]
    CRYPTO["纯 K 密码学底座（kense-labs/k-crypto-tls）<br/>RFC 8446 TLS 1.3 + mTLS、X25519、ECDSA P-256、ChaCha20-Poly1305、SHA-256、X.509v3"]

    IF --> APP
    IF --> DOM
    IF --> INF
    APP --> DOM
    APP --> INF
    INF --> DOM
    INF --> CRYPTO
    IF --> WIRE["krun_client.wire"]
    INF --> CLIENT["krun_client"] --> KRUN["krun CRI v1"] --> KNIX["knix（Linux & macOS）"]
```

### 各层职责与纯净契约

| 架构层 | 源码目录 | 核心模块与分层约束 |
| :--- | :--- | :--- |
| **Domain（领域层）** | `src/domain/` | `cluster_ctx.k`、`workload_ctx.k`、`config_ctx.k`、`runtime_ctx.k`、`enterprise_ctx.k`。纯聚合根、值对象与 `@kboot_ddd::Invariant` / `@Policy` / `@DomainEvent` 不变量。**严禁任何 I/O、SQL、HTTP、`os` 或 FFI 调用。** |
| **Infrastructure（基础设施层）** | `src/infrastructure/` | `schema.k`（SQLite WAL 与单调 `k3s_seq`）、`raft_cluster.k`（Pre-Vote Raft HA 与 4 KiB 增量页复制）、`secret_cipher.k`（ChaCha20-Poly1305 / HMAC 信封加密）、`cri_runtime.k` / `runtime_host.k` / `pod_wire.k`（内嵌及外部 `krun` CRI v1 客户端与进程监管）、`tls_pki.k`（ECDSA P-256 X.509v3 PKI + TLS 1.3 客户端 + `VACUUM INTO` 在线快照）、`net_services.k`（HTTP/1.1、UDP+TCP RFC 1035 DNS、L7 Ingress）、`node_relay.k`（跨节点 Overlay 中继）、`snapshot_io.k`、`yaml_parser.k`。 |
| **Application（应用层）** | `src/application/` | `apiserver_service.k` / `enterprise_service.k` / `generic_store.k`（CQRS 处理、CRD OpenAPI v3 校验、SSA、StrategicMergePatch）、`controller_service.k`（Deployment / ReplicaSet / DaemonSet / StatefulSet / Job / CronJob / HPA / PVC / EndpointSlice 租约围栏调谐）、`scheduler_service.k`（装箱调度、亲和性/反亲和性、污点/容忍、优先级抢占）、`kubelet_service.k` / `agent_service.k`（本地与远程运行时调谐、探针与生命周期钩子）、`configmap_projection.k`（ProjectedVolume 与免重启热更新）、`endpoint_view.k`、`service_routes.k`。 |
| **Interfaces（接口层）** | `src/interfaces/` | `cli.k`（声明式 `kcli` 命令树 + 结构化并发 `task_scope` 服务端循环）、`k8s_router.k` / `enterprise_router.k` / `api_write.k`（兼容 `kubectl` 的 REST 路由与条件写入）、`auth_middleware.k`（mTLS + Bearer + JoinToken + SA JWT + 动态 RBAC + JSONL 审计日志）、`k8s_format.k`（JSON 与服务端 `Table` 渲染）、`k8s_proto.k`（Kubernetes Protobuf 编解码）。 |
| **纯 K 密码学** | `kense-labs/k-crypto-tls` | 100% 纯 K MIT 协议实现 RFC 8446 TLS 1.3 服务端/客户端（`TLS_CHACHA20_POLY1305_SHA256`、X25519、ECDSA P-256、可选 mTLS）与 ASN.1 DER X.509v3 解析校验——零 C、零 OpenSSL。 |

---

## 2. 五大限界上下文

1. **集群上下文（`cluster_ctx.k`）**：RFC 1123 DNS 标签值对象、命名空间级 PodSecurity 准入（`privileged|baseline|restricted`）、NodeLease 注册与过期判定、污点/容忍及可调度性规则。
2. **工作负载上下文（`workload_ctx.k`）**：Pod 生命周期状态机（`Pending -> Scheduled -> Running -> Succeeded|Failed -> Terminating -> Purged`）、多容器 / `initContainers` / 可重启 Sidecar / `ephemeralContainers` 投影、`k3s.io/runtime-cleanup` Finalizer 不变量、Deployment / StatefulSet / DaemonSet 调谐与模板哈希滚动更新。
3. **配置与安全上下文（`config_ctx.k`、`secret_cipher.k`）**：ConfigMap、静态加密 Secret（`k3s:enc:v1:<kid>:<nonce>:<ct>:<hmac>`）、零停机密钥轮转回退、ClusterIP（`10.43.0.x`）/ NodePort / 多端口 Service 槽位分配。
4. **运行时上下文（`runtime_ctx.k`、`cri_runtime.k`、`runtime_host.k`）**：
   - 发行版内置 `krun`、`knix` 与 Linux 引导文件。除非显式指定 `--container-runtime-endpoint` 连接外部独立 `krun` CRI v1 Unix 套接字，否则 `k3s server` 与 `k3s agent` 默认各自释放并监管一个本地 `krun` 网关子进程。
   - 托管启动会校验私有目录内嵌文件摘要，启动直属子进程并通过私有管道完成就绪握手后再检测 CRI `Version` 与 `Status`。每条新建 HTTP/2 连接在派发生命周期 RPC 前均校验 `krun://<版本>` 与 `v1` API 身份。
   - 状态调谐以 `(Pod UID, node UID, resourceVersion)` 围栏拦截过期状态与清理回执，本地 Kubelet 与远程 Agent 共用同一套终态删除事务。
5. **企业与扩展上下文（`enterprise_ctx.k`）**：动态 RBAC（含 `ClusterRole` `aggregationRule` 聚合与 `SubjectAccessReview`）、`ServiceAccount` + `TokenRequest`、`ResourceQuota`、`LimitRange`、`Job`（`Indexed` / `podFailurePolicy` / `successPolicy`）、`CronJob`、`PV`/`PVC`、`Ingress`、`NetworkPolicy`、`HPA`、`PDB`、`PriorityClass`、`CRD` + OpenAPI v3 校验、准入 Webhook、聚合 `APIService`、`Lease`、`RuntimeClass`、`StorageClass`、`CSR` 及 SHA-256 `JoinToken`。

---

## 3. 并发、一致性与安全设计

- **条件写（CAS）与身份围栏**：资源名可复用，由 `UID` 唯一标识生命周期、`resourceVersion` 标识观测版本。所有条件写均在单个 SQLite 写事务内复核 `(UID, resourceVersion, deletionTimestamp)`，原子推进对象版本、全局单调 `k3s_seq` 与 Outbox 事件，冲突时整事务回滚（依赖 SQLite `>= 3.35` 的 `UPDATE ... RETURNING`）。
- **执行安全上下文与 PodSecurity 准入**：容器级 `securityContext` 按字段覆盖 Pod 默认值（`runAsUser`、`runAsGroup`、`runAsNonRoot`、`allowPrivilegeEscalation`、`readOnlyRootFilesystem`）。`baseline` 与 `restricted` 命名空间对 `privileged: true`、`hostNetwork`、宿主机命名空间与提权配置执行 Fail-Closed 拒绝（HTTP `403`）。
- **卷投影与运行期热更新（`configmap_projection.k`）**：完整支持 `ProjectedVolume`（`configMap`/`secret`/`downwardAPI`/`serviceAccountToken`/`image`）、`subPath`、`emptyDir`、`hostPath` 与 Local-Path PVC；ConfigMap、Secret 与 Projected 卷支持运行中沙箱免重启热刷新。
- **工作节点凭证与启动确认**：引导令牌在首次节点注册事务中永久绑定目标节点 `UID`。工作节点在启动调度 Pod 前核对 `krun` 实时容器库存，并以认证后的 `nodeUID` 围栏状态上报与清理接口。
- **进程内直连纯 K TLS 1.3 + mTLS 请求头隔离**：`cli.k` 通过结构化并发 `task_scope` 运行并发 `tls_worker_task`，零回环跳转直派 `k8s_router::dispatch`。所有外部传入的 `X-K3s-*` 头均被无条件剥离；仅在纯 K 密码学校验 CA 签发的 ECDSA P-256 客户端证书通过后，方注入绑定进程级 128 位随机密钥 `X-K3s-TLS-Secret` 的 `X-K3s-Client-CN` / `X-K3s-Client-Org`。
- **分布式租约围栏与 Raft HA**：控制器循环在执行变更前申请并复核 TTL 租约（`lock_fence_check`）。多控制面 HA 采用 Pre-Vote Raft（`raft_cluster.k`）与有界 4 KiB 页增量复制，并由 `K3sRaftHA.tla`、`K3sRaftDeltaPreVote.tla` 与 Z3 仲裁证明兜底。
- **在线崩溃一致性快照**：`VACUUM INTO` 以只读方式打开 `state.db` 并原子写入独立临时路径；生产备份请同步在 `umask 077` 下保护 TLS 证书目录与 PVC 持久化目录。

---

## 4. 网络数据面与诚实能力边界

- **多节点 Overlay 与服务转发**：
  - `ClusterIP` 从 `10.43.0.10`–`10.43.255.254` 分配（`10.43.0.1` 保留给 `default/kubernetes`），支持多端口 TCP/UDP/SCTP、Headless Service（`clusterIP: None`）、`NodePort`、`ExternalName` 与 `ClientIP` 会话保持。
  - 每个节点分配互不重叠的 `/24` Pod CIDR，并从控制面实时同步 Overlay 节点拓扑（`node_relay.k`）与 `NetworkPolicy` 入/出站规则（CIDR `ipBlock`/`except` + 命名空间/Pod 选择器），实现跨节点 Pod 互访、ClusterIP、NodePort、DNS、`exec`、`logs` 与 `port-forward` 透明连通。
  - 内置 UDP+TCP 集群 DNS 使用独立只读 SQLite 连接解析 `*.svc.cluster.local`、SRV 与 Pod A 记录，不被同步 CRI 调用阻塞。
  - 内置 L7 HTTP Ingress（`net_services.k`）支持 `Host` + `Prefix`/`Exact` 路由，解码请求体上限为 16 MiB。
- **零 HV 隔离边界（`krun` + `knix`）**：
  - 隔离依托 `knix` 用户态 Linux ELF 执行引擎、虚拟文件系统/出站策略与宿主机用户权限实现，零 KVM/HVF/WHP、零 root `runc`。
  - 需要 `privileged: true` 宿主机逃逸、加载内核模块或宿主机 iptables/eBPF CNI 的特权负载被明确 Fail-Closed 拒绝。
- **密钥托管**：`secret_cipher.k` 将加密 Secret 信封与活跃密钥元数据存储在同一 `state.db` 数据库中。形式化模型在有界假设下验证状态迁移不变量，但不替代操作系统文件权限保护（`umask 077`）或外部 KMS 物理隔离。
- **形式化验证门禁**：每次推送与发布由 `make verify` 自动执行 **36 套 TLA+ 模型**（10 套控制面 + 26 套运行时/存储/身份与变异注入）与 **32 项 Z3 定理证明**。性能基准与审计细节详见 [CRI-AUDIT.zh-CN.md](CRI-AUDIT.zh-CN.md)。
