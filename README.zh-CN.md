# K3s

[English](README.md) | **简体中文**

**基于 K 语言的轻量级单二进制 Kubernetes 发行版。**

> **938 KiB 体积 · 8.9 MiB 内存 · 277 ms 冷启动 · 原生 TLS 1.3 与 mTLS · TLA+ 形式化证明 · 零 GC**

传统 Kubernetes 控制面还没跑第一个业务容器，就先吃掉数百 MB 内存与数十 MB 二进制体积。**K3s** 基于 **K 语言**、**KBoot 四层 DDD**、**SQLite WAL**、**OpenSSL 3** 与 **Kiri** 从第一性原理构建：交付一个不到 1 MiB 的原生单文件二进制，开箱直连标准 `kubectl`，**277 ms** 完成全新 X.509 证书签发与 TLS 1.3/mTLS 启动，并用 **6 份代码锚定 TLA+ 规约**从数学上证明了关键并发状态机的安全性。

---

## 核心价值

### 1. 体积缩小 75 倍、内存降低 50 倍 —— 让真正的 Kubernetes 跑进 Go 版启动不了的环境
- 单一原生二进制仅 **938.2 KiB**、常驻内存仅 **8.86 MiB RSS**（零运行时 GC 停顿），对比上游 Go 版 K3s（~70+ MiB 二进制、400–600 MiB 内存）有数量级优势。
- 从空目录冷启动到原生 HTTPS API 就绪仅需 **276.9 ms**（包含实时生成 2048 位 RSA 根 CA、服务端叶证书与管理员 mTLS 客户端证书）。
- **直接收益**：在 **64–128 MiB 边缘网关、工控机、高密度研发宿主机、或按单测拉起的 CI 沙箱**中直接运行完整的 `kubectl` 集群，不再因控制面开销发生 OOM 或忍受数秒等待。

### 2. 数学可证明的控制面正确性 —— 把“靠运气测不出来的竞态”消灭在设计层
- 生产级集群最致命的故障都藏在罕见并发缝隙里：`kubectl delete` 与 Kubelet 启动容器撞车、租约超时引发双控制器脑裂、并发 `PATCH` 静默丢更新、远程节点延迟上报制造僵尸容器、或 Secret 明文意外落盘。
- 本项目将上述 **6 个核心状态机全部写成代码锚定（`ddc5a0a1f0af`）的 TLA+ 规约**，在基础规模与 `+1` 规模下穷尽验证，且 **20/20 条不变量全部通过人工故障变异体测试（`able-to-fail`）**、**0 死锁**、**0 逃生舱口**。
- **直接收益**：孤儿容器、副本超发、写冲突丢失与 Secret 明文泄露由模型检验兜底，而不只靠集成测试碰运气。

### 3. 真正零外部组件的单二进制 —— 干掉 Sidecar 与基础设施组件税
- 无需 etcd 集群，无需外挂 TLS 代理，无需再跑一个吃 50 MiB 内存的 CoreDNS Pod，也无需再跑一个吃 150 MiB 内存的 Traefik/NGINX Ingress Pod。
- 一个进程内直接集成 **OpenSSL 3 TLS 1.3 + mTLS**、**X.509v3 自动签发与证书轮转**、**Secret 静态加密与在线密钥轮转（`k1 -> k2`）**、**RFC 1035 UDP Service DNS**、**L7 HTTP Ingress**、**Local-Path PVC**、**多节点 `k3s agent`** 以及 **SQLite WAL 在线崩溃一致性快照**，所有状态收敛在单一 `--data-dir` 目录内。
- **直接收益**：拷一个不到 1 MiB 的文件、敲一条命令，就拥有带完整 Day-2 运维能力的集群。

### 4. 可读、可审计、编译器强制守边界的极简代码库
- 全仓仅 **9,637 行 K 代码**（+ 1,188 行 C 原生运行库），严格遵循 **KBoot 四层 DDD 架构**，每次构建由 `k audit` 强制门禁确保 `src/domain/` **零 I/O**。
- 采用 K 最佳实践声明式 **`cordis_cli`** 命令行引擎，并与 **Kiri** 容器运行时（`/kiri/wake` + `X-Kiri-Op`）原生打通。
- **直接收益**：任何系统工程师都能在**一个下午内**读完、审计、形式化验证并安全扩展整套 Kubernetes 控制面，而不是面对几十万行盘根错节的依赖树。

### 最适合的落地场景

| 应用场景 | 为什么选择 K3s（K 语言版） |
| :--- | :--- |
| **边缘计算 / IoT / 工控设备（64–256 MiB 内存）** | 把 90% 以上宝贵内存留给业务负载，而不是交给控制面。 |
| **极速临时 CI 与集成测试集群** | **277 ms** 拉起隔离的 TLS 1.3 + mTLS 多节点真集群，跑完销毁 **0 孤儿容器残留**。 |
| **高安全、强审计交付场景** | 原生双向 mTLS、Secret 0 明文落盘、只追加审计 JSONL，且 <1 万行代码附带 TLA+ 形式化证明。 |
| **K 生态企业级工程范本** | 完整展示 K 语言 + KBoot 四层 DDD + Cordis CLI + Kiri 运行时的生产级工程落地。 |

---

## 核心指标对比

| 对比维度 | K3s（K 语言版） | 上游 Go 版 K3s（参考） |
| :--- | :--- | :--- |
| **二进制体积** | **938.2 KiB**（单一原生二进制，`-O2`） | ~70+ MiB |
| **常驻内存（RSS）** | **空闲 8.86 MiB / 压测后 9.06 MiB** | ~400–600 MiB |
| **冷启动到 HTTPS 就绪** | **276.9 ms**（含全新生成 2048 位 RSA CA + 证书） | ~3–8 s |
| **原生 TLS 1.3 API 延迟** | **p50 1.46 ms** / **p99 2.18 ms**（**671 req/s**，每次全新握手） | — |
| **本机回环 HTTP 延迟** | **p50 0.16 ms** / **p99 0.32 ms**（**5,702 req/s**） | — |
| **状态存储引擎** | SQLite WAL + 单调 `k3s_seq` + 乐观锁 CAS + 事务性 Outbox | etcd / kine |
| **TLS 与证书管理** | 内置 OpenSSL 3（`dlopen`）TLS 1.3 + 可选 mTLS + 自动 X.509v3 PKI | Go `crypto/tls` + dynamiclistener |
| **DNS 与 L7 Ingress** | 进程内置 RFC 1035 UDP DNS + L7 HTTP Ingress（0 额外 Pod） | CoreDNS + Traefik Pod |
| **命令行引擎** | 声明式 `cordis_cli`（强类型参数、`doctor`、`bash`/`zsh`/`fish` 补全） | `urfave/cli` |
| **容器运行时** | Kiri Unix Socket 线协议（`/kiri/wake` + `X-Kiri-Op` + OCI/Docker API） | 内置 `containerd` |
| **正确性保证** | **6 份代码锚定 TLA+ 规约**（20/20 不变量通过，20/20 变异体击杀） | 单元测试 / E2E |

> **先说清楚边界：** 本项目聚焦单主多工作节点架构，已内置 UDP Service DNS 与 L7 HTTP Ingress（直连容器 IP），**刻意不实现**内核态 CNI/VXLAN/iptables 跨主机容器覆盖网络，也不做多主 Raft 共识。完整边界见文末 [设计边界与非目标](#设计边界与非目标)。

---

## 60 秒快速上手

### 环境要求

- **K 编译器**（`k` 工具链，默认 `/Volumes/GXF-Q-8T/kense/kcl/build/k`，也可通过 `K=/path/to/k` 指定）
- **OpenSSL 3** 动态库（`libssl` / `libcrypto`，运行时通过 `dlopen` 自动加载）
- **容器运行时 Socket**：Kiri 守护进程、Docker Engine，或 macOS 上的 OrbStack（`~/.orbstack/run/docker.sock`）
- **`kubectl`**（已基于 `kubectl v1.37.0` 全量实测）

### 1. 编译并执行环境自检

```bash
make lock audit test build
./build/k3s doctor
```

实际输出：

```text
k3s doctor — v1.37.4+k3s1 (KBoot DDD Enterprise GA + Native TLS 1.3 + Kiri Runtime)
  [OK]   kiri socket: /Users/roylin/.orbstack/run/docker.sock
  [OK]   kiri runtime: kiri-docker://29.8.2
  [OK]   sqlite3 WAL + KBoot DDD schema migrated
```

### 2. 启动控制面（`k3s server`）

```bash
./build/k3s server \
  --data-dir ./k3s-data \
  --https-listen-port 6443 \
  --dns-port 15353 \
  --ingress-port 18080 \
  --audit-log ./k3s-data/audit.jsonl \
  --node k3s-srv-1 \
  --token "my-admin-token" \
  --enc-key "0123456789abcdef0123456789abcdef"
```

首次启动时，`k3s server` 会自动初始化 SQLite WAL 数据库，在 `./k3s-data/tls/` 下签发集群根 CA（`server-ca.crt`）、服务端叶证书和管理员 mTLS 客户端证书，并在 `127.0.0.1:6443` 上直接监听原生 OpenSSL 3 TLS 1.3。

### 3. 用原生 `kubectl` 连接（支持 Bearer 与双向 mTLS）

在另一个终端执行：

```bash
# 方式 A：校验证书的 Bearer Token Kubeconfig
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --token my-admin-token > kubeconfig.yaml

# 方式 B：双向认证 mTLS 客户端证书 Kubeconfig（无需 Token）
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --mtls > kubeconfig-mtls.yaml

kubectl --kubeconfig kubeconfig-mtls.yaml get nodes
```

输出（由服务端原生返回 `meta.k8s.io/v1` `Table` 格式）：

```text
NAME        STATUS   ROLES                  VERSION        RUNTIME
k3s-srv-1   Ready    control-plane,worker   v1.37.4+k3s1   kiri-docker://29.8.2
```

### 4. 部署真实应用，验证内置 UDP DNS 与 L7 Ingress

```bash
cat <<'YAML' | kubectl --kubeconfig kubeconfig.yaml create -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 2
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: alpine:3.10
          command: ["/bin/sh"]
          args: ["while true; do printf 'HTTP/1.1 200 OK\r\nContent-Length: 23\r\nConnection: close\r\n\r\nHELLO_FROM_K3S_INGRESS\n' | nc -l -p 8080; done"]
          ports:
            - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
spec:
  selector:
    app: web
  ports:
    - port: 80
      targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ing
spec:
  rules:
    - host: app.k3s.local
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web-svc
                port:
                  number: 8080
YAML
```

验证 Pod 运行状态、内置 UDP DNS 解析以及真实流量经由内置 Ingress 直达容器：

```bash
kubectl --kubeconfig kubeconfig.yaml get pods

# 查询内置 RFC 1035 UDP DNS（返回 Service ClusterIP，例如 10.43.0.10）
dig +short @127.0.0.1 -p 15353 web-svc.default.svc.cluster.local

# 经内置 L7 HTTP Ingress 访问运行中的真实容器
curl -H "Host: app.k3s.local" http://127.0.0.1:18080/
# -> HELLO_FROM_K3S_INGRESS
```

### 5. 加入第二个工作节点（`k3s agent`）

```bash
# 签发带过期时间的 SHA-256 节点加入令牌
JOIN_TOK=$(./build/k3s token create --data-dir ./k3s-data --role system:nodes --ttl-sec 86400 | awk '{print $2}')

# 通过校验 CA 证书的 HTTPS 加入集群
./build/k3s agent \
  --server https://127.0.0.1:6443 \
  --ca-cert ./k3s-data/tls/server-ca.crt \
  --token "$JOIN_TOK" \
  --node k3s-worker-1

# 两个节点均显示 Ready，DaemonSet 会自动在两个节点各调度 1 个容器
kubectl --kubeconfig kubeconfig.yaml get nodes
```

---

## 内部工作原理与数据流

```mermaid
flowchart LR
    KCTL["kubectl / k3s agent<br/>(Bearer / SA JWT / mTLS)"] -->|TLS 1.3 :6443| TLS["原生 OpenSSL 3 TLS 终结器<br/>清洗伪造 X-K3s-* / 注入认证 CN+Org"]
    DIG["DNS 客户端"] -->|UDP :15353| DNS["内置 RFC 1035 UDP DNS<br/>*.svc.cluster.local -> ClusterIP"]
    HTTP["HTTP 客户端"] -->|HTTP :18080| ING["内置 L7 HTTP Ingress<br/>Host + Path -> 真实容器 IP"]

    TLS -->|回环 HTTP + 进程级密钥| IF["接口层 (src/interfaces)<br/>k8s_router · enterprise_router<br/>auth_middleware · k8s_format"]
    IF --> APP["应用层 CQRS (src/application)<br/>apiserver · enterprise · controller<br/>scheduler · kubelet · agent"]
    APP --> DOM["领域层 零 I/O (src/domain)<br/>cluster · workload · config<br/>runtime · enterprise 聚合根"]
    APP --> DB[("SQLite WAL<br/>k3s-data/state.db<br/>乐观锁 CAS + Outbox + k3s_seq")]
    DNS -.只读查询.-> DB
    ING -.只读查询.-> DB
    APP -->|Unix Socket /kiri/wake + OCI| KIRI["Kiri 容器运行时"]
    KIRI --> PODS["真实容器<br/>k3s_&lt;ns&gt;_&lt;pod&gt;_&lt;uid8&gt;"]
    ING -->|TCP 转发| PODS
```

### 磁盘状态目录结构（`--data-dir ./k3s-data`）

集群所有持久化状态收敛在同一个目录内，备份和迁移一目了然：

```text
k3s-data/
├── state.db                 # SQLite WAL 数据库（全部 K8s 资源、RBAC、Outbox、租约）
├── tls/
│   ├── server-ca.crt        # 集群根 CA 证书（2048 位 RSA，X.509v3）
│   ├── server-ca.key        # 集群根 CA 私钥
│   ├── serving.crt / .key   # API Server 叶证书（默认含 localhost、127.0.0.1 及 --tls-san）
│   └── client-admin.crt/.key# 管理员 mTLS 客户端证书（CN=system:admin, O=system:masters）
├── storage/                 # Local-Path PVC 挂载宿主机目录（<ns>_<pvc>_<uid>/）
├── snapshots/               # 在线崩溃一致性快照文件（etcd-snapshot save）
└── audit.jsonl              # 可选只追加 Kubernetes 审计日志（--audit-log）
```

---

## 支持的 Kubernetes 资源与实际行为

以下全部 API 均通过真实 `kubectl v1.37.0` 端到端验证（服务端原生提供 OpenAPI v2 Protobuf 与 v3，**无需 `--validate=false`**）：

| API 组 | 支持资源 | 实际运行行为 |
| :--- | :--- | :--- |
| **`v1`** | `Namespace`、`Node` | 命名空间级 PodSecurity 准入（`privileged\|baseline\|restricted`）、NodeLease 心跳与超时摘除、`kubectl get nodes` 服务端表格渲染 |
| **`v1`** | `Pod`、`pods/log`、`pods/status` | 完整状态机（`Pending -> Scheduled -> Running -> Succeeded\|Failed -> Terminating -> Purged`）、`k3s.io/kiri-cleanup` Finalizer、容器日志拉取、PVC 挂载、远程 Agent CAS 状态上报 |
| **`v1`** | `ConfigMap`、`Secret` | `envFrom` 环境变量注入；Secret 落盘强制使用 `k3s:enc:v1:<kid>:<nonce>:<ct>:<hmac>` 加密，SQLite / WAL / 审计日志中 **0 明文、0 Base64 泄露** |
| **`v1`** | `Service`、`Endpoints` | 自动分配 ClusterIP（`10.43.0.x`）、按标签选择器实时同步 Endpoints（含远程工作节点 Pod）、内置 UDP DNS 解析 |
| **`v1`** | `PersistentVolumeClaim` | 内置 `local-path` 动态卷制备器，按 1 对 1 绑定隔离宿主机目录并通过 Kiri `HostConfig.Binds` 挂载进容器 |
| **`v1`** | `ServiceAccount`、`TokenRequest`、`ResourceQuota`、`Event` | 自动预置 `default` SA、`POST .../serviceaccounts/{name}/token` 签发短期 JWT、硬配额拦截（`pods`/`secrets`/`configmaps`/`pvc` 超额返回 `403`）、`kubectl get events` 表格 |
| **`apps/v1`** | `Deployment`、`deployments/scale`、`DaemonSet` | 租约围栏保护的副本调谐、模板哈希滚动更新、CAS `409 Conflict`、多节点 DaemonSet（每个 Ready 节点精准运行 1 个 Pod） |
| **`batch/v1`** | `Job`、`CronJob` | `completions` / `parallelism` / `backoffLimit`（`Complete` / `Failed` 终态收敛）、5 段标准 Cron 表达式定时触发 |
| **`networking.k8s.io/v1`** | `Ingress` | 内置 L7 HTTP 反向代理，按 `Host` + 路径前缀直连运行中容器 IP |
| **`rbac.authorization.k8s.io/v1`** | `Role`、`ClusterRole`、`RoleBinding`、`ClusterRoleBinding` | 动态 SQLite RBAC 鉴权，统一约束 SA JWT、Join Token 与 mTLS 身份 |
| **`apiextensions.k8s.io/v1`** | `CustomResourceDefinition` 与自定义资源 | 创建 CRD 后即时自动暴露 `/apis/<group>/<ver>` 发现接口与动态 CRUD |

---

## 日常运维命令手册（Day-2 Operations）

全部命令基于 K 声明式 CLI 引擎 **`cordis_cli`** 构建（可执行 `./build/k3s help <子命令>` 查看详细用法）：

```bash
# 1. 查看或轮转服务端 X.509 证书（保持集群 CA 不变，签发新序列号叶证书）
./build/k3s certificate status --data-dir ./k3s-data
./build/k3s certificate rotate --data-dir ./k3s-data

# 2. Secret 静态加密主密钥在线轮转（原子重加密全部 Secret：k1 -> k2）
./build/k3s secrets-encrypt status --data-dir ./k3s-data
./build/k3s secrets-encrypt rotate --data-dir ./k3s-data \
  --old-key "0123456789abcdef0123456789abcdef" --old-key-id k1 \
  --new-key "fedcba9876543210fedcba9876543210" --new-key-id k2

# 3. 集群运行期间在线热备份与灾难恢复（基于 SQLite Online Backup API）
./build/k3s etcd-snapshot save --data-dir ./k3s-data --name ./backup.db
./build/k3s etcd-snapshot restore --db ./restored.db --name ./backup.db

# 4. 生成 Shell 自动补全脚本（支持 bash / zsh / fish）
./build/k3s completion zsh > _k3s
```

---

## 并发故障防护与 TLA+ 形式化证明

相比只测“正常路径”，我们把 K3s 最容易出线上事故的 6 类并发/安全边界全部写成**代码锚定（commit `ddc5a0a1f0af`）的 TLA+ 规约**，在**基础规模**和 **`+1` 扩大规模**下用 TLC 穷尽搜索状态空间，并为每条不变量注入 1 处人工故障变异体（`able-to-fail`）确保检测不是摆设：

| 真实故障场景 | 代码中的防护机制 | TLA+ 规约与证明的不变量 |
| :--- | :--- | :--- |
| **`kubectl delete pod` 与 Kubelet 启动容器并发竞态** | SQLite CAS 严格校验 `version = loaded AND phase = 'Scheduled' AND deletion_timestamp_ms = 0`；失败立即停止并删除刚建容器，杜绝僵尸 Pod 与孤儿容器 | [`PodLifecycleFinalizer.tla`](specs/tla/PodLifecycleFinalizer.tla) — `NoDoubleBind`、`NoOrphanedLiveContainer`、`NoZombieResurrection`、`FinalizerRequiredBeforePurge`（4/4 变异体击杀） |
| **领导者租约超时期间，两个控制器并发调谐同一 Deployment** | 每次创建/删除副本前强制调用 `lock_fence_check` 校验单调围栏号；终止中 Pod 绝不计入 `readyReplicas` | [`DeploymentReconcile.tla`](specs/tla/DeploymentReconcile.tla) — `SingleLeaderReconcile`、`ReplicaUpperBound`、`NoTerminatingCountedAsReady`（3/3 变异体击杀） |
| **两个并发 `PATCH` / `scale` 请求同时修改同一资源** | 乐观锁 `WHERE id = ? AND version = ?` 冲突时完整回滚事务、`k3s_seq` 与 Outbox，返回 HTTP `409 Conflict` | [`ResourceVersionCAS.tla`](specs/tla/ResourceVersionCAS.tla) — `NoLostUpdate`、`MonotonicResourceVersion`、`OutboxMatchesCommittedWrites`（3/3 变异体击杀） |
| **磁盘数据库被篡改，或 Secret 主密钥发生轮转** | 解密前恒定时间校验 HMAC-SHA256；领域层拒绝任何非 `k3s:enc:v1:` 密文入库，轮转 `k1 -> k2` 后旧密钥立即失效 | [`SecretEncryptionAtRest.tla`](specs/tla/SecretEncryptionAtRest.tla) — `NoPlaintextPersisted`、`TamperAlwaysRejected`、`WrongKeyRejected`、`DecryptMatchesPlaintext`（4/4 变异体击杀） |
| **非法节点尝试加入，或远程 Agent 延迟上报过时状态** | SHA-256 Join Token 准入校验；远程 `PUT .../pods/{name}/status` 强制 `expectedVersion` CAS，返回 `409` 时 Agent 自动清理本地容器 | [`AgentJoinAndLeaseFailover.tla`](specs/tla/AgentJoinAndLeaseFailover.tla) — `NoUnauthenticatedAgentJoin`、`NoSplitBrainDualContainer`、`StaleAgentCasRejected`（3/3 变异体击杀） |
| **两个 PVC 争抢同一个宿主机目录，或 Job 超出并发度** | 原子 `WHERE id = ? AND phase = 'Pending'` 保证 PVC 与卷严格 1 对 1 绑定；`job_reconcile_evaluate` 严守 `parallelism` 与 `backoffLimit` | [`PvcBindingAndJobCompletion.tla`](specs/tla/PvcBindingAndJobCompletion.tla) — `PvcBoundAtMostOnce`、`JobActiveWithinParallelism`、`JobTerminalConvergence`（3/3 变异体击杀） |

- **形式化验证汇总（[`specs/tla/tlc_report.txt`](specs/tla/tlc_report.txt)）**：**6/6 规约**代码锚点全部有效（`ANCHORS OK`），base + `+1` 规模共穷尽 **7,349 个去重状态**，**0 死锁**，**100% 动作覆盖**，**20/20 变异体证明有效**，**6/6 不变量摘要冻结**，**`escape hatches: 0`**。
- **端到端真机验证汇总（[`tests/e2e_runs.txt`](tests/e2e_runs.txt)）**：连续 **3 轮完全隔离**的多节点真实 `kubectl v1.37.0` + 真实容器 E2E 全通（原生 TLS 1.3 + mTLS、多节点 `agent`、PVC 跨容器持久化、多节点 DaemonSet、Job/CronJob、UDP DNS、L7 Ingress、滚动更新 + CAS 409、CRD、在线快照/证书轮转/Secret 密钥轮转），每轮清理后 **0 残留 Pod、0 孤儿 `k3s_*` 容器、0 明文泄露**（每轮 220–241 次真实 Kiri 协议交互）。

---

## 目录结构与构建命令

```text
k3s/
├── main.k                      # 6 行主入口，交由 cli::main_cli() 调度
├── src/
│   ├── domain/                 # 纯领域层聚合根与不变量（零 I/O，k audit 强制门禁）
│   ├── infrastructure/         # SQLite WAL Schema、Secret 加解密、Kiri 客户端、TLS/PKI FFI
│   ├── application/            # CQRS 用例、控制器、调度器、本地 Kubelet、远程 Agent
│   └── interfaces/             # Cordis 声明式 CLI (cli.k)、K8s 路由、鉴权/RBAC/审计、序列化
├── packages/k3s-native/        # C 原生运行库（OpenSSL 3 dlopen TLS/PKI、UDP DNS、L7 Ingress、在线备份）
├── vendor/cordis/              # 内嵌 Cordis CLI 声明式命令行库
├── specs/tla/                  # 6 份 TLA+ 规约、配置、冻结摘要与验证报告
├── tests/                      # 4 套 K 测试 + 3 轮 E2E 脚本 + TLA+ 门禁脚本
├── ARCHITECTURE.md             # 四层 DDD 边界与并发机制详细架构文档
└── Makefile                    # lock / audit / test / build / e2e / verify / all
```

一键运行全部本地验证门禁：

```bash
make lock      # 校验依赖锁文件
make audit     # 强制检查四层 DDD 依赖纯净度（禁止 src/domain/ 出现任何 I/O）
make test      # 运行全部 4 套 K 单元/集成/Kiri 实测（~3.5 秒）
make build     # 编译优化后的单文件原生二进制 -> build/k3s（938 KiB）
make e2e       # 运行 3 轮隔离多节点真实容器 + kubectl E2E
make verify    # 运行 6 份 TLA+ 规约（基础 + +1 规模 + 20/20 变异体 + 逃生舱口审计）
make all       # 串行执行以上全部门禁
```

---

## 设计边界与非目标

为了让单二进制控制在 1 MiB 以内且核心控制面可被形式化穷尽验证，以下取舍是有意为之的工程边界：

1. **不含内核态 CNI / kube-proxy 覆盖网络**：内置 UDP DNS 与 L7 HTTP Ingress 直接解析并转发至运行中容器 IP，不实现跨主机 VXLAN/WireGuard 容器网络或 `iptables`/`nftables` 转发规则。
2. **macOS 与 Linux 运行时差异**：macOS 开发环境下通过 Unix Socket 代理桥接 OrbStack 真实容器来验证 Kiri 线协议（`/kiri/wake` + `X-Kiri-Op` + OCI API）；在原生 Linux 宿主机上直接通过 `--kiri-socket` 连接 Kiri / Docker Engine 即可。
3. **单主 SQLite WAL 架构**：面向边缘节点与单主多工作节点集群（配合 `etcd-snapshot` 热备恢复），不包含多主 Raft 共识。
4. **软件级 Secret 加密**：采用 HMAC-SHA256 CTR + Encrypt-then-MAC（`k3s:enc:v1`）与在线密钥轮转，暂未对接外部云厂商 KMS/HSM 硬件加密机。

更多架构细节请参阅 [ARCHITECTURE.md](ARCHITECTURE.md)。本项目遵循 [Apache-2.0](LICENSE) 开源协议。
