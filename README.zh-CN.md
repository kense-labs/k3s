# K3s（K 语言版）

[English](README.md) | **简体中文**

**使用 [K 语言](https://github.com/kense-labs) 从第一性原理重构的轻量级单文件 Kubernetes 发行版 —— 938 KiB 原生二进制、~9 MiB 内存占用、277 ms 冷启动（含 X.509 PKI 自动签发）、内置 OpenSSL 3 TLS 1.3 与 mTLS、SQLite WAL 存储及 Kiri 容器运行时。**

无垃圾回收停顿，无 etcd 集群依赖，无外部 TLS 代理。标准 `kubectl` 直接连接 `:6443` 即可调度真实容器。

---

## 为什么用 K 语言重写 K3s？（第一性原理对比）

即便在单节点或边缘场景下，传统 Kubernetes 发行版也会带来数十 MB 的 Go 运行时体积、嵌入式 etcd 与后台 GC 内存开销。K3s（K 语言版）基于 **KBoot 四层 DDD 架构**、**SQLite WAL**、**OpenSSL 3** 与 **Kiri** 从底层重构了控制面与工作节点代理：

| 对比维度 | K3s（K 语言版） | 上游 Go 版 K3s（参考） |
| :--- | :--- | :--- |
| **二进制体积** | **938.2 KiB**（单一原生二进制，`-O2`） | ~70+ MiB |
| **常驻内存（RSS）** | **空闲 8.86 MiB / 压测后 9.06 MiB** | ~400–600 MiB |
| **冷启动到 HTTPS 就绪** | **276.9 ms**（含全新生成 2048 位 RSA CA + 服务端/客户端证书） | ~3–8 s |
| **原生 TLS 1.3 API 延迟** | **p50 1.46 ms** / **p99 2.18 ms**（**671 req/s**，每次全新 TLS 握手） | — |
| **本机回环 HTTP 延迟** | **p50 0.16 ms** / **p99 0.32 ms**（**5,702 req/s**） | — |
| **状态存储引擎** | SQLite WAL + 单调 `k3s_seq` + 乐观锁 CAS + 事务性 Outbox | etcd / kine |
| **TLS 与证书管理** | 内置 OpenSSL 3（`dlopen`）TLS 1.3 + 可选 mTLS + 自动 X.509v3 PKI | Go `crypto/tls` + dynamiclistener |
| **命令行引擎** | 声明式 `cordis_cli`（强类型参数、`doctor`、`bash`/`zsh`/`fish` 自动补全） | `urfave/cli` |
| **容器运行时** | Kiri Unix Socket 线协议（`/kiri/wake` + `X-Kiri-Op` + OCI/Docker API） | 内置 `containerd` |
| **正确性保证** | **6 份代码锚定 TLA+ 规约**（20/20 不变量通过，20/20 变异体击杀） | 单元测试 / E2E |

> **先说清楚边界：** 本项目已内置 UDP Service DNS 与 L7 HTTP Ingress（直连容器 IP），但**刻意不实现**内核态 CNI/VXLAN/iptables 跨主机容器覆盖网络，也不做多主 Raft 共识。完整边界见文末 [设计边界与非目标](#设计边界与非目标)。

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
