# K3s

[English](README.md) | **简体中文** · [发行版下载](https://github.com/kense-labs/k3s/releases/latest) · [Release 工作流](https://github.com/kense-labs/k3s/actions/workflows/release.yml)

K3s 的 K 语言实现。控制面将期望状态写入 SQLite WAL（需要 SQLite 3.35 或更高版本），再通过 krun CRI v1 创建沙箱和容器。Linux 和 macOS 上的 Linux ELF 都交给 knix 执行。k3s 单文件内置 krun 和 knix，server 和 agent 默认自行启动和监管 krun。

**K3s 仅支持 krun。** 默认由 K3s 启动和管理 krun。`--container-runtime-endpoint` 只用于连接独立运行的 krun 本地 Unix 套接字。每条连接发送业务请求前都会核对运行时名称和 CRI v1。Pod 和控制器模板可省略 `spec.runtimeClassName` 或指定 `krun`。节点注册和续约必须提供形如 `krun://<版本>` 的 `runtimeVersion`。

## 部署范围

- 使用新的数据目录。保护好数据库、快照和凭据。Secret 密钥和密文保存在同一个数据库中。
- server 拒绝缺少身份列的旧数据库。请在新目录中重放原始清单。容器配置逐字段覆盖 Pod 默认值。非 root 请求需要明确的正 UID，restricted 命名空间还要求 `runAsNonRoot: true` 和 `allowPrivilegeEscalation: false`。详见[执行身份审计](CRI-AUDIT.zh-CN.md)。
- 下方 Alpine 示例在 Linux ARM64 上验证。macOS ARM64 的 v1.37.9 已通过 Alpine 3.10 BusyBox 卷测试、静态 Linux 客体和 glibc 2.43 共享库冒烟测试。其他镜像请在部署前单独验证。详见[验证范围](CRI-AUDIT.zh-CN.md#darwin-elf)。
- 双节点测试使用同一主机和同一个 krun。Pod IP 在该网络内有效。尚无跨主机路由、透明 ClusterIP 转发或 NetworkPolicy 流量过滤。
- [架构审计与实测数据](CRI-AUDIT.zh-CN.md)列出原版 K 和上游 Go 的控制面对照、已验证的工作负载、[逐文件覆盖率](benchmarks/coverage-linux-arm64.json)和剩余问题。Pod 基准另计运行时进程开销。

## Linux 安装

解压 Linux 发布包后，在可执行文件所在目录运行 `sudo sh ./install.sh server`。脚本将包内 K 二进制安装到 `/usr/local/bin/k3s`，拒绝覆盖已有文件。可通过 `INSTALL_K3S_BIN_DIR` 指定其他绝对路径。安装后需手动启动，不创建 systemd 服务。

在受支持且包含 `/usr/share/selinux` 的 RPM 发行版上，脚本配置 Rancher 稳定版仓库并请求安装 k3s-selinux。该仓库元数据未签名，RPM 包签名校验保持启用。自行管理策略时设置 `INSTALL_K3S_SKIP_SELINUX_RPM=true`。部署前需实测宿主机策略。

## 本地构建与启动

### 环境要求

- 将 krun、knix 和 kcli 源码置于 k3s 同级目录，安装 Python 3、Make、C 编译器和 Zig。
- K v0.8.3 编译器内嵌运行时和标准库均须支持 UDP。线程测试使用 `k test --build`。
- 真实 API 测试要求 Python 支持 TLS 1.3。运行 `python3 -c 'import ssl; print(ssl.HAS_TLSv1_3)'` 应输出 `True`。发布工作流使用 Python 3.12 和 `kubectl` v1.32.0。

### 1. 构建可执行文件

请将同级依赖检出到[固定版本](.github/runtime/revisions)。准备脚本会在同级 krun 和 knix 源码树中应用与发布工作流一致的补丁。已应用的补丁会跳过。

```bash
bash scripts/prepare_runtime_sources.sh
make audit test build
umask 077
```

数据目录须允许写入和执行。拉取镜像需要 curl。为本机 DNS 保留 UDP 15353。服务器启动后，在另一终端执行 `./build/k3s doctor --data-dir ./k3s-data` 检查客体执行和网络就绪状态。

### 2. 启动控制面（`k3s server`）

```bash
./build/k3s server \
  --data-dir ./k3s-data \
  --https-listen-port 6443 \
  --dns-port 15353 \
  --ingress-port 18080 \
  --audit-log ./k3s-data/audit.jsonl \
  --node k3s-srv-1
```

首次启动时，`k3s server` 会自动初始化 SQLite WAL 数据库，在 `./k3s-data/tls/` 下使用纯 K 签发 ECDSA P-256 X.509v3 集群根 CA（`server-ca.crt`）、服务端叶证书和管理员 mTLS 客户端证书，并在 `127.0.0.1:6443` 上直接监听纯 K RFC 8446 TLS 1.3。

仅在 TLS 目录和默认 kubeconfig 均不存在时自动创建 CA。证书或密钥缺失、配对错误时，先从备份恢复原 TLS 目录，再执行 `k3s certificate check`。原 CA 完好时可用 `k3s certificate rotate` 重新签发服务端和管理员证书。显式执行 `certificate rotate-ca` 将更换信任根，需要重新分发客户端凭据。

### 3. 用原生 `kubectl` 连接（支持 Bearer 与双向 mTLS）

在另一个终端执行：

```bash
# 方式 A：校验证书的 Bearer Token Kubeconfig
umask 077
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 > kubeconfig.yaml

# 方式 B：双向认证 mTLS 客户端证书 Kubeconfig（无需 Token）
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --mtls > kubeconfig-mtls.yaml

kubectl --kubeconfig kubeconfig-mtls.yaml get nodes
```

输出（由服务端原生返回 `meta.k8s.io/v1` `Table` 格式）：

```text
NAME        STATUS   ROLES                  VERSION        RUNTIME
k3s-srv-1   Ready       control-plane,worker   v1.37.9+k3s1   krun://2.2.0-k
```

### 4. 部署真实应用，验证内置 DNS-over-TCP 与 L7 Ingress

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
          command: ["/bin/sh","-c"]
          args: ["while true; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 23\\r\\nConnection: close\\r\\n\\r\\nHELLO_FROM_K3S_INGRESS\\n' | nc -l -p 8080; done"]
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

验证 Pod 运行状态、内置 DNS-over-TCP 解析以及真实流量经由内置 Ingress 直达容器：

```bash
kubectl --kubeconfig kubeconfig.yaml get pods

# 查询内置 RFC 1035 DNS-over-TCP（返回 Service ClusterIP，例如 10.43.0.10）
dig +tcp +short @127.0.0.1 -p 15353 web-svc.default.svc.cluster.local

# 经内置 L7 HTTP Ingress 访问运行中的真实容器
curl -H "Host: app.k3s.local" http://127.0.0.1:18080/
# -> HELLO_FROM_K3S_INGRESS
```

### 5. 加入第二个工作节点（`k3s agent`）

此版本需使用新数据目录并重新签发令牌。agent 的 --server 接受 HTTPS 主机地址和可选端口。注册前签发的令牌只能注册指定节点，注册成功后绑定节点 UID。为已有节点签发令牌时立即绑定 UID。删除节点前请先删除其 Pod 并等待清理，仍有分配时 API 返回 409。删除节点会同时撤销该名称的所有工作节点令牌。凭据过期或撤销后，agent 在下次心跳被拒时退出。

此例借用同机 server 的网关。要由 agent 自行托管，请省略端点参数并为 agent 设置独立的 `--data-dir`。不同网关之间尚无 Pod 路由。

```bash
# 签发带过期时间的 SHA-256 节点加入令牌
JOIN_TOK=$(./build/k3s token create --node k3s-worker-1 --data-dir ./k3s-data --role system:nodes --ttl 24h)

# 通过校验 CA 证书的 HTTPS 加入集群
./build/k3s agent --container-runtime-endpoint "$PWD/k3s-data/krun/cri.sock" \
  --server https://127.0.0.1:6443 \
  --ca-cert ./k3s-data/tls/server-ca.crt \
  --token "$JOIN_TOK" \
  --node k3s-worker-1 &

# 两个节点均显示 Ready，DaemonSet 会自动在两个节点各调度 1 个容器
kubectl --kubeconfig kubeconfig.yaml get nodes
```

---

## K3s · 控制面与执行路径

![K3s · 控制面与执行路径](docs/k3s-architecture.zh-CN.png)

[查看矢量图](docs/k3s-architecture.zh-CN.svg) · [架构说明](ARCHITECTURE.md)

### 磁盘状态目录结构（`--data-dir ./k3s-data`）

krun 单独管理镜像和沙箱。以下为 k3s 数据目录。

```text
k3s-data/
├── krun/                    # cri.sock, bin-*, 镜像和沙箱
├── state.db                 # SQLite WAL 数据库（全部 K8s 资源、RBAC、Outbox、租约）
├── server/                  # token, jwt-key
├── tls/
│   ├── server-ca.crt        # 集群根 CA 证书（ECDSA P-256，X.509v3）
│   ├── server-ca.key        # 集群根 CA 私钥
│   ├── serving.crt / .key   # API Server 叶证书（默认含 localhost、127.0.0.1 及 --tls-san）
│   └── client-admin.crt/.key# 管理员 mTLS 客户端证书（CN=system:admin, O=system:masters）
├── storage/                 # Local-Path PVC 挂载宿主机目录（<ns>_<pvc>_<uid>/）
├── snapshots/               # 在线崩溃一致性快照文件（etcd-snapshot save）
└── audit.jsonl              # 可选只追加 Kubernetes 审计日志（--audit-log）
```

---

## 支持的 Kubernetes 资源与实际行为

下表概述已实现的功能。本轮测试范围见[架构审计](CRI-AUDIT.zh-CN.md)。OpenAPI 端点只提供最小响应，缺少完整的资源验证模式。

| API 组 | 支持资源 | 实际运行行为 |
| :--- | :--- | :--- |
| **`v1`** | `Namespace`、`Node` | 命名空间级 PodSecurity 准入（`privileged\|baseline\|restricted`）、NodeLease 心跳与超时摘除、`kubectl get nodes` 服务端表格渲染 |
| **`v1`** | `Pod`、`pods/log`、`pods/status` | 单容器状态机（`Pending -> Scheduled -> Running -> Succeeded\|Failed -> Terminating -> Purged`）、`k3s.io/runtime-cleanup` Finalizer、容器日志拉取、PVC 挂载、远程 Agent CAS 状态上报 |
| **`v1`** | `ConfigMap`、`Secret` | 本地和独立 agent 均支持 `envFrom`。按 ConfigMap、Secret 的顺序各支持一项，可省略任一项。显式 `env` 优先。Secret 默认加密。密钥和密文同库，备份需保密。 |
| `networking.k8s.io/v1` | `NetworkPolicy` | 持久化规则，支持 PUT 与 JSON Merge Patch，尚未执行流量过滤。 |
| **`v1`** | `Service`、`Endpoints` | 自动分配 ClusterIP（`10.43.0.x`）、按标签选择器实时同步 Endpoints（含远程工作节点 Pod）、内置 DNS-over-TCP 解析 |
| v1 | PersistentVolumeClaim | local-path → CRI Mount |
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
./build/k3s secrets-encrypt rotate-keys --data-dir ./k3s-data

# 3. 集群运行期间在线热备份与灾难恢复（基于纯 SQL `VACUUM INTO`）
./build/k3s etcd-snapshot save --data-dir ./k3s-data --name ./backup.db
./build/k3s etcd-snapshot restore --db ./restored.db --name ./backup.db

```

## 验证与复测

[Linux x86_64 与 ARM64 全功能端到端验收计划](docs/linux-e2e.zh-CN.md)列出双端用例、独立覆盖率采集、跨机恢复、长稳和形式化验证要求。

make test 会在独立 krun 实例运行静态 Linux 客体。make e2e 在 Linux ARM64 上使用 kubectl 和 Alpine，make e2e-parity 通过 K3S_GO_ROOT 读取上游清单。前置条件与已知限制见[架构审计](CRI-AUDIT.zh-CN.md)。

macOS ARM64 构建后运行 `python3.12 -B tests/darwin_elf.py`。将 `K3S_GLIBC_LIB` 指向包含动态加载器和 libc 的 Linux ARM64 库目录，可加测 25 轮共享库加载和卸载。将 `K3S_ALPINE_TAR` 指向 ARM64 Alpine 3.10 镜像归档后，运行 `KRUN_BIN="$PWD/build/runtime/krun" python3.12 -B tests/volume_reclaim.py --managed` 验证内嵌运行时。外部 krun 仅用于导入镜像。

[Go K3s 对等验收](docs/go-parity.zh-CN.md)逐项追踪每种 Linux 架构的 432 个上游 Ginkgo 用例。原版 docker/network 套件已在 x86_64 和 ARM64 分别通过 5/5，Linux 安装脚本在两端均通过 docker/selinux 22/22。docker/basics 测试环境的两个 krun 节点均可就绪，但默认部署检查仍未通过。全量对等尚未通过。8 组本地清单测试和 GCC 行覆盖率单独统计。 另有 10 个上游断言在 K 环境中独立运行，涵盖版本混用及回退再升级前后的 DNS 查询。

`make coverage` 统计 Linux ARM64 上 GCC 映射到 `main.k` 和 `src/` 的代码行，分别报告真实集群与清单测试的覆盖行数、故障注入新增行数。CI 在发布前校验[覆盖率报告](benchmarks/coverage-linux-arm64.json)与源码摘要。统计范围不含 knix、krun 和第三方库。

make verify 执行六个冻结模型和二十五个扩展模型，覆盖清单读取中断、Service 监听端口归属、执行身份、运行时、证书发布、存储、节点写入、工作节点授权、状态上报、容器退出和 TCP 双向转发的 TLC 检查及变异测试。Z3 检查 Poly1305 算术、API 不变量、AArch64 分支位移、地址编码与寄存器替换。需要 Python 3、Z3、Java、TLA2TOOLS_JAR 和 Makefile 的 TLA_SKILL 目录下的验证脚本。模型结论限于给定的状态空间和假设。详见[架构说明](ARCHITECTURE.md)和[许可](LICENSE)。

### 本机 Service 发现

同一 KRun 网络内，显式选择 `storageClassName: k3s-endpoints` 的 PVC 可挂载同命名空间的 `endpoints.json`。控制器在 Endpoints 调谐后原子替换完整列表。顶层包含毫秒时间戳 `expiresMs` 和 Kubernetes v1 `endpoints` 列表。使用方在过期、缺失或解析失败时应停止转发。控制器最多发布 1 MiB 的快照，按 5 秒窗口续期，有效期为 10 至 15 秒。删除 Service 后下次完整快照会移除其记录。

这项本地扩展仅用于受信任的隔离工作负载。使用独占 PVC，保留文件名 `endpoints.json` 给控制器。它不提供透明 ClusterIP 转发、跨主机路由或 NetworkPolicy。
