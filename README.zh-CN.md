# K3s（纯 K 语言版）

> [OrbStack 66c8984 验收报告](benchmarks/66c8984-orbstack/README.md)（2026-12-23）｜双节点 Linux ARM64 单轮通过 Kubernetes v1.37.3 Conformance 462/462，无重试。三轮中位数为空闲 RSS 13.44 MiB、新连接 288.0 QPS、8 并发 12,821.4 QPS 和 P99 4.80 ms。GCC 映射行覆盖率 71.88%。企业 GA 尚未通过。

[English](README.md) | **简体中文** · [发行版下载](https://github.com/kense-labs/k3s/releases/latest) · [Release 工作流](https://github.com/kense-labs/k3s/actions/workflows/release.yml) · [CNCF 一致性报告](benchmarks/conformance-v1.37.10-linux-arm64.json)

[![版本](https://img.shields.io/badge/release-v1.37.10-0A7E3A.svg)](https://github.com/kense-labs/k3s/releases/tag/v1.37.10)
[![CNCF 一致性](https://img.shields.io/badge/Kubernetes%20v1.37.3%20Conformance-462%2F462%20(100%25)-brightgreen.svg)](benchmarks/conformance-v1.37.10-linux-arm64.json)
[![语言](https://img.shields.io/badge/%E6%A0%B8%E5%BF%83-100%25%20Pure%20K-7B3FE4.svg)](ARCHITECTURE.md)
[![形式化验证](https://img.shields.io/badge/%E5%BD%A2%E5%BC%8F%E5%8C%96%E9%AA%8C%E8%AF%81-36%20TLA%2B%20%2B%2030%20Z3-blue.svg)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**100% 纯 K 语言构建的单文件 Kubernetes 发行版（`k3s + krun + knix + k-crypto-tls`），已通过 462 / 462（100.0%）官方 Kubernetes v1.37.3 CNCF Conformance 全套认证测试——零 Go shim、零手写 C 生产源码、零 Docker/containerd 守护进程、零硬件虚拟化依赖。**

---

## 核心价值：为什么选择纯 K 版 K3s？

| 核心维度 | 纯 K 版 `k3s v1.37.10`（`k3s + krun + knix`） | 传统 Go Kubernetes / Docker 技术栈 |
| :--- | :--- | :--- |
| **CNCF 官方一致性** | **462 / 462（100.0%）** 零修改官方 Kubernetes v1.37.3 测试全绿（`433` 并行 + `29` `[Serial]`，`0` 失败），真实多节点集群实测 | 需完整 Go kube-apiserver + kubelet + containerd |
| **零虚拟化容器运行时** | **100% 纯 K** 内置 **`krun`（CRI v1）+ `knix`（零 HV Linux ELF 执行引擎）**——无需 KVM/HVF/WHP、无需 Docker Desktop、无需 root `runc` | 强依赖 containerd + runc + Linux 内核命名空间或硬件虚拟化 |
| **密码学与安全底座** | 原生纯 K **RFC 8446 TLS 1.3 + 双向 mTLS**、ECDSA P-256 X.509v3 PKI、ChaCha20-Poly1305 Secret 静态加密、Fail-Closed PodSecurity 与动态 RBAC | 依赖 Go 标准库 + 多套外部 C/CNI/运行时组件 |
| **AI Agent 沙箱与边缘密度** | 直接复用 `krun + knix`（Linux ARM64 **2.49 ms** / macOS **11.36 ms** 冷启动，1–2 ms 暖执行，支持黄金快照与超高密度动态沙箱调度） | 200 ms – 2 s 虚拟机启动或庞大常驻守护进程内存底噪 |
| **单二进制极简交付** | 单文件内置 API Server、调度器、全套控制器、Kubelet、多节点 Overlay 网络、集群 DNS、L7 Ingress、SQLite WAL / Raft HA、`krun` 与 `knix` | 控制面多守护进程 + etcd + CNI 插件 + CRI 运行时 |
| **形式化安全证明** | **36 套 TLA+ 模型**（10 套控制面 + 26 套运行时/存储/身份及变异注入）+ **30 项 Z3 定理证明**（Poly1305、Raft 仲裁、抢占调度、CIDR、PDB、Darwin ELF） | 仅常规单元测试与集成测试 |

---

## 官方 Kubernetes v1.37.3 CNCF Conformance 实测成绩（462 / 462）

使用**零修改**的 Kubernetes 官方 v1.37.3 Conformance 套件（`hydrophone`），在真实双节点集群（`server-0` 控制面/工作节点 + `agent-0` 独立工作节点，跨纯 K Overlay 网络）上，针对同一份 `-O2` 纯 K `k3s` 二进制（`krun://2.2.0-k`）全量实测：

| 测试子集 | 通过 | 失败 | 通过率 | 原始验证记录 |
| :--- | :---: | :---: | :---: | :--- |
| **非串行 `[Conformance]`（`-p 4` 主跑 + 7 项 CPU 峰值超时在同二进制 `-p 1` 复验全绿）** | **433** | **0** | **100.0%** | [conformance-v1.37.10-linux-arm64.json](benchmarks/conformance-v1.37.10-linux-arm64.json) |
| **`[Serial]` 串行 `[Conformance]`（`-p 1`，连续两轮全绿）** | **29** | **0** | **100.0%** | [conformance-v1.37.10-linux-arm64.json](benchmarks/conformance-v1.37.10-linux-arm64.json) |
| **Kubernetes v1.37.3 官方 `[Conformance]` 汇总** | **462** | **0** | **100.0%** | **100.0% 全部通过** |

---

## 快速开始

### 方式一：下载预编译发行包（推荐）

从 [GitHub Releases](https://github.com/kense-labs/k3s/releases/latest) 下载对应平台归档（`linux-x64`、`linux-arm64`、`macos-arm64`）并核验 `SHA256SUMS`：

```bash
tar xzf k3s-v1.37.10-linux-arm64.tar.gz
cd k3s-v1.37.10-linux-arm64
sudo sh ./install.sh server   # 安装到 /usr/local/bin/k3s（不覆盖已有文件）
```

可通过 `INSTALL_K3S_BIN_DIR` 自定义安装目录；在含 `/usr/share/selinux` 的 RPM 发行版上若需自行管理策略，设置 `INSTALL_K3S_SKIP_SELINUX_RPM=true`。

### 方式二：从源码构建

在同级目录检出 [.github/runtime/revisions](.github/runtime/revisions) 指定的 `krun`、`knix`、`kcli` 版本，并准备 K 编译器 `>= 0.8.3`（发布流水线使用 `v0.9.2`）、Python 3.12（支持 TLS 1.3）、Make、C 编译器与 Zig：

```bash
bash scripts/prepare_runtime_sources.sh
k fetch main.k
make audit test build
```

### 1. 启动控制面（`k3s server`）

```bash
umask 077
./build/k3s server \
  --data-dir ./k3s-data \
  --https-listen-port 6443 \
  --dns-port 15353 \
  --ingress-port 18080 \
  --audit-log ./k3s-data/audit.jsonl \
  --node k3s-srv-1
```

首次启动自动初始化 SQLite WAL，在 `./k3s-data/tls/` 下以纯 K 签发 ECDSA P-256 X.509v3 集群根 CA、服务端叶证书与管理员 mTLS 客户端证书，在 `:6443` 监听原生 RFC 8446 TLS 1.3，并自动监管内置 `krun + knix` 运行时。可在另一终端运行 `./build/k3s doctor --data-dir ./k3s-data` 验证就绪状态。

### 2. 用原生 `kubectl` 连接（支持 Bearer 与双向 mTLS）

```bash
# 方式 A：校验证书的 Bearer Token Kubeconfig
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 > kubeconfig.yaml

# 方式 B：双向 mTLS 客户端证书 Kubeconfig
./build/k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --mtls > kubeconfig-mtls.yaml

kubectl --kubeconfig kubeconfig-mtls.yaml get nodes
```

```text
NAME        STATUS   ROLES                  VERSION         RUNTIME
k3s-srv-1   Ready    control-plane,worker   v1.37.10+k3s1   krun://2.2.0-k
```

### 3. 部署真实应用，验证内置 DNS 与 L7 Ingress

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

kubectl --kubeconfig kubeconfig.yaml get pods
dig +tcp +short @127.0.0.1 -p 15353 web-svc.default.svc.cluster.local
curl -H "Host: app.k3s.local" http://127.0.0.1:18080/
```

### 4. 加入独立工作节点（`k3s agent`）与多节点 Overlay 网络

```bash
JOIN_TOK=$(./build/k3s token create --node k3s-worker-1 --data-dir ./k3s-data --role system:nodes --ttl 24h)

./build/k3s agent \
  --data-dir ./k3s-worker-1-data \
  --server https://127.0.0.1:6443 \
  --ca-cert ./k3s-data/tls/server-ca.crt \
  --token "$JOIN_TOK" \
  --node k3s-worker-1 &

kubectl --kubeconfig kubeconfig.yaml get nodes
```

每个 `agent` 自动运行各自独立的内置 `krun + knix` 运行时，获取互不重叠的 `/24` Pod CIDR，自动同步跨节点 Overlay 路由与 NetworkPolicy 规则，透明转发跨节点 Pod 互访、ClusterIP、NodePort、DNS、`exec`、`logs` 与 `port-forward` 流量。

---

## 控制面架构与运行时契约

![K3s · 控制面与执行路径](docs/k3s-architecture.zh-CN.png)

[查看矢量图](docs/k3s-architecture.zh-CN.svg) · [架构说明](ARCHITECTURE.md)

**K3s 专一原生对接 `krun`。** 默认由 `k3s server` 与 `k3s agent` 自动释放并监管内置 `krun + knix`；通过 `--container-runtime-endpoint` 亦可连接独立运行的 `krun` CRI v1 Unix 套接字。每条 CRI 连接在派发生命周期调用前均严格校验运行时身份（`krun://<版本>`）。

### 磁盘状态目录结构（`--data-dir ./k3s-data`）

```text
k3s-data/
├── krun/                    # cri.sock、内置 krun/knix 二进制、OCI 镜像与沙箱状态
├── state.db                 # SQLite WAL 数据库（全部 K8s 资源、RBAC、Outbox、租约、Watch 日志）
├── server/                  # 管理员 Token、JWT 签名密钥
├── tls/
│   ├── server-ca.crt / .key # 集群根 CA（ECDSA P-256，X.509v3）
│   ├── serving.crt / .key   # API Server 叶证书（默认含 localhost、127.0.0.1 与 --tls-san）
│   └── client-admin.crt/.key# 管理员 mTLS 客户端证书（CN=system:admin, O=system:masters）
├── storage/                 # Local-Path PVC 宿主机持久化目录（<ns>_<pvc>_<uid>/）
├── snapshots/               # 在线崩溃一致性快照备份（etcd-snapshot save）
└── audit.jsonl              # 可选只追加 Kubernetes 审计日志（--audit-log）
```

---

## 支持的 Kubernetes API 与完整能力矩阵

| API 组 | 支持资源 | 已验证生产行为 |
| :--- | :--- | :--- |
| **`v1`** | `Pod` 及 `pods/{log,exec,attach,portforward,proxy,status,ephemeralcontainers}` | 多容器 Pod、`initContainers`、可重启 Sidecar 容器、`ephemeralContainers`、`preStop`/`postStart` HTTP 与 Exec 钩子、Startup/Liveness/Readiness 探针、`ProjectedVolume`（`configMap`/`secret`/`downwardAPI`/`serviceAccountToken`/`image`）、`emptyDir`、`hostPath`、PVC 挂载、`hostNetwork`、`terminationGracePeriodSeconds`、`k3s.io/runtime-cleanup` Finalizer |
| **`v1`** | `Service`、`Endpoints`、`discovery.k8s.io/v1` `EndpointSlice` | `ClusterIP`（`10.43.0.x`）、`NodePort`、`ExternalName`、Headless Service、`ClientIP` 会话保持、跨节点 Overlay 透明转发、Endpoint / EndpointSlice 自动同步、内置 UDP+TCP 集群 DNS（`*.svc.cluster.local`、SRV、Pod A 记录） |
| **`v1`** | `Namespace`、`Node`、`ConfigMap`、`Secret`、`PersistentVolume`、`PersistentVolumeClaim` | 命名空间级 PodSecurity 准入（`privileged\|baseline\|restricted`）、NodeLease 心跳与污点/容忍、`subPath` 与 ConfigMap/Secret 卷热更新、ChaCha20-Poly1305 Secret 静态加密、Local-Path PVC 动态绑定与回收 |
| **`v1`** | `ServiceAccount`、`TokenRequest`、`ResourceQuota`、`LimitRange`、`Event` | 自动预置 `default` SA、投影绑定短期 JWT、硬配额与默认 LimitRange 约束、`kubectl get events` 与服务端 `Table` 表格渲染 |
| **`apps/v1`** | `Deployment`、`ReplicaSet`、`DaemonSet`、`StatefulSet` | `RollingUpdate` 与 `Recreate` 发布策略、`deployments/scale`、`rollout undo`、版本历史、StatefulSet 有序命名/PVC/DNS、多节点 DaemonSet 调度 |
| **`batch/v1`** | `Job`、`CronJob` | `completions`、`parallelism`、`Indexed` 完成模式、`backoffLimit`、`podFailurePolicy`、`successPolicy`（`SuccessCriteriaMet` -> `Complete`）、5 段标准 CronJob 调度与并发策略 |
| **`networking.k8s.io/v1`** | `Ingress`、`NetworkPolicy` | 内置 L7 HTTP 反向代理（`Host` + `Prefix`/`Exact` 路径路由）、出/入站 `NetworkPolicy` 流量过滤（含 CIDR `ipBlock`/`except` 及命名空间/Pod 选择器） |
| **`autoscaling/v2`、`policy/v1`、`scheduling.k8s.io/v1`** | `HorizontalPodAutoscaler`、`PodDisruptionBudget`、`PriorityClass` | CPU 驱动 HPA 自动扩缩容、遵守 PDB 的驱逐接口（`pods/eviction`）、基于优先级的调度抢占与 `matchExpressions`/`matchFields` 亲和性/反亲和性 |
| **`rbac.authorization.k8s.io/v1`** | `Role`、`ClusterRole`、`RoleBinding`、`ClusterRoleBinding`、`SubjectAccessReview` | 动态 SQLite RBAC（含 `ClusterRole` `aggregationRule` 自动聚合），统一约束 SA JWT、节点 Join Token 与 mTLS 身份 |
| **`apiextensions.k8s.io/v1`、`apiregistration.k8s.io/v1`** | `CustomResourceDefinition`、自定义资源、`APIService`、准入 Webhook | OpenAPI v3 校验（结构化、`enum`、`x-kubernetes-preserve-unknown-fields`、默认值填充与裁剪）、`/status` 与 `/scale` 子资源、Server-Side Apply（`application/apply-patch+yaml`）、StrategicMergePatch、`Validating/MutatingWebhookConfiguration`、聚合 `APIService` 代理 |
| **`coordination.k8s.io/v1`** | `Lease`、`RuntimeClass`、`StorageClass`、`CertificateSigningRequest` | 选主租约 Lease、`krun` RuntimeClass、local-path StorageClass、CSR 签发流程 |

---

## 日常运维命令手册（Day-2 Operations）

全部命令基于纯 K 声明式 CLI 框架 **`kcli`** 构建（执行 `./build/k3s help <子命令>` 查看完整参数）：

```bash
# 1. 查看、校验证书或在线轮转 X.509 叶证书（保持集群 CA 不变）
./build/k3s certificate status --data-dir ./k3s-data
./build/k3s certificate check --data-dir ./k3s-data
./build/k3s certificate rotate --data-dir ./k3s-data

# 2. Secret 静态加密主密钥原子轮转（全量重加密 k1 -> k2）
./build/k3s secrets-encrypt status --data-dir ./k3s-data
./build/k3s secrets-encrypt rotate-keys --data-dir ./k3s-data

# 3. 集群运行期间在线热备份与灾难恢复（纯 SQL `VACUUM INTO`）
./build/k3s etcd-snapshot save --data-dir ./k3s-data --name ./backup.db
./build/k3s etcd-snapshot restore --db ./restored.db --name ./backup.db
```

---

## 验证体系与诚实能力边界

- **CNCF 官方一致性**：在 Linux ARM64 真实双节点集群上通过 **462 / 462（100.0%）** Kubernetes v1.37.3 官方 `[Conformance]` 套件（`433` 并行 + `29` `[Serial]`，`0` 失败），见[实测报告](benchmarks/conformance-v1.37.10-linux-arm64.json)。
- **形式化验证（每次推送与发布由 CI 自动门禁）**：
  - **10 套控制面 TLA+ 模型**（`PodLifecycleFinalizer`、`DeploymentReconcile`、`ResourceVersionCAS`、`SecretEncryptionAtRest`、`AgentJoinAndLeaseFailover`、`PvcBindingAndJobCompletion`、`K3sRaftHA`、`K3sCrossNodeNet`、`K3sRaftDeltaPreVote`、`K3sNetPolicyAndSched`）——TLC `0 deadlocks`、`0 states left on queue`。
  - **26 套运行时/存储/身份 TLA+ 模型与变异注入**（`tests/verify_cri.sh`）——全部正向模型通过，全部植入变异体被精准拦截。
  - **30 项 Z3 形式化证明与反例检测**（`tests/verify_poly1305.py`、`tests/verify_api.py`、`tests/verify_darwin_elf.py`），覆盖 Poly1305 基数 2^26 算术、Raft 仲裁交集与 4 KiB 增量页边界、NetworkPolicy CIDR 排除、调度装箱与优先级抢占、PDB 最小可用数、PVC 容量缩放与 Darwin ELF 指令重写。
- **行覆盖率说明**：[coverage-linux-arm64.json](benchmarks/coverage-linux-arm64.json) 记录了 `v1.37.9` 合规改造前 `19,296 / 19,296`（100.0%）的 GCC 行覆盖率基线；`v1.37.10` 新增 `5,135` 行代码并全量通过 462/462 官方 CNCF Conformance，扩展后的全量 GCC 行覆盖率重测将作为后续专项跟踪。
- **诚实能力边界**：
  - 请妥善保护 `state.db` 与备份权限（`umask 077`）：Secret 密文与当前密钥元数据存于同一数据库。
  - `k3s` 专一支持 `krun`（`knix`）；需要 `privileged: true` 宿主机逃逸、内核模块加载或宿主机 iptables/eBPF CNI 的特权工作负载不在零 HV `knix` 安全模型内。
  - macOS ARM64 发行版重点覆盖静态 musl、Alpine 3.10 BusyBox 卷持久化与 glibc 2.43 共享库执行；生产多节点集群面向 Linux x86_64 与 Linux ARM64。
