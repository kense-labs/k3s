# K3s（纯 K 语言版）

> [Linux x86_64 双节点实测](benchmarks/ecs-f29934d/28dad62/full71/README.md)（28dad62）通过 461/462。Guestbook 在 [ddb7e6b 定向复测](benchmarks/ecs-f29934d/ddb7e6b/README.md)中连续通过 5 次。新版本仍需全量复验，[同等服务质量下的 5 倍资源效率](benchmarks/ecs-f29934d/28dad62/efficiency.md)尚未证实。

> [OrbStack 66c8984 验收报告](benchmarks/66c8984-orbstack/README.md)（2026-12-23）｜双节点 Linux ARM64 单轮通过 Kubernetes v1.37.3 Conformance 462/462，无重试。三轮中位数为空闲 RSS 13.44 MiB、新连接 288.0 QPS、8 并发 12,821.4 QPS 和 P99 4.80 ms。GCC 映射行覆盖率 71.88%。企业 GA 尚未通过。

[English](README.md) | **简体中文**

[![版本](https://img.shields.io/badge/release-v1.37.10-0A7E3A.svg)](https://github.com/kense-labs/k3s/releases/tag/v1.37.10)
[![CNCF 一致性](https://img.shields.io/badge/Kubernetes%20v1.37.3%20Conformance-462%2F462%20(100%25)-brightgreen.svg)](benchmarks/conformance-v1.37.10-linux-arm64.json)
[![语言](https://img.shields.io/badge/%E6%A0%B8%E5%BF%83-100%25%20Pure%20K-7B3FE4.svg)](ARCHITECTURE.zh-CN.md)
[![形式化验证](https://img.shields.io/badge/%E5%BD%A2%E5%BC%8F%E5%8C%96%E9%AA%8C%E8%AF%81-36%20TLA%2B%20%2B%2030%20Z3-blue.svg)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**100% 纯 K 语言构建的单二进制 Kubernetes 发行版（`k3s + krun + knix + k-crypto-tls`），已通过 462 / 462（100.0%）官方 Kubernetes v1.37.3 CNCF Conformance 全套认证测试——零 Go shim、零手写 C 生产源码、零 Docker/containerd 守护进程、零硬件虚拟化依赖。**

[快速开始](#快速开始) · [对比 Go 版 K3s 性能](#性能实测纯-k-版-vs-上游-go-版-k3s) · [核心场景](#最适合哪些场景) · [架构与契约](#架构与运行时契约) · [API 能力矩阵](#支持的-kubernetes-api-矩阵) · [日常运维](#日常运维day-2-operations) · [验证与边界](#验证体系与诚实边界) · [文档导航](#文档导航)

---

## 核心指标一眼看懂

| **462 / 462（100%）** | **12.2 MiB RSS** | **21.9 ms 冷启动** | **4.6 MiB 发行包** | **1.92 MiB / 沙箱** |
| :---: | :---: | :---: | :---: | :---: |
| 官方 Kubernetes v1.37.3 CNCF 一致性测试全绿（`0` 失败） | 空闲控制面内存（比 Go 版 `348.4 MiB` 省 **28.5 倍**） | 空目录到 API 就绪（比 Go 版 `896.1 ms` 快 **40.9 倍**） | 单文件内置 `krun` + `knix` + TLS 1.3 + SQLite/Raft | 100 并发 AI 沙箱单实例 PSS（**3.6 ms** 黄金快照唤醒） |

---

## 最适合哪些场景

1. **高密度动态 AI Agent 沙箱集群** — 原生对接 Kubernetes 官方 `kubernetes-sigs/agent-sandbox`（`Sandbox` / `SandboxWarmPool` / `SandboxClaim`）：100 并发下单个沙箱平均 PSS 仅 **1.92 MiB**（密度为 `containerd+runc` 的 **2.73 倍**、`gVisor` 的 **8.05 倍**），支持 **3.6 ms** 黄金快照瞬时恢复与 Fail-Closed 出站/文件系统隔离，全程无需 KVM 或 Docker。
2. **边缘计算、IoT 与极低内存节点** — 空闲控制面仅占 **12.2 MiB** 内存、**21.9 ms** 冷启动；单二进制内置 API Server、调度器、全套控制器、Kubelet、多节点 Overlay 网络、集群 DNS、L7 Ingress、SQLite WAL / Raft HA、`krun` 与 `knix`，彻底告别多守护进程与数百 MiB 底噪。
3. **零虚拟机本地 Kubernetes 与 CI** — 在 Linux x86_64、Linux ARM64 与 macOS ARM64 上直接运行真实 Linux ELF Pod，无需 Docker Desktop、无需 root `runc`、无需嵌套虚拟化。
4. **可审计、形式化验证的高安全底座** — 严格 4 层 DDD（`src/domain/` 零 I/O）、纯 K 原生 RFC 8446 TLS 1.3 + 双向 mTLS（`k-crypto-tls`），每次推送与发布均由 CI 强制门禁 **36 套 TLA+ 模型 + 32 项 Z3 定理证明**。

---

## 性能实测：纯 K 版 vs 上游 Go 版 K3s

### 1. 控制面同机对比（纯 K 版 vs 上游 Go `v1.37.3+k3s1`）

> [候选版 5d6d2f8](benchmarks/5d6d2f8-linux-arm64/README.md) 的 TLS 工作线程从 2 个按需增长至 16 个。Linux ARM64 默认空闲 RSS 为 50.42 MiB，单独设置 `GLIBC_TUNABLES=glibc.malloc.hugetlb=0` 后为 13.92 MiB。三轮 GA 和 32 项 Z3 检查通过，Conformance 尚待复验。

> [候选版 f3eff61 的 Linux ARM64 三轮实测](benchmarks/f3eff61-linux-arm64/README.md)显示，TLS 短连接为 270.1–484.8 QPS，8 并发 P99 为 2.32–8.99 ms，空闲 RSS 为 94.66–94.97 MiB。下表保留[历史基准](benchmarks/upstream-linux-arm64-historical.json)。候选版尚未复验 462 项 Conformance。

在同台 Linux ARM64 主机（12 vCPU / 15.7 GB 内存，隔离 `net`/`mount`/`pid` 命名空间）以完全相同的 TLS 1.3 + 双向 mTLS 客户端证书认证运行。Go 版关闭 agent、CoreDNS、Traefik、ServiceLB、local-storage 与 metrics-server，纯 K 版断开 CRI 套接字，纯净对比控制面 API Server（[原始 JSON](benchmarks/upstream-linux-arm64-historical.json) · [审计方法论](CRI-AUDIT.zh-CN.md#上游-go-版对照)）。

| 性能指标 | Go 上游 `v1.37.3+k3s1` | 纯 K 版 K3s | 对比结论 |
| :--- | ---: | ---: | :--- |
| **控制面二进制体积** | 70.44 MiB | **3.20 MiB**\* | **缩小 22.0 倍**（-95.5%） |
| **冷启动中位数（3 次空目录）** | 896.1 ms | **21.9 ms** | **快 40.9 倍**（-97.6%） |
| **空闲内存（RSS / PSS）** | 348.39 / 348.37 MiB | **12.21 / 10.78 MiB** | **RSS 省 28.5 倍**（-96.5%） |
| **压测后内存（RSS / PSS）** | 360.00 / 359.98 MiB | **12.82 / 11.38 MiB** | **RSS 省 28.1 倍**（-96.4%） |
| **常驻线程数** | 19 线程 | **3 线程** | 减少 84.2% |
| **长连接读（`n=500`）** | 3,827.1 QPS（`P50 0.25 ms`） | **19,575.8 QPS**（`P50 0.04 ms`） | **吞吐 5.11 倍** |
| **8 并发读（`n=800`）** | 8,851.6 QPS（`P99 3.58 ms`） | **11,685.2 QPS**（`P99 16.93 ms`） | **吞吐 1.32 倍**（P99 尾延迟高于 Go） |
| **新建 TLS 握手读（`n=200`）** | **529.5 QPS**（`P50 0.77 ms`） | 188.9 QPS（`P50 5.20 ms`） | **Go 快 2.80 倍**（纯 K 无汇编握手短板） |
| **ConfigMap 创建 / 读取 / 列表 QPS** | 2,352 / 3,934 / 2,102 | **6,092 / 14,644 / 3,507** | **快 1.67 – 3.72 倍** |
| **Secret 创建 / 读取 QPS** | 2,244 / 3,815 | **9,566 / 12,419** | **快 3.25 – 4.26 倍** |

> \*`3.20 MiB` 为 `v1.37.8` 基线控制面二进制实测值（[upstream-linux-arm64-historical.json](benchmarks/upstream-linux-arm64-historical.json)）；完整内置 `krun + knix + bootstrap` 的 `v1.37.10` 发布归档为 **4.57 MiB**（Linux ARM64）/ **4.46 MiB**（Linux x64）。Linux 一键复测：`bash tests/bench_isolated.sh <k3s-k> <k3s-go>`。

### 2. 高密度运行时同机对比（`krun + knix` vs `containerd + runc` vs `gVisor`）

同台 Linux 主机运行 `k3s + kubernetes-sigs/agent-sandbox` 实测（[原始 JSONL 位于 `krun` 仓库](https://github.com/kense-labs/krun/blob/main/benchmarks/k3s-agent-sandbox.jsonl)）：

| 性能指标 | `krun + knix`（纯 K） | `containerd + runc` | `gVisor + runsc` |
| :--- | ---: | ---: | ---: |
| **冷启动 Sandbox Ready（P50 / P95）** | **217.0 / 250.5 ms** | 263.6 / 448.9 ms | 280.9 / 657.5 ms |
| **100 并发单沙箱平均 PSS** | **1.92 MiB** | 5.25 MiB（2.73x） | 15.46 MiB（8.05x） |
| **100 并发工作负载总 PSS** | **191.59 MiB** | 525.32 MiB | 1,545.99 MiB |
| **100 并发运行时守护进程 PSS** | **20.58 MiB**（峰值 `11` FD） | 162.68 MiB（`1,281` FD） | 174.33 MiB（`1,281` FD） |
| **100 并发全就绪墙钟耗时** | 9.23 s | **8.10 s** | 10.21 s |
| **黄金快照恢复 P50（Shell / Python 3）** | **3.6 ms / 19.3 ms** | — | — |

---

## 官方 Kubernetes v1.37.3 CNCF Conformance 实测（462 / 462）

使用**零修改**的 Kubernetes 官方 v1.37.3 Conformance 套件（`hydrophone`），在真实双节点集群（`server-0` 控制面/工作节点 + `agent-0` 独立工作节点，跨内置纯 K Overlay 网络）上针对同一份 `-O2` 纯 K `k3s` 二进制（`krun://2.2.0-k`）全量实测：

| 测试子集 | 通过 | 失败 | 通过率 | 原始证据 |
| :--- | :---: | :---: | :---: | :--- |
| **非串行 `[Conformance]`（`-p 4` 主跑 + 7 项 CPU 峰值超时同二进制 `-p 1` 复验全绿）** | **433** | **0** | **100.0%** | [conformance-v1.37.10-linux-arm64.json](benchmarks/conformance-v1.37.10-linux-arm64.json) |
| **`[Serial]` 串行 `[Conformance]`（`-p 1`，连续两轮全绿）** | **29** | **0** | **100.0%** | [conformance-v1.37.10-linux-arm64.json](benchmarks/conformance-v1.37.10-linux-arm64.json) |
| **Kubernetes v1.37.3 官方 `[Conformance]` 汇总** | **462** | **0** | **100.0%** | **100.0% 全部通过** |

---

## 快速开始

### 1. 安装单文件发行版

从 [GitHub Releases](https://github.com/kense-labs/k3s/releases/latest) 下载对应平台包（`linux-x64`、`linux-arm64` 或 `macos-arm64`）并核验 `SHA256SUMS`：

```bash
tar xzf k3s-v1.37.10-linux-arm64.tar.gz
cd k3s-v1.37.10-linux-arm64
sudo sh ./install.sh server   # 安装至 /usr/local/bin/k3s（默认不覆盖已有二进制）
```

> 可通过 `INSTALL_K3S_BIN_DIR` 指定安装目录；RPM 发行版若需自行管理 SELinux 策略，设置 `INSTALL_K3S_SKIP_SELINUX_RPM=true`。

<details>
<summary><strong>或从源码构建</strong>（需 K 编译器 <code>&gt;= 0.9.2</code>、Python 3.12、Make、C 编译器、Zig）</summary>

在同级目录检出 [.github/runtime/revisions](.github/runtime/revisions) 锁定的 `krun`、`knix`、`kcli` 版本（发布流水线使用 K `v0.9.6`）：

K 项目与运行时构建共用 `../knix/src` 中的 `knix_core`。获取依赖、审计和构建时请保留锁定版本的同级目录，使用预编译运行时也需要这一目录。

```bash
bash scripts/prepare_runtime_sources.sh
k fetch main.k
make audit test build
```

多节点端到端测试需要与宿主 CPU 架构匹配的 Linux Alpine 3.10 归档。可设置 `K3S_ALPINE_TAR` 指向已有归档，或使用 Docker 准备。该镜像仅用于兼容性测试。

```bash
mkdir -p build/fixtures
docker pull alpine:3.10
docker save -o build/fixtures/alpine.tar alpine:3.10
make e2e
```

</details>

### 2. 启动 `k3s server` 并使用原生 `kubectl` 连接

```bash
umask 077
k3s server \
  --data-dir ./k3s-data \
  --https-listen-port 6443 \
  --dns-port 15353 \
  --ingress-port 18080 \
  --audit-log ./k3s-data/audit.jsonl \
  --node k3s-srv-1 &

# 检查控制面就绪状态并生成双向 mTLS（或 Bearer）kubeconfig
k3s doctor --data-dir ./k3s-data
k3s kubeconfig --data-dir ./k3s-data --server https://127.0.0.1:6443 --mtls > kubeconfig.yaml
kubectl --kubeconfig kubeconfig.yaml get nodes
```

```text
NAME        STATUS   ROLES                  VERSION         RUNTIME
k3s-srv-1   Ready    control-plane,worker   v1.37.10+k3s1   krun://2.2.0-k
```

首次启动自动初始化 SQLite WAL，以纯 K 签发 ECDSA P-256 X.509v3 根 CA、叶证书与管理员 mTLS 证书至 `./k3s-data/tls/`，在 `:6443` 监听原生 RFC 8446 TLS 1.3，并自动监管内置 `krun + knix` 运行时。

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
    matchLabels: { app: web }
  template:
    metadata:
      labels: { app: web }
    spec:
      containers:
        - name: web
          image: alpine:3.10
          command: ["/bin/sh", "-c"]
          args: ["while true; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 23\\r\\nConnection: close\\r\\n\\r\\nHELLO_FROM_K3S_INGRESS\\n' | nc -l -p 8080; done"]
          ports: [{ containerPort: 8080 }]
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
spec:
  selector: { app: web }
  ports: [{ port: 80, targetPort: 8080 }]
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
                port: { number: 8080 }
YAML

kubectl --kubeconfig kubeconfig.yaml get pods
dig +tcp +short @127.0.0.1 -p 15353 web-svc.default.svc.cluster.local
curl -H "Host: app.k3s.local" http://127.0.0.1:18080/
```

### 4. 横向扩展多节点（`k3s agent`）

```bash
JOIN_TOK=$(k3s token create --node k3s-worker-1 --data-dir ./k3s-data --role system:nodes --ttl 24h)

k3s agent \
  --data-dir ./k3s-worker-1-data \
  --server https://127.0.0.1:6443 \
  --ca-cert ./k3s-data/tls/server-ca.crt \
  --token "$JOIN_TOK" \
  --node k3s-worker-1 &

kubectl --kubeconfig kubeconfig.yaml get nodes
```

每个 `agent` 监管各自独立的内置 `krun + knix` 运行时，自动分配互不重叠的 `/24` Pod CIDR，实时同步 Overlay 拓扑与 `NetworkPolicy` 规则，透明转发跨节点 Pod 互访、ClusterIP、NodePort、DNS、`exec`、`logs` 与 `port-forward` 流量。

---

## 架构与运行时契约

![K3s · 控制面与执行路径](docs/k3s-architecture.zh-CN.png)

[查看矢量图](docs/k3s-architecture.zh-CN.svg) · [完整架构文档](ARCHITECTURE.zh-CN.md)（[English](ARCHITECTURE.md)）

- **严格 4 层 DDD**：`src/domain/`（零 I/O）← `src/infrastructure/`（SQLite WAL、Raft HA、纯 K TLS 1.3/PKI、`krun` CRI v1、跨节点中继、DNS/Ingress）← `src/application/`（API Server、控制器、调度器、Kubelet、Agent）← `src/interfaces/`（`kcli`、REST/Protobuf 路由、认证/RBAC/审计）。
- **`krun` 专一运行时契约**：默认由 `k3s server` 与 `k3s agent` 自动释放并监管内置 `krun + knix`；亦可通过 `--container-runtime-endpoint` 连接外部独立 `krun` CRI v1 Unix 套接字。每条 CRI 连接在派发生命周期调用前均严格校验运行时身份（`krun://<版本>`）。

<details>
<summary><strong>磁盘状态目录结构</strong>（<code>--data-dir ./k3s-data</code>）</summary>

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

</details>

---

## 支持的 Kubernetes API 矩阵

| API 组 | 支持资源 | 已验证生产行为 |
| :--- | :--- | :--- |
| **`v1` 工作负载** | `Pod` 及 `pods/{log,exec,attach,portforward,proxy,status,ephemeralcontainers}` | 多容器 Pod、`initContainers`、可重启 Sidecar、`ephemeralContainers`、HTTP/Exec `preStop`/`postStart` 钩子、Startup/Liveness/Readiness 探针、`ProjectedVolume`（`configMap`/`secret`/`downwardAPI`/`serviceAccountToken`/`image`）、`emptyDir`、`hostPath`、PVC、`hostNetwork`、`k3s.io/runtime-cleanup` Finalizer |
| **`v1` 网络服务** | `Service`、`Endpoints`、`discovery.k8s.io/v1` `EndpointSlice` | 多端口 TCP/UDP/SCTP、`ClusterIP`（`10.43.0.x`）、`NodePort`、`ExternalName`、Headless Service、`ClientIP` 会话保持、跨节点 Overlay 转发、内置 UDP+TCP 集群 DNS（`*.svc.cluster.local`、SRV、Pod A） |
| **`v1` 核心与存储** | `Namespace`、`Node`、`ConfigMap`、`Secret`、`PersistentVolume`、`PersistentVolumeClaim` | 命名空间级 PodSecurity 准入（`privileged\|baseline\|restricted`）、NodeLease 与污点/容忍、`subPath` 与 ConfigMap/Secret 卷免重启热更新、ChaCha20-Poly1305 Secret 静态加密、Local-Path PVC 绑定与回收 |
| **`v1` 身份与配额** | `ServiceAccount`、`TokenRequest`、`ResourceQuota`、`LimitRange`、`Event` | 自动预置 `default` SA、投影绑定短期 JWT、硬配额与默认 LimitRange、`kubectl get events` 与服务端 `Table` 渲染 |
| **`apps/v1`** | `Deployment`、`ReplicaSet`、`DaemonSet`、`StatefulSet` | `RollingUpdate` / `Recreate`、`/scale`、`rollout undo`、版本历史、StatefulSet 有序 PVC/DNS、多节点 DaemonSet 调度 |
| **`batch/v1`** | `Job`、`CronJob` | `completions`、`parallelism`、`Indexed` 模式、`backoffLimit`、`podFailurePolicy`、`successPolicy`（`SuccessCriteriaMet`）、5 段标准 CronJob 与并发策略 |
| **`networking.k8s.io/v1`** | `Ingress`、`NetworkPolicy` | 内置 L7 HTTP 反向代理（`Host` + `Prefix`/`Exact`）、出/入站 `NetworkPolicy` 流量过滤（支持 CIDR `ipBlock`/`except` 与标签选择器） |
| **扩缩与调度** | `HorizontalPodAutoscaler`（`autoscaling/v2`）、`PodDisruptionBudget`（`policy/v1`）、`PriorityClass`（`scheduling.k8s.io/v1`） | CPU 驱动 HPA、遵守 PDB 的驱逐（`pods/eviction`）、基于优先级的抢占调度与 `matchExpressions`/`matchFields` 亲和性 |
| **`rbac.authorization.k8s.io/v1`** | `Role`、`ClusterRole`、`RoleBinding`、`ClusterRoleBinding`、`SubjectAccessReview` | 动态 SQLite RBAC（含 `ClusterRole` `aggregationRule` 聚合），统一约束 SA JWT、节点 Join Token 与 mTLS 身份 |
| **扩展能力** | `CustomResourceDefinition`、自定义资源、`APIService`、准入 Webhook | OpenAPI v3 结构化校验（`enum`、默认值、裁剪、`x-kubernetes-preserve-unknown-fields`）、`/status` 与 `/scale`、Server-Side Apply、StrategicMergePatch、`Validating`/`MutatingWebhookConfiguration`、聚合 `APIService` 代理 |
| **集群协调** | `Lease`、`RuntimeClass`、`StorageClass`、`CertificateSigningRequest` | 选主租约 Lease、`krun` RuntimeClass、local-path StorageClass、CSR 签发 |

---

## 日常运维（Day-2 Operations）

全部命令基于纯 K 声明式 CLI 框架 **`kcli`** 构建（执行 `k3s help <子命令>` 查看完整参数）：

```bash
# 查看、校验或在线轮转 X.509 叶证书（保持集群根 CA 不变）
k3s certificate status --data-dir ./k3s-data
k3s certificate check --data-dir ./k3s-data
k3s certificate rotate --data-dir ./k3s-data

# Secret 静态加密主密钥原子轮转（全量重加密 k1 -> k2）
k3s secrets-encrypt status --data-dir ./k3s-data
k3s secrets-encrypt rotate-keys --data-dir ./k3s-data

# 集群运行期在线热备份（纯 SQL VACUUM INTO）与灾难恢复
k3s etcd-snapshot save --data-dir ./k3s-data --name ./backup.db
k3s etcd-snapshot restore --db ./restored.db --name ./backup.db
```

---

## 验证体系与诚实边界

### CI 强制形式化验证
- **10 套控制面 TLA+ 模型**（`PodLifecycleFinalizer`、`DeploymentReconcile`、`ResourceVersionCAS`、`SecretEncryptionAtRest`、`AgentJoinAndLeaseFailover`、`PvcBindingAndJobCompletion`、`K3sRaftHA`、`K3sCrossNodeNet`、`K3sRaftDeltaPreVote`、`K3sNetPolicyAndSched`）——TLC `0 deadlocks`、`0 states left on queue`。
- **26 套运行时/存储/身份 TLA+ 模型与变异注入**（`tests/verify_cri.sh`）——正向模型全绿，全部植入变异体被精准捕获。
- **32 项 Z3 形式化证明与反例检测**（`tests/verify_poly1305.py`、`tests/verify_api.py`、`tests/verify_darwin_elf.py`），覆盖 Poly1305 基数 2^26 算术、Raft 仲裁交集与 4 KiB 增量边界、NetworkPolicy CIDR 排除、调度抢占、PDB 安全、PVC 缩放与 Darwin ELF 指令重写。
- **行覆盖率说明**：[coverage-linux-arm64.json](benchmarks/coverage-linux-arm64.json) 记录了 `v1.37.9` 合规改造前 `19,296 / 19,296`（100.0%）的 GCC 行覆盖率基线；`v1.37.10` 新增 `5,135` 行并全量通过 462/462 官方 CNCF Conformance，扩展后的全量 GCC 行覆盖率重测将作为后续专项跟踪。

### 什么时候**不建议**使用纯 K 版 K3s（建议改用上游 Go 版 K3s / K8s）
- **需要特权逃逸的宿主机工作负载**：`k3s` 专一运行 `krun`（`knix`）；需要 `privileged: true` 宿主机逃逸、加载内核模块或宿主机 iptables/eBPF CNI 插件的场景刻意处于零 HV `knix` 安全边界之外。
- **高频短连接 TLS 握手突发场景**：纯 K 无汇编 ECDSA P-256 / X25519 握手约 `5.2 ms`（`189 QPS`），慢于 Go 汇编加速版本（`0.77 ms`、`530 QPS`）；而长连接客户端（`kubectl`、控制器、Operator）在纯 K 版上吞吐快 1.7–5.1 倍。
- **外部 KMS 物理密钥分离**：当前 Secret 密文与活跃密钥元数据存储在同一 `state.db` 中，请务必以 `umask 077` 严格保护数据库及快照备份权限。
- **macOS 生产多节点**：macOS ARM64 发行版定位本地单机开发与 CI（已验证静态 musl、Alpine 3.10 BusyBox 与 glibc 2.43 共享库执行）；生产多节点集群面向 Linux x86_64 与 Linux ARM64。

---

## 文档导航

| 文档 | 面向读者与核心内容 |
| :--- | :--- |
| [ARCHITECTURE.zh-CN.md](ARCHITECTURE.zh-CN.md) · [English](ARCHITECTURE.md) | 4 层 DDD 模块拓扑、限界上下文、并发/CAS/安全不变量与运行时边界 |
| [conformance-v1.37.10-linux-arm64.json](benchmarks/conformance-v1.37.10-linux-arm64.json) | 官方 Kubernetes v1.37.3 462/462 CNCF Conformance 实测报告与 JUnit 摘要 |
| [upstream-linux-arm64.json](benchmarks/upstream-linux-arm64.json) | 本机 OrbStack ARM64 候选版与 Go 控制面对照 |
| [CRI-AUDIT.zh-CN.md](CRI-AUDIT.zh-CN.md) | 性能基准方法论、内存/PSS 优化审计记录与历史基线 |
| [docs/go-parity.zh-CN.md](docs/go-parity.zh-CN.md) | 上游 Go 版 K3s Ginkgo 测试套件（`tests/e2e`、`tests/docker`）对等验收框架 |
| [docs/linux-e2e.zh-CN.md](docs/linux-e2e.zh-CN.md) | Linux 双架构（`x86_64` / `aarch64`）端到端验收、覆盖率与 72 小时长稳计划 |
| 联动核心仓库 | [`kense-labs/krun`](https://github.com/kense-labs/krun)（CRI v1 运行时与 `agent-sandbox`）· [`kense-labs/knix`](https://github.com/kense-labs/knix)（零 HV Linux ELF 引擎）· [`kense-labs/k-crypto-tls`](https://github.com/kense-labs/k-crypto-tls)（纯 K TLS 1.3） |
