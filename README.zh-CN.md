# K3s

[English](README.md) | **简体中文** · [发行版下载](https://github.com/kense-labs/k3s/releases/latest) · [Release 工作流](https://github.com/kense-labs/k3s/actions/workflows/release.yml)

**基于 K 语言的轻量级单二进制 Kubernetes 发行版。**

> **100% 纯 K 语言实现（0 个 C 文件 · 0 OpenSSL 依赖）· 1.0 MiB 体积 · 22–25 MiB 内存 · 57 ms 冷启动 · 纯 K TLS 1.3 与 mTLS · TLA+ 形式化证明 · 零 GC**

传统 Kubernetes 控制面还没跑第一个业务容器，就先吃掉数百 MB 内存与数十 MB 二进制体积。**K3s** 采用 **100% 纯 K 语言**，基于 **KBoot 四层 DDD**、**SQLite WAL**、**纯 K RFC 8446 TLS 1.3 / ECDSA P-256 PKI** 与 **Kiri** 从第一性原理构建：交付一个约 1 MiB、**零 C 文件、零 OpenSSL 动态库依赖**的原生单文件二进制，开箱直连标准 `kubectl`，**57 ms** 完成全新 ECDSA P-256 证书签发与 TLS 1.3/mTLS 启动，并用 **6 份代码锚定 TLA+ 规约**从数学上证明了关键并发状态机的安全性。

---

## 核心价值

### 1. 体积缩小 70 倍、内存降低 15 倍、冷启动快 43 倍 —— 100% 纯 K 单文件
- Linux ARM64 Strip 后二进制仅 **1.00 MiB**（x86_64 仅 **1.16 MiB**，动态库**仅依赖 `libc.so.6` + `libm.so.6`**，零 `libssl`/`libcrypto`！）、常驻内存仅 **22–25 MiB**（零运行时 GC 停顿），对比上游 Go 版 K3s（70–78 MiB 二进制、345–439 MiB 内存）有数量级优势。
- 从空目录冷启动到原生 HTTPS API 就绪在 ARM64 上仅需 **56.7 ms**（x86_64 仅 **78.5 ms**）—— 包含用纯 K 实时生成 ECDSA P-256 根 CA、服务端叶证书与管理员 mTLS 客户端证书！
- **直接收益**：在 **64–128 MiB 边缘网关、工控机、高密度研发宿主机、或按单测拉起的 CI 沙箱**中直接运行完整的 `kubectl` 集群，彻底告别 OOM、OpenSSL 版本兼容噩梦与数秒启动等待。

### 2. 数学可证明的控制面正确性 —— 把“靠运气测不出来的竞态”消灭在设计层
- 生产级集群最致命的故障都藏在罕见并发缝隙里：`kubectl delete` 与 Kubelet 启动容器撞车、租约超时引发双控制器脑裂、并发 `PATCH` 静默丢更新、远程节点延迟上报制造僵尸容器、或 Secret 明文意外落盘。
- 本项目将上述 **6 个核心状态机全部写成代码锚定（`ddc5a0a1f0af`）的 TLA+ 规约**，在基础规模与 `+1` 规模下穷尽验证，且 **20/20 条不变量全部通过人工故障变异体测试（`able-to-fail`）**、**0 死锁**、**0 逃生舱口**。
- **直接收益**：孤儿容器、副本超发、写冲突丢失与 Secret 明文泄露由模型检验兜底，而不只靠集成测试碰运气。

### 3. 真正零外部组件的纯 K 单二进制 —— 干掉 Sidecar 与 OpenSSL 依赖
- 无需 etcd 集群，无需 OpenSSL `libssl.so`，无需外挂 TLS 代理，无需再跑一个吃 50 MiB 内存的 CoreDNS Pod，也无需再跑一个吃 150 MiB 内存的 Traefik/NGINX Ingress Pod。
- 一个纯 K 进程内直接集成 **RFC 8446 TLS 1.3 + mTLS（`TLS_CHACHA20_POLY1305_SHA256`、X25519、ECDSA P-256）**、**X.509v3 自动签发与证书轮转**、**Secret 静态加密与在线密钥轮转（`k1 -> k2`）**、**RFC 1035 DNS-over-TCP Service DNS**、**L7 HTTP Ingress**、**Local-Path PVC**、**多节点 `k3s agent`** 以及 **SQLite WAL 在线崩溃一致性快照（纯 SQL `VACUUM INTO`）**，所有状态收敛在单一 `--data-dir` 目录内。
- **直接收益**：拷一个 ~1 MiB 文件（除 libc/libm 外零外部动态库）、敲一条命令，就拥有带完整 Day-2 运维能力的集群。

### 4. 可读、可审计、编译器强制守边界的纯 K 代码库
- 全仓仅 **10,724 行 K 代码**（`src/` + `tests/`，外加 3,100 行内嵌纯 K `cordis_cli` 与 `k-crypto-tls`，**0 个 `.c` 文件**），严格遵循 **KBoot 四层 DDD 架构**，每次构建由 `k audit` 强制门禁确保 `src/domain/` **零 I/O**。
- 采用 K 最佳实践声明式 **`cordis_cli`**、K 结构化并发（`task_scope` + `channel`），并与 **Kiri** 容器运行时（`/kiri/wake` + `X-Kiri-Op`）原生打通。
- **直接收益**：任何系统工程师都能在**一个下午内**读完、审计、形式化验证并安全扩展整套 Kubernetes 控制面，而不是面对几十万行盘根错节的依赖树。

### 最适合的落地场景

| 应用场景 | 为什么选择 K3s（100% 纯 K 版） |
| :--- | :--- |
| **边缘计算 / IoT / 工控设备（64–256 MiB 内存）** | 把 85% 以上宝贵内存留给业务负载，且零 OpenSSL / 外部运行库依赖地狱。 |
| **极速临时 CI 与集成测试集群** | **57 ms** 拉起隔离的 TLS 1.3 + mTLS 多节点真集群，跑完销毁 **0 孤儿容器残留**。 |
| **高安全、强审计交付场景** | 100% 纯 K 内存安全 TLS 1.3/mTLS、Secret 0 明文落盘、只追加审计 JSONL，附带 TLA+ 形式化证明。 |
| **K 生态企业级工程范本** | 完整展示 100% 纯 K 语言 + KBoot 四层 DDD + Cordis CLI + 纯 K TLS 1.3 + Kiri 运行时的生产级落地。 |

---

## 与 Go 版本 K3s（`v1.37.3+k3s1`）的双架构真实性能全面对比

以下所有数据均使用同一份可复现压测脚本 [`tests/bench_vs_go_k3s.py`](tests/bench_vs_go_k3s.py) 在**两台真实 Linux 环境（x86_64 物理服务器 + ARM64 虚拟机）**上同台实测：
- **协议完全一致**：双方均使用 **原生 TLS 1.3 + 双向 mTLS 客户端证书鉴权**，且均开启 **Secret 静态加密**（Go 版显式开启 `--secrets-encryption`）。
- **对 Go 版最友好的保守基线**：Go K3s 运行在**最轻量控制面单进程 SQLite 模式**（`--disable-agent --disable coredns --disable traefik --disable servicelb --disable local-storage --disable metrics-server`），而 K3s（100% 纯 K 版）**全量开启所有企业子系统**（纯 K TLS 1.3/mTLS、内置 DNS-over-TCP、内置 L7 Ingress、Audit JSONL 审计日志）。

### 1. Linux x86_64 物理服务器实测（`Ubuntu 24.04.5 LTS`，Intel Xeon Gold 5418Y · 96 vCPU · 503 GiB 内存）

原始数据：[`tests/bench_toyou_x86_64.json`](tests/bench_toyou_x86_64.json)

| 性能指标（`linux/x86_64`） | K3s（100% 纯 K） | Go K3s `v1.37.3+k3s1`（最轻量模式） | 提升倍数 / 节省比例 |
| :--- | ---: | ---: | :---: |
| **Strip 后二进制体积** | **1.16 MiB**（`1,218,928 B`，仅依赖 `libc+libm`） | **77.9 MiB**（`81,653,922 B`） | **小 67.0×** |
| **冷启动中位数（含全新 PKI + HTTPS 200）** | **78.5 ms**（最快 **77.8 ms**） | **3,389.9 ms** | **快 43.2×** |
| **空闲内存（PSS / RSS）** | **22.31 MiB / 25.18 MiB** | **370.15 MiB / 370.16 MiB** | **PSS 省 16.6× / RSS 省 14.7×** |
| **压测后峰值内存（PSS / HWM）** | **23.02 MiB / 25.89 MiB** | **438.74 MiB / 438.75 MiB** | **PSS 省 19.1× / HWM 省 16.9×** |
| **操作系统线程数** | **6** | **102** | **少 17.0×** |
| **磁盘 `--data-dir` 占用** | **4.90 MiB** | **3.14 GiB**（`3,366 MiB`） | **小 655×** |
| **长连接读（1 线程，500× `GET /namespaces`）** | **1,550.5 req/s**（`p50 0.50 ms`, `p99 0.71 ms`） | **268.9 req/s**（`p50 3.02 ms`, `p99 29.97 ms`） | **QPS 高 5.8× · p99 低 42.2×** |
| **并发长连接读（8 线程，800× `GET /namespaces`）** | **2,516.6 req/s**（`p50 2.14 ms`, `p99 5.02 ms`） | **545.7 req/s**（`p50 3.93 ms`, `p99 109.20 ms`） | **QPS 高 4.6× · p99 低 21.8×** |
| **全新 TLS 握手读（1 线程，200 次）** | **54.8 req/s**（`p50 18.82 ms`, `p99 21.46 ms`） | **90.9 req/s**（`p50 6.71 ms`, `p99 100.33 ms`） | **p99 低 4.7×**（纯 K 软件 P-256 vs AVX2 汇编） |
| **ConfigMap 写入（100 POST，长连接）** | **1,250.7 req/s**（`p50 0.63 ms`, `p99 0.80 ms`） | **227.7 req/s**（`p50 4.15 ms`, `p99 9.55 ms`） | **QPS 高 5.5× · p99 低 11.9×** |
| **ConfigMap 单点读（100 GET，长连接）** | **2,182.5 req/s**（`p50 0.46 ms`, `p99 0.54 ms`） | **329.6 req/s**（`p50 3.03 ms`, `p99 3.59 ms`） | **QPS 高 6.6× · p99 低 6.6×** |
| **ConfigMap 列表查询（50 LIST，100 条）** | **372.9 req/s**（`p50 2.34 ms`, `p99 3.34 ms`） | **239.2 req/s**（`p50 4.18 ms`, `p99 4.81 ms`） | **QPS 高 1.6× · p99 低 1.4×** |
| **加密 Secret 写入（50 POST，静态加密）** | **1,069.7 req/s**（`p50 0.69 ms`） | **241.4 req/s**（`p50 4.09 ms`） | **QPS 高 4.4× · p50 低 5.9×** |
| **加密 Secret 读取（50 GET，实时解密）** | **2,157.9 req/s**（`p50 0.46 ms`, `p99 0.57 ms`） | **335.5 req/s**（`p50 2.96 ms`, `p99 3.24 ms`） | **QPS 高 6.4× · p99 低 5.7×** |

### 2. Linux ARM64 虚拟机实测（`openKylin Server 3.0`，UTM Apple Virtualization · 4 vCPU · 7.7 GiB 内存）

原始数据：[`tests/bench_utm_arm64.json`](tests/bench_utm_arm64.json)

| 性能指标（`linux/arm64`） | K3s（100% 纯 K） | Go K3s `v1.37.3+k3s1`（最轻量模式） | 提升倍数 / 节省比例 |
| :--- | ---: | ---: | :---: |
| **Strip 后二进制体积** | **1.00 MiB**（`1,052,200 B`，仅依赖 `libc+libm`） | **70.4 MiB**（`73,859,234 B`） | **小 70.2×** |
| **冷启动中位数（含全新 PKI + HTTPS 200）** | **56.7 ms**（最快 **29.9 ms**） | **1,452.0 ms** | **快 25.6×** |
| **空闲内存（PSS / RSS）** | **22.63 MiB / 24.24 MiB** | **345.60 MiB / 345.61 MiB** | **PSS 省 15.3× / RSS 省 14.3×** |
| **压测后峰值内存（PSS / HWM）** | **23.19 MiB / 24.80 MiB** | **404.74 MiB / 404.93 MiB** | **PSS 省 17.5× / HWM 省 16.3×** |
| **操作系统线程数** | **6** | **12** | **少 2.0×** |
| **磁盘 `--data-dir` 占用** | **4.90 MiB** | **2.95 GiB**（`3,170 MiB`） | **小 617×** |
| **长连接读（1 线程，500× `GET /namespaces`）** | **3,431.1 req/s**（`p50 0.26 ms`, `p99 0.50 ms`） | **860.3 req/s**（`p50 1.15 ms`, `p99 1.77 ms`） | **QPS 高 4.0× · p99 低 3.5×** |
| **并发长连接读（8 线程，800× `GET /namespaces`）** | **5,678.7 req/s**（`p50 0.89 ms`, `p99 3.34 ms`） | **2,119.9 req/s**（`p50 1.79 ms`, `p99 67.83 ms`） | **QPS 高 2.7× · p99 低 20.3×** |
| **全新 TLS 握手读（1 线程，200 次）** | **143.2 req/s**（`p50 6.98 ms`, `p99 7.10 ms`） | **138.6 req/s**（`p50 4.49 ms`, `p99 100.36 ms`） | **QPS 高 1.03× · p99 低 14.1×** |
| **ConfigMap 写入（100 POST，长连接）** | **2,036.8 req/s**（`p50 0.41 ms`, `p99 0.52 ms`） | **538.3 req/s**（`p50 1.74 ms`, `p99 3.23 ms`） | **QPS 高 3.8× · p99 低 6.2×** |
| **ConfigMap 单点读（100 GET，长连接）** | **3,942.6 req/s**（`p50 0.24 ms`, `p99 0.32 ms`） | **866.2 req/s**（`p50 1.12 ms`, `p99 2.22 ms`） | **QPS 高 4.6× · p99 低 6.9×** |
| **ConfigMap 列表查询（50 LIST，100 条）** | **832.8 req/s**（`p50 1.19 ms`, `p99 1.29 ms`） | **146.0 req/s**（`p50 1.76 ms`, `p99 100.22 ms`） | **QPS 高 5.7× · p99 低 77.7×** |
| **加密 Secret 写入（50 POST，静态加密）** | **2,394.4 req/s**（`p50 0.39 ms`, `p99 0.55 ms`） | **648.1 req/s**（`p50 1.55 ms`, `p99 2.17 ms`） | **QPS 高 3.7× · p99 低 3.9×** |
| **加密 Secret 读取（50 GET，实时解密）** | **3,865.0 req/s**（`p50 0.24 ms`, `p99 0.35 ms`） | **930.3 req/s**（`p50 1.11 ms`, `p99 1.44 ms`） | **QPS 高 4.2× · p99 低 4.1×** |

> **关键数据洞察**：即便完全脱离 OpenSSL 与汇编加速、采用 **100% 纯 K TLS 1.3 + ECDSA P-256 密码学实现**，K3s 冷启动依然快 **25.6×–43.2×**（**56.7–78.5 ms**）、内存省 **15×–19×**（**22–25 MiB** vs 345–439 MiB）、二进制小 **67×–70×**，且在长连接读、并发读、ConfigMap 与加密 Secret 全链路吞吐上领先 Go K3s **1.6×–6.6×**，全程零 GC 尾延迟毛刺。

### 3. 供应链、架构与功能取舍对比

| 对比维度 | K3s（100% 纯 K） | 上游 Go 版 K3s（`k3s-go`） |
| :--- | :--- | :--- |
| **核心源码规模** | **26 个 `.k` 文件（10,724 行）** + **0 个 `.c` 文件** + **6 份 `.tla`（722 行）**（+ 3,100 行内嵌纯 K `cordis` 与 `k-crypto-tls`） | **345 个 `.go` 文件（62,115 行）** + 完整上游 `k8s.io/kubernetes` |
| **外部依赖数量** | **3 个纯 K 包**（`kboot`、`cordis_cli`、`crypto_tls`）；**零 OpenSSL**，动态库仅链接 `libc` + `libm` | **470 个 `go.mod` 模块依赖** |
| **架构分层** | 严格 **KBoot 四层 DDD**（`k audit` 强制门禁保证 `src/domain/` **零 I/O**） | 封装上游 Kubernetes 的单体 Go 代码结构 |
| **状态存储** | **SQLite WAL** + 单调 `k3s_seq` + 乐观锁 CAS + 事务性 Outbox + 纯 SQL `VACUUM INTO` 在线热备 | 内嵌 **etcd**（多主 Raft）或 **kine**（SQLite/MySQL/PostgreSQL） |
| **TLS 与 PKI** | **100% 纯 K RFC 8446 TLS 1.3 + 可选 mTLS**（`TLS_CHACHA20_POLY1305_SHA256`、X25519、ECDSA P-256）+ 自动 X.509v3 PKI | Go `crypto/tls` + `dynamiclistener` + `k3s certificate rotate` |
| **Secret 静态加密** | 默认强制 `k3s:enc:v1` HMAC-CTR+EtM 加密 + 原子在线密钥轮转（`k1 -> k2`） | 可选 `--secrets-encryption`（AES-CBC / Secretbox） |
| **DNS 与 L7 Ingress** | **纯 K 进程内置** RFC 1035 DNS-over-TCP + L7 HTTP Ingress（**0 额外系统 Pod**） | 额外运行 **CoreDNS** 与 **Traefik** 系统 Pod |
| **容器运行时** | **Kiri** Unix Socket 线协议（`/kiri/wake` + `X-Kiri-Op` + OCI/Docker API） | 内嵌 **`containerd`** + CRI |
| **CLI 命令行引擎** | 声明式强类型 **`cordis_cli`**（`--help`、`doctor`、`bash`/`zsh`/`fish`） | `urfave/cli` |
| **工作负载与 API 覆盖** | Pod、滚动 Deployment、DaemonSet、Job、CronJob、Service、Endpoints、Local-Path PVC、Ingress、SA `TokenRequest`、动态 RBAC、ResourceQuota、CRD/自定义资源、Event、PSA、审计 JSONL | 完整上游 Kubernetes API（含 StatefulSet、NetworkPolicy、CSI、Helm Controller 等） |
| **多节点与高可用** | 单主 `k3s server` + 多节点 `k3s agent`（纯 K 校验 TLS 1.3 + SHA-256 加入令牌）+ `VACUUM INTO` 热备 | 多主嵌入式 etcd HA + 多工作节点 |
| **跨主机容器网络** | 内置 DNS-over-TCP + L7 Ingress 直连容器 IP（**不含内核态 CNI/VXLAN/iptables**） | 完整 CNI（**Flannel** VXLAN/WireGuard）+ `kube-proxy` iptables/ipvs |
| **正确性验证等级** | **6 份代码锚定 TLA+ 形式化证明**（20/20 不变量、20/20 变异体击杀、0 逃生舱口）+ 3 轮真机 E2E | Go 单元、集成与 E2E 测试（无 TLA+ 形式化模型检验） |
| **开源协议** | **MIT** | Apache-2.0 |

**如何选型：**
- 优先选 **K3s（K 语言版）**：当你最看重 **~1 MiB 体积、~25 MiB 内存、57 ms 极速冷启动、零 C / 零 OpenSSL 依赖、稳定亚毫秒 p99 延迟、零 Sidecar 系统 Pod、可读可审计纯 K 代码以及 TLA+ 数学级并发正确性证明**（边缘/IoT 设备、极速 CI 临时集群、高安全审计控制面、K 生态基础设施）。
- 优先选 **Go 版 K3s**：当你需要多主 Raft 高可用、开箱即用的跨主机 Flannel/Calico CNI 覆盖网络、Helm Chart 控制器、StatefulSet 或第三方 CSI 存储插件时。

---

## 60 秒快速上手

### 下载预编译发行版（内置 `k3s v1.37.5` + 独立伴生命令 `kact v0.3.1`）

从 [Releases](https://github.com/kense-labs/k3s/releases/latest) 下载对应平台压缩包（`macos-arm64`、`linux-x64` 或 `linux-arm64`）及 `SHA256SUMS`：

```bash
bundle=k3s-v1.37.5-macos-arm64
grep -F "  $bundle.tar.gz" SHA256SUMS | shasum -a 256 -c -
tar -xzf "$bundle.tar.gz"
install -m 755 "$bundle/k3s" "$bundle/kact" "$HOME/.local/bin/"
k3s version && kact --version && k3s kact --version
```

### 环境要求

- **K 编译器**（`>= 0.4.0`，已通过 [K v0.4.1](https://github.com/kense-labs/klang/releases/tag/v0.4.1) 验证；若不在 `PATH` 中可传 `K=/path/to/k`）。所有纯 K 依赖包（`kboot-*`、`cordis_cli`、`k-crypto-tls`）均已内置于 `vendor/`，仓库可完全独立构建 —— **无需安装 OpenSSL！**
- **容器运行时 Socket**：Kiri 守护进程、Docker Engine，或 macOS 上的 OrbStack（`~/.orbstack/run/docker.sock`）
- **`kubectl`**（已基于 `kubectl v1.37.0` 全量实测）

### 1. 编译并执行环境自检

```bash
make lock audit test build
# 可选：拉取并校验 SHA-256，将独立伴生命令 kact (v0.3.1) 同捆到 build/k3s 同目录
make bundle-kact
./build/k3s doctor
```

同捆后（`build/k3s` + `build/kact`），既可以直接使用独立的 `kact` 命令（`./build/kact up` / `./build/kact down`），也可以通过 `./build/k3s kact ...` 透传全部参数调用（如 `./build/k3s kact up`、`./build/k3s kact --version`）。

实际输出：

```text
k3s doctor — v1.37.5+k3s1 (KBoot DDD Enterprise GA + Native TLS 1.3 + Kiri Runtime)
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

首次启动时，`k3s server` 会自动初始化 SQLite WAL 数据库，在 `./k3s-data/tls/` 下使用纯 K 签发 ECDSA P-256 X.509v3 集群根 CA（`server-ca.crt`）、服务端叶证书和管理员 mTLS 客户端证书，并在 `127.0.0.1:6443` 上直接监听纯 K RFC 8446 TLS 1.3。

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
k3s-srv-1   Ready    control-plane,worker   v1.37.5+k3s1   kiri-docker://29.8.2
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
    KCTL["kubectl / k3s agent<br/>(Bearer / SA JWT / mTLS)"] -->|TLS 1.3 :6443| TLS["纯 K RFC 8446 TLS 1.3 + mTLS<br/>8 协程 task_scope · 清洗伪造 X-K3s-* / 注入认证 CN+Org"]
    DIG["DNS 客户端"] -->|TCP :15353| DNS["内置纯 K RFC 1035 DNS-over-TCP<br/>*.svc.cluster.local -> ClusterIP"]
    HTTP["HTTP 客户端"] -->|HTTP :18080| ING["内置纯 K L7 HTTP Ingress<br/>Host + Path -> 真实容器 IP"]

    TLS -->|进程内直调（零回环转发）| IF["接口层 (src/interfaces)<br/>k8s_router · enterprise_router<br/>auth_middleware · k8s_format"]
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

以下全部 API 均通过真实 `kubectl v1.37.0` 端到端验证（服务端原生提供 OpenAPI v2 Protobuf 与 v3，**无需 `--validate=false`**）：

| API 组 | 支持资源 | 实际运行行为 |
| :--- | :--- | :--- |
| **`v1`** | `Namespace`、`Node` | 命名空间级 PodSecurity 准入（`privileged\|baseline\|restricted`）、NodeLease 心跳与超时摘除、`kubectl get nodes` 服务端表格渲染 |
| **`v1`** | `Pod`、`pods/log`、`pods/status` | 完整状态机（`Pending -> Scheduled -> Running -> Succeeded\|Failed -> Terminating -> Purged`）、`k3s.io/kiri-cleanup` Finalizer、容器日志拉取、PVC 挂载、远程 Agent CAS 状态上报 |
| **`v1`** | `ConfigMap`、`Secret` | `envFrom` 环境变量注入；Secret 落盘强制使用 `k3s:enc:v1:<kid>:<nonce>:<ct>:<hmac>` 加密，SQLite / WAL / 审计日志中 **0 明文、0 Base64 泄露** |
| **`v1`** | `Service`、`Endpoints` | 自动分配 ClusterIP（`10.43.0.x`）、按标签选择器实时同步 Endpoints（含远程工作节点 Pod）、内置 DNS-over-TCP 解析 |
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

# 3. 集群运行期间在线热备份与灾难恢复（基于纯 SQL `VACUUM INTO`）
./build/k3s etcd-snapshot save --data-dir ./k3s-data --name ./backup.db
./build/k3s etcd-snapshot restore --db ./restored.db --name ./backup.db

# 4. 生成 Shell 自动补全脚本（支持 bash / zsh / fish）
./build/k3s completion zsh > _k3s
```

---

## 全面端到端测试与集成测试体系

每次发布前必须全量通过 **4 套 K 语言测试套件（`make test`）** 与 **3 轮完全隔离的多节点真机 E2E 回归（`make e2e`）** —— 全程直连真实 `kubectl v1.37.0`（无 `--validate=false`，无外部 TLS 代理）与经 Kiri 协议调度的真实容器。

### 1. K 语言自动化测试套件（`make test` — 4/4 PASS，耗时 3.55 s）

| 测试套件 | 覆盖范围与关键断言 | 实测结果 |
| :--- | :--- | :---: |
| [`tests/test_domain.k`](tests/test_domain.k) | 纯领域层不变量（零 I/O）：RFC 1123 标签校验、PSA `restricted` 拦截、Pod Finalizer 状态机、Deployment 副本差值、Secret `k3s:enc:v1:` 前缀门禁、Kiri 容器命名与载荷构造 | PASS（148 ms） |
| [`tests/test_application.k`](tests/test_application.k) | SQLite WAL 全量 CQRS 事务：Namespace/Node/Pod/Deployment/ConfigMap/Secret/Service CRUD、乐观锁 CAS `409 Conflict`、租约围栏调谐、Secret HMAC-SHA256 加解密与篡改拒绝 | PASS（412 ms） |
| [`tests/test_enterprise.k`](tests/test_enterprise.k) | 企业特性集成：动态 RBAC 角色/绑定、SA JWT `TokenRequest`、ResourceQuota `403`、DaemonSet、Job `Complete`/`Failed` 与 `backoffLimit`、5 段 CronJob 匹配器、1 对 1 PVC 绑定、CRD + 自定义对象、Secret 在线密钥轮转（`k1 -> k2`）、纯 K ECDSA P-256 PKI 签发与轮转 | PASS（151 ms） |
| [`tests/test_kiri_live.k`](tests/test_kiri_live.k) | 真实 Kiri Unix Socket 容器全生命周期：`/kiri/wake`、创建容器、启动、Inspect IP/状态、日志读取、停止与强制清理（0 残留容器） | PASS（2,812 ms） |

### 2. 多节点真机企业级 E2E 套件（`tests/run_live_kiri_e2e.sh` — 14 阶段 × 3 轮隔离运行）

每轮独立分配隔离端口（`https`/`http`/`dns`/`ingress`）、全新 `--data-dir`、Kiri 协议审计代理、真实 `k3s server` 与通过 HTTPS 加入的远程 `k3s agent`：

| 阶段 | 真实 `kubectl v1.37.0` + 真实容器验证内容 | 严格验收标准 |
| :---: | :--- | :--- |
| **1–2** | Kiri 协议审计代理 + `k3s doctor` + `k3s completion bash` | 代理就绪、`doctor` 输出 `[OK]`、自动补全脚本生成正常 |
| **3–4** | 纯 K RFC 8446 TLS 1.3 `k3s server` + Bearer 与 `--mtls` Kubeconfig | `kubectl version`（`v1.37.5+k3s1`）、**同时通过 Bearer 与 mTLS** 成功执行 `kubectl get nodes` 服务端表格渲染（无外部代理、零 OpenSSL） |
| **5** | 多节点加入：`k3s token create` + 远程 `k3s agent` 校验 HTTPS 注册 | `k3s-srv-<r>` 与 `k3s-worker-<r>` 双节点同时 `Ready` |
| **6** | 安全准入与多租户：PSA `restricted`、SA `TokenRequest` + 动态 RBAC、ResourceQuota | 特权 Pod 被拒；SA JWT 从 `403` -> 绑定 Role -> `GET 200 / DELETE 403`；配额 `hard.pods=1` 下第 2 个 Pod 返回 `403` |
| **7** | Secret 静态加密 + Kubernetes Audit JSONL 审计日志 | `kubectl get secret` 还原正确值；二进制扫描 `state.db` / `-wal` / `-shm` / `audit.jsonl` 验证 **0 明文泄露、0 Base64 泄露**，并含 `k3s:enc:v1:k1:` 密文与 `audit.k8s.io/v1` 审计记录 |
| **8** | Local-Path PVC 跨容器持久化 | `pvc-writer` 写入 `PERSIST_GA_R<r>` 到 `/data/msg.txt` 后退出删除 -> `pvc-reader` 挂载同一 PVC 并打印出 `PERSIST_GA_R<r>` |
| **9** | 多节点 `DaemonSet` 调度 | `node-mon` 同时在 `k3s-srv-<r>` 与 `k3s-worker-<r>` 各运行 1 个真实容器 |
| **10** | 批处理 `Job` 与 `CronJob`（`*/1 * * * *`） | `compute-job` 收敛至 `Complete`（`succeeded=1`）；`tick-cj` 成功派生子 Job |
| **11** | `Deployment`（2 副本）+ `Service` + **内置 DNS-over-TCP** + **内置 L7 Ingress** + 滚动更新 + CAS `409` | 同步 2 个实时端点；DNS-over-TCP 解析 `web-svc.demo.svc.cluster.local -> 10.43.0.10`；`curl -H "Host: app.k3s.local"` 从真实容器返回 `HELLO_FROM_K3S_INGRESS`；滚动更新成功；过期 `expectedVersion: 1` 严格返回 `409` |
| **12** | `CRD`（`widgets.apps.k3s.io`）+ 动态自定义资源 + `kubectl get events` | 无 `--validate=false` 创建 CRD、动态读写 `/apis/apps.k3s.io/v1/namespaces/demo/widgets`、`kubectl get events` 表格含 `ProvisioningSucceeded` |
| **13** | Day-2 运维：`etcd-snapshot save/restore`、`certificate rotate`、`secrets-encrypt rotate` | 恢复库文件非空；同 CA 下叶证书序列号变更；`secrets-encrypt rotate` 成功将 Secret 从 `k1` 原子轮转至 `k2` |
| **14** | 彻底清理与 Kiri 线协议核验 | 删除 CronJob/Deployment/DaemonSet/Job 后 **0 残留 Pod**、Docker/OrbStack Socket 上 **0 孤儿 `k3s_*` 容器**，代理日志实证包含 `POST /kiri/wake op=k3s-wake`、`k3s-create`、`k3s-start`、`k3s-rm` |

**3 轮隔离真机实测结果矩阵（[`tests/e2e_runs.txt`](tests/e2e_runs.txt)）：**

| 轮次 | 隔离端口（`https` / `dns` / `ingress`） | 14 阶段全量验收 | Secret 泄露 | 残留 Pod / `k3s_*` 孤儿容器 | Kiri 协议交互次数 | 结论 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Run 1/3** | `16441` / `15351` / `18081` | 14/14 `[OK]` | **0** | **0 / 0** | **223**（含 `/kiri/wake`） | **PASS** |
| **Run 2/3** | `16442` / `15352` / `18082` | 14/14 `[OK]` | **0** | **0 / 0** | **220**（含 `/kiri/wake`） | **PASS** |
| **Run 3/3** | `16443` / `15353` / `18083` | 14/14 `[OK]` | **0** | **0 / 0** | **223**（含 `/kiri/wake`） | **PASS** |

### 3. 上游 `k3s-go` 8 大功能 E2E 全量对齐验证（`tests/run_k3s_go_parity_e2e.sh` — 8 套 × 3 轮）

直接基于上游 `k3s-go` 未修改 YAML 清单（`clusterip.yaml`、`nodeport.yaml`、`loadbalancer.yaml`、`ingress.yaml`、`daemonset.yaml`、`dnsutils.yaml`、`local-path-provisioner.yaml`、`volume-test.yaml`、`secrets.yaml`、`hardened-ingress.yaml`、`hardened-netpol.yaml`）与 Day-2 运维命令实测纯 K 版 `k3s`：

| 套件 | 上游 `k3s-go` 对齐范围（真机 `kubectl v1.37.0` + Kiri 容器） | 3 轮结果 |
| :--- | :--- | :---: |
| **1–2. `validatecluster` + `basics` + `localstorage`** | 双节点（`server` + `agent`）、`ClusterIP` Service Proxy、纯 K L4 `NodePort :30096` 轮询命中双 Pod、`LoadBalancer`、L7 `Ingress`、2/2 `DaemonSet`、原生纯 K RFC 6455 WebSocket `kubectl exec`（`v5.channel.k8s.io`）、RFC 1035 DNS、`StorageClass`（`local-path`）、`PV`/`PVC` 跨删重建持久化、`k3s kubectl`、`check-config`、`auth can-i` | **3/3 PASS** |
| **3. `token` + `bootstraptoken`** | `token create --ttl=0|2s|10m`、`list`（`<forever>`/`<never>`）、`delete`、过期自动清理、自定义 `<6>.<16>` 令牌、`token rotate` 重启生效且旧令牌返回 `401` | **3/3 PASS** |
| **4. `secretsencryption`** | `secrets.yaml`（5 份多行 Secret，SQLite 零明文）、`status`/`prepare`/`rotate`/`reencrypt`/`rotate-keys`/`disable`/`enable` 及重启持久化 | **3/3 PASS** |
| **5. `snapshotrestore`** | `etcd-snapshot save/ls/delete/prune`、路径穿越拦截（`../state.db`）、`server --cluster-reset --cluster-reset-restore-path` 灾备回滚 | **3/3 PASS** |
| **6. `cacerts` + `certrotation`** | `certificate check`、`rotate`（保留 CA、轮转叶证书序列号）、`rotate-ca`（替换根 CA 并重签叶证书、旧 CA kubeconfig 被拒） | **3/3 PASS** |
| **7. `hardened`** | PSA `restricted` 拦截特权 Pod、JSONL 审计日志、`hardened-ingress.yaml`（Downward API `$(NODE_IP) $(POD_NAMESPACE)/$(POD_NAME)` + 命名端口 `http:8080` + `:30096` + `example.com` Ingress）与 `hardened-netpol.yaml`（9 条 `NetworkPolicy`） | **3/3 PASS** |
| **8. `startup` + `scale`** | `--config <yaml>`、`--with-node-id`、`--node-label`、`--node-taint`、`--node-external-ip`、`--write-kubeconfig`、3 命名空间 × 2 Deployment × 2 副本（12 并发容器）+ 0 残留清理 | **3/3 PASS** |

---

## 全面形式化证明（TLA+ / TLC）

本项目拒绝“纸上谈兵”式的脱离代码建模，通过 [`tests/verify_tla.sh`](tests/verify_tla.sh) 建立 **5 阶段失败即阻断（Fail-Closed）的形式化验证流水线**：

1. **源码锚点校验（`anchors.sh`）**：校验全部 6 份 `.tla` 中的每个状态变量与动作均真实锚定到生产源码 `ddc5a0a1f0af` 的具体行号（**6/6 `ANCHORS OK`**）。
2. **基础规模穷尽检验**：开启死锁检测（`deadlock on`），要求 TLC 队列清零（`0 left on queue`）且 **`Next` 中 100% 动作均被实际触发**。
3. **`+1` 扩大规模穷尽检验**：放大并发参与者与资源规模（3 节点、3 控制器、3 并发写者、3 密钥/明文、3 远程 Agent/令牌、3 PVC/卷与 4 完成数），排查 2 参与者模型容易遗漏的三方交错竞态。
4. **人工故障变异体击杀证明（`able-to-fail.sh`）**：为每一条不变量精准植入 1 个破坏性 Bug（共 **20 个变异体**），证明 TLC 对 **20/20 条不变量**都能抓出反例（`ABLE TO FAIL`），确保没有任何不变量是“永真废话”或被其他条件掩盖。
5. **不变量摘要冻结与逃生舱口审计（`freeze.sh` + `escape-hatches.sh`）**：比对所有 6 份 `.frozen` SHA-256 摘要，并审计 Git 差异确认 **`escape hatches: 0`**（无暗中削弱不变量、无关闭死锁检测、无缩小模型边界）。

### 1. 6 份 TLA+ 规约状态空间与变异体击杀全量矩阵（[`specs/tla/tlc_report.txt`](specs/tla/tlc_report.txt)）

| TLA+ 规约 | 锚定源码模块（`ddc5a0a1f0af`） | 基础规模（生成 / 去重 / 深度） | `+1` 规模（生成 / 去重 / 深度） | 动作覆盖率 | 不变量通过 | 变异体击杀 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| [`PodLifecycleFinalizer.tla`](specs/tla/PodLifecycleFinalizer.tla) | `workload_ctx.k`、`scheduler_service.k`、`kubelet_service.k`、`apiserver_service.k` | 32 / **25** / d=7 | 46 / **36** / d=7 | 7/7 (100%) | 4/4 | **4/4** |
| [`DeploymentReconcile.tla`](specs/tla/DeploymentReconcile.tla) | `controller_service.k`、`kubelet_service.k` | 511 / **211** / d=14 | 1,777 / **646** / d=15 | 8/8 (100%) | 3/3 | **3/3** |
| [`ResourceVersionCAS.tla`](specs/tla/ResourceVersionCAS.tla) | `apiserver_service.k`、`schema.k` | 28 / **21** / d=8 | 497 / **309** / d=14 | 5/5 (100%) | 3/3 | **3/3** |
| [`SecretEncryptionAtRest.tla`](specs/tla/SecretEncryptionAtRest.tla) | `config_ctx.k`、`secret_cipher.k`、`apiserver_service.k`、`enterprise_service.k` | 1,938 / **514** / d=6 | 27,056 / **3,620** / d=6 | 6/6 (100%) | 4/4 | **4/4** |
| [`AgentJoinAndLeaseFailover.tla`](specs/tla/AgentJoinAndLeaseFailover.tla) | `enterprise_service.k`、`scheduler_service.k`、`agent_service.k`、`apiserver_service.k` | 177 / **88** / d=9 | 841 / **256** / d=10 | 8/8 (100%) | 3/3 | **3/3** |
| [`PvcBindingAndJobCompletion.tla`](specs/tla/PvcBindingAndJobCompletion.tla) | `enterprise_ctx.k`、`controller_service.k` | 419 / **161** / d=11 | 4,996 / **1,462** / d=16 | 6/6 (100%) | 3/3 | **3/3** |
| **合计** | **6/6 `ANCHORS OK` · 6/6 `FROZEN OK` · `escape hatches: 0`** | **3,105 / 1,020** | **35,213 / 6,329** | **40/40 (100%)** | **20/20** | **20/20** |

### 2. 真实线上故障场景与已证明不变量映射

| 真实并发 / 安全故障场景 | 代码中的强制防护机制 | 已证明的 TLA+ 不变量 |
| :--- | :--- | :--- |
| **`kubectl delete pod` 与 Kubelet 启动容器并发竞态** | SQLite CAS 严格校验 `version = loaded AND phase = 'Scheduled' AND deletion_timestamp_ms = 0`；失败立即停止并删除刚建容器，杜绝僵尸 Pod 与孤儿容器 | `NoDoubleBind`、`NoOrphanedLiveContainer`、`NoZombieResurrection`、`FinalizerRequiredBeforePurge` |
| **领导者租约超时期间，两个控制器并发调谐同一 Deployment** | 每次创建/删除副本前强制调用 `lock_fence_check` 校验单调围栏号；终止中 Pod 绝不计入 `readyReplicas` | `SingleLeaderReconcile`、`ReplicaUpperBound`、`NoTerminatingCountedAsReady` |
| **两个并发 `PATCH` / `scale` 请求同时修改同一资源** | 乐观锁 `WHERE id = ? AND version = ?` 冲突时完整回滚事务、`k3s_seq` 与 Outbox，返回 HTTP `409 Conflict` | `NoLostUpdate`、`MonotonicResourceVersion`、`OutboxMatchesCommittedWrites` |
| **磁盘数据库被篡改，或 Secret 主密钥在线轮转（`k1 -> k2`）** | 解密前恒定时间校验 HMAC-SHA256；领域层拒绝任何非 `k3s:enc:v1:` 密文入库，轮转 `k1 -> k2` 后旧密钥立即失效 | `NoPlaintextPersisted`、`TamperAlwaysRejected`、`WrongKeyRejected`、`DecryptMatchesPlaintext` |
| **非法节点尝试加入，或远程 Agent 延迟上报过时状态** | SHA-256 Join Token 准入校验；远程 `PUT .../pods/{name}/status` 强制 `expectedVersion` CAS，返回 `409` 时 Agent 自动清理本地容器 | `NoUnauthenticatedAgentJoin`、`NoSplitBrainDualContainer`、`StaleAgentCasRejected` |
| **两个 PVC 争抢同一个宿主机目录，或 Job 超出并发度** | 原子 `WHERE id = ? AND phase = 'Pending'` 保证 PVC 与卷严格 1 对 1 绑定；`job_reconcile_evaluate` 严守 `parallelism` 与 `backoffLimit` | `PvcBoundAtMostOnce`、`JobActiveWithinParallelism`、`JobTerminalConvergence` |

---

## 目录结构与构建命令

```text
k3s/
├── main.k                      # 6 行主入口，交由 cli::main_cli() 调度
├── src/
│   ├── domain/                 # 纯领域层聚合根与不变量（零 I/O，k audit 强制门禁）
│   ├── infrastructure/         # SQLite WAL Schema、Secret 加解密、Kiri 客户端、纯 K PKI/TLS/DNS/Ingress
│   ├── application/            # CQRS 用例、控制器、调度器、本地 Kubelet、远程 Agent
│   └── interfaces/             # Cordis 声明式 CLI (cli.k) + task_scope 服务、K8s 路由、鉴权/RBAC/审计
├── scripts/
│   └── bundle_kact.sh          # 拉取并校验 SHA-256，同捆独立伴生命令 kact v0.3.1
├── vendor/
│   ├── kboot-{ddd,config,validation,auth,http,orm,realtime}/ # 内嵌纯 K KBoot 依赖包
│   ├── cordis/                 # 内嵌纯 K Cordis CLI 声明式命令行库
│   └── k-crypto-tls/           # 内嵌纯 K RFC 8446 TLS 1.3 + X25519 + ECDSA P-256 + X.509v3 密码库
├── specs/tla/                  # 6 份 TLA+ 规约、配置、冻结摘要与验证报告
├── tests/                      # 4 套 K 测试 + 3 轮 E2E 脚本 + TLA+ 门禁脚本
├── ARCHITECTURE.md             # 四层 DDD 边界与并发机制详细架构文档
└── Makefile                    # lock / audit / test / build / bundle-kact / bundle / e2e / verify / all
```

一键运行全部本地验证门禁：

```bash
make lock        # 校验依赖锁文件
make audit       # 强制检查四层 DDD 依赖纯净度（禁止 src/domain/ 出现任何 I/O）
make test        # 运行全部 4 套 K 单元/集成/Kiri 实测（~3.5 秒）
make build       # 编译优化后的 100% 纯 K 单文件原生二进制 -> build/k3s（~1.0 MiB）
make bundle-kact # 拉取并 SHA-256 校验同捆伴生命令 kact v0.3.1 -> build/kact（~1.4 MiB）
make bundle      # 一键构建 k3s 并同捆独立 kact
make e2e         # 运行 3 轮隔离多节点真实容器 + kubectl E2E
make e2e-parity  # 运行全部 8 套上游 k3s-go 未修改 YAML 端到端对齐验证
make verify      # 运行 6 份 TLA+ 规约（基础 + +1 规模 + 20/20 变异体 + 逃生舱口审计）
make all         # 串行执行以上全部门禁
```

---

## 设计边界与非目标

为了让单二进制控制在 1 MiB 以内且核心控制面可被形式化穷尽验证，以下取舍是有意为之的工程边界：

1. **不含内核态 CNI / iptables 覆盖网络**：内置纯 K RFC 1035 DNS-over-TCP、L4 TCP `NodePort`/`LoadBalancer` 代理与 L7 HTTP Ingress 直接解析并转发至运行中容器 IP，不实现跨主机 Flannel/VXLAN/WireGuard 覆盖网络、UDP DNS 或 `iptables`/`nftables` 转发规则。
2. **macOS 与 Linux 运行时差异**：macOS 开发环境下通过 Unix Socket 代理桥接 OrbStack 真实容器来验证 Kiri 线协议（`/kiri/wake` + `X-Kiri-Op` + OCI API）；在原生 Linux 宿主机上直接通过 `--kiri-socket` 连接 Kiri / Docker Engine 即可。
3. **单主 SQLite WAL 架构**：面向边缘节点与单主多工作节点集群（配合 `etcd-snapshot` 热备恢复），不包含多主 Raft 共识。
4. **软件级 Secret 加密**：采用 HMAC-SHA256 CTR + Encrypt-then-MAC（`k3s:enc:v1`）与在线密钥轮转，暂未对接外部云厂商 KMS/HSM 硬件加密机。

更多架构细节请参阅 [ARCHITECTURE.md](ARCHITECTURE.md)。本项目遵循 [MIT](LICENSE) 开源协议。
