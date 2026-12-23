# 纯 K 版 K3s 企业 GA 运维、灾备与 K8s 平滑迁移手册

本手册面向值班与平台运维工程师，覆盖纯 K 版 K3s（`k3s + krun + knix + k-crypto-tls`）的发布包校验、集群高可用运维、证书与加密密钥轮转、在线快照与全站灾备、以及从上游 Kubernetes / Go 版 K3s 迁移的预检、切流与回滚流程。所有命令均已在候选版本 `fcf5494`（Linux x86_64 二进制 SHA-256 `54eae906...`）实测通过。

---

## 1. 发布物校验与安全安装

1. 核对官方 `SHA256SUMS` 与目标架构，拒绝篡改包与错误架构安装：

```bash
sha256sum -c SHA256SUMS
tar xzf k3s-<tag>-linux-x64.tar.gz
cd k3s-<tag>-linux-x64
./k3s --version           # 确认输出包含 "krun Runtime" 与目标架构
sudo sh ./install.sh server   # 默认拒绝覆盖已有 /usr/local/bin/k3s
```

2. 生产数据目录与密钥文件强制使用 `umask 077` 隔离权限，禁止将外部 KEK 放入 `--data-dir` 或快照备份目录。

---

## 2. 集群健康检查与日常运维（Day-2）

### 2.1 控制面与运行时就绪巡检

```bash
k3s check-config --data-dir /var/lib/k3s-k
k3s doctor --data-dir /var/lib/k3s-k
kubectl --kubeconfig /var/lib/k3s-k/kubeconfig.yaml get nodes -o wide
```

### 2.2 X.509 证书检查与在线轮转（保持根 CA 不变）

```bash
k3s certificate status --data-dir /var/lib/k3s-k
k3s certificate check --data-dir /var/lib/k3s-k
k3s certificate rotate --data-dir /var/lib/k3s-k
```

轮转叶证书后平滑重启 `k3s server` 使新叶证书生效，已有客户端与 Agent 凭根 CA 继续信任连接，无需重新签发 kubeconfig。

### 2.3 Secret 静态加密密钥轮转与外置 KEK

- **标准模式（全量原子重加密 `k1 -> k2`）**：

```bash
k3s secrets-encrypt status --data-dir /var/lib/k3s-k
k3s secrets-encrypt rotate-keys --data-dir /var/lib/k3s-k
```

- **外置 KEK 模式（独立单机，详见 [docs/external-secret-keys.zh-CN.md](external-secret-keys.zh-CN.md)）**：
  - 预先准备权限 `0400`/`0600`、非符号链接的 64 位十六进制 32 字节 KEK 文件（例如 `/run/keys/k3s.hex`），与 `--data-dir` 分离备份。
  - 启动与所有维护命令（`status` / `rotate-keys` / `etcd-snapshot` / `migrate`）均显式传入 `--secrets-encryption-key-file /run/keys/k3s.hex`。缺失或错误 KEK 将 Fail-Closed 拒绝启动。

### 2.4 在线热备份与快照恢复

```bash
# 本地崩溃一致性在线快照（可选 --snapshot-compress 启用纯 K RFC 1952 gzip）
k3s etcd-snapshot save \
  --data-dir /var/lib/k3s-k \
  --name /backup/k3s-$(date -u +%Y%m%dT%H%M%SZ).db \
  --snapshot-compress

# 异地 S3 兼容存储快照（纯 K AWS SigV4）
k3s etcd-snapshot save \
  --data-dir /var/lib/k3s-k \
  --name k3s-daily \
  --s3 --s3-endpoint https://s3.internal \
  --s3-bucket k3s-backups --s3-region us-east-1 \
  --s3-access-key "$S3_AK" --s3-secret-key "$S3_SK"

# 全新目录灾难恢复（PVC 目录需独立备份并同步恢复）
umask 077
mkdir -p /var/lib/k3s-k-restored
k3s etcd-snapshot restore \
  --db /var/lib/k3s-k-restored/state.db \
  --name /backup/k3s-<timestamp>.db
```

> **恢复核对清单**：启动恢复后的 `k3s server` 后，依次核验 `PRAGMA integrity_check` 为 `ok`、关键 Namespace/Secret/Deployment/PVC 对象计数与校验和一致、无孤儿 CRI 沙箱残留。

### 2.5 三节点 Raft HA 故障演练与节点替换

1. **Leader 故障切换**（3 投票节点实测 `tests/ecs_ha_failover.py`：Leader 宕机后 `4.90 s` 完成选主（SLA ≤ 30 s），`0/20` 已确认写入丢失，旧 Leader 重入后 `1.53 s` 自动追平全部提交）：
   - 少数派（1/3）自动拒绝写入（HTTP `503`）与陈旧读（HTTP `404`），防止脑裂。
   - 替换永久损坏节点前，先保留其余 2 个健康投票节点确保多数派在线，在新节点以新数据目录加入集群并确认同步追平后再下线旧节点记录。
2. **Worker 节点下线与替换**：
   - 使用 `kubectl drain <node>` 驱逐工作负载；新 Worker 使用 `k3s token create --node <new-node> --role system:nodes --ttl 24h` 生成短期节点凭证并携带根 CA 证书加入集群。

---

## 3. 从上游 Kubernetes / Go 版 K3s 平滑迁移

1. **迁移前兼容性预检（必须先通过再排期）**：
   - 扫描源集群清单，确认无 `privileged: true` 宿主机逃逸 Pod、无宿主机内核模块/eBPF/iptables CNI 依赖、无 containerd/Wasm 专属运行时假设。
   - 核对所有业务使用的 API 组、CRD OpenAPI v3 Schema、Admission Webhook、RBAC、PVC 与 Ingress 规则均位于支持矩阵内。
2. **影子环境回放与对账**：
   - 在目标纯 K K3s 集群回放脱敏后的 Namespace、RBAC、ConfigMap、Secret、CRD、Service、Ingress 与工作负载清单。
   - 禁止直接复用上游外部 etcd 数据库或原地挂载上游未隔离的 PVC；业务数据通过应用层导出/导入或卷级冷/热拷贝迁移并逐项比对校验和。
3. **写冻结、切流与回滚闸口**：
   - 切换窗口内先冻结源集群写流量 -> 完成最终增量同步与对象/数据对账 -> 先切小流量灰度验证 API、DNS、Ingress、NetworkPolicy 与探针 -> 全量切流。
   - 出现任何数据不一致、权限越权或仲裁异常时**立即停止切流**；若目标集群已产生新写入，须先隔离写入方并完成增量回迁后再切回源集群，严禁双写。

---

## 4. 企业 GA 支持矩阵与诚实边界（候选 `fcf5494`）

| 维度 | 已验证范围 | 边界与未覆盖项 |
| :--- | :--- | :--- |
| **控制面与运行时** | 100% 纯 K 单二进制（`k3s + krun + knix + k-crypto-tls`），严格 4 层 DDD，零 Go shim / 零手写 C 生产代码 / 零硬件虚拟化 | 专一支持 `krun`（`knix`）；刻意拒绝 `privileged: true` 宿主机逃逸与宿主机 iptables/eBPF CNI 插件 |
| **平台架构** | Linux `x86_64`（Intel Xeon + AMD EPYC 实机多维验证）；macOS `arm64`（本机开发与单机测试全绿） | 本轮四机 ECS 均为 `x86_64`，原生 Linux `aarch64` 实机 462/462 与 GCC 覆盖率待配备 ARM64 ECS 节点补测 |
| **高可用与升级** | 3 节点 Raft 仲裁、Leader 强杀 4.90 s 切主（0 写入丢失）、旧主重入追平、`release90 <-> fcf5494` 5 阶段升降级与快照恢复 | 跨可用区容灾与百节点规模容量不可由 4 节点直接外推；外部 KEK 当前仅支持独立单机，不支持 Raft 集群 KEK 自动分发或 KMS v2 |
| **性能与效率** | 单机隔离 250 QPS 混合负载下相对 Go K3s 达 **14.77× CPU / 26.82× 内存效率**；8 并发读 **21,303 QPS / P99 0.684 ms**；100 并发 Pod **4.762 s / 1.185 MiB/Pod** | AMD EPYC 5 轮效率序列与 462/462 单轮 Conformance 以当次实测归档为准；72 小时长稳需完整墙钟周期验收 |
| **形式化与覆盖率** | 51/51 禁用缓存原生 K 证明 + 5/5 纯 K/TLC 状态精确一致 + 36 套 TLA+ 与 32 项 Z3 + StartOwnership Z3/TLC；Linux x86_64 GCC 行覆盖率 **80.49%**（`32,284/40,110`） | 距 100% GCC 行覆盖率尚余 `7,826` 行（主要为极端错误与冷门分支） |
