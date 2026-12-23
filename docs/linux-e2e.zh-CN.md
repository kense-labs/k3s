# K3s Linux 双架构端到端验收计划

> **状态说明（`v1.37.10`）**：本文档为 `v1.37.9` 阶段制定的双架构验收基线计划；在最新的 `v1.37.10` 中，跨节点 Overlay Pod 路由、透明 ClusterIP 转发与 `NetworkPolicy` 流量过滤均已落地，并在 Linux ARM64 真实双节点集群上通过 **462 / 462（100.0%）** 官方 Kubernetes v1.37.3 CNCF Conformance（见 [conformance-v1.37.10-linux-arm64.json](../benchmarks/conformance-v1.37.10-linux-arm64.json) 与 [README.zh-CN.md](../README.zh-CN.md)）。下文保留原始验收脚本与长稳检查流程供复测参考。

适用 Linux x86_64（发布包 linux-x64）和 Linux aarch64（linux-arm64）。只使用 krun CRI v1 和 knix，覆盖内嵌托管与独立 krun 两种部署方式。计划基线为 v1.37.9。新结果必须对应同一候选提交。

## 当前判断与优先级

| 证据 | x86_64 | aarch64 |
|---|---|---|
| 执行环境 | 经 4090 登录 toyou 实机，内核 6.8.0-147 | 本机 OrbStack krun-arm64，原生 ARM64 Linux 客体 |
| v1.37.9 已知结果 | 托管 3 轮、静态客体、64 PVC、Watch、事务通过 | 真实集群和八组清单对照各 3 轮通过 |
| GCC 映射行 | 缺独立报告 | 历史 9,748 行真实场景 + 73 行故障注入，共 9,821 行 |
| 本次统一验收 | 待采集 | 待采集 |

**优先补齐 x86_64 全套镜像和插桩测量。** 两端同时固定候选、准备隔离工作区，先确认真实客体启动，再并行跑各自的发布构建、插桩构建和长稳。形式化验证按提交并行执行一次。跨机测试使用两端正式构建。最终汇总等待最慢的必测项，含连续 72 小时长稳。历史报告、旧版本长稳、macOS、Rosetta 和 QEMU 的结果单独归档。若要求双物理机，另在 ARM64 物理机复跑并单列结果。

## 通过标准

1. **功能覆盖**。按下表拆成可执行断言，逐条记录用例 ID、输入、操作、预期、实际、架构、轮次、日志路径和退出码。开始前逐项核对 README 资源表、CLI 帮助、路由及变更清单。每个支持的操作至少有成功、非法输入或冲突、适用时的重启恢复及清理断言。没有对应断言的条目标为缺口，补测试后再跑。分母是冻结的必测用例数，分子为全部要求轮次均通过的用例数。两端分别达到 100%，跳过、超时、漏项、未排查的间歇性失败均阻止通过。
2. **代码行覆盖**。两端分别测量 main.k 和 src/**/*.k 中 GCC 映射的唯一文件行。每文件 missed 为空，hit 等于 total，源文件集合和 SHA-256 一致。分别列出真实场景、各类故障新增行和合计。禁止合并架构、四舍五入、删除分支或修改计数补齐。逐文件审查相对基线的分母下降。纯真实场景如有缺口，单列百分比。分支、生成的 C、依赖、运行时及上游 Kubernetes 全部功能均不包含在该行指标中。
3. **形式化验证**。同一提交的 make verify 退出码为零，所有正例通过，变异均以指定的不变量反例失败，冻结检查无绕过。证明范围以各模型状态空间、环境假设和算术约束为限。
4. **发布判定**。发布二进制、覆盖率、跨机、兼容性、长稳及形式化验证全部通过，证据可复查。新用例发现缺陷后保留失败日志及最小复现。修复后对新提交重新建立完整证据，禁止拼接旧批次。只完成快速测试时标记“部分通过”。

## 功能矩阵

L 对应 tests/run_live_krun_e2e.sh 及其调用的子测试。P1–P8 对应 tests/run_k3s_go_parity_e2e.sh 的八组本地清单对照。其余脚本路径相对 tests/。下表是验收要求，入口仅表示从哪里核对或补充断言。

| ID | 双端必测行为及失败判据 | 现有入口 |
|---|---|---|
| F01 | 版本、YAML 与参数优先级、错误参数、端口冲突、启动、退出、重启、独立数据目录、doctor 与 check-config | cli_contracts.py、P2、P8 |
| F02 | 托管和外接 krun、拒绝其他 CRI、缺少 knix、重复启动、异常退出、所有权、旧 socket、父进程退出后回收 | krun_only.py、managed_runtime.py、gateway_stop.py |
| F03 | 静态 musl 与同架构 Alpine 动态 ELF；真实拉起、日志、exec、退出码、非 root 身份、容器与沙箱无残留 | test_krun_live.k、L、P1、volume_reclaim.py |
| F04 | Pod 生命周期、UID 围栏、丢失回复、晚到状态、重放、删除与同名重建；禁止重复容器、错误终态或误删 | cri_reply_loss.py、managed_runtime.py、L |
| F05 | 节点加入、续租、失联、恢复、凭据撤销、cordon、污点、选择器与容量耗尽后重试 | L、managed_runtime.py、P8 |
| F06 | Deployment 扩缩、滚动更新、CAS 冲突、DaemonSet、Job 成败与重试、CronJob 触发、控制器清理 | L、api_contracts.py、write_transactions.py |
| F07 | Namespace 隔离、ConfigMap、Secret、envFrom 优先级、事件、配额、ServiceAccount、TokenRequest、RBAC、PSA、审计 | api_contracts.py、L、P2、P3、P7 |
| F08 | API 发现、CRD 与自定义资源 CRUD、列表选择器、资源版本、Watch 超时与书签、过期游标 410、kubectl wait、12 路并发收敛 | api_contracts.py、watch_contracts.py、watch_load.py |
| F09 | Service、Endpoints、DNS、hostPort、NodePort、LoadBalancer、Ingress、转发及半关闭；核对实际响应、摘除及端口回收 | proxy_contracts.py、dns_parallel.py、P1、P7 |
| F10 | NetworkPolicy 创建、读取、更新、合并补丁、删除；仅验持久化语义 | P7、api_contracts.py |
| F11 | PV/PVC、StorageClass、目录短读、隐藏文件、挂载写回、占用冲突、嵌套目录、64 卷回收、符号链接延迟重试及命名空间删除 | volume_reclaim.py、P2 |
| F12 | 双向 TLS、引导令牌到期、证书及 CA 轮换、Secret 加密轮换、损坏记录、失败后状态保持 | cli_contracts.py、P3、P4、P6 |
| F13 | SQLite WAL、写入原子性、资源版本与 outbox 一致、快照保存/恢复/清理、数据库完整性、卷数据独立校验 | write_transactions.py、sqlite_failures.py、P5 |
| F14 | 同版本重启、上一兼容版升级、回退、再升级、快照恢复、对象身份与 PVC 连续性；不兼容库应拒绝原地打开 | upgrade_roundtrip.py、legacy_roundtrip.py |
| F15 | 双向跨架构组网、真实工作节点注册、远程端口响应、暂停后摘除、恢复后 UID/CID 不变、清理归零 | two_vm.py 的断言，需适配 SSH |
| F16 | 多命名空间 12 Pod 扩缩、16 副本长稳、服务后端可用性、WAL、周期耗时、内存与描述符趋势、清理 | P8、cluster_soak.py、check_soak.py |

明确排除尚未实现的跨主机 Pod 路由、透明 ClusterIP 转发和 NetworkPolicy 流量过滤。P1–P8 使用上游清单，不代表上游 Go 测试或 Kubernetes 一致性认证。新功能加入时同步扩展矩阵与断言。

## 执行顺序

### 1. 预检和输入冻结

- 每端建立独立干净的 Git 检出，使用同一完整提交、锁文件及发布工作流固定的 krun、knix、kcli 和补丁。记录内核、CPU、GCC/gcov、glibc、SQLite、Python、Zig、K、kubectl、镜像与发布包摘要。检查 uname -m、gcc -dumpmachine、ELF Machine 和真实客体返回值。仅靠 uname 无法识别转译。
- 固定 K v0.6.0、kubectl v1.32.0 及上游清单提交。为两端分别准备 Alpine 3.10 归档和清单所需的完整同架构镜像存储，核对摘要。K3S_GO_ROOT 应含 tests/docker/resources 和 tests/e2e/amd64_resource_files。后一个目录名沿用上游，不决定镜像架构。
- 预留独立测试用户、临时状态目录、端口和磁盘。固定端口套件同机串行。在共享服务器上先核对端口，无空闲端口时换隔离环境。保留既有服务、数据及其他长稳任务。跨机仅使用批准的测试网络与临时凭据，日志不含令牌、私钥或 kubeconfig。
- 为两端导出绝对路径 K、KUBECTL、K3S_GO_ROOT、K3S_ALPINE_TAR、K3S_TEST_IMAGE_STORE、PREVIOUS_BIN。将 kubectl 目录加入 PATH。RUN_ID 为同一次流水线的唯一编号，包含重试序号。每次使用新工作区，禁止两个作业同时写入 build/live-coverage.json。

### 2. 每端正式构建及全套回归

在仓库根目录用 Bash 执行。K3S_BIN 指向本次候选包解压后的可执行文件，未指定时使用本地优化构建。归档每个阶段的标准输出、错误输出及退出码。

```bash
set -euo pipefail
export RUNS=3
export PATH="$(dirname "$KUBECTL"):$PATH"
make audit test build
export K3S_BIN="${K3S_BIN:-$PWD/build/k3s}"
export KRUN_BIN="$PWD/build/runtime/krun" KRUN_KNIX_BIN="$PWD/build/runtime/knix"
"$K3S_BIN" version
sha256sum "$K3S_BIN" "$KRUN_BIN" "$KRUN_KNIX_BIN" "$K3S_ALPINE_TAR"
for suite in run_live_krun_e2e run_k3s_go_parity_e2e; do
  python3 -B tests/run_cri_e2e.py bash "tests/$suite.sh"
done
for i in 1 2 3; do python3 -B tests/managed_runtime.py; done
python3 -B tests/volume_reclaim.py --managed
zig cc -target "$(uname -m)-linux-musl" -static -fPIE -pie -O2 tests/volume_guest.c -o build/volume.elf
K3S_GUEST_ELF="$PWD/build/volume.elf" python3 -B tests/volume_reclaim.py --managed --static
python3 -B tests/upgrade_roundtrip.py "$PREVIOUS_BIN"
```

RUNS 控制套件内循环。L 在循环外调用的子脚本只计实际次数。四组 K 测试、真实集群 3/3、八组对照各 3/3、托管路径 3/3 均需有记录。旧 Kiri 数据库按 legacy_matrix.sh 的版本清单分别构建，通过 legacy_roundtrip.py 验证新目录重放。该包装脚本硬编码 OrbStack ARM64，x86_64 需要本架构的历史二进制。

### 3. 两端分别生成覆盖报告

保持第 2 步的环境。由同一版本 K 编译器在每端从源码生成调试行映射，GCC 原生编译插桩服务端。依次执行 L、P、熵源故障、SQLite 故障、网关故障，保留 build/live-coverage.json 和失败日志。缺行按文件和行号定位，优先补真实 API 或工作负载，再补可重复的故障注入。

```bash
python3 -B tests/linux_coverage.py --run "$RUN_ID" --collect
```

将各自的 build/coverage-linux-{x86_64,aarch64}.json 作为独立作业产物传入同一提交的干净汇总工作区。在汇总机执行以下命令。

```bash
python3 -B tests/test_linux_coverage.py
python3 -B tests/linux_coverage.py --run "$RUN_ID" --check \
  build/coverage-linux-x86_64.json build/coverage-linux-aarch64.json
```

检查器要求批次、提交、主机架构、插桩 ELF 类型、轮数、套件、源码摘要和逐文件计数匹配。它检查报告一致性，无法验证任意手工编辑的声明。只接收受信构建任务直接上传的产物，另查原始日志和摘要。现有 CI 的历史报告检查仍保留，双架构采集和合并判定需要单独接入流水线。

### 4. 跨机、长稳与恢复

双向各测一次 x86 控制面加 ARM 工作节点、ARM 控制面加 x86 工作节点。先核对两端的测试网络互通和证书地址；SSH 可达本身不能证明工作节点可达 API。复用 two_vm.py 的行为断言，将启动和回收改为各端独立进程，禁止依赖共享文件系统。没有连通性时记录阻塞。只验证已支持的远程控制和 hostPort 行为。

每端在独立作业中对第 2 步同一候选二进制执行。使用任务管理器维持进程，SSH 断线不能终止测试。保持 K3S_BIN、KRUN_BIN、KRUN_KNIX_BIN 指向匹配版本。测试中断不能累加时长。

```bash
set -euo pipefail
mkdir -p build/ga
folder=$(mktemp -d "$PWD/build/ga/soak.XXXXXXXX")
cp "$K3S_BIN" "$folder/k3s"
K3S_BIN="$folder/k3s" python3 -Bu tests/cluster_soak.py --seconds 259200 --pause 15 >"$folder/log" 2>&1
python3 -B tests/check_soak.py "$folder" --binary "$K3S_BIN"
```

接受条件为连续 259200 秒、16 副本、有效采样、未中断、剩余对象为零、SQLite 完整性 ok、二进制摘要匹配。退出码 2 表示材料未齐。另采集进程 RSS、FD、WAL 和请求延迟，同规格对比上个稳定版本，持续增长或回归需定位后复验。

### 5. 形式化验证及归档

在完整 Git 历史、Java、Z3、TLA2TOOLS_JAR 和 TLA_SKILL 验证脚本齐备的环境运行 `make verify`。保留工具版本、命令、退出状态和日志。当前最低基线为 25 个扩展模型各两组边界、112 个预期反例，6 个冻结模型 20 项不变量、20 个变异反例、零绕过。Z3 检查 Poly1305、资源数量、调度容量、集合进度及 Watch 顺序等。模型或边界变化必须审查，不以统计行数代替验证器退出码。

按 GatewayOwner/KrunConnection 对应 F02，SandboxReceipt/StartReceipt 对应 F04，NodeLifetime/EndpointLease 对应 F05/F15，DeploymentWrite 对应 F06，PvcReclaim 对应 F11，SecretRotation/PkiPublication 对应 F12，InventoryRead 对应 F13。新增状态转换时同时补模型、能被发现的错误变异以及真实回归。

最终按提交、批次、架构分别保存环境清单、二进制和镜像摘要、用例明细、原始日志、两份行报告、跨机结果、升级记录、长稳记录和形式化结论。汇总页按功能、行覆盖、形式化、长稳分别给出通过、失败或缺失。失败时列首个失败用例、复现命令及清理结果。任一必测项缺失则不发布全功能通过结论。
