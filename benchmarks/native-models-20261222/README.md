# 纯 K 有界状态探索对照

2026-12-22 在同一台 Apple M6 上运行。macOS ARM64 使用 klang de97b22 源码的 Release 构建，OrbStack Linux ARM64 使用 K v0.9.2。两端均禁用证明缓存复测，常规编译不启动额外验证。

## 模型与生产代码

| 模型 | 规模 2 生成 / 去重 | 规模 3 生成 / 去重 | 每个规模的变异 |
| --- | ---: | ---: | ---: |
| DeploymentReconcile | 511 / 211 | 1,777 / 646 | 3/3 |
| ResourceVersionCAS | 28 / 21 | 497 / 309 | 3/3 |
| AgentJoinAndLeaseFailover | 177 / 88 | 841 / 256 | 3/3 |
| PvcBindingAndJobCompletion | 419 / 161 | 4,996 / 1,462 | 3/3 |

[macOS 原生输出](native.txt)、[Linux 原生输出](linux.txt) 与 [TLC 输出](tlc.txt) 均保留两种规模的计数。新加入的两个模型还逐项断言 8 类 Agent 动作和 6 类 PVC / Job 动作的触发次数。所有模型保留有界死锁检查及终态自循环。

Deployment 模型直接调用生产副本差值函数。Job 模型在全部 1,623 个无变异状态上用当前观测值初始化新的 Job，调用生产代码 job_reconcile_evaluate，比较计数、终态与连续允许启动的 Pod 数。该检查没有覆盖跨轮持久化和所有输入。Agent 认证抽象为有效和无效令牌，未模拟网络或真实令牌计算。相同状态计数不能证明两个状态图等价。

内置证明器完成生产函数的 1 项前置条件和 2 项后置条件，并证明对所有 i64 输入，桶索引在 0 至 255 范围内。热缓存复测命中 3 项 SMT 证明。模型每次完整运行。分桶只缩小候选集合，链内比较完整状态。同一状态必须始终从相同字段计算桶号。碰撞测试将 300 个不同状态放入同一桶，再依次重放，检查 FIFO、去重和生成总数。

## 独立复测

```sh
set -e
make K="$K" audit verify-native NATIVE_VERIFY_FLAGS=--no-cache >native.log 2>&1
make K="$K" verify >full.log 2>&1
python3 -B tests/check_native_models.py native.log full.log
python3 -B tests/test_check_native_models.py
```

比较脚本只检查两个日志中的原生模型与 TLC 计数和判定。完整验收仍须检查 make 的退出状态。回归测试读取此目录的摘录，并注入 8 类错误。

## Deployment 探索耗时

[五轮交替测量](deployment.jsonl) 使用相同编译器、同一主机、相同编译选项和下方入口。基线为 4fd8156。每个进程执行 500 次双规模探索及全部变异。所有进程的标准输出逐字节一致。计时包含进程启动和输出捕获，排除编译。测试期间还有其他验证任务，第一轮波动保留在原始记录中。

| 500 次合计中位数 | 全队列扫描 | 分桶后完整比较 |
| --- | ---: | ---: |
| 墙钟时间 | 850.756 ms | 28.612 ms |
| 子进程用户及系统 CPU 时间 | 396.620 ms | 23.062 ms |

在两个工作树根目录分别临时创建 time_explore.k 并执行 `"$K" build --locked --offline -O2 time_explore.k -o ./time_explore`。交替执行两个二进制文件，使用 Python perf_counter 和 RUSAGE_CHILDREN 差值测量。性能数据只适用于此模型的探索循环。

```k
import std;
import specs.deployment_reconcile;

fn main() {
    for trial in 500 {
        deployment_reconcile::check_model();
    }
}
```

## 外部验证和故障注入

同一轮执行的 make audit verify 返回 0。外部验证包括 32 条 Z3 PASS、36 套 TLA+ 模型各两个规模、121 + 38 个预期变异和 0 个逃逸项。该轮完整命令启动后新增的 PVC / Job 原生入口另行通过 make audit verify-native NATIVE_VERIFY_FLAGS=--no-cache，随后与同一轮 TLC 日志进行比对。WrappedOnly 和 ExternalRequired 参与检查，尚未加入冻结基线。

在临时目录对队列进行[额外故障注入](queue-probes.txt)。未修改的对照通过。只比较桶号会丢失状态，读取第二个状态时触发边界检查。截断碰撞链和重复取首元素均触发断言。此处的 3 个故障独立于 24 个模型变异。

Linux ARM64 端到端检查使用与基线相同的 K v0.9.2 和 GCC -O0 构建产物，运行时与生产源码未变。通过 tests/tls_dispatch.py 和 tests/run_cri_e2e.py 调用 tests/run_live_krun_e2e.sh。此前三次运行依次遇到以下失败，保留原 HTTP 状态断言。

- Guest 日志被移走后仍返回 200。等待实际输出出现，再移走文件，在要求 500 的请求前后都检查文件不存在。
- 配额探针清理时 Pod 并发变更返回 409。保留第二个 Pod 被 403 拒绝的检查，等待首个 Pod 运行后只删除一次，并确认对象消失。
- Raft 加入快照故障返回 409，目标已不再是 Leader。故障注入前重新获取一主两从，确保目录和请求都针对当时的主节点，仍要求 500。

[最终整套复测](linux-e2e.txt) 退出码为 0。三轮全部通过，每轮都确认 Pod、容器和沙箱归零。未重新运行官方 462 项 CNCF Conformance。
