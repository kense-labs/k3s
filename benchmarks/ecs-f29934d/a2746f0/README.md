# Linux 运行时集成复验

2026-12-23，K3s a2746f099f723b9fc812459348ee50f8d9419359，Linux x86_64 K v0.9.2，GCC 13.3.0。单二进制 SHA-256 为 3d79488b2428ea2bf7cb42431bef736b6b56c817a33b57736d3761eb0eb716c5。[运行时文件校验值](release68/runtime68.sha)覆盖嵌入的 krun、knix 和 knix-bootstrap。

## 100 Pod 突发

node1 同机，同一镜像、隔离方式、4 核 CPU 配额和 8 GiB 内存上限，另有一致性任务。执行 tests/bench_pod_burst.py --count 100 --rounds 2。两版均核对了 100 个独立客体 HTTP 响应、Running、UID、CRI 归属和清空。未经交替与独占复验，仅作定位。

| 版本与轮次 | 全部响应 s | Sandbox 到 Create 合计 s | Create 到 Start 合计 s | 工作负载 PSS MiB/Pod | 清空 s | 服务端 FD 增量 |
|---|---:|---:|---:|---:|---:|---:|
| db1e880 第一轮 | 17.477 | 9.491 | 4.438 | 2.459 | 6.834 | +28 |
| db1e880 第二轮 | 17.540 | 9.397 | 4.395 | 2.465 | 7.001 | 0 |
| a2746f0 第一轮 | 12.182 | 4.642 | 4.146 | 2.460 | 6.630 | +28 |
| a2746f0 第二轮 | 12.608 | 4.609 | 4.403 | 2.470 | 6.195 | 0 |

[前版记录](../db1e880/burst/README.md)、[新样本](pods-100.jsonl)、[复算结果](burst.json)。两版都因首次清空后主库和 WAL 各多出 14 个 FD 而退出 1，第二轮沿用扩容后的进程。网关 FD 增量为零。相邻启动区间重叠数均为零。测试未包括上游 Sandbox 控制器、WarmPool 和 runc 对照。不能据此通过 P0-4。

复算命令从仓库根目录执行。FD 不合格时报告工具会输出统计并以非零状态退出。

```sh
python3 -B tests/report_pod_burst.py benchmarks/ecs-f29934d/a2746f0/pods-100.jsonl 3d79488b2428ea2bf7cb42431bef736b6b56c817a33b57736d3761eb0eb716c5
```

## 安全和依赖

[krun 对照与失败记录](https://github.com/kense-labs/krun/tree/fd44045e76e58eabcbf943767b8cdac206782d0c/benchmarks/cgroup-projection)包括双平台测试、故障注入和持久化写入的证明边界。原 Linux knix 在两版 krun 上均出现只读路径检查退出 95，修复设备路径后 UDP 私有回环测试退出 20。修复两处后，Linux krun make test 通过，旧版 krun 也通过[跨 Pod 复验](krun65/podnetwork67.log)。

knix 的 K 客体测试确认设备目录拒绝新文件，预建终止日志仍可写，共享内存显式挂载仍可创建文件。[设备路径](native67.log)和 [UDP 连接结果](native67-net.log)分别验证 1 和 3 项生产契约，并通过[领域及 ELF 合约](contracts67.log)。这些契约不证明完整文件系统隔离或整个网络栈正确。knix_core 29319fc 与 knix 138f787 的 src 目录使用同一 Git 树。构建前的脚本拒绝了错误锁定版本和错误源码树两个负例。

## 官方两项失败的独立复验

2026-12-23，ga68-ac1221f47d，node1 Server、node2 Agent。新建数据目录，双端预载并核对全部 16 个镜像归档及运行时标签，两个节点均 Ready。使用 Kubernetes v1.37.3 e2e.test，SHA-256 为 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671。

| [旧全量记录](../753ad3d/full-intervention.md) | a2746f0 专项结果 | 次数 |
|---|---:|---:|
| poststart HTTP hook 超时 | 通过 8.034 s | 1 |
| activeDeadlineSeconds 更新超时 | 通过 6.523 s | 1 |

共 14.630 秒，2 项通过，0 失败，跳过 3,204 项。版本和镜像准备均有变化，无法单独确定旧版失败原因。该结果不替代全量测试，也不能覆盖原始失败。原始报告无损压缩，解压后的散列与 node1 一致。

- [Ginkgo](ginkgo.json.gz) 35e560fe0da4b394078b17748cf9c6c9d91595954f2864377f7e4bb4bd8c16b1
- [JUnit](junit.xml.gz) 0a4e47ec8b94521f5dcc287311c0f1bd9483e3bd0776126e1c09855cc6299423

## 版本回归范围

[Linux 专项](linux-release.txt)在 node2 独立网络命名空间下退出 0。覆盖外置密钥、错误密钥拒绝启动、轮转恢复、分配节点身份、挂载权限、同机多进程 Raft 切主与两次 128 路 mTLS 等场景。跨 ECS 的 HA 容灾仍需独立验证。

[本机门禁摘录](native.txt)来自 K v0.9.3-3-g3b7fb1f-dirty。6 组测试及 30 个生产函数的 41 项冻结契约通过，缓存命中为 0。首次运行后续 TLC 时隔离目录缺少工具包，指向原有 tla2tools.jar 后重新执行验证。此摘录仅覆盖所列项目。

统一验证中 10 个模型的 38 项不变量通过，原生遍历与 TLC 状态数一致。首次另外执行启动所有权检查时，手动指定的 TLC 仅报告通用时序错误，未满足 Settles 具名检查。移除环境覆盖，使用仓库默认工具重新执行 make check-start-recovery 退出 0，基准和四个变异均符合预期。见[结果摘录](verification.txt)。上述检查没有覆盖全部历史模型。

## Linux x86_64 覆盖率

node2 的三次企业端到端运行及八组对照套件各三轮通过。[GCC 原始报告](live-coverage.json.gz)命中 30,557 / 40,084 行，76.23%，仍漏 9,527 行，门禁退出 1。[运行摘要](coverage.txt)包含解压后的 SHA256。此结果没有达到零漏行要求。
