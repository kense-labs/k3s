# 按需增加 TCP 转发线程

2026-12-23，node1 Linux x86_64，K v0.9.2，源代码 7d9d0b641cd46526a68d0674a2964468b651064c，二进制 d2c613cf6d77808ad97b3f8b835fda8968bae4dd2885a9430d006515de4a3110。运行时与 28dad62 相同。测试脚本另见 6f0bea7 和 14ce6b9。

| 指标 | 28dad62 | 7d9d0b6 |
|---|---:|---:|
| 空闲线程 | 76 | 46 |
| 空闲服务端 RSS KiB | 38524 | 37448 |
| 空闲服务端 PSS KiB | 35454 | 31283 |
| 31 个慢连接等待期间第 32 个响应 s | 0.105 | 0.110 |
| 清空后的线程 | 76 | 76 |
| 清空后的 FD | 71 | 71 |

两个版本在独立网络命名空间各跑一次 tests/overlay_capacity.py，检查第 32 个连接抢先完成，31 个延迟请求仍全部成功，接着再做两轮各 32 路并发。见[固定版](overlay70-2/out)、[按需版](overlay72-1/out)。后者与一次独立的文件描述符耗尽测试短暂重叠，PSS 会受共享页影响。按需版在高峰后保留已启动线程，尚未解决冷却后的线程与内存占用。两版在 28、32 FD 上限下均拒绝启动并清空子进程，见[前版](fault70-5/out)、[按需版](fault72-1/out)。

[100 Pod 样本](pods-100.jsonl)及[复算](burst.json)使用 tests/bench_pod_burst.py --count 100 --rounds 2，四核配额与 8 GiB 限额。两轮全部响应分别为 13.549、13.472 秒，服务端 FD 均保持 72，工作负载 PSS 分别为 2.460、2.470 MiB/Pod。服务端第二轮清空后 PSS 126853 KiB。未达到吞吐、内存和 Sandbox 专项要求。

本机 K v0.9.3-3-g3b7fb1f-dirty，32 个生产函数、45 项[原生契约](native.txt)无缓存通过。新增 overlay_growth_slot 验证扩容槽位可用且有排队请求，未证明完整线程生命周期。

在 K v0.9.3-3-g3b7fb1f-dirty 上，make audit test build verify check-start-recovery 整体退出 0，包括 6 组测试、启动所有权变异、10 项原生模型与 TLC 状态数比对。此记录未对全部历史证明逐一计数。[Linux 专项](linux-release.txt)及补充跨节点 Service 检查也均退出 0。补充测试 ae76f2a 与构建版的 src、k.kcl、k.lock 无差异。
