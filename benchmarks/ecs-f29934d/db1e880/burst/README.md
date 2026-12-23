# node1 Pod 突发调查

2026-12-23，Linux x86_64，独立 systemd 服务，PrivateNetwork、PrivateTmp、CPUQuota 400%、MemoryMax 8G、TasksMax 1600、Nice 10。与另一套隔离的一致性测试共享机器。使用同一预载镜像，两次分别运行 tests/bench_pod_burst.py --count 4 --rounds 2 和 --count 100 --rounds 2。两次退出均为 1，原因均为 FD count above initial level after drain。原始 JSON 行见 pods-4.jsonl 和 pods-100.jsonl。每个进程的第二轮复用第一轮服务。

| 100 Pod | 最晚创建响应 s | 最晚客体回复 s | Sandbox 到 Create 合计 s | Create 到 Start 合计 s | Start 到下个 Sandbox 合计 s | 工作负载 PSS MiB/Pod | 清空 s |
|---|---:|---:|---:|---:|---:|---:|---:|
| 第一轮 | 0.293 | 17.477 | 9.491 | 4.438 | 3.235 | 2.459 | 6.834 |
| 第二轮 | 0.252 | 17.540 | 9.397 | 4.395 | 3.410 | 2.465 | 7.001 |

sandbox_ns、create_ns、launch_ns 取自 krun 的 RunPodSandbox、CreateContainer、StartContainer 审计事件，按 Pod UID、沙箱和容器 ID 关联，单位为从屏障释放起的纳秒。各轮按 sandbox_ns 排序，相邻两个 Pod 的后一个 sandbox_ns 减前一个 launch_ns 最小值分别为 24.50 和 24.28 ms。与本地 kubelet 同步逐个启动一致。事件间隔包含 RPC 和文件系统等开销，无法单独归因到 CoW。HTTP 探针每 50 ms 重试。未包含 Sandbox 控制器和预热池，不能计入 8 秒验收。

100 个 Pod 的两轮都通过客体内容、Running、CRI 归属和清空检查。服务端 FD 92 → 120 → 120，新增主库和 WAL 各 14 个。4 个 Pod 时为 92 → 98 → 98，分别新增 3 个。均与 TLS 工作线程池扩容相符，网关保持 21 个 FD。第二轮稳定仍未达到回收门禁。

- k3s 591641774c16c08cca85a0596e73486be6a4f4bcaa0b4f1bbdea593501acaef7
- krun f5096db5a7a092fd857af01307d967cf4f637f1f56a1a32f28cf241aac10967e
- knix 29d6b7cae70db999b18a68ea4e93ed81bfb7ce2ad5eddefa7f763ab8a16e2dfc
