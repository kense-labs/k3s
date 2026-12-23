# d5c0b2e 主机端口冲突处理与写入诊断

node1 固定 krun 和 knix，交替运行 1db9c8c（82）与 d5c0b2e（83）。每版五轮，每轮 100 Pod。十轮通过状态校验，服务端和网关 FD 增量均为零。就绪时间中位数分别为 11.753 秒和 12.291 秒，按轮配对的耗时差中位数为 +0.253 秒。每 Pod PSS 中位数均约 2.46 MiB。启动时序仍无相邻重叠，未证实加速。该场景与独立 agent-sandbox 基准口径不同。

在仓库根目录执行 `python3.12 tests/report_runtime_pairs.py --fixed-runtime benchmarks/ecs-f29934d/d5c0b2e/paired` 可复算 pairs.json。linux-release.txt 记录 node2 构建摘要和实测结果。native.txt 仅记录已通过的原生合约，recovery.txt 摘自独立启动恢复测试。

node2 插桩诊断在隔离网络内记录了 1500 次写入，其中 64 次超过 3.5 ms。31 次在进入命令前耗去过半时间，13 次在提交阶段耗去过半时间。分阶段分位数不能相加。其他测试共享主机，该诊断不计入效率验收。将 phases/first.tar.gz 解到空目录后运行 `python3.12 tests/write_phases.py report 解压目录` 可复算。早期逐条匹配拒绝了重叠区间，现仅在全部请求与命令存在唯一一一对应时接受。
