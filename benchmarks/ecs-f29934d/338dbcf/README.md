# Raft 迟到投票与心跳

node2，Linux x86_64，K 0.9.2，离线锁定依赖 -O2。338dbcf 二进制 SHA256 为 f228a21fe13cfa84cf4b71646af99465d251b6cb54c5a7788a14646f1df63171。

tests/raft_race.py 在真实 TLS 上暂停对端的肯定答复，让本机先确认 AppendEntries，然后才返回投票结果。旧版在 macOS 的两个阶段都错误当选，Linux 在第一个阶段即失败。修复后 Linux 三轮共六次均保留对端 Leader。另通过三服务进程的写转发、故障转移和追赶，延迟心跳 Watch 和远端卷回收。测试在独立网络命名空间执行。

macOS 的 make audit test build verify 和 verify-start-ownership 通过。原生 K 对 campaign_current 的判定验证及反例检查通过。RaftCampaign 在最多 2 和 3 次更新时分别遍历 14 和 18 个不同状态，全部 4 个变异被检出。模型抽象了元数据版本变化及持锁发布。实际互斥作用于单进程，未证明外部并发改写、崩溃持久性或所有 Raft 路径的线性一致性。

checks.txt 摘录关键输出并记录本次日志的 SHA256。

## node2 混合负载诊断

在覆盖率和旧版跨节点套件同机运行期间，隔离网络内使用 --efficiency --trace-latency --write-every 10 --rate 250 --clients 8 --seconds 60 --warmup 30 依次测试 K、Go。原始 JSON 的 SHA256 为 3ab1afedb4e6c7710695e37f5c096b64539b09a2b86b79edf228c88e3c9aabde。用 `python3 tests/inspect_latency.py benchmarks/ecs-f29934d/338dbcf/node2-trace.json.gz` 复算。

| 请求 | 总 P99 ms | 发送前排队 P99 ms | 开始处理到收完响应 P99 ms | 总耗时超过 3.5 ms |
|---|---:|---:|---:|---:|
| K GET | 2.359 | 0.333 | 1.965 | 74/13500 |
| K POST | 5.652 | 0.304 | 5.545 | 20/1500 |
| Go GET | 6.879 | 0.658 | 5.781 | 305/13500 |
| Go POST | 22.522 | 0.347 | 21.865 | 168/1500 |

各列独立计算分位数。K 的 20 个超时限写入中，19 个仅从客户端开始处理到收完响应就超过 3.5 ms，发送前排队单独超限为零。后半段还包含请求构造、TLS、内核调度与响应传输，不能直接归因于 SQLite 或服务端。此运行不参与正式效率评分。
