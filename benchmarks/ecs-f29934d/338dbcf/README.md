# Raft 迟到投票与心跳

node2，Linux x86_64，K 0.9.2，离线锁定依赖 -O2。338dbcf 二进制 SHA256 为 f228a21fe13cfa84cf4b71646af99465d251b6cb54c5a7788a14646f1df63171。

tests/raft_race.py 在真实 TLS 上暂停对端的肯定答复，让本机先确认 AppendEntries，然后才返回投票结果。旧版在 macOS 的两个阶段都错误当选，Linux 在第一个阶段即失败。修复后 Linux 三轮共六次均保留对端 Leader。另通过三服务进程的写转发、故障转移和追赶，延迟心跳 Watch 和远端卷回收。测试在独立网络命名空间执行。

macOS 的 make audit test build verify 和 verify-start-ownership 通过。原生 K 对 campaign_current 的判定验证及反例检查通过。RaftCampaign 在最多 2 和 3 次更新时分别遍历 14 和 18 个不同状态，全部 4 个变异被检出。模型抽象了元数据版本变化及持锁发布。实际互斥作用于单进程，未证明外部并发改写、崩溃持久性或所有 Raft 路径的线性一致性。

checks.txt 摘录关键输出并记录本次日志的 SHA256。
