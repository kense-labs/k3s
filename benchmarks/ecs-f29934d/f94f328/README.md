# 显式协调期间的快照 Watch

生产提交 f94f328，三副本测试夹具修正 95aca10。node2 Linux x86_64 K 0.9.2，锁定依赖离线 -O2，二进制 SHA256 为 7534be2cf5ca59e8c7a92103c584d39c3ca8c006058ee6f7cfa716d53230af5e。

在 Deployment 更新之后延迟节点心跳，12 个并发快照 Watch 从版本 9 等待同一轮显式协调。旧版在 Linux 同时返回 13 和 14，集合版本为 14。修复后普通与延迟场景各三轮均收敛。另测 2 万次写入、过期游标、工作节点卷投射，以及隔离网络中的三进程转发、故障转移和追赶。三进程测试不覆盖物理机断网。

macOS 完整 make audit test build verify 和 verify-start-ownership 通过。K 原生证明覆盖 defer_snapshot 的判定。SnapshotWatch 在 2 和 3 个写者下分别遍历 758 和 7144 个不同状态，四个变异均检出。只约束显式协调期间的有界快照，流式 Watch 和协调超时语义保持不变。

checks.txt 保留关键输出和本次日志摘要。测试临时目录和凭据未归档。
