# 未合并实验 · 48b5bc5

本地分支 experiment/ecs-tls-idle-wal，生产源码基于 0c6c47c。每个额外 TLS 线程只在有连接时打开 SQLite，连续四个 250 ms 采样点无人借用则关闭。保留两个常驻工作线程和现有扩容上限。没有改动生产库的日志模式。

**未通过 Linux FD 门禁，拒绝合入。** node1 使用 SHA-256 d609837710a7226033bea263ca40dea3782b1706399b57b6b54dba3d35322bff。双端口保持 32 条 mTLS 会话 1.5 秒后读取正常，突发结束后 5 秒仍未恢复初始值。[state.db FD 采样](database-fds.txt)为单调时钟秒数和 FD 数，6 → 20 → 20。node2 插入 K 诊断日志的独立构建观测到 14 个额外句柄均执行关闭。

[100 Pod 诊断](pod-burst.jsonl)使用与基线相同的 node1 隔离和限额。两次原脚本在客体全部响应后立即检查 Running 失败，分别为 20.37 和 21.43 秒。额外诊断记录初次 Running 数，并在不全时延后复查。这轮初次即为 100，全部响应 21.37 秒，清空耗时 6.87 秒，FD 92 → 107，其中 state.db 增加 14、WAL 增加 1。脚本仍退出 1。共享机器数据不作性能验收。

## 独立对照

运行 `python3 -B tests/diagnose_wal_fds.py`。[node1](node1.json) 和 [node2](node2.json) 的系统 SQLite 3.45.1 给出相同结果。数组按主库、WAL、SHM 顺序排列。临时库保留一个连接，重复打开和关闭另外 14 个连接。DELETE 模式主库 FD 每轮从 15 回到 1。WAL 模式主库 FD 保持 15，第二轮复用，WAL FD 回到 1。最后一个连接关闭时全部归零。该对照复现了 WAL 模式下的进程级保留，未证明其他负载没有泄漏。

## 证明范围

K v0.9.3-3-g3b7fb1f-dirty 与 Linux K v0.9.2 使用 builtin。新生产谓词 retire_idle_connection 的后置条件通过。原门禁 make audit test build verify 和 verify-start-ownership 通过。新增 [TLC 模型](tlc.txt) 单独执行，8 个协程槽，517 个不同状态，4 个变异体均捕获。模型限定于借用计数、活跃连接保护与持续空闲时回收，不覆盖 SQLite 内部文件生命周期。
