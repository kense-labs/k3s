# ConfigMap 写入分段诊断

node2 x86_64 运行 753ad3d，节点上还有集群和覆盖率任务。每次使用独立二进制副本和网络命名空间。8 个客户端以 250 QPS 发起请求，每 10 次创建一个 ConfigMap。预热 30 秒后采样 60 秒。探针会增加开销，各轮探针和背景负载不同，不能从轮次间的差值推断优化收益，也不能计入 node4 效率门禁。

| 探针目录 | 写 P99 ms | 超过 3.5 ms 的写入 | 提交本身超过 3.5 ms | 最慢提交 ms |
|---|---:|---:|---:|---:|
| . | 14.038 | 41 | 12 | 51.724 |
| commit | 8.646 | 23 | 12 | 48.607 |
| header | 12.995 | 43 | 7 | 82.624 |
| frames | 6.442 | 27 | 5 | 39.920 |

以同机单调时钟关联计划、派发、服务端路由、写命令、事务开始、提交及客户端响应。每轮排除建库种子和 750 次预热写入。对余下 1,500 个区间逐步分配唯一可匹配项。缺样、歧义、顺序错误或与原始写 P99 不一致时拒绝该轮。最长阶段仅表示各请求的耗时分布，不能单独证明因果。

commit 和 header 轮的所有慢提交均有超过半数时间在同一线程的 fsync 或 fdatasync 内，线程未运行的时间和系统调用时间重叠。header 轮检查提交期间同一线程最近一次 pwrite64 是否向相同文件描述符偏移零写入 32 字节。符合该特征的 24 次提交中同步最多耗时 2.899 ms，7 次慢提交都不符合该特征。探针只采集时间、偏移、长度与描述符关系，不采集写入内容。

frames 轮按 4 KiB 页、32 字节 WAL 头、24 字节帧头的布局从 pwrite64 偏移推算帧号。slow_commit_files 按提交列出每次同步的最近帧号、是否与写帧头的描述符相同、是否紧随文件头写入。五次慢提交都在第 1,000 至 1,007 帧之间先同步写帧的描述符，再同步另一个描述符，符合自动检查点的特征。没有直接采集 SQLite 内部函数，不能排除其他路径。probe.err 保留了 bpftrace 对有符号取余和除法的两个编译警告，表达式先检查偏移至少为 32，再减 32 并使用正除数 4120。

## 复核

在仓库根目录运行以下命令。每个目录的 sums 包含二进制及两份解压后原始数据的 SHA-256。run.sh、run.py、probe.in 保留原始采样输入。重新采样须使用空目录，复制三个文件和已校验的独立 k3s 可执行文件，按实际路径设置 run.sh 中的 PYTHONPATH 指向对应版本 tests 目录。先运行 `sed "s~BIN~$PWD/k3s~g" probe.in >probe.bt`，再在具备 bpftrace、网络命名空间和 cgroup 权限的 Linux 环境运行 `bash run.sh`。核查 probe.err 无丢样并压缩两个原始文件后重放。

```sh
set -eo pipefail
d=benchmarks/ecs-f29934d/753ad3d/write-stages
python3 tests/inspect_configmap_stages.py "$d" | diff "$d/stages.json" -
python3 tests/inspect_configmap_stages.py "$d/commit" --commit-waits | diff "$d/commit/stages.json" -
python3 tests/inspect_configmap_stages.py "$d/header" --header | diff "$d/header/stages.json" -
python3 tests/inspect_configmap_stages.py "$d/frames" --frames | diff "$d/frames/stages.json" -
```

## 固定读快照时的进程崩溃恢复

在 node2 隔离网络命名空间用同一 SHA-256 的 753ad3d 二进制运行 tests/wal_recovery.py，本机也使用对应版本运行。SQLite 读事务在写入前固定快照。通过 HTTPS 创建 128 个 ConfigMap 后，旧事务仍看到 0 条，新连接看到 128 条，WAL 达到 6,793,912 字节。只对测试服务进程发送 SIGKILL，在读事务保持期间重启。旧快照不变，结束读事务后 integrity_check 为 ok，所有数据、UID、resourceVersion 一致，后续创建成功。该结果只覆盖进程退出，断电耐久性尚未验证。

首次用 4 KiB 单值触发 HTTP 422。config_ctx.k 的 ConfigMapAggregate 限制序列化数据至 2,047 字节。恢复测试选用约 1 KiB 单值，未覆盖 4 KiB 对象的兼容性问题。
