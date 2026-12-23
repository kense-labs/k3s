# 新连接 CPU 采样

node2，84ce7bc 的 Linux x86_64 二进制，哈希见上级目录 executables.sha256。主机另有测试任务。对独立 K API 服务端进程以 997 Hz 读取用户态 CPU，客户端完成 1,500 次新建 mTLS 连接的命名空间列表请求，每次要求 HTTP 200。采集结束由脚本发 SIGINT，记录器按信号退出。共 6,411 个样本，perf 报告零丢失。模乘占 59.26%，X25519 占 6.71%。占比反映服务进程的用户态 CPU 分布，不衡量整条请求的墙钟时间。

在独立工作目录中将 PYTHONPATH 设为该提交的 tests 目录，运行 `python3 -B measure.py /path/to/k3s`，再执行 `perf report -i tls.data --stdio --percent-limit 1 --sort symbol`。前次采集因脚本要求记录器收到 SIGINT 后返回 0 而被判无效。本目录只保留修正后重新采集的结果。
