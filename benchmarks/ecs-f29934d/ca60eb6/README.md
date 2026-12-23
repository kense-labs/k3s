# Linux x86_64 UDP 路由撤销

2026-12-23 在 node2 同机分时运行，每轮使用独立的临时目录与网络命名空间。K3s 测试在命名空间内添加 dummy 接口 192.0.2.1/24 及默认路由供地址探测。首次未配置路由时未能启动，未计入结果。测试机同时承担其他任务，以下仅验证功能、回收及本次耗时。

| 实测路径 | 旧版 | 新版三次耗时 |
|---|---|---|
| CRI 文件更新，UDP 切换到仅 TCP | 6 秒仍未替换，退出等待又超过 10 秒 | 321、321、323 ms |
| K3s API 删除 NodePort，后端 Pod 保持运行 | 12 秒仍未移除 | 207、506、256 ms |

旧版使用 ddb7e6b + krun 223a5a8，新版使用 ca60eb6 + krun 712755e，knix 均为 138f787。K3s 测试使用 4e0d0f6 的 tests/probe_clusterip.py。两版使用相同 guest.elf，SHA-256 为 a407e5521a0a9f2501f99483c605e8780c08b9d3aebcb8650758e88a0aa63212。旧 K3s 与 krun 的 SHA-256 分别是 aa2e15cc90a30dffad6801aa753c565620cab9a72c629a0ddd2bd3887f23e3cd 和 3f6dc5f9db4791c9f6f3cb5d8ca5760c2efd698f8f28476a642ed8e274fd88e3。新版见 sha256.txt。测试显式指定与打包输入相同的运行时路径。

- before.txt 是 krun 4c12cfd 的 tests/service_source_peer.py 对旧二进制的结果。probes.txt 为 712755e 扩展后的测试。八个不回复的报文中，先确认后端收到第一个，再撤销。检查旧队列无后续转发，FD 和线程数均恢复到仅 TCP 基线。另验证零字节、4096 字节以及超过缓冲区的双向丢弃。
- original-1.txt 及 clusterip-1 至 3 为新旧 K3s 运行同一脚本的输出。原有三个客户端及目标端口检查均保留。本地 ClusterIP 可能为直达 Pod 的符号链接，不能代替网关验证。新增测试使用 NodePort 30531，确认不是符号链接，先收发一次，再发送八个无应答报文。计时涵盖 DELETE、主动协调以及等待旧套接字消失，之后检查已连接客户端不能再发送。
- native.txt 与 native-mac.txt 记录 K 0.9.2 和 0.9.3-3-g3b7fb1f-dirty 的无缓存内建证明。六个函数共 12 项义务，新增 udp_transfer_allowed 的三项约束覆盖撤销、就绪、长度及合法报文可达性。krun-test93.txt 包含 Linux make test 与 OCI 6/6。
- tlc.txt 对应 ServiceUdpWithdrawal，队列容量 8，82 个不同状态，无死锁，5 个变异体全部检出。模型允许已经通过检查的非阻塞发送与撤销竞争，要求工作线程退出后才确认移除。活性依赖公平调度。模型不证明毫秒上界或内核行为。

Linux 路径使用系统 libc.so.6 的数据报接口和 POLLRDHUP。未在 musl、Windows 或 ARM64 上实测本次修改。原有其他平台转发路径保留。本组结果不覆盖跨机积压、大量路由同时退出及整体资源效率。

另在三个独立命名空间中复跑，增加 /proc/<pid>/exe 身份检查。digest-1 至 3 确认受管网关来自当轮数据目录，进程映像 SHA-256 与加载测试镜像的 krun 一致。删除 Service 到旧路径消失分别耗时 254、508、556 ms。该检查依赖 Linux procfs。

K3s 生产契约另见 k3s-native.txt。node2 K 0.9.2 和 macOS K 0.9.3-3-g3b7fb1f-dirty 使用内置证明器禁用缓存，48 个函数的 71 项义务名称和结果逐行相同。
