# Linux 控制面工作线程的内存策略

Linux ARM64 和 x86_64 构建使用 K 绑定，通过 prctl 设置 PR_SET_THP_DISABLE。指定外部 CRI 端点时，server 在加载配置与 PKI 之前设置。使用托管运行时时，server 在启动 krun 后、创建镜像拉取、DNS 和 TLS 工作线程之前设置。大量小型线程堆因此不必各自占用整张 2 MiB 透明大页。已建立的映射可能保留大页。

作用范围为当前服务器进程及之后派生的子进程。已启动的网关、独立 agent、父进程和主机全局配置保持原状。内核拒绝设置时，程序打印警告并按原有策略运行。macOS 无此设置。通过 make runtime 按目标系统选择 K 绑定，再编译单二进制。更新旧工作树后需重新执行 make runtime 或 make build。

若需继承启动环境，例如对照性能，在启动服务前设置 `K3S_THP_POLICY=inherit`。当父进程已禁用 THP 时，该选项也不会主动打开它。

## 验证

在原生 Linux 环境中完成构建后运行以下命令。第一项对默认配置施加 15 MiB 限制。第二项只记录对照。第三项启动真实托管服务，核对父进程、服务器和网关的内核状态。

```sh
env -u K3S_THP_POLICY python3 -B tests/idle_memory.py build/k3s --max-rss-kib 15360
K3S_THP_POLICY=inherit python3 -B tests/idle_memory.py build/k3s
KRUN_BIN="$PWD/build/runtime/krun" KRUN_KNIX_BIN="$PWD/build/runtime/knix" python3 -B tests/worker_memory.py
```

空闲探针使用不存在的外部 CRI socket，经 mTLS 读取并等待两秒后采样。disable_thp 表示探针是否主动改变父进程设置，server_thp_enabled 表示服务器实际内核状态。托管网关、工作负载和压力测试期间的资源消耗应单独测量。
