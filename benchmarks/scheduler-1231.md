# 调度与节点子网容量复核

在 macOS ARM64 上使用 K 0.9.6 构建。每轮从内存 SQLite 初始化并迁移，再经应用层注册节点、创建 Pod。计时仅包括一次调度调用。每轮校验调度总数以及所有节点的 Pod 数量。主机同时存在其他编译任务，结果仅用于功能复验。

```sh
k build benchmarks/scheduler.k --locked --offline -O2 -o build/scheduler
for i in 1 2 3; do build/scheduler fleet; done
k build tests/test_pod_cidr_capacity.k --locked --offline -o build/check-cidr
build/check-cidr
```

| 节点 / Pod | 第一次 ms | 第二次 ms | 第三次 ms |
| --- | ---: | ---: | ---: |
| 8 / 32 | 7.401 | 6.763 | 7.395 |
| 100 / 300 | 126.782 | 99.028 | 113.646 |
| 1000 / 3000 | 4979.900 | 4301.356 | 6355.634 |

默认单个 /16 池按第 1 至 254 个 /24 分配。千节点场景显式分四个池，前缀为 10.88. 至 10.91.。此处只测试调度，未部署多池路由、1000 台真实机器或 3000 个运行中实例。节点准入单测另行验证单池耗尽、显式重复、失败回滚、续租及新池分配。已有集群中的重复分配需要另行排查，升级不会自动修改已注册节点的子网。
