# K 原生验证与 Deployment 并发检查

2026-12-22 在 macOS ARM64 与本机 OrbStack Linux ARM64 上执行。编译与验证继续分离。

## 复测

使用包含 klang 提交 de97b22 的编译器，将 K 指向该可执行文件。

```sh
make K="$K" audit verify-native NATIVE_VERIFY_FLAGS=--no-cache
make K="$K" verify-native
make K="$K" verify-native
make K="$K" verify
```

[原生结果](native.txt) 使用基于 ed27e19 构建的 K v0.9.3 开发版，包含 de97b22 的验证器改动。生产函数 deployment_reconcile_delta 由编译器证明一项前置条件，内置求解器证明两项后置条件。禁用缓存、首次启用、再次执行的命中数依次为 0、0、2。每次都实际运行两个模型。

| 模型 | 参与者 | 生成状态 | 不同状态 | 捕获变异 |
| --- | ---: | ---: | ---: | ---: |
| DeploymentReconcile | 2 | 511 | 211 | 3/3 |
| DeploymentReconcile | 3 | 1777 | 646 | 3/3 |
| ResourceVersionCAS | 2 | 28 | 21 | 3/3 |
| ResourceVersionCAS | 3 | 497 | 309 | 3/3 |

[Deployment 的 TLC 对照](deployment-tlc.txt) 与原生模型在两种规模的计数一致。纯 K 模型对每个状态检查租约写入、活跃副本上限、就绪副本上限及有无后继。模型使用生产副本差值函数，其他并发动作来自有界抽象。计数一致不能证明状态图等价，也没有覆盖任意规模的活性。

完整 make audit verify 使用同版本改动前的 ed27e19，关闭证明缓存。记录了 32 条 Z3 PASS，36 套 TLA+ 模型各两个规模，捕获 121 + 38 个变异。WrappedOnly 和 ExternalRequired 已检查，尚未加入冻结基线。

[Linux 实测](linux-e2e.txt) 使用 K v0.9.2、GCC -O0 和已构建的 Linux ARM64 运行时。执行了 tests/tls_dispatch.py 和通过 tests/run_cri_e2e.py 启动的 tests/run_live_krun_e2e.sh。三轮集群测试各自清理到零 Pod、容器和沙箱。同一虚拟机另行通过无缓存契约检查和两个原生模型。此次未复跑官方 CNCF 一致性套件，未据此判断发布性能。
