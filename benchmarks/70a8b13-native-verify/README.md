# 独立原生验证实测

2026-12-22，macOS ARM64。K3s 生产代码为 70a8b13，编译器对照为 681e8e8 和 ed27e19 的独立 Release 构建。两个入口均选择生产函数 `workload_ctx::deployment_reconcile_delta`，验证 `delta` 和 `bounded_cleanup`。前提是活跃且未终止的副本数非负，生产调用方传入数组长度。原有构建流程保持独立。

## 使用

使用支持原生证明的 K 工具链。macOS 默认 v0.8.5 的同名命令只做包检查。实测使用独立的 klang 构建，并在相邻 krun 仓库使用 K3s CI 指定的 53027aa。保持 k.lock 不变。先用 `"$K" audit --locked` 核对输入。

- `make K="$K" verify-native` 使用本地证明缓存、冻结的生产契约和独立的纯 K 并发模型。
- `make K="$K" verify` 对上述契约强制使用 `--no-cache`，并执行原有的 Z3 和 TLC 门禁。
- `python3 -B tests/bench_verify_native.py "$OLD_K" "$K"` 在已有 runtime 构建输入的工作区复测。报告每次的墙钟时间、子进程 CPU 时间、实际命中数和外部函数假设数。

## 配对结果

[原始 40 次采样](paired.jsonl) 分别预热后交替运行，每组 5 次，表中为中位数。每次启动新进程，计入解析、类型检查和输出。宿主机并行运行其他工作。这里的单函数基准不含 CAS 枚举、TLC、Z3 或服务启动耗时。

|入口|编译器|绕过缓存 ms|热缓存 ms|绕过缓存 CPU ms|热缓存 CPU ms|
|---|---|---:|---:|---:|---:|
|main.k|681e8e8|6992.28|6853.70|3270.74|3261.84|
|main.k|ed27e19|6705.05|6762.37|3053.86|3042.27|
|verify_workload.k|681e8e8|90.40|101.75|80.22|80.21|
|verify_workload.k|ed27e19|100.03|91.63|81.39|81.68|

新版热缓存切换到小入口后，墙钟中位数缩短约 74 倍。主要收益来自缩小导入范围。两个入口的外部函数假设数分别为 125 与 0，不能将两项局部证明推广到完整服务。热缓存各命中 2 项，绕过缓存均为 0 项。小入口的无缓存墙钟中位数有所增加。单看缓存，CPU 时间变化很小。

[合成负载](synthetic.jsonl) 使用 16 个有界整数绝对差函数，每个函数证明非负、上界和按大小关系分支的精确值。首次写入空缓存后交替采样 3 轮。48 项全部命中时墙钟中位数 24.85 ms，绕过缓存为 28.04 ms。首次写入为 373.97 ms，不能用这次冷启动推算稳定提速。

## 验收边界

- [原生输出](native.txt) 记录冻结契约及纯 K 模型。ResourceVersionCAS 在 2、3 名写入者下分别生成 28、497 个状态，去重后 21、309，与 TLC 一致。每个规模均检测出丢失更新、版本不递增、漏写 Outbox 三种变异。状态数一致不能证明模型完全等价。
- [编译器检查](compiler-checks.txt) 包括独立命令行、缓存损坏、导入规约改变、空前缀匹配结果、标准库冻结和声明检查。[编译器验证协议](compiler-formal.txt) 涵盖 51 项 Z3 定理、42 项反例检查、TLC 模型和 4 项变异。
- [K3s 形式化检查](k3s-formal.txt) 记录 32 条 Z3 PASS 和 TLC 摘要。原有 36 套模型在两个规模下通过，121 + 38 个预期变异均捕获。原生步骤与原有验证脚本分别执行。
- [OrbStack ARM64 原生复验](linux-native.txt) 在 K v0.9.2 上直接执行上述两条 K 命令，关闭缓存。该实例未安装 make。编译器缓存修改的执行测试使用 macOS 优化构建。
- [Linux ARM64 三轮集群检查](linux-e2e.txt) 使用 K v0.9.2 生成的单二进制、GCC -O2、托管 krun 与 kubectl。每轮结束 Pod、容器和沙箱均为零。另用同一生成源码和 GCC -O0 完成 [Deployment 及事务故障注入检查](linux-quick.txt)。本次未重新运行官方 462 项一致性套件。

|产物|SHA-256|
|---|---|
|macOS klang 对照|881f6f47655fa4895625b7426627ed2cd94738eee8d5ed8f67753c9b1c8d6cc7|
|macOS klang 候选|73fc3b52ce0073a7a74d455b7e3787ccfe21d3e2b1273e5ace7d89bf5c422f36|
|Linux ARM64 K3s GCC -O2|888d9015476a8fdcea42bd5a63c34393bec50fe04520a8c2461f0779a6187832|
|Linux ARM64 K3s GCC -O0|0e0649ffad879eb1dca557585e68286131dec6c9135ff757abec94a8de745e46|
