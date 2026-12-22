# 中间候选 d2ddbdf

[新候选验收报告](../66c8984-orbstack/README.md)取代本次中间结果。arm64-load.json 是并行编译与测试期间的单轮数据。upgrade.txt 记录与 11cadd6 之间的五阶段升级验证。amd64-translated-knix.json 只记录环境诊断。

[native-timing.json](native-timing.json)比较同机 macOS 的独立 make verify-native，使用 klang de97b22。基线逐项执行 3 个冻结证明入口和 5 个模型，优化版本批量验证同一组契约并共用模型编译。预热后交替执行 7 轮，核对模型输出逐字一致，中位耗时 605.19 ms 降至 222.07 ms。66c8984 新增 HPA 契约，未纳入该时间对比。正式验证仍禁用证明缓存。
