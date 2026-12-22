# Kubernetes v1.37.3 候选版本验证

历史 ARM64 汇总包含并行首轮 426/433、定向复测 7/7 和串行 29/29。仅凭该汇总无法验证新版本。CI 的历史检查和校验器单元测试均不代表真实集群通过。

在可信运行器上记录实际部署的候选 ELF、Git 提交、镜像清单和节点拓扑。使用固定镜像索引 registry.k8s.io/conformance@sha256:538e0c8a9a07739b9f5de902c512f7cc49d6bda94c7dd2f3ce72179cdd170a8f。清单来自镜像内 /usr/local/bin/e2e.test --list-tests，保留含 [Conformance] 的名称，去掉文件行号后排序。462 项中含 29 项 [Serial]。

内部单次运行门禁要求 Ginkgo focus 为 `\[Conformance\]`，不设置 skip、重试或其他过滤，保留完整日志。每个架构独立保存至同一批次目录的 aarch64 和 x86_64 子目录。每个子目录包含 k3s、e2e.log、junit_01.xml、campaign.json。最后一项由部署运行器记录以下字段。

|字段|来源|
|---|---|
|commit|候选源码完整 Git SHA|
|arch|aarch64 或 x86_64|
|run|本次批次 ID|
|image|上述索引摘要，含 sha256 前缀和冒号|
|sha256|已部署 ELF 的小写 SHA-256 十六进制|
|junit_sha256|原始 XML 的小写 SHA-256 十六进制|
|log_sha256|原始日志的小写 SHA-256 十六进制|

在候选提交上运行 `make verify-conformance CONFORMANCE_EVIDENCE=/path/to/run RUN_ID=批次ID`。任一架构缺失即失败。工具校验材料内部一致性，部署身份、未修改的执行器和真实拓扑仍需核对可信运行器记录。其他版本应独立发现清单。CNCF 正式认证另需提交审核。
