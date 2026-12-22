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

## 本机 OrbStack ARM64 运行

仅适用于可清空的专用测试集群。套件会创建和删除资源。两台实例使用相同的候选 ELF，在 server-0 上运行 tests/orb_conformance.py。先核对两个实例各自 /proc/<MainPID>/exe 的 SHA-256。运行器核对本地服务、回环 API、两个 Ready 节点、测试程序摘要和清单，不会代替操作者验证远端 ELF。

将固定索引的 ARM64 镜像中 /usr/local/bin/e2e.test 提取到受保护的持久目录。以 ga42 为例，服务器使用用户服务 k3s-ga42.service，程序为 /tmp/ga42/k3s，数据目录为 /tmp/ga42/data，集群节点名为 server-0 和 agent-0。运行编号必须唯一，已存在的结果目录会触发拒绝。

```sh
python3 -B tests/orb_conformance.py --runner "$RUNNER" --commit "$CANDIDATE_COMMIT" --run ga42
```

使用相同参数发现和运行全部 3,206 项中的 462 项。额外指定 node-os-distro=ubuntu 会使该镜像注册 14 个非 Conformance 存储用例，无法匹配固定的总数。保留默认值，不改动测试程序及清单。原始证据输出到测试程序旁的 ga42/aarch64，包含节点信息、候选二进制、日志和最终报告。日志可能含集群敏感信息，须限制访问。只有进程正常退出且 check_conformance.py 验证完成才计为通过。
