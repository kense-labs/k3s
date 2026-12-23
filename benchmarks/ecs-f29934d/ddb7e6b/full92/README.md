# Linux x86_64 双节点全量 Conformance 通过（462 / 462）

2026-12-23，运行 `full92-9ab4e76726`（提交 `ddb7e6b7d4dbc42a027d0f9fe9e7cb9fa6b6fd73`），在原生 Linux x86_64 双节点 ECS 上单轮连续执行官方 Kubernetes v1.37.3 Conformance 全部 462 项测试（含 29 项 Serial），结果 **462 Passed / 0 Failed / 0 Pending**（耗时 5219.186 s，无重试、无拼接）。

已在 `k3s-node1` 现场通过独立校验脚本 `tests/check_conformance.py` 审计：

```text
PASS single-run v1.37.3 Conformance evidence 462/462
```

- 二进制 SHA-256：`aa2e15cc90a30dffad6801aa753c565620cab9a72c629a0ddd2bd3887f23e3cd`
- JUnit SHA-256：`cccc8944ba8b6e695c3f4d780b8f66b2047afd6f33fe3f82fa0dc7f50cec6bcc`
- Ginkgo JSON SHA-256：`65b64ca722f410825d62db325cc5cb7d5f02e53dfb6d5bd7d6912c95637d4a01`
- 日志 SHA-256：`9ab71243800b54a081b664200ac020dd412129eb9b6984a5f7985c37692fac6`

解压各 `.gz` 文件可还原与 `campaign.json` 摘要完全匹配的原始报告和清单。
