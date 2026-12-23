# 官方 LimitRange 和 OpenAPI 专项

2026-12-23，node2 为 Server，node1 为 Agent，均为 Linux x86_64。两台机器均 Ready 后运行 Kubernetes v1.37.3 e2e.test。Ginkgo 用时 36.256 秒，LimitRange 2/2、CustomResourcePublishOpenAPI 9/9 通过。过滤掉 3195 项，未计作全量验收。

选择表达式为 `(LimitRange|CustomResourcePublishOpenAPI).*\[Conformance\]`。以下 SHA256 按解压后的原始文件计算。

| 文件 | SHA256 |
|---|---|
| k3s | d9d549825a22133916b19b14ea11a04d3cac4ec55eeebdba3fb3920557dc064f |
| e2e.test | 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671 |
| ginkgo.json | 3f5154bf0e0dda1a784ab632ceecde09b19ebd65be6676d9a3edfc3698e150d4 |
| junit.xml | 912b66e63f940427f3d7d9c763bd34e2722cac559e0916d586d7df9f1aff7c29 |

同一源码的 Linux SQLite 故障注入未通过。命名空间在准入检查后并发进入 Terminating 时，空 limits 的创建返回 422，既有断言要求 404。该版不可发布，另见后续 9be5707 的修复。
