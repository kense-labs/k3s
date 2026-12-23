# 官方 LimitRange 和 OpenAPI 专项

2026-12-23，node2 为 Server，node1 为 Agent，均为 Linux x86_64。两台机器均 Ready 后运行 Kubernetes v1.37.3 e2e.test。Ginkgo 用时 36.373 秒，LimitRange 2/2、CustomResourcePublishOpenAPI 9/9 通过。过滤掉 3195 项，未计作全量验收。

选择表达式为 `(LimitRange|CustomResourcePublishOpenAPI).*\[Conformance\]`。以下 SHA256 按解压后的原始文件计算。

| 文件 | SHA256 |
|---|---|
| k3s | f23f9a6820b9587de3a7dde3068ed34a0b03931fd94be416906c794fea5e9649 |
| e2e.test | 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671 |
| ginkgo.json | 03707020324381a835f01bed0df560d95f43e5c58691d84e1076ccc9761572ca |
| junit.xml | 4bf54197280fd000386bcb3e6eb9776a054a752e93d8424ac61037da18f1ef1f |

本次使用修复命名空间终止状态优先级后的 9be5707。SQLite 故障注入包含首行和尾部游标错误、绑定错误以及 11 个并发命名空间终止用例，均通过。独立的 enterprise_multinode_contracts.py 仍发现同名 LimitRange 携带空列表时返回 422，原有测试要求资源冲突 409。保留该失败，禁止将本次官方专项当作企业验收通过。
