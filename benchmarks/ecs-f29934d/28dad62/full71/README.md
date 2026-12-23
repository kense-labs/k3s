# Linux x86_64 双节点全量测试未通过

2026-12-23，运行 full71-a26a4fa97f。Kubernetes v1.37.3 官方清单中 462 个用例全部执行，461 个通过。唯一失败项为 [sig-cli] Kubectl client Guestbook application should create and stop a working application [Conformance]。此次运行未通过 tests/check_conformance.py，不能签发通过报告。

campaign.json 记录提交、二进制、JUnit 和日志摘要。解压各 gzip 文件可获取原始报告和清单。归档前已核验二进制、JUnit、日志摘要，以及 Ginkgo 实际执行的 462 个名称与 tests/conformance-v1.37.3.txt 完全一致。

[修复后的五次定向复测](../../ddb7e6b/README.md)使用另一版二进制，不能与本轮合计。另见[同版本资源效率对照](../efficiency.md)。
