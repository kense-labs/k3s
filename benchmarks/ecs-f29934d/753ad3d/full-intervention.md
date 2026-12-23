# full41-a3cf86c468 运行中干预记录

2026-12-23 UTC，node1 和 node2。09:39:03 poststart HTTP hook 和 09:44:11 activeDeadlineSeconds 更新测试分别超时。发现预载列表漏掉 pause、kitten、nonewprivs，尚未通过独立复跑确认超时原因。

两台主机在 09:49:49 补入 pause，node1 在 09:50:08、node2 在 09:50:09 补入另外两个镜像。随后在两台主机用 tests/conformance_images.py 校验 16 个归档及运行时标签均通过。清单 SHA-256 为 f490546719a672b8aa74a64d5897fa24efea368d93ddac1e15a6e9d37a1fcc4e。node1 上独立空目录和空标签表均被拒绝。

本轮保留失败，仅用于诊断。发布验收需使用完整镜像集和全新状态独立跑完。

最终 462 项中 459 通过、3 失败。第三项 ImageVolume Always 在补入镜像后超时。原版 tests/check_conformance.py 通过二进制和报告摘要核验后以 FAIL incomplete log 拒绝验收。[失败列表](full41/failures.json)按 Ginkgo It 项统计。完整日志和原始报告保存在 node1 的 /work/k3s-ga-f29934d/full41-a3cf86c468/x86_64 及本地受限归档中，含内网环境细节，仓库记录[原始摘要](full41/SHA256SUMS)。
