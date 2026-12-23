# 异步双向 TLS 证书有效期回归

测试仅使用临时实例及测试 CA。OpenSSL 生成同一密钥、同一身份的四张证书。每次连接使用新的 TLS 上下文，服务端始终为同一进程。对两个监听端口分别请求命名空间列表。复现命令为 `K3S_BIN=/path/to/k3s python3 -B tests/tls_validity.py`。

| 客户端 | 1d62921 macOS | d722971 macOS 与 Linux x86_64 |
|---|---|---|
| 有效 | 两端 200 | 两端 200 |
| 已过期一天 | API 返回 200，测试中止 | 两端拒绝连接 |
| 一天后生效 | 未执行 | 两端拒绝连接 |
| 续签 | 未执行 | 两端 200 |

上游包提交 8b8f1efa5713942dbd0a3d541f4d348e6ec1ad58。Linux 节点拉取 GitHub 连接中断后，通过同一已发布提交的 Git bundle 恢复 K 包缓存。未改变 k.kcl 和 k.lock 的远程地址、版本和摘要。node2 使用 K 0.9.2、-O2，二进制 SHA256 为 b28064f2e280586e504ef389223b4c5f5e6e3b643b7d85a0b0bfb376b52910dd，k.lock 为 1c05c8939d396aac118a51a93031cd27750ca1a69dda88fda30b044b7257b532。

node2 私有网络中复验托管运行时、卷和身份、委托认证、三副本故障切换、双监听端口并发。首次脚本从旧测试目录调用新增测试，找不到文件。改为从对应版本目录调用后，整组退出码 0。额外探针确认节点直接创建与列举 PodCertificateRequest 返回 403。

macOS ARM64 使用 K v0.9.3-3-g3b7fb1f-dirty，make audit test build verify 和启动所有权验证通过。K3s 18 个生产函数的 25 条冻结后置条件无缓存验证通过。TLS 包的有效期闭区间及顺序两项后置条件由内建求解器证明，见 verification/validity.lock。日期解析、系统时钟、证书链仍依赖实现与测试。原有 TLS 有限模型 992 个观察值、两组 TLC 及变异校验通过。此记录不覆盖完整 PKIX、吊销、侧信道或全量一致性。
