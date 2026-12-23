# 远端 Pod 证书投射

node2 为 Server，node1 为 Agent。使用从两台机器核对 SHA256 的同一份 Linux x86_64 二进制 43e45e73169784534c363194ec929efc8f43c05b605eb8093f0a20275ae1797f。官方 Kubernetes v1.37.3 e2e.test SHA256 为 8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671。

948584a 全量运行中的 Projected PodCertificate 默认有效期用例等待 Pod 启动 300 秒后失败。d7e2461 选择同一个用例，1/1 通过，套件耗时 2.164 秒。服务器 k3s_watch_events 中对应请求的 ADDED、MODIFIED 记录均为 agent-0，maxExpirationSeconds 均为 86400。该结果仅覆盖一个用例。原始报告解压后 SHA256 如下。

- ginkgo.json 为 a796783a7a00941d113d7861a5500202bead31904d3479064a41091a673bf0a7
- junit.xml 为 3cf2292ae4ba26ab1149519280185696165b13c297d2168ce3860894a4e10b95

Linux 私有网络测试使用独立 OpenSSL 签名，核对挂载私钥对应的公钥。节点直接创建、列举通用请求均为 403，错误节点、未挂载卷、错路径、错误版本、替换签发者、伪造签名和删除后的读取均被拒绝。测试覆盖 ECDSAP256 首次签发，未验证跨周期自动续期、吊销或其他密钥类型。

K builtin 对生产函数 certificate_lifetime 无缓存证明 3 条后置条件。TLC PodCertificateScope 在两个规模下检查 400、2608 个不同状态，队列清空，12 个变异全部检出。模型抽象了授权、签发和取回之间的绑定变化，不证明证书编码或网络活性。
