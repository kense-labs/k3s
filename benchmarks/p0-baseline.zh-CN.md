# v1.37.10 性能与验证基线（2026-12-22）

本轮变更仅涉及测量。没有生产代码优化，六项 P0 均未验收。

[历史原始数据](upstream-linux-arm64-historical.json)与[本轮原始数据](upstream-linux-arm64-v1.37.10.json)来自不同轮次。仅本轮两列可直接同机比较。OrbStack Linux aarch64，12 个逻辑 CPU，使用通过 SHA256SUMS 的 GitHub v1.37.10 ARM64 发布包和 Go v1.37.4+k3s1。编译和模型检查结束后运行一次扩展基准，两个二进制的 SHA-256 在 JSON 内。API 基准配置了不存在的外部 CRI socket，RSS 不能代表带工作负载的整套集群。

```sh
bash tests/bench_isolated.sh /path/to/k3s-v1.37.10-linux-arm64/k3s /usr/local/bin/k3s
```

|指标|历史 K|本轮 K|本轮 Go|
|---|---:|---:|---:|
|新连接 QPS / P50 ms|188.9 / 5.20|157.7 / 6.40|212.2 / 2.02|
|8 并发 QPS / P99 ms|11685.2 / 16.93|9127.5 / 3.66|2386.9 / 7.85|
|32 并发 QPS / P99 ms|未测|9189.6 / 12.38|1457.1 / 120.41|
|32 并发最大耗时 ms|未测|25.06|136.31|
|空闲 RSS MiB|12.21|94.83|360.17|
|恢复连接 QPS / P50 ms|未测|未取得票据|477.6 / 1.92|

K 的首个探测连接没有取得票据，恢复尝试为 0。Go 的 200 次尝试均确认 session_reused。并发统计包含每个客户端的首次握手，原有重试逻辑保留。单轮数据无法证明无毛刺。

## 验证范围

- 在 e7b8c50 和 CI 固定依赖的独立工作树中执行 make audit test build verify 成功。krun 与 knix 的架构脚本通过。现有 30 项 Z3 检查、CRI 模型检查和 verify_tla.sh 通过。后者报告 10 个模型、36 个不变量。未新增 P-256 或 X25519 算术证明。
- TLS 签名路径 sign_p256_drbg 每次调用 times_base 校验公钥，随后再次调用生成签名点。服务端启动 16 个 TLS 工作线程。尚无分阶段计时证明各自耗时占比。
- enterprise_service.k 的 cmd_save_enc_state 仍写入 primary_key 和 prev_key。同库风险未消除。现有模型不证明外置 KEK 的安全性。
- 沙箱历史 K 为 9.23 s 和 1.92 MiB，runc 为 8.10 s 和 5.25 MiB。缺少 krun-arm64，k3s-node-1 API 拒绝连接，未重测。
- aster 在 SSH 登录前断开。未完成原生 x86_64、跨主机长稳、Ginkgo 扩展或 CNCF 复验。462/462 来自已有报告。19,296/19,296 属于 v1.37.9，当前版本 missed 未知。
