# K3s 缺陷审查报告

审查对象是 `k3s` 项目当前 `main` 工作树。审查覆盖 K 源码、HTTP/2、TLS/mTLS、认证、路径边界、Raft 持久化、CRI、数据面、多节点合同测试和 Native K 证明。

本次审查没有宣称 GA 放行。

## 已确认并修复的问题

### 明文监听可被配置到非回环地址

`--disable-tls` 会把 HTTPS 端口回退为 HTTP，显式 `--port` 也会启用明文监听。原逻辑只依赖调用者自行选择安全地址，`--bind-address 0.0.0.0` 会使明文 API 暴露在所有接口。

修复在 `src/interfaces/cli.k`。明文监听现在要求绑定地址是 `localhost`、`::1` 或 `127.0.0.0/8`。新增 `plaintext_bind_allowed` 合约，CLI 合同测试覆盖 `--disable-tls` 和显式 `--port` 两条路径。

### Bootstrap Token 过期日期接受了不存在的日历日期

过期时间解析只检查了月份范围和 1 到 31 日，原实现会接受 `2024-04-31`。同时会静默忽略时间戳尾部内容，造成非规范值按 UTC 解析。

修复在 `src/interfaces/auth_middleware.k`。解析器检查每月天数、闰年、UTC 规范格式和完整输入长度。`calendar_day_valid` 具有 Native K 后置条件。企业 K 测试覆盖无效日期和额外时区尾缀。

### HTTP/2 可复用已经关闭的客户端流 ID

HEADERS 只检查奇数 ID，允许客户端重新使用已经结束的流。现在要求客户端流 ID 严格递增且为奇数，违规连接收到 `PROTOCOL_ERROR` GOAWAY。

### HTTP/2 连接级请求体没有总预算

单流上限和 64 个并发流上限组合后，连接可累积约 1 GiB 请求体，造成内存压力。现在连接级 body arena 上限为 64 MiB，超限返回 413 并释放该流。

## 验证结果

- `make audit` 通过，依赖图、架构方向和 runtime pin 检查通过。
- `k test tests/test_domain.k --offline --build -v` 通过。
- `k test tests/test_application.k --offline --build -v` 通过。
- `k test tests/test_enterprise.k --offline --build -v` 通过。
- `k verify main.k --solver builtin --stats` 通过。
- Native K 统计为 `functions=3449`、`obligations=15005`、`compiler_proved=14787`、`smt_verified=218`、`counterexamples=0`、`vacuous=0`、`unknown=0`、`failed=0`、`assumed_ffi=151`。
- `python3 -m py_compile` 覆盖新增和修改的 Python 测试，通过。
- `git diff --check` 通过。
- `make build` 在本次修复前后均有成功构建记录。最后一次尝试重建时，仓库外已有的长期本机 soak 进程和执行窗口使 runtime 子目标收到 SIGTERM，当前 `build/k3s` 保留此前成功构建产物。K 测试和 Native K 验证直接从最新源码通过。
- Wave 1 真实本地 E2E 通过，包含标准 CRI、三控制面故障转移和观测性。
- Wave C 真实本地 E2E 通过，包含三节点 Raft、外部 KEK、线性读、租约降级和两阶段快照。
- Wave K 使用 Python 3.12/OpenSSL 3.5 通过，包含 curl HTTP/2、并发多路复用、严格 mTLS 和 PostgreSQL 线协议。
- Enterprise multi-node contracts 五个 Block 全部通过，包含跨节点 Service、UDP relay、NetworkPolicy、SSA、Webhook、镜像 GC、Raft failover 和 datastore endpoint。
- `make test` 已运行至 K CRI 离线 7 测试和多组后续门禁，K CRI 7 测试全部通过，audit delivery、Secret、NetworkPolicy、事务、WAL recovery、ConfigMap capacity 和 Deployment projection 也通过。顶层长命令在后续 phase 测试启动阶段超过本次执行窗口，因此不能把整条 `make test` 记为完整通过。单独重跑的 Phase 0 已通过。

## 仍然存在的阻塞项和风险

### Raft SQLite 写入错误被忽略

`src/application/raft_cluster.k` 的 `append_raft_log_entry` 和 `commit_raft_log_up_to` 忽略了 SQLite bind 和 step 返回值。日志追加失败时调用者仍可能继续复制，提交失败时元数据可能已经推进。这是持久化一致性风险，尚未在本次审查中改动，应该在企业 GA 前增加故障注入并改为 fail-closed。

### HTTP/2 SETTINGS 兼容性缺口

服务端对客户端 SETTINGS 的数值没有应用，且接收帧上限为 65536，而服务端声明的默认最大帧为 16384。当前上限避免了无界帧，但还缺少完整的 RFC 9113 设置协商和发送端流控验证。

### 本机 Python 3.9 不能验证 TLS 1.3

macOS 自带 Python 3.9 链接 LibreSSL 2.8.3，`ssl.HAS_TLSv1_3` 为假。使用它运行 Wave K 会得到 `SSLEOFError`，这不是服务端 TLS 1.3 失败。Python 3.12/OpenSSL 3.5 运行同一测试全通过。后续 CI 应固定支持 TLS 1.3 的 Python 运行时。

### CLI snapshot WAL 断言依赖平台行为

`tests/cli_contracts.py` 的 `snapshot_wal` 假定关闭 SQLite 连接后 `state.db-wal` 一定消失。当前 macOS SQLite 在 `wal_autocheckpoint=0` 时会保留该文件，纯 Python SQLite 也可复现。该测试假设需要单独修正或改成验证内容和恢复语义，不能通过删门禁规避。

### 远程浸泡入口当前不可用

SSH 别名 `4090` 当前连接到 Windows OpenSSH（`127.0.0.1:2223`），没有此前 `/work/k3s-multinode-72h-20261227/soak-72h-rolefix/soak.log` 路径，也没有 Linux systemd 服务。为了避免误操作，本次没有停止、重置或替换任何可能存在的浸泡进程。远程 72 小时浸泡的最新周期、WAL 和异常计数仍需恢复原 Linux 入口后读取。

## GA 结论

72 小时浸泡的完成状态本次无法从当前远程入口确认，Raft SQLite 错误处理和远程浸泡证据仍未闭合。因此本报告不宣称企业 GA 放行。
