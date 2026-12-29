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

### Raft SQLite 写入失败没有闭环

`append_raft_log_entry` 和 `commit_raft_log_up_to` 原先忽略 SQLite prepare、bind、step 和变更行数。失败时复制流程可能继续推进，导致日志、快照和 `raft-meta.json` 的状态不一致。

修复在 `src/application/raft_cluster.k`。两个写入函数现在返回成功状态并要求 `SQLITE_DONE` 以及正的变更行数。暂存写入、日志提交、快照文件和元数据任一步失败都会恢复 `.raft-committed.db`，清除暂存元数据，恢复失败时立即降级当前 leader。`tests/enterprise_multinode_contracts.py` 新增 SQLite `RAISE(IGNORE)` INSERT 和 UPDATE 触发器故障注入，最终构建下请求返回 500/503 且资源没有残留。

## 验证结果

- `make audit` 通过，依赖图、架构方向和 runtime pin 检查通过。
- `k test tests/test_domain.k --offline --build -v` 通过。
- `k test tests/test_application.k --offline --build -v` 通过。
- `k test tests/test_enterprise.k --offline --build -v` 通过。
- `k verify main.k --solver builtin --stats` 通过。
- Native K 统计为 `functions=3451`、`obligations=15008`、`compiler_proved=14789`、`smt_verified=219`、`counterexamples=0`、`vacuous=0`、`unknown=0`、`failed=0`、`assumed_ffi=151`。
- `python3 -m py_compile` 覆盖新增和修改的 Python 测试，通过。
- `git diff --check` 通过。
- 本机 arm64 构建 `build/k3s` 已由 `k build --locked --offline main.k -O2 -o build/k3s` 完成。随后使用 Zig `x86_64-apple-macos` 交叉编译器和 `--standalone` 生成 `build/k3s-x86_64`，`file` 确认为 Mach-O x86_64，Rosetta 可启动。x86_64 产物通过 ClusterIP、CRI ContainerStatus、Enterprise 五 Blocks 和完整 3/3 live E2E。
- Wave 1 真实本地 E2E 通过，包含标准 CRI、三控制面故障转移和观测性。
- Wave C 真实本地 E2E 通过，包含三节点 Raft、外部 KEK、线性读、租约降级和两阶段快照。
- Wave K 使用 Python 3.12/OpenSSL 3.5 通过，包含 curl HTTP/2、并发多路复用、严格 mTLS 和 PostgreSQL 线协议。
- macOS 本机 `tests/probe_clusterip.py` 通过，ClusterIP UDP、TCP、DNS 和发布 UDP relay 均成功。
- `tests/cri_reply_loss.py` 通过，包含丢失 `ContainerStatus` 回复、重启恢复、worker 重启和无残留 CRI 对象。
- `tests/run_cri_e2e.py tests/run_live_krun_e2e.sh` 在最终构建上完成 3/3 轮，三轮均通过真实多节点 API、CRI、ClusterIP UDP/TCP、DNS、Ingress、NodePort、Raft、PVC、RBAC 和清理门禁。
- `tests/run_cri_e2e.py tests/run_live_krun_e2e.sh` 使用 `build/k3s-x86_64` 再次完成 3/3 轮，结果相同。
- Enterprise multi-node contracts 五个 Block 全部通过，包含跨节点 Service、UDP relay、NetworkPolicy、SSA、Webhook、镜像 GC、Raft failover 和 datastore endpoint。
- Enterprise multi-node contracts 新增 Raft SQLite `RAISE(IGNORE)` INSERT/UPDATE 故障注入，Block 3 通过，写入失败返回 500/503，回滚后 GET 为 404。
- `make test` 已运行至 K CRI 离线 7 测试和多组后续门禁，K CRI 7 测试全部通过，audit delivery、Secret、NetworkPolicy、事务、WAL recovery、ConfigMap capacity 和 Deployment projection 也通过。顶层长命令在后续 phase 测试启动阶段超过本次执行窗口，因此不能把整条 `make test` 记为完整通过。单独重跑的 Phase 0 已通过。

## 仍然存在的阻塞项和风险

### HTTP/2 SETTINGS 兼容性缺口

服务端对客户端 SETTINGS 的数值没有应用，且接收帧上限为 65536，而服务端声明的默认最大帧为 16384。当前上限避免了无界帧，但还缺少完整的 RFC 9113 设置协商和发送端流控验证。

### 本机 Python 3.9 不能验证 TLS 1.3

macOS 自带 Python 3.9 链接 LibreSSL 2.8.3，`ssl.HAS_TLSv1_3` 为假。使用它运行 Wave K 会得到 `SSLEOFError`，这不是服务端 TLS 1.3 失败。Python 3.12/OpenSSL 3.5 运行同一测试全通过。后续 CI 应固定支持 TLS 1.3 的 Python 运行时。

### CLI snapshot WAL 断言依赖平台行为

`tests/cli_contracts.py` 的 `snapshot_wal` 假定关闭 SQLite 连接后 `state.db-wal` 一定消失。当前 macOS SQLite 在 `wal_autocheckpoint=0` 时会保留该文件，纯 Python SQLite 也可复现。该测试假设需要单独修正或改成验证内容和恢复语义，不能通过删门禁规避。

### 远程浸泡入口当前不可用

SSH 别名 `4090` 当前连接到 Windows OpenSSH（`127.0.0.1:2223`），没有此前 `/work/k3s-multinode-72h-20261227/soak-72h-rolefix/soak.log` 路径，也没有 Linux systemd 服务。为了避免误操作，本次没有停止、重置或替换任何可能存在的浸泡进程。远程 72 小时浸泡的最新周期、WAL 和异常计数仍需恢复原 Linux 入口后读取。

本机另有一个独立的 klang 168 小时 soak 进程，PID 34386，截至本报告生成时已运行约 1 小时。它当前只写入构建完成标记，最终 JSON 报告要等进程结束后才生成。该进程不是 4090 上的 k3s 72 小时浸泡，不能替代远程证据，也未被本次测试中断。

## GA 结论

72 小时浸泡的完成状态本次无法从当前远程入口确认，Raft SQLite 错误处理和远程浸泡证据仍未闭合。因此本报告不宣称企业 GA 放行。
