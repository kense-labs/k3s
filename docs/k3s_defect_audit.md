# K3s 缺陷审查报告

审查对象是 `k3s` 当前工作树。审查覆盖 K 源码、HTTP/2、TLS/mTLS、认证、Raft 持久化、CRI、ClusterIP 数据面、多节点合同测试、部署模板和 Native K 证明。本报告没有宣称企业 GA 放行。

## 本轮修复

### macOS ClusterIP UDP 与 CRI ContainerStatus exchange

根因在 `src/interfaces/k8s_proto.k`。`decode_msg_fields` 在进入已有的 last-wins 路径前拒绝了重复 singular tag。Kubernetes protobuf 写入可以重复 `ObjectMeta` 标量、`DeleteOptions` 前置条件和 Secret 类型字段。解析结果需要保留最后一次值或合并后的消息。提前返回 false 会让 API protobuf transcode 失败，CRI 侧表现为不完整 exchange，最终在 macOS ClusterIP UDP 场景中暴露为 `ContainerStatus` 失败。

现在 singular scalar 和 message occurrence 走 protobuf last-wins 路径。未知字段、错误 wire type、截断字段、重复 envelope/container 字段和重复 map entry 仍然 fail closed。`tests/api_contracts.py` 保留 malformed wire 的 422 断言，并验证重复标量的最终值。真实 `tests/cri_reply_loss.py` 已覆盖 `ContainerStatus` 丢回复后的单次恢复，`tests/probe_clusterip.py` 已覆盖 ClusterIP UDP、TCP 和 metrics 路由。arm64 与 x86_64 最终三轮 E2E 均通过。

### HTTP/2 SETTINGS 与发送流控

`src/interfaces/cli.k` 解析并校验 peer `MAX_CONCURRENT_STREAMS`、`MAX_FRAME_SIZE`、`INITIAL_WINDOW_SIZE` 和 `MAX_HEADER_LIST_SIZE`。并发流上限、解压后的 header-list 大小和响应 DATA 分片使用 peer 设置。普通响应、watch 初始事件、watch 增量事件和 429 错误响应现在跟踪连接级和 stream 级发送窗口，处理 SETTINGS 初始窗口变化和 `WINDOW_UPDATE`，在窗口耗尽时等待更新后继续发送。完成的请求 stream 进入 FIFO pending 队列，不会因响应发送期间收到新请求而丢失。`h2_step_frame` 与 `h2_build_data_frame` 对窗口和返回码使用 `requires`、`ensures`。`src/infrastructure/http2_codec.k` 提供 HEADERS、CONTINUATION 和 DATA 分片辅助逻辑。`tests/waveK_upstream_tls_pg.py` 新增了客户端初始窗口为 1024、连接和 stream 窗口更新、大 ConfigMap 响应和 watch 初始事件的回归。

长生命周期 watch 仍在当前连接调度循环中占用处理时段，尚未实现与独立请求完全公平的时间片调度。这一项继续保留为 GA 阻塞项。

### Raft 故障注入和显式写入轮次

`tests/enterprise_multinode_contracts.py` 现在在三个 Raft 成员上使用 `RAISE(ABORT, ...)` 注入日志 INSERT 和 UPDATE 故障。此前 `RAISE(IGNORE)` 可能让 SQLite 语句表面成功并留下陈旧的 `sqlite3_changes` 结果，测试会误见 201。全成员触发器也消除了 leader 变化时只覆盖旧 leader 的竞态。

`src/application/raft_cluster.k` 让 `send_snap` 显式写入跳过旧确认轮次的复用。这样 join、campaign 和显式写入保留自己的镜像。现有 `src/domain/raft_ctx.k` 的 `covered_by_round` 合约继续覆盖轮次边界。新增 helper 合约曾经无法被 Native K 证明，已移除，没有以弱化规格换取通过。

### worker 可重复部署

`deploy/k3s-worker.service`、`deploy/install-worker-service.sh` 和 `tests/test_worker_deploy.sh` 将 worker 的 `--kubelet-port` 写入 systemd 模板和环境文件。模板测试验证稳定渲染并拒绝非法端口，部署流程不依赖手工远程修改。

### 本轮测试和构建可靠性修复

`tests/enterprise_multinode_contracts.py` 将 Raft 故障注入触发器同时安装到 `state.db`、`.raft-committed.db` 和 `.raft-base.db`。失败 append 的回滚会从提交快照覆盖 live 数据库，只修改 `state.db` 会让触发器消失并把故障注入误报为成功。现在所有可能的回滚源都保持 fail-closed 触发器，并在清理阶段逐一移除。OpenSSL 生成 no-SKI CA 时保留 stdout/stderr，失败会给出可定位诊断。

`tests/run_live_krun_e2e.sh` 在 macOS 上优先选择 Homebrew OpenSSL 或其他非 LibreSSL 实现，并把选择的可执行文件置于 PATH 首位。系统 `/usr/bin/openssl` 是 LibreSSL 3.3.6，不能稳定处理 worker volume 的 PKCS#10 DER 签名流程，导致测试环境误报。`tests/worker_volume.py` 现在在签名失败时报告完整输出。

一次 x86 ClusterIP UDP 失败来自旧的 `build/k3s-x86_64`。该文件的时间早于 `9625cd9`，因此不能作为当前源码的最终构建证据。重新构建到当前源码后，独立 ClusterIP probe、CRI `ContainerStatus` 丢回复测试和完整三轮 E2E 均通过。故障复现期间还发现失败测试可能留下本地 `clusterip-*` 或 `k3s-ent-multi-*` CRI 孤儿进程，清理后资源恢复。该清理对象只在本机测试临时目录，未触碰 4090 浸泡服务。

## 测试结果

最终构建为 `build/k3s` arm64 和 `build/k3s-x86_64` x86_64。下列命令均通过。

- `k test tests/test_domain.k --offline --build -v`
- `k test tests/test_application.k --offline --build -v`
- `bash tests/test_worker_deploy.sh`
- `make audit`
- `make test TLS_PYTHON=python3.12`，聚合退出码 `0`
- `python3.12 -B -m py_compile tests/ga_multinode_dataplane.py tests/api_contracts.py tests/enterprise_multinode_contracts.py tests/cli_contracts.py tests/waveK_upstream_tls_pg.py`
- `git diff --check`
- `K3S_BIN=build/k3s KRUN_BIN=build/runtime/krun KRUN_KNIX_BIN=build/runtime/knix python3.12 -B tests/waveK_upstream_tls_pg.py`
- `K3S_BIN=build/k3s-x86_64 KRUN_BIN=build/runtime/krun KRUN_KNIX_BIN=build/runtime/knix python3.12 -B tests/waveK_upstream_tls_pg.py`
- `K3S_BIN=build/k3s KRUN_BIN=build/runtime/krun KRUN_KNIX_BIN=build/runtime/knix python3.12 -B tests/run_cri_e2e.py python3.12 -B tests/probe_clusterip.py`
- `K3S_BIN=build/k3s-x86_64 KRUN_BIN=build/runtime/krun KRUN_KNIX_BIN=build/runtime/knix python3.12 -B tests/run_cri_e2e.py python3.12 -B tests/probe_clusterip.py`
- `K3S_BIN=build/k3s-x86_64 KRUN_BIN=build/runtime/krun KRUN_KNIX_BIN=build/runtime/knix python3.12 -B tests/run_cri_e2e.py python3.12 -B tests/cri_reply_loss.py`

`make test` 的锁定 K 测试 7/7、Phase 0–3、Wave 1–K 均在同一次聚合命令中通过。Wave K 在两个架构均为 4/4，覆盖 HTTP/2、严格 mTLS 和 PostgreSQL wire gate。

Native K 最终统计如下。

- `functions=3456`
- `obligations=15011`
- `compiler_proved=14792`
- `smt_verified=219`
- `cached=219`
- `counterexamples=0`
- `vacuous=0`
- `weak_spec=0`
- `unknown=0`
- `failed=0`
- `assumed_ffi=151`

## 真实多节点 E2E

`tests/run_cri_e2e.py tests/run_live_krun_e2e.sh` 使用当前重建的 arm64 完成 3/3 轮，也使用当前重建的 x86_64 完成 3/3 轮。最终日志分别保存为 `build/defect-audit/e2e-arm64-final-rebuilt.log` 和 `build/defect-audit/e2e-x86-final-clean.log`。

两组结果都覆盖以下门禁。

- 多节点 API、3-server Raft HA、leader failover 和 catch-up
- worker 重启、agent credential rejection 和服务恢复
- ClusterIP UDP/TCP、跨节点 relay、Service、DNS UDP/TCP、Ingress、NodePort
- NetworkPolicy deny/allow
- CRI RunPodSandbox、CreateContainer、StartContainer 和 ContainerStatus 丢回复恢复
- PVC、WAL crash recovery、RBAC、SSA、Webhook、snapshot restore 和清理
- 每轮结束时零 Pod、零 container 和零 sandbox 残留

Wave K 的最新日志为 `build/defect-audit/waveK-final-post-e2e.log`，其中 arm64 和 x86_64 均为 4/4。新增 watch 小窗口回归验证了初始事件必须等待 connection 与 stream `WINDOW_UPDATE`，并验证 DATA frame 不超过 peer frame cap。

一次旧 x86 完整套件在 UDP 回包处失败，随后确认二进制早于最新提交。故障现场还留下了 `/private/tmp/clusterip-*` 和 `/private/tmp/k3s-ent-multi-*` 的本地孤儿测试网关。清理后使用重建的 x86 二进制重复 probe 和完整套件均通过，最终 x86 3/3 通过，套件结束后没有残留 `krun` 或 `knix` 进程。没有放宽断言、删除门禁或忽略错误。

本轮最终 E2E 的独立日志为 `build/defect-audit/probe-clusterip-x86-rebuilt.log`、`build/defect-audit/cri-reply-loss-x86-rebuilt.log`、`build/defect-audit/volume-reclaim-x86-repro.log`、`build/defect-audit/independent-final-gates-post-e2e.log`、`build/defect-audit/waveK-final-post-e2e.log` 和 `build/defect-audit/make-test-post-e2e.log`。

## 远程拓扑和浸泡

用户提供的远程基线是 3 个 control-plane 加 1 个 worker，入口是 SSH 主机 `4090`。当前 UU 客户端按授权重启后仍显示无法连接服务器。随后 `ssh -p 2223 admin@127.0.0.1` 返回 `connection refused`。本轮没有停止、重置或替换远程 `k3s-rolefix-soak-72h.service`，也没有得到 `/work/k3s-multinode-72h-20261227/soak-72h-rolefix/soak.log` 的新内容。

远程浸泡的运行时长、周期数、节点 Ready、Raft 成员、Pod 分布、周期耗时、异常计数和 WAL 增长无法从当前入口读取。不能用本机 E2E 或本机 WAL 数字替代远程指标。

此前记录的本机 klang soak 进程当前已不在进程表中，最终 JSON 也没有可核验的完成记录。它不是远程 k3s 72 小时服务，不能替代远程证据。本轮没有停止或重置远程浸泡。

本地 live WAL 回归在 pinned reader 场景记录过 `WAL bytes 7399552`，并在 SIGKILL 后完成 128 ConfigMap 和重启写入。这是本地回归指标，远程 WAL 仍不可用。远程周期耗时持续增长与 WAL 变化本轮无法重新采样，因为入口仍未恢复。

## 尚未完成的 GA 阻塞项

- 4090 远程入口继续拒绝连接，无法采样远程服务和日志
- 72 小时浸泡尚未完成，也没有可核验的远程周期、异常和 WAL 报告
- HTTP/2 长生命周期 watch 与独立请求的完全公平时间片调度仍未闭合

## GA 结论

72 小时浸泡明确未完成。远程浸泡证据未恢复，HTTP/2 尚有未闭合的兼容性路径。本报告不宣称企业 GA 放行。
