# K3s 缺陷审查报告

审查对象是 `k3s` 当前工作树。审查覆盖 K 源码、HTTP/2、TLS/mTLS、认证、Raft 持久化、CRI、ClusterIP 数据面、多节点合同测试和 Native K 证明。本报告没有宣称企业 GA 放行。

## 本轮修复

### macOS ClusterIP UDP 与 CRI ContainerStatus exchange

根因在 `src/interfaces/k8s_proto.k`。`decode_msg_fields` 在进入已有的 last-wins 路径前拒绝了重复 singular tag。Kubernetes protobuf 写入可能重复 `ObjectMeta` 标量、`DeleteOptions` 前置条件和 Secret 类型字段，解析结果应保留最后一次值或合并后的消息。提前返回 false 会让 API protobuf transcode 失败，CRI 侧表现为不完整 exchange，最终在 macOS ClusterIP UDP 场景中暴露为 ContainerStatus 失败。

现在 singular scalar/message occurrence 走 last-wins 路径。未知字段、错误 wire type、截断字段、重复 envelope/container 字段和重复 map entry 仍然 fail closed。`tests/api_contracts.py` 增加了重复标量的正向持久化断言，并保留 malformed wire 的 422 断言。`DeleteOptions` 重复前置条件现在验证为协议有效但 stale 的 409。

### Raft SQLite 故障注入目标竞态

`tests/enterprise_multinode_contracts.py` 在快照故障注入后重新选取当前 leader，并在三个 Raft 成员的 `k3s_raft_log` 上安装 `RAISE(IGNORE)` trigger。这样请求即使在注入窗口内发生选举，也不会被转发到未安装 trigger 的成员。测试继续要求 500/503、无对象残留和成员列表不变。

### HTTP/2 SETTINGS

`src/interfaces/cli.k` 解析并校验 peer `MAX_CONCURRENT_STREAMS`、`MAX_FRAME_SIZE`、`INITIAL_WINDOW_SIZE` 和 `MAX_HEADER_LIST_SIZE`，并发流上限、解压后的 header-list 大小和响应 DATA 分片使用 peer 设置。`src/infrastructure/http2_codec.k` 增加 HEADERS/CONTINUATION 和 DATA 分片辅助逻辑，watch 首帧也遵守 peer frame size。`tests/waveK_upstream_tls_pg.py` 新增 header-list 超限拒绝回归，并覆盖合法和非法 SETTINGS 以及大 ConfigMap 分片。动态发送窗口和 WINDOW_UPDATE 调度仍未闭合。

### 其他已保留修复

`tests/cli_contracts.py` 将 macOS SQLite sidecar 差异改为完整性断言。worker `--kubelet-port` 的可重复部署逻辑来自既有 main 提交，本轮没有通过手工远程修改替代部署工具。

## 测试结果

本轮修改的文件是 `src/interfaces/k8s_proto.k`、`src/interfaces/cli.k`、`src/infrastructure/http2_codec.k`、`tests/api_contracts.py`、`tests/enterprise_multinode_contracts.py`、`tests/cli_contracts.py`、`tests/waveK_upstream_tls_pg.py` 和本报告。根因与修复见上文。

以下命令和门禁均通过。

- `k test tests/test_domain.k --offline --build -v`
- `k test tests/test_application.k --offline --build -v`
- `k verify main.k --solver builtin --stats`
- `make audit`
- `python3 -m py_compile tests/ga_multinode_dataplane.py tests/api_contracts.py tests/enterprise_multinode_contracts.py tests/cli_contracts.py tests/waveK_upstream_tls_pg.py`
- `git diff --check`
- `make test` 中的前置检查、7 项 CRI live suite、审计与存储回归、Phase 0–3、Wave 1–K 已按 Makefile 顺序完成并通过。7 项 CRI suite 的独立重跑结果为 `7 passed; 0 failed`。

完整的前台 `make test TLS_PYTHON=python3.12` 两次在 CRI suite 运行期间收到执行器 SIGTERM，没有出现测试断言失败。随后把同一 Makefile 命令逐项直接重跑，所有步骤均返回 0。该环境现未取得单次前台 `make` 进程自然退出的证据，不能把两次 SIGTERM 伪装成完整聚合命令通过。

Native K 最终统计如下。

- `functions=3455`
- `obligations=15009`
- `compiler_proved=14790`
- `smt_verified=219`
- `counterexamples=0`
- `vacuous=0`
- `weak_spec=0`
- `unknown=0`
- `failed=0`
- `assumed_ffi=151`

Wave H 和 Wave K 的 arm64、x86_64 回归均通过。Wave K 包含 HTTP/2 SETTINGS、严格 mTLS 和 PostgreSQL wire gate。

## 真实多节点 E2E

最终 arm64 构建 `build/k3s` 的 `tests/run_cri_e2e.py tests/run_live_krun_e2e.sh` 完成 3/3 轮。最终 x86_64 构建 `build/k3s-x86_64` 同样完成 3/3 轮。两组结果都覆盖以下门禁。

- 多节点 API、3-server Raft HA、leader failover 和 catch-up
- worker 重启、agent credential rejection 和服务恢复
- ClusterIP UDP/TCP、跨节点 relay、Service、DNS UDP/TCP、Ingress、NodePort
- NetworkPolicy deny/allow
- CRI RunPodSandbox、CreateContainer、StartContainer 和 ContainerStatus 丢回复恢复
- PVC、WAL crash recovery、RBAC、SSA、Webhook、snapshot restore 和清理
- 每轮结束时零 Pod、零 container 和零 sandbox 残留

最终 x86 目标回归也通过 `tests/probe_clusterip.py`、`tests/cri_reply_loss.py` 和 `tests/enterprise_multinode_contracts.py`。本轮 x86 live E2E 的第一次重跑暴露了 Raft 故障注入只覆盖单个 leader 的竞态，另一次独立重跑暴露了同一窗口内写入绕过 trigger 的 201。修复为三个成员全部安装 trigger 后，独立 Block 3 和完整 x86 3/3 E2E 均通过。没有放宽 500/503 断言，也没有把失败尝试记作通过。

macOS Python 3.9 使用 LibreSSL 2.8.3，不支持 TLS 1.3。standalone Python 3.9 的 `SSLEOFError` 不是服务端 TLS 失败。真实门禁使用 Python 3.12/OpenSSL 3.5。

## 远程拓扑和浸泡

用户提供的远程基线仍是 3 个 control-plane 加 1 个 worker。当前 UU 客户端已按授权重启并重新尝试 AI Lab's 4090，但客户端继续显示无法连接服务器。随后 `ssh -p 2223 admin@127.0.0.1` 返回 connection refused。此前短暂可达的入口是 Windows 10 22631 OpenSSH，缺少 `/work/k3s-multinode-72h-20261227` 和 `k3s-rolefix-soak-72h.service`。因此本轮没有停止、重置或替换任何远程浸泡进程，也没有得到新的远程日志。

远程 72 小时浸泡的周期数、节点 Ready、Raft 成员、Pod 分布、异常数、周期耗时和 WAL 增长均无法从当前入口读取。不能用本地结果替代这些指标。

本机另有独立的 klang 168 小时 soak。PID 为 `34386`，命令是 `test/soak/run_soak.py build/k --duration-sec 604800`。最近采样显示已运行约 3 小时 40 分钟，最终 JSON 尚未生成，stdout 文件仍为空。它不是 k3s 远程 72 小时服务，不能替代远程证据。本轮没有中断它。

本地 live WAL 回归记录了 pinned reader 场景下 `WAL bytes 7399552`，并在 SIGKILL 后完成 128 ConfigMap 和重启写入。远程 WAL 指标仍不可用。

## 尚未完成的 GA 阻塞项

- 4090 远程入口当前拒绝连接，远程 72 小时服务和日志无法验证
- 72 小时浸泡尚未完成，也没有可核验的远程周期、异常和 WAL 报告
- HTTP/2 动态发送窗口和 WINDOW_UPDATE 调度仍是兼容性风险
- 两次单进程 `make test` 前台运行在 CRI suite 期间收到执行器 SIGTERM。所有组成命令随后逐项顺序通过，但仍保留该聚合证据缺口

## GA 结论

72 小时浸泡明确未完成。远程浸泡证据未恢复，HTTP/2 完整流控风险仍未闭合。本报告不宣称企业 GA 放行。
