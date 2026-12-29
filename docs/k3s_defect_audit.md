# K3s 缺陷审查报告

审查对象是当前 `k3s` 工作树，覆盖 K 源码、CRI、ClusterIP 数据面、HTTP/2、TLS/mTLS、认证、Raft、多节点合同测试、部署模板和 Native K 证明。本报告不宣称企业 GA 放行。

## 本轮修复

### macOS ClusterIP UDP 的 CRI ContainerStatus exchange

故障出现在 macOS UDP relay 的处理时序。overlay 同步线程在旧路径中没有稳定的独立 UDP worker，`ContainerStatus` 和 `PodSandboxStatus` 的串行 CRI 查询可能占住路由同步循环。完整多节点套件在这段窗口内会看到 ClusterIP UDP 回包超时，表现为 CRI ContainerStatus exchange 失败。

本轮修复了四个相关点。

- `src/infrastructure/net_services.k` 使用容量 128 的 ByteChannel 和最多 8 个独立 UDP relay worker，worker 创建失败时保留同步线程内联回退。
- UDP job 记录创建时间，超过 2 秒的排队 datagram 在 worker 中丢弃。过期 UDP 请求已经没有可交付的响应，不能继续占用 CRI worker。
- `src/infrastructure/cri_runtime.k` 为 UDP ownership proof 使用最多 1 秒的 CRI 状态调用 deadline，同时继续要求 ContainerStatus、PodSandboxStatus、UID、node、sandbox、IP 和 running 状态全部匹配。任何状态不完整都 fail closed。
- `tests/probe_clusterip.py` 固定 readiness 检查选中的 listener，避免 manifest 刷新时重复读取到已关闭的 UDP socket。

真实 x86_64 和 arm64 ClusterIP probe 均通过，完整三轮 E2E 也均通过。没有删除 UDP 断言，也没有忽略 CRI 错误。

### 其他已保留的 GA 修复

`src/interfaces/cli.k` 的 HTTP/2 SETTINGS、窗口更新和响应公平性修复已经闭合。`tests/waveK_upstream_tls_pg.py` 现在在长生命周期 watch 存在时同时发送 8 个 sibling stream，其中包含 7 个读取和 1 个 ConfigMap 写入，全部必须在 2 秒内完成。该 gate 同时覆盖小窗口、watch 初始事件、ALPN、mTLS 和 PostgreSQL wire。

`tests/api_contracts.py` 在删除 RC 后等待异步 Pod 清理，再注册临时节点，避免把合法的 `node changed or still owns pods` 并发保护误判为测试失败。

`tests/enterprise_multinode_contracts.py` 的 Pod 清理接受已被高 term Raft 回收的 404，同时保留 CRI 对象归零检查。Raft 故障注入继续覆盖 `state.db`、`.raft-committed.db` 和 `.raft-base.db`，并通过日志 INSERT/UPDATE 触发器确认回滚 fail closed。

worker systemd 模板继续把 `--kubelet-port` 纳入可重复部署流程。macOS E2E 脚本继续优先使用非 LibreSSL OpenSSL，避免 PKCS#10/DER 签名流程被系统 LibreSSL 误报。

## 测试、构建和证明

最终构建通过，文件类型分别为 `build/k3s` 的 Mach-O arm64 和 `build/k3s-x86_64` 的 Mach-O x86_64。

以下命令均通过。

- `k test tests/test_domain.k --offline --build -v`
- `k test tests/test_application.k --offline --build -v`
- `k verify main.k --solver builtin --stats`
- `make audit`
- `bash tests/test_worker_deploy.sh`，worker systemd 模板和 `--kubelet-port` 渲染通过
- `make TLS_PYTHON=python3.12 test`
- `make verify`，15 个 TLA+ 规格、56/56 不变量、0 escape hatch，10 个 Native/TLC 状态计数一致
- `python3.12 -m py_compile tests/ga_multinode_dataplane.py tests/api_contracts.py tests/enterprise_multinode_contracts.py tests/waveK_upstream_tls_pg.py tests/probe_clusterip.py`
- `bash -n tests/run_live_krun_e2e.sh`
- `git diff --check`
- `K3S_BIN=build/k3s KRUN_BIN=build/runtime/krun KRUN_KNIX_BIN=build/runtime/knix python3.12 -B tests/waveK_upstream_tls_pg.py`，watch fairness 8 sibling streams 通过
- `make TLS_PYTHON=python3.12 test`，追加 gate 日志为 `build/defect-audit/make-test-fairness-batch.log`

`make test` 聚合结果为 0，锁定 K 测试 7/7、Phase 0–3 和 Wave A–K 全部通过。Wave K 的 HTTP/2、严格 mTLS 和 PostgreSQL wire gate 均为 4/4。

Native K 最终统计来自 `build/defect-audit/k-verify-udp-fresh.log`。

- `functions=3457`
- `obligations=15024`
- `compiler_proved=14804`
- `smt_verified=220`
- `cached=164`
- `counterexamples=0`
- `vacuous=0`
- `weak_spec=0`
- `unknown=0`
- `failed=0`
- `assumed_ffi=151`

新增的 `overlay_udp_job_is_fresh` 具有 `requires` 和 `ensures`，证明没有 counterexample、unknown 或 failed obligation。`tests/verify_api.py` 同步检查 Raft `!send_snap` 保护条件，避免证明入口落后于生产安全逻辑。

## 真实多节点 E2E

命令 `python3.12 -B tests/run_cri_e2e.py tests/run_live_krun_e2e.sh` 使用当前源码重建的两个架构分别完成 3/3。

- x86_64 日志为 `build/defect-audit/e2e-x86-udp-fresh.log`
- arm64 日志为 `build/defect-audit/e2e-arm64-udp-fresh.log`

两组日志都包含以下门禁。

- 3-server Raft HA、leader failover、catch-up 和跨节点 relay
- worker 重启、agent credential rejection、服务恢复和 Raft 数据一致性
- ClusterIP UDP/TCP、Service、DNS UDP/TCP、Ingress、NodePort
- NetworkPolicy deny/allow
- CRI RunPodSandbox、CreateContainer、StartContainer 和 ContainerStatus 丢回复恢复
- PVC、WAL crash recovery、RBAC、SSA、Webhook、snapshot restore 和清理
- 每轮结束零 Pod、零 container 和零 sandbox 残留

独立 ClusterIP probe 5 次连续通过。完整 E2E 输出中的 UDP gate 均为 `PASS published UDP route to mixed guest on port 1053`。真实测试使用本机 live krun CRI 和 kubectl，不是静态模拟。

## 远程拓扑和浸泡

远程基线仍是 3 个 control-plane 加 1 个 worker，入口是 SSH 主机 `4090`。UU 客户端本轮再次按用户授权退出并重新打开，但当前检查仍返回以下结果。

```
ssh -o ConnectTimeout=5 4090 ...
ssh: connect to host 127.0.0.1 port 2223: Connection refused
```

本轮没有停止、重置或替换远程 `k3s-rolefix-soak-72h.service`，也没有修改远程日志。路径仍为 `/work/k3s-multinode-72h-20261227/soak-72h-rolefix/soak.log`。

因此以下远程指标当前无法读取。

- 浸泡实际运行时长和周期数
- 4 个节点的 Ready 状态、3 个 Raft 成员状态和 Pod 分布
- 周期耗时增长曲线和异常计数
- 远程 WAL 增长

本机回归曾记录 `WAL bytes 7399552`，这是本地 WAL recovery 指标，不能替代远程 WAL。远程浸泡也没有可核验的完成记录。

## 尚未完成的 GA 阻塞项

- 4090 远程入口继续拒绝连接，无法采样服务和浸泡日志
- 72 小时浸泡尚未完成，也没有远程周期、异常和 WAL 证据

## GA 结论

72 小时浸泡明确未完成。远程浸泡证据尚未恢复，远程可达性是当前未闭合的 GA 阻塞项。本报告不宣称企业 GA 放行。
