# 纯 K K3s 四台 ECS 阶段验收

2026-12-23，Linux x86_64。**整体 5 倍资源效率和企业 GA 尚未通过。** 本目录按二进制区分结果，禁止用不同候选的最好成绩组合验收。

## 候选与证据

| 版本 | 范围 | SHA-256 |
|---|---|---|
| f29934d | 原始基线，baseline-* | 2c911feb0150c69b713c5d99c5cfd98976ec1d325de7891af84dd2809f9718f1 |
| e1995c1 | 加入写入多数派门禁，candidate-* | 7a1d8dbc23de23a82fde67033be82cf0a98ee4f1c20cc348538143c883b907a9 |
| 535b62f | WAL 优化前，intel-before-wal | 31d00419128335d81cb0910f4de20c0bf681bd0ad79ffadda8391661cfd8cae5 |
| cf3f6fd | WAL 优化后，intel-after-wal* 和 intel-isolated | e885ac0458544e7ca756beed30ca516c69efc30d66f39a35c68c1683e5b65dfd |
| f8cd0f6 | 加入快照与投票成员校验，独立子目录 | 78ca03128d9d94f2d91a8f77d130d2e893b26199dd141e4d9c62193fc7421c3a |
| Go v1.37.4+k3s1 | 上游 75430119，Go 1.26.12 | ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107 |

f8cd0f6 的 K3s v1.37.10+k3s1 由 node2 使用 K v0.9.2、GCC 13.3.0、离线锁定依赖与 -O2 构建，10,286,296 字节。k.lock 摘要为 b1e2db2fb500e7dc189e3ce76cfa642e956f36a13172a6120163b81aec9ea759。四机分发均核对哈希。中转编排机仅负责 SSH 中转。

## 等负载实测

在同一台机器分时运行两个服务端。隔离网络、PID 和运行目录，关闭 Agent。8 个客户端以固定时间表通过 mTLS 读取 1 KiB ConfigMap，混合模式每十次改为一次创建。预热 30 秒，采样 60 秒，共 15,000 次，检查 HTTP 状态、名称、命名空间及载荷。排队时间计入延迟。每组新建连接，CPU 计时包含客户端约 0.2 秒启动等待。客户端 CPU 不计入服务端 cgroup，进程树 PSS 每约 250 ms 取样。CPU 效率按成功请求数除以 CPU 秒计算，内存效率按 QPS 除以平均 PSS 计算。两版都须完成目标的至少 99%，整体及写入 P99 均须 ≤3.5 ms，两个效率比均须 ≥5。五轮顺序交替，任一轮失败则该场景不通过。

### node3 · Intel 8 vCPU · 250 QPS · 90% 读和 10% 创建

| 实测 | K 写 P99 ms | Go 写 P99 ms | K 整体 P99 ms | K 请求/CPU 秒 | K PSS MiB | 共同延迟门槛 |
|---|---:|---:|---:|---:|---:|---|
| [优化前](intel-before-wal.json) | 34.18 | 13.01 | 0.782 | 8,859 | 19.99 | 未通过 |
| [优化后](intel-after-wal.json) | 2.02 | 15.96 | 0.556 | 9,718 | 20.32 | 未通过 |
| [优化后，Go 先测](intel-after-wal-reverse.json) | 1.81 | 15.43 | 0.579 | 8,588 | 20.43 | 未通过 |

450 次单独创建的系统调用跟踪中，最慢的五次在 49–89 ms，伴随 fdatasync。另做每组 600 次、间隔 40 ms 的探针，默认、1 秒、0.5 秒、默认四组 P99 依次为 15.09、1.83、1.98、34.39 ms。生产改动在后台协调线程空档每秒尝试 PASSIVE 检查点，保留 SQLite 自动检查点与原同步策略。测试覆盖未释放的读事务、长协调周期、强杀与重启。单轮优化后 K 的 P99.9 仍有 15.59 ms，存在尖峰。Go 写入超过门槛，不能据此认定等质量效率达标。

### node4 · AMD EPYC 7H12 32 vCPU · 控制面

[原版 250 QPS](baseline-read-250.json) 纯读的效率比为 15.53 和 25.50。[1,000 QPS](baseline-read-1000.json) 的 Go P99 为 13.15 ms，双方未同时达标。[原版混合](baseline-mixed-250.json) 的 K 和 Go 写入 P99 为 26.04 和 23.64 ms。下表为 e1995c1 的五轮测试，延迟均为 ms。未通过轮次不计算有效倍率。

| 轮次和负载 | K 整体 P99 | Go 整体 P99 | K 写 P99 | Go 写 P99 | CPU / 内存效率比 |
|---|---:|---:|---:|---:|---|
| [纯读 1](candidate-read-1.json) | 0.58 | 2.02 | — | — | 15.95× / 25.97× |
| [纯读 2](candidate-read-2.json) | 0.66 | 2.05 | — | — | 15.08× / 26.11× |
| [纯读 3](candidate-read-3.json) | 0.61 | 12.80 | — | — | 未达标 |
| [纯读 4](candidate-read-4.json) | 0.62 | 14.68 | — | — | 未达标 |
| [纯读 5](candidate-read-5.json) | 0.59 | 2.07 | — | — | 16.62× / 25.57× |
| [混合 1](candidate-mixed-1.json) | 0.96 | 9.81 | 25.25 | 17.79 | 未达标 |
| [混合 2](candidate-mixed-2.json) | 3.32 | 9.42 | 32.69 | 23.12 | 未达标 |
| [混合 3](candidate-mixed-3.json) | 7.82 | 16.71 | 44.61 | 26.78 | 未达标 |
| [混合 4](candidate-mixed-4.json) | 7.46 | 9.68 | 49.86 | 18.90 | 未达标 |
| [混合 5](candidate-mixed-5.json) | 2.59 | 10.38 | 48.60 | 18.56 | 未达标 |

### 短时并发测试

| 同机对照 | 空闲 RSS MiB | 新 TLS QPS / P50 ms | 8 并发 QPS / P99 ms |
|---|---:|---:|---:|
| [node4 原版 K](baseline-isolated.json) | 12.25 | 184.7 / 5.36 | 4462.8 / 11.29 |
| [node4 e1995c1](candidate-isolated.json) | 12.25 | 183.2 / 5.42 | 4678.7 / 7.73 |
| [node4 同轮 Go](candidate-isolated.json) | 359.68 | 189.2 / 2.82 | 1533.5 / 8.76 |
| [node3 cf3f6fd](intel-isolated.json) | 14.25 | 202.9 / 4.91 | 6365.8 / 6.11 |
| [node3 同轮 Go](intel-isolated.json) | 364.80 | 173.7 / 2.79 | 903.3 / 85.90 |

以上为原始短测脚本，与等负载测试的服务配置和统计口径不同。新连接 200 次，8 并发 800 次，32 并发 3,200 次。未达到完整握手 450 QPS 和 8 并发 12,000 QPS、P99 <3.5 ms 的联合目标。node2 上独立采集 1,500 次完整 mTLS GET 的 [perf 报告](candidate-tls-perf.txt)，4,380 个用户态 CPU 样本中模乘占 61.78%，X25519 占 5.32%。本批未改 TLS 算法和会话恢复。

## f8cd0f6 正确性

- [三台独立 ECS](f8cd0f6/quorum.txt) 初始 Leader 为 node2。三副本成功复制，阻断加入快照后成员数仍为三，停一台仍可写读，停两台返回 503 且查询为 404。原版同类隔离下曾返回 201 和 200。另在单机注入加入快照失败，修复前残留一个无效成员，修复后为零。尚未证明写入已在本地提交、复制中途丢失多数派时对其他读者不可见。跨数据库及元数据文件的崩溃原子性仍需验证。
- [双机](f8cd0f6/two-host.txt) 覆盖 TLS 注册、远程宿主端口回显、租约过期、端点撤回、暂缓调度、同 UID/CID 恢复和清空 CRI。[三轮 live E2E 摘要](f8cd0f6/live.txt) 来自 node3，包含 Secret 外置 KEK、在线轮转、故障回滚、私有沙箱所有权、PVC、DNS 和快照。撤销 root 的 DAC 覆盖能力，确保只读目录注入有效。三轮均清空 Pod、容器和沙箱。
- [验证摘要](f8cd0f6/verification.txt) 和 [原始文件哈希](f8cd0f6/raw.sha256)。在隔离副本上执行 make audit test build verify。K v0.9.3-3-g3b7fb1f-dirty 原生无缓存检查 8 个生产函数、9 个 SMT 后置条件。node2 构建前也用 K v0.9.2 运行原生门禁。5 个 K 模型的 10 组边界状态计数和 TLC 一致。现有 Z3、TLC 与变异门禁保留。[三组启动恢复](f8cd0f6/start-recovery.txt)通过。独立所有权模型采用 TLC 1.8，主门禁采用锁定的 TLC 1.7.4。函数契约不覆盖调度、磁盘故障或网络交错。
- 官方 v1.37.3 amd64 测试按镜像索引、清单、层和二进制摘要校验，3,206 条清单中 462 个目标名称与仓库完全匹配。运行编号 ga7-48ebd9bcb3，node2 为 server-0，node1 为 agent-0。node3 另跑 16 副本 72 小时长稳。以上两项在最终报告通过前均视为未验收。四机均为 x86_64，尚缺 ARM64、混合架构、覆盖率刷新、完整上游套件、100 沙箱突发、业务迁移和多故障域证据。

## 远程卷回归更新

f8cd0f6 的双机全量测试已出现 ConfigMap、subPath 和依赖 Secret 的 Webhook 失败。后续 0c6c47c 在两次独立集群中复验以上 3 项均通过，详见[卷授权报告及原始文件](0c6c47c/README.md)。尚不能宣称此版本 462/462。

## 复跑

```sh
bash tests/bench_efficiency_series.sh /path/to/k3s-k /path/to/go-amd64 new-results
python3 -B tests/check_efficiency.py new-results
python3 -B tests/ecs_quorum.py <bastion-host> /work/k3s-ga-q7 "$(shasum -a 256 /path/to/k3s-k | cut -d' ' -f1)" k3s-node2 k3s-node1 k3s-node3
```

基准要求 Linux cgroup v2 写入权限及可用的用户、挂载和网络命名空间。三机测试要求预置同摘要的 k3s/build/k3s、systemd、独立内网地址和空闲端口。仅清理各自运行编号的目录和服务。

四台机器的[运行中抽样](f8cd0f6/hosts.json)记录了 CPU、时钟同步、THP、MTU、挂载传播、cgroup 控制器及三种二进制摘要。通过 `python3 -B tests/ecs_inventory.py benchmarks/ecs-f29934d/f8cd0f6/inventory.example.json` 复核，部署路径在私有清单中调整。SSH 两段均校验主机密钥，输出排除内网地址。抽样在负载运行中执行，包含读取二进制计算摘要的开销。单秒 CPU steal 不能代表整轮性能，也不能证明故障域独立。
