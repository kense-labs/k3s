# 9970719 同机实测对照（k3s-node1, Intel Xeon Icelake 8C32G）

2026-12-23，Linux 6.8.0-49-generic x86_64，单机隔离网络命名空间（`tests/bench_isolated.sh`）。

- Pure-K K3s 提交：`9970719`（`k-crypto-tls` 锁定 `2af54c41dfceecb1cfecd77d03ab4e88b4fabb23`，SHA-256 `605c58b80d69172f358b2791824eaa739b61d6cfa12d1e54059d63e2fc0ce8e4`）
- Go K3s 对照：SHA-256 `ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107`

## 1. 独立短测（`isolated.json`）

| 指标 | Pure-K K3s (`9970719`) | Go K3s | 对比 |
|---|---:|---:|---:|
| 二进制体积 | **10.71 MB** | 81.48 MB | 7.6× 更小 |
| 冷启动中位数 | **108.0 ms** | 2,114.0 ms | 19.6× 更快 |
| 空闲 RSS / PSS | **14.25 / 11.96 MiB** | 351.15 / 351.05 MiB | 29.4× PSS 节省 |
| 压测后 RSS / PSS | **33.36 / 30.44 MiB** | 431.38 / 432.83 MiB | 14.2× PSS 节省 |
| `read_fresh_tls_1t` QPS / P50 / P99 | **347.2 / 2.81 ms / 3.45 ms** | 184.0 / 2.96 ms / 100.08 ms | 1.89× QPS |
| `read_tls_resumption_1t` QPS / P50 / 成功数 | **740.0 / 1.10 ms (200/200)** | 223.4 / 2.02 ms (200/200) | 3.31× QPS |
| `read_keepalive_1t` QPS / P50 | **8,269.7 / 0.11 ms** | 763.1 / 1.29 ms | 10.8× QPS |
| `read_concurrent_8t` QPS / P99 | **6,318.9 / 6.69 ms** | 1,700.8 / 9.92 ms | 3.72× QPS |
| `read_concurrent_32t` QPS / P99 | **6,462.7 / 19.49 ms** | 1,750.2 / 93.10 ms | 3.69× QPS |
| `cm_create_100` QPS / P50 / P99 | **1,274.7 / 0.36 ms / 6.94 ms** | 450.0 / 1.66 ms / 9.10 ms | 2.83× QPS |
| `cm_get_100` QPS / P50 | **8,281.5 / 0.12 ms** | 856.4 / 1.15 ms | 9.67× QPS |
| `secret_create_50` QPS / P50 / P99 | **4,407.8 / 0.21 ms / 0.36 ms** | 570.8 / 1.69 ms / 2.57 ms | 7.72× QPS |

## 2. 混合读写效率（`mixed-1.json`，250 QPS / 8 客户端 / 10% ConfigMap 写入）

K 启用审计日志（核验 13,500 GET + 1,500 POST 全量精确落盘），Go 使用默认配置。

| 指标 | Pure-K K3s (`9970719`) | Go K3s | 倍率 |
|---|---:|---:|---:|
| 总体 P99 | **0.665 ms** (≤ 3.5 ms) | 5.215 ms (> 3.5 ms) | 7.84× 更低 |
| 写入 P99 | **2.379 ms** (≤ 3.5 ms) | 16.401 ms (> 3.5 ms) | 6.89× 更低 |
| 每 CPU 秒请求数 | **8,569.4** (1.750 s) | 552.5 (27.152 s) | **15.51× CPU 效率** |
| 平均进程树 PSS | **18.65 MiB** (峰值 19.99 MiB) | 496.32 MiB (峰值 510.84 MiB) | **26.61× 内存效率** |

注：因 Go K3s 本身未满足 3.5 ms 写入与总体 P99 门禁，`bench_efficiency.py` 按严格双边门禁返回 `slo_met=false`；32C64G `k3s-node4` 完整五轮交替系列已排队（`k3s-efficiency-9970719.service`）。
