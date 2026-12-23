"""Render node4 evidence only after checking workload, executable hashes and sample counts."""
import argparse
from collections import Counter
import gzip
import json
import math
from pathlib import Path

from check_efficiency import check_series


def check_quantiles(stats, histogram, count):
    """Replay bench.pct ranks at the microsecond resolution retained on disk."""
    previous = 0
    seen = 0
    entries = iter(histogram)
    for key, percentile in (("p50_ms",50), ("p99_ms",99), ("p999_ms",99.9), ("max_ms",100)):
        rank = round((percentile / 100.0) * (count - 1))
        while seen <= rank:
            micros, weight = next(entries)
            seen += weight
        value = stats.get(key)
        if (type(value) not in (int,float) or not math.isfinite(value) or value < previous
                or not micros / 1000 <= value < (micros + 1) / 1000):
            raise ValueError(f"{key} inconsistent with latency histogram")
        previous = value


def report(folder):
    def read(name):
        return json.loads((folder/name).read_text())

    runs = [[read(f"candidate-{scene}-{i}.json") for i in range(1,6)]
            for scene in ("read","mixed")]
    outcome = check_series(*runs)
    first = runs[0][0]
    short = read("candidate-isolated.json")
    with gzip.open(folder/"read-tail.json.gz") as fp:
        tail = json.load(fp)
    host = short["host"]
    if any(host[k]!=first[k] for k in ("arch","cpus")) or first["kernel"] not in host["os"]:
        raise ValueError("different host configuration")
    lines = [f'# {folder.name} 同机效率复验', '',
             f'{host["arch"]}，{host["cpus"]} 个逻辑 CPU，{first["kernel"]}。'
             '8 客户端，预热 30 秒，250 QPS 采样 60 秒，混合负载每 10 次请求创建一个 ConfigMap。'
             '奇数轮 Go 先运行，偶数轮 K 先运行。双方吞吐均需至少 247.5 QPS，总体和写入 P99 均须不超过 3.5 ms。'
             '仅在双方达标时列出每 CPU 秒、每 MiB 进程树 PSS 对应吞吐的 K/Go 倍率。延迟单位为 ms。','']
    if first.get("audit_both"):
        lines.extend(["效率轮双方均核对 ConfigMap 审计计数。Go 为默认命名空间管理员读写启用阻塞式元数据审计，K 按现有访问检查写入。二者记录阶段不同。独立短测与持续连接诊断保留原有配置。",""])
    else:
        lines.extend(["效率轮 K 显式启用审计日志，Go 使用默认配置。",""])
    for key in ("k","go"):
        digest = first["rows"][key]["sha256"]
        if short["k3s_"+key]["sha256"]!=digest or tail[key]["sha256"]!=digest:
            raise ValueError("binary mismatch")
        lines.extend([f'{key.upper()} SHA-256 `{digest}`',''])
    lines.extend(['| 场景 | 轮次 | K P99 | Go P99 | K 写 P99 | Go 写 P99 | CPU 倍率 | PSS 倍率 |',
                  '|---|---:|---:|---:|---:|---:|---:|---:|'])
    for label,series in zip(("只读","混合"),runs):
        for i,run in enumerate(series,1):
            cells = [label,str(i)]
            for field in ("p99_ms","write_p99_ms"):
                for key in ("k","go"):
                    v = run["rows"][key][field]
                    cells.append(f"{v:.3f}" if v else "—")
            for field in ("requests_per_cpu_s","qps_per_mib"):
                cells.append(f'{run["ratios"][field]:.2f}×' if run["slo_met"] else "—")
            lines.append("| "+" | ".join(cells)+" |")
    counts = [sum(r["both_5x"] for r in series) for series in runs]
    verdict = "通过" if all(outcome) else "未通过"
    lines.extend(['',f'两项效率均达到 5 倍的轮次为只读 {counts[0]}/5、混合 {counts[1]}/5。五轮门禁{verdict}。'
                  '对照沿用各自默认持久化配置，未证明断电耐久性相同。','',
                  '## 独立短测','','| 负载 | K QPS | Go QPS | K P50 | Go P50 | K P99 | Go P99 |',
                  '|---|---:|---:|---:|---:|---:|---:|'])
    for name in ("read_fresh_tls_1t","read_keepalive_1t","read_concurrent_8t","read_concurrent_32t"):
        values = [short[key][name][field] for field in ("qps","p50_ms","p99_ms") for key in ("k3s_k","k3s_go")]
        if any(not math.isfinite(v) or v<=0 for v in values):
            raise ValueError("invalid short run")
        lines.append("| "+" | ".join([name,*map(str,values)])+" |")
    for key in ("k","go"):
        row = short["k3s_"+key]
        sess = row["read_tls_resumption_1t"]
        lines.extend(['',f'{key.upper()} 空闲 RSS {row["idle_mem"]["rss_mb"]:.2f} MiB。'
                      f'TLS 会话恢复尝试 {sess["attempts"]} 次，成功 {sess["resumed"]} 次。'])
    lines.extend(['','## 持续连接诊断','','逐秒直方图见 read-tail.json.gz。持续连接诊断不代替独立短测。','',
                  '| 驱动 | 并发 | K QPS | Go QPS | K P99 | Go P99 | K P99.9 | Go P99.9 | K 最大 | Go 最大 |',
                  '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|'])
    expected = {(mode,n) for mode in ("thread","process") for n in (1,8,32)}
    for k,g in zip(tail["k"]["runs"],tail["go"]["runs"]):
        pair = k["mode"], k["lanes"]
        if pair not in expected or pair!=(g["mode"],g["lanes"]):
            raise ValueError("missing or duplicate mode")
        expected.remove(pair)
        for row in (k,g):
            if row["seconds"]!=10 or row["errors"] or row["n"]<=0 or not 0<row["qps"]<math.inf:
                raise ValueError("incomplete diagnostic")
            # Buckets use completion time. The last requests can cross the deadline.
            last = int(row["n"]/row["qps"])
            buckets = row["per_second"]
            if (len(buckets)<row["seconds"] or len(buckets)!=last+1
                or any(b["second"]!=i for i,b in enumerate(buckets))):
                raise ValueError("missing completion window")
            if sum(b["n"] for b in row["per_second"])!=row["n"]:
                raise ValueError("sample count mismatch")
            combined = Counter()
            for b in row["per_second"]:
                hist = b["histogram_us"]
                if (not hist or any(type(n)!=int or n<=0 or type(t)!=int or t<0 for t,n in hist)
                    or any(x[0] >= y[0] for x,y in zip(hist, hist[1:]))
                    or sum(n for _,n in hist)!=b["n"]):
                    raise ValueError("histogram mismatch")
                check_quantiles(b,hist,b["n"])
                combined.update(dict(hist))
            check_quantiles(row["steady"],sorted(combined.items()),row["n"])
        cells = [*map(str,pair),str(round(k["qps"])),str(round(g["qps"]))]
        cells.extend(f'{r["steady"][v]:.3f}' for v in ("p99_ms","p999_ms","max_ms") for r in (k,g))
        lines.append("| "+" | ".join(cells)+" |")
    if expected or any(len(tail[key]["runs"])!=6 for key in ("k","go")):
        raise ValueError("missing diagnostic pair")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",type=Path)
    print(report(parser.parse_args().folder))
