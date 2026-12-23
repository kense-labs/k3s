"""Replay alternating TLS diagnostics, checking identities and sample counts."""
import argparse
import json
import math
from pathlib import Path
import re
from statistics import median


def positive(value):
    return type(value) in (float, int) and math.isfinite(value) and value > 0


def verify(row, digest):
    if row["sha256"] != digest:
        raise ValueError("unexpected binary")
    fresh = row["read_fresh_tls_1t"]
    if type(fresh["n"]) is not int or fresh["n"] != 200 or not positive(fresh["qps"]):
        raise ValueError("wrong fresh TLS sample")
    quantiles = [fresh[key] for key in ("p50_ms", "p95_ms", "p99_ms")]
    if not all(map(positive, quantiles)) or quantiles != sorted(quantiles):
        raise ValueError("invalid latency")
    session = row["read_tls_resumption_1t"]
    counts = [session[k] for k in ("attempts", "offered", "resumed")]
    if (not all(type(n) is int for n in counts) or counts[0] not in (0, 200)
            or not 0 <= counts[2] <= counts[1] <= counts[0]):
        raise ValueError("invalid TLS session counts")
    for key, present in (("resumed_p50_ms", counts[2] > 0), ("resumed_qps", counts[2] == 200)):
        if not (positive(session[key]) if present else session[key] is None):
            raise ValueError("unsupported resumption statistic")
    return fresh, session


def render(folder, before, after, pairs=5):
    if before == after or pairs < 1:
        raise ValueError("invalid release pair")
    ids = {}
    for line in (folder/"executables.sha256").read_text().splitlines():
        digest, name = line.split()
        if name in ids or not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("invalid manifest")
        ids[name] = digest
    if len(ids) != 3 or len(set(ids.values())) != 3:
        raise ValueError("expected three independent binaries")
    go = ids["release13/diag/go-amd64"]
    seen = set()
    host = None
    samples = {before: [], after: []}
    lines = ["# TLS 完整握手对照", "",
             "同机依次运行 K 和 Go，每端新建 200 个连接。每对调换两个 K 版本的先后顺序。"
             "延迟单位为 ms。恢复列依次为成功、提供票据、尝试次数，零次表示没有取得初始票据。", "",
             "| 轮次 | K 构建 | K QPS | K P50 | K P99 | Go QPS | Go P50 | Go P99 | K 恢复 | Go 恢复 |",
             "|---:|---|---:|---:|---:|---:|---:|---:|---|---|"]
    for i in range(2*pairs):
        release = before if i % 4 in (0, 3) else after
        data = json.loads((folder/f"{i+1}-{release}.json").read_text())
        if host is None:
            host = data["host"]
        if data["host"] != host:
            raise ValueError("different host configuration")
        cells, sessions = [str(i+1), str(release)], []
        for key, digest in (("k3s_k", ids[f"release{release}/k3s/build/k3s"]), ("k3s_go", go)):
            row = data[key]
            signature = json.dumps(row, sort_keys=True)
            if signature in seen:
                raise ValueError("duplicate observation")
            seen.add(signature)
            fresh, session = verify(row, digest)
            if key == "k3s_k":
                samples[release].append(fresh)
            cells.extend(str(fresh[k]) for k in ("qps", "p50_ms", "p99_ms"))
            sessions.append("/".join(str(session[k]) for k in ("resumed", "offered", "attempts")))
        lines.append("| " + " | ".join(cells + sessions) + " |")
    changes = [100*(b["qps"]/a["qps"]-1) for a,b in zip(samples[before],samples[after])]
    hits = sum(r["qps"] >= 450 and r["p50_ms"] <= 2.2 for r in samples[after])
    lines.extend(["", f"配对吞吐变化中位数 {median(changes):+.2f}%，范围 {min(changes):+.2f}% 至 {max(changes):+.2f}%。"
                  f"新版本同时达到 450 QPS 和 P50 ≤ 2.2 ms 的轮次为 {hits}/{pairs}。"
                  "本组仅用于诊断，未测量同等服务质量下的 CPU 和内存效率。"])
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("before", type=int)
    parser.add_argument("after", type=int)
    print(render(**vars(parser.parse_args())))
