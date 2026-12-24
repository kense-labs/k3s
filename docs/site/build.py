#!/usr/bin/env python3
"""Build the fully bilingual (EN / 简体中文) Pure-K k3s documentation site in KUI style.

Aligned with klang, KBoot, and kfik documentation sites:
`README.md` -> `index.html`, `README.zh-CN.md` -> `README.zh-CN.html`,
`ARCHITECTURE.md` / `ARCHITECTURE.zh-CN.md`, `docs/*.md`, GA benchmark scorecard
`benchmarks/ecs-f29934d/07c86d3/README.md`, plus syntax-highlighted Pure-K sources
and verified supply-chain artifacts (`install.sh`, `SHA256SUMS`, `sbom.cdx.json`, `provenance.json`).

    python3 docs/site/build.py --out build/site --check
"""
import argparse
import glob
import hashlib
import html
import os
import re
import shutil
import subprocess
import sys
from html.parser import HTMLParser
from urllib.parse import quote, unquote

SITE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(SITE))
if SITE not in sys.path:
    sys.path.insert(0, SITE)

from code_links import build_symbol_index, enhance_html_code_and_links
from kui_shell import render_actions, render_topnav_island
from landing import (
    render_landing,
    render_landing_footer,
    render_scrolly_walkthrough,
    render_spec_close,
    render_spec_open,
)

# Markdown pages: (source relative to repo root, output html relative to out_dir)
PAGES = [
    ("README.md", "index.html"),
    ("README.zh-CN.md", "README.zh-CN.html"),
    ("ARCHITECTURE.md", "ARCHITECTURE.html"),
    ("ARCHITECTURE.zh-CN.md", "ARCHITECTURE.zh-CN.html"),
    ("CRI-AUDIT.zh-CN.md", "CRI-AUDIT.zh-CN.html"),
    ("docs/index.md", "docs/index.html"),
    ("docs/zh/index.md", "docs/zh/index.html"),
    ("docs/site/README.md", "docs/site/index.html"),
    ("benchmarks/ecs-f29934d/07c86d3/README.md", "benchmarks/ecs-f29934d/07c86d3/index.html"),
]
for src in sorted(glob.glob(os.path.join(ROOT, "docs", "*.md"))):
    name = os.path.basename(src)
    if name != "index.md":
        PAGES.append(("docs/" + name, "docs/" + name[:-3] + ".html"))

# Highlighted source pages for Pure-K 4-layer DDD modules and manifest
SOURCES = []
for pat in (
    "src/domain/*.k",
    "src/application/*.k",
    "src/infrastructure/*.k",
    "src/interfaces/*.k",
    "main.k",
    "k.kcl",
):
    SOURCES += sorted(os.path.relpath(p, ROOT).replace(os.sep, "/") for p in glob.glob(os.path.join(ROOT, pat)))
if os.path.exists(os.path.join(ROOT, "LICENSE")):
    SOURCES.append("LICENSE")

# Static assets & verified supply-chain artifacts copied directly to out_dir
COPIES = []
for rel in (
    "install.sh",
    "docs/k3s-architecture.svg",
    "docs/k3s-architecture.png",
    "docs/k3s-architecture.zh-CN.svg",
    "docs/k3s-architecture.zh-CN.png",
    "benchmarks/ecs-f29934d/07c86d3/SHA256SUMS",
    "benchmarks/ecs-f29934d/07c86d3/sbom.cdx.json",
    "benchmarks/ecs-f29934d/07c86d3/provenance.json",
    "benchmarks/ecs-f29934d/07c86d3/coverage-linux-x86_64-summary.json",
):
    if os.path.exists(os.path.join(ROOT, rel)):
        COPIES.append(rel)

ASSET_ARGS = []

# Bilingual 1:1 EN <-> ZH document pairs
EN_TO_ZH = {
    "index.html": "README.zh-CN.html",
    "ARCHITECTURE.html": "ARCHITECTURE.zh-CN.html",
    "docs/index.html": "docs/zh/index.html",
}
ZH_TO_EN = {v: k for k, v in EN_TO_ZH.items()}

TOPNAV_ITEMS = [
    ("Docs", "文档", "docs/index.html", "docs/zh/index.html",
     {"docs/index.html", "docs/zh/index.html", "docs/site/index.html",
      "docs/external-secret-keys.zh-CN.html", "docs/go-parity.zh-CN.html",
      "docs/linux-e2e.zh-CN.html", "docs/linux-worker-memory.zh-CN.html"},
     ("src/", "main.k", "k.kcl")),
    ("Architecture", "架构设计", "ARCHITECTURE.html", "ARCHITECTURE.zh-CN.html",
     {"ARCHITECTURE.html", "ARCHITECTURE.zh-CN.html", "CRI-AUDIT.zh-CN.html"},
     ()),
    ("Ops & Migration", "运维与迁移", "docs/enterprise-ga-runbook.zh-CN.html", "docs/enterprise-ga-runbook.zh-CN.html",
     {"docs/enterprise-ga-runbook.zh-CN.html", "docs/ecs-ga-plan.zh-CN.html"},
     ()),
    ("GA Scorecard", "GA 验收总账", "benchmarks/ecs-f29934d/07c86d3/index.html", "benchmarks/ecs-f29934d/07c86d3/index.html",
     {"benchmarks/ecs-f29934d/07c86d3/index.html", "docs/conformance-evidence.zh-CN.html"},
     ("benchmarks/",)),
]


def is_zh_page(out_url):
    return (
        out_url == "README.zh-CN.html"
        or out_url.endswith(".zh-CN.html")
        or out_url.startswith("docs/zh/")
        or out_url.startswith("benchmarks/ecs-f29934d/07c86d3/")
    )


def title_of(md_text, fallback):
    for line in md_text.split("\n"):
        m = re.match(r"^#\s+(.*)", line)
        if m:
            return re.sub(r"`", "", m.group(1)).strip()
    return fallback


def url_quote_rel(rel_path):
    return "/".join(quote(seg, safe="-._~()") for seg in rel_path.split("/"))


def label_pair(en_url, page_titles):
    zh_url = EN_TO_ZH.get(en_url)
    custom = {
        "index.html": ("Overview", "项目概览"),
        "docs/index.html": ("Documentation Hub", "文档总览"),
        "ARCHITECTURE.html": ("4-Layer DDD Architecture", "四层 DDD 架构设计"),
        "CRI-AUDIT.zh-CN.html": ("CRI Security Audit (ZH)", "CRI 运行时安全审计"),
        "docs/enterprise-ga-runbook.zh-CN.html": ("Enterprise GA Runbook & Migration", "企业 GA 运维、灾备与迁移手册"),
        "docs/ecs-ga-plan.zh-CN.html": ("4-Node ECS GA Acceptance Plan", "四机企业 GA 验收计划"),
        "docs/conformance-evidence.zh-CN.html": ("Conformance Evidence Spec", "462/462 一致性证据规范"),
        "docs/external-secret-keys.zh-CN.html": ("External Secret KEK Guide", "外置 Secret 加密密钥指南"),
        "docs/go-parity.zh-CN.html": ("Go K3s Parity Suites", "Go K3s 企业级对等套件"),
        "docs/linux-e2e.zh-CN.html": ("Linux E2E Verification", "Linux 端到端实测指南"),
        "docs/linux-worker-memory.zh-CN.html": ("Linux Worker Memory & PSS", "Linux Worker 内存与 PSS 分析"),
        "benchmarks/ecs-f29934d/07c86d3/index.html": ("07c86d3 Single-Binary GA Scorecard", "07c86d3 单二进制 GA 验收总账"),
        "docs/site/index.html": ("Site Generator", "文档站生成器"),
    }
    if en_url in custom:
        en_only = (en_url not in EN_TO_ZH) and (not en_url.endswith(".zh-CN.html")) and (not en_url.startswith("benchmarks/"))
        return custom[en_url][0], custom[en_url][1], en_only
    en_t = page_titles.get(en_url, os.path.basename(en_url))
    zh_t = page_titles.get(zh_url, en_t) if zh_url else en_t
    return en_t, zh_t, (zh_url is None)


def build_sidebar_groups():
    page_titles = {}
    built_urls = set()
    for src_rel, out_url in PAGES:
        src_path = os.path.join(ROOT, src_rel)
        if os.path.exists(src_path):
            text = open(src_path, encoding="utf-8").read()
            page_titles[out_url] = title_of(text, os.path.basename(src_rel))
            built_urls.add(out_url)

    overview_order = [
        "index.html",
        "docs/index.html",
        "ARCHITECTURE.html",
        "CRI-AUDIT.zh-CN.html",
        "docs/site/index.html",
    ]
    ops_order = [
        "docs/enterprise-ga-runbook.zh-CN.html",
        "docs/external-secret-keys.zh-CN.html",
        "docs/ecs-ga-plan.zh-CN.html",
        "docs/linux-e2e.zh-CN.html",
        "docs/linux-worker-memory.zh-CN.html",
    ]
    ga_order = [
        "benchmarks/ecs-f29934d/07c86d3/index.html",
        "docs/conformance-evidence.zh-CN.html",
        "docs/go-parity.zh-CN.html",
    ]

    groups = []

    def add_group(key, en_label, zh_label, urls, default_open=True):
        items = []
        for en_u in urls:
            if en_u not in built_urls:
                continue
            zh_u = EN_TO_ZH.get(en_u, en_u)
            en_t, zh_t, en_only = label_pair(en_u, page_titles)
            items.append((url_quote_rel(en_u), url_quote_rel(zh_u), en_t, zh_t, en_only))
        if items:
            groups.append((key, en_label, zh_label, items, default_open))

    add_group("overview", "Overview & Architecture", "概览与架构设计", overview_order, True)
    add_group("ops", "Enterprise Ops & Migration", "企业运维、安全与迁移", ops_order, True)
    add_group("ga", "GA Scorecard & Conformance", "单二进制 GA 总账与兼容性", ga_order, True)

    for key, en_lbl, zh_lbl, prefix in (
        ("src-domain", "Domain Kernel (src/domain/)", "领域内核源码 (src/domain/)", "src/domain/"),
        ("src-app", "Application & HA (src/application/)", "应用编排与 HA (src/application/)", "src/application/"),
        ("src-infra", "Infrastructure (src/infrastructure/)", "基础设施源码 (src/infrastructure/)", "src/infrastructure/"),
        ("src-iface", "Interfaces & CLI (src/interfaces/)", "API 路由与 CLI (src/interfaces/)", "src/interfaces/"),
        ("src-root", "Entry & Manifest", "入口与依赖清单", ("main.k", "k.kcl", "LICENSE")),
    ):
        matched = [s for s in SOURCES if (s in prefix if isinstance(prefix, tuple) else s.startswith(prefix))]
        if matched:
            items = [(s + ".html", s + ".html", os.path.basename(s), os.path.basename(s), False) for s in matched]
            groups.append((key, en_lbl, zh_lbl, items, False))

    return groups


def render_topnav(root, out_url):
    return render_topnav_island(root, out_url, is_zh_page(out_url), TOPNAV_ITEMS)


def render_sidebar(root, out_url, groups):
    zh_mode = is_zh_page(out_url)
    quoted_out = url_quote_rel(out_url)
    quoted_equiv = url_quote_rel(ZH_TO_EN.get(out_url, out_url))
    parts = []
    chevron = '<svg class="sb-group-chevron" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M6 4l4 4-4 4"/></svg>'
    for key, en_g, zh_g, items, default_open in groups:
        contains_active = any(en_u == quoted_out or zh_u == quoted_out for en_u, zh_u, _, _, _ in items)
        open_attr = " open" if (default_open or contains_active) else ""
        rows = []
        for en_u, zh_u, en_t, zh_t, en_only in items:
            target_u = zh_u if zh_mode else en_u
            is_active = (quoted_out == target_u) or (zh_mode and target_u == en_u and quoted_equiv == en_u)
            cur = ' aria-current="page"' if is_active else ""
            href = zh_u if zh_mode else en_u
            txt = zh_t if zh_mode else en_t
            badge = '<span class="sb-en-badge">EN</span>' if en_only else ""
            rows.append(
                f'<a class="sb-row" href="{root}{href}" title="{html.escape(txt)}" '
                f'data-en-href="{root}{en_u}" data-zh-href="{root}{zh_u}"{cur}>'
                f'<span class="sb-row-label" data-en="{html.escape(en_t)}" data-zh="{html.escape(zh_t)}">{html.escape(txt)}</span>'
                f'{badge}</a>'
            )
        g_txt = zh_g if zh_mode else en_g
        parts.append(
            f'<details class="sb-group" data-group="{key}"{open_attr}>'
            f'<summary class="sb-group-head" title="{html.escape(g_txt)}">'
            f'<span class="sb-group-label">{chevron}<span data-en="{html.escape(en_g)}" data-zh="{html.escape(zh_g)}">{html.escape(g_txt)}</span></span>'
            f'<span class="sb-group-count">{len(items)}</span>'
            f'</summary>'
            f'<div class="sb-rows">{"".join(rows)}</div>'
            f'</details>'
        )
    return "".join(parts)


def render_lang_dropdown(root, out_url):
    zh_mode = is_zh_page(out_url)
    has_pair = (out_url in EN_TO_ZH) or (out_url in ZH_TO_EN)
    en_href = root + url_quote_rel(ZH_TO_EN[out_url]) if out_url in ZH_TO_EN else (root + url_quote_rel(out_url) if not zh_mode else root + "index.html")
    zh_href = root + url_quote_rel(EN_TO_ZH[out_url]) if out_url in EN_TO_ZH else (root + url_quote_rel(out_url) if zh_mode else root + "README.zh-CN.html")
    return render_actions(root, out_url, zh_mode, has_pair, en_href, zh_href)


def render_doc_head(root, out_url, src_rel, groups):
    zh_mode = is_zh_page(out_url)
    quoted_out = url_quote_rel(out_url)
    quoted_equiv = url_quote_rel(ZH_TO_EN.get(out_url, out_url))
    en_group, zh_group = "Docs", "文档"
    for _, eg, zg, items, _ in groups:
        if any(eu == quoted_equiv or zu == quoted_out for eu, zu, _, _, _ in items):
            en_group, zh_group = eg, zg
            break
    pill = f'<span class="doc-source-pill">{html.escape(src_rel)}</span>' if src_rel else ""
    return (
        f'<div class="doc-crumb">'
        f'<span data-en="{html.escape(en_group)}" data-zh="{html.escape(zh_group)}">{html.escape(zh_group if zh_mode else en_group)}</span>'
        f'<span>/</span>{pill}</div>'
    )


def render_pager(root, out_url, groups):
    zh_mode = is_zh_page(out_url)
    quoted_out = url_quote_rel(out_url)
    order = []
    seen = set()
    for key, _, _, items, _ in groups:
        if key.startswith("src-"):
            continue
        for en_u, zh_u, en_t, zh_t, _ in items:
            u = zh_u if zh_mode else en_u
            if u not in seen and "#" not in u:
                seen.add(u)
                order.append((u, en_t, zh_t))

    idx = next((i for i, (u, _, _) in enumerate(order) if u == quoted_out), None)
    if idx is None:
        return ""

    prev_html = ""
    next_html = ""
    if idx > 0:
        pu, pen, pzh = order[idx - 1]
        pdir = "← 上一页" if zh_mode else "← Previous"
        ptxt = pzh if zh_mode else pen
        prev_html = (
            f'<a class="pager-link prev" href="{root}{pu}">'
            f'<span class="pager-dir" data-en="← Previous" data-zh="← 上一页">{pdir}</span>'
            f'<span class="pager-title" data-en="{html.escape(pen)}" data-zh="{html.escape(pzh)}">{html.escape(ptxt)}</span></a>'
        )
    if idx + 1 < len(order):
        nu, nen, nzh = order[idx + 1]
        ndir = "下一页 →" if zh_mode else "Next →"
        ntxt = nzh if zh_mode else nen
        next_html = (
            f'<a class="pager-link next" href="{root}{nu}">'
            f'<span class="pager-dir" data-en="Next →" data-zh="下一页 →">{ndir}</span>'
            f'<span class="pager-title" data-en="{html.escape(nen)}" data-zh="{html.escape(nzh)}">{html.escape(ntxt)}</span></a>'
        )
    if not prev_html and not next_html:
        return ""
    return f'<nav class="doc-pager" aria-label="Pagination">{prev_html}{next_html}</nav>'


_TBL_NUM_RE = re.compile(
    r"^[~≈<>≤≥±+\-–—]?\s*(?:0x[0-9a-fA-F]+|v?\d[\d,_.]*(?:\s*[-–—/×x]\s*\d[\d,_.]*)?)"
    r"(?:\s*(?:%|ms|µs|us|ns|s|min|h|d|B|KB|KiB|MB|MiB|GB|GiB|TB|bps|KB/s|MB/s|GB/s|ops/s|req/s|RPS|QPS|Hz|MHz|GHz|×|x|pt|px|rem|条|个|项|次|行|核|包|套|章|卷|层|级|年|天|小时|分钟|秒))?$"
)
_TBL_NEUTRAL_RE = re.compile(r"^[-–—/·•\s]*$|^(?:N/A|n/a|TBD|None|无)$")
_TBL_RE = re.compile(r"(<div\s+class=\"table-wrap\">\s*)?<table\b([^>]*)>(.*?)</table>(\s*</div>)?", re.S)
_TR_RE = re.compile(r"<tr\b([^>]*)>(.*?)</tr>", re.S)
_CELL_RE = re.compile(r"<(t[hd])\b([^>]*)>(.*?)</\1>", re.S)


def _tbl_visual_len(cell_html):
    t = html.unescape(re.sub(r"<[^>]+>", "", cell_html))
    t = re.sub(r"\s+", " ", t).strip()
    n = 0.0
    for ch in t:
        n += 1.85 if (ord(ch) > 127 and ch not in "·•—–×±≤≥≈→←↔✓✗⚠✅❌") else 1.0
    return n, t


def _tbl_pct_val(vals, q):
    if not vals:
        return 0.0
    s = sorted(vals)
    return s[min(len(s) - 1, int(round((len(s) - 1) * q)))]


def _add_cls_attr(attrs, cls_name):
    if not cls_name:
        return attrs
    m = re.search(r'\bclass="([^"]*)"', attrs)
    if m:
        existing = m.group(1).split()
        if cls_name in existing:
            return attrs
        return attrs[:m.start()] + f'class="{m.group(1)} {cls_name}"' + attrs[m.end():]
    return f'{attrs} class="{cls_name}"'


def optimize_tables_html(raw_html):
    """Wrap doc tables in .table-wrap with content-aware <colgroup>, min-width, and semantic col classes."""
    def repl(m):
        pre_wrap, attrs, inner, post_wrap = m.group(1), m.group(2), m.group(3), m.group(4)
        if 'class="' in attrs or "colspan" in inner or "rowspan" in inner or "<table" in inner:
            return m.group(0)
        rows_raw = _TR_RE.findall(inner)
        grid = []
        for _, r_inner in rows_raw:
            cells = _CELL_RE.findall(r_inner)
            if cells:
                grid.append(cells)
        if not grid:
            return m.group(0)
        ncols = max(len(r) for r in grid)
        if ncols < 2:
            return m.group(0)

        cols = []
        for ci in range(ncols):
            hdr_w = 0.0
            body_lens = []
            num_hits = 0
            non_neutral = 0
            for ri, row in enumerate(grid):
                if ci >= len(row):
                    continue
                tag, _, content = row[ci]
                w, txt = _tbl_visual_len(content)
                if ri == 0 and tag == "th":
                    hdr_w = w
                else:
                    body_lens.append(w)
                    if not _TBL_NEUTRAL_RE.match(txt):
                        non_neutral += 1
                        if _TBL_NUM_RE.match(txt):
                            num_hits += 1
            max_w = max(body_lens) if body_lens else 0.0
            p75_w = _tbl_pct_val(body_lens, 0.75)
            is_num = non_neutral >= 2 and (num_hits / non_neutral) >= 0.80 and hdr_w <= 22.0
            hdr_px = min(180.0, hdr_w * 8.2 + 34.0)
            if is_num:
                cls = "col-num"
                min_px = max(88.0, hdr_px, min(158.0, max_w * 7.6 + 34.0))
                grow = 0.05
            elif max_w <= 16.0 and hdr_w <= 16.0:
                cls = "col-compact" if (max_w <= 14.0 and hdr_w <= 14.0) else ""
                min_px = max(88.0, hdr_px, min(152.0, max_w * 7.6 + 34.0))
                grow = 0.08 if cls else 0.16
            elif p75_w <= 34.0:
                cls = ""
                rep = max(hdr_w, 0.75 * p75_w + 0.25 * max_w)
                min_px = max(124.0, hdr_px, min(168.0, min(rep, 26.0) * 5.8 + 26.0))
                grow = max(0.35, min(1.3, (rep / 24.0) ** 0.75))
            else:
                cls = ""
                rep = max(hdr_w, 0.80 * p75_w + 0.20 * max_w)
                min_px = max(172.0, hdr_px, min(220.0, 145.0 + min(rep, 120.0) * 0.50))
                grow = max(1.5, min(6.0, 1.0 + ((max(rep, 25.0) - 24.0) ** 0.72) * 0.24))
            cols.append((cls, min_px, grow))

        sum_min = sum(c[1] for c in cols)
        ref_w = max(800.0, sum_min)
        surplus = max(0.0, ref_w - sum_min)
        tot_grow = sum(c[2] for c in cols) or 1.0
        widths_px = [c[1] + surplus * (c[2] / tot_grow) for c in cols]
        tot_px = sum(widths_px)
        pcts = [round(w / tot_px * 100.0, 1) for w in widths_px]
        diff = round(100.0 - sum(pcts), 1)
        idx_max = max(range(ncols), key=lambda i: pcts[i])
        pcts[idx_max] = round(pcts[idx_max] + diff, 1)
        tbl_min = round(min(sum_min, 1280.0))

        colgroup = "<colgroup>" + "".join(
            f'<col style="width:{pcts[i]}%"' + (f' class="{cols[i][0]}"' if cols[i][0] else "") + ">"
            for i in range(ncols)
        ) + "</colgroup>"

        cleaned = re.sub(r"<colgroup\b[^>]*>.*?</colgroup>", "", inner, flags=re.S)
        col_classes = [c[0] for c in cols]
        if any(col_classes):
            def row_repl(rm):
                r_attrs, r_inner = rm.group(1), rm.group(2)
                idx = [0]
                def cell_repl(cm):
                    ci = idx[0]
                    idx[0] += 1
                    tag, c_attrs, c_body = cm.group(1), cm.group(2), cm.group(3)
                    cc = col_classes[ci] if ci < len(col_classes) else ""
                    if cc:
                        c_attrs = _add_cls_attr(c_attrs, cc)
                    return f"<{tag}{c_attrs}>{c_body}</{tag}>"
                return f"<tr{r_attrs}>{_CELL_RE.sub(cell_repl, r_inner)}</tr>"
            cleaned = _TR_RE.sub(row_repl, cleaned)

        new_table = f'<table{attrs} data-cols="{ncols}" style="--tbl-min-w:{tbl_min}px">{colgroup}{cleaned}</table>'
        if pre_wrap and post_wrap:
            return f"{pre_wrap}{new_table}{post_wrap}"
        return f'<div class="table-wrap">{new_table}</div>'

    return _TBL_RE.sub(repl, raw_html)


def apply_kui_chrome(out_path, root, out_url, src_rel, groups, sym_index=None, is_source_page=False):
    raw = open(out_path, encoding="utf-8").read()
    is_home = out_url in ("index.html", "README.zh-CN.html")
    zh_mode = is_zh_page(out_url)
    doc_footer = (
        '<footer class="doc-footer">'
        '<span data-en="Pure-K K3s v1.37.10 · Kense Labs" data-zh="纯 K 版 K3s v1.37.10 · Kense Labs">'
        + ("纯 K 版 K3s v1.37.10 · Kense Labs" if zh_mode else "Pure-K K3s v1.37.10 · Kense Labs")
        + "</span>"
        + (
            f'<span><span data-en="Built from" data-zh="源文件">{"源文件" if zh_mode else "Built from"}</span> '
            f'<a href="https://github.com/kense-labs/k3s/blob/main/{html.escape(src_rel)}"><code>{html.escape(src_rel)}</code></a></span>'
            if src_rel else ""
        )
        + "</footer>"
    )
    home_href = f"{root}README.zh-CN.html" if zh_mode else f"{root}index.html"
    home_title = "返回 K3s 首页" if zh_mode else "K3s home"
    brand_lockup = (
        '<div class="brand-split">'
        f'<a class="brand-home" href="{home_href}" '
        f'data-en-href="{root}index.html" data-zh-href="{root}README.zh-CN.html" '
        f'aria-label="{home_title}" title="{home_title}" '
        'data-en-title="K3s home" data-zh-title="返回 K3s 首页">'
        '<svg class="k-brand-emblem" width="24" height="24" viewBox="0 0 100 100" fill="none" aria-hidden="true">'
        '<defs><clipPath id="kense-bars-top">'
        '<path d="M42.2 12.8H48.4L62.2 31.1L56.7 36.3L38.1 16.9L41.4 13.4Z"/>'
        '<path d="M55.3 12.8H65.1L72.9 22.8L66.5 27.9L55.3 13.5Z"/>'
        '<path d="M71.8 12.8H84.1L76.5 18.9L71.8 12.8Z"/>'
        '</clipPath></defs>'
        '<path fill="currentColor" d="M33.8 14.6V46.7L47.0 35.8L52.2 41.3L38.0 54.0H57.4L85.8 86.4H57.3L34.0 61.2V72.5L17.6 86.8H14.2V34.0Z"/>'
        '<g fill="currentColor">'
        '<path d="M42.2 12.8H48.4L62.2 31.1L56.7 36.3L38.1 16.9L41.4 13.4Z"/>'
        '<path d="M55.3 12.8H65.1L72.9 22.8L66.5 27.9L55.3 13.5Z"/>'
        '<path d="M71.8 12.8H84.1L76.5 18.9L71.8 12.8Z"/>'
        '</g>'
        '<path clip-path="url(#kense-bars-top)" fill="#4D60FD" d="M36 11H86V14.2C83.2 14.2 81.8 14.8 79.8 14.5C77.5 14.1 76.2 13.0 74.0 15.2C71.8 17.4 69.2 17.0 66.8 15.7C64.2 14.4 62.2 16.2 60.0 20.1C57.6 24.0 54.4 16.4 50.8 17.2C47.5 17.9 45.2 21.2 41.8 21.1C39.2 21.0 37.2 18.2 36 16.5Z"/>'
        '</svg>'
        '</a>'
        f'<a class="brand-product brand-wordmark" href="{home_href}" '
        f'data-en-href="{root}index.html" data-zh-href="{root}README.zh-CN.html" '
        f'aria-label="{home_title}" title="{home_title}" '
        'data-en-title="K3s home" data-zh-title="返回 K3s 首页" '
        'data-en="K3s" data-zh="K3s">K3s</a>'
        '</div>'
    )
    raw = raw.replace("<!--KUI_LAYOUT-->", "landing" if is_home else "docs")
    raw = raw.replace("<!--KUI_BRAND_LOCKUP-->", brand_lockup)
    raw = raw.replace("<!--KUI_TOPNAV-->", render_topnav(root, out_url))
    raw = raw.replace("<!--KUI_ACTIONS-->", render_lang_dropdown(root, out_url))
    raw = raw.replace("<!--KUI_SIDEBAR-->", render_sidebar(root, out_url, groups))
    raw = raw.replace("<!--KUI_LANDING-->", render_landing(root, zh_mode) if is_home else "")
    raw = raw.replace("<!--KUI_EXTRA_HEAD-->", "")
    raw = raw.replace("<!--KUI_EXTRA_SCRIPTS-->", "")
    back_lbl = "返回顶部" if zh_mode else "Back to top"
    btt_fab = (
        f'<button type="button" id="k-btt-fab" class="k-btt-fab" data-back-top '
        f'aria-label="{back_lbl}" title="{back_lbl}" data-en-title="Back to top" data-zh-title="返回顶部" '
        f'aria-hidden="true" tabindex="-1">'
        '<svg class="k-btt-ring" viewBox="0 0 40 40" aria-hidden="true">'
        '<circle class="k-btt-ring-track" cx="20" cy="20" r="18.5"/>'
        '<circle class="k-btt-ring-fill" cx="20" cy="20" r="18.5"/>'
        '</svg>'
        '<svg class="k-btt-arrow" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" '
        'stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M8 12.5V3.5M4 7.5 8 3.5l4 4"/></svg></button>'
    )
    raw = raw.replace("<!--KUI_BTT_FAB-->", btt_fab)
    raw = raw.replace("<!--KUI_HERO-->", "")
    raw = raw.replace("<!--KUI_DOC_HEAD-->", "" if is_home else render_doc_head(root, out_url, src_rel, groups))
    raw = raw.replace("<!--KUI_SPEC_OPEN-->", render_spec_open(zh_mode) if is_home else "")
    raw = raw.replace("<!--KUI_SPEC_CLOSE-->", render_spec_close() if is_home else "")
    raw = raw.replace("<!--KUI_BODY_CLASS-->", " home-readme-body" if is_home else "")
    raw = raw.replace("<!--KUI_PAGER-->", "" if is_home else render_pager(root, out_url, groups))
    raw = raw.replace("<!--KUI_FOOTER-->", render_landing_footer(root, zh_mode, src_rel) if is_home else doc_footer)
    if sym_index is not None:
        raw = enhance_html_code_and_links(raw, root, out_url, zh_mode, sym_index, is_source_page=is_source_page)
    if not is_source_page:
        raw = optimize_tables_html(raw)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(raw)


def pandoc(args, pandoc_exe, stdin_text=None, src=None, out=None):
    cmd = [
        pandoc_exe, "--from", "gfm", "--to", "html5", "--standalone",
        "--template", os.path.join(SITE, "template.html"),
        "--lua-filter", os.path.join(SITE, "links.lua"),
        "--syntax-definition", os.path.join(SITE, "klang.xml"),
        "--syntax-definition", os.path.join(SITE, "kcl.xml"),
        "--highlight-style", "tango",
    ] + ASSET_ARGS + args
    if src:
        cmd.append(src)
    if out:
        cmd += ["-o", out]
    p = subprocess.run(cmd, input=stdin_text, capture_output=True, text=True, encoding="utf-8")
    if p.returncode != 0:
        sys.stderr.write(p.stderr)
        raise SystemExit("pandoc failed on %s" % (src or out))
    for line in p.stderr.split("\n"):
        if line.strip() and "highlight-style" not in line:
            sys.stderr.write(line + "\n")
    return p.stdout


def locale_vars(root, out_rel):
    zh_mode = is_zh_page(out_rel)
    vars_list = [
        "--variable", "doclang=" + ("zh-CN" if zh_mode else "en"),
        "--variable", "pagelang=" + ("zh" if zh_mode else "en"),
    ]
    if out_rel in EN_TO_ZH:
        vars_list += ["--variable", "alt-zh=" + root + url_quote_rel(EN_TO_ZH[out_rel])]
        vars_list += ["--variable", "alt-en=" + root + url_quote_rel(out_rel)]
    elif out_rel in ZH_TO_EN:
        vars_list += ["--variable", "alt-en=" + root + url_quote_rel(ZH_TO_EN[out_rel])]
        vars_list += ["--variable", "alt-zh=" + root + url_quote_rel(out_rel)]
    return vars_list


def build_page(src_rel, out_rel, out_dir, pandoc_exe, groups, sym_index=None):
    src = os.path.join(ROOT, src_rel)
    out = os.path.join(out_dir, out_rel)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    text = open(src, encoding="utf-8").read()
    depth = out_rel.count("/")
    root = "../" * depth
    ptitle = "k3s" if out_rel in ("index.html", "README.zh-CN.html") else title_of(text, os.path.basename(src_rel))
    tsuffix = "" if out_rel in ("index.html", "README.zh-CN.html") or ptitle.endswith("· k3s") else " · k3s"
    args = [
        "--toc", "--toc-depth", "3",
        "--metadata", "pagetitle=" + ptitle,
        "--variable", "titlesuffix=" + tsuffix,
        "--variable", "root=" + root,
        "--variable", "source=" + src_rel,
    ] + locale_vars(root, out_rel)
    pandoc(args, pandoc_exe, src=src, out=out)
    apply_kui_chrome(out, root, out_rel, src_rel, groups, sym_index=sym_index, is_source_page=False)


def build_source_page(src_rel, out_dir, pandoc_exe, groups, sym_index=None):
    src = os.path.join(ROOT, src_rel)
    out_rel = src_rel + ".html"
    out = os.path.join(out_dir, out_rel)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    text = open(src, encoding="utf-8").read()
    if src_rel.endswith(".k"):
        lang = "klang"
    elif src_rel.endswith(".kcl"):
        lang = "kcl"
    else:
        lang = ""
    name = src_rel if "/" in src_rel else os.path.basename(src_rel)
    md = "# %s\n\n```%s\n%s\n```\n" % (name, lang, text.rstrip("\n"))
    depth = src_rel.count("/")
    root = "../" * depth
    args = [
        "--metadata", "pagetitle=" + name,
        "--variable", "titlesuffix= · k3s",
        "--variable", "root=" + root,
        "--variable", "source=" + src_rel,
    ] + locale_vars(root, out_rel)
    html_text = pandoc(args, pandoc_exe, stdin_text=md)
    html_text = re.sub(r'(<pre\s+class="sourceCode\b)', r'\1 numberSource', html_text, count=1)
    html_text = re.sub(
        r'<span id="cb1-(\d+)"><a href="#cb1-\1" aria-hidden="true" tabindex="-1"></a>',
        r'<span id="L\1"><a class="k-ln" href="#L\1" tabindex="-1">\1</a>',
        html_text,
    )
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(html_text)
    apply_kui_chrome(out, root, out_rel, src_rel, groups, sym_index=sym_index, is_source_page=True)


class LinkScanner(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if "id" in d:
            self.ids.add(d["id"])
        if tag == "a" and "name" in d:
            self.ids.add(d["name"])
        if tag == "a" and "href" in d:
            self.hrefs.append(d["href"])
        if tag in ("img", "link", "script") and (d.get("src") or d.get("href")):
            self.hrefs.append(d.get("src") or d.get("href"))


def check(out_dir):
    pages = {}
    for dirpath, _, files in os.walk(out_dir):
        for f in files:
            if f.endswith(".html"):
                path = os.path.join(dirpath, f)
                s = LinkScanner()
                s.feed(open(path, encoding="utf-8").read())
                pages[os.path.normpath(path)] = s
    bad = 0
    for path, s in pages.items():
        for href in s.hrefs:
            if re.match(r"^[a-z][a-z0-9+.-]*:", href):
                continue
            target, _, frag = href.partition("#")
            target = target.partition("?")[0]
            frag = html.unescape(frag)
            if target == "":
                if frag and frag not in s.ids:
                    print("%s: missing fragment #%s" % (os.path.relpath(path, out_dir), frag))
                    bad += 1
                continue
            tpath = os.path.normpath(os.path.join(os.path.dirname(path), unquote(html.unescape(target))))
            if not os.path.exists(tpath):
                print("%s: missing target %s" % (os.path.relpath(path, out_dir), href))
                bad += 1
                continue
            if frag and tpath in pages and frag not in pages[tpath].ids:
                print("%s: missing fragment %s" % (os.path.relpath(path, out_dir), href))
                bad += 1
    print("%d pages, %d broken links" % (len(pages), bad))
    return bad == 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(ROOT, "build", "site"), help="output directory (default build/site)")
    ap.add_argument("--pandoc", default=shutil.which("pandoc") or "/opt/homebrew/bin/pandoc", help="pandoc executable")
    ap.add_argument("--check", action="store_true", help="verify every internal link of the built site")
    a = ap.parse_args()
    out_dir = os.path.abspath(a.out)
    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir)

    for asset in ("style.css", "search.js", "site.js"):
        shutil.copy(os.path.join(SITE, asset), os.path.join(out_dir, asset))

    from generate_search import build_index

    def file_hash(fname):
        with open(os.path.join(SITE, fname), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:10]

    ASSET_ARGS.extend([
        "--metadata", "searchfile=" + build_index(out_dir),
        "--metadata", "searchver=" + file_hash("search.js"),
        "--metadata", "stylever=" + file_hash("style.css"),
        "--metadata", "sitever=" + file_hash("site.js"),
    ])

    groups = build_sidebar_groups()
    sym_index = build_symbol_index(ROOT, SOURCES)
    built_pages = 0
    for src_rel, out_rel in PAGES:
        if os.path.exists(os.path.join(ROOT, src_rel)):
            build_page(src_rel, out_rel, out_dir, a.pandoc, groups, sym_index=sym_index)
            built_pages += 1
    for src_rel in SOURCES:
        build_source_page(src_rel, out_dir, a.pandoc, groups, sym_index=sym_index)
    for rel in COPIES:
        dst = os.path.join(out_dir, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy(os.path.join(ROOT, rel), dst)
    open(os.path.join(out_dir, ".nojekyll"), "w").close()
    print("built %d pages and %d source pages into %s" % (built_pages, len(SOURCES), out_dir))
    if a.check:
        if not check(out_dir):
            raise SystemExit(1)


if __name__ == "__main__":
    main()
