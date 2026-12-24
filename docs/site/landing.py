"""Flagship KUI landing page generator for Pure-K k3s (aligned with klang, KBoot & kfik)."""
import html
import re


def _t(zh, zh_text, en_text):
    return zh_text if zh else en_text


_K_KEYWORDS = {
    "import", "namespace", "struct", "enum", "type", "fn", "export", "let",
    "var", "const", "if", "else", "while", "for", "in", "loop", "match",
    "return", "break", "continue", "as", "from", "defer", "errdefer", "using",
    "async", "await", "root", "inline", "checkfree", "abortfree", "nowrap",
    "total", "requires", "ensures", "invariant", "decorator", "test", "pub",
}
_K_TYPES = {
    "bool", "varint", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64",
    "f32", "f64", "void",
}
_K_CONSTS = {"true", "false", "null", "self", "result"}

_K_TOKEN_RE = re.compile(
    r"(?P<co>//[^\n]*|/\*[\s\S]*?\*/)"
    r"|(?P<st>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
    r"|(?P<at>@[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<dv>\b0[xX][0-9a-fA-F]+\b|\b[0-9]+(?:\.[0-9]+)?\b)"
    r"|(?P<id>\b[A-Za-z_][A-Za-z0-9_]*\b)"
    r"|(?P<op>::|->|=>|\.\.|[+\-*/%=&|^!<>~?:;,.])"
)

_KCL_KEYWORDS = {
    "package", "dependencies", "test", "toolchain", "name", "version",
    "license", "git", "ref", "directory",
}
_KCL_TOKEN_RE = re.compile(
    r"(?P<co>#[^\n]*|//[^\n]*)"
    r"|(?P<st>\"(?:\\.|[^\"\\])*\")"
    r"|(?P<dv>\b[0-9]+(?:\.[0-9]+)?\b)"
    r"|(?P<at>\b[A-Za-z_][A-Za-z0-9_.-]*(?=\s*=))"
    r"|(?P<id>\b[A-Za-z_][A-Za-z0-9_]*\b)"
    r"|(?P<op>[=:,])"
)


def _highlight_line(line, lang="k"):
    if lang == "kcl":
        out = []
        pos = 0
        for m in _KCL_TOKEN_RE.finditer(line):
            if m.start() > pos:
                out.append(html.escape(line[pos:m.start()]))
            kind = m.lastgroup
            tok = m.group(0)
            esc = html.escape(tok)
            if kind == "id":
                if tok in _KCL_KEYWORDS:
                    out.append(f'<span class="kw">{esc}</span>')
                elif tok in ("true", "false", "null"):
                    out.append(f'<span class="cn">{esc}</span>')
                else:
                    out.append(esc)
            else:
                out.append(f'<span class="{kind}">{esc}</span>')
            pos = m.end()
        if pos < len(line):
            out.append(html.escape(line[pos:]))
        return "".join(out)

    out = []
    pos = 0
    n = len(line)
    for m in _K_TOKEN_RE.finditer(line):
        if m.start() > pos:
            out.append(html.escape(line[pos:m.start()]))
        kind = m.lastgroup
        tok = m.group(0)
        esc = html.escape(tok)
        if kind == "id":
            if tok in _K_KEYWORDS:
                out.append(f'<span class="kw">{esc}</span>')
            elif tok in _K_TYPES:
                out.append(f'<span class="dt">{esc}</span>')
            elif tok in _K_CONSTS:
                out.append(f'<span class="cn">{esc}</span>')
            else:
                j = m.end()
                while j < n and line[j] == " ":
                    j += 1
                if j < n and line[j] == "(":
                    out.append(f'<span class="fu">{esc}</span>')
                elif tok[0].isupper():
                    out.append(f'<span class="dt">{esc}</span>')
                else:
                    out.append(esc)
        else:
            out.append(f'<span class="{kind}">{esc}</span>')
        pos = m.end()
    if pos < n:
        out.append(html.escape(line[pos:]))
    return "".join(out)


def _render_code_rows(code, lang="k", focus_lines=None, added_lines=None, callouts=None):
    lines = code.strip("\n").split("\n")
    focus_set = set(focus_lines or [])
    added_set = set(added_lines or [])
    callout_map = callouts or {}
    ann_index = {ln_no: i + 1 for i, ln_no in enumerate(sorted(callout_map.keys()))}
    has_focus = len(focus_set) > 0
    has_added = len(added_set) > 0
    rows = []
    for idx, ln in enumerate(lines, 1):
        hl = _highlight_line(ln, lang) if ln else " "
        cls_parts = ["kb-cl"]
        if has_focus:
            cls_parts.append("is-focus" if idx in focus_set else "is-dim")
        if idx in added_set:
            cls_parts.append("is-added")
        ann_attr = ""
        pin_html = ""
        if idx in ann_index:
            ann_no = ann_index[idx]
            c_tag = callout_map[idx][0]
            cls_parts.append("has-ann")
            ann_attr = f' data-ann-id="{ann_no}"'
            pin_html = (
                f'<button type="button" class="kb-ann-pin" data-ann-ref="{ann_no}" '
                f'aria-label="{html.escape(c_tag)}">{ann_no}</button>'
            )
        if has_added:
            gutter = (
                '<em class="kb-diff-mark" aria-hidden="true">+</em>'
                if idx in added_set
                else '<em class="kb-diff-mark is-empty" aria-hidden="true"></em>'
            )
        else:
            gutter = ""
        rows.append(
            f'<span class="{" ".join(cls_parts)}" data-ln="{idx}"{ann_attr}>'
            f'<i>{idx}</i>{gutter}<code>{hl}</code>{pin_html}</span>'
        )
    return "\n".join(rows)


def _render_margin_notes(callouts, zh=False):
    if not callouts:
        return ""
    ordered = sorted(callouts.items(), key=lambda kv: kv[0])
    cards = []
    for ann_no, (ln_no, (c_tag, c_text)) in enumerate(ordered, 1):
        esc_tag = html.escape(c_tag)
        cards.append(
            f'<article class="kb-margin-card" data-ann-id="{ann_no}" data-for-line="{ln_no}" tabindex="0">'
            f'<div class="kb-margin-card-top">'
            f'<span class="kb-margin-num" aria-hidden="true">{ann_no}</span>'
            f'<code class="kb-margin-tag" title="{esc_tag}">{esc_tag}</code>'
            f'<span class="kb-margin-ln">L{ln_no}</span>'
            f'</div>'
            f'<p class="kb-margin-msg">{html.escape(c_text)}</p>'
            f'</article>'
        )
    head_lbl = _t(zh, "批注", "Notes")
    return (
        f'<aside class="kb-margin-notes" aria-label="{head_lbl}">'
        f'<div class="kb-margin-head">'
        f'<span class="kb-margin-head-label">{head_lbl}</span>'
        f'<span class="kb-margin-count">{len(ordered):02d}</span>'
        f'</div>'
        f'<div class="kb-margin-list" data-margin-list>{"".join(cards)}</div>'
        f'</aside>'
    )


def _format_focus_range(focus_lines):
    if not focus_lines:
        return ""
    lo, hi = min(focus_lines), max(focus_lines)
    return f"L{lo}" if lo == hi else f"L{lo}–L{hi}"


def _render_code_card(filename, badge, code, lang="k", zh=False):
    copy_lbl = _t(zh, "复制", "Copy")
    rows = _render_code_rows(code, lang=lang)
    return (
        f'<div class="kb-code-win">'
        f'<div class="kb-code-bar">'
        f'<div class="kb-code-bar-l"><span class="kb-code-dots" aria-hidden="true"><i></i><i></i><i></i></span>'
        f'<span class="kb-code-file">{html.escape(filename)}</span>'
        f'<span class="kb-code-badge">{html.escape(badge)}</span></div>'
        f'<button type="button" class="kb-copy-btn" data-kb-copy="{html.escape(code.strip())}" '
        f'data-en="Copy" data-zh="复制">{copy_lbl}</button>'
        f'</div>'
        f'<pre class="kb-code-pre"><code>{rows}</code></pre>'
        f'</div>'
    )


def render_scrolly_walkthrough(root, zh, embedded=False):
    """Render the KUI Code Hike Spotlight & FLIP scroll-morphing walkthrough for Pure-K k3s."""
    arch_href = f"{root}{'ARCHITECTURE.zh-CN.html' if zh else 'ARCHITECTURE.html'}"
    ga_href = f"{root}benchmarks/ecs-f29934d/07c86d3/index.html"
    runbook_href = f"{root}docs/enterprise-ga-runbook.zh-CN.html"

    scrolly_steps = [
        (
            "manifest",
            "01",
            _t(zh, "零 vendor · 100% 纯 K 锁定依赖树", "Zero Vendor · 100% Pure-K Dependency Graph"),
            _t(zh, "一份 k.kcl + k.lock 将控制面、纯 K TLS 1.3（k-crypto-tls）、CRI 运行时（krun）与轻量用户态沙箱（knix）全部锁定至可复现的 Git 提交，无 Go shim、无手写 C 生产代码。", "One k.kcl + k.lock pins the control plane, Pure-K TLS 1.3 (k-crypto-tls), embedded CRI runtime (krun), and zero-HV sandbox (knix) to exact Git commits — zero Go shims, zero C production code."),
            [
                _t(zh, "单一 10.30 MiB Linux x86_64 静态发行二进制，冷启动 104.9 ms", "Single 10.30 MiB Linux x86_64 binary with 104.9 ms cold start"),
                _t(zh, "CI 自动校验 k.lock、.github/runtime/revisions 与 CycloneDX 1.5 SBOM", "CI enforces k.lock, runtime revisions & CycloneDX 1.5 SBOM"),
            ],
            "k.kcl",
            "Package · Supply Chain",
            "kcl",
            f"{root}k.kcl.html",
            ga_href,
            _t(zh, "第 1 步 · 纯 K 依赖锁与嵌入式运行时声明", "Step 1 · Pure-K dependency lock & embedded runtime pins"),
            _t(zh, "k audit --locked -> 12 pinned pure-K components · 0 vendor/", "k audit --locked -> 12 pinned pure-K components · 0 vendor/"),
            [1, 2, 3, 7, 8, 9, 10, 11],
            [8, 9, 10, 11],
            {
                8: (_t(zh, "krun_client", "krun_client"), _t(zh, "嵌入式纯 K CRI 运行时（krun://2.2.0-k），零 containerd / runc 依赖", "Embedded Pure-K CRI runtime (krun://2.2.0-k) — zero containerd/runc")),
                10: (_t(zh, "crypto_tls", "crypto_tls"), _t(zh, "100% 纯 K TLS 1.3 + ECDSA P-256 + Session Resumption（467 QPS / P50 2.12 ms）", "100% Pure-K TLS 1.3 + P-256 + Resumption (467 QPS / 2.12 ms P50)")),
            },
            """package {
    name = "k3s"
    version = "1.37.10"
    license = "MIT"
}

dependencies {
    krun_client = { git = "kense-labs/krun" ref = "4cb6dbe9cf373945f4262160a3f235208eba9272" }
    knix_core   = { git = "kense-labs/knix" ref = "29319fcb701f1b5284b2c62aa6b0b0b3739fa0da" }
    crypto_tls  = { git = "kense-labs/k-crypto-tls" ref = "9c6e47e36e4dde0d24b6977461d4690da0ced807" }
    kboot_orm   = { git = "kense-labs/kboot-orm" ref = "0a89651d7fbe4420ff9de115487438a620261c06" }
}""",
        ),
        (
            "domain",
            "02",
            _t(zh, "零 I/O 领域内核 + 原生 K 形式化契约", "Zero-I/O Domain Kernel + Native K Formal Contracts"),
            _t(zh, "38 个模块严格遵循四层 DDD（src/domain/ 零 I/O 副作用），核心不变量直接以 requires / ensures 契约写在生产代码上，配合 51/51 禁用缓存原生证明与 36 套 TLA+ 守护状态机。", "38 modules enforce strict 4-layer DDD (zero I/O in src/domain/), with requires/ensures contracts written directly on production code — backed by 51/51 uncached native proofs & 36 TLA+ specs."),
            [
                _t(zh, "51/51 禁用缓存 k verify 原生证明（k v0.9.3）+ 5/5 模型 10/10 状态精确一致", "51/51 uncached k verify proofs (k v0.9.3) + 10/10 exact K-vs-TLC state matches"),
                _t(zh, "PodStartOwnership 与 HostPortPublication 经 Z3 + TLC + 11 变异体守护", "PodStartOwnership & HostPortPublication proved with Z3 + TLC + 11 mutants"),
            ],
            "src/domain/workload_ctx.k",
            "Domain · Native Proof",
            "k",
            f"{root}src/domain/workload_ctx.k.html",
            arch_href,
            _t(zh, "第 2 步 · 生产源码上的原生 requires / ensures 契约", "Step 2 · Native requires / ensures contracts on production code"),
            _t(zh, "k verify --solver builtin --no-cache -> 51/51 PROVED (0 unknown)", "k verify --solver builtin --no-cache -> 51/51 PROVED (0 unknown)"),
            [2, 3, 4, 5, 7, 8, 9, 10],
            [3, 4, 8, 9],
            {
                3: (_t(zh, "requires / ensures", "requires / ensures"), _t(zh, "直接由 K 编译器内置求解器证明，杜绝仅验证复制示例的空证明", "Proved directly by the K compiler's built-in solver on real production code")),
                8: (_t(zh, "ownership guard", "ownership guard"), _t(zh, "确保替换 Pod 或重复启动绝不会覆盖/误杀仍在运行的容器沙箱", "Guarantees replacement Pods or retries never hijack or kill active sandboxes")),
            },
            """namespace workload_ctx;

pub fn can_bind_runtime(present: bool, same_uid: bool,
                        has_cid: bool, same_cid: bool) -> bool
    ensures result == (present && same_uid && (!has_cid || same_cid))
{
    if !present || !same_uid { return false; }
    if has_cid && !same_cid { return false; }
    return true;
}""",
        ),
        (
            "reconcile",
            "03",
            _t(zh, "SQLite WAL 单事务原子调谐 · 462/462 兼容", "Atomic SQLite WAL Reconciliation · 462/462 Conformance"),
            _t(zh, "控制面采用 SQLite WAL + KBoot CQRS，在单事务内原子提交资源 Spec、附加元数据、ResourceVersion 与 Outbox 监听事件，单轮通过官方 Kubernetes v1.37.3 全部 462/462 CNCF 兼容性测试。", "Powered by SQLite WAL and KBoot CQRS, specs, extra metadata, ResourceVersions, and watch outbox events commit in one atomic transaction — passing 462/462 single-run Kubernetes v1.37.3 CNCF Conformance."),
            [
                _t(zh, "DaemonSet / Deployment / Job / CronJob / StatefulSet / CRD / VAP+CEL 全覆盖", "Full DaemonSet, Deployment, Job, CronJob, StatefulSet, CRD & VAP+CEL support"),
                _t(zh, "250 QPS 混合写入下达 Go K3s 15.42× CPU 与 27.18× 内存效率（P99 0.627 ms）", "15.42× CPU & 27.18× memory efficiency over Go K3s at 250 QPS mixed (0.627 ms P99)"),
            ],
            "src/application/controller_service.k",
            "Application · CQRS",
            "k",
            f"{root}src/application/controller_service.k.html",
            ga_href,
            _t(zh, "第 3 步 · 单快照 LEFT JOIN 消除控制器读竞态", "Step 3 · Single-snapshot LEFT JOIN eliminates controller races"),
            _t(zh, "Conformance v1.37.3 -> 462/462 PASS (0 failed, 0 retries)", "Conformance v1.37.3 -> 462/462 PASS (0 failed, 0 retries)"),
            [3, 4, 5, 6, 8, 9, 10],
            [4, 5, 9],
            {
                4: (_t(zh, "LEFT JOIN single snapshot", "LEFT JOIN single snapshot"), _t(zh, "在单次 SQLite WAL 快照读内合并 DaemonSet 与模板哈希，杜绝回滚误重启", "Reads DaemonSet spec and templateHash in one WAL snapshot, preventing spurious rollback restarts")),
                9: (_t(zh, "ControllerRevision sync", "ControllerRevision sync"), _t(zh, "完整支持历史版本回滚与缺失 ControllerRevision 自动重建", "Supports revision rollback and automatic recreation of deleted ControllerRevisions")),
            },
            """fn reconcile_daemonsets(db: const kboot_orm::Db&, rt: cri_runtime::RuntimeClient) -> i64 {
    let sql = "SELECT d.id, d.namespace, d.name, d.image, d.template_hash, "
              "COALESCE(e.doc, '') FROM k3s_daemonsets d "
              "LEFT JOIN k3s_generic_objects e "
              "ON e.gvk='_internal/ds-extra' AND e.namespace=d.namespace AND e.name=d.name";
    // Atomic single-snapshot read: zero split-transaction templateHash skew
    let st, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return 0; }
    defer kboot_orm::sqlite_finalize(st);
    return reconcile_ds_rows(db, st, rt);
}""",
        ),
        (
            "raft",
            "04",
            _t(zh, "3 节点 Raft 强一致仲裁与 217 ms 全站灾备", "3-Node Raft Quorum & 217 ms Full-Site DR"),
            _t(zh, "内置纯 K Raft 共识与 PreVote 选举：多数派强一致复制、少数派自动 Fail-Closed 拒写（HTTP 503 / 404）；10 轮连续强杀 Leader 最坏 4.76 s 切主、0/250 写入丢失，全站清盘压缩快照恢复仅 0.217 s。", "Built-in Pure-K Raft consensus with PreVote: majority quorum replication and fail-closed minority rejection (503/404). 10/10 SIGKILL leader failovers passed in ≤4.76 s with 0/250 lost writes and 217 ms full-site DR RTO."),
            [
                _t(zh, "10/10 连续 3 节点 HA 强杀切主：选主 4.22–4.76 s，旧主重入 1.44–1.80 s", "10/10 3-node HA failovers: 4.22–4.76 s election, 1.44–1.80 s rejoin"),
                _t(zh, "纯 K RFC 1952 gzip 在线热快照 + S3 SigV4 异地备份 + 外置 KEK 静态加密", "Pure-K gzip online snapshots + S3 SigV4 offload + external KEK encryption"),
            ],
            "src/application/raft_cluster.k",
            "Application · Raft HA",
            "k",
            f"{root}src/application/raft_cluster.k.html",
            runbook_href,
            _t(zh, "第 4 步 · 多数派仲裁写入与少数派 Fail-Closed 守卫", "Step 4 · Majority quorum commit & fail-closed minority guard"),
            _t(zh, "10/10 HA failovers -> 4.76s worst · 0/250 writes lost · 217ms DR RTO", "10/10 HA failovers -> 4.76s worst · 0/250 writes lost · 217ms DR RTO"),
            [2, 3, 4, 6, 7, 8, 9],
            [3, 4, 7, 8],
            {
                3: (_t(zh, "quorum_needed", "quorum_needed"), _t(zh, "3 节点需至少 2 票确认提交；1/3 孤岛立即返回 HTTP 503 防止脑裂", "3-voter cluster requires ≥2 acks; isolated 1/3 minority fails closed with HTTP 503")),
                7: (_t(zh, "term & commitIndex", "term & commitIndex"), _t(zh, "旧主重入自动降级 Follower 并在 1.80 s 内追平全部已提交日志", "Rejoining old leader steps down to Follower and catches up within 1.80 s")),
            },
            """pub fn replicate_to_quorum(st: RaftState&, entry: const LogEntry&) -> bool {
    let quorum = (st.voter_count / 2) + 1;
    if st.role != ROLE_LEADER || st.acks_for(entry.index) < quorum {
        return false; // Fail-closed: HTTP 503 on minority partition
    }
    if entry.term == st.current_term && entry.index > st.commit_index {
        st.commit_index = entry.index;
        return true;
    }
    return false;
}""",
        ),
    ]

    steps_html = []
    frames_html = []
    dots_html = []
    for idx, (sid, num, title, desc, bullets, fname, badge, lang, src_href, guide_href, caption, status_txt, focus_lines, added_lines, callouts, code) in enumerate(scrolly_steps):
        active_cls = " is-active" if idx == 0 else ""
        bullets_html = "".join(f"<li>{html.escape(b)}</li>" for b in bullets)
        steps_html.append(
            f'<article class="kb-scrolly-step{active_cls}" data-scrolly-step="{idx}" data-step-id="{sid}" tabindex="0">'
            f'<div class="kb-scrolly-step-top"><span class="kb-scrolly-num">{num}</span>'
            f'<span class="kb-scrolly-file">{html.escape(fname)}</span></div>'
            f'<h3>{html.escape(title)}</h3>'
            f'<p>{html.escape(desc)}</p>'
            f'<ul class="kb-scrolly-bullets">{bullets_html}</ul>'
            f'<div class="kb-scrolly-links">'
            f'<a href="{src_href}">{_t(zh, "阅读源码", "View source")} →</a>'
            f'<a href="{guide_href}">{_t(zh, "查看详情", "Read guide")}</a>'
            f'</div></article>'
        )
        rows = _render_code_rows(code, lang=lang, focus_lines=focus_lines, added_lines=added_lines, callouts=callouts)
        margin_html = _render_margin_notes(callouts, zh=zh)
        focus_lbl = _format_focus_range(focus_lines)
        frames_html.append(
            f'<div class="kb-scrolly-frame" data-scrolly-frame="{idx}" '
            f'data-filename="{html.escape(fname)}" data-badge="{html.escape(badge)}" '
            f'data-caption="{html.escape(caption)}" data-focus="{html.escape(focus_lbl)}" '
            f'data-status="{html.escape(status_txt)}" data-raw="{html.escape(code.strip())}">'
            f'<div class="kb-scrolly-split">'
            f'<pre class="kb-code-pre"><code>{rows}</code></pre>'
            f'{margin_html}'
            f'</div></div>'
        )
        dots_html.append(
            f'<button type="button" class="kb-scrolly-dot{active_cls}" data-scrolly-jump="{idx}" '
            f'aria-label="{num} {html.escape(title)}">{num}</button>'
        )

    sec_cls = "k-section kb-scrolly kb-scrolly--embedded" if embedded else "k-section k-bounds kb-scrolly"
    return f"""  <section class="{sec_cls}" data-kb-scrolly aria-labelledby="kb-scrolly-heading">
    <div class="k-section-head">
      <div>
        <h2 id="kb-scrolly-heading">{_t(zh, "四步读懂纯 K K3s 核心架构（零 Go / 零 C / 全证明）", "Tour the Pure-K K3s architecture in 4 live code steps")}</h2>
        <p class="k-section-note">{_t(zh, "向下滚动或点击左侧步骤卡片，右侧窗口将以高亮聚光与批注联动展示真实生产代码：从依赖锁、领域契约到原子调谐与 Raft 强一致。", "Scroll or select any step on the left — the right spotlight morphs through real production K code with line focus and interactive margin notes.")}</p>
      </div>
      <a class="k-more-link" href="{arch_href}">{_t(zh, "阅读完整架构文档", "Read full architecture")} <span aria-hidden="true">→</span></a>
    </div>

    <div class="kb-scrolly-grid">
      <div class="kb-scrolly-rail">
        {"".join(steps_html)}
      </div>

      <div class="kb-scrolly-stage-col">
        <div class="kb-scrolly-stage">
          <div class="kb-code-win kb-scrolly-win">
            <div class="kb-code-bar">
              <div class="kb-code-bar-l">
                <span class="kb-code-dots" aria-hidden="true"><i></i><i></i><i></i></span>
                <span class="kb-code-file" data-scrolly-filename>k.kcl</span>
                <span class="kb-code-badge" data-scrolly-badge>Package · Supply Chain</span>
              </div>
              <div class="kb-scrolly-bar-r">
                <div class="kb-scrolly-dots" role="tablist" aria-label="{_t(zh, "切换步骤", "Jump to step")}">{"".join(dots_html)}</div>
                <button type="button" class="kb-copy-btn" data-scrolly-copy data-en="Copy" data-zh="复制">{_t(zh, "复制", "Copy")}</button>
              </div>
            </div>
            <div class="kb-scrolly-subbar">
              <span class="kb-scrolly-caption" data-scrolly-caption></span>
              <span class="kb-scrolly-focus" data-scrolly-focus></span>
            </div>
            <div class="kb-scrolly-progress"><i data-scrolly-progress></i></div>
            <div class="kb-scrolly-viewport">
              <div class="kb-scrolly-live" data-scrolly-live></div>
              <div class="kb-scrolly-templates" hidden>{"".join(frames_html)}</div>
            </div>
            <div class="kb-scrolly-status">
              <span class="kb-scrolly-status-dot" aria-hidden="true"></span>
              <code data-scrolly-status></code>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>"""


def render_landing(root, zh):
    docs_href = f"{root}{'docs/zh/index.html' if zh else 'docs/index.html'}"
    arch_href = f"{root}{'ARCHITECTURE.zh-CN.html' if zh else 'ARCHITECTURE.html'}"
    ga_href = f"{root}benchmarks/ecs-f29934d/07c86d3/index.html"
    runbook_href = f"{root}docs/enterprise-ga-runbook.zh-CN.html"
    plan_href = f"{root}docs/ecs-ga-plan.zh-CN.html"
    conf_href = f"{root}docs/conformance-evidence.zh-CN.html"
    kek_href = f"{root}docs/external-secret-keys.zh-CN.html"
    parity_href = f"{root}docs/go-parity.zh-CN.html"
    cri_href = f"{root}CRI-AUDIT.zh-CN.html"

    install_cmd = "curl -fsSL https://github.com/kense-labs/k3s/releases/latest/download/k3s-v1.37.10-linux-x64.tar.gz | tar xz && sudo sh install.sh server"
    run_cmd = "k3s server --data-dir /var/lib/k3s-k --https-listen-port 6443"
    ha_cmd = "k3s server --cluster-init --node s1 --bind-address 10.0.0.1 --https-listen-port 6443"
    verify_cmd = "make K=k audit verify check-start-recovery"

    hero_code = """// Pure-K K3s v1.37.10 · Single Binary · Zero Go / Zero C
import src::domain::workload_ctx;
import src::application::raft_cluster;
import src::infrastructure::cri_runtime;
import crypto_tls;

// 100% Pure-K TLS 1.3 + mTLS + SQLite WAL + Embedded krun://2.2.0-k
// Single-Run CNCF v1.37.3 Conformance: 462 / 462 PASS (0 retries)
// Xeon Mixed 250 QPS: 15.42x CPU & 27.18x Mem vs Go K3s
// 10/10 HA Leader Failovers: <= 4.76s election, 0/250 writes lost
fn boot_enterprise_control_plane(cfg: const ServerConfig&) -> i64 {
    let db  = kboot_orm::open_wal(cfg.data_dir[..]);
    let tls = crypto_tls::server_init_p256_resumption(cfg.tls_dir[..]);
    let rt  = cri_runtime::connect_embedded_krun(cfg.krun_sock[..]);
    return serve_https_and_raft(db, tls, rt, cfg);
}"""

    scrolly_html = render_scrolly_walkthrough(root, zh, embedded=False)

    subsystems = [
        ("workload_ctx", "domain", _t(zh, "Domain · Zero I/O", "Domain · Zero I/O"),
         _t(zh, "Pod / Deployment / DaemonSet / Job 生命周期聚合与启动所有权守卫，纯 K 原生契约证明。", "Pod, Deployment, DaemonSet & Job aggregates with proved start-ownership guards."),
         "src/domain/workload_ctx.k", f"{root}src/domain/workload_ctx.k.html"),
        ("cluster_ctx", "domain", _t(zh, "Domain · Zero I/O", "Domain · Zero I/O"),
         _t(zh, "节点状态机、Service/Endpoint、RBAC、PSA Restricted 与策略引用域规则。", "Node state machines, Service/Endpoints, RBAC, PSA Restricted & policy rules."),
         "src/domain/cluster_ctx.k", f"{root}src/domain/cluster_ctx.k.html"),
        ("raft_ctx", "domain", _t(zh, "Domain · Zero I/O", "Domain · Zero I/O"),
         _t(zh, "Raft 任期、投票仲裁与日志提交状态核，对应 K3sRaftHA / DeltaPreVote TLA+ 模型。", "Raft term, quorum voting & log commit kernel matched to K3sRaftHA TLA+."),
         "src/domain/raft_ctx.k", f"{root}src/domain/raft_ctx.k.html"),
        ("apiserver_service", "application", _t(zh, "Application · CQRS", "Application · CQRS"),
         _t(zh, "核心 Kubernetes API 命令/查询服务、乐观并发 CAS（409）、Watch Outbox 与 Pod 生命周期。", "Core K8s API CQRS service, ResourceVersion CAS (409), Watch outbox & Pod lifecycle."),
         "src/application/apiserver_service.k", f"{root}src/application/apiserver_service.k.html"),
        ("controller_service", "application", _t(zh, "Application · Reconcile", "Application · Reconcile"),
         _t(zh, "Deployment、ReplicaSet、DaemonSet、StatefulSet、Job、CronJob、PDB 与 RC 原子调谐循环。", "Atomic SQLite WAL reconciliation for Deployment, RS, DS, STS, Job, CronJob & PDB."),
         "src/application/controller_service.k", f"{root}src/application/controller_service.k.html"),
        ("raft_cluster", "application", _t(zh, "Application · 3-Node HA", "Application · 3-Node HA"),
         _t(zh, "3 节点 Raft 选举、快照同步、少数派 503/404 隔离与 10/10 强杀 4.76 s 切主零丢写。", "3-node Raft election, snapshot sync, minority 503/404 fencing & 4.76s failover."),
         "src/application/raft_cluster.k", f"{root}src/application/raft_cluster.k.html"),
        ("kubelet_service", "application", _t(zh, "Application · Node/CRI", "Application · Node/CRI"),
         _t(zh, "容器启动/清理所有权协议、HTTP/TCP/Exec/gRPC 探针、PreStop/PostStart 钩子与状态上报。", "Pod start/cleanup ownership, HTTP/TCP/Exec/gRPC probes & lifecycle hooks."),
         "src/application/kubelet_service.k", f"{root}src/application/kubelet_service.k.html"),
        ("tls_pki & secret_cipher", "infrastructure", _t(zh, "Infra · Pure-K Crypto", "Infra · Pure-K Crypto"),
         _t(zh, "纯 K TLS 1.3 + ECDSA P-256 PKI 签发轮转、AEAD 静态加密与外置 KEK 密钥文件隔离。", "Pure-K TLS 1.3 + P-256 PKI rotation, AEAD Secret encryption & external KEK."),
         "src/infrastructure/tls_pki.k · secret_cipher.k", f"{root}src/infrastructure/tls_pki.k.html"),
        ("cri_runtime & knix", "infrastructure", _t(zh, "Infra · krun://2.2.0-k", "Infra · krun://2.2.0-k"),
         _t(zh, "嵌入式纯 K CRI 网关与零硬件虚拟化用户态容器，100 并发 Pod 5.74 s 就绪 / 1.19 MiB/Pod。", "Embedded Pure-K CRI + zero-HV sandboxes: 100 Pods ready in 5.74s at 1.19 MiB/Pod."),
         "src/infrastructure/cri_runtime.k", f"{root}src/infrastructure/cri_runtime.k.html"),
        ("net_services & overlay", "infrastructure", _t(zh, "Infra · DNS/Ingress/L4", "Infra · DNS/Ingress/L4"),
         _t(zh, "内置 UDP/TCP DNS、ClusterIP/NodePort 代理、L7 HTTP/TLS Ingress 与跨节点加密 Overlay。", "Built-in UDP/TCP DNS, ClusterIP/NodePort proxy, L7 HTTP/TLS Ingress & overlay."),
         "src/infrastructure/net_services.k", f"{root}src/infrastructure/net_services.k.html"),
        ("k8s_router & k8s_proto", "interfaces", _t(zh, "Interfaces · 75 Proto Types", "Interfaces · 75 Proto Types"),
         _t(zh, "完整 Kubernetes REST、JSON/Table/Watch/SSA/StrategicMergePatch 与 75 类 Protobuf 编解码。", "Full K8s REST, Table, Watch Bookmarks, SSA, SMP & 75 Kubernetes Protobuf types."),
         "src/interfaces/k8s_router.k · k8s_proto.k", f"{root}src/interfaces/k8s_router.k.html"),
        ("enterprise_router & cli", "interfaces", _t(zh, "Interfaces · VAP/CRD/CLI", "Interfaces · VAP/CRD/CLI"),
         _t(zh, "ValidatingAdmissionPolicy (CEL)、CRD OpenAPI v3 剪枝校验与一体化 Day-2 运维 CLI。", "ValidatingAdmissionPolicy (CEL), CRD OpenAPI v3 pruning & unified Day-2 ops CLI."),
         "src/interfaces/enterprise_router.k · cli.k", f"{root}src/interfaces/enterprise_router.k.html"),
    ]

    pkg_cards_html = "".join(
        f'<a class="kb-pkg-card" href="{href}" data-pkg-cat="{cat}">'
        f'<div class="kb-pkg-top"><strong>{html.escape(name)}</strong><span>{html.escape(layer)}</span></div>'
        f'<p>{html.escape(desc)}</p>'
        f'<code class="kb-pkg-api">{html.escape(api)}</code>'
        f'</a>'
        for name, cat, layer, desc, api, href in subsystems
    )

    deployments = [
        (
            "single-node",
            _t(zh, "Linux x86_64 单二进制 · 一键安装", "Linux x86_64 Single Binary · 1-Cmd Install"),
            _t(zh, "SHA256SUMS + CycloneDX 1.5 SBOM + provenance.json 验签安装，内置 krun://2.2.0-k，104.9 ms 冷启动、12.1 MiB 空闲 PSS。", "Verified with SHA256SUMS, CycloneDX 1.5 SBOM & provenance.json; embedded krun://2.2.0-k, 104.9 ms cold start, 12.1 MiB idle PSS."),
            ["Linux x86_64 GA", "10.30 MiB", "SBOM 1.5"],
            "sha256sum -c SHA256SUMS && sudo sh ./install.sh server",
            runbook_href,
            f"{root}install.sh",
            _t(zh, "查看 install.sh", "Inspect install.sh"),
        ),
        (
            "raft-ha",
            _t(zh, "3 节点 Raft 强一致高可用集群", "3-Node Raft Strong-Consistency HA Cluster"),
            _t(zh, "内置 Raft 共识零外置 etcd，10 轮连续强杀 Leader 最坏 4.76 s 切主、0/250 写入丢失、旧主 1.80 s 自动追平。", "Zero external etcd: 10/10 consecutive SIGKILL leader failovers passed in ≤4.76 s with 0/250 lost writes and ≤1.80 s rejoin."),
            ["Raft Quorum", "4.76s Failover", "0 Write Loss"],
            "k3s server --cluster-init --node s1 --bind-address 10.0.0.1",
            runbook_href,
            f"{root}src/application/raft_cluster.k.html",
            _t(zh, "浏览 raft_cluster.k", "View raft_cluster.k"),
        ),
        (
            "external-kek",
            _t(zh, "外置 KEK 静态加密与热快照灾备", "External KEK At-Rest Encryption & 217 ms DR"),
            _t(zh, "独立 0400/0600 密钥文件与数据目录物理分离，支持在线全量密钥轮转、纯 K gzip 快照与 0.217 s 全站清盘恢复（RPO=0）。", "Separate 0400/0600 KEK file outside --data-dir, online key rotation, Pure-K gzip snapshots & 0.217 s full-site DR (RPO=0)."),
            ["External KEK", "gzip + S3 SigV4", "217ms RTO"],
            "k3s etcd-snapshot save --data-dir /var/lib/k3s-k --snapshot-compress",
            kek_href,
            f"{root}src/infrastructure/secret_cipher.k.html",
            _t(zh, "浏览 secret_cipher.k", "View secret_cipher.k"),
        ),
        (
            "migration",
            _t(zh, "上游 Go K3s / K8s 平滑迁移与预检", "Upstream Go K3s / K8s Preflight & Cutover"),
            _t(zh, "自动预检拦截 privileged:true / hostNetwork:true 不兼容项，15/15 兼容资源与 RBAC/CRD/Secret 校验和无损回放对账。", "Automated preflight blocks privileged/hostNetwork escapes and replays 15/15 enterprise workloads with 100% checksum & RBAC parity."),
            ["Fail-Closed Preflight", "100% Parity", "Rollback Gate"],
            "k3s check-config --data-dir /var/lib/k3s-k && k3s doctor",
            runbook_href,
            ga_href,
            _t(zh, "查看实测证据", "View GA evidence"),
        ),
    ]

    projects_html = "".join(
        f'<article class="kb-proj-card">'
        f'<div class="kb-proj-head"><h3>{html.escape(title)}</h3>'
        f'<div class="kb-proj-tags">{"".join(f"<span>{html.escape(tag)}</span>" for tag in tags)}</div></div>'
        f'<p>{html.escape(desc)}</p>'
        f'<div class="kb-proj-cmd"><code>$ {html.escape(cmd)}</code></div>'
        f'<div class="kb-proj-links">'
        f'<a href="{guide_href}">{_t(zh, "运维指南", "Runbook")} →</a>'
        f'<a href="{src_href}">{html.escape(src_lbl)}</a>'
        f'</div></article>'
        for _pid, title, desc, tags, cmd, guide_href, src_href, src_lbl in deployments
    )

    tracks = [
        (
            _t(zh, "路线一 · 架构与 DDD 边界", "Track I · Architecture & DDD"),
            _t(zh, "四层 DDD、嵌入式 krun 与零虚拟化安全边界", "4-Layer DDD, Embedded krun & Zero-HV Security"),
            _t(zh, "深入 38 模块分层依赖、纯 K TLS 1.3 PKI、SQLite WAL 事务模型与 CRI 零容器泄漏设计。", "Explore the 38-module DDD graph, Pure-K TLS 1.3 PKI, SQLite WAL transactions & zero-leak CRI."),
            arch_href,
        ),
        (
            _t(zh, "路线二 · 企业 GA 运维与平滑迁移", "Track II · Day-2 Ops & K8s Migration"),
            _t(zh, "证书/密钥轮转、3 节点 HA 演练与 K8s 切流手册", "Cert/KEK Rotation, 3-Node HA & Upstream Cutover"),
            _t(zh, "覆盖发布包验签、外置 KEK、在线压缩快照、217 ms 全站恢复、告警演练与从上游 K8s 迁移回滚闸口。", "Covers SHA256SUMS/SBOM verification, external KEK, 217 ms DR, alerting & upstream migration cutover."),
            runbook_href,
        ),
        (
            _t(zh, "路线三 · 单二进制验收总账与形式化验证", "Track III · Single-Binary GA Evidence & Proofs"),
            _t(zh, "462/462 兼容性、Xeon/EPYC 压测与 51+36 形式化证明", "462/462 Conformance, Xeon/EPYC Benchmarks & Proofs"),
            _t(zh, "逐项审阅冻结二进制 e4dc534a... 的 JUnit 摘要、10 轮 HA 日志、81.83% GCC 覆盖率与 SBOM/Provenance。", "Audit exact JUnit digests, 10-round HA logs, 81.83% GCC coverage & CycloneDX SBOM for e4dc534a...."),
            ga_href,
        ),
    ]

    curriculum_html = "".join(
        f'<a class="kb-stage-card" href="{href}">'
        f'<span class="kb-stage-kicker">{html.escape(kicker)}</span>'
        f'<h3>{html.escape(title)} <span aria-hidden="true">→</span></h3>'
        f'<p>{html.escape(desc)}</p></a>'
        for kicker, title, desc, href in tracks
    )

    return f"""<div class="k-landing-page k-landing-clean kb-home">
  <!-- 1. Code-First Split Hero -->
  <section class="kb-hero k-bounds" aria-labelledby="kb-hero-title">
    <div class="kb-hero-grid">
      <div class="kb-hero-copy">
        <div class="kb-pill-note">
          <span class="kb-pill-dot" aria-hidden="true"></span>
          <span>{_t(zh, "k3s v1.37.10 · Linux x86_64 企业 GA (07c86d3) · 单轮 462/462 CNCF 兼容 · 15.4× CPU / 27.2× 内存 · 51 原生证明 + 36 TLA+", "k3s v1.37.10 · Linux x86_64 Enterprise GA (07c86d3) · Single-Run 462/462 CNCF · 15.4× CPU / 27.2× Mem · 51 Native Proofs + 36 TLA+")}</span>
        </div>
        <h1 id="kb-hero-title">{_t(zh, "经形式化验证、100% 纯 K 单二进制 Kubernetes 发行版，无缝替换 K8s", "Formally verified, 100% Pure-K single-binary Kubernetes — seamless K8s replacement")}</h1>
        <p class="kb-hero-lead">{_t(zh, "纯 K 版 K3s 将完整 Kubernetes 控制面、纯 K TLS 1.3 + ECDSA P-256 PKI（k-crypto-tls）、3 节点 Raft 共识、SQLite WAL 存储与嵌入式 krun + knix 零硬件虚拟化运行时融于单个 10.30 MiB 静态二进制——同一冻结二进制（e4dc534a...）单轮零重试通过 462/462 官方 Kubernetes v1.37.3 CNCF 兼容性测试，空闲内存低至 12.1–12.6 MiB（较 Go K3s 低 29×）、冷启动 104.9 ms（快 19×）、250 QPS 混合效率领先 15.4× CPU 与 27.2× 内存。", "Built 100% in Pure K with strict 4-layer DDD, K3s unifies the full Kubernetes control plane, Pure-K TLS 1.3 + P-256 PKI (k-crypto-tls), 3-node Raft HA, SQLite WAL storage, and embedded zero-HV krun + knix containers into one 10.30 MiB binary — passing 462/462 single-run Kubernetes v1.37.3 CNCF Conformance on one frozen binary (e4dc534a...) at 12.1–12.6 MiB idle PSS (29× leaner than Go K3s), 104.9 ms cold start (19× faster), and 15.4× CPU / 27.2× memory efficiency.")}</p>

        <div class="kb-hero-ctas">
          <a class="k-cover-btn k-cover-btn--primary" href="{runbook_href}">{_t(zh, "企业 GA 运维与迁移手册", "Enterprise GA Runbook")} <span aria-hidden="true">→</span></a>
          <a class="k-cover-btn k-cover-btn--secondary" href="{docs_href}">{_t(zh, "浏览文档总览", "Browse Docs")}</a>
          <a class="kb-text-cta" href="{ga_href}">{_t(zh, "单二进制 462/462 验收总账", "Single-Binary 462/462 Scorecard")} <span aria-hidden="true">→</span></a>
        </div>

        <div class="k-cmd-dock kb-hero-dock" role="region" aria-label="{_t(zh, "快速命令", "Quick CLI commands")}">
          <div class="k-cmd-tabs" role="tablist">
            <button type="button" class="k-cmd-tab" aria-selected="true" data-cmd="{html.escape(install_cmd)}">{_t(zh, "安装 Linux x64", "Install Linux x64")}</button>
            <button type="button" class="k-cmd-tab" aria-selected="false" data-cmd="{html.escape(run_cmd)}">{_t(zh, "单机启动", "Start Server")}</button>
            <button type="button" class="k-cmd-tab" aria-selected="false" data-cmd="{html.escape(ha_cmd)}">{_t(zh, "3 节点 Raft HA", "3-Node Raft HA")}</button>
            <button type="button" class="k-cmd-tab" aria-selected="false" data-cmd="{html.escape(verify_cmd)}">{_t(zh, "形式化验证", "Formal Verify")}</button>
          </div>
          <div class="k-cmd-bar">
            <span class="k-cmd-prompt" aria-hidden="true">$</span>
            <code class="k-cmd-code" id="k-hero-cmd">{html.escape(install_cmd)}</code>
            <button type="button" class="k-cmd-copy" id="k-hero-cmd-copy" data-en="Copy" data-zh="复制">{_t(zh, "复制", "Copy")}</button>
          </div>
        </div>
      </div>

      <div class="kb-hero-code">
        {_render_code_card("main.k", "Pure-K v1.37.10 · 462/462 CNCF · Zero Go/C", hero_code, lang="k", zh=zh)}
      </div>
    </div>
  </section>

  <!-- 2. Scroll-Morphing Code Spotlight Walkthrough (FLIP Magic-Move aligned) -->
  {scrolly_html}

  <!-- 3. Head-to-Head 5-Dimension Benchmark Explorer vs Go K3s -->
  <section class="k-section k-bounds kb-rust-bench" id="kb-rust-bench" aria-labelledby="kb-rust-bench-heading">
    <div class="k-section-head">
      <div>
        <h2 id="kb-rust-bench-heading">{_t(zh, "双平台正面实测（Intel Xeon & AMD EPYC）：全面超越 Go 版 K3s 12×–53×", "Dual-CPU head-to-head showdown (Intel Xeon & AMD EPYC): 12×–53× over Go K3s")}</h2>
        <p class="k-section-note">{_t(zh, "所有指标均在同一份冻结二进制 07c86d3（SHA-256 e4dc534a...）上实测产出，对照组为固定版本 Go K3s（ad6b0a99...），零拼接、零跳过。", "Every number below is measured on the exact same frozen Linux x86_64 binary 07c86d3 (SHA-256 e4dc534a...) against pinned Go K3s (ad6b0a99...) with zero splicing.")}</p>
      </div>
      <a class="k-more-link" href="{ga_href}">{_t(zh, "查看完整单二进制验收总账", "Full single-binary scorecard")} <span aria-hidden="true">→</span></a>
    </div>

    <div class="k-metric-bento">
      <div class="k-metric-tile">
        <span class="k-serial">SINGLE-RUN OFFICIAL CNCF v1.37.3</span>
        <strong class="k-metric-big">462<span>/462</span></strong>
        <p>{_t(zh, "双机原生 x86_64 单轮零重试全绿（433 并行 + 29 Serial）", "Single-run multi-node x86_64 pass (433 parallel + 29 Serial, 0 retries)")}</p>
      </div>
      <div class="k-metric-tile">
        <span class="k-serial">IDLE PSS &amp; COLD START</span>
        <strong class="k-metric-big">29.4<span>×</span></strong>
        <p>{_t(zh, "空闲 12.63 vs 371.01 MiB PSS · 冷启动 104.9 ms（19.4×）", "12.63 vs 371.01 MiB idle PSS · 104.9 ms cold start (19.4× faster)")}</p>
      </div>
      <div class="k-metric-tile">
        <span class="k-serial">EPYC 32C READ TAIL (PROC-32)</span>
        <strong class="k-metric-big">53.2<span>×</span></strong>
        <p>{_t(zh, "52,481 QPS / P99 0.991 ms（Go 986 QPS / 54.77 ms）· 0 错", "52,481 QPS / 0.991 ms P99 (Go 986 QPS / 54.77 ms) · 0 errors")}</p>
      </div>
      <div class="k-metric-tile">
        <span class="k-serial">10/10 HA FAILOVER &amp; FULL-SITE DR</span>
        <strong class="k-metric-big">0<span>/250</span></strong>
        <p>{_t(zh, "10 轮强杀最坏 4.76 s 切主零丢写 · 全站清盘恢复 217 ms", "10 SIGKILL failovers ≤4.76s, 0 lost writes · 217 ms full-site DR")}</p>
      </div>
    </div>

    <div class="k-bench-explorer">
      <div class="k-bench-bar-head">
        <div class="kb-rust-tabs" role="tablist" aria-label="{_t(zh, "切换基准维度", "Select benchmark dimension")}">
          <button type="button" class="kb-rust-tab" data-rust-dim="efficiency" aria-pressed="true">{_t(zh, "250 QPS 效率 (5)", "250 QPS Efficiency (5)")}</button>
          <button type="button" class="kb-rust-tab" data-rust-dim="readtail" aria-pressed="false">{_t(zh, "高并发读尾延迟 (5)", "Read Tail QPS/P99 (5)")}</button>
          <button type="button" class="kb-rust-tab" data-rust-dim="tls" aria-pressed="false">{_t(zh, "TLS 1.3 / 内存 / 冷启 (5)", "TLS 1.3 / RAM / Boot (5)")}</button>
          <button type="button" class="kb-rust-tab" data-rust-dim="burst" aria-pressed="false">{_t(zh, "100 Pod 突发与容量 (4)", "100-Pod Burst & Scale (4)")}</button>
          <button type="button" class="kb-rust-tab" data-rust-dim="ha" aria-pressed="false">{_t(zh, "10 轮 HA 与全站 DR (4)", "10-Round HA & DR (4)")}</button>
        </div>
        <span class="k-bench-legend"><i></i>{_t(zh, "倍率 > 1.00x 表示纯 K k3s 更快 / 更省资源 / 远优于 SLA（虚线为 1.00x 基线）", "Ratio > 1.00x = Pure-K k3s faster / leaner / ahead of SLA (dashed = 1.00x)")}</span>
      </div>
      <div class="kb-rust-rows" id="kb-rust-rows"></div>
      <div class="kb-rust-footnote">
        <span>{_t(zh, "注：全部数据采自冻结候选 07c86d3（Linux x86_64 SHA-256 e4dc534a...）在 Intel Xeon 8C32G 与 AMD EPYC 32C64G 的真实隔离运行归档。", "Note: All measurements collected on frozen candidate 07c86d3 (Linux x86_64 SHA-256 e4dc534a...) across isolated Intel Xeon 8C32G & AMD EPYC 32C64G hosts.")}</span>
        <a class="kb-inline-link" href="{ga_href}">{_t(zh, "查看原始 JSON 与复现命令", "Raw JSON & reproduction")} <span aria-hidden="true">→</span></a>
      </div>
    </div>
  </section>

  <!-- 4. 12 Cohesive Pure-K Subsystems -->
  <section class="k-section k-bounds kb-packages" id="kb-packages" aria-labelledby="kb-packages-heading">
    <div class="k-section-head">
      <div>
        <h2 id="kb-packages-heading">{_t(zh, "12 个高内聚纯 K 核心模块，严格遵循四层 DDD 边界", "12 cohesive Pure-K subsystems with strict 4-layer DDD boundaries")}</h2>
        <p class="k-section-note">{_t(zh, "38 个源文件按 Domain -> Application -> Infrastructure -> Interfaces 单向依赖（src/domain/ 零 I/O），由 make audit 与 6 项反例变异测试自动守护。", "38 source modules enforce strict unidirectional DDD (zero I/O in src/domain/), verified on every commit by make audit and 6 architecture mutation tests.")}</p>
      </div>
      <a class="k-more-link" href="{arch_href}">{_t(zh, "阅读四层 DDD 架构", "Open DDD architecture")} <span aria-hidden="true">→</span></a>
    </div>

    <div class="kb-filter-bar" role="tablist" aria-label="{_t(zh, "按分层筛选模块", "Filter subsystems by DDD layer")}">
      <button type="button" class="kb-filter-btn" data-pkg-filter="all" aria-pressed="true">{_t(zh, "全部 12 项", "All 12")}</button>
      <button type="button" class="kb-filter-btn" data-pkg-filter="domain" aria-pressed="false">{_t(zh, "Domain 领域核", "Domain")}</button>
      <button type="button" class="kb-filter-btn" data-pkg-filter="application" aria-pressed="false">{_t(zh, "Application 编排/HA", "Application")}</button>
      <button type="button" class="kb-filter-btn" data-pkg-filter="infrastructure" aria-pressed="false">{_t(zh, "Infrastructure 运行时/网络", "Infrastructure")}</button>
      <button type="button" class="kb-filter-btn" data-pkg-filter="interfaces" aria-pressed="false">{_t(zh, "Interfaces API/CLI", "Interfaces")}</button>
    </div>

    <div class="kb-pkg-grid" id="kb-pkg-grid">
      {pkg_cards_html}
    </div>
  </section>

  <!-- 5. Deployment Topologies & Guided Tracks -->
  <section class="k-section k-bounds kb-learn" id="kb-learn" aria-labelledby="kb-learn-heading">
    <div class="k-section-head">
      <div>
        <h2 id="kb-learn-heading">{_t(zh, "4 种生产级部署与迁移拓扑 + 3 条进阶路线", "4 production topologies & 3 guided engineering tracks")}</h2>
        <p class="k-section-note">{_t(zh, "从单机静态二进制、3 节点 Raft HA、外置 KEK 静态加密到从上游 Go K3s / K8s 无损预检迁移与 217 ms 全站灾备，全套命令均可直接复制执行。", "From single-binary install and 3-node Raft HA to external KEK encryption, upstream K8s preflight cutover, and 217 ms full-site DR.")}</p>
      </div>
      <a class="k-more-link" href="{runbook_href}">{_t(zh, "打开企业 GA 运维手册", "Open Enterprise GA Runbook")} <span aria-hidden="true">→</span></a>
    </div>

    <div class="kb-proj-grid">
      {projects_html}
    </div>

    <div class="kb-curriculum">
      {curriculum_html}
    </div>
  </section>

  <!-- 6. Formal Verification, Supply Chain & Honest GA Boundaries -->
  <section class="k-section k-bounds kb-proofs" id="kb-proofs" aria-labelledby="kb-proofs-heading">
    <div class="k-section-head">
      <div>
        <h2 id="kb-proofs-heading">{_t(zh, "全栈形式化验证、CycloneDX SBOM 与诚实边界声明", "Full-stack formal proofs, CycloneDX SBOM & honest GA boundaries")}</h2>
        <p class="k-section-note">{_t(zh, "51/51 禁用缓存原生 K 契约证明 + 36 套 TLA+ 与 Z3 SMT + 11 项所有权变异体 + 81.83% Linux x86_64 GCC 覆盖率 + CycloneDX 1.5 SBOM / Provenance，同时公开声明剩余墙钟长稳与 ARM64 实机边界。", "51/51 uncached native K proofs + 36 TLA+ specs & Z3 SMT + 11 ownership mutants + 81.83% Linux x86_64 GCC coverage + CycloneDX 1.5 SBOM & provenance — paired with transparent scope boundaries.")}</p>
      </div>
      <a class="k-more-link" href="{ga_href}">{_t(zh, "审计完整验证证据", "Audit verification evidence")} <span aria-hidden="true">→</span></a>
    </div>

    <div class="k-metric-bento">
      <div class="k-metric-tile">
        <strong class="k-metric-big">51<span>/51</span></strong>
        <p>{_t(zh, "禁用缓存原生 K 契约证明（k v0.9.3，0 unknown）", "Uncached native K proofs (k v0.9.3, 0 unknown)")}</p>
      </div>
      <div class="k-metric-tile">
        <strong class="k-metric-big">36<span>+Z3</span></strong>
        <p>{_t(zh, "TLA+ 控制面/运行时模型 + 全部 Z3 SMT 与 11 变异体", "TLA+ control-plane/runtime models + Z3 SMT & 11 mutants")}</p>
      </div>
      <div class="k-metric-tile">
        <strong class="k-metric-big">81.83<span>%</span></strong>
        <p>{_t(zh, "Linux x86_64 GCC 实测行覆盖率（32,862 / 40,161）", "Linux x86_64 GCC line coverage (32,862 / 40,161)")}</p>
      </div>
      <div class="k-metric-tile">
        <strong class="k-metric-big">12<span>PKGS</span></strong>
        <p>{_t(zh, "CycloneDX 1.5 SBOM 固定纯 K 组件 · 0 vendor/ · 0 Go", "CycloneDX 1.5 SBOM pinned Pure-K deps · 0 vendor/ · 0 Go")}</p>
      </div>
    </div>

    <div class="k-clean-pillars">
      <article class="k-pillar-card">
        <h3><a href="{conf_href}">{_t(zh, "单轮 462/462 兼容性与规范取证", "Single-Run 462/462 Conformance Evidence")} <span aria-hidden="true">→</span></a></h3>
        <p>{_t(zh, "同一份冻结二进制（e4dc534a...）在原生双机 Linux x86_64 集群单轮零重试通过 462/462 官方测试，原始 JUnit、Ginkgo JSON 与 SHA-256 全部归档可查。", "Exact frozen binary (e4dc534a...) passed 462/462 official tests in one uninterrupted multi-node Linux x86_64 run with archived JUnit, Ginkgo JSON & digests.")}</p>
      </article>
      <article class="k-pillar-card">
        <h3><a href="{parity_href}">{_t(zh, "8 大 Go K3s 对等套件 + 20 组企业生态契约", "8 Go-K3s Parity Suites + 20 Enterprise API Groups")} <span aria-hidden="true">→</span></a></h3>
        <p>{_t(zh, "覆盖 Token、Secrets 加密、快照恢复、CA 轮转、PSA Hardened、VAP+CEL、Webhook 12 项校验、CRD 剪枝严格模式、75 类 Protobuf 与集群外告警闭环。", "Covers tokens, Secret encryption, snapshot/restore, CA rotation, PSA Hardened, VAP+CEL, Webhook validation, CRD strict pruning, 75 Protobuf types & alerting.")}</p>
      </article>
      <article class="k-pillar-card">
        <h3><a href="{cri_href}">{_t(zh, "零虚拟化安全边界与诚实支持矩阵", "Zero-HV Security Boundary & Honest Support Matrix")} <span aria-hidden="true">→</span></a></h3>
        <p>{_t(zh, "专一支持 krun + knix，拒绝 privileged:true 宿主机逃逸与宿主机 iptables/eBPF CNI；Linux x86_64 企业 GA 已就绪，72h 持久长稳正在运行，ARM64 实机单独追踪。", "Exclusively supports krun + knix (rejecting privileged host escapes); Linux x86_64 GA ready with live 72h soak running and native ARM64 tracked separately.")}</p>
      </article>
    </div>
  </section>
</div>"""


def render_spec_open(zh):
    return '<section class="k-spec-section k-bounds" hidden aria-hidden="true">'


def render_spec_close():
    return "</section>"


def render_landing_footer(root, zh, source_rel):
    docs_home = f"{root}{'docs/zh/index.html' if zh else 'docs/index.html'}"
    arch = f"{root}{'ARCHITECTURE.zh-CN.html' if zh else 'ARCHITECTURE.html'}"
    ga = f"{root}benchmarks/ecs-f29934d/07c86d3/index.html"
    runbook = f"{root}docs/enterprise-ga-runbook.zh-CN.html"
    plan = f"{root}docs/ecs-ga-plan.zh-CN.html"
    conf = f"{root}docs/conformance-evidence.zh-CN.html"
    kek = f"{root}docs/external-secret-keys.zh-CN.html"
    parity = f"{root}docs/go-parity.zh-CN.html"
    cri = f"{root}CRI-AUDIT.zh-CN.html"
    return f"""<footer class="k-company-footer k-bounds">
  <div class="k-footer-card">
    <div class="k-footer-grid">
      <div class="k-footer-brand">
        <a class="k-footer-lockup" href="{root}{'README.zh-CN.html' if zh else 'index.html'}">
          <svg width="22" height="22" viewBox="0 0 100 100" fill="none" aria-hidden="true">
            <defs>
              <clipPath id="kense-bars-footer">
                <path d="M42.2 12.8H48.4L62.2 31.1L56.7 36.3L38.1 16.9L41.4 13.4Z"/>
                <path d="M55.3 12.8H65.1L72.9 22.8L66.5 27.9L55.3 13.5Z"/>
                <path d="M71.8 12.8H84.1L76.5 18.9L71.8 12.8Z"/>
              </clipPath>
            </defs>
            <path fill="currentColor" d="M33.8 14.6V46.7L47.0 35.8L52.2 41.3L38.0 54.0H57.4L85.8 86.4H57.3L34.0 61.2V72.5L17.6 86.8H14.2V34.0Z"/>
            <g fill="currentColor">
              <path d="M42.2 12.8H48.4L62.2 31.1L56.7 36.3L38.1 16.9L41.4 13.4Z"/>
              <path d="M55.3 12.8H65.1L72.9 22.8L66.5 27.9L55.3 13.5Z"/>
              <path d="M71.8 12.8H84.1L76.5 18.9L71.8 12.8Z"/>
            </g>
            <path clip-path="url(#kense-bars-footer)" fill="#4D60FD" d="M36 11H86V14.2C83.2 14.2 81.8 14.8 79.8 14.5C77.5 14.1 76.2 13.0 74.0 15.2C71.8 17.4 69.2 17.0 66.8 15.7C64.2 14.4 62.2 16.2 60.0 20.1C57.6 24.0 54.4 16.4 50.8 17.2C47.5 17.9 45.2 21.2 41.8 21.1C39.2 21.0 37.2 18.2 36 16.5Z"/>
          </svg>
          <span>k3s</span>
        </a>
        <p>{_t(zh, "100% 纯 K（klang v0.9.2）单二进制 Kubernetes 发行版（k3s + krun + knix + k-crypto-tls），单轮 462/462 CNCF 兼容、51 原生证明 + 36 TLA+ 守护，Linux x86_64 企业 GA 就绪。", "100% Pure-K (klang v0.9.2) single-binary Kubernetes distribution (k3s + krun + knix + k-crypto-tls) with single-run 462/462 CNCF Conformance, 51 native proofs & 36 TLA+ specs.")}</p>
      </div>
      <div class="k-footer-col">
        <h3>{_t(zh, "文档与架构", "Docs & Architecture")}</h3>
        <ul>
          <li><a href="{docs_home}">{_t(zh, "文档总览", "Documentation Hub")}</a></li>
          <li><a href="{arch}">{_t(zh, "四层 DDD 架构", "4-Layer DDD Architecture")}</a></li>
          <li><a href="{cri}">{_t(zh, "CRI 安全审计", "CRI Security Audit")}</a></li>
          <li><a href="{kek}">{_t(zh, "外置 Secret KEK", "External Secret KEK")}</a></li>
        </ul>
      </div>
      <div class="k-footer-col">
        <h3>{_t(zh, "运维与迁移", "Operations & Migration")}</h3>
        <ul>
          <li><a href="{runbook}">{_t(zh, "企业 GA 运维与迁移手册", "Enterprise GA Runbook")}</a></li>
          <li><a href="{plan}">{_t(zh, "四机企业 GA 验收计划", "Enterprise GA Plan")}</a></li>
          <li><a href="{parity}">{_t(zh, "Go K3s 对等套件", "Go K3s Parity Suites")}</a></li>
          <li><a href="{root}install.sh">{_t(zh, "Linux 安装脚本", "Linux install.sh")}</a></li>
        </ul>
      </div>
      <div class="k-footer-col">
        <h3>{_t(zh, "验收与供应链", "Evidence & Supply Chain")}</h3>
        <ul>
          <li><a href="{ga}">{_t(zh, "07c86d3 单二进制总账", "07c86d3 GA Scorecard")}</a></li>
          <li><a href="{conf}">{_t(zh, "462/462 一致性取证规范", "Conformance Evidence Spec")}</a></li>
          <li><a href="{root}benchmarks/ecs-f29934d/07c86d3/sbom.cdx.json">CycloneDX 1.5 SBOM</a></li>
          <li><a href="https://github.com/kense-labs/k3s">GitHub · kense-labs/k3s</a></li>
        </ul>
      </div>
    </div>
    <div class="k-footer-legal">
      <span>© k3s v1.37.10 · Kense Labs · MIT License</span>
      <a href="{docs_home}">{_t(zh, "k3s 官方文档", "k3s Documentation")}</a>
    </div>
  </div>
</footer>"""
