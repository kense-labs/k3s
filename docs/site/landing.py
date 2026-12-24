"""Clean KUI landing page generator for Pure-K K3s (1:1 aligned with KAct & Klang)."""
import html


def _t(zh, zh_text, en_text):
    return zh_text if zh else en_text


PILLAR_ICONS = {
    "cncf": '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2.5 4.5 5.8v5.7c0 5.1 3.2 9.4 7.5 10.5 4.3-1.1 7.5-5.4 7.5-10.5V5.8L12 2.5Z"/><path d="m9 12.2 2 2 4.2-4.4"/></svg>',
    "speed": '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="6" width="12" height="12" rx="2.5"/><path d="M9.5 2.5v3.5M14.5 2.5v3.5M9.5 18v3.5M14.5 18v3.5M2.5 9.5H6M2.5 14.5H6M18 9.5h3.5M18 14.5h3.5"/><path d="M9.5 10h5M9.5 14h5"/></svg>',
    "raft": '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 3 8l9 5 9-5-9-5Z"/><path d="m3 12.5 9 5 9-5"/><path d="m3 17 9 5 9-5"/></svg>',
    "krun": '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="m12 2.8-8.2 4.6v9.2L12 21.2l8.2-4.6V7.4L12 2.8Z"/><path d="M12 12 3.8 7.4M12 12l8.2-4.6M12 12v9.2"/></svg>',
}


def render_scrolly_walkthrough(root, zh, embedded=False):
    """Kept for build.py compatibility."""
    return ""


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

    # Exact 3-slot KAct/Klang 3D spring ticket reel (modes: cncf / krun / raft)
    reel_items = (
        [
            ("native", "cncf", 0, '<path d="M13 3.5 5.5 6.8v5.5c0 5 3.1 9.1 7.5 10.2 4.4-1.1 7.5-5.2 7.5-10.2V6.8L13 3.5Z"/><path d="m9.8 13.1 2.1 2.1 4.4-4.6"/>', "462/462 兼容"),
            ("wasi", "krun", 1, '<path d="m13 3-8.5 4.8v9.4L13 22l8.5-4.8V7.8L13 3Z"/><path d="M13 12.5 4.5 7.8M13 12.5l8.5-4.7M13 12.5V22"/>', "零虚拟化容器"),
            ("jit", "raft", -1, '<path d="M14.5 3 6 14h6l-1.5 9L20 11.5h-6L14.5 3Z"/>', "Raft 高可用"),
        ]
        if zh
        else [
            ("native", "cncf", 0, '<path d="M13 3.5 5.5 6.8v5.5c0 5 3.1 9.1 7.5 10.2 4.4-1.1 7.5-5.2 7.5-10.2V6.8L13 3.5Z"/><path d="m9.8 13.1 2.1 2.1 4.4-4.6"/>', "462/462 CNCF"),
            ("wasi", "krun", 1, '<path d="m13 3-8.5 4.8v9.4L13 22l8.5-4.8V7.8L13 3Z"/><path d="M13 12.5 4.5 7.8M13 12.5l8.5-4.7M13 12.5V22"/>', "Zero-HV krun"),
            ("jit", "raft", -1, '<path d="M14.5 3 6 14h6l-1.5 9L20 11.5h-6L14.5 3Z"/>', "3-Node Raft"),
        ]
    )
    reel_html = "".join(
        f'<span class="k-ticket k-ticket--{cls}" data-target-mode="{mode}" data-slot="{slot}">'
        f'<span class="k-ticket-tile"><svg width="24" height="24" viewBox="0 0 26 26" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">{svg}</svg></span>'
        f'<span>{html.escape(lbl)}</span></span>'
        for cls, mode, slot, svg, lbl in reel_items
    )

    cmd_tabs = [
        (_t(zh, "单机启动", "Single Node"), "cncf", "k3s server --data-dir /var/lib/k3s-k --https-listen-port 6443", True),
        (_t(zh, "3 节点 Raft HA", "3-Node Raft HA"), "raft", "k3s server --cluster-init --node s1 --bind-address 10.0.0.1", False),
        (_t(zh, "验签安装", "Verify & Install"), "cncf", "sha256sum -c SHA256SUMS && sudo sh ./install.sh server", False),
        (_t(zh, "压缩热快照", "Hot Snapshot"), "raft", "k3s etcd-snapshot save --data-dir /var/lib/k3s-k --snapshot-compress", False),
        (_t(zh, "形式化验证", "Formal Verify"), "krun", "make K=k audit verify check-start-recovery", False),
    ]
    cmd_tabs_html = "".join(
        f'<button type="button" class="k-cmd-tab" aria-selected="{"true" if sel else "false"}" '
        f'data-cmd-target="{mode}" data-cmd="{html.escape(cmd, quote=True)}">{html.escape(lbl)}</button>'
        for lbl, mode, cmd, sel in cmd_tabs
    )

    pillars = (
        [
            ("cncf", ga_href, "10.3 MiB 单二进制无缝替换 K8s（462/462 兼容）",
             "完整控制面、纯 K TLS 1.3 PKI、SQLite WAL、CoreDNS 与 L7 Ingress 全部内置于单个可执行文件，单轮零重试通过官方 Kubernetes v1.37.3 全部 462 项 CNCF 兼容性测试。"),
            ("speed", ga_href, "空闲仅 12 MiB，吞吐与效率领先 Go K3s 15×–53×",
             "冷启动 104.9 ms（快 19×），空闲常驻 12.1–12.6 MiB PSS（省 29×）；250 QPS 混合写入领先 15.4× CPU / 27.2× 内存，AMD EPYC 32 核读吞吐达 52,481 QPS。"),
            ("raft", runbook_href, "内置 3 节点 Raft 共识与 217 ms 全站灾备",
             "零外置 etcd：多数派强一致复制、少数派自动 Fail-Closed 返回 503 防脑裂；10 轮强杀 Leader 最坏 4.76 秒切主、0/250 丢写，纯 K gzip 热快照 217 ms 全站恢复。"),
            ("krun", cri_href, "嵌入式零虚拟化容器运行时（krun + knix）",
             "无需 Docker、containerd 或 KVM/HVF，Linux 用户态原生运行标准容器；100 并发 Pod 5.74 秒就绪（仅 1.19 MiB/Pod），原生拒绝 privileged 宿主机逃逸。"),
        ]
        if zh
        else [
            ("cncf", ga_href, "10.3 MiB Single Binary Drop-In K8s (462/462 CNCF)",
             "Full control plane, Pure-K TLS 1.3 PKI, SQLite WAL, DNS, and L7 Ingress in one binary — passing 462/462 single-run Kubernetes v1.37.3 Conformance with zero retries."),
            ("speed", ga_href, "12 MiB Idle & 15×–53× Ahead of Go K3s",
             "104.9 ms cold start (19× faster) and 12.1–12.6 MiB idle PSS (29× leaner). Delivers 15.4× CPU & 27.2× memory efficiency at 250 QPS mixed, and 52,481 QPS on EPYC 32C."),
            ("raft", runbook_href, "Built-In 3-Node Raft HA & 217 ms Full-Site DR",
             "Zero external etcd: majority quorum replication with fail-closed HTTP 503 minority fencing. 10/10 SIGKILL failovers in ≤4.76 s (0/250 lost writes) and 217 ms gzip DR restore."),
            ("krun", cri_href, "Embedded Zero-HV Container Runtime (krun + knix)",
             "No Docker, containerd, or KVM/HVF required. Boots 100 concurrent Pods to live HTTP in 5.74 s at 1.19 MiB/Pod while rejecting privileged host escapes by design."),
        ]
    )
    pillars_html = "".join(
        f'<article class="k-pillar-card"><div class="k-pillar-head">'
        f'<span class="k-pillar-icon" aria-hidden="true">{PILLAR_ICONS[k]}</span>'
        f'<h3><a href="{href}">{html.escape(h3)} <span aria-hidden="true">→</span></a></h3>'
        f'</div><p>{html.escape(p)}</p></article>'
        for k, href, h3, p in pillars
    )

    gateways = (
        [
            ("企业 GA 运维与迁移手册", runbook_href, "覆盖发布包验签、3 节点 Raft 演练、外置 KEK 轮转、217 ms 全站恢复与从上游 K8s 切流。"),
            ("四层 DDD 与零虚拟化架构", arch_href, "深入 38 模块分层依赖、纯 K TLS 1.3、SQLite WAL 单事务模型与嵌入式 krun 安全边界。"),
            ("07c86d3 单二进制验收总账", ga_href, "逐项审阅冻结二进制 462/462 兼容性 JUnit、Xeon/EPYC 压测、81.83% 覆盖率与 SBOM。"),
            ("Go K3s 对等与外置 Secret KEK", parity_href, "查看 8 大 Go K3s 对等套件、20 组企业 API 契约与独立密钥文件静态加密设计。"),
        ]
        if zh
        else [
            ("Enterprise GA Runbook & Migration", runbook_href, "Verified installs, 3-node Raft drills, external KEK rotation, 217 ms DR & upstream K8s cutover."),
            ("4-Layer DDD & Zero-HV Architecture", arch_href, "38-module DDD graph, Pure-K TLS 1.3, atomic SQLite WAL transactions & krun security boundary."),
            ("07c86d3 Single-Binary GA Scorecard", ga_href, "Audit archived 462/462 JUnit digests, Xeon/EPYC benchmarks, 81.83% coverage & CycloneDX SBOM."),
            ("Go K3s Parity & External Secret KEK", parity_href, "8 Go-K3s parity suites, 20 enterprise API contract groups & external KEK encryption."),
        ]
    )
    gateways_html = "".join(
        f'<a class="k-gateway-card" href="{href}"><strong>{html.escape(h)} <span aria-hidden="true">→</span></strong><p>{html.escape(p)}</p></a>'
        for h, href, p in gateways
    )

    raft_default_out = (
        "$ k3s server --cluster-init --node s1 --bind-address 10.0.0.1\n"
        "✓ 3 节点 Raft 多数派在线（s1 Leader · s2/s3 Follower）\n"
        "✓ 写入 ConfigMap quorum-test → 2/3 节点确认后返回 HTTP 201\n"
        "✓ 同步写入 SQLite WAL 与 Watch Outbox（0 丢写）"
        if zh
        else "$ k3s server --cluster-init --node s1 --bind-address 10.0.0.1\n"
        "✓ 3-node Raft quorum online (s1 Leader · s2/s3 Follower)\n"
        "✓ ConfigMap write quorum-test committed by 2/3 voters (HTTP 201)\n"
        "✓ Synced to SQLite WAL & Watch outbox (0 write loss)"
    )
    ddd_default_log = (
        "$ ls src/interfaces/\n"
        "k8s_router.k      # REST / Watch / SSA / StrategicMergePatch\n"
        "k8s_proto.k       # 75 Kubernetes Protobuf 编解码类型\n"
        "enterprise_router.k # VAP (CEL) / CRD OpenAPI v3 剪枝 / CLI"
        if zh
        else "$ ls src/interfaces/\n"
        "k8s_router.k        # REST / Watch / SSA / StrategicMergePatch\n"
        "k8s_proto.k         # 75 Kubernetes Protobuf wire types\n"
        "enterprise_router.k # VAP (CEL) / CRD OpenAPI v3 pruning / CLI"
    )
    fv_default_code = (
        "// 无论集群规模多大，多数派判断绝不发生整数溢出：\n"
        "fn has_write_quorum(voters: i64, acks: i64) -> bool\n"
        "    ensures majority: result == (\n"
        "        voters > 0 && acks > 0 &&\n"
        "        acks <= voters && acks > voters - acks\n"
        "    )\n"
        "{\n"
        "    if voters <= 0 || acks <= 0 || acks > voters { return false; }\n"
        "    return voters - acks < acks;\n"
        "}"
    )
    fv_default_out = (
        "✓ k verify --solver builtin --no-cache → 51/51 PROVED (0 unknown)\n"
        "✓ K-vs-TLC 状态一致性检验：5/5 模型 10/10 精确匹配"
        if zh
        else "✓ k verify --solver builtin --no-cache → 51/51 PROVED (0 unknown)\n"
        "✓ K-vs-TLC exact state check: 5/5 models, 10/10 exact matches"
    )

    return f"""<div class="k-landing-page k-landing-clean">
  <!-- 1. Clean Centered Cover Hero (1:1 with KAct & Klang) -->
  <section class="k-cover k-cover--clean" aria-labelledby="k-cover-title">
    <div class="k-hero-copy">
      <h1 id="k-cover-title">
        <span class="k-title-prefix">{_t(zh, "纯 K 单二进制 Kubernetes，原生", "Pure-K single-binary Kubernetes,")}</span>
        <span class="k-reel" data-k-reel role="button" tabindex="0" aria-label="{_t(zh, "点击切换能力视角", "Click to cycle capability")}">
          <span class="k-aperture">{reel_html}</span>
        </span>
      </h1>
      <p class="k-lead" id="k-cover-lead">{_t(zh, "K3s 将完整 Kubernetes 控制面、纯 K TLS 1.3、3 节点 Raft 共识与嵌入式 krun 零虚拟化容器融于单个 10.3 MiB 静态二进制——单轮通过 462/462 官方 CNCF 测试，空闲仅 12 MiB，效率最高领先 Go K3s 28×，无缝替换现有 K8s。", "K3s unifies the full Kubernetes control plane, Pure-K TLS 1.3, 3-node Raft HA, and embedded zero-HV krun containers in one 10.3 MiB binary — passing 462/462 single-run CNCF Conformance at 12 MiB idle and up to 28× efficiency over Go K3s.")}</p>
      <div class="k-cta-row">
        <a class="k-cover-btn k-cover-btn--primary" href="{runbook_href}">{_t(zh, "快速开始", "Get Started")} <span aria-hidden="true">→</span></a>
        <a class="k-cover-btn k-cover-btn--secondary" href="{docs_href}">{_t(zh, "浏览全部文档", "Documentation")}</a>
      </div>
    </div>

    <div class="k-agent-row">
      <div class="k-cmd-dock" role="region" aria-label="{_t(zh, "快速启动与运维命令", "Quick start and ops commands")}">
        <div class="k-cmd-tabs" role="tablist">{cmd_tabs_html}</div>
        <div class="k-cmd-bar">
          <span class="k-cmd-prompt" aria-hidden="true">$</span>
          <code class="k-cmd-code" id="k-hero-cmd">{html.escape(cmd_tabs[0][2])}</code>
          <button type="button" class="k-cmd-copy" id="k-hero-cmd-copy" data-en="Copy" data-zh="复制">{_t(zh, "复制", "Copy")}</button>
        </div>
      </div>
    </div>
  </section>

  <!-- 2. Four Core Value Pillars (2x2 Grid, 1:1 with KAct & Klang) -->
  <section class="k-section k-bounds" id="features" aria-labelledby="k-specimens-heading">
    <div class="k-section-head">
      <div>
        <h2 id="k-specimens-heading">{_t(zh, "K3s 能帮你解决哪四件事？", "Four problems K3s solves for you")}</h2>
        <p class="k-section-note">{_t(zh, "无需庞大的 Go 控制面、外置 etcd 与 Docker 守护进程。单个 10.3 MiB 纯 K 二进制即可承载企业级生产集群、高可用灾备与无缝 K8s 迁移。", "No heavy Go daemons, external etcd, or Docker Engine. One 10.3 MiB Pure-K binary delivers enterprise HA, disaster recovery, and drop-in K8s parity.")}</p>
      </div>
      <a class="k-more-link" href="{docs_href}">{_t(zh, "文档总览", "All documentation")} <span aria-hidden="true">→</span></a>
    </div>
    <div class="k-clean-pillars">{pillars_html}</div>
  </section>

  <!-- 3. Live Typing Showcase: 5 Real Workflows (1:1 with KAct & Klang) -->
  <section class="k-section k-bounds" id="k-type-showcase" aria-labelledby="k-type-heading">
    <div class="k-section-head">
      <div>
        <h2 id="k-type-heading">{_t(zh, "5 分钟看懂：5 个真实生产运维场景", "See it in action: 5 real production workflows")}</h2>
        <p class="k-section-note">{_t(zh, "点击下方场景标签，左侧查看真实命令与配置，右侧查看冻结二进制 07c86d3 的实测执行输出。", "Click any workflow below to see exact commands on the left and real execution output from frozen binary 07c86d3 on the right.")}</p>
      </div>
      <a class="k-more-link" href="{runbook_href}">{_t(zh, "阅读运维与迁移手册", "Enterprise GA Runbook")} <span aria-hidden="true">→</span></a>
    </div>
    <div class="k-type-toolbar">
      <div class="k-pill-tabs k-type-tabs" role="tablist">
        <button type="button" class="k-pill-tab k-type-tab" data-type-chapter="single" aria-pressed="true">{_t(zh, "1. 单机秒启集群", "1. Instant Server")}</button>
        <button type="button" class="k-pill-tab k-type-tab" data-type-chapter="ha" aria-pressed="false">{_t(zh, "2. 3 节点 Raft HA", "2. 3-Node Raft HA")}</button>
        <button type="button" class="k-pill-tab k-type-tab" data-type-chapter="dr" aria-pressed="false">{_t(zh, "3. 外置 KEK 与灾备", "3. KEK & 217ms DR")}</button>
        <button type="button" class="k-pill-tab k-type-tab" data-type-chapter="migrate" aria-pressed="false">{_t(zh, "4. 从 K8s 迁移预检", "4. K8s Migration")}</button>
        <button type="button" class="k-pill-tab k-type-tab" data-type-chapter="verify" aria-pressed="false">{_t(zh, "5. 原生证明与验签", "5. Proofs & SBOM")}</button>
      </div>
      <div class="k-type-controls">
        <button type="button" class="k-mini-btn" id="k-type-replay">{_t(zh, "重播打字", "Replay")}</button>
        <button type="button" class="k-mini-btn" id="k-type-skip">{_t(zh, "显示全文", "Show Full")}</button>
        <button type="button" class="k-mini-btn" id="k-type-auto" aria-pressed="true">{_t(zh, "自动轮播", "Auto")}</button>
      </div>
    </div>
    <div class="k-type-stage">
      <div class="k-code-card k-type-editor">
        <div class="k-code-card-bar">
          <div class="k-type-file-wrap"><span class="k-type-dots" aria-hidden="true"><i></i><i></i><i></i></span><span id="k-type-filename">k3s-server.sh</span></div>
          <span class="k-code-tag" id="k-type-lang-tag">Shell · typing...</span>
        </div>
        <div class="k-type-code-shell">
          <div class="k-type-gutter" id="k-type-gutter" aria-hidden="true">1</div>
          <pre class="k-live-pre k-type-pre"><code id="k-type-code"></code><span class="k-type-caret" id="k-type-caret" aria-hidden="true"></span></pre>
        </div>
      </div>
      <div class="k-type-side">
        <div class="k-diag-console k-type-term">
          <div class="k-code-card-bar">
            <span id="k-type-cmd">$ k3s server --data-dir /var/lib/k3s-k</span>
            <span class="k-diag-pill k-diag-pill--ok" id="k-type-verdict">{_t(zh, "等待输入…", "Typing…")}</span>
          </div>
          <div class="k-diag-body k-type-term-body" id="k-type-term-out"></div>
        </div>
        <div class="k-type-meta-card">
          <p class="k-type-desc" id="k-type-desc"></p>
          <div class="k-type-chips" id="k-type-chips"></div>
        </div>
      </div>
    </div>
  </section>

  <!-- 4. Interactive Architecture Workbench (1:1 with KAct & Klang Studio) -->
  <section class="k-section k-bounds" id="k-live-studio" aria-labelledby="k-studio-heading">
    <div class="k-section-head">
      <div>
        <h2 id="k-studio-heading">{_t(zh, "点一点就懂：K3s 背后的 4 个核心设计", "Interactive tour: 4 core designs under the hood")}</h2>
        <p class="k-section-note">{_t(zh, "不用啃长篇设计文档，直接点按演练：为什么内存低 29 倍、强杀 Leader 如何 4.76 秒零丢写切主、四层 DDD 如何隔离风险，以及 51+36 项形式化验证守住了哪些边界。", "Click through the 4 key ideas: why memory is 29× leaner, how 3-node Raft fails over in ≤4.76 s with zero loss, how 4-layer DDD isolates risk, and what 51+36 formal proofs guarantee.")}</p>
      </div>
      <a class="k-more-link" href="{arch_href}">{_t(zh, "阅读完整架构文档", "Read full architecture")} <span aria-hidden="true">→</span></a>
    </div>

    <div class="k-live-toolbar">
      <div class="k-pill-tabs" data-k-pill-bar="studio" role="tablist">
        <span class="k-pill-indicator" aria-hidden="true"></span>
        <button type="button" class="k-pill-tab" data-studio-tab="perf" aria-pressed="true">{_t(zh, "内存与吞吐效率", "RAM & Efficiency")}</button>
        <button type="button" class="k-pill-tab" data-studio-tab="raft" aria-pressed="false">{_t(zh, "3 节点 Raft 切主", "3-Node Raft HA")}</button>
        <button type="button" class="k-pill-tab" data-studio-tab="ddd" aria-pressed="false">{_t(zh, "四层 DDD 与 krun", "4-Layer DDD & krun")}</button>
        <button type="button" class="k-pill-tab" data-studio-tab="fv" aria-pressed="false">{_t(zh, "形式化验证护栏", "Formal Guardrails")}</button>
      </div>
    </div>

    <div class="k-live-shell">
      <!-- Pane 1: Memory & Efficiency Visualizer -->
      <div class="k-studio-pane" data-studio-pane="perf">
        <div class="k-pane-head">
          <div class="k-step-pills">
            <button type="button" class="k-step-pill" data-k3s-perf="0" aria-pressed="true">{_t(zh, "1. 空闲常驻", "1. Idle PSS")}</button>
            <button type="button" class="k-step-pill" data-k3s-perf="1" aria-pressed="false">{_t(zh, "2. 250 QPS 混合", "2. 250 QPS Mixed")}</button>
            <button type="button" class="k-step-pill" data-k3s-perf="2" aria-pressed="false">{_t(zh, "3. 100 并发 Pod", "3. 100 Pods Burst")}</button>
            <button type="button" class="k-step-pill" data-k3s-perf="3" aria-pressed="false">{_t(zh, "4. EPYC 32C 高并发", "4. EPYC 32C Tail")}</button>
          </div>
          <div class="k-pane-actions">
            <button type="button" class="k-mini-btn k-mini-btn--solid" id="wb-perf-next">{_t(zh, "下一步 →", "Step →")}</button>
          </div>
        </div>
        <div class="k-studio-split">
          <div class="k-code-card">
            <div class="k-code-card-bar"><span>benchmarks/ecs-f29934d/07c86d3</span><span class="k-code-tag" id="wb-perf-line-tag">step 1 · idle</span></div>
            <div class="k-sim-lines" id="wb-perf-code">
              <div class="k-sim-line is-active" data-line="0"><i>1</i><span><b class="kw">idle</b>  pure_k = <em class="ty">12.1 MiB</em> PSS; go_k3s = 349.9 MiB; <em class="cm">// 29× leaner</em></span></div>
              <div class="k-sim-line is-active" data-line="0"><i>2</i><span><b class="kw">boot</b>  cold_start = <em class="ty">104.9 ms</em>; go_k3s = 2,038.7 ms; <em class="cm">// 19.4× faster</em></span></div>
              <div class="k-sim-line" data-line="1"><i>3</i><span><b class="kw">mixed</b> 250 QPS: <em class="ty">18.7 MiB</em> / 1.66s CPU; P99 = 0.627 ms;</span></div>
              <div class="k-sim-line" data-line="1"><i>4</i><span>  efficiency_vs_go = <em class="ty">15.42x CPU</em>, <em class="ty">27.18x Mem</em>;</span></div>
              <div class="k-sim-line" data-line="2"><i>5</i><span><b class="kw">pods</b>  100 real krun+knix Pods ready in <em class="ty">5.74 s</em>;</span></div>
              <div class="k-sim-line" data-line="2"><i>6</i><span>  per_pod_pss = <em class="ty">1.19 MiB</em>; fd_delta = 0; orphans = 0;</span></div>
              <div class="k-sim-line" data-line="3"><i>7</i><span><b class="kw">read</b>  EPYC 32C proc-32: <em class="ty">52,481 QPS</em> / P99 0.991 ms (<em class="ty">53.2x</em>);</span></div>
            </div>
          </div>
          <div class="k-mem-stage">
            <div class="k-mem-track-card">
              <div class="k-mem-head">
                <strong>{_t(zh, "纯 K K3s 实测资源占用条", "Pure-K K3s Live Footprint")}</strong>
                <span class="k-sp-badge" id="wb-perf-readout">12.1 MiB vs Go 349.9 MiB</span>
              </div>
              <div class="k-stack-bar">
                <div class="k-stack-seg k-stack-seg--root" id="wb-bar-core" style="width:14%"><span>Core · 12M</span></div>
                <div class="k-stack-seg k-stack-seg--scope" id="wb-bar-wal" style="width:0%"><span>WAL/TLS</span></div>
                <div class="k-stack-seg k-stack-seg--grow" id="wb-bar-pods" style="width:0%"><span>100 Pods</span></div>
                <div class="k-sp-cursor" id="wb-perf-cursor" style="left:16%"><i>PSS</i></div>
              </div>
              <div class="k-mem-stats">
                <div><span>{_t(zh, "内存占用", "Memory PSS")}</span><strong id="wb-stat-mem">12.09 MiB</strong></div>
                <div><span>{_t(zh, "延迟 / 就绪", "Latency / Ready")}</span><strong id="wb-stat-lat">104.9 ms</strong></div>
                <div><span>{_t(zh, "对比 Go K3s", "vs Go K3s")}</span><strong id="wb-stat-ratio">28.9× 更省</strong></div>
              </div>
            </div>
            <div class="k-mem-track-card">
              <div class="k-mem-head">
                <span>{_t(zh, "对照：上游 Go 版 K3s 内存与 GC 占用", "Contrast: Upstream Go K3s Footprint")}</span>
                <span class="k-heap-badge" id="wb-go-badge">{_t(zh, "350–509 MiB PSS + GC 抖动", "350–509 MiB PSS + GC")}</span>
              </div>
              <div class="k-heap-grid" aria-hidden="true">
                <i class="on"></i><i class="on"></i><i class="on"></i><i class="frag"></i><i class="on"></i><i class="on"></i><i class="on"></i><i class="on"></i><i class="frag"></i><i class="on"></i><i class="on"></i><i class="frag"></i><i class="on"></i><i class="on"></i><i class="on"></i><i class="frag"></i><i class="on"></i><i class="on"></i>
              </div>
              <p class="k-mem-caption" id="wb-perf-narr"></p>
            </div>
          </div>
        </div>
      </div>

      <!-- Pane 2: 3-Node Raft Failover Inspector -->
      <div class="k-studio-pane" data-studio-pane="raft" hidden>
        <div class="k-pane-head">
          <div class="k-step-pills">
            <button type="button" class="k-step-pill" data-raft-act="quorum" aria-pressed="true">{_t(zh, "多数派仲裁写入", "Quorum Write")}</button>
            <button type="button" class="k-step-pill" data-raft-act="kill" aria-pressed="false">{_t(zh, "强杀 Leader (SIGKILL)", "SIGKILL Leader")}</button>
            <button type="button" class="k-step-pill" data-raft-act="minority" aria-pressed="false">{_t(zh, "少数派孤岛 (503)", "Minority Fence (503)")}</button>
            <button type="button" class="k-step-pill" data-raft-act="rejoin" aria-pressed="false">{_t(zh, "旧主重入追平", "Rejoin Catch-Up")}</button>
          </div>
          <span class="k-diag-pill k-diag-pill--ok" id="wb-raft-pill">{_t(zh, "10/10 强杀切主 · 0/250 丢写", "10/10 Failovers · 0/250 Loss")}</span>
        </div>
        <div class="k-cordis-grid">
          <div class="k-cordis-nodes">
            <button type="button" class="k-cordis-node is-selected" data-raft-node="s1">
              <span class="k-node-dot"></span>
              <div><strong>s1 · Raft Leader</strong><small>{_t(zh, "处理仲裁写 · SQLite WAL + Outbox 原子提交", "Handles quorum writes · SQLite WAL atomic commit")}</small></div>
              <span class="k-node-tag">LEADER</span>
            </button>
            <button type="button" class="k-cordis-node" data-raft-node="s2">
              <span class="k-node-dot"></span>
              <div><strong>s2 · Raft Follower (Candidate)</strong><small>{_t(zh, "PreVote 选主接管 · 最坏 4.76 s 切主零丢写", "PreVote takeover · ≤4.76 s failover, 0 write loss")}</small></div>
              <span class="k-node-tag">VOTER</span>
            </button>
            <button type="button" class="k-cordis-node" data-raft-node="s3">
              <span class="k-node-dot is-warn"></span>
              <div><strong>s3 · Isolated Minority (1/3)</strong><small>{_t(zh, "无多数派票数时自动 Fail-Closed 返回 HTTP 503", "Fails closed with HTTP 503 when minority isolated")}</small></div>
              <span class="k-node-tag">503 FENCE</span>
            </button>
            <button type="button" class="k-cordis-node" data-raft-node="dr">
              <span class="k-node-dot"></span>
              <div><strong>DR · Pure-K gzip Snapshot</strong><small>{_t(zh, "外置 KEK 静态加密 · 全站清盘恢复仅 217 ms", "External KEK encrypted · 217 ms full-site restore")}</small></div>
              <span class="k-node-tag">RPO = 0</span>
            </button>
          </div>
          <div class="k-cordis-inspector">
            <div class="k-code-card-bar"><span>src/application/raft_cluster.k + raft_ctx.k</span><span class="k-code-tag">TLA+ K3sRaftHA · 10/10</span></div>
            <div class="k-cordis-detail" id="wb-raft-detail">{_t(zh, "3 节点集群写入需至少 2/3 节点确认后才提交返回 HTTP 201，无需外置 etcd 即可保证强一致。", "Every write commits only after ≥2/3 voter acknowledgements, delivering strong consistency with zero external etcd.")}</div>
            <pre class="k-cordis-log" id="wb-raft-out">{html.escape(raft_default_out)}</pre>
          </div>
        </div>
      </div>

      <!-- Pane 3: 4-Layer DDD & Embedded krun Inspector -->
      <div class="k-studio-pane" data-studio-pane="ddd" hidden>
        <div class="k-pane-head">
          <div class="k-step-pills">
            <span class="k-cordis-lock-pill">{_t(zh, "38 个纯 K 模块 · 四层单向依赖", "38 Pure-K Modules · 4-Layer DDD")}</span>
            <span class="k-cordis-gen-pill">{_t(zh, "make audit + 6 项反例变异守护", "Guarded by make audit + 6 mutants")}</span>
          </div>
          <div class="k-pane-actions"><a class="k-mini-btn k-mini-btn--solid" href="{arch_href}">{_t(zh, "架构详解 →", "Architecture →")}</a></div>
        </div>
        <div class="k-cordis-grid">
          <div class="k-cordis-nodes">
            <button type="button" class="k-cordis-node is-selected" data-ddd-id="interfaces"><span class="k-node-dot"></span><div><strong>Interfaces · API / Protobuf / CLI</strong><small>{_t(zh, "完整 REST、Watch、SSA、VAP(CEL) 与 75 类 Protobuf", "Full REST, Watch, SSA, VAP(CEL) & 75 Protobuf types")}</small></div><span class="k-node-tag">L4</span></button>
            <button type="button" class="k-cordis-node" data-ddd-id="application"><span class="k-node-dot"></span><div><strong>Application · CQRS / Controllers / HA</strong><small>{_t(zh, "API 命令查询服务、全量控制器调谐、Kubelet 与 Raft", "CQRS API services, atomic controllers, Kubelet & Raft")}</small></div><span class="k-node-tag">L3</span></button>
            <button type="button" class="k-cordis-node" data-ddd-id="domain"><span class="k-node-dot"></span><div><strong>Domain · 零 I/O 形式化证明核</strong><small>{_t(zh, "workload_ctx / cluster_ctx / raft_ctx，零系统调用", "workload_ctx / cluster_ctx / raft_ctx — zero I/O")}</small></div><span class="k-node-tag">L1 · 0 I/O</span></button>
            <button type="button" class="k-cordis-node" data-ddd-id="infrastructure"><span class="k-node-dot"></span><div><strong>Infrastructure · WAL / TLS 1.3 / krun</strong><small>{_t(zh, "SQLite WAL、k-crypto-tls、krun CRI 与 DNS/Ingress", "SQLite WAL, k-crypto-tls, krun CRI & DNS/Ingress")}</small></div><span class="k-node-tag">L2</span></button>
          </div>
          <div class="k-cordis-inspector">
            <div class="k-code-card-bar"><span id="ddd-d-title">{_t(zh, "Interfaces · 协议接入与 Day-2 CLI", "Interfaces · Wire API & Day-2 CLI")}</span><span class="k-code-tag" id="ddd-d-tag">75 PROTOBUF · CEL</span></div>
            <div class="k-cordis-detail" id="ddd-d-detail">{_t(zh, "完整实现 Kubernetes JSON/Table/Protobuf 响应、Server-Side Apply、Watch Bookmarks、ValidatingAdmissionPolicy 与一体化运维 CLI。", "Implements K8s JSON/Table/Protobuf wire formats, Server-Side Apply, Watch Bookmarks, VAP(CEL), and unified ops CLI.")}</div>
            <pre class="k-cordis-log" id="ddd-d-log">{html.escape(ddd_default_log)}</pre>
          </div>
        </div>
      </div>

      <!-- Pane 4: Formal Proofs & Security Guardrails -->
      <div class="k-studio-pane" data-studio-pane="fv" hidden>
        <div class="k-pane-head">
          <div class="k-step-pills">
            <button type="button" class="k-step-pill" data-fv-spec="native" aria-pressed="true">{_t(zh, "原生 k verify (51/51)", "Native k verify (51/51)")}</button>
            <button type="button" class="k-step-pill" data-fv-spec="tla" aria-pressed="false">{_t(zh, "Raft & 状态机 TLA+ (36)", "TLA+ Models (36)")}</button>
            <button type="button" class="k-step-pill" data-fv-spec="z3" aria-pressed="false">{_t(zh, "所有权 Z3 + 变异体", "Z3 + 11 Mutants")}</button>
            <button type="button" class="k-step-pill" data-fv-spec="boundary" aria-pressed="false">{_t(zh, "零虚拟化安全边界", "Zero-HV Boundary")}</button>
          </div>
          <span class="k-diag-pill k-diag-pill--ok" id="wb-fv-pill">{_t(zh, "51/51 原生证明 · 0 unknown", "51/51 Native Proofs · 0 unknown")}</span>
        </div>
        <div class="k-studio-split">
          <div class="k-code-card">
            <div class="k-code-card-bar"><span id="wb-fv-file">src/domain/raft_ctx.k</span><span class="k-code-tag">k v0.9.3 · Builtin Prover</span></div>
            <pre class="k-live-pre" id="wb-fv-code">{html.escape(fv_default_code)}</pre>
          </div>
          <div class="k-diag-stage">
            <div class="k-diag-console">
              <div class="k-code-card-bar"><span id="wb-fv-cmd">$ k verify --solver builtin --no-cache src/domain/raft_ctx.k</span><span class="k-code-tag">EXIT 0</span></div>
              <div class="k-diag-body" id="wb-fv-out">{html.escape(fv_default_out)}</div>
            </div>
            <div class="k-root-graph" id="wb-fv-note">{_t(zh, "所有契约直接写在生产源码上并禁用缓存重新验证，结合 36 套 TLA+ 与 81.83% Linux x86_64 GCC 行覆盖率守护上线质量。", "All contracts live directly on production code and are proved with --no-cache, backed by 36 TLA+ specs and 81.83% Linux x86_64 GCC coverage.")}</div>
          </div>
        </div>
      </div>
    </div>
  </section>

  <!-- 5. Benchmarks Bento + Gradient Explorer + 4-Col Gateway Links (1:1 with KAct & Klang) -->
  <section class="k-section k-bounds" id="k-benchmarks" aria-labelledby="k-bench-heading">
    <div class="k-section-head">
      <div>
        <h2 id="k-bench-heading">{_t(zh, "双平台实测效率与企业级验收数据", "Dual-CPU benchmarks & enterprise GA evidence")}</h2>
        <p class="k-section-note">{_t(zh, "全部数据在同一份 Linux x86_64 冻结二进制 07c86d3 上于 Intel Xeon 与 AMD EPYC 隔离实测产出，对照固定版本 Go K3s。", "Every metric below is measured on the exact frozen Linux x86_64 binary 07c86d3 across isolated Intel Xeon & AMD EPYC hosts against pinned Go K3s.")}</p>
      </div>
      <a class="k-more-link" href="{ga_href}">{_t(zh, "查看完整验收总账", "Full GA scorecard")} <span aria-hidden="true">→</span></a>
    </div>

    <div class="k-metric-bento">
      <div class="k-metric-tile"><strong class="k-metric-big">462<span>/462</span></strong><p>{_t(zh, "原生双机单轮零重试通过官方 Kubernetes v1.37.3 CNCF 兼容测试", "Single-run multi-node pass on official Kubernetes v1.37.3 Conformance")}</p></div>
      <div class="k-metric-tile"><strong class="k-metric-big">29.4<span>×</span></strong><p>{_t(zh, "空闲内存仅 12.6 MiB PSS（Go K3s 371 MiB），冷启动 104.9 ms", "12.6 MiB idle PSS (vs Go K3s 371 MiB) and 104.9 ms cold start")}</p></div>
      <div class="k-metric-tile"><strong class="k-metric-big">53.2<span>×</span></strong><p>{_t(zh, "AMD EPYC 32 核高并发读达 52,481 QPS / P99 0.991 ms（零错误）", "52,481 QPS / 0.991 ms P99 on AMD EPYC 32C read tail (0 errors)")}</p></div>
      <div class="k-metric-tile"><strong class="k-metric-big">217<span>ms</span></strong><p>{_t(zh, "10/10 强杀切主 ≤4.76 s 零丢写，全站清盘 gzip 快照恢复 RPO = 0", "10/10 SIGKILL failovers ≤4.76 s with 0 loss & 217 ms full-site DR")}</p></div>
    </div>

    <div class="k-bench-explorer">
      <div class="k-bench-bar-head">
        <div class="k-pill-tabs" data-k-pill-bar="bench">
          <span class="k-pill-indicator" aria-hidden="true"></span>
          <button type="button" class="k-pill-tab" data-bench-metric="efficiency" aria-pressed="true">{_t(zh, "250 QPS 效率", "250 QPS Efficiency")}</button>
          <button type="button" class="k-pill-tab" data-bench-metric="readtail" aria-pressed="false">{_t(zh, "高并发读尾延迟", "Read Tail QPS")}</button>
          <button type="button" class="k-pill-tab" data-bench-metric="tls" aria-pressed="false">{_t(zh, "TLS / 内存 / 冷启", "TLS / RAM / Boot")}</button>
          <button type="button" class="k-pill-tab" data-bench-metric="ha" aria-pressed="false">{_t(zh, "100 Pod 与 HA 灾备", "100-Pod & HA DR")}</button>
        </div>
        <span class="k-bench-legend"><i></i>{_t(zh, "Intel Xeon & AMD EPYC 实测 · 冻结二进制 07c86d3", "Intel Xeon & AMD EPYC · Frozen binary 07c86d3")}</span>
      </div>
      <div class="k-bench-rows" id="k-bench-rows"></div>
    </div>

    <div class="k-gateway-grid">{gateways_html}</div>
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
          <span>K3s</span>
        </a>
        <p>{_t(zh, "100% 纯 K 单二进制 Kubernetes 发行版（K3s + krun + knix + k-crypto-tls），单轮 462/462 CNCF 兼容、51 原生证明 + 36 TLA+ 守护，Linux x86_64 企业 GA 就绪。", "100% Pure-K single-binary Kubernetes distribution (K3s + krun + knix + k-crypto-tls) with single-run 462/462 CNCF Conformance, 51 native proofs & 36 TLA+ specs.")}</p>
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
      <span>© K3s v1.37.10 · Kense Labs · MIT License</span>
      <a href="{docs_home}">{_t(zh, "K3s 官方文档", "K3s Documentation")}</a>
    </div>
  </div>
</footer>"""
