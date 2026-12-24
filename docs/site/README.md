# K3s Documentation Site Generator

This directory builds the static bilingual (EN / 简体中文) KUI documentation site for **Pure-K K3s**, sharing the exact visual design system, light/dark frozen-viewport theme wipe, 6-preset + custom accent picker, Cmd+K search, Code Hike scroll-morphing spotlight, and scroll-progress Back-to-Top FAB (`#k-btt-fab`) with `klang`, `KBoot`, and `kfik`.

## Local Build & Link Check

```bash
python3 docs/site/build.py --out build/site --check
```

## Local Preview

```bash
python3 -m http.server 8080 --directory build/site
```

Open `http://127.0.0.1:8080/index.html` (English) or `http://127.0.0.1:8080/README.zh-CN.html` (简体中文).
