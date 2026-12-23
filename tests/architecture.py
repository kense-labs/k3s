"""Check K source dependency direction and direct domain I/O, separately from package resolution."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1] / "src"
LAYERS = ("domain", "infrastructure", "application", "interfaces")
NON_CODE = re.compile(r'''//[^\n]*|/\*.*?\*/|""".*?"""|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*' ''',
                      re.DOTALL | re.VERBOSE)
IO = re.compile(r"\b(?:extern|thread_fn|async|await)\b|\b(?:os|net|io|channel|sync|kboot_orm|kboot_http)::"
                r"|\b(?:read_file|write_file|append_file|write_file_atomic|file_exists|stat_\w+|"
                r"random_bytes|random_seed|clock_ns|time_ns|now_ms|now_sec|sleep_ms|spawn|"
                r"print|write_stderr|env|mkdir|remove_file|read_dir|connect|listen)\s*\(")


def check(files):
    modules = {}
    for path, raw in files.items():
        layer = path.parts[0]
        source = NON_CODE.sub(" ",raw)
        if layer not in LAYERS or len(path.parts) != 2:
            raise ValueError(f"invalid layer path {path}")
        names = re.findall(r"^\s*namespace\s+(\w+)\s*;",source,re.M)
        if names != [path.stem] or path.stem in modules:
            raise ValueError(f"missing, ambiguous or mismatched namespace in {path}")
        modules[path.stem] = (layer,source)
    if {layer for layer,_ in modules.values()} != set(LAYERS):
        raise ValueError("missing source layer")
    for name,(layer,source) in modules.items():
        refs = set(re.findall(r"\b(\w+)\s*::",source))
        for dep in re.findall(r"\bimport\s+([^;]+);",source):
            dep = dep.strip()
            if dep.startswith("src."):
                parts = dep.split(".")
                if len(parts)!=3 or parts[2] not in modules or modules[parts[2]][0]!=parts[1]:
                    raise ValueError(f"{name} unresolved source dependency {dep}")
                refs.add(parts[2])
            elif layer == "domain" and dep not in {"std","json","kboot_ddd"}:
                raise ValueError(f"{name} invalid domain dependency {dep}")
        for dep in refs.intersection(modules):
            if LAYERS.index(modules[dep][0]) > LAYERS.index(layer):
                raise ValueError(f"reverse dependency {name} -> {dep}")
        if layer=="domain":
            hit = IO.search(source)
            if hit:
                raise ValueError(f"{name} direct domain I/O {hit[0]}")


def main():
    files = {p.relative_to(ROOT):p.read_text() for p in ROOT.rglob("*.k")}
    check(files)
    print(f"PASS source dependency direction and direct domain I/O in {len(files)} modules")
    for path,change in (("infrastructure/net_services.k","enterprise_service::probe();"),
                        ("infrastructure/schema.k","import src.application.agent_service;"),
                        ("application/kubelet_service.k","import src.interfaces.cli;"),
                        ("domain/cluster_ctx.k","import os;"),
                        ("domain/workload_ctx.k",'read_file("file",out);'),
                        ("domain/config_ctx.k","kboot_orm::db_exec(db,sql);")):
        key = Path(path)
        try:
            check({**files,key:files[key]+"\n"+change})
        except ValueError:
            continue
        raise ValueError(f"uncaught architecture mutation in {path}")
    print("PASS six invalid dependency and I/O mutations rejected")


if __name__ == "__main__":
    main()
