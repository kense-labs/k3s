"""Generate and verify CycloneDX 1.5 SBOM and build provenance from k.lock and runtime pins."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_klock(path: Path):
    project = None
    deps = []
    lock_checksum = ""
    for line in path.read_text().splitlines():
        cols = line.split("\t")
        if cols[0] == "project" and len(cols) >= 5:
            project = {"name": cols[1], "version": cols[3], "tree_sha256": cols[4]}
        elif cols[0] == "git" and len(cols) >= 6:
            deps.append({
                "name": cols[1], "repo": cols[2], "version": cols[3],
                "commit": cols[4], "tree_sha256": cols[5],
            })
        elif cols[0] == "checksum" and len(cols) >= 2:
            lock_checksum = cols[1]
    if not project or not deps:
        raise ValueError(f"invalid or empty k.lock: {path}")
    return project, deps, lock_checksum


def parse_runtime_revisions(path: Path):
    revs = {}
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) == 2:
            revs[parts[0]] = parts[1]
    return revs


def git_head(root: Path, fallback: str = "") -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        return fallback or "unknown"


def generate(root: Path, binary: Path, platform: str, compiler: str, out_dir: Path, src_commit: str = ""):
    project, deps, lock_checksum = parse_klock(root / "k.lock")
    runtime_revs = parse_runtime_revisions(root / ".github/runtime/revisions")
    bin_sha = sha256_file(binary)
    bin_size = binary.stat().st_size
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    head = git_head(root, fallback=src_commit)
    components = []
    for d in deps:
        components.append({
            "type": "library",
            "name": d["name"],
            "version": f"{d['version']}+{d['commit'][:12]}",
            "purl": f"pkg:github/{d['repo'].replace('https://github.com/', '')}@{d['commit']}",
            "hashes": [{"alg": "SHA-256", "content": d["tree_sha256"]}],
            "externalReferences": [{"type": "vcs", "url": d["repo"]}],
        })
    for rname, rsha in sorted(runtime_revs.items()):
        if not any(c["purl"].endswith(f"@{rsha}") for c in components):
            components.append({
                "type": "application",
                "name": f"embedded-{rname}",
                "version": rsha[:12],
                "purl": f"pkg:github/kense-labs/{rname}@{rsha}",
                "externalReferences": [{"type": "vcs", "url": f"https://github.com/kense-labs/{rname}"}],
            })
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "component": {
                "type": "application",
                "name": project["name"],
                "version": project["version"],
                "purl": f"pkg:github/kense-labs/k3s@{src_commit or head}",
                "hashes": [{"alg": "SHA-256", "content": bin_sha}],
                "properties": [
                    {"name": "k3s:platform", "value": platform},
                    {"name": "k3s:compiler", "value": compiler},
                    {"name": "k3s:binary_bytes", "value": str(bin_size)},
                    {"name": "k3s:klock_checksum", "value": lock_checksum},
                ],
            },
        },
        "components": components,
    }
    provenance = {
        "schemaVersion": "k3s.provenance/v1",
        "generatedAt": now,
        "package": project["name"],
        "version": project["version"],
        "platform": platform,
        "compiler": compiler,
        "gitCommit": head,
        "sourceCommit": src_commit or head,
        "klockChecksum": lock_checksum,
        "runtimeRevisions": runtime_revs,
        "subject": {
            "name": binary.name,
            "bytes": bin_size,
            "sha256": bin_sha,
        },
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    sbom_path = out_dir / "sbom.cdx.json"
    prov_path = out_dir / "provenance.json"
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n")
    prov_path.write_text(json.dumps(provenance, indent=2) + "\n")
    return sbom_path, prov_path


def verify(binary: Path, sbom_path: Path, prov_path: Path):
    actual_sha = sha256_file(binary)
    actual_size = binary.stat().st_size
    sbom = json.loads(sbom_path.read_text())
    prov = json.loads(prov_path.read_text())
    sbom_sha = sbom["metadata"]["component"]["hashes"][0]["content"]
    prov_sha = prov["subject"]["sha256"]
    prov_size = prov["subject"]["bytes"]
    if actual_sha != sbom_sha or actual_sha != prov_sha or actual_size != prov_size:
        raise SystemExit(
            f"FAIL provenance/SBOM mismatch: actual={actual_sha} ({actual_size}B) "
            f"sbom={sbom_sha} prov={prov_sha} ({prov_size}B)"
        )
    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
        raise SystemExit("FAIL invalid CycloneDX SBOM structure")
    print(f"PASS SBOM & provenance verified: {binary.name} sha256={actual_sha} ({len(sbom['components'])} components)")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", required=True, type=Path)
    p.add_argument("--platform", default="linux-x64")
    p.add_argument("--compiler", default="klang-v0.9.2")
    p.add_argument("--src-commit", default="")
    p.add_argument("--out-dir", type=Path)
    p.add_argument("--verify", action="store_true")
    p.add_argument("--sbom", type=Path)
    p.add_argument("--provenance", type=Path)
    args = p.parse_args()
    if args.verify:
        sbom = args.sbom or (args.out_dir / "sbom.cdx.json")
        prov = args.provenance or (args.out_dir / "provenance.json")
        verify(args.binary, sbom, prov)
    else:
        if not args.out_dir:
            p.error("--out-dir required when generating")
        sbom, prov = generate(ROOT, args.binary, args.platform, args.compiler, args.out_dir, args.src_commit)
        print(f"Generated {sbom} and {prov}")


if __name__ == "__main__":
    main()
