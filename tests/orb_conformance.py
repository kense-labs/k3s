"""Collect a single v1.37.3 run on a dedicated two-node Linux test cluster."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess

from check_conformance import INDEX, check, digest, inventory

# /usr/local/bin/e2e.test extracted from the pinned multi-arch image's ARM64 manifest.
ARM64_TEST = "3f2c9af7601fd7f606f4b46838305dc5e1ba68eda3098652ef357f7bd0410303"
# linux/amd64 manifest b5d3d87a447b076c1815eed3da1cd3dde4e83bd34b4e12374731ca003843d219
# layer 5f964a83f0761cfef5e0c1b20d198297ec725f5c28b4eec4b271291bc7f604f5
AMD64_TEST = "8cc673218a2768e651d477de460ecb10cf3eed5ac645d64de610f47076075671"


def collect(root, runner, commit, run, ecs=False):
    os.umask(0o077)
    arch, target, expected = ("x86_64", "amd64", AMD64_TEST) if ecs else ("aarch64", "arm64", ARM64_TEST)
    if platform.machine() != arch or digest(runner) != expected:
        raise SystemExit(f"expected pinned {arch} e2e.test")
    if not re.fullmatch("[0-9a-f]{40}",commit) or not re.fullmatch("[a-z0-9-]+",run):
        raise SystemExit("invalid revision or run identifier")
    unit = f"k3s-{run}.service"
    if root != Path("/tmp")/run:
        raise SystemExit("expected a dedicated /tmp run directory")
    scope = ["--system"] if ecs else ["--user"]
    pid = subprocess.check_output(["systemctl",*scope,"show",unit,"-p","MainPID","--value"],text=True).strip()
    binary = root/"k3s"
    if not (Path("/proc")/pid/"exe").samefile(binary):
        raise SystemExit("candidate is not the running service")
    kube = root/"data/kubeconfig.yaml"
    kubectl = [shutil.which("kubectl"),"--kubeconfig",str(kube)]
    address = subprocess.check_output([*kubectl,"config","view","--minify","-o",
                                       "jsonpath={.clusters[0].cluster.server}"],text=True)
    if address != "https://127.0.0.1:6443":
        raise SystemExit("expected local test API")
    nodes = json.loads(subprocess.check_output([*kubectl,"get","nodes","-o","json"]))["items"]
    if len(nodes)!=2 or {n["metadata"]["name"] for n in nodes} != {"server-0","agent-0"}:
        raise SystemExit("wrong test topology")
    for node in nodes:
        if not any(c["type"]=="Ready" and c["status"]=="True" for c in node["status"]["conditions"]):
            raise SystemExit("node unavailable")
    cluster_flags = ["--provider=local","--node-os-arch="+target,"--num-nodes=2"]
    listing = subprocess.check_output([runner,*cluster_flags,"--list-tests"],text=True)
    if len(re.findall(r"^\s*\S+\.go:\d+: ",listing,re.M)) != 3206:
        raise SystemExit("unexpected upstream suite size")
    names = [re.sub(r"^.*?:\d+: ","",s) for s in listing.splitlines() if "[Conformance]" in s]
    if len(names)!=462 or set(names)!=inventory():
        raise SystemExit("unexpected conformance inventory")
    # Keep the original reports on the mounted evidence volume across guest reboots.
    folder = runner.parent/run/arch
    folder.mkdir(parents=True,exist_ok=False)
    shutil.copy2(binary,folder/"k3s")
    (folder/"inventory.txt").write_text(listing)
    (folder/"nodes.json").write_text(json.dumps(nodes,indent=2))
    report, log = folder/"junit_01.xml", folder/"e2e.log"
    args = [runner,"--kubeconfig="+str(kube),"--kubectl-path="+kubectl[0],
            *cluster_flags,r"--ginkgo.focus=\[Conformance\]","--ginkgo.timeout=24h",
            "--ginkgo.junit-report="+str(report),"--ginkgo.json-report="+str(folder/"ginkgo.json")]
    with log.open("xb") as stream:
        result = subprocess.run(args,stdout=stream,stderr=subprocess.STDOUT,cwd=folder)
    meta = dict(commit=commit,arch=arch,run=run,image=INDEX,sha256=digest(folder/"k3s"),
                junit_sha256=digest(report) if report.exists() else "",log_sha256=digest(log))
    (folder/"campaign.json").write_text(json.dumps(meta,indent=2))
    result.check_returncode()
    check(folder,binary,commit,arch,run)
    print("PASS single-run v1.37.3 Conformance evidence 462/462")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner",type=Path,required=True)
    parser.add_argument("--commit",required=True)
    parser.add_argument("--run",required=True)
    parser.add_argument("--ecs-amd64",action="store_true",help="use the pinned amd64 runner and system service")
    opts = parser.parse_args()
    collect(Path("/tmp")/opts.run,opts.runner.resolve(),opts.commit,opts.run,opts.ecs_amd64)
