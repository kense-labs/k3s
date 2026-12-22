"""Build selected upstream Ginkgo bodies without changing their assertions.

Only the fixture is supplied by K. This is a diagnostic, never a full suite pass.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

REV = "77c474604bef328a4fd421fd5161c9ab3acedf32"
# Inclusive line numbers in the pinned tree. Use the original Go helpers, too.
GROUPS = {
    "basics": ("basics", [(45, 53)]),
    "skew": ("skew", [(78, 85)]),
    "validate": ("validatecluster", [(167, 177), (179, 197)]),
    "before": ("upgrade", [(86, 93), (168, 178), (180, 193)]),
    "after": ("upgrade", [(243, 247), (313, 320), (321, 326)]),
}

HEADER = """
package main
import (
    "testing"
    "os"
    "github.com/k3s-io/k3s/tests"
    "github.com/k3s-io/k3s/tests/docker"
    "github.com/k3s-io/k3s/tests/e2e"
    . "github.com/onsi/ginkgo/v2"
    . "github.com/onsi/gomega"
)
var config, tc *docker.TestConfig
func TestKrun(t *testing.T) {
    RegisterFailHandler(Fail)
    config = &docker.TestConfig{TB:t, KubeconfigFile:os.Getenv("KUBECONFIG")}
    tc = config
    nodes, err := tests.ParseNodes(config.KubeconfigFile)
    if err != nil || len(nodes) != 2 { t.Fatalf("expected two nodes: %v, %v", nodes, err) }
    RunSpecs(t,"K fixture with upstream Go assertions")
}
"""


def build(root, out, arch):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, text=True).strip()
    if git("rev-parse", "HEAD") != REV or git("status", "--porcelain"):
        raise SystemExit(f"Need clean Go K3s checkout at {REV}")
    resources = set()
    code = HEADER
    for group, (suite, spans) in GROUPS.items():
        family = "e2e" if group == "validate" else "docker"
        src = root/"tests"/family
        directory = "amd64_resource_files" if family == "e2e" else "resources"
        lines = (src/suite/f"{suite}_test.go").read_text().splitlines(keepends=True)
        code += f'var _ = Describe("{group}", Ordered, func() {{\n'
        if family == "e2e":
            code += 'tc := &e2e.TestConfig{KubeconfigFile:os.Getenv("KUBECONFIG")}\n'
        for start, end in spans:
            body = "".join(lines[start-1:end])
            for name in re.findall(r'\.DeployWorkload\("([^"]+)"\)', body):
                resources.add((src/directory/name, out/directory/name))
            code += body
        code += "})\n"
    with tempfile.TemporaryDirectory() as temp:
        source = Path(temp)/"assertions_test.go"
        source.write_text(code)
        (out/"runner").mkdir(parents=True)
        # Both upstream helpers silently succeed when the filename is absent.
        for origin, dest in sorted(resources):
            dest.parent.mkdir(exist_ok=True)
            shutil.copyfile(origin, dest)
        subprocess.run(["go", "test", "-mod=readonly", "-c", "-trimpath", "-ldflags=-s -w",
                        "-o", out/"runner/assertions", source], cwd=root, check=True,
                       env=dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOWORK="off"))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("upstream", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("arch", choices=["arm64", "amd64"])
    args = cli.parse_args()
    build(args.upstream.resolve(), args.output.resolve(), args.arch)
