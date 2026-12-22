"""Exercise unmodified Go assertions on two K nodes through an isolated krun."""
from contextlib import closing
import sqlite3
import hashlib
import json
import os
import platform
from pathlib import Path
import subprocess
import sys
import tempfile

from cri_inventory import count
from managed_runtime import Api, BIN, ENV, command, process, serving, until


POD = "/api/v1/namespaces/kube-system/pods/volume-test"


def run(root, binary, agent, group, runner, reports, original_uid):
    common = ["--container-runtime-endpoint", os.environ["K3S_TEST_CRI"]]
    args = command(root, *common, "--node", "control", "--dns-port", os.environ["K3S_TEST_DNS_PORT"])
    args[0] = binary
    port = int(args[args.index("--https-listen-port")+1])
    kube = root/"kubeconfig.yaml"
    with process(args) as server:
        until(lambda: kube.exists() and serving(root, port), "API", server)
        token = subprocess.check_output([binary, "token", "create", "--node", "worker",
                                         "--data-dir", root, "--ttl=10m"], text=True).strip()
        # Ready can persist across rollback. Require a renewed lease from
        # the new process with its CRI connection established.
        def lease():
            with closing(sqlite3.connect(f"file:{root}/state.db?mode=ro", uri=True)) as db:
                row = db.execute("SELECT lease_expires_at_ms FROM k3s_nodes WHERE name='worker' "
                                 "AND ready=1 AND runtime_version LIKE 'krun://%' "
                                 "AND runtime_version != 'krun://agent-offline'").fetchone()
                return row[0] if row else 0

        previous_lease = lease()
        with process([agent, "agent", *common, "--data-dir", root/"agent-store", "--server", f"https://127.0.0.1:{port}",
                      "--token", token, "--ca-cert", root/"tls/server-ca.crt", "--node", "worker",
                      "--tick-ms", "250"]) as worker:
            api = Api(port, root/"tls")
            def ready():
                nodes = api.call("/api/v1/nodes")["items"]
                return {n["metadata"]["name"] for n in nodes if any(
                    c["type"] == "Ready" and c["status"] == "True"
                    for c in n["status"]["conditions"])} == {"control", "worker"}
            until(lambda: lease() > previous_lease and ready(), "both nodes Ready with fresh worker lease", worker)
            if group == "rollback":
                # Old K did not expose the declared container name. Confirm it
                # can still open the new store and serve the same Pod.
                uid = api.call(POD)["metadata"]["uid"]
                api.conn.close()
                if uid != original_uid:
                    raise RuntimeError("Pod replaced during rollback")
                return uid
            api.conn.close()
            report = reports/f"{group}.json"
            subprocess.run(["./assertions", "-test.v", "-ginkgo.focus=assertions "+group+" ",
                            "-ginkgo.json-report="+str(report)], cwd=runner,
                           env=dict(ENV, KUBECONFIG=str(kube)), check=True, timeout=1200)
            suite, = json.loads(report.read_text())
            selected = [s for s in suite["SpecReports"] if s["LeafNodeType"] == "It"
                        and s["ContainerHierarchyTexts"] == [group]]
            expected = {"validate": 2, "skew": 1, "basics": 2, "before": 3, "after": 3}[group]
            if (suite["SuiteConfig"]["DryRun"] or not suite["SuiteSucceeded"] or len(selected) != expected
                    or any(s["State"] != "passed" or s["NumAttempts"] != 1 or s["RunTime"] <= 0
                           for s in selected)):
                raise RuntimeError(f"incomplete {group} assertions")
            api = Api(port, root/"tls")
            try:
                path = "/apis/apps/v1/namespaces/default/daemonsets/test-daemonset" if group == "validate" else POD
                uid = api.call(path)["metadata"]["uid"]
            finally:
                api.conn.close()
            if not uid or (original_uid and uid != original_uid):
                raise RuntimeError("Pod identity changed on re-upgrade")
            if group != "before":
                def delete(kind, name, ns):
                    subprocess.run([os.getenv("KUBECTL", "kubectl"), "--kubeconfig", kube, "-n", ns,
                                    "delete", kind, name, "--timeout=20s"], check=True, timeout=30)
                if group in ("validate", "after"):
                    delete("ds", "test-daemonset", "default")
                    delete("pod", "dnsutils", "default")
                if group != "validate":
                    delete("pod", "volume-test", "kube-system")
                    delete("pvc", "local-path-pvc", "kube-system")
                sock = os.environ["K3S_TEST_CRI"].removeprefix("unix://")
                until(lambda: count(sock) == 0, "empty krun inventory", worker)
            print("PASS", group, [s["LeafNodeText"] for s in selected], flush=True)
            return uid


def main(bundle, previous, reports):
    if platform.system() != "Linux" or not os.environ.get("K3S_TEST_CRI"):
        raise SystemExit("use run_cri_e2e.py on Linux")
    reports.mkdir(parents=True, exist_ok=False)
    hashes = [hashlib.sha256(p.read_bytes()).hexdigest() for p in (previous, BIN)]
    if hashes[0] == hashes[1]:
        raise SystemExit("expected distinct K releases")
    print("previous, candidate", *hashes, flush=True)
    for steps in ([(BIN, "basics")], [(BIN, "skew")], [(BIN, "validate")],
                   [(BIN, "before"), (previous, "rollback"), (BIN, "after")]):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="go-k-") as tmp:
            uid = None
            for binary, group in steps:
                agent = previous if group == "skew" else binary
                uid = run(Path(tmp), binary, agent, group, bundle/"runner", reports, uid)


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
