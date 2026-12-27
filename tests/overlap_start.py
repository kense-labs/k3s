"""Overlap the periodic kubelet pass with a slow postStart on a real guest."""
from contextlib import closing
from pathlib import Path
import subprocess
import tempfile

from managed_runtime import (Api, ENV, RUN, command, count, prepare_image,
                             process, serving, until, wait_for)


def run(root):
    tag = prepare_image(root)
    state = root/"krun"
    sock = str(state/"cri.sock")
    subprocess.run([RUN,"cri","load",root/"demo.tar","--tag",tag,"--state-dir",state],
                   env=ENV,check=True,timeout=10)
    args = command(root)
    port = int(args[args.index("--https-listen-port")+1])
    pods = "/api/v1/namespaces/default/pods"
    guest = {"name":"main","image":tag,"command":["/bin/hello","serve"],
             "securityContext":{"runAsUser":405,"runAsGroup":100},
             "lifecycle":{"postStart":{"exec":{"command":["/bin/hello","exec"]}}}}
    with process(args) as proc:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",proc)
        api = Api(port,root/"tls")
        with closing(api.conn):
            api.create(pods,"overlap",spec={"restartPolicy":"Never","containers":[guest]})
            path = pods+"/overlap"
            # The demo exec exits 7. Its retries keep the background pass
            # inside postStart while the independent HTTPS request runs.
            until(lambda: count(sock) == 2, "sandbox creation", proc)
            assert api.call(path)["status"]["phase"] == "Pending"
            result = api.call("/k3s/reconcile","POST")
            assert result["kubelet_skipped"], result
            api.conn.request("GET", "/metrics")
            metrics = api.conn.getresponse()
            body = metrics.read()
            assert metrics.status == 200 and b"k3s_kubelet_reconcile_skipped_total 1" in body, body
            assert api.call(path)["status"]["phase"] == "Pending", "premature recovery"
            until(lambda: api.call(path)["status"]["phase"] == "Running", "status commit", proc)
            assert api.call(path)["status"]["phase"] == "Running"
            assert count(sock) == 2, "published sandbox removed by racing reconciler"
            api.call(path,"DELETE")
            wait_for(api,path,None)
            assert count(sock) == 0


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        run(Path(tmp))
    print("  [OK] overlapping reconciliation preserved the published sandbox")
