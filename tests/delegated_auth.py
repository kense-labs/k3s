"""Exercise extension server RBAC with actual bearer identities over TLS."""
from contextlib import closing
import http.client
import json
from pathlib import Path
import ssl
import tempfile

from managed_runtime import command, process, serving, until


def delegated_auth(conn, headers):
    base = "/apis/rbac.authorization.k8s.io/v1/"
    account = "/api/v1/namespaces/default/serviceaccounts"
    maps = "/api/v1/namespaces/kube-system/configmaps"

    def request(path, status, body=None, auth=headers):
        conn.request("GET" if body is None else "POST", path,
                     None if body is None else json.dumps(body), auth)
        response = conn.getresponse()
        data = json.loads(response.read())
        assert response.status == status, (path, response.status, status)
        return data

    role = request(base+"clusterroles/system:auth-delegator", 200)
    assert role["rules"] == [
        {"apiGroups":["authentication.k8s.io"], "resources":["tokenreviews"], "verbs":["create"]},
        {"apiGroups":["authorization.k8s.io"], "resources":["subjectaccessreviews"], "verbs":["create"]},
    ]
    request(account, 201, {"metadata":{"name":"extension"}})
    token = request(account+"/extension/token", 201, {"spec":{"expirationSeconds":600}})
    delegated = {"Authorization":"Bearer "+token["status"]["token"]}
    target = maps+"/extension-apiserver-authentication"
    request(target, 403, auth=delegated)
    request(maps, 201, {"metadata":{"name":"unrelated"}, "data":{"key":"value"}})
    request(base+"namespaces/kube-system/rolebindings", 201, {
        "metadata":{"name":"extension-reader"},
        "subjects":[{"kind":"ServiceAccount","name":"extension","namespace":"default"}],
        "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role",
                   "name":"extension-apiserver-authentication-reader"}})
    assert "requestheader-client-ca-file" in request(target, 200, auth=delegated)["data"]
    request(maps+"/unrelated", 403, auth=delegated)
    request(maps, 403, auth=delegated)
    print("  [OK] delegated authentication requires binding and only reads the named ConfigMap")


def check(root):
    args = command(root, "--container-runtime-endpoint", root/"absent.sock")
    port = int(args[args.index("--https-listen-port")+1])
    with process(args) as server:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root, port), "API", server)
        context = ssl.create_default_context(cafile=root/"tls/server-ca.crt")
        with closing(http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=10)) as conn:
            token = (root/"server/token").read_text().strip()
            delegated_auth(conn, {"Authorization":"Bearer "+token, "Content-Type":"application/json"})


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="k3-delegation-") as tmp:
        check(Path(tmp))
