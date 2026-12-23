"""Exercise ResourceQuota admission and live usage through a real mTLS API."""
from contextlib import closing
from pathlib import Path
import tempfile

from admission_storage import corrupt
from managed_runtime import Api, command, process, serving, until

BASE = "/api/v1/namespaces/default/"
QUOTAS = BASE + "resourcequotas"
PODS = BASE + "pods"
DEVICE = "example.org/device"
MIB = 1024 * 1024


def exercise(api, root):
    hard = {"pods": "4", "requests.cpu": "1", "limits.cpu": "2",
            "requests.memory": "64Mi", "limits.memory": "128Mi",
            "requests.ephemeral-storage": "16Mi", "limits.ephemeral-storage": "32Mi",
            "requests." + DEVICE: "2", "resourcequotas": "3"}
    api.create(QUOTAS, "compute", apiVersion="v1", kind="ResourceQuota", spec={"hard": hard})

    def check(n):
        quota = api.call(QUOTAS + "/compute")
        expected = {"pods": str(n), "requests.cpu": ["0", "500m", "1"][n],
                    "limits.cpu": str(n), "requests.memory": str(32 * n * MIB),
                    "limits.memory": str(64 * n * MIB),
                    "requests.ephemeral-storage": str(8 * n * MIB),
                    "limits.ephemeral-storage": str(16 * n * MIB),
                    "requests." + DEVICE: str(n), "resourcequotas": "1"}
        assert quota["status"]["hard"] == hard, quota["status"]
        assert quota["status"]["used"] == expected, quota["status"]

    def pod(name, status, **overrides):
        requests = {"cpu": "500m", "memory": "32Mi", "ephemeral-storage": "8Mi", DEVICE: "1"}
        requests.update(overrides)
        limits = {"cpu": "1", "memory": "64Mi", "ephemeral-storage": "16Mi", DEVICE: requests[DEVICE]}
        container = dict(name="app", image="example.org/app:v1",
                         resources=dict(requests=requests, limits=limits))
        obj = dict(apiVersion="v1", kind="Pod", metadata=dict(name=name), spec=dict(containers=[container]))
        response = api.call(PODS, "POST", obj, (status,))
        if status == 403:
            assert "quota" in response["message"].lower(), response
        if status >= 400:
            api.call(PODS + "/" + name, status=(404,))

    check(0)
    initial = api.call(QUOTAS + "/compute")
    for invalid in ([], True, {"pods": []}, {"pods": -1}, {"pods": ""}):
        body = dict(apiVersion="v1", kind="ResourceQuota", metadata=dict(name="malformed"),
                    spec=dict(hard=invalid))
        api.call(QUOTAS, "POST", body, (422,))
        api.call(QUOTAS + "/malformed", status=(404,))
        body["metadata"] = initial["metadata"]
        for method in ("PATCH", "PUT"):
            api.call(QUOTAS + "/compute", method, body, (422,))
            assert api.call(QUOTAS + "/compute") == initial
    for invalid in ("{", "{}", '{"spec":{"hard":[]}}'):
        with corrupt(root, "resourcequotas", invalid, "v1"):
            pod("corrupt", 500)
        check(0)
    pod("first", 201)
    check(1)
    for index, extra in enumerate(({"cpu": "501m"}, {"memory": "33Mi"},
                                   {"ephemeral-storage": "9Mi"}, {DEVICE: "2"})):
        pod("excess-" + str(index), 403, **extra)
        check(1)
    pod("second", 201)
    check(2)
    pod("third", 403)
    check(2)
    api.create(QUOTAS, "numeric", apiVersion="v1", kind="ResourceQuota",
               spec={"hard": {"configmaps": 0}})
    api.call(BASE + "configmaps", "POST", dict(metadata=dict(name="over-zero")), (403,))
    api.call(BASE + "configmaps/over-zero", status=(404,))
    api.call(QUOTAS + "/numeric", "DELETE")
    api.create(BASE + "configmaps", "allowed", data={"a": "b"})
    print("PASS ResourceQuota malformed POST/PATCH/PUT preserve state and numeric zero denies creation")
    print("PASS ResourceQuota exact capacity, independent resource overflows and unchanged usage")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        args = command(root, "--disable-agent")
        port = int(args[args.index("--https-listen-port") + 1])
        with process(args) as server:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root, port), "API", server)
            api = Api(port, root/"tls")
            with closing(api.conn):
                exercise(api, root)
