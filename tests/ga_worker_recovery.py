#!/usr/bin/env python3
"""Exercise the live worker relay and Service before and after a worker restart."""
import argparse
import time

from ga_multinode_dataplane import api_json, api_request, http_proxy, reconcile, resource_path

NAME = "ga-worker-recovery"
SERVICE = resource_path("services", NAME)
POD = resource_path("pods", NAME)


def create():
    labels = {"app": NAME}
    api_request(SERVICE.rsplit("/", 1)[0], "POST", {
        "metadata": {"name": NAME},
        "spec": {"selector": labels, "ports": [{"port": 80, "targetPort": 8080}]},
    }, expected=(201,))
    try:
        api_request(POD.rsplit("/", 1)[0], "POST", {
            "metadata": {"name": NAME, "labels": labels},
            "spec": {"nodeName": "k3s-worker-1", "restartPolicy": "Always", "containers": [{
                "name": "web", "image": "krun-demo:test", "command": ["/bin/hello"],
                "args": ["web", NAME], "ports": [{"containerPort": 8080}],
                "securityContext": {"runAsUser": 405, "runAsGroup": 100},
            }]},
        }, expected=(201,))
    except Exception:
        api_request(SERVICE, "DELETE", expected=(200, 202))
        raise


def check(port):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        reconcile()
        node = api_json("/api/v1/nodes/k3s-worker-1")["status"]
        pod = api_json(POD)
        ready = any(c["type"] == "Ready" and c["status"] == "True" for c in node["conditions"])
        actual_port = node["daemonEndpoints"]["kubeletEndpoint"]["Port"]
        if ready and actual_port == port and pod["status"]["phase"] == "Running":
            code, body = http_proxy(SERVICE + "/proxy/")
            if code == 200 and body.strip() == NAME.encode():
                print("PASS worker service", port, pod["metadata"]["uid"], pod["status"]["podIP"])
                return
        time.sleep(1)
    raise AssertionError((ready, actual_port, pod["status"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "verify", "cleanup"])
    parser.add_argument("--port", type=int, default=41939)
    args = parser.parse_args()
    if args.action == "cleanup":
        for path in (POD, SERVICE):
            api_request(path, "DELETE", expected=(200, 202, 404))
    else:
        if args.action == "prepare":
            create()
        check(args.port)
