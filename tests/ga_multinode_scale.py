#!/usr/bin/env python3
"""Live four-node scale gate. Use the same environment as ga_multinode_dataplane."""
import http.client
import json
import time
import uuid
from contextlib import ExitStack

from ga_multinode_dataplane import api_json, api_request, reconcile, resource_path

CONTROL_PLANES = {"k3s-cp-1", "k3s-cp-2", "k3s-cp-3"}
NODES = sorted(CONTROL_PLANES) + ["k3s-worker-1"]


def check_cluster():
    nodes = api_json("/api/v1/nodes")["items"]
    ready = {n["metadata"]["name"] for n in nodes if any(
        c["type"] == "Ready" and c["status"] == "True"
        for c in n["status"]["conditions"])}
    members = [m["name"] for m in api_json("/db/info")["members"]]
    if ready != set(NODES) or len(nodes) != 4 or sorted(members) != sorted(CONTROL_PLANES):
        raise AssertionError((ready, members))


def wait_for_placement(service, placement):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        reconcile()
        pods = api_json(resource_path("pods", "").rstrip("/"))["items"]
        actual = {p["metadata"]["name"]: p for p in pods if p["metadata"]["name"] in placement}
        endpoints = api_json(resource_path("endpoints", service))
        observed = sorted((a["targetRef"]["name"], a["targetRef"]["uid"], a["ip"])
                          for subset in endpoints.get("subsets", []) for a in subset.get("addresses", []))
        running = {name: p["spec"]["nodeName"] for name, p in actual.items()
                   if p.get("status", {}).get("phase") == "Running"}
        if running == placement:
            expected = sorted((name, p["metadata"]["uid"], p["status"]["podIP"])
                              for name, p in actual.items())
            if expected == observed and len({ip for _, _, ip in expected if ip}) == len(placement):
                return
        time.sleep(0.5)
    raise AssertionError((running, observed))


def delete_resource(path):
    start = time.monotonic()
    try:
        api_request(path, "DELETE", expected=(200, 202))
    finally:
        print(f"DELETE {path} elapsed_s={time.monotonic() - start:.3f}", flush=True)


def cleanup_uncertain_create(path, service):
    # The POST may have committed even when its response timed out. Never
    # remove an object outside this run, and propagate the original failure.
    status, body = api_request(path, expected=(200, 404))
    if status == 404:
        return
    metadata = json.loads(body)["metadata"]
    if metadata.get("labels", {}).get("app") != service:
        raise AssertionError(f"unexpected owner for {path}")
    delete_resource(path)


def main():
    check_cluster()
    service = "ga-scale-" + uuid.uuid4().hex[:10]
    placement = {f"{service}-{i}": node for i, node in enumerate(NODES * 8)}
    with ExitStack() as cleanup:
        def create(kind, name, spec):
            path = resource_path(kind, name)
            start = time.monotonic()
            try:
                api_request(path.rsplit("/", 1)[0], "POST", {
                    "metadata": {"name": name, "labels": {"app": service}}, "spec": spec,
                }, expected=(201,))
            except (OSError, http.client.HTTPException):
                cleanup.callback(cleanup_uncertain_create, path, service)
                raise
            finally:
                print(f"POST {path} elapsed_s={time.monotonic() - start:.3f}", flush=True)
            cleanup.callback(delete_resource, path)

        create("services", service, {"selector": {"app": service},
                                     "ports": [{"port": 80, "targetPort": 8040}]})
        for name, node in placement.items():
            create("pods", name, {
                "restartPolicy": "Never", "nodeName": node,
                "containers": [{"name": "echo", "image": "krun-demo:test",
                                "command": ["/bin/hello", "serve"],
                                "securityContext": {"runAsUser": 405, "runAsGroup": 100},
                                "ports": [{"containerPort": 8040}]}],
            })
        wait_for_placement(service, placement)
        check_cluster()
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        reconcile()
        remaining = {p["metadata"]["name"] for p in api_json(resource_path("pods", "").rstrip("/"))["items"]}
        if not remaining.intersection(placement):
            api_request(resource_path("services", service), expected=(404,))
            print(json.dumps({"replicas": len(placement), "ready_nodes": 4, "raft_members": 3,
                              "node_counts": {n: list(placement.values()).count(n) for n in NODES},
                              "result": "PASS"}))
            return
        time.sleep(0.5)
    raise AssertionError(remaining.intersection(placement))


if __name__ == "__main__":
    main()
