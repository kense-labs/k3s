#!/usr/bin/env python3
"""Live GA data-plane gate for a running four-node K3s cluster.

The test deliberately places one HTTP Pod on a control-plane node and one on
the worker.  Service proxy and Ingress requests must reach both backends.
DNS is queried over UDP and TCP.  A deny NetworkPolicy must block the service
path, and an explicit allow policy must restore it.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import struct
import time
from typing import Any


api_host = os.environ.get("K3S_API_HOST", "127.0.0.1")
api_port = int(os.environ.get("K3S_API_PORT", "6443"))
ingress_host = os.environ.get("K3S_INGRESS_HOST", api_host)
ingress_port = int(os.environ.get("K3S_INGRESS_PORT", "18080"))
dns_host = os.environ.get("K3S_DNS_HOST", "127.0.0.1")
dns_port = int(os.environ.get("K3S_DNS_PORT", "10053"))
token = os.environ.get("K3S_TOKEN", "k3s-multinode-72h-token")
ca_path = os.environ.get(
    "K3S_CA_CERT",
    "/work/k3s-multinode-72h-20261227/rolefix-server1/tls/server-ca.crt",
)
namespace = "default"
pod_names = ("ga-cross-node-cp", "ga-cross-node-worker")
service_name = "ga-cross-node"
ingress_name = "ga-cross-node"
deny_policy_name = "ga-cross-node-deny"
allow_policy_name = "ga-cross-node-allow"


def api_request(path: str, method: str = "GET", body: Any | None = None,
                expected: tuple[int, ...] = (200,)) -> tuple[int, bytes]:
    context = ssl.create_default_context(cafile=ca_path)
    payload = None if body is None else json.dumps(body).encode()
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    conn = http.client.HTTPSConnection(api_host, api_port, context=context, timeout=10)
    try:
        conn.request(method, path, payload, headers)
        response = conn.getresponse()
        raw = response.read()
        if response.status not in expected:
            raise AssertionError(f"{method} {path} status={response.status} body={raw[:300]!r}")
        return response.status, raw
    finally:
        conn.close()


def api_json(path: str, method: str = "GET", body: Any | None = None,
             expected: tuple[int, ...] = (200,)) -> dict[str, Any]:
    _, raw = api_request(path, method, body, expected)
    return json.loads(raw or b"{}")


def reconcile() -> None:
    api_request("/k3s/reconcile", "POST", expected=(200,))


def resource_path(kind: str, name: str) -> str:
    return f"/api/v1/namespaces/{namespace}/{kind}/{name}"


def delete_if_present(path: str) -> None:
    try:
        api_request(path, "DELETE", expected=(200, 202, 404))
    except (OSError, http.client.HTTPException):
        pass


def wait_ready() -> tuple[dict[str, Any], dict[str, Any]]:
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        reconcile()
        pods = api_json(f"/api/v1/namespaces/{namespace}/pods").get("items", [])
        pod_map = {item["metadata"]["name"]: item for item in pods}
        endpoints = api_json(resource_path("endpoints", service_name))
        addresses = [
            address
            for subset in endpoints.get("subsets", [])
            for address in subset.get("addresses", [])
        ]
        if all(pod_map.get(name, {}).get("status", {}).get("phase") == "Running" for name in pod_names) and len(addresses) == 2:
            return pod_map, endpoints
        time.sleep(0.5)
    raise AssertionError("cross-node Pods or endpoints did not become ready")


def http_proxy(path: str, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    conn = http.client.HTTPSConnection(api_host, api_port, context=ssl.create_default_context(cafile=ca_path), timeout=10)
    try:
        request_headers = {"Authorization": "Bearer " + token}
        if headers:
            request_headers.update(headers)
        conn.request("GET", path, headers=request_headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def ingress_request() -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(ingress_host, ingress_port, timeout=10)
    try:
        conn.request("GET", "/", headers={"Host": "ga.k3s.local"})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def dns_query(name: str, tcp: bool) -> bytes:
    labels = b"".join(bytes((len(label),)) + label.encode() for label in name.split("."))
    query = struct.pack("!HHHHHH", 0x4A31, 0x0100, 1, 0, 0, 0) + labels + b"\x00\x00\x01\x00\x01"
    if tcp:
        with socket.create_connection((dns_host, dns_port), timeout=10) as conn:
            conn.sendall(struct.pack("!H", len(query)) + query)
            size = struct.unpack("!H", conn.recv(2))[0]
            data = b""
            while len(data) < size:
                data += conn.recv(size - len(data))
            return data
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(10)
        sock.sendto(query, (dns_host, dns_port))
        data, _ = sock.recvfrom(4096)
        return data


def main() -> None:
    for name in pod_names:
        delete_if_present(resource_path("pods", name))
    delete_if_present(resource_path("services", service_name))
    delete_if_present(f"/apis/networking.k8s.io/v1/namespaces/{namespace}/ingresses/{ingress_name}")
    delete_if_present(f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{deny_policy_name}")
    delete_if_present(f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{allow_policy_name}")

    try:
        for name, node, response in zip(
            pod_names,
            ("k3s-cp-1", "k3s-worker-1"),
            ("GA_FROM_CONTROL_PLANE", "GA_FROM_WORKER"),
        ):
            api_request(
                f"/api/v1/namespaces/{namespace}/pods",
                "POST",
                {
                    "metadata": {"name": name, "labels": {"app": service_name}},
                    "spec": {
                        "nodeName": node,
                        "restartPolicy": "Never",
                        "containers": [{
                            "name": "web",
                            "image": "krun-demo:test",
                            "command": ["/bin/hello"],
                            "args": ["web", response],
                            "ports": [{"containerPort": 8080}],
                            "securityContext": {"runAsUser": 405, "runAsGroup": 100},
                        }],
                    },
                },
                expected=(201,),
            )
        api_request(
            f"/api/v1/namespaces/{namespace}/services",
            "POST",
            {
                "metadata": {"name": service_name},
                "spec": {
                    "selector": {"app": service_name},
                    "ports": [{"port": 80, "targetPort": 8080}],
                },
            },
            expected=(201,),
        )
        api_request(
            f"/apis/networking.k8s.io/v1/namespaces/{namespace}/ingresses",
            "POST",
            {
                "metadata": {"name": ingress_name},
                "spec": {
                    "rules": [{"host": "ga.k3s.local", "http": {"paths": [{
                        "path": "/", "pathType": "Prefix",
                        "backend": {"service": {"name": service_name, "port": {"number": 80}}},
                    }]}}],
                },
            },
            expected=(201,),
        )

        pod_map, endpoints = wait_ready()
        endpoint_nodes = {pod_map[address.get("targetRef", {}).get("name", "")].get("spec", {}).get("nodeName", "") for subset in endpoints.get("subsets", []) for address in subset.get("addresses", []) if address.get("targetRef", {}).get("name") in pod_map}
        assert endpoint_nodes == {"k3s-cp-1", "k3s-worker-1"}, endpoint_nodes
        service = api_json(resource_path("services", service_name))
        cluster_ip = service["spec"]["clusterIP"]
        print(f"PASS placement endpoints={sorted(endpoint_nodes)} cluster_ip={cluster_ip}")

        service_bodies = set()
        for _ in range(12):
            status, body = http_proxy(resource_path("services", service_name) + "/proxy/")
            assert status == 200, (status, body[:300])
            service_bodies.add(body.decode(errors="replace").strip())
        assert {"GA_FROM_CONTROL_PLANE", "GA_FROM_WORKER"} <= service_bodies, service_bodies
        print(f"PASS cross_node_service bodies={sorted(service_bodies)}")

        ingress_bodies = set()
        for _ in range(12):
            status, body = ingress_request()
            assert status == 200, (status, body[:300])
            ingress_bodies.add(body.decode(errors="replace").strip())
        assert {"GA_FROM_CONTROL_PLANE", "GA_FROM_WORKER"} <= ingress_bodies, ingress_bodies
        print(f"PASS ingress bodies={sorted(ingress_bodies)}")

        for tcp in (False, True):
            answer = dns_query(f"{service_name}.{namespace}.svc.cluster.local", tcp)
            assert socket.inet_aton(cluster_ip) in answer, (tcp, cluster_ip, answer.hex())
        print(f"PASS dns udp_tcp cluster_ip={cluster_ip}")

        api_request(
            f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies",
            "POST",
            {
                "metadata": {"name": deny_policy_name},
                "spec": {"podSelector": {"matchLabels": {"app": service_name}}, "policyTypes": ["Ingress"]},
            },
            expected=(201,),
        )
        reconcile()
        status, body = http_proxy(resource_path("services", service_name) + "/proxy/")
        assert status != 200, (status, body[:300])
        print(f"PASS network_policy_deny status={status}")

        api_request(f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{deny_policy_name}", "DELETE", expected=(200, 202))
        api_request(
            f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies",
            "POST",
            {
                "metadata": {"name": allow_policy_name},
                "spec": {
                    "podSelector": {"matchLabels": {"app": service_name}},
                    "policyTypes": ["Ingress"],
                    "ingress": [{}],
                },
            },
            expected=(201,),
        )
        reconcile()
        status, body = http_proxy(resource_path("services", service_name) + "/proxy/")
        assert status == 200, (status, body[:300])
        print(f"PASS network_policy_allow status={status}")
    finally:
        delete_if_present(f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{deny_policy_name}")
        delete_if_present(f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{allow_policy_name}")
        delete_if_present(f"/apis/networking.k8s.io/v1/namespaces/{namespace}/ingresses/{ingress_name}")
        delete_if_present(resource_path("services", service_name))
        for name in pod_names:
            delete_if_present(resource_path("pods", name))
        for _ in range(20):
            try:
                reconcile()
                if not api_json(f"/api/v1/namespaces/{namespace}/pods").get("items"):
                    break
            except Exception:
                pass
            time.sleep(0.2)


if __name__ == "__main__":
    main()
