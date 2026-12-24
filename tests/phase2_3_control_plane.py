"""Phase 2 & Phase 3 live E2E regression tests:
- API-02: Untruncated >1 KiB HTTP headers & RFC 9112 chunked trailers
- API-05: Large (>2 KiB) CRDs with labels/annotations, cluster-wide namespaced CR list, PDB percentage & multi-label selector
- API-06: Generic resource metadata.finalizers protection, DaemonSet cordon survival, ReplicaSet Foreground deletion
- CRYPTO-01: Helm-scale (>16 KiB) encrypted Secrets
- NET-01: Headless Service multi-A UDP DNS resolution
- OBS-01: Real /readyz health check
"""
import base64
import json
import secrets
import socket
import ssl
import struct
import tempfile
import time
from pathlib import Path

from enterprise_multinode_contracts import api_json, api_req, wait_ready
from managed_runtime import command, process


def pick_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_dns_query(name: str, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def parse_dns_a_records(pkt: bytes) -> tuple[int, list[str]]:
    rcode = pkt[3] & 0x0F
    ancount = struct.unpack("!H", pkt[6:8])[0]
    pos = 12
    while pos < len(pkt) and pkt[pos] != 0:
        pos += 1 + pkt[pos]
    pos += 5  # null + qtype(2) + qclass(2)
    ips = []
    for _ in range(ancount):
        if pkt[pos] & 0xC0 == 0xC0:
            pos += 2
        else:
            while pos < len(pkt) and pkt[pos] != 0:
                pos += 1 + pkt[pos]
            pos += 1
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", pkt[pos:pos + 10])
        pos += 10
        if rtype == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in pkt[pos:pos + 4]))
        pos += rdlen
    return rcode, ips


def test_phase2_and_phase3(root: Path):
    token = secrets.token_hex(24)
    dns_port = pick_port()
    args = command(root, "--disable-agent", "--node-ip", "127.0.0.1",
                   "--node", "local", "--token", token,
                   "--dns-port", str(dns_port), "--ingress-port", "0")
    port = int(args[args.index("--https-listen-port") + 1])
    ca = root / "tls/server-ca.crt"

    with process(args):
        wait_ready(port, token, ca)

        # 0. OBS-01: Real /readyz returns 200 ok
        st_r, body_r = api_req(port, "GET", "/readyz", token, ca_path=ca)
        assert st_r == 200 and b"ok" in body_r, (st_r, body_r)

        # 1. API-02: Untruncated >1 KiB HTTP header + RFC 9112 Chunked Trailers
        cm_body = json.dumps({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "chunk-trailer-cm"},
            "data": {"k": "v"},
        }).encode()
        ctx = ssl.create_default_context(cafile=str(ca))
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw_s:
            with ctx.wrap_socket(raw_s, server_hostname="127.0.0.1") as s:
                big_hdr = "X-Long-Header: " + ("A" * 1200) + "\r\n"
                req_raw = (
                    f"POST /api/v1/namespaces/default/configmaps HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {token}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Transfer-Encoding: chunked\r\n"
                    f"{big_hdr}"
                    f"Connection: close\r\n\r\n"
                    f"{len(cm_body):x}\r\n"
                ).encode() + cm_body + b"\r\n0\r\nX-Checksum: sha256-ok\r\n\r\n"
                s.sendall(req_raw)
                resp_raw = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp_raw += chunk
        assert b" 201 " in resp_raw.splitlines()[0], f"API-02 chunked trailer failed: {resp_raw[:200]}"
        _, cm_got = api_json(port, "GET", "/api/v1/namespaces/default/configmaps/chunk-trailer-cm", token, expected=(200,), ca_path=ca)
        assert cm_got["data"]["k"] == "v"

        # 2. CRYPTO-01: Helm-scale (>16 KiB) encrypted Secret
        helm_raw = base64.b64encode(b"H" * 24000).decode()  # 32,000 bytes base64 (> 8100 & > 16383!)
        _, sec_c = api_json(port, "POST", "/api/v1/namespaces/default/secrets", token, {
            "apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": "sh.helm.release.v1.bigapp.v1"},
            "type": "Opaque",
            "data": {"release": helm_raw},
        }, expected=(201,), ca_path=ca)
        assert sec_c["data"]["release"] == helm_raw
        _, sec_list = api_json(port, "GET", "/api/v1/namespaces/default/secrets", token, expected=(200,), ca_path=ca)
        found_big = [x for x in sec_list["items"] if x["metadata"]["name"] == "sh.helm.release.v1.bigapp.v1"]
        assert len(found_big) == 1 and found_big[0]["data"]["release"] == helm_raw, "Large secret corrupted in LIST"

        # 3. API-05a: Large (>2 KiB) CRD with labels/annotations, status >1 KiB, and cluster-wide list across namespaces
        api_json(port, "POST", "/api/v1/namespaces", token, {"metadata": {"name": "cr-ns-b"}}, expected=(201,), ca_path=ca)
        api_json(port, "POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", token, {
            "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": "widgets.example.com"},
            "spec": {
                "group": "example.com", "scope": "Namespaced",
                "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
                "versions": [{"name": "v1", "served": True, "storage": True, "subresources": {"status": {}},
                              "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}],
            },
        }, expected=(201,), ca_path=ca)
        big_blob = "Z" * 4000
        _, cr_a = api_json(port, "POST", "/apis/example.com/v1/namespaces/default/widgets", token, {
            "apiVersion": "example.com/v1", "kind": "Widget",
            "metadata": {"name": "w-a", "labels": {"env": "prod"}, "annotations": {"note": "preserved"}},
            "spec": {"blob": big_blob},
        }, expected=(201,), ca_path=ca)
        assert cr_a["spec"]["blob"] == big_blob, f"CR spec truncated: {len(cr_a.get('spec', {}).get('blob', ''))}"
        assert cr_a["metadata"]["labels"]["env"] == "prod"
        assert cr_a["metadata"]["annotations"]["note"] == "preserved"
        api_json(port, "POST", "/apis/example.com/v1/namespaces/cr-ns-b/widgets", token, {
            "apiVersion": "example.com/v1", "kind": "Widget",
            "metadata": {"name": "w-b"}, "spec": {"blob": "small"},
        }, expected=(201,), ca_path=ca)
        big_status = "S" * 2500
        _, cr_st = api_json(port, "PUT", "/apis/example.com/v1/namespaces/default/widgets/w-a/status", token, {
            "status": {"detail": big_status},
        }, expected=(200,), ca_path=ca)
        assert cr_st["status"]["detail"] == big_status, "CR status >1023B failed"
        _, all_crs = api_json(port, "GET", "/apis/example.com/v1/widgets", token, expected=(200,), ca_path=ca)
        cr_names = sorted((x["metadata"].get("namespace", ""), x["metadata"]["name"]) for x in all_crs["items"])
        assert cr_names == [("cr-ns-b", "w-b"), ("default", "w-a")], f"Cluster-wide namespaced CR list broken: {cr_names}"

        # Register local node up front so pods can bind & Endpoints sync cleanly
        _, loc_nd_reg = api_json(port, "POST", "/api/v1/nodes", token, {
            "metadata": {"name": "local"}, "ip": "127.0.0.1",
            "runtimeVersion": "krun://2.2.0-k", "arch": "arm64", "ready": True,
        }, expected=(200, 201), ca_path=ca)
        loc_uid = loc_nd_reg["metadata"]["uid"]

        # 4. API-05b: PDB percentage ("50%") + multi-label selector
        for i in range(4):
            api_json(port, "POST", "/api/v1/namespaces/default/pods", token, {
                "metadata": {"name": f"web-fe-{i}", "labels": {"app": "web", "tier": "frontend"}},
                "spec": {"containers": [{"name": "c", "image": "alpine:latest"}]},
            }, expected=(201,), ca_path=ca)
            api_json(port, "PATCH", f"/api/v1/namespaces/default/pods/web-fe-{i}/status", token, {
                "status": {"phase": "Running", "podIP": f"10.42.0.{20 + i}",
                           "conditions": [{"type": "Ready", "status": "True"}]},
            }, expected=(200,), ca_path=ca, content_type="application/merge-patch+json")
        for i in range(2):
            api_json(port, "POST", "/api/v1/namespaces/default/pods", token, {
                "metadata": {"name": f"web-be-{i}", "labels": {"app": "web", "tier": "backend"}},
                "spec": {"containers": [{"name": "c", "image": "alpine:latest"}]},
            }, expected=(201,), ca_path=ca)
            # Wait for scheduler to bind web-be-{i} to local, then report kubelet Running + podIP
            p_be = None
            for _ in range(30):
                _, p_be = api_json(port, "GET", f"/api/v1/namespaces/default/pods/web-be-{i}", token, expected=(200,), ca_path=ca)
                if p_be.get("spec", {}).get("nodeName") == "local":
                    break
                time.sleep(0.1)
            assert p_be and p_be["spec"]["nodeName"] == "local", f"web-be-{i} did not schedule"
            api_json(port, "PUT", f"/api/v1/namespaces/default/pods/web-be-{i}/status", token, {
                "phase": "Running", "podIP": f"10.42.0.{30 + i}",
                "containerID": f"0000000000000000000000000000000{i}", "exitCode": 0, "message": "Running",
                "uid": p_be["metadata"]["uid"], "nodeName": "local", "nodeUID": loc_uid,
                "expectedVersion": int(p_be["metadata"]["resourceVersion"]),
            }, expected=(200,), ca_path=ca)
        _, pdb = api_json(port, "POST", "/apis/policy/v1/namespaces/default/poddisruptionbudgets", token, {
            "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
            "metadata": {"name": "web-fe-pdb"},
            "spec": {"minAvailable": "50%", "selector": {"matchLabels": {"app": "web", "tier": "frontend"}}},
        }, expected=(201,), ca_path=ca)
        assert pdb["spec"]["minAvailable"] == "50%", pdb
        assert pdb["status"]["expectedPods"] == 4, f"Multi-label selector failed: {pdb['status']}"
        assert pdb["status"]["desiredHealthy"] == 2, f"PDB 50% broken (treated as 50 pods?): {pdb['status']}"
        assert pdb["status"]["disruptionsAllowed"] == 2, pdb["status"]

        # 5. API-06a: Generic resource metadata.finalizers blocks DELETE until finalizers cleared
        api_json(port, "POST", "/apis/storage.k8s.io/v1/storageclasses", token, {
            "apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
            "metadata": {"name": "fin-sc", "finalizers": ["example.com/hold"]},
            "provisioner": "k3s.io/local-path",
        }, expected=(201,), ca_path=ca)
        api_json(port, "DELETE", "/apis/storage.k8s.io/v1/storageclasses/fin-sc", token, expected=(200,), ca_path=ca)
        _, still_there = api_json(port, "GET", "/apis/storage.k8s.io/v1/storageclasses/fin-sc", token, expected=(200,), ca_path=ca)
        assert still_there["metadata"].get("deletionTimestamp"), f"Missing deletionTimestamp: {still_there}"
        api_json(port, "PATCH", "/apis/storage.k8s.io/v1/storageclasses/fin-sc", token, {
            "metadata": {"finalizers": []},
        }, expected=(200,), ca_path=ca, content_type="application/merge-patch+json")
        api_json(port, "GET", "/apis/storage.k8s.io/v1/storageclasses/fin-sc", token, expected=(404,), ca_path=ca)

        # 6. API-06b: DaemonSet pod MUST survive node cordon (spec.unschedulable=true)
        api_json(port, "POST", "/apis/apps/v1/namespaces/default/daemonsets", token, {
            "apiVersion": "apps/v1", "kind": "DaemonSet",
            "metadata": {"name": "ds-cordon-test"},
            "spec": {
                "selector": {"matchLabels": {"app": "ds-cordon"}},
                "template": {
                    "metadata": {"labels": {"app": "ds-cordon"}},
                    "spec": {"containers": [{"name": "c", "image": "alpine:latest"}]},
                },
            },
        }, expected=(201,), ca_path=ca)
        ds_pod_name = None
        for _ in range(40):
            _, plist = api_json(port, "GET", "/api/v1/namespaces/default/pods", token, expected=(200,), ca_path=ca)
            found_ds = [p for p in plist["items"] if p["metadata"]["name"].startswith("ds-cordon-test-")]
            if found_ds:
                ds_pod_name = found_ds[0]["metadata"]["name"]
                break
            time.sleep(0.1)
        assert ds_pod_name, "DaemonSet controller did not create pod on local node"
        # Cordon local node
        api_json(port, "PATCH", "/api/v1/nodes/local", token, {"spec": {"unschedulable": True}},
                 expected=(200,), ca_path=ca, content_type="application/merge-patch+json")
        time.sleep(0.8)
        _, ds_pod_after = api_json(port, "GET", f"/api/v1/namespaces/default/pods/{ds_pod_name}", token, expected=(200,), ca_path=ca)
        assert not ds_pod_after["metadata"].get("deletionTimestamp"), f"DaemonSet pod deleted by cordon! {ds_pod_after}"
        # Uncordon node for subsequent tests
        api_json(port, "PATCH", "/api/v1/nodes/local", token, {"spec": {"unschedulable": False}},
                 expected=(200,), ca_path=ca, content_type="application/merge-patch+json")

        # 7. API-06c: ReplicaSet Foreground deletion must NOT recreate pods and must finalize cleanly
        api_json(port, "POST", "/apis/apps/v1/namespaces/default/replicasets", token, {
            "apiVersion": "apps/v1", "kind": "ReplicaSet",
            "metadata": {"name": "fg-rs"},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "fg-rs"}},
                "template": {
                    "metadata": {"labels": {"app": "fg-rs"}},
                    "spec": {"containers": [{"name": "c", "image": "alpine:latest"}]},
                },
            },
        }, expected=(201,), ca_path=ca)
        fg_pod = None
        for _ in range(40):
            _, plist = api_json(port, "GET", "/api/v1/namespaces/default/pods?labelSelector=app=fg-rs", token, expected=(200,), ca_path=ca)
            if plist["items"] and plist["items"][0].get("spec", {}).get("nodeName") == "local":
                fg_pod = plist["items"][0]
                break
            time.sleep(0.1)
        assert fg_pod, "ReplicaSet pod did not schedule onto local"
        api_json(port, "DELETE", "/apis/apps/v1/namespaces/default/replicasets/fg-rs?propagationPolicy=Foreground", token, expected=(200,), ca_path=ca)
        time.sleep(0.5)
        # While pod is terminating, RS must keep foregroundDeletion finalizer and MUST NOT recreate pods!
        _, rs_term = api_json(port, "GET", "/apis/apps/v1/namespaces/default/replicasets/fg-rs", token, expected=(200,), ca_path=ca)
        assert rs_term["metadata"].get("deletionTimestamp") and "foregroundDeletion" in rs_term["metadata"].get("finalizers", []), rs_term
        _, plist_mid = api_json(port, "GET", "/api/v1/namespaces/default/pods?labelSelector=app=fg-rs", token, expected=(200,), ca_path=ca)
        assert len(plist_mid["items"]) == 1, f"Terminating ReplicaSet recreated pods: {plist_mid['items']}"
        # Simulate kubelet finalizing the terminating pod -> RS must then auto-purge cleanly!
        cur_p = plist_mid["items"][0]
        _, loc_node = api_json(port, "GET", "/api/v1/nodes/local", token, expected=(200,), ca_path=ca)
        api_json(port, "POST", f"/api/v1/namespaces/default/pods/{cur_p['metadata']['name']}/finalize", token, {
            "uid": cur_p["metadata"]["uid"],
            "nodeName": "local",
            "nodeUID": loc_node["metadata"]["uid"],
            "expectedVersion": int(cur_p["metadata"]["resourceVersion"]),
        }, expected=(200,), ca_path=ca)
        gone = False
        for _ in range(50):
            st_rs, _ = api_req(port, "GET", "/apis/apps/v1/namespaces/default/replicasets/fg-rs", token, ca_path=ca)
            if st_rs == 404:
                gone = True
                break
            time.sleep(0.1)
        assert gone, "ReplicaSet stuck as Foreground deletion zombie after pod finalized!"

        # 8. NET-01: Headless Service multi-A DNS returns ALL ready endpoint IPs
        api_json(port, "POST", "/api/v1/namespaces/default/services", token, {
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "hl-web"},
            "spec": {"clusterIP": "None", "selector": {"tier": "backend"}, "ports": [{"port": 80}]},
        }, expected=(201,), ca_path=ca)
        # Wait for endpoints sync
        for _ in range(40):
            st_ep, raw_ep = api_req(port, "GET", "/api/v1/namespaces/default/endpoints/hl-web", token, ca_path=ca)
            if st_ep == 200:
                ep = json.loads(raw_ep)
                subsets = ep.get("subsets") or []
                if subsets and len(subsets[0].get("addresses") or []) >= 2:
                    break
            time.sleep(0.1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(3.0)
            udp.sendto(build_dns_query("hl-web.default.svc.cluster.local", 1), ("127.0.0.1", dns_port))
            pkt, _ = udp.recvfrom(1024)
        rcode, ips = parse_dns_a_records(pkt)
        assert rcode == 0 and sorted(ips) == ["10.42.0.30", "10.42.0.31"], f"Headless DNS multi-A failed: rcode={rcode} ips={ips}"

        # 9. API-07: Scheduler must enforce extended resource limits EVEN WHEN requests.cpu is set,
        #    and must isolate podAntiAffinity by namespace!
        api_json(port, "POST", "/api/v1/namespaces/default/pods", token, {
            "metadata": {"name": "gpu-impossible-pod"},
            "spec": {"containers": [{"name": "c", "image": "alpine:latest",
                                     "resources": {"requests": {"cpu": "100m"}, "limits": {"nvidia.com/gpu": "1"}}}]},
        }, expected=(201,), ca_path=ca)
        # Pod with anti-affinity against app=web in cr-ns-b MUST schedule because app=web pods are in 'default', NOT 'cr-ns-b'!
        api_json(port, "POST", "/api/v1/namespaces/cr-ns-b/pods", token, {
            "metadata": {"name": "ns-isolated-aff-pod"},
            "spec": {
                "affinity": {
                    "podAntiAffinity": {
                        "requiredDuringSchedulingIgnoredDuringExecution": [{
                            "topologyKey": "kubernetes.io/hostname",
                            "labelSelector": {"matchLabels": {"app": "web"}},
                        }]
                    }
                },
                "containers": [{"name": "c", "image": "alpine:latest"}],
            },
        }, expected=(201,), ca_path=ca)
        ns_aff_sched = False
        for _ in range(40):
            _, p_aff = api_json(port, "GET", "/api/v1/namespaces/cr-ns-b/pods/ns-isolated-aff-pod", token, expected=(200,), ca_path=ca)
            if p_aff.get("spec", {}).get("nodeName") == "local":
                ns_aff_sched = True
                break
            time.sleep(0.1)
        assert ns_aff_sched, "Cross-namespace podAntiAffinity leaked across namespaces!"
        _, p_gpu = api_json(port, "GET", "/api/v1/namespaces/default/pods/gpu-impossible-pod", token, expected=(200,), ca_path=ca)
        assert not p_gpu.get("spec", {}).get("nodeName"), f"GPU limit ignored when requests.cpu was set! {p_gpu}"

    print("PASS ALL Phase 2 & Phase 3 control-plane, API, DNS, secret & scheduler regressions")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="phase23-") as tmp:
        test_phase2_and_phase3(Path(tmp))
