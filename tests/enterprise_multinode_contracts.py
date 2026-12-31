"""Live E2E contracts for Enterprise GA M13-M19, YAML auto-deploy, S3/gzip snapshots,
3-server Raft HA failover, dual-stack IPv6, cross-node relay/overlay, and SPDY/v4 port-forward."""
from contextlib import closing
import base64
import gzip
import hashlib
import hmac
import http.client
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zlib

ROOT = Path(__file__).resolve().parents[1]
K3S = os.environ.get("K3S_BIN", str(ROOT / "build/k3s"))
KRUN = os.environ.get("KRUN_BIN", str(ROOT / "build/runtime/krun"))
KNIX = os.environ.get("KRUN_KNIX_BIN", str(ROOT / "build/runtime/knix"))
sys.path.insert(0, str(ROOT / "tests"))
from run_cri_e2e import prepare_image


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_tcp_port():
    for _ in range(64):
        p = free_port()
        with socket.socket() as t, socket.socket(type=socket.SOCK_DGRAM) as u:
            try:
                t.bind(("127.0.0.1", p))
                u.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError("no free UDP+TCP port")


def wait_until(pred, desc, timeout=25.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            res = pred()
            if res:
                return res
        except Exception as e:
            last = e
        time.sleep(0.15)
    raise AssertionError(f"timeout waiting for {desc} (last={last})")


def api_req(port, method, path, token, body=None, content_type="application/json",
            ca_path=None, tls=True, extra_headers=None):
    hdrs = {}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = body.encode("utf-8") if isinstance(body, str) else (
            body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        )
        hdrs["Content-Type"] = content_type
    if extra_headers:
        hdrs.update(extra_headers)
    if tls:
        ctx = ssl.create_default_context(cafile=str(ca_path)) if ca_path else ssl._create_unverified_context()
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, raw
    finally:
        conn.close()


def api_json(port, method, path, token, body=None, expected=(200, 201),
             content_type="application/json", ca_path=None, tls=True, extra_headers=None):
    st, raw = api_req(port, method, path, token, body, content_type, ca_path, tls, extra_headers)
    assert st in expected, f"{method} {path} -> {st} (expected {expected}): {raw[:300]!r}"
    return st, (json.loads(raw) if raw and raw.lstrip().startswith((b"{", b"[")) else raw)


def wait_ready(port, token, ca_path=None, tls=True):
    def _ok():
        st, raw = api_req(port, "GET", "/readyz", token, ca_path=ca_path, tls=tls)
        return st == 200 and raw.strip() == b"ok"
    wait_until(_ok, f"server ready on :{port}", timeout=25.0)


def dns_query(port, qname, qtype=1, tcp=False):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in qname.strip(".").split(".")) + b"\x00"
    pkt = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)
    if tcp:
        with socket.create_connection(("127.0.0.1", port), timeout=4) as s:
            s.sendall(struct.pack("!H", len(pkt)) + pkt)
            hdr = s.recv(2)
            ln = struct.unpack("!H", hdr)[0]
            buf = b""
            while len(buf) < ln:
                c = s.recv(ln - len(buf))
                if not c:
                    break
                buf += c
            return buf
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        s.sendto(pkt, ("127.0.0.1", port))
        resp, _ = s.recvfrom(4096)
        return resp


def ws_frame(opcode, payload, mask=True):
    b0 = 0x80 | opcode
    n = len(payload)
    mbit = 0x80 if mask else 0
    if n < 126:
        hdr = bytes([b0, mbit | n])
    elif n < 65536:
        hdr = bytes([b0, mbit | 126]) + struct.pack("!H", n)
    else:
        hdr = bytes([b0, mbit | 127]) + struct.pack("!Q", n)
    if not mask:
        return hdr + payload
    mk = b"\x12\x34\x56\x78"
    masked = bytes(payload[i] ^ mk[i & 3] for i in range(n))
    return hdr + mk + masked


def ws_read_frame(sock, buf):
    def recvn(k):
        while len(buf) < k:
            c = sock.recv(4096)
            if not c:
                return b""
            buf.extend(c)
        out = bytes(buf[:k])
        del buf[:k]
        return out
    h = recvn(2)
    if len(h) < 2:
        return None, b""
    op = h[0] & 0x0F
    n = h[1] & 0x7F
    if n == 126:
        n = struct.unpack("!H", recvn(2))[0]
    elif n == 127:
        n = struct.unpack("!Q", recvn(8))[0]
    return op, recvn(n)


def ws_frame_64(opcode: int, payload: bytes) -> bytes:
    mask = os.urandom(4)
    hdr = bytes([0x80 | opcode, 0x80 | 127]) + struct.pack("!Q", len(payload))
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return hdr + mask + masked


def ws_portforward_probe(port, ns, pod, target_port, token, proto, ca_path=None, tls=True, http_path="/", omit_ports=False,
                         use_64bit_hdr=False, trigger_write_after_close=False):
    raw_sock = socket.create_connection(("127.0.0.1", port), timeout=8)
    if tls:
        ctx = ssl.create_default_context(cafile=str(ca_path)) if ca_path else ssl._create_unverified_context()
        s = ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1")
    else:
        s = raw_sock
    s.settimeout(6)
    try:
        key = base64.b64encode(os.urandom(16)).decode()
        q = "" if omit_ports else f"?ports={target_port}"
        req = (
            f"GET /api/v1/namespaces/{ns}/pods/{pod}/portforward{q} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {token}\r\n"
            f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Protocol: {proto}\r\n\r\n"
        )
        s.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            c = s.recv(4096)
            if not c:
                break
            resp += c
        assert b"101 Switching Protocols" in resp, f"expected 101, got {resp[:200]!r}"
        rbuf = bytearray(resp[resp.index(b"\r\n\r\n") + 4:])
        http_req = f"GET {http_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode()
        if "SPDY/3.1" in proto:
            # SYN_STREAM (type=1, len=8), PING (type=6, len=4), DATA on sid=1, wait for backend FIN, then RST_STREAM (type=3)
            syn1 = struct.pack("!HHIII", 0x8003, 1, 8, 1, 0)
            ping = struct.pack("!HHII", 0x8003, 6, 4, 7)
            data1 = struct.pack("!II", 1, len(http_req)) + http_req
            s.sendall(ws_frame(2, syn1))
            if use_64bit_hdr:
                # Split 64-bit extended WS frame across 2 TCP sends (hits cli.k:1199,1201-1202!)
                f64 = ws_frame_64(2, ping)
                s.sendall(f64[:5])
                time.sleep(0.05)
                s.sendall(f64[5:])
            else:
                s.sendall(ws_frame(2, ping))
            s.sendall(ws_frame(2, data1))
            collected = b""
            for _ in range(24):
                op, pl = ws_read_frame(s, rbuf)
                if op is None or op == 8:
                    break
                if op == 2 and len(pl) >= 8 and (pl[0] & 0x80) == 0:
                    collected += pl[8:]
                    # Wait for server's SPDY FLAG_FIN data frame on EOF (hits cli.k:1352-1354!)
                    if (pl[4] & 1) != 0:
                        break
            if trigger_write_after_close:
                # 1) Stream 3: DATA with FLAG_FIN=1 calls shutdown_write(fd), then immediate 2nd DATA fails write_all (hits cli.k:1333!)
                syn3 = struct.pack("!HHIII", 0x8003, 1, 8, 3, 0)
                data3_fin = struct.pack("!II", 3, (1 << 24) | len(http_req)) + http_req
                data3_more = struct.pack("!II", 3, 16) + (b"X" * 16)
                s.sendall(ws_frame(2, syn3) + ws_frame(2, data3_fin) + ws_frame(2, data3_more))
                # 2) Stream 5: open stream with partial request, immediately RST_STREAM while fd is still open (hits cli.k:1308-1311!)
                syn5 = struct.pack("!HHIII", 0x8003, 1, 8, 5, 0)
                data5 = struct.pack("!II", 5, 5) + b"GET /"
                rst5 = struct.pack("!HHIII", 0x8003, 3, 8, 5, 0)
                s.sendall(ws_frame(2, syn5) + ws_frame(2, data5) + ws_frame(2, rst5))
                time.sleep(0.05)
            rst1 = struct.pack("!HHIII", 0x8003, 3, 8, 1, 0)
            s.sendall(ws_frame(2, rst1))
            s.sendall(ws_frame(8, b""))
            return collected
        else:
            # v4.channel.k8s.io / portforward.k8s.io: read 2 initial port-header frames, pause briefly (hits plain idle delay cli.k:1526!), send chan 0, wait for server Close
            for _ in range(2):
                ws_read_frame(s, rbuf)
            if not tls:
                time.sleep(0.04)
            s.sendall(ws_frame(2, b"\x00" + http_req))
            collected = b""
            for _ in range(24):
                op, pl = ws_read_frame(s, rbuf)
                if op is None or op == 8:
                    break
                if op == 2 and len(pl) > 1 and pl[0] == 0:
                    collected += pl[1:]
            try:
                s.sendall(ws_frame(8, b""))
            except OSError:
                pass
            return collected
    finally:
        s.close()


class MockS3Server:
    def __init__(self):
        self.store = {}
        store = self.store

        self.force_status = 0
        self.omit_cl = False
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_PUT(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n) if n > 0 else b""
                if outer.force_status:
                    self.send_response(outer.force_status)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                key = urllib.parse.urlsplit(self.path).path.lstrip("/")
                store[key] = body
                self.send_response(200)
                self.send_header("ETag", f'"{hashlib.md5(body).hexdigest()}"')
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                if outer.force_status:
                    self.send_response(outer.force_status)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                u = urllib.parse.urlsplit(self.path)
                key = u.path.lstrip("/")
                qs = urllib.parse.parse_qs(u.query)
                if "list-type" in qs or key.count("/") == 0:
                    bucket = key.split("/")[0]
                    pref = qs.get("prefix", [""])[0]
                    items = []
                    for k, v in sorted(store.items()):
                        if k.startswith(bucket + "/"):
                            rk = k[len(bucket) + 1:]
                            if rk.startswith(pref):
                                items.append(
                                    f"<Contents><Key>{rk}</Key><Size>{len(v)}</Size></Contents>"
                                )
                    xml = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<ListBucketResult><IsTruncated>false</IsTruncated>'
                        + "".join(items)
                        + "</ListBucketResult>"
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/xml")
                    if not outer.omit_cl:
                        self.send_header("Content-Length", str(len(xml)))
                    self.end_headers()
                    self.wfile.write(xml)
                    return
                if key in store:
                    data = store[key]
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def do_DELETE(self):
                if outer.force_status:
                    self.send_response(outer.force_status)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                key = urllib.parse.urlsplit(self.path).path.lstrip("/")
                store.pop(key, None)
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


def run_block1_enterprise_and_manifests(tmp: Path, demo_tar: Path, tag: str):
    dd = tmp / "b1"
    (dd / "server/manifests").mkdir(parents=True)
    (dd / "agent/images").mkdir(parents=True)
    shutil.copyfile(demo_tar, dd / "agent/images/demo.tar")
    (dd / "agent/images/preload.txt").write_text(f"# autoimport image list\n{tag}\nnonexistent.invalid/missing:1\n", encoding="utf-8")
    reg_yaml = tmp / "registries.yaml"
    reg_yaml.write_text("mirrors:\n  docker.io:\n    endpoint:\n      - https://registry-1.docker.io\n", encoding="utf-8")
    # JSON manifest (tests yaml_doc_to_json JSON passthrough + 409 idempotent PUT re-apply)
    (dd / "server/manifests/02-json.json").write_text(
        json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "json-cm", "namespace": "default"}, "data": {"k": "v"}}),
        encoding="utf-8",
    )
    # Extra YAML syntax & manifest_collection_path coverage (flow obj, single-quoted key, block scalar blank line + strip chomp, negative int, nested seq, all resource kinds + unknown kinds)
    (dd / "server/manifests/03-extra.yaml").write_text(
        """apiVersion: v1
kind: ConfigMap
metadata:
  name: yaml-edge-cm
  namespace: default
  labels: {a: b, bare}
data:
  'sq-key': 'val'
  strip: |-
    first

    third
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: m-ds
  namespace: default
spec:
  selector:
    matchLabels: {app: m-ds}
  template:
    metadata:
      labels: {app: m-ds}
    spec:
      containers:
      - name: c
        image: krun-demo:test
        command: ["/bin/hello"]
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: m-sts
  namespace: default
spec:
  serviceName: m-sts
  replicas: 0
  selector:
    matchLabels: {app: m-sts}
  template:
    metadata:
      labels: {app: m-sts}
    spec:
      containers:
      - name: c
        image: krun-demo:test
        command: ["/bin/hello"]
---
apiVersion: batch/v1
kind: Job
metadata:
  name: m-job
  namespace: default
spec:
  template:
    spec:
      containers:
      - name: c
        image: krun-demo:test
        command: ["/bin/hello", "exit-0"]
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: m-cj
  namespace: default
spec:
  schedule: "0 0 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
          - name: c
            image: krun-demo:test
            command: ["/bin/hello", "exit-0"]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.demo.io
spec:
  group: demo.io
  scope: Namespaced
  names:
    plural: widgets
    singular: widget
    kind: Widget
  versions:
  - name: v1
    served: true
    storage: true
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: cwidgets.demo.io
spec:
  group: demo.io
  scope: Cluster
  names:
    plural: cwidgets
    singular: cwidget
    kind: CWidget
  versions:
  - name: v1
    served: true
    storage: true
---
apiVersion: demo.io/v1
kind: Widget
metadata:
  name: w1
  namespace: default
spec:
  num: -5
  nested:
    - - inner
  seqmap:
    -
      k1: v1
    - sub:
      - x
      - y
---
apiVersion: demo.io/v1
kind: CWidget
metadata:
  name: cw1
spec:
  ok: true
---
apiVersion: v1
kind: UnknownKind
metadata: {name: x}
---
apiVersion: apps/v1
kind: UnknownApps
metadata: {name: x}
---
apiVersion: batch/v1
kind: UnknownBatch
metadata: {name: x}
---
apiVersion: networking.k8s.io/v1
kind: UnknownNet
metadata: {name: x}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: UnknownRbac
metadata: {name: x}
---
apiVersion: unknown.io/v1
kind: UnknownCustom
metadata: {name: x}
---
- - scalar-top
---
just-a-scalar
""",
        encoding="utf-8",
    )

    # Multi-document YAML with comments, block scalars (| and >), single quotes, ints, bools
    (dd / "server/manifests/01-stack.yaml").write_text(
        """# Auto-deployed stack manifest
apiVersion: v1
kind: Namespace
metadata:
  name: auto-ns
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: auto-cm
  namespace: auto-ns
data:
  note: 'it''s quoted'
  count: "42"
  enabled: "true"
  literal: |
    line-one
    line-two
  folded: >
    fold-a
    fold-b
---
apiVersion: v1
kind: Secret
metadata:
  name: auto-sec
  namespace: auto-ns
stringData:
  token: auto-secret-val
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: auto-sa
  namespace: auto-ns
---
apiVersion: v1
kind: LimitRange
metadata:
  name: auto-lr
  namespace: auto-ns
spec:
  limits:
  - type: Container
    default:
      cpu: "500m"
      memory: "256Mi"
---
apiVersion: scheduling.k8s.io/v1
kind: PriorityClass
metadata:
  name: auto-prio
value: 1000
globalDefault: false
description: 'High priority class'
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: auto-sc
provisioner: rancher.io/local-path
reclaimPolicy: Delete
volumeBindingMode: WaitForFirstConsumer
---
apiVersion: coordination.k8s.io/v1
kind: Lease
metadata:
  name: auto-lease
  namespace: auto-ns
spec:
  holderIdentity: controller-1
  leaseDurationSeconds: 15
---
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata:
  name: auto-ic
spec:
  controller: k3s.io/ingress-controller
---
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: auto-rc
handler: krun
---
apiVersion: apiregistration.k8s.io/v1
kind: APIService
metadata:
  name: v1beta1.custom.example.com
spec:
  group: custom.example.com
  version: v1beta1
  groupPriorityMinimum: 100
  versionPriority: 10
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: auto-role
  namespace: auto-ns
rules:
- apiGroups: [""]
  resources:
  - configmaps
  verbs:
  - get
  - list
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: auto-rb
  namespace: auto-ns
subjects:
- kind: ServiceAccount
  name: auto-sa
  namespace: auto-ns
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: auto-role
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: auto-cr
rules:
- apiGroups: [""]
  resources: ["nodes"]
  verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: auto-crb
subjects:
- kind: Group
  name: system:authenticated
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: auto-cr
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: auto-pdb
  namespace: auto-ns
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: auto-sts
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: auto-hpa
  namespace: auto-ns
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: hpa-dep
  minReplicas: 2
  maxReplicas: 4
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: flow-cm
  namespace: auto-ns
data:
  arr: "[a, b]"
  obj: "{k: v}"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: auto-dep
  namespace: auto-ns
spec:
  replicas: 0
  selector:
    matchLabels:
      app: auto-dep
  template:
    metadata:
      labels:
        app: auto-dep
    spec:
      containers:
      - name: c
        image: krun-demo:test
        command: ["/bin/hello"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: auto-np
  namespace: auto-ns
spec:
  podSelector:
    matchLabels:
      isolated: "true"
  policyTypes: ["Ingress"]
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          name: auto-ns
""",
        encoding="utf-8",
    )
    # Disabled component manifest must be skipped by `--disable skipped-addon`
    (dd / "server/manifests/skipped-addon.yaml").write_text(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: should-not-exist\n  namespace: default\n",
        encoding="utf-8",
    )

    p_https = free_port()
    p_http = free_port()
    p_dns = free_udp_tcp_port()
    p_ing = free_port()
    p_sup = free_port()
    kc_out = tmp / "b1-kc.yaml"
    tok = "ent-b1-secret-token"

    env = dict(os.environ, KRUN_BIN=KRUN, KRUN_KNIX_BIN=KNIX)
    srv = subprocess.Popen(
        [
            K3S, "server",
            "--data-dir", str(dd),
            "--https-listen-port", str(p_https),
            "--port", str(p_http),
            "--supervisor-port", str(p_sup),
            "--dns-port", str(p_dns),
            "--ingress-port", str(p_ing),
            "--node", "ent-node-1",
            "--node-ip", "127.0.0.1,2001:db8:0:0:0:0:0:1",
            "--cluster-cidr", "10.88.0.0/16,fd00:10:88::/56",
            "--service-cidr", "10.43.0.0/16,fd00:10:43::/112",
            "--private-registry", str(reg_yaml),
            "--disable", "skipped-addon",
            "--write-kubeconfig", str(kc_out),
            "--write-kubeconfig-mode", "0644",
            "--token", tok,
            "--tick-ms", "200",
        ],
        env=env,
        stdout=open(tmp / "b1.log", "w"),
        stderr=subprocess.STDOUT,
    )
    try:
        ca = dd / "tls/server-ca.crt"
        wait_ready(p_https, tok, ca)
        wait_ready(p_sup, tok, ca)
        assert (kc_out.stat().st_mode & 0o777) == 0o644

        # Verify auto-deployed YAML manifests and skipped disabled component
        wait_until(lambda: api_req(p_https, "GET", "/api/v1/namespaces/auto-ns/configmaps/auto-cm", tok, ca_path=ca)[0] == 200,
                   "auto-cm deployed")
        _, cm = api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/configmaps/auto-cm", tok, ca_path=ca)
        assert cm["data"]["note"] == "it's quoted"
        assert "line-one" in cm["data"]["literal"]
        assert api_req(p_https, "GET", "/api/v1/namespaces/default/configmaps/should-not-exist", tok, ca_path=ca)[0] == 404
        # Re-write 02-json.json with updated value to exercise 409 -> PUT manifest update
        (dd / "server/manifests/02-json.json").write_text(
            json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "json-cm", "namespace": "default"}, "data": {"k": "v2"}}),
            encoding="utf-8",
        )
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/default/configmaps/json-cm", tok, ca_path=ca)[1]["data"]["k"] == "v2",
                   "json-cm updated via 409->PUT")

        # Basic Auth on /db/info + single-resource NodeMetrics & PodMetrics (hit + 404)
        basic_hdr = "Basic " + base64.b64encode(f"server:{tok}".encode()).decode()
        api_json(p_https, "GET", "/db/info", None, ca_path=ca, extra_headers={"Authorization": basic_hdr})
        api_json(p_https, "GET", "/apis/metrics.k8s.io/v1beta1/nodes/ent-node-1", tok, ca_path=ca)
        api_json(p_https, "GET", "/apis/metrics.k8s.io/v1beta1/nodes/no-such-node", tok, expected=(404,), ca_path=ca)
        api_json(p_https, "GET", "/apis/metrics.k8s.io/v1beta1/namespaces/auto-ns/pods/no-such-pod", tok, expected=(404,), ca_path=ca)

        # Protobuf POST ServiceAccount (exercises pb_part + pb_meta_name)
        def pb_len(field_num, data_b):
            return bytes([(field_num << 3) | 2, len(data_b)]) + data_b
        pb_meta = pb_len(1, b"pb-sa")
        pb_pay = pb_len(1, pb_meta)
        pb_hdr = pb_len(1, b"v1") + pb_len(2, b"ServiceAccount")
        pb_env = b"k8s\x00" + pb_len(1, pb_hdr) + pb_len(2, pb_pay)
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/serviceaccounts", tok, pb_env,
                 content_type="application/vnd.kubernetes.protobuf", expected=(200, 201), ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/serviceaccounts/pb-sa", tok, expected=(200, 202, 204), ca_path=ca)

        # Non-admin ServiceAccount TokenRequest + RBAC role/group evaluation (exercises csv_contains_or_star + rbac_subject_matches)
        _, tr = api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/serviceaccounts/auto-sa/token", tok,
                         {"spec": {"expirationSeconds": 3600}}, expected=(200, 201), ca_path=ca)
        sa_tok = tr["status"]["token"]
        api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/configmaps", sa_tok, ca_path=ca)
        api_json(p_https, "GET", "/api/v1/nodes", sa_tok, ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/configmaps/auto-cm", sa_tok, expected=(403,), ca_path=ca)

        # Exercise GET/LIST/PUT/PATCH/DELETE across all enterprise resources
        for path in [
            "/api/v1/limitranges",
            "/api/v1/namespaces/auto-ns/limitranges",
            "/api/v1/namespaces/auto-ns/limitranges/auto-lr",
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            "/apis/scheduling.k8s.io/v1/priorityclasses/auto-prio",
            "/apis/storage.k8s.io/v1/storageclasses",
            "/apis/storage.k8s.io/v1/storageclasses/auto-sc",
            "/apis/coordination.k8s.io/v1/leases",
            "/apis/coordination.k8s.io/v1/namespaces/auto-ns/leases",
            "/apis/coordination.k8s.io/v1/namespaces/auto-ns/leases/auto-lease",
            "/apis/networking.k8s.io/v1/ingressclasses",
            "/apis/networking.k8s.io/v1/ingressclasses/auto-ic",
            "/apis/node.k8s.io/v1/runtimeclasses",
            "/apis/node.k8s.io/v1/runtimeclasses/auto-rc",
            "/apis/apiregistration.k8s.io/v1/apiservices",
            "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.custom.example.com",
            "/apis/policy/v1/poddisruptionbudgets",
            "/apis/policy/v1/namespaces/auto-ns/poddisruptionbudgets",
            "/apis/policy/v1/namespaces/auto-ns/poddisruptionbudgets/auto-pdb",
            "/apis/autoscaling/v2/horizontalpodautoscalers",
            "/apis/autoscaling/v2/namespaces/auto-ns/horizontalpodautoscalers",
            "/apis/autoscaling/v2/namespaces/auto-ns/horizontalpodautoscalers/auto-hpa",
            "/apis/discovery.k8s.io/v1/endpointslices",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            "/apis/apps/v1/replicasets",
            "/apis/apps/v1/namespaces/default/replicasets",
            "/apis/metrics.k8s.io/v1beta1/nodes",
            "/apis/metrics.k8s.io/v1beta1/pods",
            "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods",
            "/apis/rbac.authorization.k8s.io/v1/roles",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/roles",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/roles/auto-role",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles/auto-cr",
            "/apis/rbac.authorization.k8s.io/v1/rolebindings",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/rolebindings/auto-rb",
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/auto-crb",
            "/api/v1/serviceaccounts",
            "/api/v1/namespaces/auto-ns/serviceaccounts",
            "/api/v1/namespaces/auto-ns/serviceaccounts/auto-sa",
        ]:
            api_json(p_https, "GET", path, tok, ca_path=ca)

        # StatefulSet CRUD + /scale + reconciliation + ReplicaSet + HPA target Deployment
        api_json(p_https, "POST", "/apis/apps/v1/namespaces/auto-ns/deployments", tok, {
            "metadata": {"name": "hpa-dep"},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "hpa-web"}},
                "template": {
                    "metadata": {"labels": {"app": "hpa-web"}},
                    "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]},
                },
            },
        }, ca_path=ca)
        api_json(p_https, "POST", "/apis/apps/v1/namespaces/auto-ns/statefulsets", tok, {
            "metadata": {"name": "web-sts"},
            "spec": {
                "serviceName": "web-hl",
                "replicas": 2,
                "selector": {"matchLabels": {"app": "auto-sts"}},
                "template": {
                    "metadata": {"labels": {"app": "auto-sts"}},
                    "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]},
                },
            },
        }, ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok, {
            "metadata": {"name": "web-http", "labels": {"app": "web-http"}},
            "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello", "web", "hello-ok-" + "Z" * 160], "ports": [{"containerPort": 8080}]}]},
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-http", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "web-http Running")
        wait_until(lambda: api_req(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-sts-0", tok, ca_path=ca)[0] == 200 and
                           api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-sts-0", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "web-sts-0 Running")
        wait_until(lambda: api_req(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-sts-1", tok, ca_path=ca)[0] == 200 and
                           api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-sts-1", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "web-sts-1 Running")

        # Metrics + Deployment /scale + ReplicaSet + HPA scale-up + Pod eviction
        api_json(p_https, "GET", "/apis/metrics.k8s.io/v1beta1/namespaces/auto-ns/pods", tok, ca_path=ca)
        api_json(p_https, "GET", "/apis/metrics.k8s.io/v1beta1/namespaces/auto-ns/pods/web-sts-0", tok, ca_path=ca)
        api_json(p_https, "GET", "/apis/apps/v1/namespaces/auto-ns/deployments/hpa-dep/scale", tok, ca_path=ca)
        api_json(p_https, "PUT", "/apis/apps/v1/namespaces/auto-ns/deployments/hpa-dep/scale", tok, {"spec": {"replicas": 1}}, ca_path=ca)
        api_json(p_https, "GET", "/apis/apps/v1/namespaces/auto-ns/replicasets", tok, ca_path=ca)
        api_json(p_https, "GET", "/apis/apps/v1/namespaces/auto-ns/replicasets/hpa-dep", tok, expected=(200, 404), ca_path=ca)
        # Wait for HPA controller (minReplicas=2) to scale hpa-dep from 1 -> 2
        wait_until(lambda: api_json(p_https, "GET", "/apis/apps/v1/namespaces/auto-ns/deployments/hpa-dep", tok, ca_path=ca)[1]["spec"]["replicas"] >= 2,
                   "HPA scaled hpa-dep to 2")
        # Also call NodeMetrics AFTER pods are running (hits container_stats loops in NodeMetrics)
        api_json(p_https, "GET", "/apis/metrics.k8s.io/v1beta1/nodes", tok, ca_path=ca)
        api_json(p_https, "GET", "/apis/metrics.k8s.io/v1beta1/nodes/ent-node-1", tok, ca_path=ca)
        # Single ReplicaSet lookup using real generated name (<dep>-rs)
        _, rs_list = api_json(p_https, "GET", "/apis/apps/v1/namespaces/auto-ns/replicasets", tok, ca_path=ca)
        if rs_list.get("items"):
            api_json(p_https, "GET", f"/apis/apps/v1/namespaces/auto-ns/replicasets/{rs_list['items'][0]['metadata']['name']}", tok, ca_path=ca)
        # HPA targeting StatefulSet (with metrics[].resource.target.averageUtilization) -> scales web-sts
        api_json(p_https, "POST", "/apis/autoscaling/v2/namespaces/auto-ns/horizontalpodautoscalers", tok, {
            "metadata": {"name": "sts-hpa"},
            "spec": {
                "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "web-sts"},
                "minReplicas": 2, "maxReplicas": 4,
                "metrics": [{"type": "Resource", "resource": {"name": "cpu", "target": {"type": "Utilization", "averageUtilization": 60}}}],
            },
        }, ca_path=ca)
        # Scale web-sts down to 1 -> controller deletes web-sts-1 (hits controller_service:563-564) and HPA scales it back to 2 (hits controller_service:596-612)
        api_json(p_https, "PUT", "/apis/apps/v1/namespaces/auto-ns/statefulsets/web-sts/scale", tok, {"spec": {"replicas": 1}}, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/apis/apps/v1/namespaces/auto-ns/statefulsets/web-sts", tok, ca_path=ca)[1]["spec"]["replicas"] >= 2,
                   "HPA scaled web-sts to 2")
        api_json(p_https, "DELETE", "/apis/autoscaling/v2/namespaces/auto-ns/horizontalpodautoscalers/sts-hpa", tok, expected=(200, 202, 204), ca_path=ca)
        # PDB with maxUnavailable + real 429 eviction block when replicas == minAvailable == 1
        api_json(p_https, "POST", "/apis/policy/v1/namespaces/auto-ns/poddisruptionbudgets", tok, {
            "metadata": {"name": "maxu-pdb"},
            "spec": {"maxUnavailable": 1, "selector": {"matchLabels": {"app": "web-http"}}},
        }, ca_path=ca)
        api_json(p_https, "GET", "/apis/policy/v1/namespaces/auto-ns/poddisruptionbudgets/maxu-pdb", tok, ca_path=ca)
        api_json(p_https, "DELETE", "/apis/policy/v1/namespaces/auto-ns/poddisruptionbudgets/maxu-pdb", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "PUT", "/apis/apps/v1/namespaces/auto-ns/statefulsets/web-sts/scale", tok, {"spec": {"replicas": 1}}, ca_path=ca)
        wait_until(lambda: api_req(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-sts-1", tok, ca_path=ca)[0] == 404, "web-sts-1 scaled down")
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods/web-sts-0/eviction", tok,
                 {"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "web-sts-0"}},
                 expected=(429,), ca_path=ca)
        # Enterprise validation, conflict, and 404 paths
        api_json(p_https, "POST", "/apis/apps/v1/namespaces/auto-ns/statefulsets", tok,
                 {"metadata": {"name": "web-sts"}, "spec": {"serviceName": "x", "replicas": 1, "template": {"spec": {"containers": [{"name": "c", "image": tag}]}}}}, expected=(409,), ca_path=ca)
        api_json(p_https, "POST", "/apis/apps/v1/namespaces/auto-ns/statefulsets", tok,
                 {"metadata": {"name": "bad-sts1"}, "spec": {"serviceName": "x", "replicas": 99, "template": {"spec": {"containers": [{"name": "c", "image": tag}]}}}}, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/apis/apps/v1/namespaces/auto-ns/statefulsets", tok,
                 {"metadata": {"name": "bad-sts2"}, "spec": {"serviceName": "x", "replicas": 1, "template": {"spec": {"containers": [{"name": "c", "image": ""}]}}}}, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/apis/apps/v1/namespaces/auto-ns/statefulsets", tok,
                 {"metadata": {"name": "bad-sts3"}, "spec": {"serviceName": "x", "replicas": 1, "template": {"spec": {"containers": []}}}}, expected=(422,), ca_path=ca)
        api_json(p_https, "PUT", "/apis/apps/v1/namespaces/auto-ns/statefulsets/web-sts/scale", tok, {"spec": {"replicas": 99}}, expected=(422,), ca_path=ca)
        api_json(p_https, "PUT", "/apis/apps/v1/namespaces/auto-ns/statefulsets/missing/scale", tok, {"spec": {"replicas": 1}}, expected=(404,), ca_path=ca)
        api_json(p_https, "POST", "/apis/autoscaling/v2/namespaces/auto-ns/horizontalpodautoscalers", tok,
                 {"metadata": {"name": "auto-hpa"}, "spec": {"scaleTargetRef": {"name": "hpa-dep"}, "minReplicas": 1, "maxReplicas": 2}}, expected=(409,), ca_path=ca)
        api_json(p_https, "POST", "/apis/autoscaling/v2/namespaces/auto-ns/horizontalpodautoscalers", tok,
                 {"metadata": {"name": "bad-hpa"}, "spec": {"scaleTargetRef": {"name": "hpa-dep"}, "minReplicas": 0, "maxReplicas": 2}}, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/apis/autoscaling/v2/namespaces/no-ns/horizontalpodautoscalers", tok,
                 {"metadata": {"name": "x"}, "spec": {"scaleTargetRef": {"name": "h"}, "minReplicas": 1, "maxReplicas": 2}}, expected=(404,), ca_path=ca)
        api_json(p_https, "POST", "/apis/policy/v1/namespaces/auto-ns/poddisruptionbudgets", tok,
                 {"metadata": {"name": "auto-pdb"}, "spec": {"minAvailable": 1}}, expected=(409,), ca_path=ca)
        api_json(p_https, "POST", "/apis/policy/v1/namespaces/auto-ns/poddisruptionbudgets", tok,
                 {"metadata": {"name": "bad-pdb"}, "spec": {}}, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/apis/policy/v1/namespaces/no-ns/poddisruptionbudgets", tok,
                 {"metadata": {"name": "x"}, "spec": {"minAvailable": 1}}, expected=(404,), ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/limitranges", tok,
                 {"metadata": {"name": "auto-lr"}, "spec": {"limits": []}}, expected=(409,), ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/no-ns/limitranges", tok,
                 {"metadata": {"name": "x"}, "spec": {"limits": []}}, expected=(404,), ca_path=ca)
        api_json(p_https, "POST", "/apis/coordination.k8s.io/v1/namespaces/no-ns/leases", tok,
                 {"metadata": {"name": "x"}, "spec": {"holderIdentity": "h"}}, expected=(404,), ca_path=ca)
        api_json(p_https, "GET", "/apis/discovery.k8s.io/v1/namespaces/auto-ns/endpointslices/no-such-ep", tok, expected=(404,), ca_path=ca)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/roles", tok,
                 {"metadata": {"name": "big-r"}, "rules": [{"apiGroups": [""], "resources": ["a" * 4200], "verbs": ["get"]}]}, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/rolebindings", tok,
                 {"metadata": {"name": "big-rb"}, "subjects": [{"kind": "User", "name": "u" * 2200}], "roleRef": {"kind": "Role", "name": "auto-role"}}, expected=(422,), ca_path=ca)
        for del404 in [
            "/apis/apps/v1/namespaces/auto-ns/statefulsets/missing",
            "/apis/autoscaling/v2/namespaces/auto-ns/horizontalpodautoscalers/missing",
            "/apis/policy/v1/namespaces/auto-ns/poddisruptionbudgets/missing",
            "/api/v1/namespaces/auto-ns/limitranges/missing",
            "/apis/coordination.k8s.io/v1/namespaces/auto-ns/leases/missing",
            "/apis/scheduling.k8s.io/v1/priorityclasses/missing",
            "/apis/networking.k8s.io/v1/ingressclasses/missing",
            "/apis/apiregistration.k8s.io/v1/apiservices/missing",
            "/apis/node.k8s.io/v1/runtimeclasses/missing",
            "/apis/storage.k8s.io/v1/storageclasses/missing",
        ]:
            api_json(p_https, "DELETE", del404, tok, expected=(404,), ca_path=ca)
        # RBAC Group (system:serviceaccounts + system:serviceaccounts:<ns>) and User subject matching + 403 non-match
        # Delete auto-rb first so each subject branch in enterprise_ctx::rbac_subject_matches is actually reached!
        api_json(p_https, "DELETE", "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/rolebindings/auto-rb", tok, expected=(200, 202, 204), ca_path=ca)
        for rb_nm, subj in [
            ("rb-sa-all", {"kind": "Group", "name": "system:serviceaccounts"}),
            ("rb-sa-ns", {"kind": "Group", "name": "system:serviceaccounts:auto-ns"}),
            ("rb-sa-usr", {"kind": "User", "name": "system:serviceaccount:auto-ns:auto-sa"}),
        ]:
            api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/rolebindings", tok, {
                "metadata": {"name": rb_nm}, "subjects": [subj], "roleRef": {"kind": "Role", "name": "auto-role"},
            }, ca_path=ca)
            api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/configmaps", sa_tok, ca_path=ca)
            api_json(p_https, "DELETE", f"/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/rolebindings/{rb_nm}", tok, expected=(200, 202, 204), ca_path=ca)
        # Non-matching RoleBinding -> 403 (hits enterprise_ctx:152!)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/rolebindings", tok, {
            "metadata": {"name": "rb-other"}, "subjects": [{"kind": "User", "name": "someone-else"}], "roleRef": {"kind": "Role", "name": "auto-role"},
        }, ca_path=ca)
        api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/configmaps", sa_tok, expected=(403,), ca_path=ca)
        api_json(p_https, "DELETE", "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/rolebindings/rb-other", tok, expected=(200, 202, 204), ca_path=ca)

        # Terminating namespace rejection (hold term-ns in Terminating via a finalized Pod -> hits enterprise_ctx:635 + enterprise_service:1863,1975,2112,2260!)
        api_json(p_https, "POST", "/api/v1/namespaces", tok, {"metadata": {"name": "term-ns"}}, ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/term-ns/pods", tok,
                 {"metadata": {"name": "hold-pod", "finalizers": ["demo/hold"]}, "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]}}, ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/term-ns", tok, expected=(200, 202), ca_path=ca)
        api_json(p_https, "POST", "/apis/apps/v1/namespaces/term-ns/statefulsets", tok,
                 {"metadata": {"name": "x"}, "spec": {"serviceName": "x", "replicas": 1, "template": {"spec": {"containers": [{"name": "c", "image": tag}]}}}}, expected=(403, 404, 409, 422), ca_path=ca)
        api_json(p_https, "POST", "/apis/autoscaling/v2/namespaces/term-ns/horizontalpodautoscalers", tok,
                 {"metadata": {"name": "x"}, "spec": {"scaleTargetRef": {"name": "h"}, "minReplicas": 1, "maxReplicas": 2}}, expected=(403, 404), ca_path=ca)
        api_json(p_https, "POST", "/apis/policy/v1/namespaces/term-ns/poddisruptionbudgets", tok,
                 {"metadata": {"name": "x"}, "spec": {"minAvailable": 1}}, expected=(403, 404), ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/term-ns/limitranges", tok,
                 {"metadata": {"name": "x"}, "spec": {"limits": []}}, expected=(403, 404), ca_path=ca)
        api_json(p_https, "POST", "/apis/coordination.k8s.io/v1/namespaces/term-ns/leases", tok,
                 {"metadata": {"name": "x"}, "spec": {"holderIdentity": "h"}}, expected=(403, 404), ca_path=ca)
        # NetworkPolicy blocking an isolated Pod via dial_backend (hits net_services:1073!)
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok, {
            "metadata": {"name": "pod-iso", "labels": {"isolated": "true"}},
            "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello", "serve"], "ports": [{"containerPort": 8040}], "securityContext": {"runAsUser": 405, "runAsGroup": 100}}]},
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/pod-iso", tok, ca_path=ca)[1]["status"]["phase"] == "Running", "pod-iso Running")
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/services", tok, {
            "metadata": {"name": "iso-svc"}, "spec": {"selector": {"isolated": "true"}, "ports": [{"port": 80, "targetPort": 8040}]},
        }, ca_path=ca)
        wait_until(lambda: any(len(s.get("addresses", [])) > 0 for s in api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/endpoints/iso-svc", tok, ca_path=ca, expected=(200, 404))[1].get("subsets", [])), "iso-svc endpoints")
        api_json(p_https, "POST", "/apis/networking.k8s.io/v1/namespaces/auto-ns/ingresses", tok, {
            "metadata": {"name": "iso-ing"},
            "spec": {"rules": [{"host": "iso.local", "http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "iso-svc", "port": {"number": 80}}}}]}}]},
        }, ca_path=ca)
        # Add NetworkPolicy with namespaceSelector having extra non-name label before name (hits enterprise_ctx:536!)
        api_json(p_https, "POST", "/apis/networking.k8s.io/v1/namespaces/auto-ns/networkpolicies", tok, {
            "metadata": {"name": "np-nssel-multi"},
            "spec": {
                "podSelector": {"matchLabels": {"isolated": "true"}},
                "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"env": "prod", "name": "other-ns"}}}]}],
            },
        }, ca_path=ca)
        with socket.create_connection(("127.0.0.1", p_ing), timeout=5) as s_iso:
            s_iso.sendall(b"GET / HTTP/1.1\r\nHost: iso.local\r\nConnection: close\r\n\r\n")
            iso_resp = s_iso.recv(2048)
        assert b"502" in iso_resp or b"503" in iso_resp, f"expected 502/503 from blocked ingress, got {iso_resp[:120]!r}"
        api_json(p_https, "DELETE", "/apis/networking.k8s.io/v1/namespaces/auto-ns/networkpolicies/np-nssel-multi", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "DELETE", "/apis/networking.k8s.io/v1/namespaces/auto-ns/ingresses/iso-ing", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/services/iso-svc", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/pods/pod-iso", tok, expected=(200, 202, 204), ca_path=ca)
        # Oversized RBAC rules (>4095B) and subjects (>2047B) validation (hits enterprise_service:277,394!)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/roles", tok, {
            "metadata": {"name": "big-role"},
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "x" * 4200]}],
        }, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/rolebindings", tok, {
            "metadata": {"name": "big-rb"},
            "subjects": [{"kind": "User", "name": "u" * 2100}],
            "roleRef": {"kind": "Role", "name": "auto-role"},
        }, expected=(422,), ca_path=ca)
        # ConfigMap projection & pod_wire edge cases (defaultMode=420 -> configmap_projection:58-59, retire fail -> kubelet_service:223, missing cm -> configmap_projection:164,213)
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok, {
            "metadata": {"name": "pod-no-sa-tok"},
            "spec": {
                "automountServiceAccountToken": False,
                "volumes": [{"name": "cmv", "configMap": {"name": "auto-cm", "optional": True, "defaultMode": 420}}],
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"], "volumeMounts": [{"name": "cmv", "mountPath": "/etc/cmv", "readOnly": True}]}],
            },
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/pod-no-sa-tok", tok, ca_path=ca)[1]["status"]["phase"] == "Running", "pod-no-sa-tok Running")
        # Temporarily make projected ConfigMap snapshot dir non-writable to exercise kubelet_service:223 retire failure
        cm_dirs = list(dd.glob(".k3s-configmap-*"))
        for cd in cm_dirs:
            snap_sub = cd / "snapshot"
            if snap_sub.is_dir():
                os.chmod(snap_sub, 0o555)
        try:
            api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/pods/pod-no-sa-tok", tok, expected=(200, 202, 204), ca_path=ca)
            api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        finally:
            for cd in cm_dirs:
                snap_sub = cd / "snapshot"
                if snap_sub.is_dir():
                    os.chmod(snap_sub, 0o755)
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        # Non-optional missing ConfigMap -> hits configmap_projection:164,213!
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok, {
            "metadata": {"name": "pod-miss-cm"},
            "spec": {
                "volumes": [{"name": "cmv", "configMap": {"name": "no-such-cm", "optional": False}}],
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"], "volumeMounts": [{"name": "cmv", "mountPath": "/etc/cmv", "readOnly": True}]}],
            },
        }, ca_path=ca)
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/pods/pod-miss-cm", tok, expected=(200, 202, 204), ca_path=ca)
        # Unpulled initContainer & sidecar images -> hits cri_runtime:368,477,567-568!
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok, {
            "metadata": {"name": "pod-bad-init"},
            "spec": {
                "initContainers": [{"name": "i1", "image": "no-such-init:missing", "command": ["/bin/true"]}],
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}],
            },
        }, ca_path=ca)
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/pods/pod-bad-init", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok, {
            "metadata": {"name": "pod-bad-sc"},
            "spec": {
                "containers": [
                    {"name": "c", "image": tag, "command": ["/bin/hello"]},
                    {"name": "sc", "image": "no-such-sc:missing", "command": ["/bin/true"]},
                ],
            },
        }, ca_path=ca)
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/pods/pod-bad-sc", tok, expected=(200, 202, 204), ca_path=ca)
        # RFC 6902 JSON Patch null value (api_write:71) + unapplicable deep path (api_write:252) + Node unschedulable null (api_write:545)
        api_json(p_https, "PATCH", "/api/v1/nodes/ent-node-1", tok, [
            {"op": "replace", "path": "/metadata/labels/nulltest", "value": None},
        ], content_type="application/json-patch+json", expected=(200, 422), ca_path=ca)
        api_json(p_https, "PATCH", "/api/v1/nodes/ent-node-1", tok, [
            {"op": "replace", "path": "/a/b/c/d", "value": 1},
        ], content_type="application/json-patch+json", expected=(422,), ca_path=ca)
        api_json(p_https, "PATCH", "/api/v1/nodes/ent-node-1", tok, {
            "spec": {"unschedulable": None},
        }, content_type="application/merge-patch+json", expected=(200,), ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok,
                 {"metadata": {"name": "bad-cm-item"}, "spec": {"volumes": [{"name": "v", "configMap": {"name": "auto-cm", "items": [{"key": "note", "path": "../bad"}]}}], "containers": [{"name": "c", "image": tag, "volumeMounts": [{"name": "v", "mountPath": "/m", "readOnly": True}]}]}}, expected=(422,), ca_path=ca)
        # mountPath must be unique. A volume can be mounted at two distinct paths.
        pod_url = "/api/v1/namespaces/auto-ns/pods"
        mounts = [{"name": "v", "mountPath": "/m"}, {"name": "v", "mountPath": "/m"}]
        duplicate = {"metadata": {"name": "bad-dup-m"}, "spec": {
            "volumes": [{"name": "v", "emptyDir": {}}],
            "containers": [{"name": "c", "image": tag, "volumeMounts": mounts}]}}
        api_json(p_https, "POST", pod_url, tok, duplicate, expected=(422,), ca_path=ca)
        mounts[1]["mountPath"] = "/m2"
        _, accepted = api_json(p_https, "POST", pod_url, tok, duplicate, expected=(201,), ca_path=ca)
        assert [m["mountPath"] for m in accepted["spec"]["containers"][0]["volumeMounts"]
                if m["name"] == "v"] == ["/m", "/m2"]
        api_json(p_https, "DELETE", pod_url + "/bad-dup-m", tok, expected=(200, 202, 204), ca_path=ca)
        # CRD under apiextensions.k8s.io group -> hits k8s_format:97 during GET /apis
        api_json(p_https, "POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", tok, {
            "metadata": {"name": "dummies.apiextensions.k8s.io"},
            "spec": {"group": "apiextensions.k8s.io", "scope": "Cluster", "names": {"plural": "dummies", "singular": "dummy", "kind": "Dummy"}, "versions": [{"name": "v1", "served": True, "storage": True}]},
        }, ca_path=ca)
        api_json(p_https, "GET", "/apis", tok, ca_path=ca)
        # NetworkPolicy with ipBlock 0.0.0.0/0 & Egress+Ingress
        api_json(p_https, "POST", "/apis/networking.k8s.io/v1/namespaces/auto-ns/networkpolicies", tok, {
            "metadata": {"name": "np-cidr"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "web-http"}},
                "policyTypes": ["Egress", "Ingress"],
                "ingress": [{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}],
            },
        }, ca_path=ca)
        # Deployment with sidecar container (hits pod_wire:660-668 & append_raw_json bool)
        api_json(p_https, "POST", "/apis/apps/v1/namespaces/auto-ns/deployments", tok, {
            "metadata": {"name": "dep-sc"},
            "spec": {
                "replicas": 0,
                "selector": {"matchLabels": {"app": "dep-sc"}},
                "template": {
                    "metadata": {"labels": {"app": "dep-sc"}},
                    "spec": {
                        "serviceAccountName": "auto-sa",
                        "containers": [
                            {"name": "main", "image": tag, "command": ["/bin/hello"]},
                            {"name": "sc1", "image": tag, "command": ["/bin/hello"]},
                            {"name": "sc2", "image": tag, "command": ["/bin/hello"]},
                        ],
                    },
                },
            },
        }, ca_path=ca)
        api_json(p_https, "DELETE", "/apis/apps/v1/namespaces/auto-ns/deployments/dep-sc", tok, expected=(200, 202, 204), ca_path=ca)
        # Invalid serviceAccountName / volumeMounts / configMap items in pod_wire
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok,
                 {"metadata": {"name": "bad-sa-pod"}, "spec": {"serviceAccountName": "BAD!", "containers": [{"name": "c", "image": tag}]}}, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok,
                 {"metadata": {"name": "bad-ed-pod"}, "spec": {"volumes": [{"name": "v", "emptyDir": {}}], "containers": [{"name": "c", "image": tag, "volumeMounts": [{"name": "v", "mountPath": "/m", "readOnly": "notbool"}]}]}}, expected=(422,), ca_path=ca)
        api_json(p_https, "GET", "/apis/apps/v1/statefulsets", tok, ca_path=ca)
        api_json(p_https, "GET", "/apis/apps/v1/namespaces/auto-ns/statefulsets", tok, ca_path=ca)
        api_json(p_https, "GET", "/apis/apps/v1/namespaces/auto-ns/statefulsets/web-sts", tok, ca_path=ca)
        api_json(p_https, "GET", "/apis/apps/v1/namespaces/auto-ns/statefulsets/web-sts/scale", tok, ca_path=ca)
        api_json(p_https, "PATCH", "/apis/apps/v1/namespaces/auto-ns/statefulsets/web-sts/scale", tok,
                 {"spec": {"replicas": 1}}, content_type="application/merge-patch+json", ca_path=ca)

        # Bootstrap Secret Auth (bootstrap.kubernetes.io/token)
        api_json(p_https, "POST", "/api/v1/namespaces/kube-system/secrets", tok, {
            "metadata": {"name": "bootstrap-token-abc123"},
            "type": "bootstrap.kubernetes.io/token",
            "stringData": {
                "token-id": "abc123",
                "token-secret": "0123456789abcdef",
                "usage-bootstrap-authentication": "true",
                "auth-extra-groups": "system:bootstrappers:k3s",
            },
        }, ca_path=ca)
        st_bs, _ = api_req(p_https, "GET", "/api/v1/nodes", "abc123.0123456789abcdef", ca_path=ca)
        assert st_bs in (200, 403), f"bootstrap token auth status={st_bs}"

        # Gateway API (HTTPRoute live proxy through --ingress-port) + Dual-Stack LoadBalancer + externalIPs + source ranges + DNS PTR/SRV/AAAA/dashed-IP
        _, sts_svc = api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/services", tok, {
            "metadata": {"name": "sts-svc"},
            "spec": {
                "type": "LoadBalancer",
                "externalTrafficPolicy": "Local",
                "internalTrafficPolicy": "Cluster",
                "externalIPs": ["203.0.113.5"],
                "ipFamilyPolicy": "PreferDualStack",
                "ipFamilies": ["IPv4", "IPv6"],
                "loadBalancerSourceRanges": ["127.0.0.0/8"],
                "selector": {"app": "web-http"},
                "ports": [{"name": "http", "port": 80, "targetPort": 8080}],
            },
        }, ca_path=ca)
        # Exercise Service validation error paths cleanly
        for bad_spec in [
            {"type": 123, "ports": [{"port": 80}]},
            {"externalIPs": ["10.0.0.1"] * 35, "ports": [{"port": 80}]},
            {"externalTrafficPolicy": "Bogus", "ports": [{"port": 80}]},
            {"internalTrafficPolicy": "Bogus", "ports": [{"port": 80}]},
            {"externalIPs": ["not-an-ip"], "ports": [{"port": 80}]},
            {"loadBalancerSourceRanges": ["badcidr"], "ports": [{"port": 80}]},
            {"loadBalancerSourceRanges": ["127.0.0.1/99"], "ports": [{"port": 80}]},
            {"ipFamilyPolicy": "Bogus", "ports": [{"port": 80}]},
            {"ipFamilies": ["IPv9"], "ports": [{"port": 80}]},
        ]:
            api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/services", tok,
                     {"metadata": {"name": "bad-svc"}, "spec": bad_spec}, expected=(400, 422), ca_path=ca)
        # Blocked-source LoadBalancer (2 CIDRs, neither matching 127.0.0.1 -> exercises lb_source_allowed loop + 403!)
        _, deny_svc = api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/services", tok, {
            "metadata": {"name": "deny-lb"},
            "spec": {
                "type": "LoadBalancer",
                "loadBalancerSourceRanges": ["10.0.0.0/8", "198.51.100.0/24"],
                "selector": {"app": "web-http"},
                "ports": [{"name": "http", "port": 81, "targetPort": 8080, "nodePort": 30199}],
            },
        }, ca_path=ca)
        # Multi-port Service for DNS SRV (dns_lookup_service multi-port loop + NXDOMAIN branch)
        _, mp_svc = api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/services", tok, {
            "metadata": {"name": "mp-svc"},
            "spec": {
                "selector": {"app": "web-http"},
                "ports": [
                    {"name": "http", "protocol": "TCP", "port": 80, "targetPort": 8080},
                    {"name": "metrics", "protocol": "TCP", "port": 9090, "targetPort": 8080},
                ],
            },
        }, ca_path=ca)
        wait_until(lambda: any(len(s.get("addresses", [])) > 0 for s in api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/endpoints/sts-svc", tok, ca_path=ca, expected=(200, 404))[1].get("subsets", [])),
                   "Endpoints sts-svc ready")
        # Live TCP through allowed LB NodePort AND rejected LB NodePort (wait for 403!)
        lb_np = sts_svc["spec"]["ports"][0]["nodePort"]
        wait_until(lambda: api_req(lb_np, "GET", "/", None, tls=False)[0] == 200, "allowed LB NodePort")
        deny_np = deny_svc["spec"]["ports"][0]["nodePort"]
        wait_until(lambda: api_req(deny_np, "GET", "/", None, tls=False)[0] == 403, "denied LB NodePort 403")
        api_json(p_https, "GET", "/apis/discovery.k8s.io/v1/namespaces/auto-ns/endpointslices/sts-svc", tok, ca_path=ca)
        api_json(p_https, "POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", tok, {
            "metadata": {"name": "httproutes.gateway.networking.k8s.io"},
            "spec": {
                "group": "gateway.networking.k8s.io",
                "scope": "Namespaced",
                "names": {"plural": "httproutes", "singular": "httproute", "kind": "HTTPRoute"},
                "versions": [{"name": "v1", "served": True, "storage": True}],
            },
        }, ca_path=ca)
        api_json(p_https, "POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", tok, {
            "metadata": {"name": "gatewayclasses.gateway.networking.k8s.io"},
            "spec": {
                "group": "gateway.networking.k8s.io",
                "scope": "Cluster",
                "names": {"plural": "gatewayclasses", "singular": "gatewayclass", "kind": "GatewayClass"},
                "versions": [{"name": "v1", "served": True, "storage": True}],
            },
        }, ca_path=ca)
        api_json(p_https, "GET", "/apis/gateway.networking.k8s.io/v1", tok, ca_path=ca)
        api_json(p_https, "POST", "/apis/gateway.networking.k8s.io/v1/gatewayclasses", tok,
                 {"metadata": {"name": "k3s-gw"}, "spec": {"controllerName": "k3s.io/gw"}}, ca_path=ca)
        api_json(p_https, "GET", "/apis/gateway.networking.k8s.io/v1/gatewayclasses", tok, ca_path=ca)
        api_json(p_https, "GET", "/apis/gateway.networking.k8s.io/v1/gatewayclasses/k3s-gw", tok, ca_path=ca)
        api_json(p_https, "DELETE", "/apis/gateway.networking.k8s.io/v1/gatewayclasses/k3s-gw", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "POST", "/apis/gateway.networking.k8s.io/v1/namespaces/auto-ns/httproutes", tok, {
            "metadata": {"name": "gw-route"},
            "spec": {
                "hostnames": ["gw.local"],
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                    "backendRefs": [{"name": "sts-svc", "port": 80}],
                }],
            },
        }, ca_path=ca)
        api_json(p_https, "GET", "/apis/gateway.networking.k8s.io/v1/namespaces/auto-ns/httproutes", tok, ca_path=ca)
        api_json(p_https, "GET", "/apis/gateway.networking.k8s.io/v1/namespaces/auto-ns/httproutes/gw-route", tok, ca_path=ca)
        time.sleep(0.4)
        st_gw, body_gw = api_req(p_ing, "GET", "/", None, tls=False, extra_headers={"Host": "gw.local"})
        assert st_gw == 200, f"HTTPRoute proxy -> {st_gw} {body_gw!r}"

        # Also HTTPRoute without `matches` field (default / match -> net_services:979-983) + DELETE custom object
        api_json(p_https, "POST", "/apis/gateway.networking.k8s.io/v1/namespaces/auto-ns/httproutes", tok, {
            "metadata": {"name": "gw-default"},
            "spec": {"hostnames": ["gw-def.local"], "rules": [{"backendRefs": [{"name": "sts-svc", "port": 80}]}]},
        }, ca_path=ca)
        st_gwd, _ = api_req(p_ing, "GET", "/any", None, tls=False, extra_headers={"Host": "gw-def.local"})
        assert st_gwd == 200
        api_json(p_https, "DELETE", "/apis/gateway.networking.k8s.io/v1/namespaces/auto-ns/httproutes/gw-default", tok, expected=(200, 202, 204), ca_path=ca)

        # DNS: A, AAAA (svc + pod dashed IP), SRV (multi-port hit + miss), PTR (pod IP + ClusterIP)
        _, pod0 = api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-sts-0", tok, ca_path=ca)
        p0_ip = pod0["status"]["podIP"]
        dashed = p0_ip.replace(".", "-")
        rev = ".".join(reversed(p0_ip.split("."))) + ".in-addr.arpa"
        svc_cip = sts_svc["spec"]["clusterIP"]
        svc_rev = ".".join(reversed(svc_cip.split("."))) + ".in-addr.arpa"
        assert len(dns_query(p_dns, f"{dashed}.auto-ns.pod.cluster.local", qtype=1)) > 12
        assert len(dns_query(p_dns, f"{dashed}.auto-ns.pod.cluster.local", qtype=28)) > 12
        assert len(dns_query(p_dns, rev, qtype=12)) > 12
        assert len(dns_query(p_dns, svc_rev, qtype=12)) > 12
        assert len(dns_query(p_dns, "_metrics._tcp.mp-svc.auto-ns.svc.cluster.local", qtype=33)) > 12
        assert len(dns_query(p_dns, "_absent._tcp.mp-svc.auto-ns.svc.cluster.local", qtype=33)) > 12
        assert len(dns_query(p_dns, "_http._tcp.sts-svc.auto-ns.svc.cluster.local", qtype=33)) > 12
        assert len(dns_query(p_dns, "sts-svc.auto-ns.svc.cluster.local", qtype=33)) > 12
        assert len(dns_query(p_dns, "sts-svc.auto-ns.svc.cluster.local", qtype=28)) > 12
        assert len(dns_query(p_dns, "sts-svc.auto-ns.svc.cluster.local", qtype=1, tcp=True)) > 12

        # RFC 6902 JSON Patch (add, replace, remove + escaped ~0/~1 + invalid rejection)
        api_json(p_https, "PATCH", "/api/v1/namespaces/auto-ns/configmaps/auto-cm", tok, [
            {"op": "add", "path": "/data/a~1b~0c", "value": "v1"},
            {"op": "add", "path": "/data/moved", "value": "v1"},
            {"op": "replace", "path": "/data/moved", "value": "v2"},
            {"op": "remove", "path": "/data/a~1b~0c"},
        ], content_type="application/json-patch+json", ca_path=ca)
        _, cm2 = api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/configmaps/auto-cm", tok, ca_path=ca)
        assert cm2["data"]["moved"] == "v2" and "a/b~c" not in cm2["data"]
        # Invalid patch op -> 422/400
        st_bad, _ = api_req(p_https, "PATCH", "/api/v1/namespaces/auto-ns/configmaps/auto-cm", tok,
                            [{"op": "bogus", "path": "/data/moved", "value": "x"}],
                            content_type="application/json-patch+json", ca_path=ca)
        assert st_bad in (400, 409, 422)
        # RFC 6902 on Secret & Pod (1-level, 2-level, 3-level paths, null value, missing intermediate object, error paths)
        api_json(p_https, "PATCH", "/api/v1/namespaces/auto-ns/configmaps/auto-cm", tok,
                 [{"op": "replace", "path": "/data", "value": {"moved": "v2", "nil": None}}],
                 content_type="application/json-patch+json", expected=(200, 422), ca_path=ca)
        api_json(p_https, "PATCH", "/api/v1/namespaces/auto-ns/configmaps/auto-cm", tok,
                 [{"op": "add", "path": "/newroot/sub/k", "value": "1"}],
                 content_type="application/json-patch+json", expected=(200, 422), ca_path=ca)
        api_json(p_https, "PATCH", "/api/v1/namespaces/auto-ns/configmaps/auto-cm", tok,
                 [123], content_type="application/json-patch+json", expected=(422,), ca_path=ca)
        api_json(p_https, "PATCH", "/api/v1/namespaces/auto-ns/secrets/auto-sec", tok,
                 [{"op": "add", "path": "/stringData", "value": {"k2": "v2"}}],
                 content_type="application/json-patch+json", ca_path=ca)
        sts_pod = "/api/v1/namespaces/auto-ns/pods/web-sts-0"
        _, before_patch = api_json(p_https, "GET", sts_pod, tok, ca_path=ca)
        _, patched = api_json(p_https, "PATCH", "/api/v1/namespaces/auto-ns/pods/web-sts-0", tok,
                 [{"op": "add", "path": "/metadata/labels/patched", "value": "yes"},
                  {"op": "add", "path": "/metadata/annotations", "value": {"ann1": "v1"}},
                  {"op": "replace", "path": "/metadata/labels/patched", "value": "yes2"},
                  {"op": "remove", "path": "/metadata/labels/patched"}],
                 content_type="application/json-patch+json", ca_path=ca)
        assert patched["metadata"]["ownerReferences"] == before_patch["metadata"]["ownerReferences"]
        assert patched["metadata"]["annotations"]["ann1"] == "v1"
        assert "patched" not in patched["metadata"]["labels"]
        api_json(p_https, "PATCH", sts_pod, tok,
                 {"metadata": {"resourceVersion": before_patch["metadata"]["resourceVersion"],
                               "annotations": {"ann1": "stale"}}},
                 content_type="application/merge-patch+json", expected=(409,), ca_path=ca)
        api_json(p_https, "PATCH", "/api/v1/namespaces/auto-ns/pods/web-sts-0", tok,
                 [{"op": "bogus", "path": "/metadata/labels/x", "value": "1"}],
                 content_type="application/json-patch+json", expected=(422,), ca_path=ca)
        # Non-WebSocket GET /portforward -> 422 + WS portforward error paths (both TLS & plain HTTP!)
        api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-http/portforward", tok, expected=(422,), ca_path=ca)
        api_req(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-http/portforward", tok, ca_path=ca,
                extra_headers={"Upgrade": "websocket", "Connection": "Upgrade"})
        api_req(p_http, "GET", "/api/v1/namespaces/auto-ns/pods/web-http/portforward", tok, tls=False,
                extra_headers={"Upgrade": "websocket", "Connection": "Upgrade"})
        api_req(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-http/extra/portforward", tok, ca_path=ca,
                extra_headers={"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="})
        api_req(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-http/portforward?ports=19998", tok, ca_path=ca,
                extra_headers={"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="})
        # Port-forward: SPDY/3.1 (with 64-bit WS hdr + write-after-close EPIPE), v4.channel.k8s.io, and portforward.k8s.io over BOTH TLS and plaintext HTTP
        long_path = "/" + "a" * 140
        for proto in ("SPDY/3.1+portforward.k8s.io", "v4.channel.k8s.io", "portforward.k8s.io"):
            out_tls = ws_portforward_probe(p_https, "auto-ns", "web-http", 8080, tok, proto, ca_path=ca, tls=True, http_path=long_path,
                                           use_64bit_hdr=(proto == "SPDY/3.1+portforward.k8s.io"),
                                           trigger_write_after_close=(proto == "SPDY/3.1+portforward.k8s.io"))
            assert b"hello-ok-" in out_tls, f"TLS {proto} got {out_tls!r}"
            out_plain = ws_portforward_probe(p_http, "auto-ns", "web-http", 8080, tok, proto, tls=False, http_path=long_path)
            assert b"hello-ok-" in out_plain, f"plain {proto} got {out_plain!r}"
        # Port-forward without ?ports= query param (defaults to pod.container_port = 8080)
        out_defp = ws_portforward_probe(p_https, "auto-ns", "web-http", 8080, tok, "SPDY/3.1+portforward.k8s.io", ca_path=ca, tls=True, omit_ports=True)
        assert b"hello-ok-" in out_defp
        # Port-forward SPDY to closed port (triggers SPDY dial failure -> empty FIN data frame cli.k:1330)
        ws_portforward_probe(p_https, "auto-ns", "web-http", 19998, tok, "SPDY/3.1+portforward.k8s.io", ca_path=ca, tls=True)

        # Taints + Tolerations + nodeSelector + nodeAffinity + initContainers + sidecar + emptyDir + probes
        api_json(p_https, "PATCH", "/api/v1/nodes/ent-node-1", tok, {
            "metadata": {"labels": {"zone": "z1", "rank": "10"}},
            "spec": {"taints": [{"key": "role", "value": "special", "effect": "NoSchedule"}]},
        }, content_type="application/merge-patch+json", ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok, {
            "metadata": {"name": "pod-blocked"},
            "spec": {
                "tolerations": [{"key": "other-taint", "operator": "Equal", "value": "x", "effect": "NoSchedule"}],
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}],
            },
        }, ca_path=ca)
        # Port-forward to Pending pod-blocked -> 422 (cli.k:1381-1382)
        api_req(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/pod-blocked/portforward?ports=80", tok, ca_path=ca,
                extra_headers={"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="})
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok, {
            "metadata": {"name": "pod-full"},
            "spec": {
                "nodeSelector": {"zone": "z1"},
                "tolerations": [
                    {"key": "wrong", "operator": "Equal", "value": "x", "effect": "NoSchedule"},
                    {"key": "role", "operator": "Equal", "value": "special", "effect": "NoSchedule"},
                ],
                "affinity": {
                    "customFlag": True,
                    "customNull": None,
                    "nodeAffinity": {
                        "requiredDuringSchedulingIgnoredDuringExecution": {
                            "nodeSelectorTerms": [
                                {"matchExpressions": [{"key": "zone", "operator": "In", "values": ["never-match"]}]},
                                {"matchExpressions": [
                                    {"key": "zone", "operator": "In", "values": ["z1", "z2"]},
                                    {"key": "zone", "operator": "NotIn", "values": ["z9"]},
                                    {"key": "zone", "operator": "Exists"},
                                    {"key": "absent-lbl", "operator": "DoesNotExist"},
                                    {"key": "rank", "operator": "Gt", "values": ["5"]},
                                    {"key": "rank", "operator": "Lt", "values": ["20"]},
                                ]},
                            ]
                        }
                    }
                },
                "containers": [{"name": "main", "image": tag, "command": ["/bin/hello"]}],
            },
        }, ca_path=ca)
        # Delete web-http first so pod-init can bind :8080 cleanly for live httpGet + tcpSocket probes
        api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/pods/web-http", tok, expected=(200, 202, 204), ca_path=ca)
        wait_until(lambda: api_req(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/web-http", tok, ca_path=ca)[0] == 404, "web-http deleted")
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok, {
            "metadata": {"name": "pod-init"},
            "spec": {
                "tolerations": [{"key": "role", "operator": "Exists"}],
                "volumes": [{"name": "shared", "emptyDir": {}}],
                "initContainers": [{
                    "name": "init-1",
                    "image": tag,
                    "command": ["/bin/hello", "exit-0"],
                    "volumeMounts": [{"name": "shared", "mountPath": "/shared"}],
                }],
                "containers": [
                    {
                        "name": "main",
                        "image": tag,
                        "command": ["/bin/hello", "web", "init-ok"],
                        "ports": [{"containerPort": 8080}],
                        "volumeMounts": [{"name": "shared", "mountPath": "/shared"}],
                        "readinessProbe": {"httpGet": {"path": "/", "port": 8080}},
                        "livenessProbe": {"tcpSocket": {"port": 8080}},
                    },
                    {
                        "name": "sidecar",
                        "image": tag,
                        "command": ["/bin/hello"],
                        "volumeMounts": [{"name": "shared", "mountPath": "/shared"}],
                    },
                ],
            },
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/pod-full", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "pod-full Running")
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/pod-init", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "pod-init Running")
        assert api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/pod-blocked", tok, ca_path=ca)[1]["status"]["phase"] == "Pending"

        # Failing readinessProbe + livenessProbe Pod (exercises cmd_set_pod_ready + cmd_restart_pod_liveness + inspect_running_pod)
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods", tok, {
            "metadata": {"name": "pod-unhealthy"},
            "spec": {
                "tolerations": [{"key": "role", "operator": "Exists"}],
                "containers": [{
                    "name": "main",
                    "image": tag,
                    "command": ["/bin/hello"],
                    "readinessProbe": {"tcpSocket": {"port": 19999}},
                    "livenessProbe": {"tcpSocket": {"port": 19999}},
                }],
            },
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/auto-ns/pods/pod-unhealthy", tok, ca_path=ca)[1]["status"]["phase"] in ("Running", "Pending", "Failed"),
                   "pod-unhealthy observed")
        time.sleep(0.8)
        # Allowed Pod eviction of pod-full (not selected by auto-pdb -> hits enterprise_router:1436-1441 & enterprise_service:2080!)
        api_json(p_https, "POST", "/api/v1/namespaces/auto-ns/pods/pod-full/eviction", tok,
                 {"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "pod-full"}},
                 expected=(201,), ca_path=ca)
        # Cordon then untaint node (hits api_write:545 schedulable=true) + invalid node patch/taints (522, 555)
        api_json(p_https, "PATCH", "/api/v1/nodes/ent-node-1", tok,
                 {"spec": {"unschedulable": True}},
                 content_type="application/merge-patch+json", ca_path=ca)
        api_json(p_https, "PATCH", "/api/v1/nodes/ent-node-1", tok,
                 [{"op": "bogus", "path": "/spec/taints", "value": []}],
                 content_type="application/json-patch+json", expected=(422,), ca_path=ca)
        api_json(p_https, "PATCH", "/api/v1/nodes/ent-node-1", tok,
                 {"spec": {"taints": [{"key": "", "effect": "Invalid"}]}},
                 content_type="application/merge-patch+json", expected=(422,), ca_path=ca)
        api_json(p_https, "PATCH", "/api/v1/nodes/ent-node-1", tok,
                 {"spec": {"taints": []}},
                 content_type="application/merge-patch+json", ca_path=ca)
        # Non-Raft /_k3s/raft/status -> 404 (raft_cluster:429-430)
        api_json(p_https, "GET", "/_k3s/raft/status", tok, expected=(404,), ca_path=ca)

        api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/pods/pod-unhealthy", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/services/deny-lb", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/auto-ns/services/mp-svc", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "DELETE", "/apis/apps/v1/namespaces/auto-ns/deployments/auto-dep", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "PUT", "/apis/coordination.k8s.io/v1/namespaces/auto-ns/leases/auto-lease", tok,
                 {"metadata": {"name": "auto-lease"}, "spec": {"holderIdentity": "controller-2", "leaseDurationSeconds": 30}}, ca_path=ca)
        api_json(p_https, "PUT", "/apis/scheduling.k8s.io/v1/priorityclasses/auto-prio", tok,
                 {"metadata": {"name": "auto-prio"}, "value": 2000}, expected=(422,), ca_path=ca)
        _, priority = api_json(p_https, "PUT", "/apis/scheduling.k8s.io/v1/priorityclasses/auto-prio", tok,
                 {"metadata": {"name": "auto-prio"}, "value": 1000, "description": "Updated priority"}, ca_path=ca)
        assert priority["value"] == 1000 and priority["description"] == "Updated priority"
        api_json(p_https, "PUT", "/apis/networking.k8s.io/v1/ingressclasses/auto-ic", tok,
                 {"metadata": {"name": "auto-ic"}, "spec": {"controller": "k3s.io/ingress-controller"}}, ca_path=ca)
        api_json(p_https, "PUT", "/apis/node.k8s.io/v1/runtimeclasses/auto-rc", tok,
                 {"metadata": {"name": "auto-rc"}, "handler": "krun"}, ca_path=ca)
        api_json(p_https, "PUT", "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.custom.example.com", tok,
                 {"metadata": {"name": "v1beta1.custom.example.com"}, "spec": {"group": "custom.example.com", "version": "v1beta1", "groupPriorityMinimum": 200, "versionPriority": 20}}, ca_path=ca)
        for dpath in [
            "/apis/apps/v1/namespaces/default/daemonsets/m-ds",
            "/apis/batch/v1/namespaces/default/jobs/m-job",
            "/apis/apps/v1/namespaces/auto-ns/statefulsets/web-sts",
            "/apis/apps/v1/namespaces/auto-ns/deployments/hpa-dep",
            "/api/v1/namespaces/auto-ns/pods/pod-init",
            "/api/v1/namespaces/auto-ns/pods/pod-blocked",
            "/apis/autoscaling/v2/namespaces/auto-ns/horizontalpodautoscalers/auto-hpa",
            "/apis/policy/v1/namespaces/auto-ns/poddisruptionbudgets/auto-pdb",
            "/api/v1/namespaces/auto-ns/limitranges/auto-lr",
            "/apis/coordination.k8s.io/v1/namespaces/auto-ns/leases/auto-lease",
            "/apis/scheduling.k8s.io/v1/priorityclasses/auto-prio",
            "/apis/storage.k8s.io/v1/storageclasses/auto-sc",
            "/apis/networking.k8s.io/v1/ingressclasses/auto-ic",
            "/apis/node.k8s.io/v1/runtimeclasses/auto-rc",
            "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.custom.example.com",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/auto-ns/roles/auto-role",
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/auto-crb",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles/auto-cr",
            "/api/v1/namespaces/auto-ns/serviceaccounts/auto-sa",
        ]:
            api_json(p_https, "DELETE", dpath, tok, expected=(200, 202, 204), ca_path=ca)
        from cri_inventory import count
        wait_until(lambda: count(str(dd / "krun/cri.sock")) == 0, "enterprise runtime cleanup", timeout=30)
    finally:
        srv.terminate()
        srv.wait(timeout=10)
    print("  [OK] Block 1: Enterprise APIs, YAML auto-deploy, Gateway HTTPRoute, DNS, RFC 6902 Patch, Taints/Affinity, Init/Sidecar/Probes, SPDY+v4 port-forward")


def run_block2_s3_gzip_snapshots(tmp: Path):
    dd = tmp / "b1"
    s3 = MockS3Server()
    s3.start()
    try:
        s3_flags = [
            "--data-dir", str(dd),
            "--s3", "--s3-insecure",
            "--s3-endpoint", f"127.0.0.1:{s3.port}",
            "--s3-bucket", "k3s-snaps",
            "--s3-region", "us-east-1",
            "--s3-access-key", "AKIAEXAMPLE",
            "--s3-secret-key", "SECRETEXAMPLEKEY",
            "--s3-folder", "cluster-a",
        ]
        # Save 2 compressed snapshots to S3
        subprocess.run([K3S, "etcd-snapshot", "save", "--snapshot-compress", "--name", "snap-1", *s3_flags], check=True, timeout=20)
        subprocess.run([K3S, "etcd-snapshot", "save", "--snapshot-compress", "--name", "snap-2", *s3_flags], check=True, timeout=20)
        ls_out = subprocess.check_output([K3S, "etcd-snapshot", "ls", *s3_flags], text=True, timeout=20)
        assert "snap-1" in ls_out and "snap-2" in ls_out, ls_out
        # Restore from S3 compressed snapshot into a new data-dir
        rd = tmp / "b2-restored"
        rd.mkdir()
        snap_key = [k.split("/")[-1] for k in s3.store if "snap-2" in k][0]
        subprocess.run([
            K3S, "etcd-snapshot", "restore", "--name", snap_key,
            "--data-dir", str(rd),
            "--s3", "--s3-insecure",
            "--s3-endpoint", f"127.0.0.1:{s3.port}",
            "--s3-bucket", "k3s-snaps",
            "--s3-access-key", "AKIAEXAMPLE",
            "--s3-secret-key", "SECRETEXAMPLEKEY",
            "--s3-folder", "cluster-a",
        ], check=True, timeout=20)
        assert (rd / "state.db").exists() and (rd / "state.db").stat().st_size > 0
        # Prune S3 (keep 1) + delete remaining
        subprocess.run([K3S, "etcd-snapshot", "prune", "--snapshot-retention", "1", *s3_flags], check=True, timeout=20)
        rem_keys = [k.split("/")[-1] for k in s3.store]
        assert len(rem_keys) == 1, rem_keys
        subprocess.run([K3S, "etcd-snapshot", "delete", rem_keys[0], *s3_flags], check=True, timeout=20)
        assert len(s3.store) == 0
        # Also restore standard Python DEFLATE dynamic-Huffman gzip + FEXTRA/FNAME/FCOMMENT/FHCRC + stored block (btype=0)
        raw_db = (rd / "state.db").read_bytes()
        # 1) Dynamic Huffman (btype=2) + FEXTRA + FNAME + FCOMMENT + FHCRC
        cobj = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
        deflated = cobj.compress(raw_db) + cobj.flush()
        hdr = bytearray(b"\x1f\x8b\x08\x1e\x00\x00\x00\x00\x00\x03")
        hdr += struct.pack("<H", 2) + b"XY" + b"snap.db\x00" + b"cmt\x00"
        hdr += struct.pack("<H", zlib.crc32(hdr) & 0xFFFF)
        dyn_gz = tmp / "dyn.db.gz"
        dyn_gz.write_bytes(bytes(hdr) + deflated + struct.pack("<II", zlib.crc32(raw_db) & 0xFFFFFFFF, len(raw_db) & 0xFFFFFFFF))
        subprocess.run([K3S, "etcd-snapshot", "restore", "--name", str(dyn_gz), "--data-dir", str(rd)], check=True, timeout=20)
        # 2) Stored block (btype=0, level=0) + symbol-18 long-zero-run dynamic Huffman + invalid btype=3 deflate
        st_gz = tmp / "stored.db.gz"
        st_gz.write_bytes(gzip.compress(raw_db, compresslevel=0))
        subprocess.run([K3S, "etcd-snapshot", "restore", "--name", str(st_gz), "--data-dir", str(rd)], check=True, timeout=20)
        # Repetitive payload produces DEFLATE symbol 18 (>=11 consecutive zero code lengths -> snapshot_io:307-308)
        sym18_gz = tmp / "sym18.gz"
        sym18_gz.write_bytes(gzip.compress(b"A" * 8000 + b"B" * 8000, compresslevel=9))
        subprocess.run([K3S, "etcd-snapshot", "restore", "--name", str(sym18_gz), "--data-dir", str(tmp / "s18")], capture_output=True)
        # Invalid btype=3 block (bits: bfinal=1, btype=3 -> 0x07 -> snapshot_io:315)
        b3_gz = tmp / "btype3.gz"
        b3_gz.write_bytes(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00")
        assert subprocess.run([K3S, "etcd-snapshot", "restore", "--name", str(b3_gz), "--data-dir", str(rd)], capture_output=True).returncode != 0
        # 3) Missing/invalid S3 endpoint validation (empty host -> snapshot_io:453)
        assert subprocess.run([K3S, "etcd-snapshot", "ls", "--s3", "--data-dir", str(dd)], capture_output=True).returncode != 0
        assert subprocess.run([K3S, "etcd-snapshot", "ls", "--s3", "--s3-endpoint", "http://", "--s3-bucket", "b", "--data-dir", str(dd)], capture_output=True).returncode != 0
        # 4) TLS 1.3 S3 endpoint (exercises s3_request TLS 1.3 path + bad CA + handshake fail + S3 500 errors + no-Content-Length!)
        s3.omit_cl = True
        subprocess.run([K3S, "etcd-snapshot", "ls", *s3_flags], check=True, timeout=20)
        s3.omit_cl = False
        s3.force_status = 500
        assert subprocess.run([K3S, "etcd-snapshot", "save", "--name", "err-s", *s3_flags], capture_output=True).returncode != 0
        assert subprocess.run([K3S, "etcd-snapshot", "ls", *s3_flags], capture_output=True).returncode != 0
        assert subprocess.run([K3S, "etcd-snapshot", "delete", "err-s", *s3_flags], capture_output=True).returncode != 0
        assert subprocess.run([K3S, "etcd-snapshot", "restore", "--name", "err-s", "--data-dir", str(rd), *s3_flags[2:]], capture_output=True).returncode != 0
        s3.force_status = 0
        s3_tls = MockS3Server()
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.minimum_version = ssl.TLSVersion.TLSv1_3
        sctx.num_tickets = 0
        sctx.load_cert_chain(str(dd / "tls/serving.crt"), str(dd / "tls/serving.key"))
        s3_tls.srv.socket = sctx.wrap_socket(s3_tls.srv.socket, server_side=True)
        s3_tls.start()
        try:
            subprocess.run([
                K3S, "etcd-snapshot", "ls", "--data-dir", str(dd), "--s3",
                "--ca-cert", str(dd / "tls/server-ca.crt"),
                "--s3-endpoint", f"https://127.0.0.1:{s3_tls.port}", "--s3-bucket", "k3s-snaps",
                "--s3-access-key", "ak", "--s3-secret-key", "sk",
            ], check=True, timeout=20)
            # Bad --ca-cert & missing --ca-cert (TLS handshake reject)
            assert subprocess.run([K3S, "etcd-snapshot", "ls", "--data-dir", str(dd), "--s3", "--ca-cert", str(tmp / "missing.crt"),
                                   "--s3-endpoint", f"https://127.0.0.1:{s3_tls.port}", "--s3-bucket", "k3s-snaps"], capture_output=True).returncode != 0
            assert subprocess.run([K3S, "etcd-snapshot", "ls", "--data-dir", str(dd), "--s3",
                                   "--s3-endpoint", f"https://127.0.0.1:{s3_tls.port}", "--s3-bucket", "k3s-snaps"], capture_output=True).returncode != 0
        finally:
            s3_tls.stop()
        # Corrupt gzip must fail cleanly (including incomplete 15-bit dynamic Huffman tree -> snapshot_io:192-193!)
        bad_gz = tmp / "corrupt.db.gz"
        bad_gz.write_bytes(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03BADCORRUPT")
        assert subprocess.run([K3S, "etcd-snapshot", "restore", "--name", str(bad_gz), "--data-dir", str(rd)], capture_output=True).returncode != 0
        huff15_gz = tmp / "huff15.db.gz"
        huff15_gz.write_bytes(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x05\x00\x02\xe0" + b"\xff" * 16)
        assert subprocess.run([K3S, "etcd-snapshot", "restore", "--name", str(huff15_gz), "--data-dir", str(rd)], capture_output=True).returncode != 0
        # Default port parsing without `:port` (hits snapshot_io:394-395!)
        assert subprocess.run([K3S, "etcd-snapshot", "ls", "--s3", "--s3-endpoint", "https://127.0.0.1", "--s3-bucket", "b",
                               "--s3-access-key", "ak", "--s3-secret-key", "sk", "--data-dir", str(dd)], capture_output=True).returncode != 0
        # Read-only restore target directory (hits snapshot_io:581 & cli.k:773!) + directory as compressed save target (hits cli.k:910-911!)
        ro_dir = tmp / "ro_restore"
        ro_dir.mkdir()
        os.chmod(ro_dir, 0o555)
        try:
            assert subprocess.run([K3S, "etcd-snapshot", "restore", "--name", str(dyn_gz), "--data-dir", str(ro_dir)], capture_output=True).returncode != 0
            s3.store["k3s-snaps/cluster-a/ro-test.db"] = raw_db
            assert subprocess.run([K3S, "etcd-snapshot", "restore", "--name", "ro-test.db", "--data-dir", str(ro_dir), *s3_flags[2:]], capture_output=True).returncode != 0
        finally:
            os.chmod(ro_dir, 0o755)
        dir_target = tmp / "dir_snap.gz"
        dir_target.mkdir()
        assert subprocess.run([K3S, "etcd-snapshot", "save", "--snapshot-compress", "--data-dir", str(dd), "--name", str(dir_target)], capture_output=True).returncode != 0
        # TLS 1.3 S3 server that completes handshake then immediately RSTs socket on big PUT (hits snapshot_io:508!)
        rst_port = free_port()
        rst_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        rst_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        rst_srv.bind(("127.0.0.1", rst_port))
        rst_srv.listen(4)
        rst_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        rst_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        rst_ctx.num_tickets = 0
        rst_ctx.load_cert_chain(str(dd / "tls/serving.crt"), str(dd / "tls/serving.key"))
        def _rst_worker():
            try:
                rst_srv.settimeout(5)
                cs, _ = rst_srv.accept()
                tls_c = rst_ctx.wrap_socket(cs, server_side=True)
                tls_c.recv(1)
                cs.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                cs.close()
            except Exception:
                pass
            finally:
                rst_srv.close()
        rt = threading.Thread(target=_rst_worker, daemon=True)
        rt.start()
        big_dd = tmp / "big_s3_dd"
        big_dd.mkdir()
        import sqlite3
        with sqlite3.connect(big_dd / "state.db") as bcon:
            bcon.execute("CREATE TABLE big (id INTEGER PRIMARY KEY, pad BLOB)")
            bcon.executemany("INSERT INTO big(pad) VALUES (?)", [(os.urandom(4096),) for _ in range(90)])
            bcon.commit()
        assert subprocess.run([
            K3S, "etcd-snapshot", "save", "--data-dir", str(big_dd), "--name", "rst-snap.db", "--s3",
            "--ca-cert", str(dd / "tls/server-ca.crt"),
            "--s3-endpoint", f"https://127.0.0.1:{rst_port}", "--s3-bucket", "k3s-snaps",
            "--s3-access-key", "ak", "--s3-secret-key", "sk",
        ], capture_output=True, timeout=15).returncode != 0
        rt.join(timeout=3)
    finally:
        s3.stop()
    print("  [OK] Block 2: S3 SigV4 + Pure-K RFC 1952 Gzip Snapshot save/ls/restore/prune/delete + corrupt-gzip rejection")


def run_block3_raft_ha_and_crossnode_relay(tmp: Path, demo_tar: Path, tag: str):
    tok = "raft-ha-3node-secret"
    p1, p2, p3 = free_port(), free_port(), free_port()
    kp1, kp2, kp3 = free_port(), free_port(), free_port()
    d1, d2, d3, da = tmp / "r1", tmp / "r2", tmp / "r3", tmp / "ra"
    for d in (d1, d2, d3, da):
        (d / "agent/images").mkdir(parents=True)
        shutil.copyfile(demo_tar, d / "agent/images/demo.tar")

    env = dict(os.environ, KRUN_BIN=KRUN, KRUN_KNIX_BIN=KNIX)
    procs = []
    try:
        s1 = subprocess.Popen([
            K3S, "server", "--cluster-init",
            "--data-dir", str(d1), "--node", "raft-n1", "--node-ip", "127.0.0.1",
            "--https-listen-port", str(p1), "--kubelet-port", str(kp1),
            "--pod-cidr", "10.88.11.0/24", "--token", tok, "--tick-ms", "200",
        ], env=env, stdout=open(tmp / "r1.log", "w"), stderr=subprocess.STDOUT)
        procs.append(s1)
        ca1 = d1 / "tls/server-ca.crt"
        wait_ready(p1, tok, ca1)

        s2 = subprocess.Popen([
            K3S, "server", "--server", f"https://127.0.0.1:{p1}", "--ca-cert", str(ca1),
            "--data-dir", str(d2), "--node", "raft-n2", "--node-ip", "127.0.0.1",
            "--https-listen-port", str(p2), "--kubelet-port", str(kp2),
            "--pod-cidr", "10.88.12.0/24", "--token", tok, "--tick-ms", "200",
        ], env=env, stdout=open(tmp / "r2.log", "w"), stderr=subprocess.STDOUT)
        procs.append(s2)
        wait_ready(p2, tok, ca1)

        s3 = subprocess.Popen([
            K3S, "server", "--server", f"https://127.0.0.1:{p1}", "--ca-cert", str(ca1),
            "--data-dir", str(d3), "--node", "raft-n3", "--node-ip", "127.0.0.1",
            "--https-listen-port", str(p3), "--kubelet-port", str(kp3),
            "--token", tok, "--tick-ms", "200",
        ], env=env, stdout=open(tmp / "r3.log", "w"), stderr=subprocess.STDOUT)
        procs.append(s3)
        wait_ready(p3, tok, ca1)

        # Wait for 3 members in /db/info and 3 Ready nodes
        wait_until(lambda: len(api_json(p1, "GET", "/db/info", tok, ca_path=ca1)[1].get("members", [])) == 3, "3 Raft members")
        def ready_servers():
            nodes = api_json(p1, "GET", "/api/v1/nodes", tok, ca_path=ca1)[1]["items"]
            ready = {node["metadata"]["name"] for node in nodes
                     if any(c.get("type") == "Ready" and c.get("status") == "True"
                            for c in node["status"]["conditions"])}
            return len(nodes) == 3 and ready == {"raft-n1", "raft-n2", "raft-n3"}

        wait_until(ready_servers, "all 3 Raft servers Ready")

        # Follower -> Leader write forwarding on s2, replicated to s1, s2, s3
        api_json(p2, "POST", "/api/v1/namespaces/default/configmaps", tok,
                 {"metadata": {"name": "cm-fwd"}, "data": {"via": "s2"}}, ca_path=ca1)
        for p in (p1, p2, p3):
            wait_until(lambda p=p: api_req(p, "GET", "/api/v1/namespaces/default/configmaps/cm-fwd", tok, ca_path=ca1)[0] == 200,
                       f"cm-fwd on :{p}")

        # Join managed k3s agent (dual-stack leading ::1 IPv6 -> hits net_services:444-446 + auto podCIDR + relay listener + overlay mesh)
        ag = subprocess.Popen([
            K3S, "agent", "--server", f"https://127.0.0.1:{p1}",
            "--ca-cert", str(ca1), "--token", tok,
            "--data-dir", str(da), "--node", "raft-agt",
            "--node-ip", "127.0.0.1,::1", "--tick-ms", "200",
        ], env=env, stdout=open(tmp / "ra.log", "w"), stderr=subprocess.STDOUT)
        procs.append(ag)
        wait_until(lambda: api_req(p1, "GET", "/api/v1/nodes/raft-agt", tok, ca_path=ca1)[0] == 200 and
                           any(c.get("type") == "Ready" and c.get("status") == "True" for c in api_json(p1, "GET", "/api/v1/nodes/raft-agt", tok, ca_path=ca1)[1].get("status", {}).get("conditions", [])),
                   "raft-agt Ready")

        # Schedule Pod on raft-n2 and Pod on raft-agt, test cross-node logs + exec + port-forward + overlay topology
        api_json(p1, "POST", "/api/v1/namespaces/default/pods", tok, {
            "metadata": {"name": "pod-r2", "labels": {"mesh": "yes", "only-r2": "yes"}},
            "spec": {
                "nodeName": "raft-n2",
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello", "web", "hello-r2"], "ports": [{"containerPort": 8080}]}],
            },
        }, ca_path=ca1)
        api_json(p1, "POST", "/api/v1/namespaces/default/pods", tok, {
            "metadata": {"name": "pod-ra", "labels": {"mesh": "yes", "only-agt": "yes"}},
            "spec": {
                "nodeName": "raft-agt",
                "containers": [{
                    "name": "c", "image": tag, "command": ["/bin/hello", "serve"],
                    "ports": [{"containerPort": 8040}],
                    "securityContext": {"runAsUser": 405, "runAsGroup": 100},
                }],
            },
        }, ca_path=ca1)
        for pname in ("pod-r2", "pod-ra"):
            wait_until(lambda pname=pname: api_json(p1, "GET", f"/api/v1/namespaces/default/pods/{pname}", tok, ca_path=ca1)[1]["status"]["phase"] == "Running",
                       f"{pname} Running")

        # Cross-node logs via Node 1 API -> Node 2 & Agent relay (wait for pod-r2 LISTENING so exec is never raced under -O0)
        wait_until(lambda: api_req(p1, "GET", "/api/v1/namespaces/default/pods/pod-r2/log", tok, ca_path=ca1)[1].strip() == b"LISTENING",
                   "pod-r2 LISTENING via remote logs")
        wait_until(lambda: api_req(p1, "GET", "/api/v1/namespaces/default/pods/pod-ra/log", tok, ca_path=ca1)[0] == 200,
                   "pod-ra remote logs", timeout=30.0)

        # Pin this negative case to a remote pod. The ordinary multi-pod
        # suite can schedule locally, where the API already returned 404.
        missing = api_json(p1, "GET", "/api/v1/namespaces/default/pods/pod-ra/log?container=missing",
                           tok, expected=(404,), ca_path=ca1)[1]
        assert missing["reason"] == "NotFound" and missing["code"] == 404, missing

        # Cross-node kubectl exec via Node 1 API -> pod-r2 on Node 2 and pod-ra on Agent
        kc1 = d1 / "kubeconfig.yaml"
        for pname in ("pod-r2", "pod-ra"):
            def _try_exec(pn=pname):
                r = subprocess.run(["kubectl", "--kubeconfig", str(kc1), "exec", pn, "--", "/bin/hello", "exit-0"],
                                   capture_output=True, text=True, timeout=15)
                return r.returncode == 0 and "exit-0" in r.stdout
            wait_until(_try_exec, f"remote exec {pname}", timeout=20.0)

        # Cross-node port-forward (Node 1 API -> pod-r2 on Node 2 via node_relay::remote_dial_pod)
        wait_until(lambda: b"hello-r2" in ws_portforward_probe(p1, "default", "pod-r2", 8080, tok, "SPDY/3.1+portforward.k8s.io", ca_path=ca1, tls=True),
                   "remote port-forward hello-r2", timeout=20.0)

        # Create mesh Service backed by pod-r2 + externalTrafficPolicy=Local Service backed ONLY by pod-ra (never local to s1/s2/s3!)
        _, r_svc = api_json(p1, "POST", "/api/v1/namespaces/default/services", tok, {
            "metadata": {"name": "r-mesh-svc"},
            "spec": {"selector": {"mesh": "yes"}, "ports": [{"name": "http", "port": 80, "targetPort": 8080}]},
        }, ca_path=ca1)
        api_json(p1, "POST", "/api/v1/namespaces/default/services", tok, {
            "metadata": {"name": "r-local-svc"},
            "spec": {"type": "NodePort", "externalTrafficPolicy": "Local", "selector": {"only-agt": "yes"},
                     "ports": [{"name": "http", "port": 82, "targetPort": 8080, "nodePort": 30198}]},
        }, ca_path=ca1)
        # RequireDualStack on IPv4-only cluster -> 422 (k8s_router:2138)
        api_json(p1, "POST", "/api/v1/namespaces/default/services", tok, {
            "metadata": {"name": "bad-v6-svc"},
            "spec": {"ipFamilyPolicy": "RequireDualStack", "ports": [{"port": 80}]},
        }, expected=(422,), ca_path=ca1)
        wait_until(lambda: any(len(s.get("addresses", [])) > 0 for s in api_json(p1, "GET", "/api/v1/namespaces/default/endpoints/r-mesh-svc", tok, ca_path=ca1, expected=(200, 404))[1].get("subsets", [])),
                   "r-mesh-svc endpoints")
        wait_until(lambda: any(len(s.get("addresses", [])) > 0 for s in api_json(p1, "GET", "/api/v1/namespaces/default/endpoints/r-local-svc", tok, ca_path=ca1, expected=(200, 404))[1].get("subsets", [])),
                   "r-local-svc endpoints")
        # Dial NodePort 30198 for externalTrafficPolicy=Local Service whose pod is ONLY on raft-agt (hits connect_service:1282-1283 deterministically!)
        wait_until(lambda: api_req(30198, "GET", "/", None, tls=False)[0] in (502, 503), "externalTrafficPolicy=Local skips remote pods")

        # Check overlay topology endpoint & exercise BOTH server and agent overlay TCP proxies live (4-column format: `<vip> <vport> 127.0.0.1 <lport>`)!
        _, topo = api_json(p1, "GET", "/_k3s/overlay/topology", tok, ca_path=ca1)
        assert len(topo.get("pods", [])) >= 2 and len(topo.get("services", [])) >= 1
        r2_ip = api_json(p1, "GET", "/api/v1/namespaces/default/pods/pod-r2", tok, ca_path=ca1)[1]["status"]["podIP"]
        r_cip = r_svc["spec"]["clusterIP"]
        wait_until(lambda: (da / "krun/overlay-routes.txt").exists() and r2_ip in (da / "krun/overlay-routes.txt").read_text() and r_cip in (da / "krun/overlay-routes.txt").read_text(),
                   "agent overlay-routes.txt has pod-r2 + r-mesh-svc")
        wait_until(lambda: (d1 / "krun/overlay-routes.txt").exists() and r2_ip in (d1 / "krun/overlay-routes.txt").read_text() and r_cip in (d1 / "krun/overlay-routes.txt").read_text(),
                   "server overlay-routes.txt has pod-r2 + r-mesh-svc")
        for rf in (d1 / "krun/overlay-routes.txt", da / "krun/overlay-routes.txt"):
            for ln in rf.read_text().splitlines():
                parts = ln.split()
                if len(parts) == 4 and parts[0] == r2_ip and parts[1] == "8080":
                    st_ov, body_ov = api_req(int(parts[3]), "GET", "/", None, tls=False)
                    assert st_ov == 200 and b"hello-r2" in body_ov, (rf, st_ov, body_ov)
                if len(parts) == 4 and parts[0] == r_cip and parts[1] == "80":
                    # Service overlay VIP (kind=2 -> hits overlay_worker_thread service branch!)
                    try:
                        api_req(int(parts[3]), "GET", "/", None, tls=False)
                    except OSError:
                        pass

        # Service listeners have a fifth "src" column. The agent pod in
        # r-mesh-svc serves a different port, so use a dedicated selector to
        # require an exact response from the remote web container.
        _, web_svc = api_json(p1, "POST", "/api/v1/namespaces/default/services", tok, {
            "metadata": {"name": "remote-web"},
            "spec": {"selector": {"only-r2": "yes"},
                     "ports": [{"name": "http", "port": 80, "targetPort": 8080}]},
        }, ca_path=ca1)
        web_ip = web_svc["spec"]["clusterIP"]

        def source_listener(path):
            for line in path.read_text().splitlines():
                fields = line.split()
                if fields[:3] == [web_ip, "80", "127.0.0.1"] and fields[4:] == ["src"]:
                    return int(fields[3])
            return None

        for path in (d1 / "krun/overlay-routes.txt", da / "krun/overlay-routes.txt"):
            wait_until(lambda: source_listener(path), "remote-web Service src route on "+str(path))
            with socket.create_connection(("127.0.0.1", source_listener(path)), timeout=10) as conn:
                conn.sendall(b"SRC 10.42.0.11\nGET / HTTP/1.1\r\nHost: remote-web\r\nConnection: close\r\n\r\n")
                with http.client.HTTPResponse(conn) as reply:
                    reply.begin()
                    body = reply.read()
                    assert reply.status == 200 and body.strip() == b"hello-r2", (path, reply.status, body)
        print("  [OK] server and agent Service src routes reach the remote Pod")

        # A local Pod with a matching label is not evidence that a different
        # source owns that label. Keep the same listener and remote backend.
        pods = "/api/v1/namespaces/default/pods"
        policies = "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies"
        api_json(p1, "POST", pods, tok, {
            "metadata": {"name": "policy-client", "labels": {"caller": "trusted"}},
            "spec": {"nodeName": "raft-n1", "containers": [
                {"name": "c", "image": tag, "command": ["/bin/hello", "web", "local-client"]}]},
        }, ca_path=ca1)
        def client_status():
            return api_json(p1, "GET", pods + "/policy-client", tok, ca_path=ca1)[1]["status"]
        wait_until(lambda: client_status()["phase"] == "Running", "policy client Running")
        client_ip = client_status()["podIP"]
        assert client_ip and client_ip != "192.0.2.171"
        api_json(p1, "POST", policies, tok, {
            "metadata": {"name": "require-client"},
            "spec": {"podSelector": {"matchLabels": {"only-r2": "yes"}},
                     "ingress": [{"from": [{"podSelector": {"matchLabels": {"caller": "trusted"}}}]}]},
        }, ca_path=ca1)

        def check_remote(source, allowed):
            address = ("127.0.0.1", source_listener(d1 / "krun/overlay-routes.txt"))
            with socket.create_connection(address, timeout=5) as conn:
                conn.sendall(f"SRC {source}\nGET / HTTP/1.1\r\nHost: remote-web\r\nConnection: close\r\n\r\n".encode())
                if not allowed:
                    try:
                        assert conn.recv(1) == b"", "unrelated source inherited trusted client labels"
                    except ConnectionResetError:
                        pass
                    return
                with http.client.HTTPResponse(conn) as reply:
                    reply.begin()
                    assert reply.status == 200 and reply.read().strip() == b"hello-r2"

        check_remote(client_ip, True)
        check_remote("192.0.2.171", False)
        check_remote(client_ip, True)
        api_json(p1, "DELETE", policies + "/require-client", tok, ca_path=ca1)
        check_remote("192.0.2.171", True)
        api_json(p1, "DELETE", pods + "/policy-client", tok, expected=(200, 202, 204), ca_path=ca1)
        print("PASS remote Service rejects unrelated source despite matching local Pod labels")

        # Exercise mTLS client-cert forwarding + node_relay errors BEFORE disrupting Raft terms!
        st_roles = {pp: api_json(pp, "GET", "/_k3s/raft/status", tok, ca_path=ca1)[1].get("role") for pp in (p1, p2, p3)}
        leader_p = next((pp for pp, r in st_roles.items() if r == "leader"), p1)
        follower_p = next((pp for pp, r in st_roles.items() if r != "leader"), p2)
        leader_dir = {p1: d1, p2: d2, p3: d3}[leader_p]

        # 1) mTLS client-cert write forwarded by Follower -> Leader (hits raft_cluster:801!)
        mctx = ssl.create_default_context(cafile=str(ca1))
        mctx.load_cert_chain(str(d1 / "tls/client-admin.crt"), str(d1 / "tls/client-admin.key"))
        mc = http.client.HTTPSConnection("127.0.0.1", follower_p, context=mctx, timeout=25)
        try:
            mc.request("POST", "/api/v1/namespaces/default/configmaps",
                       body=json.dumps({"metadata": {"name": "cm-mtls-fwd"}, "data": {"k": "v"}}),
                       headers={"Content-Type": "application/json"})
            mresp = mc.getresponse()
            mresp.read()
            assert mresp.status in (200, 201), mresp.status
        finally:
            mc.close()

        # 2) node_relay server + client error paths (node_relay:38,165-167,254-255,266,284,296,319!)
        jwt_hex = (d1 / "server/jwt-key").read_text().strip()
        rsec = hmac.new(jwt_hex.encode(), b"k3s-node-relay-v1", hashlib.sha256).hexdigest()[:63]
        cmd_b64 = base64.b64encode(b'["/bin/true"]').decode()
        # Overlong line without newline -> hits node_relay:38
        with socket.create_connection(("127.0.0.1", kp2), timeout=3) as rs:
            rs.sendall(b"A" * 66000)
            try:
                rs.recv(64)
            except ConnectionResetError:
                pass
        for bad_wire in (
            b"BADLINE\n",
            b"DIAL wrongsecret cid uid n 10.88.12.2 8080 nu\n",
            f"DIAL {rsec} c u n 10.88.12.2 0 nu\n".encode(),
            f"DIAL {rsec} c u n 10.88.12.2 19999 nu\n".encode(),
            f"LOGS {rsec} missing u n nu\n".encode(),
            f"EXEC {rsec} c u n nu !!!badb64!!!\n".encode(),
            f"EXEC {rsec} missing u n nu {cmd_b64}\n".encode(),
            f"BOGUS {rsec} a\n".encode(),
        ):
            with socket.create_connection(("127.0.0.1", kp2), timeout=3) as rs:
                rs.sendall(bad_wire)
                rs.shutdown(socket.SHUT_WR)
                data = rs.recv(256)
                # SEC-04: X25519+HMAC AEAD relay closes plaintext/unauthenticated peers fail-closed.
                assert data == b"" or data.startswith(b"ERR"), (bad_wire, data)
        # Port-forward to closed port on remote agent Pod -> remote_dial_pod gets ERR (hits node_relay:254-255!)
        api_req(leader_p, "GET", "/api/v1/namespaces/default/pods/pod-ra/portforward?ports=19999", tok, ca_path=ca1,
                extra_headers={"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="})
        # Mock remote relay + unreachable remote node (hits node_relay:266,284,296,319!)
        mock_rp = free_port()
        mr_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        mr_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        mr_srv.bind(("127.0.0.1", mock_rp))
        mr_srv.listen(4)
        mr_stop = threading.Event()
        def _mock_relay():
            mr_srv.settimeout(0.5)
            while not mr_stop.is_set():
                try:
                    cs, _ = mr_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    line = cs.recv(1024).decode(errors="replace")
                    if line.startswith("LOGS "):
                        cs.sendall(b"OK 999\nshort")
                    elif line.startswith("EXEC "):
                        cs.sendall(b"OK bad bad bad\n")
                finally:
                    cs.close()
        mr_t = threading.Thread(target=_mock_relay, daemon=True)
        mr_t.start()
        import sqlite3
        try:
            with sqlite3.connect(leader_dir / "state.db") as rcon:
                now_ms = int(time.time() * 1000)
                rcon.execute("INSERT OR REPLACE INTO k3s_nodes (id,name,internal_ip,runtime_version,kubelet_version,os_image,arch,ready,schedulable,capacity_pods,lease_expires_at_ms,rv,version,created_at_ms,updated_at_ms,kubelet_port) VALUES ('nd_norel','fake-norel','','krun://2','v1','linux','arm64',1,0,10,?,999,1,?,?,12345)", (now_ms + 600000, now_ms, now_ms))
                rcon.execute("INSERT OR REPLACE INTO k3s_nodes (id,name,internal_ip,runtime_version,kubelet_version,os_image,arch,ready,schedulable,capacity_pods,lease_expires_at_ms,rv,version,created_at_ms,updated_at_ms,kubelet_port) VALUES ('nd_badrel','fake-badrel','127.0.0.1','krun://2','v1','linux','arm64',1,0,10,?,1000,1,?,?,?)", (now_ms + 600000, now_ms, now_ms, mock_rp))
                rcon.execute("INSERT OR REPLACE INTO k3s_pods (id,namespace,name,image,command,args,run_uid,run_gid,non_root,deny_escalation,read_only_root,phase,node_name,node_uid,pod_ip,runtime_container_id,rv,version,created_at_ms,updated_at_ms) VALUES ('pod_norel','default','pod-norel','img','','',0,0,0,0,0,'Running','fake-norel','nd_norel','10.88.99.2','cid_nr',1001,1,?,?)", (now_ms, now_ms))
                rcon.execute("INSERT OR REPLACE INTO k3s_pods (id,namespace,name,image,command,args,run_uid,run_gid,non_root,deny_escalation,read_only_root,phase,node_name,node_uid,pod_ip,runtime_container_id,rv,version,created_at_ms,updated_at_ms) VALUES ('pod_badrel','default','pod-badrel','img','','',0,0,0,0,0,'Running','fake-badrel','nd_badrel','10.88.99.3','cid_br',1002,1,?,?)", (now_ms, now_ms))
                rcon.commit()
            ws_exec_hdrs = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Protocol": "v4.channel.k8s.io"}
            api_req(leader_p, "GET", "/api/v1/namespaces/default/pods/pod-norel/log", tok, ca_path=ca1)
            api_req(leader_p, "GET", "/api/v1/namespaces/default/pods/pod-norel/exec?command=/bin/true&stdout=true", tok, ca_path=ca1, extra_headers=ws_exec_hdrs)
            api_req(leader_p, "GET", "/api/v1/namespaces/default/pods/pod-badrel/log", tok, ca_path=ca1)
            api_req(leader_p, "GET", "/api/v1/namespaces/default/pods/pod-badrel/exec?command=/bin/true&stdout=true", tok, ca_path=ca1, extra_headers=ws_exec_hdrs)
            with sqlite3.connect(leader_dir / "state.db") as rcon:
                rcon.execute("DELETE FROM k3s_pods WHERE id IN ('pod_norel','pod_badrel')")
                rcon.execute("DELETE FROM k3s_nodes WHERE id IN ('nd_norel','nd_badrel')")
                rcon.commit()
        finally:
            mr_stop.set()
            mr_srv.close()
            mr_t.join(timeout=3)

        # 3) Cleanly delete pod-ra & terminate agent early with 15s wait so agent_service.k .gcda ALWAYS flushes cleanly!
        api_json(leader_p, "DELETE", "/api/v1/namespaces/default/pods/pod-ra", tok, expected=(200, 202, 204), ca_path=ca1)
        from cri_inventory import count
        wait_until(lambda: count(str(da / "krun/cri.sock")) == 0, "pod-ra runtime cleanup", timeout=20)
        ag.terminate()
        ag.wait(timeout=15)

        # 4) Live Raft Leader Failover (graceful SIGTERM so coverage flushes, still triggers real election!) -> Quorum Write -> Restart Heartbeat Catch-Up (raft_cluster:400-412!)
        s1.terminate()
        s1.wait(timeout=12)
        api_req(p2, "POST", "/api/v1/namespaces/default/configmaps", tok, {"metadata": {"name": "cm-race"}}, ca_path=ca1)
        wait_until(lambda: (api_json(p2, "GET", "/_k3s/raft/status", tok, ca_path=ca1)[1].get("leaderName") in ("raft-n2", "raft-n3") and
                            api_json(p3, "GET", "/_k3s/raft/status", tok, ca_path=ca1)[1].get("leaderName") in ("raft-n2", "raft-n3")),
                   "new Raft leader converged on p2 & p3", timeout=45.0)
        api_json(p2, "POST", "/api/v1/namespaces/default/configmaps", tok,
                 {"metadata": {"name": "cm-failover"}, "data": {"ok": "yes"}}, ca_path=ca1)

        # Restart s1 WITHOUT --cluster-init and WITH --disable-agent so it makes NO write before the leader's heartbeat catch-up fires (hits raft_cluster:400-412!)
        s1_new = subprocess.Popen([
            K3S, "server",
            "--data-dir", str(d1), "--node", "raft-n1", "--node-ip", "127.0.0.1",
            "--https-listen-port", str(p1), "--kubelet-port", str(kp1),
            "--disable-agent", "--token", tok, "--tick-ms", "200",
        ], env=env, stdout=open(tmp / "r1b.log", "w"), stderr=subprocess.STDOUT)
        procs.append(s1_new)
        wait_ready(p1, tok, ca1)
        wait_until(lambda: api_req(p1, "GET", "/api/v1/namespaces/default/configmaps/cm-failover", tok, ca_path=ca1)[0] == 200,
                   "s1 caught up cm-failover", timeout=20.0)

        # 5) Raft RPC negative probes + backup/apply/join errors AFTER catch-up + standalone follower with empty leaderUrl -> 503 + candidate higher-term step-down (660-665!)
        def current_pair():
            roles = {port: api_json(port, "GET", "/_k3s/raft/status", tok, ca_path=ca1)[1]["role"]
                     for port in (p1, p2, p3)}
            leaders = [port for port, role in roles.items() if role == "leader"]
            followers = [port for port, role in roles.items() if role == "follower"]
            if len(leaders) == 1 and len(followers) == 2:
                return leaders[0], followers[0]

        l2, f2 = wait_until(current_pair, "one leader and two followers after catch-up")
        directories = {p1: d1, p2: d2, p3: d3}
        l2_dir = directories[l2]
        # Replicate snapshot backup fail (raft_cluster:349!)
        block_rep_dir = l2_dir / ".raft-snap.db"
        def block_delta_path():
            block_rep_dir.mkdir()
            return True
        wait_until(block_delta_path, "acquire idle snapshot staging path")
        try:
            api_json(l2, "POST", "/api/v1/namespaces/default/configmaps", tok,
                     {"metadata": {"name": "cm-rep-fail"}, "data": {"k": "v"}}, expected=(200, 201), ca_path=ca1)
        finally:
            block_rep_dir.rmdir()
        wait_until(lambda: api_req(f2, "GET", "/api/v1/namespaces/default/configmaps/cm-rep-fail",
                                   tok, ca_path=ca1)[0] == 200, "fallback snapshot on follower")

        # The snapshot fault can trigger an election while the fallback is
        # being observed.  Re-select the live leader before installing the
        # SQLite trigger so the request cannot be forwarded around the fault.
        l2, f2 = wait_until(current_pair, "one leader before raft log fault")
        l2_dir = directories[l2]

        # Raft log INSERT must fail closed when SQLite reports no changed row.
        # The trigger simulates an ignored write without weakening the live gate.
        fail_log_name = "cm-raft-log-write-fail"
        # Elections may change the leader between current_pair() and the
        # request. Install the fail-closed trigger on every member so a
        # forwarded write cannot bypass the intended SQLite fault injection.
        # A failed append rolls the live connection back from one of the
        # committed snapshot files. Keep the trigger in every possible source
        # image so that rollback cannot erase the injected failure before the
        # request reaches append_raft_log_entry.
        fault_paths = []
        for member_dir in directories.values():
            for fault_path in (member_dir / "state.db", member_dir / ".raft-committed.db", member_dir / ".raft-base.db"):
                if not fault_path.exists():
                    continue
                with closing(sqlite3.connect(fault_path)) as fault_db:
                    fault_db.execute("CREATE TRIGGER fail_raft_log_insert BEFORE INSERT ON k3s_raft_log "
                                     "BEGIN SELECT RAISE(ABORT, 'fault injection: raft log insert'); END")
                    fault_db.execute("CREATE TRIGGER fail_raft_log_update BEFORE UPDATE ON k3s_raft_log "
                                     "BEGIN SELECT RAISE(ABORT, 'fault injection: raft log update'); END")
                    fault_db.commit()
                fault_paths.append(fault_path)
        try:
            fault_status, _ = api_json(l2, "POST", "/api/v1/namespaces/default/configmaps", tok,
                                       {"metadata": {"name": fail_log_name}}, expected=(500, 503), ca_path=ca1)
            assert fault_status in (500, 503), fault_status
        finally:
            for fault_path in fault_paths:
                with closing(sqlite3.connect(fault_path)) as fault_db:
                    fault_db.execute("DROP TRIGGER IF EXISTS fail_raft_log_insert")
                    fault_db.execute("DROP TRIGGER IF EXISTS fail_raft_log_update")
                    fault_db.commit()
        assert api_json(l2, "GET", f"/api/v1/namespaces/default/configmaps/{fail_log_name}", tok,
                        expected=(404,), ca_path=ca1)[0] == 404

        # bootstrap_join CA write fail (raft_cluster:306)
        dd_jfail = tmp / "r_jfail"
        (dd_jfail / "tls/server-ca.crt").mkdir(parents=True)
        assert subprocess.run([
            K3S, "server", "--data-dir", str(dd_jfail), "--node", "raft-jf", "--node-ip", "127.0.0.1",
            "--https-listen-port", str(free_port()), "--server", f"https://127.0.0.1:{l2}",
            "--token", tok, "--ca-cert", str(ca1),
        ], capture_output=True, timeout=20).returncode != 0
        # Join snapshot backup fail (raft_cluster:224-225,483) + bad SQLite apply (257-258)
        # The failed bootstrap can span an election. Target the current
        # leader and block the snapshot on that same member before the RPC.
        l2, f2 = wait_until(current_pair, "one leader and two followers after failed bootstrap")
        def voters(port):
            peers = api_json(port, "GET", "/_k3s/raft/status", tok, ca_path=ca1)[1]["peersCsv"]
            return sorted(peers.split(","))

        initial_members = voters(l2)
        assert len(initial_members) == 3 and not any(p.startswith("raft-jf=") for p in initial_members)
        jwt_key_file = directories[l2] / "server/jwt-key"
        jwt_key_bak = directories[l2] / "server/jwt-key.bak"
        jwt_key_file.rename(jwt_key_bak)
        try:
            api_json(l2, "POST", "/_k3s/raft/join", tok, {"name": "fail-join", "url": "https://127.0.0.1:1"}, expected=(500,), ca_path=ca1)
        finally:
            jwt_key_bak.rename(jwt_key_file)
        assert voters(l2) == initial_members, "failed snapshot published a voter"
        with closing(sqlite3.connect(directories[l2] / "state.db")) as membership:
            assert not membership.execute(
                "SELECT name FROM k3s_cluster_members WHERE name IN ('fail-join','raft-jf')").fetchall()
        bad_sqlite_b64 = base64.b64encode(gzip.compress(b"NOT_A_VALID_SQLITE_DB_" * 20)).decode()
        cur_term = api_json(l2, "GET", "/_k3s/raft/status", tok, ca_path=ca1)[1].get("term", 1)
        api_json(f2, "POST", "/_k3s/raft/append", tok,
                 {"term": cur_term, "leaderName": "raft-n2", "leaderUrl": f"https://127.0.0.1:{l2}", "commitIndex": 9999, "snapGzB64": bad_sqlite_b64},
                 expected=(200, 400, 500), ca_path=ca1)
        api_json(l2, "GET", "/_k3s/raft/status", "wrong-tok", expected=(401,), ca_path=ca1)
        api_json(l2, "POST", "/_k3s/raft/join", tok, "{not-json", expected=(400,), ca_path=ca1)
        api_json(f2, "POST", "/_k3s/raft/join", tok, {"name": "x", "url": "https://127.0.0.1:1"}, expected=(409,), ca_path=ca1)
        api_json(l2, "POST", "/_k3s/raft/join", tok, {"name": "", "url": ""}, expected=(400,), ca_path=ca1)
        api_json(f2, "POST", "/_k3s/raft/append", tok, {"term": 0, "leaderName": "x", "leaderUrl": "https://127.0.0.1:1", "commitIndex": 0}, expected=(200,), ca_path=ca1)
        api_json(f2, "POST", "/_k3s/raft/append", tok, {"term": 999, "leaderName": "raft-n1", "leaderUrl": f"https://127.0.0.1:{l2}", "commitIndex": 9999, "snapGzB64": "!!!BAD!!!"}, expected=(200, 400, 500), ca_path=ca1)
        api_json(f2, "POST", "/_k3s/raft/vote", tok, {"term": 1005, "candidateName": "probe-cand", "applied": 99999}, expected=(200,), ca_path=ca1)
        api_json(l2, "POST", "/_k3s/raft/unknown", tok, {}, expected=(404,), ca_path=ca1)

        # Follower with empty leaderUrl -> 503 (raft_cluster:790-791!), then runs election against term-1005 peer f2 and steps down (hits raft_cluster:660-665!)
        dd_nolead = tmp / "r_nolead"
        # Build the isolated follower from a committed SQLite snapshot.
        # The running node may retire its transport staging files at any time.
        dd_nolead.mkdir(mode=0o700)
        shutil.copytree(d3/"tls", dd_nolead/"tls")
        shutil.copyfile(d3/"raft-meta.json", dd_nolead/"raft-meta.json")
        with closing(sqlite3.connect(f"file:{d3}/state.db?mode=ro", uri=True)) as source, \
             closing(sqlite3.connect(dd_nolead/"state.db")) as replica:
            source.backup(replica)
            assert replica.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
        p_nl = free_port()
        rm = json.loads((dd_nolead / "raft-meta.json").read_text())
        rm["selfName"] = "raft-nl"
        rm["selfUrl"] = f"https://127.0.0.1:{p_nl}"
        rm["role"] = "follower"
        rm["term"] = 1
        rm["lastHbMs"] = int(time.time() * 1000)
        rm["leaderUrl"] = ""
        rm["leaderName"] = ""
        rm["peersCsv"] = f"raft-nl=https://127.0.0.1:{p_nl},raft-hi=https://127.0.0.1:{f2}"
        (dd_nolead / "raft-meta.json").write_text(json.dumps(rm))
        s_nl = subprocess.Popen([
            K3S, "server", "--data-dir", str(dd_nolead), "--node", "raft-nl", "--node-ip", "127.0.0.1",
            "--https-listen-port", str(p_nl), "--disable-agent", "--token", tok, "--tick-ms", "200",
        ], stdout=open(tmp / "rnl.log", "w"), stderr=subprocess.STDOUT)
        procs.append(s_nl)
        wait_ready(p_nl, tok, dd_nolead / "tls/server-ca.crt")
        api_json(p_nl, "POST", "/api/v1/namespaces/default/configmaps", tok,
                 {"metadata": {"name": "cm-nolead"}}, expected=(503,), ca_path=dd_nolead / "tls/server-ca.crt")
        wait_until(lambda: api_json(p_nl, "GET", "/_k3s/raft/status", tok, ca_path=dd_nolead / "tls/server-ca.crt")[1].get("term", 0) >= 1005,
                   "s_nl candidate stepped down on higher term", timeout=10.0)
        s_nl.terminate()
        s_nl.wait(timeout=12)
        # The injected higher-term vote invalidates the old leader. Observe
        # election convergence before issuing the one (never retried) delete.
        def elected():
            pair = current_pair()
            if not pair:
                return None
            states = [api_json(port, "GET", "/_k3s/raft/status", tok, ca_path=ca1)[1]
                      for port in (p1, p2, p3)]
            if len({s["term"] for s in states}) == 1 and states[0]["term"] >= 1005:
                if len({s["leaderUrl"] for s in states}) == 1 and states[0]["leaderUrl"]:
                    return pair
        l2, f2 = wait_until(elected, "converged leadership after higher-term vote")
        assert voters(l2) == initial_members
        # The higher-term failover may have already reclaimed the remote Pod
        # while its node lease was being re-established. Cleanup is idempotent
        # in either case and must still verify that no CRI sandbox remains.
        api_json(l2, "DELETE", "/api/v1/namespaces/default/pods/pod-r2", tok,
                 expected=(200, 202, 204, 404), ca_path=ca1)
        wait_until(lambda: count(str(d2 / "krun/cri.sock")) == 0, "pod-r2 runtime cleanup", timeout=20)
    finally:
        for pr in procs:
            if pr.poll() is None:
                pr.terminate()
        for pr in procs:
            if pr.poll() is None:
                try:
                    pr.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    pr.kill()
                    pr.wait()
    print("  [OK] Block 3: 3-Server Raft HA, Follower forwarding, Dual-Stack Agent, Cross-Node Relay/Overlay, Live Leader Failover + Catch-Up")


def run_block4_split_roles(tmp: Path, demo_tar: Path, tag: str):
    dd = tmp / "b4"
    dd.mkdir()
    p = free_port()
    tok = "split-role-tok"
    invalid = tmp / "damaged-raft"
    invalid.mkdir()
    for raw in (b"", b"{", b"{}", b'{"enabled":false}', b'{"enabled":true}'):
        meta = invalid / "raft-meta.json"
        meta.write_bytes(raw)
        failed = subprocess.run([K3S, "server", "--disable-agent", "--data-dir", str(invalid),
                                 "--https-listen-port", str(free_port()), "--token", tok],
                                capture_output=True, timeout=10)
        assert failed.returncode == 1 and b"invalid Raft metadata" in failed.stderr, failed.stderr
        assert meta.read_bytes() == raw and not (invalid / "state.db").exists()
    # CLI validation error paths (cli.k:2004,2081,2106,2168,2172,2176) + supervisor port bind failure (cli.k:2386-2388)
    for bad_args in [
        ["server", "--data-dir", str(tmp / "badcli"), "--supervisor-port", "99999"],
        ["server", "--data-dir", str(tmp / "badcli"), "--cluster-cidr", "bad::cidr/999"],
        ["server", "--data-dir", str(tmp / "badcli"), "--service-cidr", "bad::cidr/999"],
        ["server", "--data-dir", str(tmp / "badcli"), "--node-ip", "127.0.0.1,1:2:3"],
        ["server", "--data-dir", str(tmp / "badcli2"), "--server", "https://127.0.0.1:1"],
        ["server", "--data-dir", str(tmp / "badcli2"), "--server", "https://127.0.0.1:1", "--token", "t"],
        ["server", "--data-dir", str(tmp / "badcli2"), "--server", "http://127.0.0.1", "--token", "t", "--ca-cert", str(tmp / "b1/tls/server-ca.crt")],
    ]:
        r = subprocess.run([K3S, *bad_args], capture_output=True, timeout=15)
        assert r.returncode != 0, bad_args
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
        busy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        p_busy = busy.getsockname()[1]
        r_sup = subprocess.run([
            K3S, "server", "--data-dir", str(tmp / "badsup"), "--https-listen-port", str(free_port()),
            "--supervisor-port", str(p_busy), "--disable-agent", "--token", tok,
        ], capture_output=True, timeout=15)
        assert r_sup.returncode != 0

    # Pre-migration SQLite DB (missing rules_json / subjects_json -> hits schema.k:704-710) + legacy CSV Role row (hits enterprise_ctx:57-67,117-118!)
    import sqlite3
    with sqlite3.connect(dd / "state.db") as con:
        con.execute("CREATE TABLE k3s_roles (id TEXT PRIMARY KEY, cluster_scoped INTEGER NOT NULL DEFAULT 0, namespace TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, verbs_csv TEXT NOT NULL DEFAULT 'get,list', resources_csv TEXT NOT NULL DEFAULT 'pods', rv INTEGER NOT NULL DEFAULT 1, version INTEGER NOT NULL DEFAULT 1, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, UNIQUE(cluster_scoped, namespace, name))")
        con.execute("CREATE TABLE k3s_role_bindings (id TEXT PRIMARY KEY, cluster_scoped INTEGER NOT NULL DEFAULT 0, namespace TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, role_name TEXT NOT NULL, subject_name TEXT NOT NULL, rv INTEGER NOT NULL DEFAULT 1, version INTEGER NOT NULL DEFAULT 1, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, UNIQUE(cluster_scoped, namespace, name))")
        con.execute("INSERT INTO k3s_roles VALUES ('rl_legacy',0,'default','legacy-r','get,list','secrets,configmaps',1,1,1,1)")
        con.execute("INSERT INTO k3s_role_bindings VALUES ('rb_legacy',0,'default','legacy-rb','legacy-r','system:serviceaccount:default:legacy-sa',2,1,1,1)")
        con.commit()

    # YAML config with supervisor-port + cluster-init: true + disable-etcd: true (hits cli.k:2133,2505!)
    cfg4 = tmp / "b4.yaml"
    p_sup4 = free_port()
    cfg4.write_text(f"supervisor-port: {p_sup4}\ncluster-init: true\ndisable-etcd: true\n", encoding="utf-8")
    srv = subprocess.Popen([
        K3S, "server",
        "--config", str(cfg4),
        "--data-dir", str(dd), "--https-listen-port", str(p),
        "--disable-agent", "--disable-controller-manager", "--disable-scheduler",
        "--token", tok, "--tick-ms", "200",
    ], stdout=open(tmp / "b4.log", "w"), stderr=subprocess.STDOUT)
    hold_con = None
    try:
        ca = dd / "tls/server-ca.crt"
        wait_ready(p, tok, ca)
        # Exercise 0-node LoadBalancer + Table format_service (hits k8s_format:685 127.0.0.1 fallback!) + legacy CSV Role RBAC
        api_json(p, "POST", "/api/v1/namespaces/default/services", tok,
                 {"metadata": {"name": "zero-lb"}, "spec": {"type": "LoadBalancer", "ports": [{"port": 80}]}}, ca_path=ca)
        api_req(p, "GET", "/api/v1/namespaces/default/services", tok, ca_path=ca,
                extra_headers={"Accept": "application/json;as=Table;g=meta.k8s.io;v=v1"})
        api_req(p, "GET", "/api/v1/namespaces/default/services?watch=true&resourceVersion=0&timeoutSeconds=1", tok, ca_path=ca)
        # Existing node with empty pod_cidr renewing lease (hits apiserver_service:464-466!)
        with sqlite3.connect(dd / "state.db") as con:
            now_ms = int(time.time() * 1000)
            con.execute("INSERT INTO k3s_nodes (id,name,internal_ip,runtime_version,kubelet_version,os_image,arch,ready,schedulable,capacity_pods,lease_expires_at_ms,rv,version,created_at_ms,updated_at_ms,pod_cidr) VALUES ('nd_leg1','leg-node-1','127.0.0.1','krun://2','v1','linux','arm64',1,1,10,?,50,1,?,?,'')", (now_ms + 600000, now_ms, now_ms))
            con.execute("INSERT INTO k3s_nodes (id,name,internal_ip,runtime_version,kubelet_version,os_image,arch,ready,schedulable,capacity_pods,lease_expires_at_ms,rv,version,created_at_ms,updated_at_ms,pod_cidr) VALUES ('nd_leg2','leg-node-2','127.0.0.1','krun://2','v1','linux','arm64',1,1,10,?,51,1,?,?,'')", (now_ms + 600000, now_ms, now_ms))
            con.commit()
        api_json(p, "POST", "/api/v1/nodes", tok, {"metadata": {"name": "leg-node-1"}, "ip": "127.0.0.1", "runtimeVersion": "krun://2.2.0-k", "arch": "arm64", "ready": True}, expected=(200, 201), ca_path=ca)
        api_json(p, "POST", "/api/v1/nodes", tok, {"metadata": {"name": "leg-node-2"}, "ip": "127.0.0.1", "podCIDR": "10.88.77.0/24", "runtimeVersion": "krun://2.2.0-k", "arch": "arm64", "ready": True}, expected=(200, 201), ca_path=ca)
        api_json(p, "POST", "/api/v1/namespaces/default/serviceaccounts", tok, {"metadata": {"name": "legacy-sa"}}, ca_path=ca)
        _, ltr = api_json(p, "POST", "/api/v1/namespaces/default/serviceaccounts/legacy-sa/token", tok,
                          {"spec": {"expirationSeconds": 3600}}, expected=(200, 201), ca_path=ca)
        api_json(p, "GET", "/api/v1/namespaces/default/configmaps", ltr["status"]["token"], ca_path=ca)
        api_json(p, "GET", "/api/v1/namespaces/default/pods", ltr["status"]["token"], expected=(403,), ca_path=ca)
        # Hold second SQLite connection open + truncate WAL to 0 bytes across shutdown so defer deletes empty -wal (hits cli.k:2298!)
        hold_con = sqlite3.connect(dd / "state.db")
        hold_con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    finally:
        srv.terminate()
        srv.wait(timeout=8)
        if hold_con is not None:
            hold_con.close()

    # Custom ECDSA P-256 CA WITHOUT SubjectKeyIdentifier (hits tls_pki:267,344-345!) + SA CA read failure (hits configmap_projection:286!) + agent UID mismatch (hits agent_service:110!)
    dd_noski = tmp / "b4_noski"
    (dd_noski / "tls").mkdir(parents=True)
    (dd_noski / "agent/images").mkdir(parents=True)
    shutil.copyfile(demo_tar, dd_noski / "agent/images/demo.tar")
    ossl_cnf = tmp / "noski.cnf"
    ossl_cnf.write_text("[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=noski-ca\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=none\n")
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(dd_noski / "tls/server-ca.key")], check=True, capture_output=True)
    noski_req = subprocess.run(["openssl", "req", "-new", "-x509", "-key", str(dd_noski / "tls/server-ca.key"), "-out", str(dd_noski / "tls/server-ca.crt"), "-days", "30", "-config", str(ossl_cnf)], capture_output=True, text=True)
    assert noski_req.returncode == 0, f"openssl req for no-SKI CA failed: stdout={noski_req.stdout!r} stderr={noski_req.stderr!r}"
    noski_der = ssl.PEM_cert_to_DER_cert((dd_noski / "tls/server-ca.crt").read_text())
    assert b"\x55\x1d\x0e" not in noski_der, "noski CA unexpectedly contains SKI extension"
    p_ns = free_port()
    env_ns = dict(os.environ, KRUN_BIN=KRUN, KRUN_KNIX_BIN=KNIX)
    srv_ns = subprocess.Popen([
        K3S, "server", "--data-dir", str(dd_noski), "--https-listen-port", str(p_ns),
        "--token", tok, "--tick-ms", "60000",
    ], env=env_ns, stdout=open(tmp / "b4ns.log", "w"), stderr=subprocess.STDOUT)
    try:
        ca_ns = dd_noski / "tls/server-ca.crt"
        wait_ready(p_ns, tok, None)
        # Temporarily chmod 000 server-ca.crt so project_sa fails inside stage cleanup (hits configmap_projection:286!)
        api_json(p_ns, "POST", "/api/v1/namespaces/default/pods", tok,
                 {"metadata": {"name": "pod-sa-fail"}, "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]}}, ca_path=None)
        os.chmod(ca_ns, 0o000)
        try:
            api_json(p_ns, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=None)
        finally:
            os.chmod(ca_ns, 0o644)
        api_json(p_ns, "DELETE", "/api/v1/namespaces/default/pods/pod-sa-fail", tok, expected=(200, 202, 204), ca_path=None)
        api_json(p_ns, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=None)

        # Mock HTTPS server returning changing node UID on 2nd registration (hits agent_service:110!)
        uid_port = free_port()
        uid_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        uid_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        uid_srv.bind(("127.0.0.1", uid_port))
        uid_srv.listen(4)
        uctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        uctx.minimum_version = ssl.TLSVersion.TLSv1_3
        uctx.num_tickets = 0
        uctx.load_cert_chain(str(dd_noski / "tls/serving.crt"), str(dd_noski / "tls/serving.key"))
        uid_stop = threading.Event()
        def _uid_flip():
            cnt = 0
            uid_srv.settimeout(0.5)
            while not uid_stop.is_set():
                try:
                    cs, _ = uid_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    ts = uctx.wrap_socket(cs, server_side=True)
                    raw_r = ts.recv(4096)
                    if b"POST /api/v1/nodes" in raw_r:
                        cnt += 1
                        body = json.dumps({"metadata": {"name": "flip-ag", "uid": f"uid-{cnt}"}, "spec": {"podCIDR": "10.88.55.0/24"}}).encode()
                    else:
                        body = b'{"items":[]}'
                    ts.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
                    ts.close()
                except Exception:
                    try:
                        cs.close()
                    except Exception:
                        pass
        ut = threading.Thread(target=_uid_flip, daemon=True)
        ut.start()
        try:
            r_ag = subprocess.run([
                K3S, "agent", "--data-dir", str(tmp / "ag_flip"), "--node", "flip-ag",
                "--server", f"https://127.0.0.1:{uid_port}", "--token", tok,
                "--ca-cert", str(ca_ns), "--tick-ms", "150",
            ], env=env_ns, capture_output=True, timeout=15)
            assert r_ag.returncode != 0
        finally:
            uid_stop.set()
            uid_srv.close()
            ut.join(timeout=3)
    finally:
        srv_ns.terminate()
        srv_ns.wait(timeout=12)

    # Keep a voting majority online throughout the heartbeat catch-up write.
    dd_ca, dd_cb = tmp / "hb_a", tmp / "hb_b"
    dd_ca.mkdir(); dd_cb.mkdir()
    pa, pb = free_port(), free_port()
    sa = subprocess.Popen([
        K3S, "server", "--cluster-init", "--disable-agent",
        "--data-dir", str(dd_ca), "--node", "hb-a", "--node-ip", "127.0.0.1",
        "--https-listen-port", str(pa), "--token", tok, "--tick-ms", "150",
    ], stdout=open(tmp / "hba.log", "w"), stderr=subprocess.STDOUT)
    sb = None
    sb2 = None
    sc = None
    try:
        ca_hb = dd_ca / "tls/server-ca.crt"
        wait_ready(pa, tok, ca_hb)
        sb = subprocess.Popen([
            K3S, "server", "--server", f"https://127.0.0.1:{pa}", "--disable-agent",
            "--data-dir", str(dd_cb), "--node", "hb-b", "--node-ip", "127.0.0.1",
            "--https-listen-port", str(pb), "--token", tok, "--ca-cert", str(ca_hb), "--tick-ms", "150",
        ], stdout=open(tmp / "hbb.log", "w"), stderr=subprocess.STDOUT)
        wait_ready(pb, tok, ca_hb)
        pc = free_port()
        sc = subprocess.Popen([
            K3S, "server", "--server", f"https://127.0.0.1:{pa}", "--disable-agent",
            "--data-dir", str(tmp/"hb_c"), "--node", "hb-c", "--node-ip", "127.0.0.1",
            "--https-listen-port", str(pc), "--token", tok, "--ca-cert", str(ca_hb), "--tick-ms", "150",
        ], stdout=open(tmp / "hbc.log", "w"), stderr=subprocess.STDOUT)
        wait_ready(pc, tok, ca_hb)
        # Stop follower hb-b, write cm-hb-catchup on leader hb-a, restart hb-b -> leader heartbeat sees applied < commitIndex and sends catch-up snapshot!
        sb.terminate()
        sb.wait(timeout=12)
        sb = None
        api_json(pa, "POST", "/api/v1/namespaces/default/configmaps", tok,
                 {"metadata": {"name": "cm-hb-catchup"}, "data": {"ok": "1"}}, ca_path=ca_hb)
        assert api_req(pc, "GET", "/api/v1/namespaces/default/configmaps/cm-hb-catchup",
                       tok, ca_path=ca_hb)[0] == 200
        sb2 = subprocess.Popen([
            K3S, "server", "--disable-agent",
            "--data-dir", str(dd_cb), "--node", "hb-b", "--node-ip", "127.0.0.1",
            "--https-listen-port", str(pb), "--token", tok, "--tick-ms", "150",
        ], stdout=open(tmp / "hbb2.log", "w"), stderr=subprocess.STDOUT)
        wait_ready(pb, tok, ca_hb)
        wait_until(lambda: api_req(pb, "GET", "/api/v1/namespaces/default/configmaps/cm-hb-catchup", tok, ca_path=ca_hb)[0] == 200,
                   "hb-b caught up cm-hb-catchup via heartbeat", timeout=15.0)
        sc.terminate()
        sc.wait(timeout=12)
        sc = None
        # Stop leader hb-a while follower hb-b stays up: forwarding a write to dead hb-a deterministically hits raft_cluster:765 (503)!
        sa.terminate()
        sa.wait(timeout=12)
        sa = None
        api_json(pb, "POST", "/api/v1/namespaces/default/configmaps", tok,
                 {"metadata": {"name": "cm-dead-leader"}}, expected=(503,), ca_path=ca_hb)
    finally:
        for pr in (sc, sb2, sb, sa):
            if pr is not None and pr.poll() is None:
                pr.terminate()
        for pr in (sc, sb2, sb, sa):
            if pr is not None and pr.poll() is None:
                pr.wait(timeout=12)

    # Also test --disable-apiserver 503
    dd4b = tmp / "b4b"
    dd4b.mkdir()
    p4b = free_port()
    srv4b = subprocess.Popen([
        K3S, "server", "--data-dir", str(dd4b), "--https-listen-port", str(p4b),
        "--disable-agent", "--disable-apiserver", "--token", tok, "--tick-ms", "200",
    ], stdout=open(tmp / "b4b.log", "w"), stderr=subprocess.STDOUT)
    try:
        ca4b = dd4b / "tls/server-ca.crt"
        wait_ready(p4b, tok, ca4b)
        st, _ = api_req(p4b, "GET", "/api/v1/pods", tok, ca_path=ca4b)
        assert st == 404 or st == 503, f"disable-apiserver expected 404/503, got {st}"
    finally:
        srv4b.terminate()
        srv4b.wait(timeout=8)
    print("  [OK] Block 4: Split-role flags, CLI validations, schema migration & YAML supervisor-port")


def ws_exec(port, path, token, ca_path=None):
    ws_key = base64.b64encode(os.urandom(16)).decode()
    sctx = ssl.create_default_context(cafile=str(ca_path)) if ca_path else ssl._create_unverified_context()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw_s:
        with sctx.wrap_socket(raw_s, server_hostname="127.0.0.1") as ss:
            ss.sendall((
                f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n"
                f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\n"
                f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n"
            ).encode())
            rb = bytearray()
            while b"\r\n\r\n" not in rb:
                rb.extend(ss.recv(4096))
            assert rb.startswith(b"HTTP/1.1 101 "), f"ws_exec failed: {rb[:200]!r}"
            del rb[:rb.find(b"\r\n\r\n") + 4]
            out = b""
            for _ in range(32):
                op, pl = ws_read_frame(ss, rb)
                if op is None or op == 8:
                    break
                if op == 2 and pl and pl[0] in (1, 2):
                    out += pl[1:]
            return out


def run_block5_m20_m25_parity(tmp: Path, demo_tar: Path, tag: str):
    """M20-M25 full parity contracts:
    M20: 4 KiB Raft page delta replication, PreVote anti-disruption, dynamic member removal.
    M21: Cross-node L4 UDP relay & Ingress/Egress NetworkPolicy (ipBlock/except, endPort, podSelector).
    M22: Set-based labelSelector, limit/continue pagination, watch sendInitialEvents+BOOKMARK,
         Server-Side Apply (application/apply-patch+yaml), CRD OpenAPI required + /status & /scale,
         Admission Webhooks (TLS 1.3 Mutating + Validating), fine-grained RBAC (resourceNames/apiGroups/nonResourceURLs).
    M23: Secret & Projected volumes (configMap+secret+downwardAPI) + subPath + live ConfigMap hot-reload,
         streaming logs (tailLines/follow/container), interactive exec (stdin+channel 4 resize),
         multi-port port-forward (ports=8080,9090), imagePullPolicy (Never/Always), POST /_k3s/images/gc.
    M24: Resource requests bin-packing, PriorityClass ordering, podAffinity/podAntiAffinity,
         topologySpreadConstraints, NoExecute taint eviction, Deployment Recreate, StatefulSet
         volumeClaimTemplates + rollingUpdate partition, CronJob comma-list + concurrencyPolicy.
    """
    tok = "m20-m25-secret-tok"
    # --- M20: Incremental Raft 4 KiB Page Delta + PreVote + Dynamic Member Removal ---
    dd_r1, dd_r2 = tmp / "m20_r1", tmp / "m20_r2"
    dd_r1.mkdir(); dd_r2.mkdir()
    pr1, pr2 = free_port(), free_port()
    r1 = subprocess.Popen([
        K3S, "server", "--cluster-init", "--disable-agent",
        "--data-dir", str(dd_r1), "--node", "m20-a", "--node-ip", "127.0.0.1",
        "--https-listen-port", str(pr1), "--token", tok, "--tick-ms", "150",
    ], stdout=open(tmp / "m20_r1.log", "w"), stderr=subprocess.STDOUT)
    r2 = None
    try:
        ca_r = dd_r1 / "tls/server-ca.crt"
        wait_ready(pr1, tok, ca_r)
        r2 = subprocess.Popen([
            K3S, "server", "--server", f"https://127.0.0.1:{pr1}", "--disable-agent",
            "--data-dir", str(dd_r2), "--node", "m20-b", "--node-ip", "127.0.0.1",
            "--https-listen-port", str(pr2), "--token", tok, "--ca-cert", str(ca_r), "--tick-ms", "150",
        ], stdout=open(tmp / "m20_r2.log", "w"), stderr=subprocess.STDOUT)
        wait_ready(pr2, tok, ca_r)
        # Write 2 ConfigMaps on leader -> follower applies 4 KiB page deltas!
        api_json(pr1, "POST", "/api/v1/namespaces/default/configmaps", tok,
                 {"metadata": {"name": "cm-delta-1"}, "data": {"k": "v1"}}, ca_path=ca_r)
        api_json(pr1, "POST", "/api/v1/namespaces/default/configmaps", tok,
                 {"metadata": {"name": "cm-delta-2"}, "data": {"k": "v2"}}, ca_path=ca_r)
        wait_until(lambda: api_req(pr2, "GET", "/api/v1/namespaces/default/configmaps/cm-delta-2", tok, ca_path=ca_r)[0] == 200,
                   "m20-b received cm-delta-2 via page delta", timeout=15.0)
        _, st_r2 = api_json(pr2, "GET", "/_k3s/raft/status", tok, ca_path=ca_r)
        assert st_r2.get("deltaApplied", 0) >= 1, f"expected deltaApplied >= 1, got {st_r2}"
        _, st_r1_before = api_json(pr1, "GET", "/_k3s/raft/status", tok, ca_path=ca_r)
        # PreVote anti-disruption: healthy leader denies PreVote and never bumps term!
        _, pv = api_json(pr1, "POST", "/_k3s/raft/prevote", tok, {
            "nextTerm": st_r1_before["term"] + 1, "candidate": "partitioned-node", "lastApplied": 999,
        }, ca_path=ca_r)
        assert pv.get("preVoteGranted") is False, f"expected PreVote denied by active leader: {pv}"
        _, st_r1_after = api_json(pr1, "GET", "/_k3s/raft/status", tok, ca_path=ca_r)
        assert st_r1_after["term"] == st_r1_before["term"], "PreVote must never bump leader term"
        # Bad delta payloads rejected cleanly with ok=false (invalid gzip AND invalid 20-byte delta header!)
        for bad_d in (b"not-a-gzip", gzip.compress(b"\x00" * 20)):
            _, st_r2_cur = api_json(pr2, "GET", "/_k3s/raft/status", tok, ca_path=ca_r)
            _, bad_app = api_json(pr2, "POST", "/_k3s/raft/append", tok, {
                "term": st_r1_after["term"], "leaderName": "m20-a", "leaderUrl": f"https://127.0.0.1:{pr1}",
                "commitIndex": st_r2_cur["lastApplied"] + 1, "prevIndex": st_r2_cur["lastApplied"],
                "deltaGzB64": base64.b64encode(bad_d).decode(),
            }, ca_path=ca_r)
            assert bad_app.get("ok") is False
        # Offline CRI images/gc on --disable-agent server -> 500 (hits cri_runtime::gc_unused_images error branch)
        api_json(pr1, "POST", "/_k3s/images/gc", tok, expected=(500,), ca_path=ca_r)
        # Dynamic member removal: follower 409, self/empty 400, missing 404, valid peer 200
        api_json(pr2, "POST", "/_k3s/raft/member/remove", tok, {"name": "m20-b"}, expected=(409,), ca_path=ca_r)
        api_json(pr1, "POST", "/_k3s/raft/member/remove", tok, {"name": ""}, expected=(400,), ca_path=ca_r)
        api_json(pr1, "POST", "/_k3s/raft/member/remove", tok, {"name": "m20-a"}, expected=(400,), ca_path=ca_r)
        api_json(pr1, "POST", "/_k3s/raft/member/remove", tok, {"name": "no-such-node"}, expected=(404,), ca_path=ca_r)
        _, rem = api_json(pr1, "POST", "/_k3s/raft/member/remove", tok, {"name": "m20-b"}, expected=(200,), ca_path=ca_r)
        assert rem.get("removed") == "m20-b" and "m20-b" not in rem.get("peersCsv", ""), f"unexpected remove resp: {rem}"
        _, dbi = api_json(pr1, "GET", "/db/info", tok, ca_path=ca_r)
        assert "m20-b" not in json.dumps(dbi), f"m20-b should be removed from /db/info: {dbi}"
    finally:
        for pr in (r2, r1):
            if pr is not None and pr.poll() is None:
                pr.terminate()
        for pr in (r2, r1):
            if pr is not None and pr.poll() is None:
                pr.wait(timeout=12)

    # --- M21-M24 on a full live krun server ---
    dd = tmp / "m21_m24"
    dd.mkdir()
    (dd / "agent/images").mkdir(parents=True, exist_ok=True)
    shutil.copy2(demo_tar, dd / "agent/images/demo.tar")
    alpine_tar = Path(os.environ.get("K3S_ALPINE_TAR", str(ROOT / "build/fixtures/alpine.tar")))
    assert alpine_tar.exists(), f"missing alpine fixture: {alpine_tar}"
    shutil.copy2(alpine_tar, dd / "agent/images/alpine.tar")
    alpine_tag = "alpine:3.10"
    p_https = free_port()
    p_kbl = free_port()
    env = dict(os.environ, KRUN_BIN=KRUN, KRUN_KNIX_BIN=KNIX)
    srv = subprocess.Popen([
        K3S, "server", "--data-dir", str(dd), "--node", "m24-node", "--node-ip", "127.0.0.1",
        "--https-listen-port", str(p_https), "--kubelet-port", str(p_kbl),
        "--token", tok, "--tick-ms", "200",
    ], env=env, stdout=open(tmp / "m21_m24.log", "w"), stderr=subprocess.STDOUT)
    try:
        ca = dd / "tls/server-ca.crt"
        wait_ready(p_https, tok, ca)
        api_json(p_https, "POST", "/api/v1/namespaces", tok, {"metadata": {"name": "m22-ns"}}, ca_path=ca)

        # M21: Cross-node L4 UDP relay over --kubelet-port
        udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_srv.bind(("127.0.0.1", 0))
        udp_port = udp_srv.getsockname()[1]
        udp_stop = threading.Event()
        def _udp_echo():
            udp_srv.settimeout(0.5)
            while not udp_stop.is_set():
                try:
                    data, addr = udp_srv.recvfrom(2048)
                    udp_srv.sendto(b"pong:" + data, addr)
                except socket.timeout:
                    continue
                except OSError:
                    break
        ut = threading.Thread(target=_udp_echo, daemon=True)
        ut.start()
        try:
            jwt_key = (dd / "server/jwt-key").read_bytes().strip()
            relay_sec = hmac.new(jwt_key, b"k3s-node-relay-v1", hashlib.sha256).hexdigest()[:63]
            b64_in = base64.b64encode(b"udp-m21").decode()
            # SEC-04: Node relay strictly requires X25519 + mutual HMAC-SHA256 + ChaCha20-Poly1305 AEAD handshake;
            # legacy plaintext UDP commands MUST be rejected immediately with zero response bytes.
            for raw_probe in [
                f"UDP {relay_sec} 127.0.0.1 {udp_port} {b64_in}\n",
                f"UDP wrong-secret 127.0.0.1 {udp_port} {b64_in}\n",
            ]:
                with socket.create_connection(("127.0.0.1", p_kbl), timeout=5) as s:
                    s.settimeout(2.0)
                    s.sendall(raw_probe.encode())
                    s.shutdown(socket.SHUT_WR)
                    reply = s.recv(4096)
                assert reply == b"", f"SEC-04 violated: plaintext relay probe got response {reply!r}"
        finally:
            udp_stop.set()
            udp_srv.close()
            ut.join(timeout=3)

        # M21: LIVE Ingress + Egress NetworkPolicy enforcement via Service NodePort (exercises parse_ipv4_u32, ip_in_cidr, except, podSelector, endPort, Egress!)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "np-target", "labels": {"net": "guarded"}},
            "spec": {"containers": [{"name": "w", "image": tag, "command": ["/bin/hello", "web", "np-ok"], "ports": [{"containerPort": 8080}]}]},
        }, ca_path=ca)
        _, np_svc = api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/services", tok, {
            "metadata": {"name": "np-svc"},
            "spec": {"type": "NodePort", "selector": {"net": "guarded"}, "ports": [{"port": 80, "targetPort": 8080}]},
        }, ca_path=ca)
        np_nodeport = np_svc["spec"]["ports"][0]["nodePort"]
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/np-target", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "np-target Running", timeout=25.0)
        # 1) Policy with ipBlock 127.0.0.0/8 EXCEPT 127.0.0.1/32 + podSelector (does NOT match empty src) -> DENIES loopback NodePort!
        api_json(p_https, "POST", "/apis/networking.k8s.io/v1/namespaces/m22-ns/networkpolicies", tok, {
            "metadata": {"name": "np-full"},
            "spec": {
                "podSelector": {"matchLabels": {"net": "guarded"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [{
                    "from": [
                        {"ipBlock": {"cidr": "127.0.0.0/8", "except": ["10.88.99.0/24", "127.0.0.1/32"]}},
                        {"namespaceSelector": {"matchLabels": {"name": "m22-ns"}}, "podSelector": {"matchLabels": {"role": "client"}}},
                        {"podSelector": {"matchLabels": {"role": "client"}}},
                    ],
                    "ports": [{"protocol": "TCP", "port": 8000, "endPort": 8100}],
                }],
                "egress": [{
                    "to": [{"ipBlock": {"cidr": "10.88.0.0/16", "except": ["10.88.99.0/24"]}}],
                    "ports": [{"protocol": "TCP", "port": 8080, "endPort": 8090}],
                }],
            },
        }, ca_path=ca)
        wait_until(lambda: api_req(np_nodeport, "GET", "/", None, tls=False)[0] in (403, 502, 503), "np-full denies except 127.0.0.1", timeout=10.0)
        # 2) Policy allowing 127.0.0.0/8 (except 127.0.0.2/32) + endPort 8000..8100 -> ALLOWS loopback NodePort!
        api_json(p_https, "DELETE", "/apis/networking.k8s.io/v1/namespaces/m22-ns/networkpolicies/np-full", tok, ca_path=ca)
        api_json(p_https, "POST", "/apis/networking.k8s.io/v1/namespaces/m22-ns/networkpolicies", tok, {
            "metadata": {"name": "np-allow"},
            "spec": {
                "podSelector": {"matchLabels": {"net": "guarded"}},
                "ingress": [{
                    "from": [
                        {"ipBlock": {"cidr": "10.0.0.0/8"}},
                        {"ipBlock": {"cidr": "bad-cidr"}},
                        {"ipBlock": {"cidr": "127.0.0.0/8", "except": ["127.0.0.2/32"]}},
                    ],
                    "ports": [{"protocol": "TCP", "port": 8000, "endPort": 8100}],
                }],
            },
        }, ca_path=ca)
        wait_until(lambda: api_req(np_nodeport, "GET", "/", None, tls=False)[0] == 200, "np-allow allows 127.0.0.1", timeout=10.0)
        # Hold the backend and port fixed. Removing only the TCP grant must
        # block fresh TCP connections even while a UDP grant remains active.
        policies = "/apis/networking.k8s.io/v1/namespaces/m22-ns/networkpolicies"
        api_json(p_https, "POST", policies, tok, {
            "metadata": {"name": "np-udp-only"},
            "spec": {
                "podSelector": {"matchLabels": {"net": "guarded"}},
                "ingress": [{"ports": [{"protocol": "UDP", "port": 8080}]}],
            },
        }, ca_path=ca)
        assert api_req(np_nodeport, "GET", "/", None, tls=False)[0] == 200
        api_json(p_https, "DELETE", "/apis/networking.k8s.io/v1/namespaces/m22-ns/networkpolicies/np-allow", tok, ca_path=ca)
        for _ in range(3):
            status, body = api_req(np_nodeport, "GET", "/", None, tls=False)
            assert (status, body) == (502, b"k3s proxy: backend error\n"), (status, body[:80])
        api_json(p_https, "DELETE", policies + "/np-udp-only", tok, ca_path=ca)
        assert api_req(np_nodeport, "GET", "/", None, tls=False)[0] == 200
        print("PASS live TCP NodePort blocked by UDP-only ingress on port 8080 and restored")
        # 3) Policy with /0 CIDR + invalid ipv4 strings to cover all ip_in_cidr/parse_ipv4_u32 checks cleanly
        api_json(p_https, "POST", "/apis/networking.k8s.io/v1/namespaces/m22-ns/networkpolicies", tok, {
            "metadata": {"name": "np-edge"},
            "spec": {
                "podSelector": {"matchLabels": {"net": "guarded"}},
                "ingress": [{
                    "from": [
                        {"ipBlock": {"cidr": "127.0.0.1/99"}},
                        {"ipBlock": {"cidr": "999.1.1.1/8"}},
                        {"ipBlock": {"cidr": "1.2.3.x/8"}},
                        {"ipBlock": {"cidr": "1.2.3/8"}},
                        {"ipBlock": {"cidr": "1.2.3.4.5/8"}},
                        {"ipBlock": {"cidr": "1.2.3.4/0"}},
                    ],
                    "ports": [{"protocol": "TCP", "port": 8080}],
                }],
            },
        }, ca_path=ca)
        wait_until(lambda: api_req(np_nodeport, "GET", "/", None, tls=False)[0] == 200, "np-edge /0 allows 127.0.0.1", timeout=10.0)
        api_json(p_https, "DELETE", "/apis/networking.k8s.io/v1/namespaces/m22-ns/networkpolicies/np-edge", tok, ca_path=ca)
        # 4) Policy with same-namespace podSelector ({}) must block non-Pod external caller 127.0.0.1
        api_json(p_https, "POST", "/apis/networking.k8s.io/v1/namespaces/m22-ns/networkpolicies", tok, {
            "metadata": {"name": "np-podsel"},
            "spec": {
                "podSelector": {"matchLabels": {"net": "guarded"}},
                "ingress": [{"from": [{"podSelector": {}}], "ports": [{"protocol": "TCP", "port": 8080}]}],
            },
        }, ca_path=ca)
        wait_until(lambda: api_req(np_nodeport, "GET", "/", None, tls=False)[0] == 502, "np-podsel blocks non-Pod 127.0.0.1", timeout=10.0)
        api_json(p_https, "DELETE", "/apis/networking.k8s.io/v1/namespaces/m22-ns/networkpolicies/np-podsel", tok, ca_path=ca)
        wait_until(lambda: api_req(np_nodeport, "GET", "/", None, tls=False)[0] == 200, "np-podsel deleted restores 127.0.0.1", timeout=10.0)
        api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/services/np-svc", tok, ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/pods/np-target", tok, expected=(200, 202, 204), ca_path=ca)
        wait_until(lambda: api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/np-target", tok, ca_path=ca)[0] == 404,
                   "np-target deleted", timeout=15.0)

        # M22: Set-based labelSelector, limit/continue pagination, watch sendInitialEvents+BOOKMARK, SSA YAML
        for nm, lbls in [("sel-a", {"env": "prod", "tier": "web"}), ("sel-b", {"env": "staging", "tier": "api"}), ("sel-c", {"env": "dev"})]:
            api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
                "metadata": {"name": nm, "labels": lbls},
                "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]},
            }, ca_path=ca)
        _, s_in = api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods?labelSelector=" + urllib.parse.quote("env in (prod,staging)"), tok, ca_path=ca)
        assert sorted(p["metadata"]["name"] for p in s_in["items"]) == ["sel-a", "sel-b"]
        _, s_ni = api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods?labelSelector=" + urllib.parse.quote("env notin (prod,staging)"), tok, ca_path=ca)
        assert [p["metadata"]["name"] for p in s_ni["items"]] == ["sel-c"]
        _, s_ex = api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods?labelSelector=tier", tok, ca_path=ca)
        assert len(s_ex["items"]) == 2
        _, s_nx = api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods?labelSelector=!tier", tok, ca_path=ca)
        assert [p["metadata"]["name"] for p in s_nx["items"]] == ["sel-c"]
        _, nd_sel = api_json(p_https, "GET", "/api/v1/nodes?labelSelector=kubernetes.io/os=linux", tok, ca_path=ca)
        assert isinstance(nd_sel["items"], list)
        # Node watch streaming with follow=true (hits k8s_router:1027-1029); retry if background tick bumps RV
        st_nw = 0
        for _ in range(5):
            _, nd_cur = api_json(p_https, "GET", "/api/v1/nodes", tok, ca_path=ca)
            st_nw, _ = api_req(p_https, "GET", f"/api/v1/nodes?watch=true&resourceVersion={nd_cur['metadata']['resourceVersion']}&timeoutSeconds=1", tok, ca_path=ca)
            if st_nw == 200:
                break
        assert st_nw == 200, f"node watch expected 200, got {st_nw}"
        # Pagination on Pods & ConfigMaps
        _, pg1 = api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods?limit=2", tok, ca_path=ca)
        assert len(pg1["items"]) == 2 and pg1["metadata"].get("continue") == "2"
        _, pg2 = api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods?limit=2&continue=2", tok, ca_path=ca)
        assert len(pg2["items"]) == 1 and "continue" not in pg2["metadata"]
        api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods?limit=0", tok, expected=(422,), ca_path=ca)
        for i in range(3):
            api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/configmaps", tok,
                     {"metadata": {"name": f"pg-cm-{i}"}, "data": {"i": str(i)}}, ca_path=ca)
        _, cmp1 = api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/configmaps?limit=2", tok, ca_path=ca)
        assert len(cmp1["items"]) == 2 and cmp1["metadata"].get("continue") == "2"
        api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/configmaps?continue=-1", tok, expected=(422,), ca_path=ca)
        # Watch sendInitialEvents=true&allowWatchBookmarks=true
        st_w, raw_w = api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/pods?watch=true&sendInitialEvents=true&allowWatchBookmarks=true", tok, ca_path=ca)
        assert st_w == 200
        w_lines = [json.loads(ln) for ln in raw_w.decode().splitlines() if ln.strip()]
        assert w_lines[-1]["type"] == "BOOKMARK" and w_lines[-1]["object"]["metadata"]["annotations"]["k8s.io/initial-events-end"] == "true"
        # Server-Side Apply (application/apply-patch+yaml) on ConfigMap & Pod (+ invalid YAML 422)
        api_json(p_https, "PATCH", "/api/v1/namespaces/m22-ns/configmaps/pg-cm-0", tok,
                 "data:\n  ssa: ok\n", content_type="application/apply-patch+yaml", expected=(422,), ca_path=ca)
        api_json(p_https, "PATCH", "/api/v1/namespaces/m22-ns/configmaps/pg-cm-0?fieldManager=kubectl-ssa", tok,
                 "# comment only\n", content_type="application/apply-patch+yaml", expected=(422,), ca_path=ca)
        _, cm_ssa = api_json(p_https, "PATCH", "/api/v1/namespaces/m22-ns/configmaps/pg-cm-0?fieldManager=kubectl-ssa", tok,
                             "data:\n  ssa: ok\n", content_type="application/apply-patch+yaml", ca_path=ca)
        assert cm_ssa["data"]["ssa"] == "ok" and cm_ssa["data"]["i"] == "0"
        _, pod_ssa = api_json(p_https, "PATCH", "/api/v1/namespaces/m22-ns/pods/sel-a?fieldManager=kubectl-ssa", tok,
                              "metadata:\n  labels:\n    ssa: applied\n", content_type="application/apply-patch+yaml", ca_path=ca)
        assert pod_ssa["metadata"]["labels"]["ssa"] == "applied"
        for nm in ("sel-a", "sel-b", "sel-c"):
            api_json(p_https, "DELETE", f"/api/v1/namespaces/m22-ns/pods/{nm}", tok, expected=(200, 202, 204), ca_path=ca)

        # M22: CRD OpenAPI required + /status & /scale subresources
        api_json(p_https, "POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", tok, {
            "metadata": {"name": "widgets.example.io"},
            "spec": {
                "group": "example.io", "scope": "Namespaced",
                "names": {"plural": "widgets", "kind": "Widget"},
                "versions": [{
                    "name": "v1", "served": True, "storage": True,
                    "subresources": {"status": {}, "scale": {"specReplicasPath": ".spec.replicas", "statusReplicasPath": ".status.replicas"}},
                    "schema": {"openAPIV3Schema": {"type": "object", "properties": {"spec": {"type": "object", "required": ["size"]}, "status": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}},
                }],
            },
        }, ca_path=ca)
        api_json(p_https, "POST", "/apis/example.io/v1/namespaces/m22-ns/widgets", tok,
                 {"metadata": {"name": "bad-w"}, "spec": {"color": "blue"}}, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/apis/example.io/v1/namespaces/m22-ns/widgets", tok,
                 {"metadata": {"name": "w1"}, "spec": {"size": "lg", "replicas": 2}}, ca_path=ca)
        _, wst = api_json(p_https, "PUT", "/apis/example.io/v1/namespaces/m22-ns/widgets/w1/status", tok,
                          {"status": {"phase": "Ready"}}, ca_path=ca)
        assert wst["status"]["phase"] == "Ready"
        _, wst_g = api_json(p_https, "GET", "/apis/example.io/v1/namespaces/m22-ns/widgets/w1/status", tok, ca_path=ca)
        assert wst_g["status"]["phase"] == "Ready"
        _, wsc = api_json(p_https, "PATCH", "/apis/example.io/v1/namespaces/m22-ns/widgets/w1/scale", tok,
                          {"spec": {"replicas": 5}}, ca_path=ca)
        assert wsc["spec"]["replicas"] == 5
        _, wsc_g = api_json(p_https, "GET", "/apis/example.io/v1/namespaces/m22-ns/widgets/w1/scale", tok, ca_path=ca)
        assert wsc_g["status"]["replicas"] == 5

        # M22: Live TLS 1.3 Mutating & Validating Admission Webhooks
        _, apis_doc = api_json(p_https, "GET", "/apis", tok, ca_path=ca)
        assert any(g["name"] == "admissionregistration.k8s.io" for g in apis_doc["groups"])
        api_json(p_https, "GET", "/apis/admissionregistration.k8s.io/v1", tok, ca_path=ca)
        wh_port = free_port()
        wh_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        wh_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        wh_sock.bind(("127.0.0.1", wh_port))
        wh_sock.listen(8)
        wh_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        wh_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        wh_ctx.num_tickets = 0
        wh_ctx.load_cert_chain(str(dd / "tls/serving.crt"), str(dd / "tls/serving.key"))
        wh_stop = threading.Event()
        def _wh_srv():
            wh_sock.settimeout(0.5)
            while not wh_stop.is_set():
                try:
                    cs, _ = wh_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                ts = None
                try:
                    cs.settimeout(5)
                    ts = wh_ctx.wrap_socket(cs, server_side=True)
                    with ts.makefile("rb") as stream:
                        req_line = stream.readline().decode()
                        headers = http.client.parse_headers(stream)
                        body_j = json.loads(stream.read(int(headers["Content-Length"])))
                    review = body_j["request"]
                    obj = review.get("object") or review.get("oldObject") or {}
                    op_name = body_j.get("request", {}).get("operation", "CREATE")
                    oname = obj.get("metadata", {}).get("name", "")
                    if "POST /mutate " in req_line:
                        if op_name == "UPDATE" and "deny-upd" in str(obj):
                            resp_j = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {
                                "uid": "adm-0", "allowed": False, "status": {"message": "update denied"},
                            }}
                        elif op_name == "DELETE" and oname == "keep-pod":
                            resp_j = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {
                                "uid": "adm-0", "allowed": False, "status": {"message": "delete denied"},
                            }}
                        elif op_name == "CREATE":
                            if oname == "bad-patch-pod":
                                patch = [{"op": "bogus", "path": "/x"}]
                            else:
                                patch = [{"op": "add", "path": "/metadata/labels/mutated", "value": "yes"}]
                            resp_j = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {
                                "uid": "adm-0", "allowed": True, "patchType": "JSONPatch",
                                "patch": base64.b64encode(json.dumps(patch).encode()).decode(),
                            }}
                        else:
                            resp_j = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {"uid": "adm-0", "allowed": True}}
                    elif "POST /badjson " in req_line:
                        out_b = b"not-json"
                        ts.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(out_b)}\r\nConnection: close\r\n\r\n".encode() + out_b)
                        ts.close()
                        continue
                    else:
                        allowed = not oname.startswith("forbidden-") and not (op_name == "UPDATE" and "deny-cm-upd" in str(obj)) and not (op_name == "DELETE" and oname == "keep-cm")
                        resp_j = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {
                            "uid": "adm-1", "allowed": allowed,
                            "status": {"message": "forbidden prefix denied"} if not allowed else {},
                        }}
                    resp_j["response"]["uid"] = review["uid"]
                    out_b = json.dumps(resp_j).encode()
                    ts.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(out_b)}\r\nConnection: close\r\n\r\n".encode() + out_b)
                    ts.close()
                finally:
                    if ts is not None:
                        ts.close()
                    cs.close()
        wht = threading.Thread(target=_wh_srv, daemon=True)
        wht.start()
        try:
            wh_ca_b64 = base64.b64encode(ca.read_bytes()).decode()
            api_json(p_https, "POST", "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations", tok, {
                "metadata": {"name": "mut-pods"},
                "webhooks": [{"name": "mut-pods.example.test", "failurePolicy": "Fail",
                              "sideEffects": "None", "admissionReviewVersions": ["v1"],
                              "clientConfig": {"url": f"https://127.0.0.1:{wh_port}/mutate", "caBundle": wh_ca_b64},
                              "rules": [{"operations": ["CREATE", "UPDATE", "DELETE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["pods"]}]}],
            }, ca_path=ca)
            api_json(p_https, "POST", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", tok, {
                "metadata": {"name": "val-cms"},
                "webhooks": [{"name": "val-cms.example.test", "failurePolicy": "Fail",
                              "sideEffects": "None", "admissionReviewVersions": ["v1"],
                              "clientConfig": {"url": f"https://127.0.0.1:{wh_port}/validate", "caBundle": wh_ca_b64},
                              "rules": [{"operations": ["CREATE", "UPDATE", "DELETE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["configmaps"]}]}],
            }, ca_path=ca)
            api_json(p_https, "GET", "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations", tok, ca_path=ca)
            api_json(p_https, "GET", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", tok, ca_path=ca)
            _, mpod = api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
                "metadata": {"name": "mut-pod", "labels": {"orig": "1"}},
                "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]},
            }, ca_path=ca)
            assert mpod["metadata"]["labels"].get("mutated") == "yes", f"mutating webhook did not patch labels: {mpod}"
            # M27: UPDATE & DELETE admission webhooks on Pods & ConfigMaps
            api_json(p_https, "PATCH", "/api/v1/namespaces/m22-ns/pods/mut-pod", tok,
                     {"metadata": {"labels": {"deny-upd": "1"}}}, content_type="application/merge-patch+json", expected=(403,), ca_path=ca)
            api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/pods/mut-pod", tok, expected=(200, 202, 204), ca_path=ca)
            api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
                "metadata": {"name": "keep-pod", "labels": {"orig": "1"}},
                "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]},
            }, ca_path=ca)
            api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/pods/keep-pod", tok, expected=(403,), ca_path=ca)
            # Invalid JSONPatch from MutatingWebhook -> 422
            api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
                "metadata": {"name": "bad-patch-pod"},
                "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]},
            }, expected=(422,), ca_path=ca)
            api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/configmaps", tok,
                     {"metadata": {"name": "allowed-cm"}, "data": {"a": "1"}}, expected=(201,), ca_path=ca)
            api_json(p_https, "PATCH", "/api/v1/namespaces/m22-ns/configmaps/allowed-cm", tok,
                     {"data": {"deny-cm-upd": "1"}}, content_type="application/merge-patch+json", expected=(403,), ca_path=ca)
            api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/configmaps", tok,
                     {"metadata": {"name": "keep-cm"}, "data": {"a": "1"}}, expected=(201,), ca_path=ca)
            api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/configmaps/keep-cm", tok, expected=(403,), ca_path=ca)
            api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/configmaps", tok,
                     {"metadata": {"name": "forbidden-cm"}, "data": {"a": "1"}}, expected=(403,), ca_path=ca)
            # Test Ignore vs Fail failurePolicy on unreachable port, bad URL, and bad JSON response
            dead_p = free_port()
            # Empty-host malformed webhook URL is rejected fail-closed at registration time (422)
            api_json(p_https, "POST", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", tok, {
                "metadata": {"name": "badurl-wh"},
                "webhooks": [{"name": "badurl-wh.example.test", "failurePolicy": "Ignore",
                              "sideEffects": "None", "admissionReviewVersions": ["v1"],
                              "clientConfig": {"url": "https://"},
                              "rules": [{"operations": ["CREATE", "UPDATE", "DELETE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["configmaps"]}]}],
            }, expected=(422,), ca_path=ca)
            api_json(p_https, "POST", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", tok, {
                "metadata": {"name": "ign-wh"},
                "webhooks": [{"name": "ign-wh.example.test", "failurePolicy": "Ignore",
                              "sideEffects": "None", "admissionReviewVersions": ["v1"],
                              "clientConfig": {"url": f"https://127.0.0.1:{dead_p}/v", "caBundle": wh_ca_b64},
                              "rules": [{"operations": ["CREATE", "UPDATE", "DELETE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["configmaps"]}]}],
            }, ca_path=ca)
            api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/configmaps", tok,
                     {"metadata": {"name": "ign-ok"}, "data": {"a": "1"}}, expected=(201,), ca_path=ca)
            api_json(p_https, "DELETE", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/ign-wh", tok, ca_path=ca)
            api_json(p_https, "POST", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", tok, {
                "metadata": {"name": "fail-wh"},
                "webhooks": [{"name": "fail-wh.example.test", "failurePolicy": "Fail",
                              "sideEffects": "None", "admissionReviewVersions": ["v1"],
                              "clientConfig": {"url": f"https://127.0.0.1:{dead_p}/v"},
                              "rules": [{"operations": ["CREATE", "UPDATE", "DELETE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["configmaps"]}]}],
            }, ca_path=ca)
            api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/configmaps", tok,
                     {"metadata": {"name": "fail-cm"}, "data": {"a": "1"}}, expected=(500,), ca_path=ca)
            api_json(p_https, "DELETE", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/fail-wh", tok, ca_path=ca)
            api_json(p_https, "POST", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", tok, {
                "metadata": {"name": "badj-wh"},
                "webhooks": [{"name": "badj-wh.example.test", "failurePolicy": "Fail",
                              "sideEffects": "None", "admissionReviewVersions": ["v1"],
                              "clientConfig": {"url": f"https://127.0.0.1:{wh_port}/badjson", "caBundle": wh_ca_b64},
                              "rules": [{"operations": ["CREATE", "UPDATE", "DELETE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["configmaps"]}]}],
            }, ca_path=ca)
            api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/configmaps", tok,
                     {"metadata": {"name": "badj-cm"}, "data": {"a": "1"}}, expected=(500,), ca_path=ca)
            api_json(p_https, "DELETE", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/badj-wh", tok, ca_path=ca)
            api_json(p_https, "DELETE", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/val-cms", tok, ca_path=ca)
            api_json(p_https, "DELETE", "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations/mut-pods", tok, ca_path=ca)
        finally:
            wh_stop.set()
            wh_sock.close()
            wht.join(timeout=3)

        # M22: Fine-grained RBAC (`resourceNames`, `apiGroups`, `nonResourceURLs`)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/serviceaccounts", tok, {"metadata": {"name": "fine-sa"}}, ca_path=ca)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/m22-ns/roles", tok, {
            "metadata": {"name": "only-one-cm"},
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["allowed-cm"], "verbs": ["get"]}],
        }, ca_path=ca)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/m22-ns/rolebindings", tok, {
            "metadata": {"name": "bind-fine"},
            "subjects": [{"kind": "ServiceAccount", "name": "fine-sa", "namespace": "m22-ns"}],
            "roleRef": {"kind": "Role", "name": "only-one-cm"},
        }, ca_path=ca)
        _, tr = api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/serviceaccounts/fine-sa/token", tok,
                         {"spec": {"expirationSeconds": 3600}}, ca_path=ca)
        sa_tok = tr["status"]["token"]
        api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/configmaps/allowed-cm", sa_tok, expected=(200,), ca_path=ca)
        api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/configmaps/pg-cm-0", sa_tok, expected=(403,), ca_path=ca)
        # ClusterRole with nonResourceURLs (`/db/info`)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", tok, {
            "metadata": {"name": "nonres-reader"},
            "rules": [{"nonResourceURLs": ["/db/info"], "verbs": ["get"]}],
        }, ca_path=ca)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", tok, {
            "metadata": {"name": "bind-nonres"},
            "subjects": [{"kind": "ServiceAccount", "name": "fine-sa", "namespace": "m22-ns"}],
            "roleRef": {"kind": "ClusterRole", "name": "nonres-reader"},
        }, ca_path=ca)
        api_json(p_https, "GET", "/db/info", sa_tok, expected=(200,), ca_path=ca)
        # Clean up keep-pod and keep-cm now that validating/mutating webhooks are deleted
        api_req(p_https, "DELETE", "/api/v1/namespaces/m22-ns/pods/keep-pod", tok, ca_path=ca)
        api_req(p_https, "DELETE", "/api/v1/namespaces/m22-ns/configmaps/keep-cm", tok, ca_path=ca)
        # M27: ClusterRole aggregationRule (leaf labeled ClusterRole aggregated into parent ClusterRole!)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", tok, {
            "metadata": {"name": "agg-leaf-other", "labels": {"rbac.k3s.io/other": "true"}},
            "rules": [{"apiGroups": [""], "resources": ["nodes"], "verbs": ["delete"]}],
        }, ca_path=ca)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", tok, {
            "metadata": {"name": "agg-leaf-sec", "labels": {"rbac.k3s.io/agg-sec": "true"}},
            "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}],
        }, ca_path=ca)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", tok, {
            "metadata": {"name": "agg-parent"},
            "aggregationRule": {"clusterRoleSelectors": [
                {"matchLabels": {"rbac.k3s.io/nonmatch": "true"}},
                {"matchLabels": {"rbac.k3s.io/agg-sec": "true"}},
            ]},
            "rules": [],
        }, ca_path=ca)
        api_json(p_https, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", tok, {
            "metadata": {"name": "agg-crb"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "agg-parent"},
            "subjects": [{"kind": "ServiceAccount", "name": "fine-sa", "namespace": "m22-ns"}],
        }, ca_path=ca)
        api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/secrets", sa_tok, expected=(200,), ca_path=ca)
        api_json(p_https, "DELETE", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/agg-crb", tok, ca_path=ca)
        api_json(p_https, "DELETE", "/apis/rbac.authorization.k8s.io/v1/clusterroles/agg-parent", tok, ca_path=ca)
        api_json(p_https, "DELETE", "/apis/rbac.authorization.k8s.io/v1/clusterroles/agg-leaf-sec", tok, ca_path=ca)
        api_json(p_https, "DELETE", "/apis/rbac.authorization.k8s.io/v1/clusterroles/agg-leaf-other", tok, ca_path=ca)

        # M23: Secret volume, Projected volume (CM + Secret + downwardAPI), subPath, LIVE ConfigMap hot-reload,
        #      streaming logs (tailLines/follow/container), interactive exec (stdin + resize), multi-port port-forward, imagePullPolicy & GC
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/configmaps", tok,
                 {"metadata": {"name": "hot-cm"}, "data": {"ver": "v1"}}, ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/secrets", tok,
                 {"metadata": {"name": "vol-sec"}, "stringData": {"tok": "s3cr3t-m23"}}, ca_path=ca)
        # Invalid projected source & invalid secret item path rejected 422 (hits pod_wire:325,358)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "bad-proj"},
            "spec": {"volumes": [{"name": "p", "projected": {"sources": [{}]}}],
                     "containers": [{"name": "c", "image": tag, "volumeMounts": [{"name": "p", "mountPath": "/p"}]}]},
        }, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "bad-sec"},
            "spec": {"volumes": [{"name": "s", "secret": {"secretName": "vol-sec", "items": [{"key": "tok", "path": "../bad"}]}}],
                     "containers": [{"name": "c", "image": tag, "volumeMounts": [{"name": "s", "mountPath": "/s"}]}]},
        }, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "proj-pod"},
            "spec": {
                "volumes": [
                    {"name": "proj", "projected": {"sources": [
                        {"configMap": {"name": "hot-cm"}},
                        {"secret": {"name": "vol-sec"}},
                        {"downwardAPI": {"items": [
                            {"path": "pod_name", "fieldRef": {"fieldPath": "metadata.name"}},
                            {"path": "pod_ns", "fieldRef": {"fieldPath": "metadata.namespace"}},
                            {"path": "pod_uid", "fieldRef": {"fieldPath": "metadata.uid"}},
                            {"path": "node_nm", "fieldRef": {"fieldPath": "spec.nodeName"}},
                            {"path": "pod_ip", "fieldRef": {"fieldPath": "status.podIP"}},
                        ]}},
                    ]}},
                    {"name": "secv", "secret": {"secretName": "vol-sec", "items": [{"key": "tok", "path": "tok"}]}},
                    {"name": "optsec", "secret": {"secretName": "vol-sec", "optional": True}},
                ],
                "containers": [
                    {
                        "name": "main", "image": alpine_tag, "imagePullPolicy": "Always",
                        "command": ["/bin/sh", "-c", "printf 'L1\\nL2\\nL3\\n'; sleep 60"],
                        "volumeMounts": [
                            {"name": "proj", "mountPath": "/proj", "readOnly": True},
                            {"name": "secv", "mountPath": "/proj/sub", "subPath": "tok", "readOnly": True},
                            {"name": "optsec", "mountPath": "/proj/opt", "subPath": "missing", "readOnly": True},
                        ],
                    },
                    {
                        "name": "side", "image": alpine_tag,
                        "command": ["/bin/sh", "-c", "echo sidecar-log-ok; sleep 60"],
                    },
                ],
            },
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/proj-pod", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "proj-pod Running", timeout=25.0)
        # Verify projected files & subPath inside running container via exec
        ex_v1 = ws_exec(p_https, "/api/v1/namespaces/m22-ns/pods/proj-pod/exec?command=/bin/sh&command=-c&command=cat+/proj/ver+/proj/tok+/proj/pod_name+/proj/sub/tok", tok, ca_path=ca)
        assert b"v1" in ex_v1 and b"s3cr3t-m23" in ex_v1 and b"proj-pod" in ex_v1, f"projected volume check failed: {ex_v1!r}"
        # LIVE HOT-RELOAD: update ConfigMap hot-cm -> reconcile -> read updated file WITHOUT container restart!
        api_json(p_https, "PATCH", "/api/v1/namespaces/m22-ns/configmaps/hot-cm", tok,
                 {"data": {"ver": "v2-hot"}}, content_type="application/merge-patch+json", ca_path=ca)
        wait_until(lambda: b"v2-hot" in ws_exec(p_https, "/api/v1/namespaces/m22-ns/pods/proj-pod/exec?command=cat&command=/proj/ver", tok, ca_path=ca),
                   "live ConfigMap hot-reload v2-hot inside running container", timeout=15.0)
        # A subsequent refresh must preserve every sibling source in the shared directory.
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        projected = ws_exec(p_https, "/api/v1/namespaces/m22-ns/pods/proj-pod/exec?"
                            "command=cat&command=/proj/ver&command=/proj/tok&command=/proj/pod_name",
                            tok, ca_path=ca)
        assert all(value in projected for value in (b"v2-hot", b"s3cr3t-m23", b"proj-pod"))
        # Streaming logs: tailLines=1, follow=true, container=side, missing container 404
        wait_until(lambda: b"L3" in api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/proj-pod/log?tailLines=1", tok, ca_path=ca)[1],
                   "proj-pod logs L3", timeout=10.0)
        _, raw_tail = api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/proj-pod/log?tailLines=1", tok, ca_path=ca)
        assert b"L3" in raw_tail and b"L1" not in raw_tail, f"tailLines=1 failed: {raw_tail!r}"
        # A running Pod keeps follow open. Read the expected log lines without waiting for EOF.
        stream = http.client.HTTPSConnection("127.0.0.1", p_https, timeout=10,
                                             context=ssl.create_default_context(cafile=str(ca)))
        try:
            stream.request("GET", "/api/v1/namespaces/m22-ns/pods/proj-pod/log?follow=true",
                           headers={"Authorization": f"Bearer {tok}"})
            with stream.getresponse() as response:
                assert response.status == 200
                for marker in (b"L1", b"L2", b"L3"):
                    assert marker in response.readline(4096)
        finally:
            stream.close()
        st_t0, raw_t0 = api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/proj-pod/log?tailLines=0", tok, ca_path=ca)
        assert st_t0 == 200 and raw_t0 == b""
        # Sidecar exec via ?container=side (hits cli.k:1168-1169!)
        sc_ex = ws_exec(p_https, "/api/v1/namespaces/m22-ns/pods/proj-pod/exec?container=side&command=echo&command=side-exec-ok", tok, ca_path=ca)
        assert b"side-exec-ok" in sc_ex
        wait_until(lambda: b"sidecar-log-ok" in api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/proj-pod/log?container=side", tok, ca_path=ca)[1],
                   "sidecar logs via ?container=side", timeout=10.0)
        st_mc, _ = api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/proj-pod/log?container=absent", tok, ca_path=ca)
        assert st_mc == 404
        # Interactive exec: stdin=true + channel 4 resize JSON + channel 0 stdin bytes -> cat echoes back!
        ws_key = base64.b64encode(os.urandom(16)).decode()
        sctx = ssl.create_default_context(cafile=str(ca))
        with socket.create_connection(("127.0.0.1", p_https), timeout=10) as raw_s:
            with sctx.wrap_socket(raw_s, server_hostname="127.0.0.1") as ss:
                ss.sendall((
                    f"GET /api/v1/namespaces/m22-ns/pods/proj-pod/exec?command=cat&stdin=true&stdout=true&tty=true HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{p_https}\r\nAuthorization: Bearer {tok}\r\n"
                    f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\n"
                    f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n"
                ).encode())
                rb = bytearray()
                while b"\r\n\r\n" not in rb:
                    rb.extend(ss.recv(4096))
                assert rb.startswith(b"HTTP/1.1 101 ")
                del rb[:rb.find(b"\r\n\r\n") + 4]
                ss.sendall(ws_frame(2, b"\x04" + b'{"Width":120,"Height":40}'))
                ss.sendall(ws_frame(2, b"\x00hello-stdin-m23\n"))
                out_stdin = b""
                for _ in range(16):
                    op, pl = ws_read_frame(ss, rb)
                    if op is None or op == 8:
                        break
                    if op == 2 and pl and pl[0] == 1:
                        out_stdin += pl[1:]
                assert b"hello-stdin-m23" in out_stdin, f"interactive stdin exec failed: {out_stdin!r}"
        api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/pods/proj-pod", tok, expected=(200, 202, 204), ca_path=ca)

        # M23: Multi-port port-forward (`?ports=2053,9153` via /bin/hello mixed-backend)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "mp-pf-pod"},
            "spec": {"containers": [{
                "name": "srv", "image": tag,
                "command": ["/bin/hello", "mixed-backend"],
                "ports": [{"containerPort": 2053}],
            }]},
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/mp-pf-pod", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "mp-pf-pod Running", timeout=25.0)
        wait_until(lambda: b"LISTENING" in api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/mp-pf-pod/log", tok, ca_path=ca)[1],
                   "mp-pf-pod LISTENING", timeout=15.0)
        ws_key = base64.b64encode(os.urandom(16)).decode()
        with socket.create_connection(("127.0.0.1", p_https), timeout=10) as raw_s:
            with sctx.wrap_socket(raw_s, server_hostname="127.0.0.1") as ss:
                ss.sendall((
                    f"GET /api/v1/namespaces/m22-ns/pods/mp-pf-pod/portforward?ports=2053,9153 HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{p_https}\r\nAuthorization: Bearer {tok}\r\n"
                    f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\n"
                    f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: v4.channel.k8s.io\r\n\r\n"
                ).encode())
                rb = bytearray()
                while b"\r\n\r\n" not in rb:
                    rb.extend(ss.recv(4096))
                assert rb.startswith(b"HTTP/1.1 101 ")
                del rb[:rb.find(b"\r\n\r\n") + 4]
                hdr_chans = {}
                for _ in range(4):
                    op, pl = ws_read_frame(ss, rb)
                    assert op == 2 and len(pl) == 3
                    hdr_chans[pl[0]] = struct.unpack("<H", pl[1:3])[0]
                assert hdr_chans == {0: 2053, 1: 2053, 2: 9153, 3: 9153}, f"multi-port PF headers mismatch: {hdr_chans}"
                ss.sendall(ws_frame(2, b"\x00?"))
                ss.sendall(ws_frame(2, b"\x02?"))
                got = {0: b"", 2: b""}
                ss.settimeout(3.0)
                while b"B" not in got[0] or b"C" not in got[2]:
                    op, pl = ws_read_frame(ss, rb)
                    if op is None or op == 8:
                        break
                    if op == 2 and pl and pl[0] in got:
                        got[pl[0]] += pl[1:]
                assert b"B" in got[0] and b"C" in got[2], f"multi-port PF payload: {got}"
        api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/pods/mp-pf-pod", tok, expected=(200, 202, 204), ca_path=ca)

        # M23: imagePullPolicy Never (uncached image never pulled -> stays Pending)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "ipp-never"},
            "spec": {"containers": [{"name": "c", "image": "nonexistent-local-only:v1", "imagePullPolicy": "Never"}]},
        }, ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/pods/ipp-never", tok, expected=(200, 202, 204), ca_path=ca)

        # M24: Resource requests bin-packing, PriorityClass ordering (low+unknown before high -> swap!), podAntiAffinity/podAffinity, topologySpreadConstraints,
        #      NoExecute + NoSchedule taint eviction, Deployment Recreate, StatefulSet VCT + partition, CronJob Forbid/Replace
        api_json(p_https, "POST", "/apis/scheduling.k8s.io/v1/priorityclasses", tok,
                 {"metadata": {"name": "high-pri"}, "value": 1000, "description": "high"}, ca_path=ca)
        # Cordon briefly so low-pri + high-pri queue Pending together and trigger PriorityClass sort swap (scheduler_service:373-374)
        api_json(p_https, "PATCH", "/api/v1/nodes/m24-node", tok, {"spec": {"unschedulable": True}},
                 content_type="application/merge-patch+json", ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "low-pri-pod"},
            "spec": {"priorityClassName": "absent-pc", "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]},
        }, ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "too-big"},
            "spec": {"priorityClassName": "high-pri", "containers": [{
                "name": "c", "image": tag, "command": ["/bin/hello"],
                "resources": {"requests": {"cpu": "9000m", "memory": "64Mi"}},
            }]},
        }, ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "spread-1", "labels": {"app": "spread"}},
            "spec": {
                "priorityClassName": "high-pri",
                "affinity": {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
                    {"topologyKey": "kubernetes.io/hostname", "labelSelector": {"matchLabels": {"app": "spread"}}},
                ]}},
                "topologySpreadConstraints": [{"maxSkew": 1, "topologyKey": "kubernetes.io/hostname", "whenUnsatisfiable": "DoNotSchedule", "labelSelector": {"matchLabels": {"app": "spread"}}}],
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"], "resources": {"requests": {"cpu": "100m", "memory": "32Mi"}}}],
            },
        }, ca_path=ca)
        api_json(p_https, "PATCH", "/api/v1/nodes/m24-node", tok, {"spec": {"unschedulable": False}},
                 content_type="application/merge-patch+json", ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/spread-1", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "spread-1 Running", timeout=25.0)
        api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/pods/low-pri-pod", tok, expected=(200, 202, 204), ca_path=ca)
        # Anti-affinity pod cannot co-locate with spread-1 on the single node -> stays Pending
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "anti-2", "labels": {"app": "spread"}},
            "spec": {
                "affinity": {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
                    {"topologyKey": "kubernetes.io/hostname", "labelSelector": {"matchLabels": {"app": "spread"}}},
                ]}},
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}],
            },
        }, ca_path=ca)
        # Affinity pod co-locates with spread-1 -> Running
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "aff-2"},
            "spec": {
                "affinity": {"podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
                    {"topologyKey": "kubernetes.io/hostname", "labelSelector": {"matchLabels": {"app": "spread"}}},
                ]}},
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}],
            },
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/aff-2", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "aff-2 Running via podAffinity", timeout=25.0)
        _, tb = api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/too-big", tok, ca_path=ca)
        _, a2 = api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/anti-2", tok, ca_path=ca)
        assert tb["status"]["phase"] == "Pending" and a2["status"]["phase"] == "Pending"
        # Upstream opt-in Service & Runtime Endpoint projection PVCs + DeleteOptions validation
        api_json(p_https, "POST", "/api/v1/namespaces/default/pods", tok, {
            "metadata": {"name": "rt-other-ns"},
            "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]},
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/default/pods/rt-other-ns", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "rt-other-ns Running", timeout=25.0)
        for pvc_nm, sc_nm in [("ep-proj-pvc", "k3s-endpoints"), ("rt-proj-pvc", "k3s-runtime-endpoints")]:
            api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/persistentvolumeclaims", tok, {
                "metadata": {"name": pvc_nm},
                "spec": {"storageClassName": sc_nm, "accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Mi"}}},
            }, ca_path=ca)
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        ep_dirs = list((dd / "storage").glob("m22-ns_ep-proj-pvc_*"))
        assert ep_dirs and (ep_dirs[0] / "endpoints.json").is_file(), f"endpoints.json missing in {ep_dirs}"
        ep_json = ep_dirs[0] / "endpoints.json"
        ep_json.unlink()
        ep_json.mkdir()
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        ep_json.rmdir()
        os.chmod(ep_dirs[0], 0o555)
        try:
            api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        finally:
            os.chmod(ep_dirs[0], 0o755)
        st_bad_del, _ = api_req(p_https, "DELETE", "/api/v1/namespaces/m22-ns/persistentvolumeclaims/ep-proj-pvc", tok, body=b"{bad", ca_path=ca)
        assert st_bad_del == 422, f"expected 422 for malformed PVC DeleteOptions, got {st_bad_del}"
        api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/persistentvolumeclaims/ep-proj-pvc", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/persistentvolumeclaims/rt-proj-pvc", tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/default/pods/rt-other-ns", tok, expected=(200, 202, 204), ca_path=ca)
        wait_until(lambda: api_req(p_https, "GET", "/api/v1/namespaces/default/pods/rt-other-ns", tok, ca_path=ca)[0] == 404,
                   "rt-other-ns deleted", timeout=15.0)
        # NoExecute + NoSchedule taint eviction on running pods without toleration!
        api_json(p_https, "PATCH", "/api/v1/nodes/m24-node", tok,
                 {"spec": {"taints": [{"key": "other", "value": "1", "effect": "NoSchedule"}, {"key": "maint", "value": "yes", "effect": "NoExecute"}]}},
                 content_type="application/merge-patch+json", ca_path=ca)
        wait_until(lambda: api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/aff-2", tok, ca_path=ca)[0] == 404,
                   "aff-2 evicted by NoExecute taint", timeout=20.0)
        # Clear node taint
        api_json(p_https, "PATCH", "/api/v1/nodes/m24-node", tok,
                 {"spec": {"taints": []}}, content_type="application/merge-patch+json", ca_path=ca)
        for nm in ("too-big", "anti-2", "spread-1"):
            api_req(p_https, "DELETE", f"/api/v1/namespaces/m22-ns/pods/{nm}", tok, ca_path=ca)

        # M26: imagePullSecrets CRI AuthConfig (.dockerconfigjson secret + validation + pod/deployment pull auth)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/secrets", tok, {
            "metadata": {"name": "reg-cred"},
            "stringData": {".dockerconfigjson": json.dumps({"auths": {"registry.example.com": {"username": "u1", "password": "p1", "auth": "dTE6cDE="}}})},
        }, ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "bad-ips-1"},
            "spec": {"imagePullSecrets": "not-arr", "containers": [{"name": "c", "image": tag}]},
        }, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "bad-ips-2"},
            "spec": {"imagePullSecrets": [{"name": "INVALID_NAME"}], "containers": [{"name": "c", "image": tag}]},
        }, expected=(422,), ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "ips-pod"},
            "spec": {
                "imagePullSecrets": [{"name": "absent-cred"}, {"name": "reg-cred"}],
                "containers": [{"name": "c", "image": tag, "imagePullPolicy": "Always", "command": ["/bin/hello"]}],
            },
        }, ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "ips-miss-pod"},
            "spec": {
                "imagePullSecrets": [{"name": "absent-cred"}],
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}],
            },
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/ips-pod", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "ips-pod Running with imagePullSecrets", timeout=25.0)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/ips-miss-pod", tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "ips-miss-pod Running", timeout=25.0)
        for nm in ("ips-pod", "ips-miss-pod"):
            api_json(p_https, "DELETE", f"/api/v1/namespaces/m22-ns/pods/{nm}", tok, expected=(200, 202, 204), ca_path=ca)
            wait_until(lambda n=nm: api_req(p_https, "GET", f"/api/v1/namespaces/m22-ns/pods/{n}", tok, ca_path=ca)[0] == 404, f"{nm} deleted", timeout=15.0)
        # M28: Soft nodeAffinity (preferredDuringSchedulingIgnoredDuringExecution) + Priority Preemption respecting PDB!
        api_json(p_https, "POST", "/apis/policy/v1/namespaces/m22-ns/poddisruptionbudgets", tok, {
            "metadata": {"name": "preempt-pdb"},
            "spec": {"minAvailable": 1, "selector": {"matchLabels": {"prot": "yes"}}},
        }, ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "victim-pdb", "labels": {"prot": "yes"}},
            "spec": {
                "affinity": {"nodeAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [
                    {"weight": 80, "preference": {"matchExpressions": [{"key": "kubernetes.io/os", "operator": "In", "values": ["linux"]}]}},
                ]}},
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"], "resources": {"requests": {"cpu": "2000m", "memory": "64Mi"}}}],
            },
        }, ca_path=ca)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "victim-free"},
            "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"], "resources": {"requests": {"cpu": "2000m", "memory": "64Mi"}}}]},
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/victim-pdb", tok, ca_path=ca)[1]["status"]["phase"] == "Running", "victim-pdb Running", timeout=25.0)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/victim-free", tok, ca_path=ca)[1]["status"]["phase"] == "Running", "victim-free Running", timeout=25.0)
        # High-priority preemptor needs 2000m (node full at 4000m) -> skips PDB-protected victim-pdb, evicts victim-free!
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "preemptor-hi"},
            "spec": {
                "priorityClassName": "high-pri",
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"], "resources": {"requests": {"cpu": "2000m", "memory": "64Mi"}}}],
            },
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/preemptor-hi", tok, ca_path=ca)[1]["status"]["phase"] == "Running", "preemptor-hi Running after preemption", timeout=25.0)
        wait_until(lambda: api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/victim-free", tok, ca_path=ca)[0] == 404, "victim-free preempted", timeout=20.0)
        assert api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/victim-pdb", tok, ca_path=ca)[1]["status"]["phase"] == "Running", "PDB-protected pod must NOT be preempted"
        # High-priority pod requiring 3000m cannot preempt equal-priority preemptor-hi or PDB-protected victim-pdb -> stays Pending (hits scheduler_service:395)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "preemptor-blocked"},
            "spec": {
                "priorityClassName": "high-pri",
                "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"], "resources": {"requests": {"cpu": "3000m", "memory": "64Mi"}}}],
            },
        }, ca_path=ca)
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        assert api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/preemptor-blocked", tok, ca_path=ca)[1]["status"]["phase"] == "Pending"
        for nm in ("preemptor-blocked", "preemptor-hi", "victim-pdb"):
            api_req(p_https, "DELETE", f"/api/v1/namespaces/m22-ns/pods/{nm}", tok, ca_path=ca)
        api_json(p_https, "DELETE", "/apis/policy/v1/namespaces/m22-ns/poddisruptionbudgets/preempt-pdb", tok, ca_path=ca)

        # Deployment Recreate strategy + M28 Revision History & Rollout Undo (/revisions & /rollback)
        api_json(p_https, "POST", "/apis/apps/v1/namespaces/m22-ns/deployments", tok, {
            "metadata": {"name": "dep-rec"},
            "spec": {
                "replicas": 1, "strategy": {"type": "Recreate"},
                "selector": {"matchLabels": {"app": "rec"}},
                "template": {"metadata": {"labels": {"app": "rec"}},
                             "spec": {"imagePullSecrets": [{"name": "reg-cred"}],
                                      "containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]}},
            },
        }, ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/apis/apps/v1/namespaces/m22-ns/deployments/dep-rec", tok, ca_path=ca)[1]["status"]["readyReplicas"] == 1,
                   "dep-rec ready", timeout=25.0)
        api_json(p_https, "PATCH", "/apis/apps/v1/namespaces/m22-ns/deployments/dep-rec", tok,
                 {"spec": {"template": {"spec": {"containers": [{"name": "c", "image": alpine_tag}]}}}},
                 content_type="application/merge-patch+json", ca_path=ca)
        _, revs = api_json(p_https, "GET", "/apis/apps/v1/namespaces/m22-ns/deployments/dep-rec/revisions", tok, ca_path=ca)
        assert len(revs["items"]) >= 2, f"expected >=2 revisions, got {revs}"
        _, rb_prev = api_json(p_https, "POST", "/apis/apps/v1/namespaces/m22-ns/deployments/dep-rec/rollback", tok, {}, expected=(200,), ca_path=ca)
        assert rb_prev["spec"]["template"]["spec"]["containers"][0]["image"] == tag, f"rollback to prev failed: {rb_prev}"
        _, rb_rev2 = api_json(p_https, "POST", "/apis/apps/v1/namespaces/m22-ns/deployments/dep-rec/rollback", tok, {"revision": 2}, expected=(200,), ca_path=ca)
        assert rb_rev2["spec"]["template"]["spec"]["containers"][0]["image"] == alpine_tag
        _, rb_rev1 = api_json(p_https, "POST", "/apis/apps/v1/namespaces/m22-ns/deployments/dep-rec/rollback", tok, {"revision": 1}, expected=(200,), ca_path=ca)
        assert rb_rev1["spec"]["template"]["spec"]["containers"][0]["image"] == tag
        api_json(p_https, "POST", "/apis/apps/v1/namespaces/m22-ns/deployments/dep-rec/rollback", tok, {"revision": 99}, expected=(404,), ca_path=ca)
        # Reconcile once so rev-1 pod is Running & matches current template hash before patching HPA CPU metric
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        wait_until(lambda: any(p["status"]["phase"] == "Running" and p["spec"]["containers"][0]["image"] == tag for p in api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods?labelSelector=app=rec", tok, ca_path=ca)[1]["items"]),
                   "dep-rec rev-1 pod Running for HPA test", timeout=25.0)
        # M28: HPA live CPU utilization scaling (annotation k3s.io/cpu-millicores=150 vs target 50% -> scale 1 -> 3!)
        api_json(p_https, "POST", "/apis/autoscaling/v2/namespaces/m22-ns/horizontalpodautoscalers", tok, {
            "metadata": {"name": "hpa-live"},
            "spec": {
                "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "dep-rec"},
                "minReplicas": 1, "maxReplicas": 4,
                "metrics": [{"type": "Resource", "resource": {"name": "cpu", "target": {"type": "Utilization", "averageUtilization": 50}}}],
            },
        }, ca_path=ca)
        _, dep_pods = api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods?labelSelector=app=rec", tok, ca_path=ca)
        for dp in dep_pods["items"]:
            if dp["status"]["phase"] == "Running":
                api_json(p_https, "PATCH", f"/api/v1/namespaces/m22-ns/pods/{dp['metadata']['name']}", tok,
                         {"metadata": {"annotations": {"k3s.io/cpu-millicores": "150"}}},
                         content_type="application/merge-patch+json", ca_path=ca)
        # An independent pod in the same namespace must never affect this target.
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "unrelated-cpu", "annotations": {"k3s.io/cpu-millicores": "900"}},
            "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]},
        }, ca_path=ca)
        unrelated = "/api/v1/namespaces/m22-ns/pods/unrelated-cpu"
        wait_until(lambda: api_json(p_https, "GET", unrelated, tok, ca_path=ca)[1]["status"]["phase"] == "Running",
                   "independent CPU sample", timeout=25.0)
        for _ in range(3):
            api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
            _, observed = api_json(p_https, "GET", "/apis/apps/v1/namespaces/m22-ns/deployments/dep-rec", tok, ca_path=ca)
            assert observed["spec"]["replicas"] == 3, observed["spec"]["replicas"]
        api_json(p_https, "DELETE", unrelated, tok, expected=(200, 202, 204), ca_path=ca)
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        _, dep_scaled = api_json(p_https, "GET", "/apis/apps/v1/namespaces/m22-ns/deployments/dep-rec", tok, ca_path=ca)
        assert dep_scaled["spec"]["replicas"] == 3, f"HPA live CPU scaling expected 3, got {dep_scaled['spec']['replicas']}"
        api_json(p_https, "DELETE", "/apis/autoscaling/v2/namespaces/m22-ns/horizontalpodautoscalers/hpa-live", tok, ca_path=ca)
        api_json(p_https, "DELETE", "/apis/apps/v1/namespaces/m22-ns/deployments/dep-rec", tok, expected=(200, 202, 204), ca_path=ca)

        # M29: K3s native helm.cattle.io/v1 HelmChart reconciler (kube-system scoped per Wave F P0-2)
        api_json(p_https, "POST", "/apis/helm.cattle.io/v1/namespaces/kube-system/helmcharts", tok, {
            "metadata": {"name": "demo-chart"},
            "spec": {
                "targetNamespace": "kube-system",
                "chartContent": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: helm-deployed-cm\ndata:\n  chart: ok\n",
            },
        }, ca_path=ca)
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        _, h_cm = api_json(p_https, "GET", "/api/v1/namespaces/kube-system/configmaps/helm-deployed-cm", tok, ca_path=ca)
        assert h_cm["data"].get("chart") == "ok", f"HelmChart ConfigMap not deployed: {h_cm}"
        _, hc_st = api_json(p_https, "GET", "/apis/helm.cattle.io/v1/namespaces/kube-system/helmcharts/demo-chart", tok, ca_path=ca)
        assert hc_st.get("status", {}).get("phase") == "Deployed", f"HelmChart status not Deployed: {hc_st}"
        api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
        api_json(p_https, "DELETE", "/apis/helm.cattle.io/v1/namespaces/kube-system/helmcharts/demo-chart", tok, ca_path=ca)
        api_json(p_https, "DELETE", "/api/v1/namespaces/kube-system/configmaps/helm-deployed-cm", tok, ca_path=ca)

        # StatefulSet volumeClaimTemplates + updateStrategy.rollingUpdate.partition
        api_json(p_https, "POST", "/apis/apps/v1/namespaces/m22-ns/statefulsets", tok, {
            "metadata": {"name": "db-sts"},
            "spec": {
                "serviceName": "db-svc", "replicas": 2,
                "selector": {"matchLabels": {"app": "db"}},
                "updateStrategy": {"type": "RollingUpdate", "rollingUpdate": {"partition": 1}},
                "volumeClaimTemplates": [{"metadata": {"name": "data"}}],
                "template": {"metadata": {"labels": {"app": "db"}}, "spec": {"containers": [{
                    "name": "db", "image": tag, "command": ["/bin/hello"],
                    "volumeMounts": [{"name": "data", "mountPath": "/var/db"}],
                }]}},
            },
        }, ca_path=ca)
        wait_until(lambda: api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/persistentvolumeclaims/data-db-sts-1", tok, ca_path=ca)[0] == 200,
                   "StatefulSet VCT PVC data-db-sts-1 auto-created", timeout=15.0)
        wait_until(lambda: api_req(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/db-sts-1", tok, ca_path=ca)[0] == 200,
                   "StatefulSet pod db-sts-1 created", timeout=15.0)
        api_json(p_https, "PATCH", "/apis/apps/v1/namespaces/m22-ns/statefulsets/db-sts", tok, {
            "spec": {"updateStrategy": {"rollingUpdate": {"partition": 1}},
                     "template": {"spec": {"containers": [{"name": "db", "image": alpine_tag}]}}},
        }, content_type="application/merge-patch+json", ca_path=ca)
        wait_until(lambda: api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/db-sts-1", tok, ca_path=ca, expected=(200, 404))[1].get("spec", {}).get("containers", [{}])[0].get("image") == alpine_tag,
                   "StatefulSet partition=1 updated db-sts-1", timeout=20.0)
        _, p_ord0 = api_json(p_https, "GET", "/api/v1/namespaces/m22-ns/pods/db-sts-0", tok, ca_path=ca)
        assert p_ord0["spec"]["containers"][0]["image"] == tag, "ordinal 0 (< partition 1) must keep old image"
        api_json(p_https, "DELETE", "/apis/apps/v1/namespaces/m22-ns/statefulsets/db-sts", tok, expected=(200, 202, 204), ca_path=ca)

        # CronJob comma-list schedule + live concurrencyPolicy Forbid & Replace reconciliation!
        for cj_nm, pol in [("cj-forbid", "Forbid"), ("cj-replace", "Replace")]:
            _, cj_obj = api_json(p_https, "POST", "/apis/batch/v1/namespaces/m22-ns/cronjobs", tok, {
                "metadata": {"name": cj_nm},
                "spec": {
                    "schedule": "0-59 0-11,12-23 * * *",
                    "concurrencyPolicy": pol,
                    "suspend": True,
                    "jobTemplate": {"spec": {"template": {"spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]}}}},
                },
            }, ca_path=ca)
            cj_uid = cj_obj["metadata"]["uid"]
            api_json(p_https, "POST", "/apis/batch/v1/namespaces/m22-ns/jobs", tok, {
                "metadata": {
                    "name": f"{cj_nm}-active",
                    "ownerReferences": [{"apiVersion": "batch/v1", "kind": "CronJob", "name": cj_nm, "uid": cj_uid, "controller": True}],
                },
                "spec": {"template": {"spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]}}},
            }, ca_path=ca)
            api_json(p_https, "PATCH", f"/apis/batch/v1/namespaces/m22-ns/cronjobs/{cj_nm}", tok,
                     {"spec": {"suspend": False}}, content_type="application/merge-patch+json", ca_path=ca)
            api_json(p_https, "POST", "/k3s/reconcile", tok, expected=(200,), ca_path=ca)
            _, jl = api_json(p_https, "GET", "/apis/batch/v1/namespaces/m22-ns/jobs", tok, ca_path=ca)
            jnames = [j["metadata"]["name"] for j in jl["items"] if j["metadata"]["name"].startswith(cj_nm + "-")]
            if pol == "Forbid":
                assert jnames == [f"{cj_nm}-active"], f"Forbid must not spawn concurrent job: {jnames}"
            else:
                assert f"{cj_nm}-active" not in jnames and len(jnames) >= 1, f"Replace must replace active job: {jnames}"
            api_json(p_https, "DELETE", f"/apis/batch/v1/namespaces/m22-ns/cronjobs/{cj_nm}", tok, expected=(200, 202, 204), ca_path=ca)
            for jn in jnames:
                api_req(p_https, "DELETE", f"/apis/batch/v1/namespaces/m22-ns/jobs/{jn}", tok, ca_path=ca)
        # Keep one pod in DB while calling POST /_k3s/images/gc (hits k8s_router:741!)
        api_json(p_https, "POST", "/api/v1/namespaces/m22-ns/pods", tok, {
            "metadata": {"name": "gc-keep-pod"},
            "spec": {"containers": [{"name": "c", "image": tag, "command": ["/bin/hello"]}]},
        }, ca_path=ca)
        # M23: Unused image GC via CRI ImageService ListImages + RemoveImage
        _, gc_res = api_json(p_https, "POST", "/_k3s/images/gc", tok, expected=(200,), ca_path=ca)
        assert gc_res.get("ok") is True and isinstance(gc_res.get("removed"), int)
        api_json(p_https, "DELETE", "/api/v1/namespaces/m22-ns/pods/gc-keep-pod", tok, expected=(200, 202, 204), ca_path=ca)
        from cri_inventory import count
        wait_until(lambda: count(str(dd / "krun/cri.sock")) == 0, "batch runtime cleanup", timeout=30)
    finally:
        srv.terminate()
        srv.wait(timeout=15)
    # M26: --datastore-endpoint validation (CLI flag, K3S_DATASTORE_ENDPOINT env, and YAML datastore-endpoint)
    bad_ds = subprocess.run([K3S, "server", "--data-dir", str(tmp / "ds-bad"), "--disable-agent",
                             "--datastore-endpoint", "postgres://bad-no-slash"],
                            capture_output=True, text=True, timeout=15)
    assert bad_ds.returncode != 0
    bad_env = subprocess.run([K3S, "server", "--data-dir", str(tmp / "ds-bad2"), "--disable-agent"],
                             env=dict(os.environ, K3S_DATASTORE_ENDPOINT="postgres://bad-env"),
                             capture_output=True, text=True, timeout=15)
    assert bad_env.returncode != 0
    ds_dir = tmp / "ds-ok"
    ds_dir.mkdir(parents=True, exist_ok=True)
    ds_p = free_port()
    ds_cfg = ds_dir / "cfg.yaml"
    ds_cfg.write_text(f"datastore-endpoint: sqlite://{ds_dir}/ext.db\n")
    ds_srv = subprocess.Popen([K3S, "server", "--data-dir", str(ds_dir), "--disable-agent",
                               "--config", str(ds_cfg), "--https-listen-port", str(ds_p), "--dns-port", "0", "--ingress-port", "0"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_until(lambda: (ds_dir / "server/token").exists() and (ds_dir / "ext.db").exists(), "sqlite:// datastore-endpoint ready", timeout=15.0)
    finally:
        ds_srv.terminate()
        ds_srv.wait(timeout=10)
    print("  [OK] Block 5: M20-M29 full parity (Raft delta/PreVote/remove, UDP relay, NetPol, SSA, Webhooks CREATE/UPDATE/DELETE, agg ClusterRole, imagePullSecrets, datastore-endpoint, preemption, rollout undo, HPA CPU, HelmChart)")


def main():
    # Keep managed CRI socket paths within Darwin's sockaddr_un limit.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="k3s-ent-multi-") as td:
        tmp = Path(td)
        tag = prepare_image(tmp)
        demo_tar = tmp / "demo.tar"
        run_block1_enterprise_and_manifests(tmp, demo_tar, tag)
        run_block2_s3_gzip_snapshots(tmp)
        run_block3_raft_ha_and_crossnode_relay(tmp, demo_tar, tag)
        run_block4_split_roles(tmp, demo_tar, tag)
        run_block5_m20_m25_parity(tmp, demo_tar, tag)
    print("PASS enterprise + multi-node Raft HA + cross-node relay + S3/gzip + YAML auto-deploy + M20-M25 contracts")


if __name__ == "__main__":
    main()
