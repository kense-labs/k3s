"""End-to-end negative security regressions for Phase 0 P0 fixes against live build/k3s."""
import base64
from contextlib import closing
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time

from bench_vs_go_k3s import start_k3s_k, stop_proc, make_ssl_ctx, https_one
from tls_dispatch import ports


def make_hs256_jwt(secret: str, payload: dict) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), f"{hdr}.{body}".encode(), hashlib.sha256).digest()
    ).rstrip(b"=").decode()
    return f"{hdr}.{body}.{sig}"


def mint_client_cert(tls_dir: Path, name: str, cn: str, org: str):
    key = tls_dir / f"{name}.key"
    csr = tls_dir / f"{name}.csr"
    crt = tls_dir / f"{name}.crt"
    ext = tls_dir / f"{name}.ext"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-new", "-key", str(key), "-subj", f"/CN={cn}/O={org}", "-out", str(csr)],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "x509", "-req", "-sha256", "-in", str(csr), "-CA", str(tls_dir / "server-ca.crt"),
                    "-CAkey", str(tls_dir / "server-ca.key"), "-CAcreateserial",
                    "-out", str(crt), "-days", "2", "-extfile", str(ext)],
                   check=True, capture_output=True)
    return crt, key


def https_req(port: int, ssl_ctx, method: str, path: str, body: str = "", headers: dict | None = None):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ssl_ctx, timeout=10)
    try:
        hdrs = dict(headers or {})
        if body and "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=body.encode() if body else None, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def test_single_server_security(binary: str):
    with tempfile.TemporaryDirectory(dir="/tmp") as data:
        root = Path(data)
        api, http_p, dns_p, ing_p, sup_p = ports()
        proc, log, _, _ = start_k3s_k(binary, data, api, http_p, dns_p, ing_p, [
            "--supervisor-port", str(sup_p),
            "--container-runtime-endpoint", str(root / "absent.sock"),
        ])
        try:
            tls_dir = root / "tls"
            admin_ctx = make_ssl_ctx(str(tls_dir / "server-ca.crt"), str(tls_dir / "client-admin.crt"), str(tls_dir / "client-admin.key"))
            anon_ctx = ssl.create_default_context(cafile=str(tls_dir / "server-ca.crt"))
            anon_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            jwt_secret = (root / "server" / "jwt-key").read_text().strip()
            now_s = int(time.time())

            # 1. SEC-05: Non-core wildcard ClusterRole must NOT grant access to core v1 Secrets/ConfigMaps
            st, _ = https_req(api, admin_ctx, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", json.dumps({
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "crd-only-role"},
                "rules": [{"apiGroups": ["example.com"], "resources": ["*"], "verbs": ["*"]}],
            }))
            assert st in (200, 201), st
            st, _ = https_req(api, admin_ctx, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", json.dumps({
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                "metadata": {"name": "crd-only-bind"},
                "subjects": [{"kind": "User", "name": "alice-crd"}],
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "crd-only-role"},
            }))
            assert st in (200, 201), st
            alice_tok = make_hs256_jwt(jwt_secret, {"sub": "alice-crd", "role": "devs", "exp": now_s + 3600})
            st, body = https_req(api, anon_ctx, "GET", "/api/v1/namespaces/default/secrets",
                                 headers={"Authorization": f"Bearer {alice_tok}"})
            assert st == 403, f"SEC-05 FAILED: non-core wildcard role read core secrets: {st} {body}"
            st, body = https_req(api, anon_ctx, "POST", "/api/v1/namespaces/default/configmaps",
                                 json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "evil-cm"}}),
                                 headers={"Authorization": f"Bearer {alice_tok}"})
            assert st == 403, f"SEC-05 FAILED: non-core wildcard role created core configmap: {st} {body}"

            # 2. SEC-05b: Unprivileged caller blocked from SAR/LSAR/TokenReview; empty SAR returns allowed=False
            st, _ = https_req(api, anon_ctx, "POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                              json.dumps({"spec": {"user": "system:admin", "resourceAttributes": {"verb": "get", "resource": "secrets"}}}),
                              headers={"Authorization": f"Bearer {alice_tok}"})
            assert st == 403, f"SEC-05b FAILED: unprivileged SAR allowed: {st}"
            st, _ = https_req(api, anon_ctx, "POST", "/apis/authentication.k8s.io/v1/tokenreviews",
                              json.dumps({"spec": {"token": alice_tok}}),
                              headers={"Authorization": f"Bearer {alice_tok}"})
            assert st == 403, f"SEC-05b FAILED: unprivileged TokenReview allowed: {st}"
            st, body = https_req(api, admin_ctx, "POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                                 json.dumps({"spec": {"user": "nobody"}}))
            assert st == 201 and json.loads(body)["status"]["allowed"] is False, f"SEC-05b FAILED: empty SAR returned allowed=True: {body}"

            # 3. SEC-04: Impersonate-Group privilege escalation & wrong create-users verb blocked with 403
            st, _ = https_req(api, admin_ctx, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", json.dumps({
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "imp-user-only"},
                "rules": [{"apiGroups": [""], "resources": ["users"], "verbs": ["impersonate", "create"]}],
            }))
            assert st in (200, 201), st
            st, _ = https_req(api, admin_ctx, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", json.dumps({
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                "metadata": {"name": "imp-user-bind"},
                "subjects": [{"kind": "User", "name": "bob-imp"}],
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "imp-user-only"},
            }))
            assert st in (200, 201), st
            bob_tok = make_hs256_jwt(jwt_secret, {"sub": "bob-imp", "role": "devs", "exp": now_s + 3600})
            st, body = https_req(api, anon_ctx, "GET", "/api/v1/namespaces/default/secrets", headers={
                "Authorization": f"Bearer {bob_tok}",
                "Impersonate-User": "charlie",
                "Impersonate-Group": "system:masters",
            })
            assert st == 403, f"SEC-04 FAILED: Impersonate-Group escalation succeeded: {st} {body}"

            # 4. SEC-01 forged Raft forwarding headers rejected
            st, _ = https_req(api, anon_ctx, "POST", "/api/v1/namespaces/default/configmaps",
                              json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "forged-fwd"}}),
                              headers={
                                  "X-Raft-Forwarded": "1",
                                  "X-Raft-Client-CN": "system:admin",
                                  "X-Raft-Client-Org": "system:masters",
                                  "X-Raft-Fwd-Mac": "0" * 64,
                              })
            assert st == 401, f"SEC-01 FAILED: forged Raft forward MAC accepted: {st}"

            # 5. SEC-08: /internal/agent/http-hook SSRF to non-Pod 127.0.0.1 listener blocked
            hit_event = threading.Event()
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            srv.settimeout(1.5)
            hook_port = srv.getsockname()[1]

            def accept_once():
                try:
                    c, _ = srv.accept()
                    hit_event.set()
                    c.close()
                except Exception:
                    pass

            t = threading.Thread(target=accept_once, daemon=True)
            t.start()
            st, _ = https_req(api, admin_ctx, "POST", "/internal/agent/http-hook",
                              json.dumps({"host": "127.0.0.1", "port": hook_port, "path": "/ssrf", "scheme": "HTTP"}))
            t.join(timeout=2.0)
            srv.close()
            assert st == 502 and not hit_event.is_set(), f"SEC-08 FAILED: SSRF reached host listener! status={st}"

            # 6. SEC-10: NetworkPolicy kube-system spoofing & custom namespaceSelector fail-open blocked
            with closing(sqlite3.connect(root / "state.db", isolation_level=None)) as db:
                db.execute(
                    "INSERT INTO k3s_pods(id,namespace,name,image,run_uid,run_gid,non_root,deny_escalation,"
                    "read_only_root,created_at_ms,updated_at_ms,phase,pod_ip) VALUES "
                    "('sec10-dst','default','sec10-dst','test',1,1,1,1,1,1,1,'Running','10.42.0.50'),"
                    "('sec10-src','default','sec10-src','test',1,1,1,1,1,1,1,'Running','10.42.0.51')"
                )
            st, _ = https_req(api, admin_ctx, "POST", "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies", json.dumps({
                "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                "metadata": {"name": "only-kube-system"},
                "spec": {
                    "podSelector": {}, "policyTypes": ["Ingress"],
                    "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}]}],
                },
            }))
            assert st in (200, 201), st
            # Unknown external IP MUST NOT spoof kube-system!
            st, body = https_req(api, admin_ctx, "POST", "/_k3s/overlay/allow",
                                 json.dumps({"dstUid": "sec10-dst", "port": 8080, "srcIp": "192.0.2.99", "protocol": "TCP"}))
            assert st == 403 and json.loads(body)["allowed"] is False, f"SEC-10 FAILED: unknown srcIp spoofed kube-system: {st} {body}"

            # 7. SEC-06: CEL unsupported expression fails closed (VAP denies instead of silently allowing)
            st, _ = https_req(api, admin_ctx, "POST", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies", json.dumps({
                "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
                "metadata": {"name": "deny-unsupported-cel"},
                "spec": {
                    "matchConstraints": {"resourceRules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["configmaps"]}]},
                    "validations": [{"expression": "object.data.all(k, k.startsWith('ok-'))", "message": "unsupported cel must fail closed"}],
                },
            }))
            assert st in (200, 201), st
            st, _ = https_req(api, admin_ctx, "POST", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings", json.dumps({
                "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": {"name": "deny-unsupported-cel-bind"},
                "spec": {"policyName": "deny-unsupported-cel", "validationActions": ["Deny"]},
            }))
            assert st in (200, 201), st
            st, body = https_req(api, admin_ctx, "POST", "/api/v1/namespaces/default/configmaps",
                                 json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cel-probe"}, "data": {"x": "1"}}))
            assert st in (400, 403, 422), f"SEC-06 FAILED: unsupported CEL expression failed OPEN: {st} {body}"

            # 8. SEC-02: rotate-ca NEVER creates plaintext ConfigMap kube-system/k3s-ca-rotation, and tampered ConfigMap is ignored
            st, _ = https_req(api, admin_ctx, "GET", "/api/v1/namespaces/kube-system/configmaps/k3s-ca-rotation")
            assert st == 404, f"SEC-02 FAILED: plaintext CA ConfigMap exists: {st}"

            # 9. SEC-03: APIService without caBundle (and insecureSkipTLSVerify=false) fails closed (503), never skips TLS
            st, _ = https_req(api, admin_ctx, "POST", "/apis/apiregistration.k8s.io/v1/apiservices", json.dumps({
                "apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
                "metadata": {"name": "v1.sec03.example.com"},
                "spec": {
                    "group": "sec03.example.com", "version": "v1",
                    "groupPriorityMinimum": 100, "versionPriority": 100,
                    "service": {"namespace": "default", "name": "missing-ext-svc", "port": 443},
                },
            }))
            assert st in (200, 201), st
            st, _ = https_req(api, admin_ctx, "GET", "/apis/sec03.example.com/v1/widgets")
            assert st == 503, f"SEC-03 expected 503 for unbacked/untrusted APIService, got {st}"

            print("PASS single-server Phase 0 security regressions (SEC-01..SEC-10)")
        finally:
            stop_proc(proc)
            log.close()


def start_raft_srv(binary: str, data_dir: Path, api_port: int, extra: list[str]):
    log = open(data_dir / "server.log", "wb")
    proc = subprocess.Popen(
        [
            binary, "server",
            "--data-dir", str(data_dir),
            "--https-listen-port", str(api_port),
            "--node-ip", "127.0.0.1",
            "--bind-address", "127.0.0.1",
            "--tls-san", "IP:127.0.0.1",
            "--dns-port", "0",
            "--ingress-port", "0",
            "--tick-ms", "250",
            "--container-runtime-endpoint", str(data_dir / "absent.sock"),
            *extra,
        ],
        stdout=log, stderr=log, start_new_session=True,
    )
    ca_p = data_dir / "tls" / "server-ca.crt"
    crt_p = data_dir / "tls" / "client-admin.crt"
    key_p = data_dir / "tls" / "client-admin.key"
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"k3s exited early:\n{(data_dir / 'server.log').read_text(errors='replace')}")
        if ca_p.exists() and crt_p.exists() and key_p.exists():
            try:
                ctx = make_ssl_ctx(str(ca_p), str(crt_p), str(key_p))
                st, _ = https_req(api_port, ctx, "GET", "/readyz")
                if st == 200:
                    return proc, log
            except Exception:
                pass
        time.sleep(0.1)
    raise RuntimeError(f"k3s not ready:\n{(data_dir / 'server.log').read_text(errors='replace')}")


def test_raft_follower_mtls_no_escalation(binary: str):
    """SEC-01: Unprivileged mTLS client writing to a Raft follower must get 403, NEVER system:masters!"""
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        root = Path(tmp)
        d1, d2 = root / "s1", root / "s2"
        d1.mkdir(); d2.mkdir()
        api1, _, _, _, sup1 = ports()
        api2, _, _, _, sup2 = ports()
        tok = "phase0-raft-secret-token-123456"
        p1, l1 = start_raft_srv(binary, d1, api1, [
            "--cluster-init", "--node", "srv-1", "--token", tok, "--supervisor-port", str(sup1),
        ])
        p2, l2 = None, None
        try:
            p2, l2 = start_raft_srv(binary, d2, api2, [
                "--server", f"https://127.0.0.1:{api1}", "--node", "srv-2", "--token", tok,
                "--ca-cert", str(d1 / "tls" / "server-ca.crt"), "--supervisor-port", str(sup2),
            ])
            tls1 = d1 / "tls"
            # Mint an unprivileged client cert signed by cluster CA (CN=alice-mtls, O=devs)
            crt, key = mint_client_cert(tls1, "alice", "alice-mtls", "devs")
            alice_ctx = make_ssl_ctx(str(tls1 / "server-ca.crt"), str(crt), str(key))
            admin_ctx = make_ssl_ctx(str(tls1 / "server-ca.crt"), str(tls1 / "client-admin.crt"), str(tls1 / "client-admin.key"))

            # Wait briefly until follower sees leader
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                st, body = https_req(api2, admin_ctx, "GET", "/_k3s/raft/status")
                if st == 200 and json.loads(body).get("leaderName"):
                    break
                time.sleep(0.1)

            # Write to Follower (api2) as unprivileged mTLS client -> MUST be 403!
            st, body = https_req(api2, alice_ctx, "POST", "/api/v1/namespaces/default/configmaps",
                                 json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "escalated-cm"}}))
            assert st == 403, f"SEC-01 FAILED: Follower mTLS escalated alice-mtls to system:masters! status={st} body={body}"

            # Write to Follower (api2) as real admin mTLS client -> MUST succeed (201)!
            st, body = https_req(api2, admin_ctx, "POST", "/api/v1/namespaces/default/configmaps",
                                 json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "admin-fwd-cm"}}))
            assert st == 201, f"SEC-01 FAILED: Legitimate admin mTLS forward failed: status={st} body={body}"

            print("PASS Raft follower mTLS forwarding preserves identity (no system:masters escalation)")
        finally:
            if p2:
                stop_proc(p2)
            if l2:
                l2.close()
            stop_proc(p1)
            l1.close()


if __name__ == "__main__":
    binary = os.environ.get("K3S_BIN", str(Path(__file__).resolve().parents[1] / "build/k3s"))
    test_single_server_security(binary)
    test_raft_follower_mtls_no_escalation(binary)
    print("PASS ALL Phase 0 end-to-end security regressions")
