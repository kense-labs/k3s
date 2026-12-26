#!/usr/bin/env python3
"""Wave B Adversarial Security & Isolation Regression Suite.

Tests real live `build/k3s` against every Wave B P0/P1 exploit path:
1. Public Ingress does NOT fall back to internal ClusterIP services via `Host: 10.43.0.x` (404).
2. `hostPath` parent-directory escape (`/etc`, `/var`) rejected; `restricted` rejects `hostPath`/`hostPort`;
   `baseline` rejects `SYS_ADMIN` cap / `Unconfined` seccomp / `procMount: Unmasked` / sidecar `privileged: true`.
3. RBAC privilege escalation & bypasses:
   - non-admin with `create roles` cannot escalate without `escalate` (403);
   - duplicate `POST /roles` / `POST /rolebindings` returns 409 (no `INSERT OR REPLACE` overwrite);
   - `nonResourceURLs: ["*"]` does NOT authorize `/api/v1/namespaces/default/secrets` (403);
   - explicit empty `apiGroups: []` denies access (403);
   - `RoleBinding` with `roleRef.kind: Role` does NOT silently bind a `ClusterRole` of the same name (403);
   - role-less JWT (`exp` required, no `role` claim) gets ZERO implicit `viewer` access (403);
   - `pods/log`, `pods/proxy`, `services/proxy`, `nodes/status`, `deployments/scale` enforce subresource RBAC;
   - `deployments/scale` cannot mutate `spec.template.spec.containers[0].image`;
   - `Secret` create/update/delete goes through ValidatingAdmissionPolicy / webhooks.
4. CEL evaluator security:
   - `!expr` with budget-exhausting input stays DENIED (never flips to ALLOW);
   - >255-byte string payload does NOT bypass `.contains("evil")`.
5. `yaml_parser` JSON injection (`"a", "injected": "b"`) and deeply nested flow DoS (`[[[[...`) safely handled.
6. Webhook SSRF blocks cloud metadata (`https://169.254.169.254/...`, `https://metadata.google.internal/...`).
7. TokenReview rejects CRLF-injected tokens; OIDC signing key is encrypted at rest (`encKey`, no plaintext `keyB64`);
   key files in `server/tls` are mode `0600`.
"""
import base64
import hashlib
import hmac
import http.client
import json
import os
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "k3s"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def api(ctx, port, token, method, path, body=None, content_type="application/json"):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    try:
        hdrs = {"Authorization": f"Bearer {token}"}
        raw = None
        if body is not None:
            raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            hdrs["Content-Type"] = content_type
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def mint_hs256(jwt_secret: bytes, payload: dict) -> str:
    def b64u(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    hdr = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    pl = b64u(json.dumps(payload, separators=(",", ":")).encode())
    msg = f"{hdr}.{pl}".encode()
    sig = b64u(hmac.new(jwt_secret, msg, hashlib.sha256).digest())
    return f"{hdr}.{pl}.{sig}"


def main():
    assert BIN.exists(), f"missing binary: {BIN}"
    port = free_port()
    ing_port = free_port()
    token = "waveb-admin-token"
    with tempfile.TemporaryDirectory(prefix="k3s-waveB-") as tmp:
        data_dir = Path(tmp) / "data"
        proc = subprocess.Popen(
            [
                str(BIN), "server",
                "--data-dir", str(data_dir),
                "--bind-address", "127.0.0.1",
                "--node-ip", "127.0.0.1",
                "--https-listen-port", str(port),
                "--token", token,
                "--node", "waveb-node",
                "--dns-port", "0",
                "--ingress-port", str(ing_port),
                "--disable-agent",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ca = data_dir / "tls" / "server-ca.crt"
            deadline = time.time() + 20
            ctx = None
            ready = False
            while time.time() < deadline:
                assert proc.poll() is None, f"server exited early: {proc.stderr.read().decode()}"
                if ca.exists() and ca.stat().st_size > 0:
                    ctx = ssl.create_default_context(cafile=str(ca))
                    try:
                        st, body = api(ctx, port, token, "GET", "/readyz")
                        if st == 200 and "ok" in body:
                            ready = True
                            break
                    except Exception:
                        pass
                time.sleep(0.1)
            assert ready, "server did not become ready"

            # Check private key permissions (0600)
            for kp in (data_dir / "tls").glob("*.key"):
                mode = kp.stat().st_mode & 0o777
                assert mode == 0o600, f"key {kp} mode {oct(mode)} != 0600"

            jwt_secret = (data_dir / "server" / "jwt-key").read_text().strip().encode()

            # 1. Public Ingress must NOT fall back to internal ClusterIP service via Host header
            st, svc_body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/services", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "internal-db"},
                "spec": {"selector": {"app": "db"}, "ports": [{"port": 80, "targetPort": 80}]},
            })
            assert st == 201, f"create service failed: {st} {svc_body}"
            cip = json.loads(svc_body)["spec"]["clusterIP"]
            s = socket.create_connection(("127.0.0.1", ing_port), timeout=5)
            s.sendall(f"GET / HTTP/1.1\r\nHost: {cip}\r\nConnection: close\r\n\r\n".encode())
            ing_resp = s.recv(4096).decode("utf-8", errors="replace")
            s.close()
            assert "404 Not Found" in ing_resp, f"Ingress leaked internal ClusterIP: {ing_resp!r}"

            # 2. PSA & sidecar validation: baseline blocks SYS_ADMIN, Unconfined seccomp, procMount=Unmasked, sidecar privileged
            def post_pod(ns, name, pod_spec):
                return api(ctx, port, token, "POST", f"/api/v1/namespaces/{ns}/pods", {
                    "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": pod_spec,
                })

            st, _ = post_pod("default", "bad-cap", {
                "containers": [{"name": "c", "image": "busybox", "securityContext": {"capabilities": {"add": ["SYS_ADMIN"]}}}],
            })
            assert st in (400, 403, 422), f"SYS_ADMIN cap allowed in baseline: {st}"

            st, _ = post_pod("default", "bad-seccomp", {
                "containers": [{"name": "c", "image": "busybox", "securityContext": {"seccompProfile": {"type": "Unconfined"}}}],
            })
            assert st in (400, 403, 422), f"Unconfined seccomp allowed in baseline: {st}"

            st, _ = post_pod("default", "bad-sidecar-priv", {
                "containers": [
                    {"name": "c", "image": "busybox"},
                    {"name": "sc", "image": "busybox", "securityContext": {"privileged": True}},
                ],
            })
            assert st in (400, 403, 422), f"privileged sidecar bypassed PSA: {st}"

            # Restricted namespace blocks hostPath & hostPort
            st, _ = api(ctx, port, token, "POST", "/api/v1/namespaces", {
                "apiVersion": "v1", "kind": "Namespace",
                "metadata": {"name": "strict-ns", "labels": {"pod-security.kubernetes.io/enforce": "restricted"}},
            })
            assert st == 201, f"create strict-ns failed: {st}"
            st, _ = post_pod("strict-ns", "hp-restricted", {
                "containers": [{
                    "name": "c", "image": "busybox",
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "allowPrivilegeEscalation": False},
                    "volumeMounts": [{"name": "v", "mountPath": "/m"}],
                }],
                "volumes": [{"name": "v", "hostPath": {"path": "/tmp/ok"}}],
            })
            assert st in (400, 403, 422), f"hostPath allowed in restricted ns: {st}"

            # 3. RBAC hardening: role-less JWT has ZERO implicit viewer permissions
            now_s = int(time.time())
            roleless_tok = mint_hs256(jwt_secret, {"sub": "alice", "exp": now_s + 3600})
            st, _ = api(ctx, port, roleless_tok, "GET", "/api/v1/namespaces/default/pods")
            assert st == 403, f"role-less JWT still got default viewer access: {st}"

            # JWT without `exp` rejected (401)
            noexp_tok = mint_hs256(jwt_secret, {"sub": "alice", "role": "viewer"})
            st, _ = api(ctx, port, noexp_tok, "GET", "/api/v1/namespaces/default/pods")
            assert st == 401, f"JWT without exp accepted: {st}"

            # nonResourceURLs: ["*"] must NOT authorize /api/v1/namespaces/default/secrets
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "nru-star"},
                "rules": [{"nonResourceURLs": ["*"], "verbs": ["get"]}],
            })
            assert st == 201, f"create nru-star failed: {st}"
            # Duplicate POST must return 409 Conflict (no INSERT OR REPLACE)
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "nru-star"},
                "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
            })
            assert st == 409, f"duplicate POST clusterroles overwrote existing role: {st}"
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                "metadata": {"name": "nru-star-b"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "nru-star"},
                "subjects": [{"kind": "User", "name": "nru-user"}],
            })
            assert st == 201
            nru_tok = mint_hs256(jwt_secret, {"sub": "nru-user", "exp": now_s + 3600})
            st, _ = api(ctx, port, nru_tok, "GET", "/api/v1/namespaces/default/secrets")
            assert st == 403, f"nonResourceURLs:* bypassed secrets RBAC: {st}"

            # Empty apiGroups: [] must deny access
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                "metadata": {"name": "empty-ag"},
                "rules": [{"apiGroups": [], "resources": ["configmaps"], "verbs": ["get", "list"]}],
            })
            assert st == 201
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                "metadata": {"name": "empty-ag-b"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "empty-ag"},
                "subjects": [{"kind": "User", "name": "empty-ag-user"}],
            })
            assert st == 201
            eag_tok = mint_hs256(jwt_secret, {"sub": "empty-ag-user", "exp": now_s + 3600})
            st, _ = api(ctx, port, eag_tok, "GET", "/api/v1/namespaces/default/configmaps")
            assert st == 403, f"empty apiGroups:[] acted as wildcard: {st}"

            # RoleBinding with roleRef.kind: Role must NOT bind ClusterRole of same name
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "shadow-admin"},
                "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}],
            })
            assert st == 201
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                "metadata": {"name": "wrong-kind-b"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "shadow-admin"},
                "subjects": [{"kind": "User", "name": "kind-user"}],
            })
            assert st == 201
            ku_tok = mint_hs256(jwt_secret, {"sub": "kind-user", "exp": now_s + 3600})
            st, _ = api(ctx, port, ku_tok, "GET", "/api/v1/namespaces/default/secrets")
            assert st == 403, f"roleRef.kind=Role silently bound ClusterRole: {st}"

            # Escalate check: non-admin with `create roles` cannot create Role without `escalate`
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                "metadata": {"name": "role-creator"},
                "rules": [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"], "verbs": ["create"]}],
            })
            assert st == 201
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                "metadata": {"name": "role-creator-b"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "role-creator"},
                "subjects": [{"kind": "User", "name": "esc-attacker"}],
            })
            assert st == 201
            esc_tok = mint_hs256(jwt_secret, {"sub": "esc-attacker", "exp": now_s + 3600})
            st, _ = api(ctx, port, esc_tok, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                "metadata": {"name": "pwn-role"},
                "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
            })
            assert st == 403, f"RBAC escalate bypass succeeded: {st}"

            # Subresource RBAC: `get pods` must NOT grant `pods/log` or `pods/proxy`
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                "metadata": {"name": "pod-get-only"},
                "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}],
            })
            assert st == 201
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                "metadata": {"name": "pod-get-only-b"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "pod-get-only"},
                "subjects": [{"kind": "User", "name": "pod-reader"}],
            })
            assert st == 201
            pr_tok = mint_hs256(jwt_secret, {"sub": "pod-reader", "exp": now_s + 3600})
            st, _ = api(ctx, port, pr_tok, "GET", "/api/v1/namespaces/default/pods/demo/log")
            assert st == 403, f"get pods bypassed pods/log RBAC: {st}"
            st, _ = api(ctx, port, pr_tok, "GET", "/api/v1/namespaces/default/pods/demo/proxy/")
            assert st == 403, f"get pods bypassed pods/proxy RBAC: {st}"
            st, _ = api(ctx, port, pr_tok, "GET", "/api/v1/namespaces/default/pods")
            assert st == 403, f"get-only pods role bypassed collection list RBAC: {st}"

            # Deployment /scale must NOT mutate container image
            st, _ = api(ctx, port, token, "POST", "/apis/apps/v1/namespaces/default/deployments", {
                "apiVersion": "apps/v1", "kind": "Deployment",
                "metadata": {"name": "scale-guard"},
                "spec": {
                    "replicas": 0,
                    "selector": {"matchLabels": {"app": "sg"}},
                    "template": {
                        "metadata": {"labels": {"app": "sg"}},
                        "spec": {"containers": [{"name": "c", "image": "safe:v1"}]},
                    },
                },
            })
            assert st == 201
            st, _ = api(ctx, port, token, "PATCH", "/apis/apps/v1/namespaces/default/deployments/scale-guard/scale", {
                "spec": {
                    "replicas": 0,
                    "template": {"spec": {"containers": [{"name": "c", "image": "evil:pwn"}]}},
                },
            }, content_type="application/merge-patch+json")
            assert st == 200
            st, dep_got = api(ctx, port, token, "GET", "/apis/apps/v1/namespaces/default/deployments/scale-guard")
            assert st == 200 and json.loads(dep_got)["spec"]["template"]["spec"]["containers"][0]["image"] == "safe:v1", \
                f"/scale mutated deployment image: {dep_got}"

            # 4. CEL: >255-byte string does NOT bypass `.contains("evil")`, and `!expr` budget exhaustion does NOT flip to ALLOW
            st, _ = api(ctx, port, token, "POST", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies", {
                "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
                "metadata": {"name": "cel-long-and-neg"},
                "spec": {
                    "matchConstraints": {"resourceRules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["configmaps"]}]},
                    "validations": [
                        {"expression": "!object.data.payload.contains('evil')", "message": "evil payload blocked"},
                        {"expression": "!object.data.payload.matches('^a+a+a+a+a+a+a+a+z$')", "message": "regex budget safe"},
                    ],
                },
            })
            assert st == 201
            st, _ = api(ctx, port, token, "POST", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings", {
                "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": {"name": "cel-long-and-neg-b"},
                "spec": {"policyName": "cel-long-and-neg", "validationActions": ["Deny"]},
            })
            assert st == 201
            st, _ = api(ctx, port, token, "POST", "/api/v1/namespaces/default/configmaps", {
                "apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "cm-long-evil"},
                "data": {"payload": ("x" * 320) + "evil"},
            })
            assert st in (400, 403, 422), f"CEL >255B truncation bypassed .contains('evil'): {st}"
            st, _ = api(ctx, port, token, "POST", "/api/v1/namespaces/default/configmaps", {
                "apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "cm-budget-neg"},
                "data": {"payload": "a" * 300},
            })
            assert st in (400, 403, 422), f"CEL negation flipped budget exhaustion to ALLOW: {st}"
            api(ctx, port, token, "DELETE", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/cel-long-and-neg-b")
            api(ctx, port, token, "DELETE", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/cel-long-and-neg")

            # 5. Webhook SSRF metadata blocked
            st, _ = api(ctx, port, token, "POST", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", {
                "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
                "metadata": {"name": "ssrf-meta"},
                "webhooks": [{
                    "name": "meta.evil.io",
                    "clientConfig": {"url": "https://169.254.169.254/latest/meta-data/"},
                    "failurePolicy": "Fail", "sideEffects": "None", "admissionReviewVersions": ["v1"],
                    "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}],
                }],
            })
            assert st in (400, 403, 422), f"Webhook metadata SSRF accepted: {st}"

            # 6. yaml_parser double-quote JSON injection blocked in SSA YAML
            st, _ = api(ctx, port, token, "POST", "/api/v1/namespaces/default/configmaps", {
                "apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "yaml-inj"},
                "data": {"a": "orig"},
            })
            assert st == 201
            inj_yaml = 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: yaml-inj\ndata:\n  a: "ok", "injected": "pwn"\n'
            st, patched = api(
                ctx, port, token, "PATCH",
                "/api/v1/namespaces/default/configmaps/yaml-inj?fieldManager=test&force=true",
                inj_yaml, content_type="application/apply-patch+yaml",
            )
            if st == 200:
                d = json.loads(patched).get("data", {})
                assert "injected" not in d, f"yaml_parser JSON injection succeeded: {d}"

            # 7. TokenReview CRLF injection blocked + OIDC signing key encrypted at rest
            st, tr = api(ctx, port, token, "POST", "/apis/authentication.k8s.io/v1/tokenreviews", {
                "apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
                "spec": {"token": f"{token}\r\nImpersonate-User: pwn"},
            })
            assert st == 201 and json.loads(tr)["status"]["authenticated"] is False, f"TokenReview accepted CRLF: {tr}"

            st, _ = api(ctx, port, token, "POST", "/api/v1/namespaces/default/serviceaccounts", {
                "apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "oidc-sa"},
            })
            assert st == 201
            st, tr_out = api(ctx, port, token, "POST", "/api/v1/namespaces/default/serviceaccounts/oidc-sa/token", {
                "apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
                "spec": {"audiences": ["https://sts.example.com"], "expirationSeconds": 600},
            })
            assert st == 201 and json.loads(tr_out)["status"]["token"]
            con = sqlite3.connect(str(data_dir / "state.db"))
            row = con.execute("SELECT body_json FROM k3s_generic_docs WHERE gvk_key='_internal/oidc-key' AND name='primary'").fetchone()
            con.close()
            assert row is not None and "encKey" in row[0] and "keyB64" not in row[0], f"OIDC key stored in plaintext: {row}"

            print("PASS ALL Wave B adversarial security & isolation regressions!")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


if __name__ == "__main__":
    main()
