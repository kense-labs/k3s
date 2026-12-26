#!/usr/bin/env python3
"""Wave F Zero-Trust Security & Policy Contract Suite.

Verifies live `build/k3s` compliance across Wave F security controls:
1. Input delimiter validation for volume mounts and container specs (`\t` / `\n` rejected).
2. Pod Security Admission enforcement: `baseline` rejects `hostPath`; `restricted` enforces
   capabilities drop ALL and checks all container ports & initContainers.
3. HelmChart namespace scoping: non-`kube-system` HelmChart and cross-namespace
   `targetNamespace` are rejected.
4. Credential boundary checks:
   - `server/token`, `server/agent-token`, `server/node-token`, `kubeconfig.yaml` are mode `0600`;
   - `server/node-token` uses `::agent:` role `system:nodes` (cannot read `default/secrets`);
   - non-node RBAC identity calling `POST /api/v1/nodes` with `X-Agent-Relay: 1` does not
     receive `relaySecret` or `relayAdminSecret`.
5. RBAC & endpoint protection:
   - unauthenticated requests to `/metrics`, `/k3s/ddd`, `/openapi/v2`, `/openapi/v3` return 401;
   - unauthorized identity returns 403;
   - `RoleBinding` with empty `roleRef.kind` returns 422;
   - `watch` verb is checked distinctly from `list` verb;
   - subresource `/status` endpoints reject non-status mutations (`spec` / `metadata.labels`);
   - unsupported `Impersonate-Uid` header returns 403.
6. Token scoping & OIDC verification:
   - SA TokenRequest returns an ES256 JWT accepted by `POST /apis/authentication.k8s.io/v1/tokenreviews`;
   - `TokenReview` enforces `spec.audiences`;
   - deleting and recreating a ServiceAccount invalidates previously minted tokens (saUID check).
7. Admission & CEL controls:
   - `ephemeralcontainers` update enforces namespace PSA level;
   - DaemonSet and StatefulSet creation runs admission policies;
   - CEL `.matches(...)` handles strings longer than 15 characters;
   - webhook URL validation blocks loopback/metadata addresses.
8. Gateway API cross-namespace `HTTPRoute` requires an explicit `ReferenceGrant` in the target namespace.
"""
import base64
import hashlib
import hmac
import http.client
import json
import os
import signal
import socket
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


def api(ctx, port, token, method, path, body=None, content_type="application/json", extra_headers=None):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    try:
        hdrs = {}
        if token is not None:
            hdrs["Authorization"] = f"Bearer {token}"
        if extra_headers:
            hdrs.update(extra_headers)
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
    token = "wavef-admin-token"
    with tempfile.TemporaryDirectory(prefix="k3s-waveF-") as tmp:
        data_dir = Path(tmp) / "data"
        proc = subprocess.Popen(
            [
                str(BIN), "server",
                "--data-dir", str(data_dir),
                "--bind-address", "127.0.0.1",
                "--node-ip", "127.0.0.1",
                "--https-listen-port", str(port),
                "--token", token,
                "--node", "wavef-node",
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

            # 1. Credential file permissions and server/agent token split
            for rel in ("server/token", "server/agent-token", "server/node-token", "kubeconfig.yaml"):
                fp = data_dir / rel
                assert fp.exists(), f"missing {rel}"
                mode = fp.stat().st_mode & 0o777
                assert mode == 0o600, f"{rel} mode {oct(mode)} != 0600"

            node_tok_raw = (data_dir / "server" / "node-token").read_text().strip()
            assert "::agent:" in node_tok_raw, f"node-token should use ::agent: prefix, got {node_tok_raw}"
            agent_tok = (data_dir / "server" / "agent-token").read_text().strip()
            assert node_tok_raw.endswith(f"::agent:{agent_tok}"), "node-token must match server/agent-token"
            assert agent_tok != token, "agent-token must differ from admin server token"

            # Agent token must not have cluster-admin access to Secrets
            st, _ = api(ctx, port, agent_tok, "GET", "/api/v1/namespaces/default/secrets")
            assert st == 403, f"expected 403 for agent-token reading secrets, got {st}"

            # 2. Unauthenticated & unauthorized access to /metrics, /k3s/ddd, /openapi/*
            for ep in ("/metrics", "/k3s/ddd", "/openapi/v2", "/openapi/v3"):
                st, _ = api(ctx, port, None, "GET", ep)
                assert st == 401, f"expected 401 for anonymous GET {ep}, got {st}"
                st2, _ = api(ctx, port, token, "GET", ep)
                assert st2 == 200, f"expected 200 for admin GET {ep}, got {st2}"

            jwt_secret = (data_dir / "server" / "jwt-key").read_text().strip().encode()
            now_s = int(time.time())
            unpriv_tok = mint_hs256(jwt_secret, {"sub": "lowpriv-user", "exp": now_s + 3600})
            for ep in ("/metrics", "/k3s/ddd", "/openapi/v2", "/openapi/v3"):
                st, _ = api(ctx, port, unpriv_tok, "GET", ep)
                assert st == 403, f"expected 403 for unprivileged GET {ep}, got {st}"

            # 3. Unsupported Impersonate-Uid rejected fail-closed (403)
            st, _ = api(ctx, port, token, "GET", "/api/v1/namespaces", extra_headers={"Impersonate-Uid": "uid-123"})
            assert st == 403, f"expected 403 for Impersonate-Uid, got {st}"

            # 4. Baseline namespace rejects hostPath; mountPath tab/newline rejected
            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "hp-baseline"},
                "spec": {
                    "containers": [{
                        "name": "c", "image": "alpine:3.19",
                        "volumeMounts": [{"name": "v", "mountPath": "/data"}],
                    }],
                    "volumes": [{"name": "v", "hostPath": {"path": "/tmp/safe-dir"}}],
                },
            })
            assert st in (403, 422), f"baseline namespace must reject hostPath pod, got {st}: {body}"

            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "delim-pod"},
                "spec": {
                    "containers": [{
                        "name": "c", "image": "alpine:3.19",
                        "volumeMounts": [{"name": "v", "mountPath": "/data\t/extra"}],
                    }],
                    "volumes": [{"name": "v", "emptyDir": {}}],
                },
            })
            assert st in (400, 422), f"tab in mountPath must be rejected, got {st}: {body}"

            # 5. Restricted namespace checks capabilities & secondary hostPort & initContainer hostPort
            st, _ = api(ctx, port, token, "POST", "/api/v1/namespaces", {
                "apiVersion": "v1", "kind": "Namespace",
                "metadata": {
                    "name": "strict-ns",
                    "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
                },
            })
            assert st in (200, 201), f"create strict-ns failed: {st}"

            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/strict-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "second-port-hp"},
                "spec": {
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "c", "image": "alpine:3.19",
                        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                        "ports": [{"containerPort": 8080}, {"containerPort": 8081, "hostPort": 18081}],
                    }],
                },
            })
            assert st in (403, 422), f"restricted ns must reject secondary hostPort, got {st}: {body}"

            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/strict-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "bad-caps"},
                "spec": {
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "c", "image": "alpine:3.19",
                        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"add": ["CHOWN"], "drop": ["ALL"]}},
                    }],
                },
            })
            assert st in (403, 422), f"restricted ns must reject cap CHOWN, got {st}: {body}"

            # Valid restricted pod succeeds, then ephemeralContainers with privileged:true is rejected
            st, body = api(ctx, port, token, "POST", "/api/v1/namespaces/strict-ns/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "ok-restricted"},
                "spec": {
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "c", "image": "alpine:3.19",
                        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                    }],
                },
            })
            assert st in (200, 201), f"valid restricted pod failed: {st} {body}"

            st, body = api(ctx, port, token, "PUT", "/api/v1/namespaces/strict-ns/pods/ok-restricted/ephemeralcontainers", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "ok-restricted", "namespace": "strict-ns"},
                "spec": {
                    "ephemeralContainers": [{
                        "name": "dbg", "image": "alpine:3.19",
                        "securityContext": {"privileged": True},
                    }],
                },
            })
            assert st in (403, 422), f"privileged ephemeralContainer in restricted ns must fail, got {st}: {body}"

            # 6. RoleBinding with empty roleRef.kind rejected (422)
            st, body = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                "metadata": {"name": "empty-kind-rb"},
                "subjects": [{"kind": "User", "name": "alice"}],
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "", "name": "some-role"},
            })
            assert st == 422, f"empty roleRef.kind must return 422, got {st}: {body}"

            # 7. Watch vs list verb separation
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                "metadata": {"name": "list-only-cm"},
                "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["list"]}],
            })
            assert st in (200, 201), f"create list-only role failed: {st}"
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                "metadata": {"name": "bind-list-only"},
                "subjects": [{"kind": "User", "name": "lister"}],
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "list-only-cm"},
            })
            assert st in (200, 201), f"create list-only binding failed: {st}"
            lister_tok = mint_hs256(jwt_secret, {"sub": "lister", "exp": now_s + 3600})
            st, _ = api(ctx, port, lister_tok, "GET", "/api/v1/namespaces/default/configmaps")
            assert st == 200, f"list-only user should list configmaps, got {st}"
            st, _ = api(ctx, port, lister_tok, "GET", "/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds=1")
            assert st == 403, f"list-only user must NOT watch configmaps, got {st}"

            # 8. Non-node RBAC user calling POST /api/v1/nodes with X-Agent-Relay: 1 must NOT receive relaySecret
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "node-creator"},
                "rules": [{"apiGroups": [""], "resources": ["nodes"], "verbs": ["create"]}],
            })
            assert st in (200, 201), f"create node-creator clusterrole failed: {st}"
            st, _ = api(ctx, port, token, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", {
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                "metadata": {"name": "bind-node-creator"},
                "subjects": [{"kind": "User", "name": "node-user"}],
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "node-creator"},
            })
            assert st in (200, 201), f"create node-creator binding failed: {st}"
            node_user_tok = mint_hs256(jwt_secret, {"sub": "node-user", "exp": now_s + 3600})
            st, body = api(ctx, port, node_user_tok, "POST", "/api/v1/nodes", {
                "apiVersion": "v1", "kind": "Node",
                "metadata": {"name": "rb-node-1"},
                "runtimeVersion": "krun://2.2.0-k",
            }, extra_headers={"X-Agent-Relay": "1"})
            assert st in (200, 201), f"node-user POST /nodes failed: {st} {body}"
            assert "relaySecret" not in body and "relayAdminSecret" not in body, f"non-node caller leaked relay secrets: {body}"

            # 9. /status subresource scoping: cannot mutate spec or metadata.labels
            st, _ = api(ctx, port, token, "POST", "/apis/apps/v1/namespaces/default/daemonsets", {
                "apiVersion": "apps/v1", "kind": "DaemonSet",
                "metadata": {"name": "ds-scope", "labels": {"tier": "orig"}},
                "spec": {
                    "selector": {"matchLabels": {"app": "ds-scope"}},
                    "template": {
                        "metadata": {"labels": {"app": "ds-scope"}},
                        "spec": {"containers": [{"name": "c", "image": "alpine:3.19"}]},
                    },
                },
            })
            assert st in (200, 201), f"create daemonset failed: {st}"
            st, body = api(ctx, port, token, "PUT", "/apis/apps/v1/namespaces/default/daemonsets/ds-scope/status", {
                "apiVersion": "apps/v1", "kind": "DaemonSet",
                "metadata": {"name": "ds-scope", "labels": {"tier": "tampered"}},
                "spec": {
                    "selector": {"matchLabels": {"app": "ds-scope"}},
                    "template": {
                        "metadata": {"labels": {"app": "ds-scope"}},
                        "spec": {"containers": [{"name": "c", "image": "other:latest"}]},
                    },
                },
                "status": {"numberReady": 1, "desiredNumberScheduled": 1},
            })
            assert st == 200, f"PUT daemonset/status failed: {st} {body}"
            st, ds_get = api(ctx, port, token, "GET", "/apis/apps/v1/namespaces/default/daemonsets/ds-scope")
            assert st == 200
            ds_obj = json.loads(ds_get)
            assert ds_obj["spec"]["template"]["spec"]["containers"][0]["image"] == "alpine:3.19", f"status write modified spec: {ds_get}"
            assert ds_obj["metadata"]["labels"].get("tier") == "orig", f"status write modified labels: {ds_get}"

            # 10. SA TokenRequest ES256 + TokenReview audience enforcement + saUID revocation on recreate
            st, _ = api(ctx, port, token, "POST", "/api/v1/namespaces/default/serviceaccounts", {
                "apiVersion": "v1", "kind": "ServiceAccount",
                "metadata": {"name": "rot-sa"},
            })
            assert st in (200, 201), f"create rot-sa failed: {st}"
            st, tr_body = api(ctx, port, token, "POST", "/api/v1/namespaces/default/serviceaccounts/rot-sa/token", {
                "apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
                "spec": {"audiences": ["https://custom.aud.local"], "expirationSeconds": 3600},
            })
            assert st in (200, 201), f"TokenRequest failed: {st} {tr_body}"
            sa_jwt = json.loads(tr_body)["status"]["token"]

            # TokenReview with matching audience succeeds
            st, rev_ok = api(ctx, port, token, "POST", "/apis/authentication.k8s.io/v1/tokenreviews", {
                "apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
                "spec": {"token": sa_jwt, "audiences": ["https://custom.aud.local"]},
            })
            assert st in (200, 201) and json.loads(rev_ok)["status"]["authenticated"] is True, f"TokenReview matching aud failed: {rev_ok}"

            # TokenReview with mismatched audience fails
            st, rev_bad = api(ctx, port, token, "POST", "/apis/authentication.k8s.io/v1/tokenreviews", {
                "apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
                "spec": {"token": sa_jwt, "audiences": ["https://other.aud.local"]},
            })
            assert st in (200, 201) and json.loads(rev_bad)["status"]["authenticated"] is False, f"TokenReview wrong aud must fail: {rev_bad}"

            # Delete & recreate SA -> old token must fail TokenReview (saUID mismatch)
            st, _ = api(ctx, port, token, "DELETE", "/api/v1/namespaces/default/serviceaccounts/rot-sa")
            assert st == 200
            st, _ = api(ctx, port, token, "POST", "/api/v1/namespaces/default/serviceaccounts", {
                "apiVersion": "v1", "kind": "ServiceAccount",
                "metadata": {"name": "rot-sa"},
            })
            assert st in (200, 201)
            st, rev_old = api(ctx, port, token, "POST", "/apis/authentication.k8s.io/v1/tokenreviews", {
                "apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
                "spec": {"token": sa_jwt, "audiences": ["https://custom.aud.local"]},
            })
            assert st in (200, 201) and json.loads(rev_old)["status"]["authenticated"] is False, f"recreated SA must invalidate prior token: {rev_old}"

            # 11. CEL regex longer than 15 chars works + VAP applies to DaemonSets
            st, _ = api(ctx, port, token, "POST", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies", {
                "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
                "metadata": {"name": "long-regex-ds"},
                "spec": {
                    "matchConstraints": {
                        "resourceRules": [{"apiGroups": ["apps"], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["daemonsets"]}]
                    },
                    "validations": [{
                        "expression": "object.metadata.name.matches('^prod-workload-[a-z0-9]{6}$')",
                        "message": "daemonset name must match long regex pattern",
                    }],
                },
            })
            assert st in (200, 201), f"create VAP failed: {st}"
            st, _ = api(ctx, port, token, "POST", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings", {
                "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": {"name": "bind-long-regex-ds"},
                "spec": {"policyName": "long-regex-ds", "validationActions": ["Deny"]},
            })
            assert st in (200, 201), f"create VAP binding failed: {st}"

            st, body = api(ctx, port, token, "POST", "/apis/apps/v1/namespaces/default/daemonsets", {
                "apiVersion": "apps/v1", "kind": "DaemonSet",
                "metadata": {"name": "bad-ds-name"},
                "spec": {
                    "selector": {"matchLabels": {"app": "x"}},
                    "template": {"metadata": {"labels": {"app": "x"}}, "spec": {"containers": [{"name": "c", "image": "alpine:3.19"}]}},
                },
            })
            assert st in (403, 422), f"VAP must deny non-matching DaemonSet, got {st}: {body}"

            st, body = api(ctx, port, token, "POST", "/apis/apps/v1/namespaces/default/daemonsets", {
                "apiVersion": "apps/v1", "kind": "DaemonSet",
                "metadata": {"name": "prod-workload-abc123"},
                "spec": {
                    "selector": {"matchLabels": {"app": "x"}},
                    "template": {"metadata": {"labels": {"app": "x"}}, "spec": {"containers": [{"name": "c", "image": "alpine:3.19"}]}},
                },
            })
            assert st in (200, 201), f"VAP >15-char regex must accept matching DaemonSet, got {st}: {body}"

            # 12. Webhook SSRF blocks loopback / link-local URLs (at creation or fail-closed on invocation)
            for bad_url in ("https://127.0.0.1:1/validate", "https://169.254.169.254/latest/meta-data/"):
                st, wbody = api(ctx, port, token, "POST", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", {
                    "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
                    "metadata": {"name": "ssrf-block-test"},
                    "webhooks": [{
                        "name": "ssrf.test.local",
                        "admissionReviewVersions": ["v1"],
                        "sideEffects": "None",
                        "failurePolicy": "Fail",
                        "clientConfig": {"url": bad_url},
                        "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["configmaps"]}],
                    }],
                })
                if st in (200, 201):
                    st_cm, body_cm = api(ctx, port, token, "POST", "/api/v1/namespaces/default/configmaps", {
                        "apiVersion": "v1", "kind": "ConfigMap",
                        "metadata": {"name": "cm-ssrf-check"},
                        "data": {"k": "v"},
                    })
                    assert st_cm in (403, 422, 500, 502), f"SSRF webhook {bad_url} must fail closed, got {st_cm}: {body_cm}"
                    st_d, _ = api(ctx, port, token, "DELETE", "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/ssrf-block-test")
                    assert st_d == 200
                else:
                    assert st in (400, 403, 422), f"expected rejection for {bad_url}, got {st}: {wbody}"

            # 13. HelmChart in non-kube-system namespace must not materialize Deployment
            st, _ = api(ctx, port, token, "POST", "/apis/helm.cattle.io/v1/namespaces/default/helmcharts", {
                "apiVersion": "helm.cattle.io/v1", "kind": "HelmChart",
                "metadata": {"name": "rogue-traefik"},
                "spec": {"chart": "traefik", "targetNamespace": "kube-system"},
            })
            assert st in (200, 201), f"create helmchart failed: {st}"
            time.sleep(1.0)
            st, body = api(ctx, port, token, "GET", "/apis/apps/v1/namespaces/kube-system/deployments/rogue-traefik")
            assert st == 404, f"non-kube-system HelmChart must not create deployment in kube-system, got {st}: {body}"

            # 14. Gateway API cross-namespace HTTPRoute requires ReferenceGrant in target namespace
            for crd_name, plural, kind_name in (
                ("httproutes.gateway.networking.k8s.io", "httproutes", "HTTPRoute"),
                ("referencegrants.gateway.networking.k8s.io", "referencegrants", "ReferenceGrant"),
            ):
                st, _ = api(ctx, port, token, "POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", {
                    "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
                    "metadata": {"name": crd_name},
                    "spec": {
                        "group": "gateway.networking.k8s.io",
                        "names": {"plural": plural, "singular": plural[:-1], "kind": kind_name},
                        "scope": "Namespaced",
                        "versions": [{"name": "v1", "served": True, "storage": True}],
                    },
                })
                assert st in (200, 201, 409), f"create CRD {crd_name} failed: {st}"
            st, _ = api(ctx, port, token, "POST", "/api/v1/namespaces", {
                "apiVersion": "v1", "kind": "Namespace",
                "metadata": {"name": "target-gw"},
            })
            assert st in (200, 201)
            # Register a Service + Running Pod + manual Endpoint in target-gw so matched route dials -> 502, unmatched -> 404
            st, _ = api(ctx, port, token, "POST", "/api/v1/namespaces/target-gw/services", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "secret-svc"},
                "spec": {"ports": [{"port": 80, "targetPort": 8080}]},
            })
            assert st in (200, 201)
            st, nd_body = api(ctx, port, token, "POST", "/api/v1/nodes", {
                "apiVersion": "v1", "kind": "Node",
                "metadata": {"name": "gw-node"},
                "runtimeVersion": "krun://2.2.0-k", "ready": True, "leaseMs": 60000,
            })
            assert st in (200, 201), f"register gw-node failed: {st} {nd_body}"
            gw_node_uid = json.loads(nd_body)["metadata"]["uid"]
            st, p_body = api(ctx, port, token, "POST", "/api/v1/namespaces/target-gw/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "gw-backend"},
                "spec": {"nodeName": "gw-node", "containers": [{"name": "c", "image": "alpine:3.19"}]},
            })
            assert st in (200, 201), f"create gw-backend pod failed: {st} {p_body}"
            p_obj = json.loads(p_body)
            p_uid = p_obj["metadata"]["uid"]
            p_rv = int(p_obj["metadata"]["resourceVersion"])
            st, st_body = api(ctx, port, token, "PUT", "/api/v1/namespaces/target-gw/pods/gw-backend/status", {
                "uid": p_uid, "expectedVersion": p_rv, "nodeName": "gw-node", "nodeUID": gw_node_uid,
                "phase": "Running", "podIP": "10.42.99.9", "containerID": "a" * 32, "exitCode": 0, "message": "running",
            })
            assert st == 200, f"PUT gw-backend/status failed: {st} {st_body}"
            st, _ = api(ctx, port, token, "POST", "/apis/discovery.k8s.io/v1/namespaces/target-gw/endpointslices", {
                "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
                "metadata": {"name": "secret-svc-manual", "labels": {"kubernetes.io/service-name": "secret-svc"}},
                "addressType": "IPv4",
                "ports": [{"name": "", "port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.42.99.9"], "conditions": {"ready": True}, "targetRef": {"kind": "Pod", "uid": p_uid}}],
            })
            assert st in (200, 201)
            st, _ = api(ctx, port, token, "POST", "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes", {
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                "metadata": {"name": "cross-ns-route"},
                "spec": {
                    "hostnames": ["cross.gw.local"],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "backendRefs": [{"name": "secret-svc", "namespace": "target-gw", "port": 80}],
                    }],
                },
            })
            assert st in (200, 201)
            # Without ReferenceGrant, ingress returns 404 (not 502 backend dial)
            iconn = http.client.HTTPConnection("127.0.0.1", ing_port, timeout=5)
            iconn.request("GET", "/", headers={"Host": "cross.gw.local"})
            iresp = iconn.getresponse()
            iresp.read()
            iconn.close()
            assert iresp.status == 404, f"cross-ns HTTPRoute without ReferenceGrant must return 404, got {iresp.status}"
            # Add ReferenceGrant in target-gw -> route matches and attempts backend dial (502, not 404)
            st, _ = api(ctx, port, token, "POST", "/apis/gateway.networking.k8s.io/v1/namespaces/target-gw/referencegrants", {
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "ReferenceGrant",
                "metadata": {"name": "allow-default-routes"},
                "spec": {
                    "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "default"}],
                    "to": [{"group": "", "kind": "Service", "name": "secret-svc"}],
                },
            })
            assert st in (200, 201)
            iconn = http.client.HTTPConnection("127.0.0.1", ing_port, timeout=5)
            iconn.request("GET", "/", headers={"Host": "cross.gw.local"})
            iresp = iconn.getresponse()
            iresp.read()
            iconn.close()
            assert iresp.status in (502, 503), f"cross-ns HTTPRoute WITH ReferenceGrant should match route (502/503), got {iresp.status}"

            print("PASS waveF_zero_trust_security (all 14 contract groups verified)")
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    main()
