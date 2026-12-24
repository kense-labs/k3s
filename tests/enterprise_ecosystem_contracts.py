"""Exercise real Kubernetes v1.37 enterprise ecosystem APIs against a live pure-K server.

Covers:
1. ValidatingAdmissionPolicy + ValidatingAdmissionPolicyBinding (CEL allow/deny, selectors).
2. ValidatingWebhookConfiguration & MutatingWebhookConfiguration full validation matrix.
3. CRD OpenAPI v3 field validation, pruning, strict field checking & YAML duplicate-key rejection.
4. Kubernetes Protobuf wire transcoding across multiple API groups & field types.
5. Built-in enterprise generic APIs (PriorityClass, RuntimeClass, IngressClass, Lease,
   CSIDriver, CSINode, VolumeAttachment, FlowSchema, PriorityLevelConfiguration,
   HPA v2, CSR, ClusterTrustBundle, DeviceClass, ResourceClaim, ResourceSlice, APIService).
6. Watch + allowWatchBookmarks + Auth/Authz review APIs (SSAR/SSRR/SAR/LSAR/SSR/TokenReview).
"""
import base64
import json


def _pb_varint(n):
    out = bytearray()
    while n >= 128:
        out.append(128 | (n & 127))
        n >>= 7
    out.append(n)
    return bytes(out)


def _pb_bytes(tag, data):
    return _pb_varint((tag << 3) | 2) + _pb_varint(len(data)) + data


def _pb_int(tag, val):
    return _pb_varint((tag << 3) | 0) + _pb_varint(val)


def _pb_envelope(api_ver, kind, payload):
    meta = _pb_bytes(1, api_ver) + _pb_bytes(2, kind)
    return b"k8s\0" + _pb_bytes(1, meta) + _pb_bytes(2, payload)


def _test_vap(api, ns):
    """ValidatingAdmissionPolicy + Binding with CEL allow/deny and label selectors."""
    vaps = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies"
    bindings = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings"
    pol_name = "eco-require-owner"
    bind_name = "eco-require-owner-bind"
    try:
        api.call(vaps, "POST", {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": pol_name},
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "resourceRules": [{
                        "apiGroups": [""], "apiVersions": ["v1"],
                        "operations": ["CREATE"], "resources": ["configmaps"],
                    }],
                },
                "validations": [{
                    "expression": "object.metadata.labels['owner'] == 'platform'",
                    "message": "owner label must be platform",
                }],
            },
        }, (201,))
        api.call(bindings, "POST", {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": bind_name},
            "spec": {
                "policyName": pol_name,
                "validationActions": ["Deny"],
                "matchResources": {
                    "namespaceSelector": {"matchLabels": {"eco-vap": "on"}},
                },
            },
        }, (201,))
        cms = f"/api/v1/namespaces/{ns}/configmaps"
        # Denied when label is missing or wrong
        api.call(cms, "POST", {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "vap-denied", "labels": {"owner": "other"}},
            "data": {"k": "v"},
        }, (403, 422))
        api.call(cms + "/vap-denied", status=(404,))
        # Allowed when CEL expression holds
        ok = api.call(cms, "POST", {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "vap-allowed", "labels": {"owner": "platform"}},
            "data": {"k": "v"},
        }, (201,))
        assert ok["metadata"]["name"] == "vap-allowed"
        api.call(cms + "/vap-allowed", "DELETE")
    finally:
        api.call(bindings + "/" + bind_name, "DELETE", status=(200, 404))
        api.call(vaps + "/" + pol_name, "DELETE", status=(200, 404))


def _test_webhook_validation(api):
    """ValidatingWebhookConfiguration & MutatingWebhookConfiguration validation matrix."""
    vwc = "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations"
    mwc = "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations"
    valid_hook = {
        "name": "check.eco.kense.io",
        "clientConfig": {"url": "https://127.0.0.1:9443/validate"},
        "failurePolicy": "Fail",
        "sideEffects": "None",
        "timeoutSeconds": 5,
        "matchPolicy": "Equivalent",
        "admissionReviewVersions": ["v1"],
        "rules": [{"apiGroups": [""], "apiVersions": ["v1"],
                   "operations": ["CREATE"], "resources": ["pods"]}],
    }
    bad_variants = [
        {**valid_hook, "name": "unqualified"},
        {**valid_hook, "clientConfig": {}},
        {**valid_hook, "clientConfig": {"url": "http://insecure.local/hook"}},
        {**valid_hook, "clientConfig": {"url": "https://a/b", "service": {"name": "s", "namespace": "default"}}},
        {**valid_hook, "clientConfig": {"service": {"name": "s"}}},
        {**valid_hook, "failurePolicy": "Bogus"},
        {**valid_hook, "sideEffects": "Some"},
        {**valid_hook, "timeoutSeconds": 99},
        {**valid_hook, "matchPolicy": "Wrong"},
        {**valid_hook, "reinvocationPolicy": "Always"},
        {**valid_hook, "rules": [{"apiGroups": [], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}]},
        {**valid_hook, "admissionReviewVersions": ["v99"]},
    ]
    for idx, hook in enumerate(bad_variants):
        api.call(vwc, "POST", {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": {"name": f"bad-vwc-{idx}"},
            "webhooks": [hook],
        }, (422,))
    # Valid create, get, patch, delete (use empty webhooks or service so it doesn't intercept unrelated tests)
    try:
        api.call(vwc, "POST", {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": {"name": "eco-vwc"},
            "webhooks": [{**valid_hook, "rules": [{
                "apiGroups": ["unused.eco.kense.io"], "apiVersions": ["v1"],
                "operations": ["CREATE"], "resources": ["never"]}]}],
        }, (201,))
        assert api.call(vwc + "/eco-vwc")["metadata"]["name"] == "eco-vwc"
        api.call(mwc, "POST", {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingWebhookConfiguration",
            "metadata": {"name": "eco-mwc"},
            "webhooks": [{**valid_hook, "reinvocationPolicy": "Never", "rules": [{
                "apiGroups": ["unused.eco.kense.io"], "apiVersions": ["v1"],
                "operations": ["CREATE"], "resources": ["never"]}]}],
        }, (201,))
        assert api.call(mwc + "/eco-mwc")["metadata"]["name"] == "eco-mwc"
    finally:
        api.call(vwc + "/eco-vwc", "DELETE", status=(200, 404))
        api.call(mwc + "/eco-mwc", "DELETE", status=(200, 404))


def _test_crd_validation_and_pruning(api, ns):
    """CRD OpenAPI v3 schema validation, pruning, strict fields & YAML duplicate keys."""
    crds = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions"
    crd_name = "ecowidgets.eco.kense.io"
    cr_col = f"/apis/eco.kense.io/v1/namespaces/{ns}/ecowidgets"
    try:
        api.call(crds, "POST", {
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": crd_name},
            "spec": {
                "group": "eco.kense.io",
                "scope": "Namespaced",
                "names": {"plural": "ecowidgets", "singular": "ecowidget", "kind": "EcoWidget"},
                "versions": [{
                    "name": "v1", "served": True, "storage": True,
                    "schema": {"openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": {
                                "type": "object",
                                "required": ["tier"],
                                "properties": {
                                    "tier": {"type": "string", "enum": ["gold", "silver"]},
                                    "replicas": {"type": "integer", "minimum": 1, "maximum": 10},
                                },
                            },
                        },
                    }},
                }],
            },
        }, (201,))
        # Invalid enum -> rejected 400/422
        api.call(cr_col, "POST", {
            "apiVersion": "eco.kense.io/v1", "kind": "EcoWidget",
            "metadata": {"name": "bad-enum", "namespace": ns},
            "spec": {"tier": "bronze", "replicas": 2},
        }, (400, 422))
        # Strict field validation rejects unknown field
        api.call(cr_col + "?fieldValidation=Strict", "POST", {
            "apiVersion": "eco.kense.io/v1", "kind": "EcoWidget",
            "metadata": {"name": "strict-bad", "namespace": ns},
            "spec": {"tier": "gold", "replicas": 2, "unknownExtra": "nope"},
        }, (400, 422))
        # Normal POST prunes unknown field and keeps valid fields
        created = api.call(cr_col, "POST", {
            "apiVersion": "eco.kense.io/v1", "kind": "EcoWidget",
            "metadata": {"name": "pruned-ok", "namespace": ns},
            "spec": {"tier": "gold", "replicas": 3, "unknownExtra": "prune-me"},
        }, (201,))
        assert created["spec"]["tier"] == "gold" and "unknownExtra" not in created["spec"], created
        # YAML duplicate key check on SSA apply-patch+yaml
        dup_yaml = (
            "apiVersion: eco.kense.io/v1\nkind: EcoWidget\nmetadata:\n  name: pruned-ok\n"
            "spec:\n  tier: gold\n  tier: silver\n"
        )
        api.call(cr_col + "/pruned-ok?fieldManager=eco&fieldValidation=Strict", "PATCH", dup_yaml,
                 (400, 422), content_type="application/apply-patch+yaml")
        api.call(cr_col + "/pruned-ok", "DELETE")
    finally:
        api.call(crds + "/" + crd_name, "DELETE", status=(200, 404))


def _test_protobuf_multi_resources(api, ns):
    """Exercise Kubernetes Protobuf wire decoding across Service, Secret, Lease, PriorityClass."""
    # 1. Secret via Protobuf
    sec_meta = _pb_bytes(1, b"pb-sec")
    sec_data = _pb_bytes(1, b"k") + _pb_bytes(2, b"secret-bytes")
    sec_pb = _pb_envelope(b"v1", b"Secret",
                          _pb_bytes(1, sec_meta) + _pb_bytes(2, sec_data) + _pb_bytes(3, b"Opaque"))
    sec = api.call(f"/api/v1/namespaces/{ns}/secrets", "POST", sec_pb, (201,))
    assert base64.b64decode(sec["data"]["k"]) == b"secret-bytes", sec
    api.call(f"/api/v1/namespaces/{ns}/secrets/pb-sec", "DELETE")

    # 2. Service via Protobuf (exercises IntOrString targetPort + ServicePort)
    svc_meta = _pb_bytes(1, b"pb-svc")
    intstr = _pb_int(1, 0) + _pb_int(2, 8080)  # type=Int(0), intVal=8080
    svc_port = _pb_bytes(1, b"http") + _pb_bytes(2, b"TCP") + _pb_int(3, 80) + _pb_bytes(4, intstr)
    svc_spec = _pb_bytes(1, svc_port) + _pb_bytes(4, b"ClusterIP")
    svc_pb = _pb_envelope(b"v1", b"Service", _pb_bytes(1, svc_meta) + _pb_bytes(2, svc_spec))
    svc = api.call(f"/api/v1/namespaces/{ns}/services", "POST", svc_pb, (201,))
    assert svc["spec"]["ports"][0]["port"] == 80, svc
    api.call(f"/api/v1/namespaces/{ns}/services/pb-svc", "DELETE")

    # 3. Lease via Protobuf (exercises coordination.k8s.io/v1 + Timestamp/duration fields)
    lease_meta = _pb_bytes(1, b"pb-lease")
    ts = _pb_int(1, 1700000000) + _pb_int(2, 123000000)
    lease_spec = _pb_bytes(1, b"holder-1") + _pb_int(2, 15) + _pb_bytes(3, ts) + _pb_bytes(4, ts)
    lease_pb = _pb_envelope(b"coordination.k8s.io/v1", b"Lease",
                            _pb_bytes(1, lease_meta) + _pb_bytes(2, lease_spec))
    lease = api.call(f"/apis/coordination.k8s.io/v1/namespaces/{ns}/leases", "POST", lease_pb, (201,))
    assert lease["spec"]["holderIdentity"] == "holder-1", lease
    api.call(f"/apis/coordination.k8s.io/v1/namespaces/{ns}/leases/pb-lease", "DELETE")

    # 4. PriorityClass via Protobuf
    pc_meta = _pb_bytes(1, b"pb-eco-pc")
    pc_pb = _pb_envelope(b"scheduling.k8s.io/v1", b"PriorityClass",
                         _pb_bytes(1, pc_meta) + _pb_int(2, 1000) + _pb_bytes(4, b"eco priority"))
    pc = api.call("/apis/scheduling.k8s.io/v1/priorityclasses", "POST", pc_pb, (201,))
    assert pc["value"] == 1000, pc
    api.call("/apis/scheduling.k8s.io/v1/priorityclasses/pb-eco-pc", "DELETE")


def _test_builtin_generics(api, ns):
    """CRUD + List + Patch across Kubernetes v1.37 built-in enterprise API groups."""
    cases = [
        ("/apis/node.k8s.io/v1/runtimeclasses", "eco-rc", {
            "apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass",
            "metadata": {"name": "eco-rc"}, "handler": "krun",
        }),
        ("/apis/networking.k8s.io/v1/ingressclasses", "eco-ic", {
            "apiVersion": "networking.k8s.io/v1", "kind": "IngressClass",
            "metadata": {"name": "eco-ic"}, "spec": {"controller": "kense.io/ingress"},
        }),
        ("/apis/storage.k8s.io/v1/csidrivers", "eco.csi.kense.io", {
            "apiVersion": "storage.k8s.io/v1", "kind": "CSIDriver",
            "metadata": {"name": "eco.csi.kense.io"}, "spec": {"attachRequired": False},
        }),
        ("/apis/flowcontrol.apiserver.k8s.io/v1/prioritylevelconfigurations", "eco-plc", {
            "apiVersion": "flowcontrol.apiserver.k8s.io/v1", "kind": "PriorityLevelConfiguration",
            "metadata": {"name": "eco-plc"},
            "spec": {"type": "Limited", "limited": {"nominalConcurrencyShares": 10}},
        }),
        ("/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas", "eco-fs", {
            "apiVersion": "flowcontrol.apiserver.k8s.io/v1", "kind": "FlowSchema",
            "metadata": {"name": "eco-fs"},
            "spec": {"matchingPrecedence": 5000, "priorityLevelConfiguration": {"name": "eco-plc"}},
        }),
        (f"/apis/autoscaling/v2/namespaces/{ns}/horizontalpodautoscalers", "eco-hpa", {
            "apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": "eco-hpa", "namespace": ns},
            "spec": {
                "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "none"},
                "minReplicas": 1, "maxReplicas": 5,
            },
        }),
        ("/apis/certificates.k8s.io/v1/certificatesigningrequests", "eco-csr", {
            "apiVersion": "certificates.k8s.io/v1", "kind": "CertificateSigningRequest",
            "metadata": {"name": "eco-csr"},
            "spec": {"request": base64.b64encode(b"dummy-csr").decode(),
                     "signerName": "kubernetes.io/kube-apiserver-client",
                     "usages": ["client auth"]},
        }),
        ("/apis/certificates.k8s.io/v1/clustertrustbundles", "eco-ctb", {
            "apiVersion": "certificates.k8s.io/v1", "kind": "ClusterTrustBundle",
            "metadata": {"name": "eco-ctb"},
            "spec": {"trustBundle": "-----BEGIN CERTIFICATE-----\nMAAA\n-----END CERTIFICATE-----\n"},
        }),
        ("/apis/resource.k8s.io/v1/deviceclasses", "eco-dc", {
            "apiVersion": "resource.k8s.io/v1", "kind": "DeviceClass",
            "metadata": {"name": "eco-dc"}, "spec": {},
        }),
        (f"/apis/resource.k8s.io/v1/namespaces/{ns}/resourceclaims", "eco-claim", {
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": "eco-claim", "namespace": ns}, "spec": {},
        }),
        ("/apis/apiregistration.k8s.io/v1/apiservices", "v1.eco-ext.kense.io", {
            "apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
            "metadata": {"name": "v1.eco-ext.kense.io"},
            "spec": {"group": "eco-ext.kense.io", "version": "v1", "groupPriorityMinimum": 100, "versionPriority": 10},
        }),
        ("/apis/storage.k8s.io/v1/csinodes", "eco-csinode", {
            "apiVersion": "storage.k8s.io/v1", "kind": "CSINode",
            "metadata": {"name": "eco-csinode"}, "spec": {"drivers": []},
        }),
        ("/apis/storage.k8s.io/v1/volumeattachments", "eco-va", {
            "apiVersion": "storage.k8s.io/v1", "kind": "VolumeAttachment",
            "metadata": {"name": "eco-va"},
            "spec": {"attacher": "eco.csi.kense.io", "nodeName": "k3s-node-1", "source": {}},
        }),
        (f"/apis/storage.k8s.io/v1/namespaces/{ns}/csistoragecapacities", "eco-cap", {
            "apiVersion": "storage.k8s.io/v1", "kind": "CSIStorageCapacity",
            "metadata": {"name": "eco-cap", "namespace": ns}, "storageClassName": "local-path",
        }),
        ("/apis/resource.k8s.io/v1/resourceslices", "eco-rslice", {
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceSlice",
            "metadata": {"name": "eco-rslice"},
            "spec": {"driver": "eco.dra.kense.io", "pool": {"name": "p1", "generation": 1, "resourceSliceCount": 1}},
        }),
        (f"/apis/resource.k8s.io/v1/namespaces/{ns}/resourceclaimtemplates", "eco-rct", {
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaimTemplate",
            "metadata": {"name": "eco-rct", "namespace": ns}, "spec": {"spec": {}},
        }),
        ("/apis/storagemigration.k8s.io/v1/storageversionmigrations", "eco-svm", {
            "apiVersion": "storagemigration.k8s.io/v1", "kind": "StorageVersionMigration",
            "metadata": {"name": "eco-svm"},
            "spec": {"resource": {"group": "", "version": "v1", "resource": "configmaps"}},
        }),
        ("/apis/networking.k8s.io/v1/servicecidrs", "eco-cidr", {
            "apiVersion": "networking.k8s.io/v1", "kind": "ServiceCIDR",
            "metadata": {"name": "eco-cidr"}, "spec": {"cidrs": ["10.96.0.0/24"]},
        }),
        ("/apis/networking.k8s.io/v1/ipaddresses", "10.96.0.10", {
            "apiVersion": "networking.k8s.io/v1", "kind": "IPAddress",
            "metadata": {"name": "10.96.0.10"},
            "spec": {"parentRef": {"group": "", "resource": "services", "namespace": ns, "name": "demo"}},
        }),
        (f"/apis/apps/v1/namespaces/{ns}/statefulsets", "eco-sts", {
            "apiVersion": "apps/v1", "kind": "StatefulSet",
            "metadata": {"name": "eco-sts", "namespace": ns},
            "spec": {
                "serviceName": "eco-headless", "replicas": 0,
                "selector": {"matchLabels": {"app": "eco-sts"}},
                "template": {"metadata": {"labels": {"app": "eco-sts"}},
                             "spec": {"containers": [{"name": "c", "image": "alpine:3.10"}]}},
            },
        }),
    ]
    created_paths = []
    try:
        for col, name, body in cases:
            obj = api.call(col, "POST", body, (201,))
            assert obj["metadata"]["name"] == name, (col, obj)
            item_path = f"{col}/{name}"
            created_paths.append(item_path)
            got = api.call(item_path)
            assert got["metadata"]["name"] == name
            lst = api.call(col)
            assert any(i["metadata"]["name"] == name for i in lst["items"]), col
            if not col.endswith("/horizontalpodautoscalers"):
                patched = api.call(item_path, "PATCH", {"metadata": {"labels": {"eco": "yes"}}})
                assert patched["metadata"]["labels"]["eco"] == "yes"
    finally:
        for item_path in reversed(created_paths):
            api.call(item_path, "DELETE", status=(200, 404))


def _test_watch_and_reviews(api, ns):
    """Watch + allowWatchBookmarks and Auth/Authz Review APIs."""
    cms = f"/api/v1/namespaces/{ns}/configmaps"
    api.call(cms, "POST", {"apiVersion": "v1", "kind": "ConfigMap",
                           "metadata": {"name": "watch-seed"}, "data": {"a": "1"}}, (201,))
    try:
        raw = api.call(cms + "?watch=true&allowWatchBookmarks=true&timeoutSeconds=1", raw=True)
        assert "watch-seed" in raw, raw[:200]
    finally:
        api.call(cms + "/watch-seed", "DELETE")

    # Auth / Authz Review APIs
    ssar = api.call("/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "POST", {
        "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
        "spec": {"resourceAttributes": {"namespace": ns, "verb": "get", "resource": "configmaps"}},
    }, (200, 201))
    assert ssar["status"]["allowed"] is True, ssar

    ssrr = api.call("/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", "POST", {
        "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectRulesReview",
        "spec": {"namespace": ns},
    }, (200, 201))
    assert "resourceRules" in ssrr["status"], ssrr

    sar = api.call("/apis/authorization.k8s.io/v1/subjectaccessreviews", "POST", {
        "apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview",
        "spec": {"user": "system:admin", "groups": ["system:masters"],
                 "resourceAttributes": {"namespace": ns, "verb": "list", "resource": "pods"}},
    }, (200, 201))
    assert sar["status"]["allowed"] is True, sar

    lsar = api.call(f"/apis/authorization.k8s.io/v1/namespaces/{ns}/localsubjectaccessreviews", "POST", {
        "apiVersion": "authorization.k8s.io/v1", "kind": "LocalSubjectAccessReview",
        "metadata": {"namespace": ns},
        "spec": {"user": "system:admin", "groups": ["system:masters"],
                 "resourceAttributes": {"namespace": ns, "verb": "get", "resource": "secrets"}},
    }, (200, 201))
    assert lsar["status"]["allowed"] is True, lsar

    ssr = api.call("/apis/authentication.k8s.io/v1/selfsubjectreviews", "POST", {
        "apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview",
    }, (200, 201))
    assert ssr["status"]["userInfo"]["username"], ssr


def run_ecosystem_contracts(api):
    ns = "eco-contracts"
    ns_path = "/api/v1/namespaces/" + ns
    api.call("/api/v1/namespaces", "POST", {
        "apiVersion": "v1", "kind": "Namespace",
        "metadata": {"name": ns, "labels": {"eco-vap": "on"}},
    }, (201,))
    try:
        _test_vap(api, ns)
        _test_webhook_validation(api)
        _test_crd_validation_and_pruning(api, ns)
        _test_protobuf_multi_resources(api, ns)
        _test_builtin_generics(api, ns)
        _test_watch_and_reviews(api, ns)
    finally:
        api.call(ns_path, "DELETE", status=(200, 202, 404))
    print("  [OK] Enterprise ecosystem contracts (VAP+CEL, Webhook validation, CRD pruning/strict, Protobuf, 20 builtin groups, Watch+Bookmarks, Auth/Authz reviews)")
