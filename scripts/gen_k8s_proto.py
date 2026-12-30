#!/usr/bin/env python3
"""Generate pure-K Kubernetes v1.37 Protobuf -> JSON transcoder (src/interfaces/k8s_proto.k)
directly from authoritative k8s.io/api and k8s.io/apimachinery generated.proto + types.go."""

import os
from pathlib import Path
import struct
import re
import sys
from collections import OrderedDict, deque

GOMODCACHE = os.environ.get("GOMODCACHE", os.path.expanduser("~/go/pkg/mod"))
API_ROOT = os.path.join(GOMODCACHE, "k8s.io/api@v0.37.3")
MACH_ROOT = os.path.join(GOMODCACHE, "k8s.io/apimachinery@v0.37.3")
APIEXT_ROOT = os.path.join(GOMODCACHE, "k8s.io/apiextensions-apiserver@v0.37.3")
AGG_ROOT = os.path.join(GOMODCACHE, "k8s.io/kube-aggregator@v0.37.3")
OUT_PATH = Path(__file__).resolve().parents[1] / "src/interfaces/k8s_proto.k"

PROTO_GROUPS = [
    (MACH_ROOT, "pkg/apis/meta/v1"),
    (MACH_ROOT, "pkg/api/resource"),
    (MACH_ROOT, "pkg/util/intstr"),
    (MACH_ROOT, "pkg/runtime"),
    (API_ROOT, "core/v1"),
    (API_ROOT, "apps/v1"),
    (API_ROOT, "batch/v1"),
    (API_ROOT, "rbac/v1"),
    (API_ROOT, "networking/v1"),
    (API_ROOT, "policy/v1"),
    (API_ROOT, "coordination/v1"),
    (API_ROOT, "scheduling/v1"),
    (API_ROOT, "discovery/v1"),
    (API_ROOT, "autoscaling/v1"),
    (API_ROOT, "autoscaling/v2"),
    (API_ROOT, "admissionregistration/v1"),
    (API_ROOT, "authentication/v1"),
    (API_ROOT, "authorization/v1"),
    (API_ROOT, "storage/v1"),
    (API_ROOT, "storagemigration/v1"),
    (API_ROOT, "resource/v1"),
    (API_ROOT, "flowcontrol/v1"),
    (API_ROOT, "events/v1"),
    (API_ROOT, "certificates/v1"),
    (API_ROOT, "certificates/v1beta1"),
    (API_ROOT, "node/v1"),
    (APIEXT_ROOT, "pkg/apis/apiextensions/v1"),
    (AGG_ROOT, "pkg/apis/apiregistration/v1"),
]

# Top-level (apiVersion, kind) -> fully qualified proto message name
ROOT_KINDS = [
    ("v1", "Pod", "k8s.io.api.core.v1.Pod"),
    ("v1", "Service", "k8s.io.api.core.v1.Service"),
    ("v1", "Namespace", "k8s.io.api.core.v1.Namespace"),
    ("v1", "Node", "k8s.io.api.core.v1.Node"),
    ("v1", "ConfigMap", "k8s.io.api.core.v1.ConfigMap"),
    ("v1", "Secret", "k8s.io.api.core.v1.Secret"),
    ("v1", "ServiceAccount", "k8s.io.api.core.v1.ServiceAccount"),
    ("v1", "Endpoints", "k8s.io.api.core.v1.Endpoints"),
    ("v1", "Event", "k8s.io.api.core.v1.Event"),
    ("v1", "ReplicationController", "k8s.io.api.core.v1.ReplicationController"),
    ("v1", "LimitRange", "k8s.io.api.core.v1.LimitRange"),
    ("v1", "ResourceQuota", "k8s.io.api.core.v1.ResourceQuota"),
    ("v1", "PersistentVolume", "k8s.io.api.core.v1.PersistentVolume"),
    ("v1", "PersistentVolumeClaim", "k8s.io.api.core.v1.PersistentVolumeClaim"),
    ("v1", "PodTemplate", "k8s.io.api.core.v1.PodTemplate"),
    ("v1", "Binding", "k8s.io.api.core.v1.Binding"),
    ("apps/v1", "Deployment", "k8s.io.api.apps.v1.Deployment"),
    ("apps/v1", "ReplicaSet", "k8s.io.api.apps.v1.ReplicaSet"),
    ("apps/v1", "DaemonSet", "k8s.io.api.apps.v1.DaemonSet"),
    ("apps/v1", "StatefulSet", "k8s.io.api.apps.v1.StatefulSet"),
    ("apps/v1", "ControllerRevision", "k8s.io.api.apps.v1.ControllerRevision"),
    ("batch/v1", "Job", "k8s.io.api.batch.v1.Job"),
    ("batch/v1", "CronJob", "k8s.io.api.batch.v1.CronJob"),
    ("rbac.authorization.k8s.io/v1", "Role", "k8s.io.api.rbac.v1.Role"),
    ("rbac.authorization.k8s.io/v1", "RoleBinding", "k8s.io.api.rbac.v1.RoleBinding"),
    ("rbac.authorization.k8s.io/v1", "ClusterRole", "k8s.io.api.rbac.v1.ClusterRole"),
    ("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "k8s.io.api.rbac.v1.ClusterRoleBinding"),
    ("networking.k8s.io/v1", "Ingress", "k8s.io.api.networking.v1.Ingress"),
    ("networking.k8s.io/v1", "IngressClass", "k8s.io.api.networking.v1.IngressClass"),
    ("networking.k8s.io/v1", "NetworkPolicy", "k8s.io.api.networking.v1.NetworkPolicy"),
    ("networking.k8s.io/v1", "IPAddress", "k8s.io.api.networking.v1.IPAddress"),
    ("networking.k8s.io/v1", "ServiceCIDR", "k8s.io.api.networking.v1.ServiceCIDR"),
    ("policy/v1", "PodDisruptionBudget", "k8s.io.api.policy.v1.PodDisruptionBudget"),
    ("policy/v1", "Eviction", "k8s.io.api.policy.v1.Eviction"),
    ("coordination.k8s.io/v1", "Lease", "k8s.io.api.coordination.v1.Lease"),
    ("scheduling.k8s.io/v1", "PriorityClass", "k8s.io.api.scheduling.v1.PriorityClass"),
    ("discovery.k8s.io/v1", "EndpointSlice", "k8s.io.api.discovery.v1.EndpointSlice"),
    ("autoscaling/v1", "Scale", "k8s.io.api.autoscaling.v1.Scale"),
    ("autoscaling/v1", "HorizontalPodAutoscaler", "k8s.io.api.autoscaling.v1.HorizontalPodAutoscaler"),
    ("autoscaling/v2", "HorizontalPodAutoscaler", "k8s.io.api.autoscaling.v2.HorizontalPodAutoscaler"),
    ("admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration", "k8s.io.api.admissionregistration.v1.ValidatingWebhookConfiguration"),
    ("admissionregistration.k8s.io/v1", "MutatingWebhookConfiguration", "k8s.io.api.admissionregistration.v1.MutatingWebhookConfiguration"),
    ("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy", "k8s.io.api.admissionregistration.v1.ValidatingAdmissionPolicy"),
    ("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicyBinding", "k8s.io.api.admissionregistration.v1.ValidatingAdmissionPolicyBinding"),
    ("admissionregistration.k8s.io/v1", "MutatingAdmissionPolicy", "k8s.io.api.admissionregistration.v1.MutatingAdmissionPolicy"),
    ("admissionregistration.k8s.io/v1", "MutatingAdmissionPolicyBinding", "k8s.io.api.admissionregistration.v1.MutatingAdmissionPolicyBinding"),
    ("authentication.k8s.io/v1", "TokenRequest", "k8s.io.api.authentication.v1.TokenRequest"),
    ("authentication.k8s.io/v1", "TokenReview", "k8s.io.api.authentication.v1.TokenReview"),
    ("authentication.k8s.io/v1", "SelfSubjectReview", "k8s.io.api.authentication.v1.SelfSubjectReview"),
    ("authorization.k8s.io/v1", "SubjectAccessReview", "k8s.io.api.authorization.v1.SubjectAccessReview"),
    ("authorization.k8s.io/v1", "SelfSubjectAccessReview", "k8s.io.api.authorization.v1.SelfSubjectAccessReview"),
    ("authorization.k8s.io/v1", "SelfSubjectRulesReview", "k8s.io.api.authorization.v1.SelfSubjectRulesReview"),
    ("authorization.k8s.io/v1", "LocalSubjectAccessReview", "k8s.io.api.authorization.v1.LocalSubjectAccessReview"),
    ("storage.k8s.io/v1", "StorageClass", "k8s.io.api.storage.v1.StorageClass"),
    ("storage.k8s.io/v1", "VolumeAttachment", "k8s.io.api.storage.v1.VolumeAttachment"),
    ("storage.k8s.io/v1", "VolumeAttributesClass", "k8s.io.api.storage.v1.VolumeAttributesClass"),
    ("storage.k8s.io/v1", "CSIDriver", "k8s.io.api.storage.v1.CSIDriver"),
    ("storage.k8s.io/v1", "CSINode", "k8s.io.api.storage.v1.CSINode"),
    ("storage.k8s.io/v1", "CSIStorageCapacity", "k8s.io.api.storage.v1.CSIStorageCapacity"),
    ("events.k8s.io/v1", "Event", "k8s.io.api.events.v1.Event"),
    ("certificates.k8s.io/v1", "CertificateSigningRequest", "k8s.io.api.certificates.v1.CertificateSigningRequest"),
    ("certificates.k8s.io/v1", "ClusterTrustBundle", "k8s.io.api.certificates.v1.ClusterTrustBundle"),
    ("certificates.k8s.io/v1", "PodCertificateRequest", "k8s.io.api.certificates.v1.PodCertificateRequest"),
    ("certificates.k8s.io/v1beta1", "ClusterTrustBundle", "k8s.io.api.certificates.v1beta1.ClusterTrustBundle"),
    ("storagemigration.k8s.io/v1", "StorageVersionMigration", "k8s.io.api.storagemigration.v1.StorageVersionMigration"),
    ("resource.k8s.io/v1", "DeviceClass", "k8s.io.api.resource.v1.DeviceClass"),
    ("resource.k8s.io/v1", "ResourceClaim", "k8s.io.api.resource.v1.ResourceClaim"),
    ("resource.k8s.io/v1", "ResourceClaimTemplate", "k8s.io.api.resource.v1.ResourceClaimTemplate"),
    ("resource.k8s.io/v1", "ResourceSlice", "k8s.io.api.resource.v1.ResourceSlice"),
    ("flowcontrol.apiserver.k8s.io/v1", "FlowSchema", "k8s.io.api.flowcontrol.v1.FlowSchema"),
    ("flowcontrol.apiserver.k8s.io/v1", "PriorityLevelConfiguration", "k8s.io.api.flowcontrol.v1.PriorityLevelConfiguration"),
    ("apiextensions.k8s.io/v1", "CustomResourceDefinition", "k8s.io.apiextensions_apiserver.pkg.apis.apiextensions.v1.CustomResourceDefinition"),
    ("apiregistration.k8s.io/v1", "APIService", "k8s.io.kube_aggregator.pkg.apis.apiregistration.v1.APIService"),
    ("node.k8s.io/v1", "RuntimeClass", "k8s.io.api.node.v1.RuntimeClass"),
    ("v1", "DeleteOptions", "k8s.io.apimachinery.pkg.apis.meta.v1.DeleteOptions"),
    ("meta.k8s.io/v1", "DeleteOptions", "k8s.io.apimachinery.pkg.apis.meta.v1.DeleteOptions"),
]

# Legacy cloud/storage volume sources never used in Conformance (keeps code compact)
SKIP_MESSAGES = {
    "k8s.io.api.core.v1.GCEPersistentDiskVolumeSource",
    "k8s.io.api.core.v1.AWSElasticBlockStoreVolumeSource",
    "k8s.io.api.core.v1.GitRepoVolumeSource",
    "k8s.io.api.core.v1.NFSVolumeSource",
    "k8s.io.api.core.v1.ISCSIVolumeSource",
    "k8s.io.api.core.v1.GlusterfsVolumeSource",
    "k8s.io.api.core.v1.RBDVolumeSource",
    "k8s.io.api.core.v1.FlexVolumeSource",
    "k8s.io.api.core.v1.CinderVolumeSource",
    "k8s.io.api.core.v1.CephFSVolumeSource",
    "k8s.io.api.core.v1.FlockerVolumeSource",
    "k8s.io.api.core.v1.FCVolumeSource",
    "k8s.io.api.core.v1.AzureFileVolumeSource",
    "k8s.io.api.core.v1.VsphereVirtualDiskVolumeSource",
    "k8s.io.api.core.v1.QuobyteVolumeSource",
    "k8s.io.api.core.v1.AzureDiskVolumeSource",
    "k8s.io.api.core.v1.PhotonPersistentDiskVolumeSource",
    "k8s.io.api.core.v1.PortworxVolumeSource",
    "k8s.io.api.core.v1.ScaleIOVolumeSource",
    "k8s.io.api.core.v1.StorageOSVolumeSource",
    "k8s.io.api.core.v1.GCEPersistentDiskVolumeSource",
    "k8s.io.api.core.v1.ISCSIPersistentVolumeSource",
    "k8s.io.api.core.v1.GlusterfsPersistentVolumeSource",
    "k8s.io.api.core.v1.RBDPersistentVolumeSource",
    "k8s.io.api.core.v1.FlexPersistentVolumeSource",
    "k8s.io.api.core.v1.CinderPersistentVolumeSource",
    "k8s.io.api.core.v1.CephFSPersistentVolumeSource",
    "k8s.io.api.core.v1.AzureFilePersistentVolumeSource",
    "k8s.io.api.core.v1.ScaleIOPersistentVolumeSource",
    "k8s.io.api.core.v1.StorageOSPersistentVolumeSource",
    "k8s.io.api.core.v1.CSIPersistentVolumeSource",
    "k8s.io.api.core.v1.WindowsSecurityContextOptions",
}

SPECIAL_TYPES = {
    "k8s.io.apimachinery.pkg.api.resource.Quantity": "K_QUANTITY",
    "k8s.io.apimachinery.pkg.util.intstr.IntOrString": "K_INTSTR",
    "k8s.io.apimachinery.pkg.apis.meta.v1.Time": "K_TIME",
    "k8s.io.apimachinery.pkg.apis.meta.v1.MicroTime": "K_TIME",
    "k8s.io.apimachinery.pkg.apis.meta.v1.Duration": "K_DURATION",
    "k8s.io.apimachinery.pkg.runtime.RawExtension": "K_RAW_EXT",
    "k8s.io.apimachinery.pkg.apis.meta.v1.FieldsV1": "K_RAW_EXT",
    "k8s.io.apiextensions_apiserver.pkg.apis.apiextensions.v1.JSON": "K_RAW_EXT",
}

def parse_go_json_tags(group_dir):
    """Extract (StructName, field_num) -> (json_name, is_inline) from Go types.go."""
    mapping = {}
    types_path = os.path.join(group_dir, "types.go")
    if not os.path.exists(types_path):
        return mapping
    with open(types_path) as f:
        lines = f.readlines()
    cur_struct = None
    in_struct = False
    for line in lines:
        m = re.match(r'^type\s+(\w+)\s+struct\s*\{', line)
        if m:
            cur_struct = m.group(1)
            in_struct = True
            continue
        if in_struct and line.startswith("}"):
            in_struct = False
            cur_struct = None
            continue
        if in_struct and cur_struct and "protobuf:" in line and "json:" in line:
            jm = re.search(r'json:"([^"]*)"', line)
            pm = re.search(r'protobuf:"[^"]*?,(\d+),', line)
            if jm and pm:
                jtag = jm.group(1)
                fnum = int(pm.group(1))
                parts = jtag.split(",")
                jname = parts[0]
                is_inline = (jname == "") or ("inline" in parts[1:])
                # Detect Go pointer field (*bool, *int32, *int64, *string) vs value field
                before_tag = line.split("`", 1)[0].strip()
                toks = before_tag.split()
                ftype_go = toks[1] if len(toks) >= 2 else ""
                is_ptr = ftype_go.startswith("*")
                omit_zero = ("omitempty" in parts[1:]) and (not is_ptr)
                mapping[(cur_struct, fnum)] = (jname, is_inline, omit_zero)
    return mapping

def parse_proto_file(proto_path, go_tags):
    with open(proto_path) as f:
        text = f.read()
    pm = re.search(r'^package\s+([\w.]+);', text, re.M)
    pkg = pm.group(1) if pm else ""
    msgs = OrderedDict()
    cur_msg = None
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("//"):
            continue
        mm = re.match(r'^message\s+(\w+)\s*\{', s)
        if mm:
            cur_msg = mm.group(1)
            msgs[f"{pkg}.{cur_msg}"] = []
            continue
        if s == "}":
            cur_msg = None
            continue
        if cur_msg is None:
            continue
        # map<K, V> name = num;
        m_map = re.match(r'^map\s*<\s*([^,>\s]+)\s*,\s*([^>\s]+)\s*>\s+(\w+)\s*=\s*(\d+)\s*;', s)
        if m_map:
            mk, mv, fname, fnum = m_map.group(1), m_map.group(2), m_map.group(3), int(m_map.group(4))
            jname, is_inline, omit_zero = go_tags.get((cur_msg, fnum), (fname, False, True))
            msgs[f"{pkg}.{cur_msg}"].append(("map", mk, mv, fname, jname, is_inline, omit_zero, fnum, pkg))
            continue
        m_fld = re.match(r'^(optional|repeated)\s+([\w.]+)\s+(\w+)\s*=\s*(\d+)\s*;', s)
        if m_fld:
            label, ftype, fname, fnum = m_fld.group(1), m_fld.group(2), m_fld.group(3), int(m_fld.group(4))
            jname, is_inline, omit_zero = go_tags.get((cur_msg, fnum), (fname, False, True))
            msgs[f"{pkg}.{cur_msg}"].append((label, ftype, "", fname, jname, is_inline, omit_zero, fnum, pkg))
    return msgs

def resolve_type(t, pkg, all_msgs):
    t = t.lstrip(".")
    if t in ("string", "bytes", "bool", "int32", "int64", "uint32", "uint64", "sint32", "sint64", "float", "double"):
        return t
    if t in all_msgs or t in SPECIAL_TYPES:
        return t
    cand = f"{pkg}.{t}"
    if cand in all_msgs or cand in SPECIAL_TYPES:
        return cand
    return t

def main():
    all_msgs = OrderedDict()
    for root, rel in PROTO_GROUPS:
        gdir = os.path.join(root, rel)
        ppath = os.path.join(gdir, "generated.proto")
        go_tags = parse_go_json_tags(gdir)
        all_msgs.update(parse_proto_file(ppath, go_tags))

    # BFS reachable messages from ROOT_KINDS
    reachable = OrderedDict()
    q = deque()
    for _, _, mname in ROOT_KINDS:
        assert mname in all_msgs, f"Missing root message {mname}"
        if mname not in reachable:
            reachable[mname] = len(reachable) + 1
            q.append(mname)

    while q:
        m = q.popleft()
        for entry in all_msgs[m]:
            kind_tag, t1, t2, fname, jname, is_inline, omit_zero, fnum, pkg = entry
            if kind_tag == "map":
                vt = resolve_type(t2, pkg, all_msgs)
                if vt in all_msgs and vt not in SPECIAL_TYPES and vt not in SKIP_MESSAGES:
                    if vt not in reachable:
                        reachable[vt] = len(reachable) + 1
                        q.append(vt)
            else:
                ft = resolve_type(t1, pkg, all_msgs)
                if ft in all_msgs and ft not in SPECIAL_TYPES and ft not in SKIP_MESSAGES:
                    if ft not in reachable:
                        reachable[ft] = len(reachable) + 1
                        q.append(ft)

    print(f"Total messages parsed: {len(all_msgs)}, reachable: {len(reachable)}")

    # Build K source
    out = []
    out.append("// Auto-generated from k8s.io/api@v0.37.3 + k8s.io/apimachinery@v0.37.3 generated.proto")
    out.append("// Pure-K Kubernetes application/vnd.kubernetes.protobuf -> JSON transcoder.")
    out.append("namespace k8s_proto;")
    out.append("")
    out.append("import std;")
    out.append("import json;")
    out.append("import base64;")
    out.append("import krun_client.wire;")
    out.append("import src.interfaces.api_write;")
    out.append("import src.interfaces.proto_layout;")
    out.append("")
    out.append("const K_NONE: i32 = 0;")
    out.append("const K_STR: i32 = 1;")
    out.append("const K_BYTES: i32 = 2;")
    out.append("const K_INT: i32 = 3;")
    out.append("const K_UINT: i32 = 4;")
    out.append("const K_SINT: i32 = 5;")
    out.append("const K_BOOL: i32 = 6;")
    out.append("const K_FLOAT: i32 = 7;")
    out.append("const K_MSG: i32 = 8;")
    out.append("const K_INLINE: i32 = 9;")
    out.append("const K_QUANTITY: i32 = 10;")
    out.append("const K_INTSTR: i32 = 11;")
    out.append("const K_TIME: i32 = 12;")
    out.append("const K_DURATION: i32 = 13;")
    out.append("const K_RAW_EXT: i32 = 14;")
    out.append("const K_MAP_SS: i32 = 15;")
    out.append("const K_MAP_SB: i32 = 16;")
    out.append("const K_MAP_SQ: i32 = 17;")
    out.append("const K_MAP_SM: i32 = 18;")
    out.append("const K_MAP_ST: i32 = 19;")
    out.append("")
    out.append("struct FieldDef {")
    out.append("    name: const u8[:] = \"\",")
    out.append("    kind: i32 = 0,")
    out.append("    sub: i32 = 0,")
    out.append("    rep: bool = false,")
    out.append("    omit: bool = false,")
    out.append("}")
    out.append("")

    # Root kind resolver
    out.append("fn root_msg_id(api_ver: const u8[:], kind: const u8[:]) -> i32 {")
    for av, kd, mname in ROOT_KINDS:
        mid = reachable[mname]
        # Accept either exact apiVersion or empty/short version match for v1
        out.append(f'    if kind == "{kd}" && (api_ver == "{av}" || api_ver.len == 0) {{ return {mid}; }}')
    # Fallback by kind only if unique
    seen_kind = {}
    for av, kd, mname in ROOT_KINDS:
        seen_kind.setdefault(kd, []).append(reachable[mname])
    for kd, mids in seen_kind.items():
        if len(set(mids)) == 1:
            out.append(f'    if kind == "{kd}" {{ return {mids[0]}; }}')
    out.append("    return 0;")
    out.append("}")
    out.append("")

    # Flat compact arrays for O(log N) lookup and near-instant C compilation
    m_list = list(reachable.items())
    rows = []
    msg_start = [0] * (len(m_list) + 2)
    msg_end = [0] * (len(m_list) + 2)

    def field_to_k(entry):
        kind_tag, t1, t2, fname, jname, is_inline, omit_zero, fnum, pkg = entry
        if jname == "-":
            return None
        if not jname:
            jname = fname
        if jname.startswith("xKubernetes"):
            jname = re.sub(r"([A-Z])", r"-\1", jname).lower()
        om = "true" if omit_zero else "false"
        if kind_tag == "map":
            vt = resolve_type(t2, pkg, all_msgs)
            if vt == "string":
                return (fnum, jname, "K_MAP_SS", 0, "false", om)
            elif vt == "bytes":
                return (fnum, jname, "K_MAP_SB", 0, "false", om)
            elif vt == "k8s.io.apimachinery.pkg.api.resource.Quantity":
                return (fnum, jname, "K_MAP_SQ", 0, "false", om)
            elif vt in reachable:
                return (fnum, jname, "K_MAP_SM", reachable[vt], "false", om)
            return None
        rep = "true" if kind_tag == "repeated" else "false"
        ft = resolve_type(t1, pkg, all_msgs)
        if ft == "string":
            return (fnum, jname, "K_STR", 0, rep, om)
        elif ft == "bytes":
            return (fnum, jname, "K_BYTES", 0, rep, om)
        elif ft in ("int32", "int64"):
            return (fnum, jname, "K_INT", 0, rep, om)
        elif ft in ("uint32", "uint64"):
            return (fnum, jname, "K_UINT", 0, rep, om)
        elif ft in ("sint32", "sint64"):
            return (fnum, jname, "K_SINT", 0, rep, om)
        elif ft == "bool":
            return (fnum, jname, "K_BOOL", 0, rep, om)
        elif ft in ("float", "double"):
            return (fnum, jname, "K_FLOAT", 0, rep, om)
        elif ft in SPECIAL_TYPES:
            return (fnum, jname, SPECIAL_TYPES[ft], 0, rep, om)
        elif ft in reachable:
            knd = "K_INLINE" if (is_inline and kind_tag != "repeated") else "K_MSG"
            return (fnum, jname, knd, reachable[ft], rep, om)
        return None

    for mname, mid in m_list:
        fdefs = []
        for entry in all_msgs[mname]:
            fk = field_to_k(entry)
            if fk:
                fdefs.append(fk)
        fdefs.sort(key=lambda x: x[0])
        msg_start[mid] = len(rows)
        for row in fdefs:
            rows.append(row)
        msg_end[mid] = len(rows)

    total_fields = len(rows)
    # K copies module-level arrays into every OS thread. A function-local
    # literal lives in read-only storage. Encode offsets explicitly to avoid
    # depending on alignment, native endianness or a pointer representation.
    kinds = {k: int(v) for k, v in re.findall(r"const (K_\w+): i32 = (\d+);", "\n".join(out))}
    names = bytearray()
    offsets = {}
    packed = bytearray()
    for number, name, kind, sub, repeated, omit in rows:
        if name not in offsets:
            offsets[name] = len(names)
            names.extend(name.encode("ascii"))
        flags = (repeated == "true") | ((omit == "true") << 1)
        packed.extend(struct.pack("<BBHHBB", number, kinds[kind], sub, offsets[name], len(name), flags))
    if len(packed) != 1890 * 8:
        raise ValueError("review the frozen protobuf layout bounds")
    def literal(data):
        return "".join(f"\\x{b:02x}" for b in data)
    for key, data in (("start", msg_start), ("end", msg_end)):
        table = literal(struct.pack(f"<{len(data)}H", *data))
        out.append(f'fn message_{key}(mid: i32) -> i32 {{')
        out.append(f'    let bounds: const u8[:] = "{table}";')
        out.append('    let i = (mid as i64) * 2;')
        out.append('    return bounds[i] + 256 * (bounds[i+1] as i32);')
        out.append('}')
    out.append('fn field_row(index: i32) -> proto_layout::FieldRow {')
    out.append(f'    let rows: const u8[:] = "{literal(packed)}";')
    out.append(f'    let names: const u8[:] = "{literal(names)}";')
    out.append('    return proto_layout::decode_row(rows, names, index);')
    out.append('}')
    out.append("")
    out.append("fn lookup_field(mid: i32, fnum: u32) -> FieldDef {")
    out.append('    if mid == 124 && fnum == 2 {')
    out.append('        return FieldDef { name: "disruptedPods", kind: K_MAP_ST, sub: 0, rep: false, omit: true };')
    out.append('    }')
    out.append(f"    if mid <= 0 || mid >= {len(msg_start)} {{ return FieldDef {{ .. }}; }}")
    out.append("    var lo = message_start(mid);")
    out.append("    var hi = message_end(mid) - 1;")
    out.append("    while lo <= hi {")
    out.append("        let m = lo + ((hi - lo) / 2);")
    out.append("        let r = field_row(m);")
    out.append("        if r.fnum == fnum {")
    out.append("            return FieldDef { name: r.name, kind: r.kind, sub: r.sub, rep: r.rep, omit: r.omit };")
    out.append("        }")
    out.append("        if r.fnum < fnum { lo = m + 1; } else { hi = m - 1; }")
    out.append("    }")
    out.append("    return FieldDef { .. };")
    out.append("}")
    out.append("")

    # Pure-K decoder core
    out.append(r'''
fn read_varint_u64(buf: const u8[:], pos: i64, end: i64) -> u64, i64, bool {
    var val: u64 = 0;
    var shift: u32 = 0;
    var p = pos;
    while p < end && shift < 64 {
        let b = buf[p] as u64;
        p += 1;
        val = val | ((b & 0x7f) << shift);
        if (b & 0x80) == 0 { return val, p, true; }
        shift += 7;
    }
    return 0, pos, false;
}

fn format_rfc3339(secs: i64, out: u8[>..]&, micro: bool = false, nanos: i64 = 0) {
    // Civil date from Unix epoch seconds (Howard Hinnant algorithm; handles pre-1970 negative timestamps)
    let days = if secs >= 0 { secs / 86400 } else { (secs - 86399) / 86400 };
    let rem = secs - days * 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y0 = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + (if mp < 10 { 3 } else { -9 });
    let y = y0 + (if m <= 2 { 1 } else { 0 });
    out.push('"');
    if y < 1000 { out.push('0'); }
    if y < 100 { out.push('0'); }
    if y < 10 { out.push('0'); }
    format(out, y); out.push('-');
    if m < 10 { out.push('0'); }
    format(out, m); out.push('-');
    if d < 10 { out.push('0'); }
    format(out, d); out.push('T');
    if hh < 10 { out.push('0'); }
    format(out, hh); out.push(':');
    if mm < 10 { out.push('0'); }
    format(out, mm); out.push(':');
    if ss < 10 { out.push('0'); }
    format(out, ss);
    if micro {
        var us = nanos / 1000;
        if us < 0 || us >= 1000000 { us = 0; }
        out.push('.');
        if us < 100000 { out.push('0'); }
        if us < 10000 { out.push('0'); }
        if us < 1000 { out.push('0'); }
        if us < 100 { out.push('0'); }
        if us < 10 { out.push('0'); }
        format(out, us);
    }
    out.append("Z\"");
}

fn decode_quantity(buf: const u8[:], out: u8[>..]&) -> bool {
    var s: u8[>..] = [];
    if !api_write::pb_part(buf, 1, s) { return false; }
    json::format_string(out, s[..]);
    return true;
}

fn decode_intstr(buf: const u8[:], out: u8[>..]&) -> bool {
    var kind: u64 = 0;
    var ival: i64 = 0;
    var sval: u8[>..] = [];
    var p: i64 = 0;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return false; }
        if tag == 1 && wt == krun_cri::PB_WIRE_VARINT {
            let v, np, vok = read_varint_u64(buf, next, buf.len);
            if !vok { return false; }
            kind = v; p = np;
        } else if tag == 2 && wt == krun_cri::PB_WIRE_VARINT {
            let v, np, vok = read_varint_u64(buf, next, buf.len);
            if !vok { return false; }
            ival = v as i64; p = np;
        } else if tag == 3 && wt == krun_cri::PB_WIRE_BYTES {
            let st, ln, np, bok = krun_cri::pb_read_bytes_range(buf, next, buf.len);
            if !bok { return false; }
            sval.clear(); sval.append(buf[st..st+ln]); p = np;
        } else {
            let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !sok { return false; }
            p = np;
        }
    }
    if kind == 1 {
        json::format_string(out, sval[..]);
    } else {
        format(out, ival);
    }
    return true;
}

fn decode_time(buf: const u8[:], out: u8[>..]&, micro: bool = false) -> bool {
    var secs: i64 = 0;
    var nanos: i64 = 0;
    var p: i64 = 0;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return false; }
        if tag == 1 && wt == krun_cri::PB_WIRE_VARINT {
            let v, np, vok = read_varint_u64(buf, next, buf.len);
            if !vok { return false; }
            secs = v as i64; p = np;
        } else if tag == 2 && wt == krun_cri::PB_WIRE_VARINT {
            let v, np, vok = read_varint_u64(buf, next, buf.len);
            if !vok { return false; }
            nanos = v as i64; p = np;
        } else {
            let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !sok { return false; }
            p = np;
        }
    }
    if secs == 0 && nanos == 0 { out.append("null"); return true; }
    format_rfc3339(secs, out, micro, nanos);
    return true;
}

fn decode_duration(buf: const u8[:], out: u8[>..]&) -> bool {
    var ns: i64 = 0;
    var p: i64 = 0;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return false; }
        if tag == 1 && wt == krun_cri::PB_WIRE_VARINT {
            let v, np, vok = read_varint_u64(buf, next, buf.len);
            if !vok { return false; }
            ns = v as i64; p = np;
        } else {
            let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !sok { return false; }
            p = np;
        }
    }
    out.push('"');
    var abs_ns = ns;
    if abs_ns < 0 {
        out.push('-');
        abs_ns = -abs_ns;
    }
    let secs = abs_ns / 1000000000;
    let rem_ns = abs_ns % 1000000000;
    format(out, secs);
    if rem_ns > 0 {
        out.push('.');
        var digits: u8[9] = ['0'; 9];
        var v = rem_ns;
        var idx: i64 = 8;
        while idx >= 0 {
            digits[idx] = ('0' as i64 + (v % 10)) as! u8;
            v = v / 10;
            idx -= 1;
        }
        var last_nz: i64 = 8;
        while last_nz > 0 && digits[last_nz] == '0' { last_nz -= 1; }
        for k in (last_nz + 1) { out.push(digits[k]); }
    }
    out.append("s\"");
    return true;
}

fn decode_raw_ext(buf: const u8[:], out: u8[>..]&) -> bool {
    var raw: u8[>..] = [];
    if !api_write::pb_part(buf, 1, raw) { return false; }
    if raw.len == 0 { out.append("{}"); return true; }
    // Validate RawExtension bytes are well-formed JSON before splicing into output.
    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let root, perr = json::parse(raw[..], nodes, jbuf);
    if perr.len > 0 || !root { return false; }
    out.append(raw[..]);
    return true;
}

fn format_ieee_f64(bits: u64, out: u8[>..]&) {
    let neg = ((bits >> 63) & 1) != 0;
    let exp_raw = ((bits >> 52) & 0x7ff) as i64;
    let frac = bits & 0x000fffffffffffff;
    if exp_raw == 0x7ff { out.append("0"); return; } // NaN / Inf not valid JSON numbers
    if exp_raw == 0 && frac == 0 { out.append("0"); return; }
    let exp = if exp_raw == 0 { -1022 } else { exp_raw - 1023 };
    var mant: f64 = (frac as f64) / 4503599627370496.0;
    if exp_raw != 0 { mant += 1.0; }
    var val: f64 = mant;
    var e = exp;
    while e > 0 { val *= 2.0; e -= 1; }
    while e < 0 { val *= 0.5; e += 1; }
    if neg { val = -val; }
    format(out, val);
}

fn format_ieee_f32(bits: u32, out: u8[>..]&) {
    let neg = ((bits >> 31) & 1) != 0;
    let exp_raw = ((bits >> 23) & 0xff) as i64;
    let frac = bits & 0x007fffff;
    if exp_raw == 0xff { out.append("0"); return; }
    if exp_raw == 0 && frac == 0 { out.append("0"); return; }
    let exp = if exp_raw == 0 { -126 } else { exp_raw - 127 };
    var mant: f64 = (frac as f64) / 8388608.0;
    if exp_raw != 0 { mant += 1.0; }
    var val: f64 = mant;
    var e = exp;
    while e > 0 { val *= 2.0; e -= 1; }
    while e < 0 { val *= 0.5; e += 1; }
    if neg { val = -val; }
    format(out, val);
}

recursive fn decode_single_val(buf: const u8[:], val_pos: i64, wt: u32, f: const FieldDef&, out: u8[>..]&, depth: i32) -> i64, bool {
    if f.kind == K_STR {
        if wt != krun_cri::PB_WIRE_BYTES { return val_pos, false; }
        let st, ln, np, ok = krun_cri::pb_read_bytes_range(buf, val_pos, buf.len);
        if !ok { return val_pos, false; }
        json::format_string(out, buf[st..st+ln]);
        return np, true;
    }
    if f.kind == K_BYTES {
        if wt != krun_cri::PB_WIRE_BYTES { return val_pos, false; }
        let st, ln, np, ok = krun_cri::pb_read_bytes_range(buf, val_pos, buf.len);
        if !ok { return val_pos, false; }
        var b64: u8[>..] = [];
        base64::encode(b64, buf[st..st+ln]);
        json::format_string(out, b64[..]);
        return np, true;
    }
    if f.kind == K_INT || f.kind == K_UINT || f.kind == K_SINT || f.kind == K_BOOL {
        if wt != krun_cri::PB_WIRE_VARINT { return val_pos, false; }
        let v, np, ok = read_varint_u64(buf, val_pos, buf.len);
        if !ok { return val_pos, false; }
        if f.kind == K_BOOL {
            if v > 1 { return val_pos, false; }
            out.append(if v != 0 { "true" } else { "false" });
        } else if f.kind == K_UINT {
            format(out, v);
        } else if f.kind == K_SINT {
            let zz = ((v >> 1) as i64) ^ -((v & 1) as i64);
            format(out, zz);
        } else {
            format(out, v as i64);
        }
        return np, true;
    }
    if f.kind == K_FLOAT {
        if wt == 1 {
            if val_pos + 8 > buf.len { return val_pos, false; }
            let lo: u64 = (buf[val_pos] as u64) | ((buf[val_pos + 1] as u64) << 8) | ((buf[val_pos + 2] as u64) << 16) | ((buf[val_pos + 3] as u64) << 24);
            let hi: u64 = (buf[val_pos + 4] as u64) | ((buf[val_pos + 5] as u64) << 8) | ((buf[val_pos + 6] as u64) << 16) | ((buf[val_pos + 7] as u64) << 24);
            format_ieee_f64(lo | (hi << 32), out);
            return val_pos + 8, true;
        }
        if wt == 5 {
            if val_pos + 4 > buf.len { return val_pos, false; }
            let bits: u32 = (buf[val_pos] as u32) | ((buf[val_pos + 1] as u32) << 8) | ((buf[val_pos + 2] as u32) << 16) | ((buf[val_pos + 3] as u32) << 24);
            format_ieee_f32(bits, out);
            return val_pos + 4, true;
        }
        return val_pos, false;
    }
    if wt != krun_cri::PB_WIRE_BYTES { return val_pos, false; }
    let st, ln, np, ok = krun_cri::pb_read_bytes_range(buf, val_pos, buf.len);
    if !ok { return val_pos, false; }
    let sub_buf = buf[st..st+ln];
    if f.kind == K_QUANTITY { return np, decode_quantity(sub_buf, out); }
    if f.kind == K_INTSTR { return np, decode_intstr(sub_buf, out); }
    if f.kind == K_TIME {
        let is_micro = f.name == "eventTime" || f.name == "acquireTime" || f.name == "renewTime" || f.name == "lastObservedTime";
        return np, decode_time(sub_buf, out, is_micro);
    }
    if f.kind == K_DURATION { return np, decode_duration(sub_buf, out); }
    if f.kind == K_RAW_EXT { return np, decode_raw_ext(sub_buf, out); }
    if f.kind == K_MSG {
        if f.sub == 491 {
            // JSONSchemaPropsOrArray: unwrap protobuf field 1 (schema) or repeated field 2 (jSONSchemas) into K8s JSON.
            var sp: i64 = 0;
            var has_schema = false;
            var s_st: i64 = 0; var s_ln: i64 = 0;
            var has_arr = false;
            while sp < sub_buf.len {
                let stg, swt, snx, sok = krun_cri::pb_read_tag(sub_buf, sp, sub_buf.len);
                if !sok { return np, false; }
                if stg == 1 && swt == krun_cri::PB_WIRE_BYTES {
                    let a_st, a_ln, a_np, a_ok = krun_cri::pb_read_bytes_range(sub_buf, snx, sub_buf.len);
                    if !a_ok { return np, false; }
                    has_schema = true; s_st = a_st; s_ln = a_ln; sp = a_np;
                } else if stg == 2 && swt == krun_cri::PB_WIRE_BYTES {
                    let _, _, a_np, a_ok = krun_cri::pb_read_bytes_range(sub_buf, snx, sub_buf.len);
                    if !a_ok { return np, false; }
                    has_arr = true; sp = a_np;
                } else {
                    let a_np, a_ok = krun_cri::pb_skip_field(sub_buf, snx, sub_buf.len, swt, 1);
                    if !a_ok { return np, false; }
                    sp = a_np;
                }
            }
            if has_schema {
                out.push('{');
                var inner_first = true;
                if !decode_msg_fields(sub_buf[s_st..s_st+s_ln], 467, out, inner_first, depth + 1) { return np, false; }
                out.push('}');
                return np, true;
            }
            if has_arr {
                out.push('[');
                var af = true;
                var sp2: i64 = 0;
                while sp2 < sub_buf.len {
                    let stg, swt, snx, sok = krun_cri::pb_read_tag(sub_buf, sp2, sub_buf.len);
                    if !sok { return np, false; }
                    if stg == 2 && swt == krun_cri::PB_WIRE_BYTES {
                        let a_st, a_ln, a_np, a_ok = krun_cri::pb_read_bytes_range(sub_buf, snx, sub_buf.len);
                        if !a_ok { return np, false; }
                        if !af { out.push(','); }
                        af = false;
                        out.push('{');
                        var inner_first = true;
                        if !decode_msg_fields(sub_buf[a_st..a_st+a_ln], 467, out, inner_first, depth + 1) { return np, false; }
                        out.push('}');
                        sp2 = a_np;
                    } else {
                        let a_np, a_ok = krun_cri::pb_skip_field(sub_buf, snx, sub_buf.len, swt, 1);
                        if !a_ok { return np, false; }
                        sp2 = a_np;
                    }
                }
                out.push(']');
                return np, true;
            }
            out.append("{}");
            return np, true;
        }
        if f.sub == 492 {
            // JSONSchemaPropsOrBool: unwrap protobuf field 2 (schema) or field 1 (allows bool) into K8s JSON.
            var sp: i64 = 0;
            var has_schema = false;
            var s_st: i64 = 0; var s_ln: i64 = 0;
            var allows_v = false;
            while sp < sub_buf.len {
                let stg, swt, snx, sok = krun_cri::pb_read_tag(sub_buf, sp, sub_buf.len);
                if !sok { return np, false; }
                if stg == 1 && swt == krun_cri::PB_WIRE_VARINT {
                    let av, a_np, a_ok = read_varint_u64(sub_buf, snx, sub_buf.len);
                    if !a_ok { return np, false; }
                    allows_v = av != 0; sp = a_np;
                } else if stg == 2 && swt == krun_cri::PB_WIRE_BYTES {
                    let a_st, a_ln, a_np, a_ok = krun_cri::pb_read_bytes_range(sub_buf, snx, sub_buf.len);
                    if !a_ok { return np, false; }
                    has_schema = true; s_st = a_st; s_ln = a_ln; sp = a_np;
                } else {
                    let a_np, a_ok = krun_cri::pb_skip_field(sub_buf, snx, sub_buf.len, swt, 1);
                    if !a_ok { return np, false; }
                    sp = a_np;
                }
            }
            if has_schema {
                out.push('{');
                var inner_first = true;
                if !decode_msg_fields(sub_buf[s_st..s_st+s_ln], 467, out, inner_first, depth + 1) { return np, false; }
                out.push('}');
                return np, true;
            }
            out.append(if allows_v { "true" } else { "false" });
            return np, true;
        }
        out.push('{');
        var inner_first = true;
        if !decode_msg_fields(sub_buf, f.sub, out, inner_first, depth + 1) { return np, false; }
        out.push('}');
        return np, true;
    }
    return np, false;
}

fn pb_part_span(buf: const u8[:], wanted: u32) -> i64, i64, bool {
    var p: i64 = 0;
    var found = false;
    var r_st: i64 = 0;
    var r_ln: i64 = 0;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return 0, 0, false; }
        if tag == wanted {
            if found || wt != krun_cri::PB_WIRE_BYTES { return 0, 0, false; }
            let st, ln, end, good = krun_cri::pb_read_bytes_range(buf, next, buf.len);
            if !good { return 0, 0, false; }
            r_st = st; r_ln = ln; found = true; p = end;
        } else {
            let end, good = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !good { return 0, 0, false; }
            p = end;
        }
    }
    return r_st, r_ln, true;
}

recursive fn decode_map_entry(entry: const u8[:], f: const FieldDef&, out: u8[>..]&, first: bool&, depth: i32) -> bool {
    let kst, kln, kok = pb_part_span(entry, 1);
    let vst, vln, vok = pb_part_span(entry, 2);
    if !kok || !vok { return false; }
    if !first { out.push(','); }
    first = false;
    json::format_string(out, entry[kst..kst+kln]);
    out.push(':');
    let vslice = entry[vst..vst+vln];
    if f.kind == K_MAP_SS {
        json::format_string(out, vslice);
        return true;
    }
    if f.kind == K_MAP_SB {
        {
            var b64: u8[>..] = [];
            base64::encode(b64, vslice);
            json::format_string(out, b64[..]);
        }
        return true;
    }
    if f.kind == K_MAP_SQ {
        return decode_quantity(vslice, out);
    }
    if f.kind == K_MAP_SM {
        out.push('{');
        var inner_first = true;
        if !decode_msg_fields(vslice, f.sub, out, inner_first, depth + 1) { return false; }
        out.push('}');
        return true;
    }
    if f.kind == K_MAP_ST {
        return decode_time(vslice, out, false);
    }
    return false;
}

fn is_map_kind(k: i32) -> bool {
    return k == K_MAP_SS || k == K_MAP_SB || k == K_MAP_SQ || k == K_MAP_SM || k == K_MAP_ST;
}

fn pod_spec_field(name: const u8[:]) -> bool {
    let spec = lookup_field(root_msg_id("v1", "Pod"), 2);
    if spec.kind != K_MSG || spec.sub <= 0 { return false; }
    var i = message_start(spec.sub);
    while i < message_end(spec.sub) {
        if field_row(i).name == name { return true; }
        i += 1;
    }
    return false;
}

fn tag_seen(seen: const u32[:], cnt: i64, t: u32) -> bool {
    for i in cnt { if seen[i] == t { return true; } }
    return false;
}

// Protobuf wire spec: repeated occurrences of a singular field use the final
// value. Repeated and map fields are handled by decode_msg_fields separately.
fn has_later_tag(buf: const u8[:], start_p: i64, target_tag: u32) -> bool {
    var q = start_p;
    while q < buf.len {
        let qt, qwt, qn, qok = krun_cri::pb_read_tag(buf, q, buf.len);
        if !qok { return false; }
        if qt == target_tag { return true; }
        let np, sok = krun_cri::pb_skip_field(buf, qn, buf.len, qwt, 1);
        if !sok { return false; }
        q = np;
    }
    return false;
}

recursive fn decode_msg_fields(buf: const u8[:], mid: i32, out: u8[>..]&, first: bool&, depth: i32) -> bool
    requires non_negative_depth: depth >= 0
{
    return decode_fields_status(buf, mid, out, first, depth) == 1;
}

// The integer flag is provable across recursive calls in debug builds.
// Reject excess depth before consuming input or modifying the output.
recursive fn decode_fields_status(buf: const u8[:], mid: i32, out: u8[>..]&, first: bool&, depth: i32) -> i32
    requires non_negative_depth: depth >= 0
    ensures successful_depth_bound: result == 0 || depth <= 24
{
    if depth > 24 { return 0; }
    var seen_fields: u32[256] = [0; 256];
    var seen_cnt: i64 = 0;
    var p: i64 = 0;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return 0; }
        let f = lookup_field(mid, tag);
        if f.kind == K_NONE {
            let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !sok { return 0; }
            p = np;
            continue;
        }
        // Singular protobuf fields use last-wins semantics for scalar values.
        // The later-tag check below skips earlier occurrences, so a duplicate
        // field is accepted while malformed wire data still fails closed.
        if f.kind == K_INLINE {
            if wt != krun_cri::PB_WIRE_BYTES { return 0; }
            let st, ln, np, bok = krun_cri::pb_read_bytes_range(buf, next, buf.len);
            if !bok { return 0; }
            if !decode_msg_fields(buf[st..st+ln], f.sub, out, first, depth + 1) { return 0; }
            p = np;
            continue;
        }
        if f.rep || is_map_kind(f.kind) {
            if tag_seen(seen_fields[..], seen_cnt, tag) {
                let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
                if !sok { return 0; }
                p = np;
                continue;
            }
            if seen_cnt >= 256 { return 0; }
            seen_fields[seen_cnt] = tag; seen_cnt += 1;
            if !first { out.push(','); }
            first = false;
            json::format_string(out, f.name);
            out.push(':');
            if is_map_kind(f.kind) {
                out.push('{');
                var mfirst = true;
                var q = p;
                while q < buf.len {
                    let qt, qwt, qn, qok = krun_cri::pb_read_tag(buf, q, buf.len);
                    if !qok { return 0; }
                    if qt == tag {
                        if qwt != krun_cri::PB_WIRE_BYTES { return 0; }
                        let st, ln, np, bok = krun_cri::pb_read_bytes_range(buf, qn, buf.len);
                        if !bok { return 0; }
                        if !decode_map_entry(buf[st..st+ln], f, out, mfirst, depth) { return 0; }
                        q = np;
                    } else {
                        let np, sok = krun_cri::pb_skip_field(buf, qn, buf.len, qwt, 1);
                        if !sok { return 0; }
                        q = np;
                    }
                }
                out.push('}');
            } else {
                out.push('[');
                var afirst = true;
                var q = p;
                while q < buf.len {
                    let qt, qwt, qn, qok = krun_cri::pb_read_tag(buf, q, buf.len);
                    if !qok { return 0; }
                    if qt == tag {
                        // Support packed repeated varints as well as unpacked
                        if (f.kind == K_INT || f.kind == K_UINT || f.kind == K_SINT || f.kind == K_BOOL) && qwt == krun_cri::PB_WIRE_BYTES {
                            let st, ln, np, bok = krun_cri::pb_read_bytes_range(buf, qn, buf.len);
                            if !bok { return 0; }
                            var pp = st;
                            let pend = st + ln;
                            while pp < pend {
                                if !afirst { out.push(','); }
                                afirst = false;
                                let npp, dok = decode_single_val(buf, pp, krun_cri::PB_WIRE_VARINT, f, out, depth);
                                if !dok { return 0; }
                                pp = npp;
                            }
                            q = np;
                        } else {
                            if !afirst { out.push(','); }
                            afirst = false;
                            let np, dok = decode_single_val(buf, qn, qwt, f, out, depth);
                            if !dok { return 0; }
                            q = np;
                        }
                    } else {
                        let np, sok = krun_cri::pb_skip_field(buf, qn, buf.len, qwt, 1);
                        if !sok { return 0; }
                        q = np;
                    }
                }
                out.push(']');
            }
            let np, sok = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !sok { return 0; }
            p = np;
            continue;
        }
        // Single scalar or nested message field: apply Protobuf last-wins semantics for repeated tags.
        {
            let np_skip, sok_l = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !sok_l { return 0; }
            if has_later_tag(buf, np_skip, tag) {
                p = np_skip;
                continue;
            }
        }
        // Skip Go omitempty zero-values (matching encoding/json)
        if f.omit {
            if f.kind == K_STR && wt == krun_cri::PB_WIRE_BYTES {
                let _, ln, np, bok = krun_cri::pb_read_bytes_range(buf, next, buf.len);
                if !bok { return 0; }
                if ln == 0 { p = np; continue; }
            } else if (f.kind == K_INT || f.kind == K_UINT || f.kind == K_SINT || f.kind == K_BOOL) && wt == krun_cri::PB_WIRE_VARINT {
                let v, np, vok = read_varint_u64(buf, next, buf.len);
                if !vok { return 0; }
                if v == 0 { p = np; continue; }
            } else if f.kind == K_TIME && wt == krun_cri::PB_WIRE_BYTES {
                let st, ln, np, bok = krun_cri::pb_read_bytes_range(buf, next, buf.len);
                if !bok { return 0; }
                if ln == 0 { p = np; continue; }
                var tsecs: u64 = 0;
                var tp = st;
                let tend = st + ln;
                while tp < tend {
                    let tt, twt, tn, tok = krun_cri::pb_read_tag(buf, tp, tend);
                    if !tok { return 0; }
                    if tt == 1 && twt == krun_cri::PB_WIRE_VARINT {
                        let tv, tnp, tvok = read_varint_u64(buf, tn, tend);
                        if !tvok { return 0; }
                        tsecs = tv; tp = tnp;
                    } else {
                        let tnp, tsok = krun_cri::pb_skip_field(buf, tn, tend, twt, 1);
                        if !tsok { return 0; }
                        tp = tnp;
                    }
                }
                if tsecs == 0 { p = np; continue; }
            }
        }
        if !first { out.push(','); }
        first = false;
        json::format_string(out, f.name);
        out.push(':');
        let np, dok = decode_single_val(buf, next, wt, f, out, depth);
        if !dok { return 0; }
        p = np;
    }
    return 1;
}

fn is_k8s_protobuf(body: const u8[:]) -> bool {
    return body.len >= 4 && body[0] == 'k' && body[1] == '8' && body[2] == 's' && body[3] == 0;
}

// Kubernetes write protobufs reject duplicate singular envelope containers.
// Unknown fields remain forward-compatible and are skipped by decode_msg_fields.
fn pb_validate_unique(buf: const u8[:], wanted: u32) -> bool {
    var p: i64 = 0;
    var found = false;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return false; }
        if tag == wanted {
            if found { return false; }
            found = true;
        }
        let end, good = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
        if !good { return false; }
        p = end;
    }
    return true;
}

// Decode a "k8s\0" runtime.Unknown envelope into canonical Kubernetes JSON.
// Returns (true, apiVersion, kind) on success, false if unknown/malformed.
fn transcode_envelope(raw: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if !is_k8s_protobuf(raw) { return false; }
    var header: u8[>..] = [];
    var payload: u8[>..] = [];
    if !api_write::pb_part(raw[4..], 1, header) || !api_write::pb_part(raw[4..], 2, payload) {
        return false;
    }
    var api_ver: u8[>..] = [];
    var kind: u8[>..] = [];
    if !api_write::pb_part(header[..], 1, api_ver) || !api_write::pb_part(header[..], 2, kind) {
        return false;
    }
    if kind.len == 0 { return false; }
    let mid = root_msg_id(api_ver[..], kind[..]);
    if mid == 0 { return false; }
    // Field 1 is ObjectMeta for resources, but a varint grace period for
    // DeleteOptions. Keep uniqueness checks and let the typed decoder
    // validate that scalar's wire type and value.
    if !pb_validate_unique(payload[..], 1) || !pb_validate_unique(header[..], 1) { return false; }
    if kind[..] != "DeleteOptions" {
        var metadata: u8[>..] = [];
        if !api_write::pb_part(payload[..], 1, metadata) { return false; }
    }
    out.push('{');
    var first = true;
    if api_ver.len > 0 {
        out.append("\"apiVersion\":");
        json::format_string(out, api_ver[..]);
        first = false;
    }
    if !first { out.push(','); }
    out.append("\"kind\":");
    json::format_string(out, kind[..]);
    first = false;
    if !decode_msg_fields(payload[..], mid, out, first, 0) {
        out.clear();
        return false;
    }
    out.push('}');
    return true;
}
''')

    with open(OUT_PATH, "w") as f:
        f.write("\n".join(out) + "\n")
    print(f"Wrote {OUT_PATH}: {len(out)} lines, {len(reachable)} messages, {total_fields} fields")

if __name__ == "__main__":
    main()
