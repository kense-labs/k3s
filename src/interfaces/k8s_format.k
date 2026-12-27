// Interfaces Layer: Authentic Kubernetes v1 & apps/v1 JSON Serializers (kubectl v1.37.0 compatible)

namespace k8s_format;

import std;
import time;
import json;
import src.infrastructure.pod_wire;
import base64;
import kboot_ddd;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;
import src.domain.config_ctx;
import src.domain.enterprise_ctx;
import src.application.apiserver_service;
import src.application.endpoint_view;
import src.application.enterprise_service;

fn timestamp(ms: i64) -> u8[..20] {
    var out: u8[>..] = [];
    if ms <= 0 || !time::format_rfc3339(ms / 1000, out) { return ""; }
    return kboot_ddd::clip(out[..],20);
}

fn format_k8s_status(code: i32, reason: const u8[:], message: const u8[:], out: u8[>..]&) {
    out.append("{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{},\"status\":\"Failure\",\"message\":");
    json::format_string(out, message);
    out.append(",\"reason\":");
    json::format_string(out, reason);
    format(out, ",\"code\":", code, "}");
}

fn format_domain_status(err: kboot_ddd::DomainError, out: u8[>..]&) -> i32 {
    let code = kboot_ddd::error_http_status(err);
    let reason: const u8[:] = if code == 404 { "NotFound" }
        else if code == 409 {
            if ends_with(err.code[..], "_exists") || err.code[..] == "secret" || err.code[..] == "networkpolicy" {
                "AlreadyExists"
            } else { "Conflict" }
        }
        else if code == 401 { "Unauthorized" }
        else if code == 403 { "Forbidden" }
        else if code == 422 { "Invalid" }
        else if code == 400 { "BadRequest" }
        else { "InternalError" };
    format_k8s_status(code, reason, err.message[..], out);
    return code;
}

fn format_api_discovery(port: i32, out: u8[>..]&) {
    format(out, "{\"kind\":\"APIVersions\",\"versions\":[\"v1\"],\"serverAddressByClientCIDRs\":[{\"clientCIDR\":\"0.0.0.0/0\",\"serverAddress\":\"127.0.0.1:", port, "\"}]}");
}

fn format_core_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"groupVersion\":\"v1\",\"resources\":[");
    out.append("{\"name\":\"namespaces\",\"singularName\":\"namespace\",\"shortNames\":[\"ns\"],\"namespaced\":false,\"kind\":\"Namespace\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"nodes\",\"singularName\":\"node\",\"shortNames\":[\"no\"],\"namespaced\":false,\"kind\":\"Node\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\"]},");
    out.append("{\"name\":\"pods\",\"singularName\":\"pod\",\"shortNames\":[\"po\"],\"namespaced\":true,\"kind\":\"Pod\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"pods/log\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"Pod\",\"verbs\":[\"get\"]},");
    out.append("{\"name\":\"pods/exec\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"PodExecOptions\",\"verbs\":[\"create\",\"get\"]},");
    out.append("{\"name\":\"pods/eviction\",\"singularName\":\"\",\"namespaced\":true,\"group\":\"policy\",\"version\":\"v1\",\"kind\":\"Eviction\",\"verbs\":[\"create\"]},");
    out.append("{\"name\":\"pods/status\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"Pod\",\"verbs\":[\"get\",\"update\"]},");
    out.append("{\"name\":\"configmaps\",\"singularName\":\"configmap\",\"shortNames\":[\"cm\"],\"namespaced\":true,\"kind\":\"ConfigMap\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\"]},");
    out.append("{\"name\":\"secrets\",\"singularName\":\"secret\",\"namespaced\":true,\"kind\":\"Secret\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\"]},");
    out.append("{\"name\":\"services\",\"singularName\":\"service\",\"shortNames\":[\"svc\"],\"namespaced\":true,\"kind\":\"Service\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\"]},");
    out.append("{\"name\":\"endpoints\",\"singularName\":\"endpoints\",\"shortNames\":[\"ep\"],\"namespaced\":true,\"kind\":\"Endpoints\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"serviceaccounts\",\"singularName\":\"serviceaccount\",\"shortNames\":[\"sa\"],\"namespaced\":true,\"kind\":\"ServiceAccount\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"serviceaccounts/token\",\"singularName\":\"\",\"namespaced\":true,\"group\":\"authentication.k8s.io\",\"version\":\"v1\",\"kind\":\"TokenRequest\",\"verbs\":[\"create\"]},");
    out.append("{\"name\":\"persistentvolumeclaims\",\"singularName\":\"persistentvolumeclaim\",\"shortNames\":[\"pvc\"],\"namespaced\":true,\"kind\":\"PersistentVolumeClaim\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"persistentvolumes\",\"singularName\":\"persistentvolume\",\"shortNames\":[\"pv\"],\"namespaced\":false,\"kind\":\"PersistentVolume\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"podtemplates\",\"singularName\":\"podtemplate\",\"namespaced\":true,\"kind\":\"PodTemplate\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"replicationcontrollers\",\"singularName\":\"replicationcontroller\",\"shortNames\":[\"rc\"],\"namespaced\":true,\"kind\":\"ReplicationController\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"resourcequotas\",\"singularName\":\"resourcequota\",\"shortNames\":[\"quota\"],\"namespaced\":true,\"kind\":\"ResourceQuota\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"limitranges\",\"singularName\":\"limitrange\",\"shortNames\":[\"limits\"],\"namespaced\":true,\"kind\":\"LimitRange\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"events\",\"singularName\":\"event\",\"shortNames\":[\"ev\"],\"namespaced\":true,\"kind\":\"Event\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]}");
    out.append("]}");
}

fn format_apis_groups_with_crds(crds: const enterprise_ctx::CrdAggregate[:], out: u8[>..]&) {
    out.append("{\"kind\":\"APIGroupList\",\"apiVersion\":\"v1\",\"groups\":[");
    out.append("{\"name\":\"apps\",\"versions\":[{\"groupVersion\":\"apps/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"apps/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"batch\",\"versions\":[{\"groupVersion\":\"batch/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"batch/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"networking.k8s.io\",\"versions\":[{\"groupVersion\":\"networking.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"networking.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"storage.k8s.io\",\"versions\":[{\"groupVersion\":\"storage.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"storage.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"storagemigration.k8s.io\",\"versions\":[{\"groupVersion\":\"storagemigration.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"storagemigration.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"resource.k8s.io\",\"versions\":[{\"groupVersion\":\"resource.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"resource.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"flowcontrol.apiserver.k8s.io\",\"versions\":[{\"groupVersion\":\"flowcontrol.apiserver.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"flowcontrol.apiserver.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"authorization.k8s.io\",\"versions\":[{\"groupVersion\":\"authorization.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"authorization.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"authentication.k8s.io\",\"versions\":[{\"groupVersion\":\"authentication.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"authentication.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"certificates.k8s.io\",\"versions\":[{\"groupVersion\":\"certificates.k8s.io/v1\",\"version\":\"v1\"},{\"groupVersion\":\"certificates.k8s.io/v1beta1\",\"version\":\"v1beta1\"}],\"preferredVersion\":{\"groupVersion\":\"certificates.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"events.k8s.io\",\"versions\":[{\"groupVersion\":\"events.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"events.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"rbac.authorization.k8s.io\",\"versions\":[{\"groupVersion\":\"rbac.authorization.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"rbac.authorization.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"metrics.k8s.io\",\"versions\":[{\"groupVersion\":\"metrics.k8s.io/v1beta1\",\"version\":\"v1beta1\"}],\"preferredVersion\":{\"groupVersion\":\"metrics.k8s.io/v1beta1\",\"version\":\"v1beta1\"}},");
    out.append("{\"name\":\"autoscaling\",\"versions\":[{\"groupVersion\":\"autoscaling/v2\",\"version\":\"v2\"},{\"groupVersion\":\"autoscaling/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"autoscaling/v2\",\"version\":\"v2\"}},");
    out.append("{\"name\":\"policy\",\"versions\":[{\"groupVersion\":\"policy/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"policy/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"discovery.k8s.io\",\"versions\":[{\"groupVersion\":\"discovery.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"discovery.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"coordination.k8s.io\",\"versions\":[{\"groupVersion\":\"coordination.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"coordination.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"scheduling.k8s.io\",\"versions\":[{\"groupVersion\":\"scheduling.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"scheduling.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"apiregistration.k8s.io\",\"versions\":[{\"groupVersion\":\"apiregistration.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"apiregistration.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"node.k8s.io\",\"versions\":[{\"groupVersion\":\"node.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"node.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"admissionregistration.k8s.io\",\"versions\":[{\"groupVersion\":\"admissionregistration.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"admissionregistration.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"apiextensions.k8s.io\",\"versions\":[{\"groupVersion\":\"apiextensions.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"apiextensions.k8s.io/v1\",\"version\":\"v1\"}}");
    for i in crds.len {
        let g = crds[i].group_name[..];
        if g.len == 0 || g == "apps" || g == "batch" || g == "networking.k8s.io" ||
           g == "storage.k8s.io" || g == "authorization.k8s.io" ||
           g == "rbac.authorization.k8s.io" || g == "metrics.k8s.io" ||
           g == "autoscaling" || g == "policy" || g == "discovery.k8s.io" ||
           g == "coordination.k8s.io" || g == "scheduling.k8s.io" ||
           g == "apiregistration.k8s.io" || g == "node.k8s.io" ||
           g == "apiextensions.k8s.io" { continue; }
        var seen = false;
        for j in i {
            if crds[j].group_name[..] == g { seen = true; break; }
        }
        if seen { continue; }
        let v = crds[i].api_version[..];
        out.append(",{\"name\":"); json::format_string(out, g);
        out.append(",\"versions\":[");
        var first_v = true;
        for k in crds.len {
            if crds[k].group_name[..] != g { continue; }
            let vk = crds[k].api_version[..];
            var v_seen = false;
            for m in k {
                if crds[m].group_name[..] == g && crds[m].api_version[..] == vk { v_seen = true; break; }
            }
            if v_seen { continue; }
            if !first_v { out.push(','); }
            first_v = false;
            out.append("{\"groupVersion\":"); json::format_string(out, str(g, "/", vk)[..]);
            out.append(",\"version\":"); json::format_string(out, vk);
            out.push('}');
        }
        out.append("],\"preferredVersion\":{\"groupVersion\":"); json::format_string(out, str(g, "/", v)[..]);
        out.append(",\"version\":"); json::format_string(out, v);
        out.append("}}");
    }
    out.append("]}");
}

fn format_single_api_group(group: const u8[:], crds: const enterprise_ctx::CrdAggregate[:], out: u8[>..]&) -> bool {
    out.clear();
    let v1_groups = [
        "apps", "batch", "networking.k8s.io", "storage.k8s.io", "storagemigration.k8s.io", "resource.k8s.io", "flowcontrol.apiserver.k8s.io", "authorization.k8s.io",
        "authentication.k8s.io", "rbac.authorization.k8s.io", "policy", "discovery.k8s.io",
        "coordination.k8s.io", "scheduling.k8s.io", "apiregistration.k8s.io", "node.k8s.io",
        "admissionregistration.k8s.io", "apiextensions.k8s.io", "events.k8s.io",
    ];
    for g in v1_groups {
        if group == g {
            out.append("{\"kind\":\"APIGroup\",\"apiVersion\":\"v1\",\"name\":");
            json::format_string(out, g);
            out.append(",\"versions\":[{\"groupVersion\":");
            json::format_string(out, str(g, "/v1")[..]);
            out.append(",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":");
            json::format_string(out, str(g, "/v1")[..]);
            out.append(",\"version\":\"v1\"}}");
            return true;
        }
    }
    if group == "certificates.k8s.io" {
        out.append("{\"kind\":\"APIGroup\",\"apiVersion\":\"v1\",\"name\":\"certificates.k8s.io\",\"versions\":[{\"groupVersion\":\"certificates.k8s.io/v1\",\"version\":\"v1\"},{\"groupVersion\":\"certificates.k8s.io/v1beta1\",\"version\":\"v1beta1\"}],\"preferredVersion\":{\"groupVersion\":\"certificates.k8s.io/v1\",\"version\":\"v1\"}}");
        return true;
    }
    if group == "autoscaling" {
        out.append("{\"kind\":\"APIGroup\",\"apiVersion\":\"v1\",\"name\":\"autoscaling\",\"versions\":[{\"groupVersion\":\"autoscaling/v2\",\"version\":\"v2\"},{\"groupVersion\":\"autoscaling/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"autoscaling/v2\",\"version\":\"v2\"}}");
        return true;
    }
    if group == "metrics.k8s.io" {
        out.append("{\"kind\":\"APIGroup\",\"apiVersion\":\"v1\",\"name\":\"metrics.k8s.io\",\"versions\":[{\"groupVersion\":\"metrics.k8s.io/v1beta1\",\"version\":\"v1beta1\"}],\"preferredVersion\":{\"groupVersion\":\"metrics.k8s.io/v1beta1\",\"version\":\"v1beta1\"}}");
        return true;
    }
    var found_v: u8[..31] = "";
    for i in crds.len {
        if crds[i].group_name[..] == group { found_v = crds[i].api_version; break; }
    }
    if found_v.len == 0 { return false; }
    out.append("{\"kind\":\"APIGroup\",\"apiVersion\":\"v1\",\"name\":");
    json::format_string(out, group);
    out.append(",\"versions\":[{\"groupVersion\":");
    json::format_string(out, str(group, "/", found_v[..])[..]);
    out.append(",\"version\":");
    json::format_string(out, found_v[..]);
    out.append("}],\"preferredVersion\":{\"groupVersion\":");
    json::format_string(out, str(group, "/", found_v[..])[..]);
    out.append(",\"version\":");
    json::format_string(out, found_v[..]);
    out.append("}}");
    return true;
}

fn format_apis_groups(out: u8[>..]&) {
    var empty: enterprise_ctx::CrdAggregate[>..] = [];
    format_apis_groups_with_crds(empty[..], out);
}

fn format_apps_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"apps/v1\",\"resources\":[");
    out.append("{\"name\":\"deployments\",\"singularName\":\"deployment\",\"shortNames\":[\"deploy\"],\"namespaced\":true,\"kind\":\"Deployment\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"deployments/scale\",\"singularName\":\"\",\"namespaced\":true,\"group\":\"autoscaling\",\"version\":\"v1\",\"kind\":\"Scale\",\"verbs\":[\"get\",\"update\",\"patch\"]},");
    out.append("{\"name\":\"replicasets\",\"singularName\":\"replicaset\",\"shortNames\":[\"rs\"],\"namespaced\":true,\"kind\":\"ReplicaSet\",\"verbs\":[\"get\",\"list\"]},");
    out.append("{\"name\":\"daemonsets\",\"singularName\":\"daemonset\",\"shortNames\":[\"ds\"],\"namespaced\":true,\"kind\":\"DaemonSet\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"deletecollection\",\"watch\"]},");
    out.append("{\"name\":\"daemonsets/status\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"DaemonSet\",\"verbs\":[\"get\",\"update\",\"patch\"]},");
    out.append("{\"name\":\"controllerrevisions\",\"singularName\":\"controllerrevision\",\"namespaced\":true,\"kind\":\"ControllerRevision\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"deletecollection\",\"watch\"]},");
    out.append("{\"name\":\"statefulsets\",\"singularName\":\"statefulset\",\"shortNames\":[\"sts\"],\"namespaced\":true,\"kind\":\"StatefulSet\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"deletecollection\",\"watch\"]},");
    out.append("{\"name\":\"statefulsets/status\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"StatefulSet\",\"verbs\":[\"get\",\"update\",\"patch\"]},");
    out.append("{\"name\":\"statefulsets/scale\",\"singularName\":\"\",\"namespaced\":true,\"group\":\"autoscaling\",\"version\":\"v1\",\"kind\":\"Scale\",\"verbs\":[\"get\",\"update\",\"patch\"]}");
    out.append("]}");
}

fn format_batch_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"batch/v1\",\"resources\":[");
    out.append("{\"name\":\"jobs\",\"singularName\":\"job\",\"namespaced\":true,\"kind\":\"Job\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"cronjobs\",\"singularName\":\"cronjob\",\"shortNames\":[\"cj\"],\"namespaced\":true,\"kind\":\"CronJob\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]}");
    out.append("]}");
}

fn format_networking_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"networking.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"ingresses\",\"singularName\":\"ingress\",\"shortNames\":[\"ing\"],\"namespaced\":true,\"kind\":\"Ingress\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"ingressclasses\",\"singularName\":\"ingressclass\",\"namespaced\":false,\"kind\":\"IngressClass\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"networkpolicies\",\"singularName\":\"networkpolicy\",\"shortNames\":[\"netpol\"],\"namespaced\":true,\"kind\":\"NetworkPolicy\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"ipaddresses\",\"singularName\":\"ipaddress\",\"namespaced\":false,\"kind\":\"IPAddress\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"servicecidrs\",\"singularName\":\"servicecidr\",\"namespaced\":false,\"kind\":\"ServiceCIDR\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]}");
    out.append("]}");
}

fn format_storage_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"storage.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"storageclasses\",\"singularName\":\"storageclass\",\"shortNames\":[\"sc\"],\"namespaced\":false,\"kind\":\"StorageClass\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"volumeattachments\",\"singularName\":\"volumeattachment\",\"namespaced\":false,\"kind\":\"VolumeAttachment\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"volumeattachments/status\",\"singularName\":\"\",\"namespaced\":false,\"kind\":\"VolumeAttachment\",\"verbs\":[\"get\",\"update\",\"patch\"]},");
    out.append("{\"name\":\"volumeattributesclasses\",\"singularName\":\"volumeattributesclass\",\"namespaced\":false,\"kind\":\"VolumeAttributesClass\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"csidrivers\",\"singularName\":\"csidriver\",\"namespaced\":false,\"kind\":\"CSIDriver\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"csinodes\",\"singularName\":\"csinode\",\"namespaced\":false,\"kind\":\"CSINode\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"csistoragecapacities\",\"singularName\":\"csistoragecapacity\",\"namespaced\":true,\"kind\":\"CSIStorageCapacity\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]}");
    out.append("]}");
}

fn format_certificates_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"certificates.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"certificatesigningrequests\",\"singularName\":\"certificatesigningrequest\",\"shortNames\":[\"csr\"],\"namespaced\":false,\"kind\":\"CertificateSigningRequest\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"certificatesigningrequests/approval\",\"singularName\":\"\",\"namespaced\":false,\"kind\":\"CertificateSigningRequest\",\"verbs\":[\"get\",\"update\",\"patch\"]},");
    out.append("{\"name\":\"certificatesigningrequests/status\",\"singularName\":\"\",\"namespaced\":false,\"kind\":\"CertificateSigningRequest\",\"verbs\":[\"get\",\"update\",\"patch\"]},");
    out.append("{\"name\":\"clustertrustbundles\",\"singularName\":\"clustertrustbundle\",\"namespaced\":false,\"kind\":\"ClusterTrustBundle\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"podcertificaterequests\",\"singularName\":\"podcertificaterequest\",\"namespaced\":true,\"kind\":\"PodCertificateRequest\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"podcertificaterequests/status\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"PodCertificateRequest\",\"verbs\":[\"get\",\"update\",\"patch\"]}");
    out.append("]}");
}

fn format_resource_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"resource.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"deviceclasses\",\"singularName\":\"deviceclass\",\"namespaced\":false,\"kind\":\"DeviceClass\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"devicetaintrules\",\"singularName\":\"devicetaintrule\",\"namespaced\":false,\"kind\":\"DeviceTaintRule\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"resourceclaims\",\"singularName\":\"resourceclaim\",\"namespaced\":true,\"kind\":\"ResourceClaim\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"resourceclaims/status\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"ResourceClaim\",\"verbs\":[\"get\",\"update\",\"patch\"]},");
    out.append("{\"name\":\"resourceclaimtemplates\",\"singularName\":\"resourceclaimtemplate\",\"namespaced\":true,\"kind\":\"ResourceClaimTemplate\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"resourceslices\",\"singularName\":\"resourceslice\",\"namespaced\":false,\"kind\":\"ResourceSlice\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]}");
    out.append("]}");
}

fn format_flowcontrol_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"flowcontrol.apiserver.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"flowschemas\",\"singularName\":\"flowschema\",\"namespaced\":false,\"kind\":\"FlowSchema\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"flowschemas/status\",\"singularName\":\"\",\"namespaced\":false,\"kind\":\"FlowSchema\",\"verbs\":[\"get\",\"update\",\"patch\"]},");
    out.append("{\"name\":\"prioritylevelconfigurations\",\"singularName\":\"prioritylevelconfiguration\",\"namespaced\":false,\"kind\":\"PriorityLevelConfiguration\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"prioritylevelconfigurations/status\",\"singularName\":\"\",\"namespaced\":false,\"kind\":\"PriorityLevelConfiguration\",\"verbs\":[\"get\",\"update\",\"patch\"]}");
    out.append("]}");
}

fn format_storagemigration_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"storagemigration.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"storageversionmigrations\",\"singularName\":\"storageversionmigration\",\"namespaced\":false,\"kind\":\"StorageVersionMigration\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"storageversionmigrations/status\",\"singularName\":\"\",\"namespaced\":false,\"kind\":\"StorageVersionMigration\",\"verbs\":[\"get\",\"update\",\"patch\"]}");
    out.append("]}");
}

fn format_certificates_v1beta1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"certificates.k8s.io/v1beta1\",\"resources\":[");
    out.append("{\"name\":\"clustertrustbundles\",\"singularName\":\"clustertrustbundle\",\"namespaced\":false,\"kind\":\"ClusterTrustBundle\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"podcertificaterequests\",\"singularName\":\"podcertificaterequest\",\"namespaced\":true,\"kind\":\"PodCertificateRequest\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"podcertificaterequests/status\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"PodCertificateRequest\",\"verbs\":[\"get\",\"update\",\"patch\"]}");
    out.append("]}");
}

fn format_authentication_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"authentication.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"tokenreviews\",\"singularName\":\"\",\"namespaced\":false,\"kind\":\"TokenReview\",\"verbs\":[\"create\"]},");
    out.append("{\"name\":\"selfsubjectreviews\",\"singularName\":\"\",\"namespaced\":false,\"kind\":\"SelfSubjectReview\",\"verbs\":[\"create\"]}");
    out.append("]}");
}

fn format_events_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"events.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"events\",\"singularName\":\"event\",\"shortNames\":[\"ev\"],\"namespaced\":true,\"kind\":\"Event\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]}");
    out.append("]}");
}

fn format_autoscaling_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"autoscaling/v1\",\"resources\":[");
    out.append("{\"name\":\"horizontalpodautoscalers\",\"singularName\":\"horizontalpodautoscaler\",\"shortNames\":[\"hpa\"],\"namespaced\":true,\"kind\":\"HorizontalPodAutoscaler\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]}");
    out.append("]}");
}

fn format_authz_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"authorization.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"selfsubjectaccessreviews\",\"singularName\":\"\",\"namespaced\":false,\"kind\":\"SelfSubjectAccessReview\",\"verbs\":[\"create\"]}");
    out.append("]}");
}

fn format_rbac_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"rbac.authorization.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"roles\",\"singularName\":\"role\",\"namespaced\":true,\"kind\":\"Role\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"clusterroles\",\"singularName\":\"clusterrole\",\"namespaced\":false,\"kind\":\"ClusterRole\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"rolebindings\",\"singularName\":\"rolebinding\",\"namespaced\":true,\"kind\":\"RoleBinding\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"clusterrolebindings\",\"singularName\":\"clusterrolebinding\",\"namespaced\":false,\"kind\":\"ClusterRoleBinding\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]}");
    out.append("]}");
}

fn format_apiext_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"apiextensions.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"customresourcedefinitions\",\"singularName\":\"customresourcedefinition\",\"shortNames\":[\"crd\",\"crds\"],\"namespaced\":false,\"kind\":\"CustomResourceDefinition\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]}");
    out.append("]}");
}

fn format_metrics_v1beta1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"metrics.k8s.io/v1beta1\",\"resources\":[");
    out.append("{\"name\":\"nodes\",\"singularName\":\"\",\"namespaced\":false,\"kind\":\"NodeMetrics\",\"verbs\":[\"get\",\"list\"]},");
    out.append("{\"name\":\"pods\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"PodMetrics\",\"verbs\":[\"get\",\"list\"]}");
    out.append("]}");
}

fn format_autoscaling_v2_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"autoscaling/v2\",\"resources\":[");
    out.append("{\"name\":\"horizontalpodautoscalers\",\"singularName\":\"horizontalpodautoscaler\",\"shortNames\":[\"hpa\"],\"namespaced\":true,\"kind\":\"HorizontalPodAutoscaler\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]}");
    out.append("]}");
}

fn format_policy_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"policy/v1\",\"resources\":[");
    out.append("{\"name\":\"poddisruptionbudgets\",\"singularName\":\"poddisruptionbudget\",\"shortNames\":[\"pdb\"],\"namespaced\":true,\"kind\":\"PodDisruptionBudget\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]}");
    out.append("]}");
}

fn format_discovery_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"discovery.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"endpointslices\",\"singularName\":\"endpointslice\",\"namespaced\":true,\"kind\":\"EndpointSlice\",\"verbs\":[\"get\",\"list\"]}");
    out.append("]}");
}

fn format_coordination_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"coordination.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"leases\",\"singularName\":\"lease\",\"namespaced\":true,\"kind\":\"Lease\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\"]}");
    out.append("]}");
}

fn format_scheduling_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"scheduling.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"priorityclasses\",\"singularName\":\"priorityclass\",\"shortNames\":[\"pc\"],\"namespaced\":false,\"kind\":\"PriorityClass\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"delete\"]}");
    out.append("]}");
}

fn format_apiregistration_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"apiregistration.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"apiservices\",\"singularName\":\"apiservice\",\"namespaced\":false,\"kind\":\"APIService\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"delete\"]}");
    out.append("]}");
}

fn format_node_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"node.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"runtimeclasses\",\"singularName\":\"runtimeclass\",\"namespaced\":false,\"kind\":\"RuntimeClass\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"delete\"]}");
    out.append("]}");
}

fn format_admissionreg_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"admissionregistration.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"validatingwebhookconfigurations\",\"singularName\":\"validatingwebhookconfiguration\",\"namespaced\":false,\"kind\":\"ValidatingWebhookConfiguration\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"mutatingwebhookconfigurations\",\"singularName\":\"mutatingwebhookconfiguration\",\"namespaced\":false,\"kind\":\"MutatingWebhookConfiguration\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"validatingadmissionpolicies\",\"singularName\":\"validatingadmissionpolicy\",\"namespaced\":false,\"kind\":\"ValidatingAdmissionPolicy\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"validatingadmissionpolicies/status\",\"singularName\":\"\",\"namespaced\":false,\"kind\":\"ValidatingAdmissionPolicy\",\"verbs\":[\"get\",\"update\",\"patch\"]},");
    out.append("{\"name\":\"validatingadmissionpolicybindings\",\"singularName\":\"validatingadmissionpolicybinding\",\"namespaced\":false,\"kind\":\"ValidatingAdmissionPolicyBinding\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"mutatingadmissionpolicies\",\"singularName\":\"mutatingadmissionpolicy\",\"namespaced\":false,\"kind\":\"MutatingAdmissionPolicy\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"mutatingadmissionpolicybindings\",\"singularName\":\"mutatingadmissionpolicybinding\",\"namespaced\":false,\"kind\":\"MutatingAdmissionPolicyBinding\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]}");
    out.append("]}");
}

fn format_agg_res_entry(res: const u8[:], sing: const u8[:], scope: const u8[:], kind: const u8[:], out: u8[>..]&, shorts: const u8[:] = "") {
    out.append("{\"resource\":"); json::format_string(out, res);
    out.append(",\"responseKind\":{\"group\":\"\",\"version\":\"\",\"kind\":"); json::format_string(out, kind);
    out.append("},\"scope\":"); json::format_string(out, scope);
    out.append(",\"singularResource\":"); json::format_string(out, sing);
    if shorts.len > 0 { out.append(",\"shortNames\":["); out.append(shorts); out.push(']'); }
    out.append(",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]}");
}

fn format_aggregated_core_discovery(api_ver: const u8[:], out: u8[>..]&) {
    out.append("{\"apiVersion\":"); json::format_string(out, api_ver);
    out.append(",\"kind\":\"APIGroupDiscoveryList\",\"metadata\":{},\"items\":[{\"metadata\":{\"name\":\"\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("namespaces", "namespace", "Cluster", "Namespace", out, "\"ns\""); out.push(',');
    format_agg_res_entry("nodes", "node", "Cluster", "Node", out, "\"no\""); out.push(',');
    format_agg_res_entry("pods", "pod", "Namespaced", "Pod", out, "\"po\""); out.push(',');
    format_agg_res_entry("configmaps", "configmap", "Namespaced", "ConfigMap", out, "\"cm\""); out.push(',');
    format_agg_res_entry("secrets", "secret", "Namespaced", "Secret", out); out.push(',');
    format_agg_res_entry("services", "service", "Namespaced", "Service", out, "\"svc\""); out.push(',');
    format_agg_res_entry("endpoints", "endpoints", "Namespaced", "Endpoints", out, "\"ep\""); out.push(',');
    format_agg_res_entry("serviceaccounts", "serviceaccount", "Namespaced", "ServiceAccount", out, "\"sa\""); out.push(',');
    format_agg_res_entry("persistentvolumeclaims", "persistentvolumeclaim", "Namespaced", "PersistentVolumeClaim", out, "\"pvc\""); out.push(',');
    format_agg_res_entry("persistentvolumes", "persistentvolume", "Cluster", "PersistentVolume", out, "\"pv\""); out.push(',');
    format_agg_res_entry("podtemplates", "podtemplate", "Namespaced", "PodTemplate", out); out.push(',');
    format_agg_res_entry("replicationcontrollers", "replicationcontroller", "Namespaced", "ReplicationController", out, "\"rc\""); out.push(',');
    format_agg_res_entry("resourcequotas", "resourcequota", "Namespaced", "ResourceQuota", out, "\"quota\""); out.push(',');
    format_agg_res_entry("limitranges", "limitrange", "Namespaced", "LimitRange", out, "\"limits\""); out.push(',');
    format_agg_res_entry("events", "event", "Namespaced", "Event", out, "\"ev\"");
    out.append("]}]}]}");
}

fn format_aggregated_apis_discovery(api_ver: const u8[:], crds: const enterprise_ctx::CrdAggregate[:], out: u8[>..]&) {
    out.append("{\"apiVersion\":"); json::format_string(out, api_ver);
    out.append(",\"kind\":\"APIGroupDiscoveryList\",\"metadata\":{},\"items\":[");
    out.append("{\"metadata\":{\"name\":\"apps\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("deployments", "deployment", "Namespaced", "Deployment", out, "\"deploy\""); out.push(',');
    format_agg_res_entry("replicasets", "replicaset", "Namespaced", "ReplicaSet", out, "\"rs\""); out.push(',');
    format_agg_res_entry("daemonsets", "daemonset", "Namespaced", "DaemonSet", out, "\"ds\""); out.push(',');
    format_agg_res_entry("controllerrevisions", "controllerrevision", "Namespaced", "ControllerRevision", out); out.push(',');
    format_agg_res_entry("statefulsets", "statefulset", "Namespaced", "StatefulSet", out, "\"sts\"");
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"batch\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("jobs", "job", "Namespaced", "Job", out); out.push(',');
    format_agg_res_entry("cronjobs", "cronjob", "Namespaced", "CronJob", out, "\"cj\"");
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"networking.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("ingresses", "ingress", "Namespaced", "Ingress", out, "\"ing\""); out.push(',');
    format_agg_res_entry("ingressclasses", "ingressclass", "Cluster", "IngressClass", out); out.push(',');
    format_agg_res_entry("networkpolicies", "networkpolicy", "Namespaced", "NetworkPolicy", out, "\"netpol\""); out.push(',');
    format_agg_res_entry("ipaddresses", "ipaddress", "Cluster", "IPAddress", out); out.push(',');
    format_agg_res_entry("servicecidrs", "servicecidr", "Cluster", "ServiceCIDR", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"storage.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("storageclasses", "storageclass", "Cluster", "StorageClass", out, "\"sc\""); out.push(',');
    format_agg_res_entry("volumeattachments", "volumeattachment", "Cluster", "VolumeAttachment", out); out.push(',');
    format_agg_res_entry("volumeattributesclasses", "volumeattributesclass", "Cluster", "VolumeAttributesClass", out); out.push(',');
    format_agg_res_entry("csidrivers", "csidriver", "Cluster", "CSIDriver", out); out.push(',');
    format_agg_res_entry("csinodes", "csinode", "Cluster", "CSINode", out); out.push(',');
    format_agg_res_entry("csistoragecapacities", "csistoragecapacity", "Namespaced", "CSIStorageCapacity", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"storagemigration.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("storageversionmigrations", "storageversionmigration", "Cluster", "StorageVersionMigration", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"resource.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("deviceclasses", "deviceclass", "Cluster", "DeviceClass", out); out.push(',');
    format_agg_res_entry("devicetaintrules", "devicetaintrule", "Cluster", "DeviceTaintRule", out); out.push(',');
    format_agg_res_entry("resourceclaims", "resourceclaim", "Namespaced", "ResourceClaim", out); out.push(',');
    format_agg_res_entry("resourceclaimtemplates", "resourceclaimtemplate", "Namespaced", "ResourceClaimTemplate", out); out.push(',');
    format_agg_res_entry("resourceslices", "resourceslice", "Cluster", "ResourceSlice", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"flowcontrol.apiserver.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("flowschemas", "flowschema", "Cluster", "FlowSchema", out); out.push(',');
    format_agg_res_entry("prioritylevelconfigurations", "prioritylevelconfiguration", "Cluster", "PriorityLevelConfiguration", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"admissionregistration.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("validatingwebhookconfigurations", "validatingwebhookconfiguration", "Cluster", "ValidatingWebhookConfiguration", out); out.push(',');
    format_agg_res_entry("mutatingwebhookconfigurations", "mutatingwebhookconfiguration", "Cluster", "MutatingWebhookConfiguration", out); out.push(',');
    format_agg_res_entry("validatingadmissionpolicies", "validatingadmissionpolicy", "Cluster", "ValidatingAdmissionPolicy", out); out.push(',');
    format_agg_res_entry("validatingadmissionpolicybindings", "validatingadmissionpolicybinding", "Cluster", "ValidatingAdmissionPolicyBinding", out); out.push(',');
    format_agg_res_entry("mutatingadmissionpolicies", "mutatingadmissionpolicy", "Cluster", "MutatingAdmissionPolicy", out); out.push(',');
    format_agg_res_entry("mutatingadmissionpolicybindings", "mutatingadmissionpolicybinding", "Cluster", "MutatingAdmissionPolicyBinding", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"apiextensions.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("customresourcedefinitions", "customresourcedefinition", "Cluster", "CustomResourceDefinition", out, "\"crd\",\"crds\"");
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"certificates.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("certificatesigningrequests", "certificatesigningrequest", "Cluster", "CertificateSigningRequest", out, "\"csr\""); out.push(',');
    format_agg_res_entry("clustertrustbundles", "clustertrustbundle", "Cluster", "ClusterTrustBundle", out); out.push(',');
    format_agg_res_entry("podcertificaterequests", "podcertificaterequest", "Namespaced", "PodCertificateRequest", out);
    out.append("]},{\"version\":\"v1beta1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("clustertrustbundles", "clustertrustbundle", "Cluster", "ClusterTrustBundle", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"rbac.authorization.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("roles", "role", "Namespaced", "Role", out); out.push(',');
    format_agg_res_entry("clusterroles", "clusterrole", "Cluster", "ClusterRole", out); out.push(',');
    format_agg_res_entry("rolebindings", "rolebinding", "Namespaced", "RoleBinding", out); out.push(',');
    format_agg_res_entry("clusterrolebindings", "clusterrolebinding", "Cluster", "ClusterRoleBinding", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"discovery.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("endpointslices", "endpointslice", "Namespaced", "EndpointSlice", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"coordination.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("leases", "lease", "Namespaced", "Lease", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"policy\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("poddisruptionbudgets", "poddisruptionbudget", "Namespaced", "PodDisruptionBudget", out, "\"pdb\"");
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"scheduling.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("priorityclasses", "priorityclass", "Cluster", "PriorityClass", out, "\"pc\"");
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"node.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("runtimeclasses", "runtimeclass", "Cluster", "RuntimeClass", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"events.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("events", "event", "Namespaced", "Event", out, "\"ev\"");
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"autoscaling\"},\"versions\":[{\"version\":\"v2\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("horizontalpodautoscalers", "horizontalpodautoscaler", "Namespaced", "HorizontalPodAutoscaler", out, "\"hpa\"");
    out.append("]},{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("horizontalpodautoscalers", "horizontalpodautoscaler", "Namespaced", "HorizontalPodAutoscaler", out, "\"hpa\"");
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"authentication.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("tokenreviews", "", "Cluster", "TokenReview", out); out.push(',');
    format_agg_res_entry("selfsubjectreviews", "", "Cluster", "SelfSubjectReview", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"authorization.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("selfsubjectaccessreviews", "", "Cluster", "SelfSubjectAccessReview", out);
    out.append("]}]},");
    out.append("{\"metadata\":{\"name\":\"apiregistration.k8s.io\"},\"versions\":[{\"version\":\"v1\",\"freshness\":\"Current\",\"resources\":[");
    format_agg_res_entry("apiservices", "apiservice", "Cluster", "APIService", out);
    out.append("]}]}");
    for i in crds.len {
        let g = crds[i].group_name[..];
        let v = crds[i].api_version[..];
        let pl = crds[i].plural[..];
        let kd = crds[i].kind[..];
        if g.len == 0 || pl.len == 0 { continue; }
        let sc: const u8[:] = if crds[i].scope[..] == "Cluster" { "Cluster" } else { "Namespaced" };
        out.append(",{\"metadata\":{\"name\":"); json::format_string(out, g);
        out.append("},\"versions\":[{\"version\":"); json::format_string(out, v);
        out.append(",\"freshness\":\"Current\",\"resources\":[");
        format_agg_res_entry(pl, "", sc, kd, out);
        out.append("]}]}");
    }
    out.append("]}");
}

fn format_node_metrics(node: const cluster_ctx::NodeAggregate&, cpu_ns: i64, mem_bytes: i64, ts_ms: i64, out: u8[>..]&) {
    let mem_ki = if mem_bytes > 0 { (mem_bytes + 1023) / 1024 } else { 0 };
    let cpu_v = if cpu_ns > 0 { cpu_ns } else { 0 };
    out.append("{\"kind\":\"NodeMetrics\",\"apiVersion\":\"metrics.k8s.io/v1beta1\",\"metadata\":{\"name\":");
    json::format_string(out, node.name[..]);
    format(out, ",\"creationTimestamp\":\"", timestamp(ts_ms), "\"},\"timestamp\":\"", timestamp(ts_ms),
           "\",\"window\":\"30s\",\"usage\":{\"cpu\":\"", cpu_v, "n\",\"memory\":\"", mem_ki, "Ki\"}}");
}

fn format_pod_metrics(pod: const workload_ctx::PodAggregate&, cpu_ns: i64, mem_bytes: i64, ts_ms: i64, out: u8[>..]&) {
    let mem_ki = if mem_bytes > 0 { (mem_bytes + 1023) / 1024 } else { 0 };
    let cpu_v = if cpu_ns > 0 { cpu_ns } else { 0 };
    let cname: const u8[:] = if pod.container_name.len > 0 { pod.container_name[..] } else { "main" };
    out.append("{\"kind\":\"PodMetrics\",\"apiVersion\":\"metrics.k8s.io/v1beta1\",\"metadata\":{\"name\":");
    json::format_string(out, pod.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, pod.ns[..]);
    format(out, ",\"creationTimestamp\":\"", timestamp(ts_ms), "\"},\"timestamp\":\"", timestamp(ts_ms),
           "\",\"window\":\"30s\",\"containers\":[{\"name\":");
    json::format_string(out, cname);
    format(out, ",\"usage\":{\"cpu\":\"", cpu_v, "n\",\"memory\":\"", mem_ki, "Ki\"}}]}");
}

fn format_namespace(ns: const cluster_ctx::NamespaceAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":");
    json::format_string(out, ns.name[..]);
    out.append(",\"uid\":");
    json::format_string(out, ns.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", ns.meta.version, "\",\"creationTimestamp\":\"", timestamp(ns.meta.created_at_ms), "\"");
    if ns.phase[..] == "Terminating" {
        format(out, ",\"deletionTimestamp\":\"", timestamp(ns.meta.updated_at_ms), "\"");
    }
    out.append(",\"labels\":{\"pod-security.kubernetes.io/enforce\":");
    json::format_string(out, ns.psa_enforce[..]);
    out.append("}},\"status\":{\"phase\":");
    json::format_string(out, ns.phase[..]);
    out.append("}}");
}

fn format_namespace_list(items: const cluster_ctx::NamespaceAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"NamespaceList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_namespace(items[i], out);
    }
    out.append("]}");
}

fn node_identity_labels(n: const cluster_ctx::NodeAggregate&, out: u8[>..]&) {
    out.append("{\"kubernetes.io/os\":\"linux\",\"kubernetes.io/arch\":");
    json::format_string(out, n.arch[..]);
    out.append(",\"kubernetes.io/hostname\":");
    json::format_string(out, n.name[..]);
    if cluster_ctx::node_role_is_control_plane(n.node_role[..]) {
        out.append(",\"node-role.kubernetes.io/control-plane\":\"true\"");
    }
    out.append(",\"k3s.io/runtime\":\"krun\"");
}

fn format_node_labels(n: const cluster_ctx::NodeAggregate&, out: u8[>..]&) {
    node_identity_labels(n,out);
    if n.labels_json.len > 2 && n.labels_json[0] == '{' {
        var lr = json::reader(n.labels_json[..]);
        var ls: u8[>..] = [];
        json::each_member(lr) { k =>
            ls.clear();
            let v = json::read_string(lr, ls);
            if k.len > 0 {
                out.push(',');
                json::format_string(out, k);
                out.push(':');
                json::format_string(out, v);
            }
        }
    }
    out.push('}');
}

fn format_node(n: const cluster_ctx::NodeAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":");
    json::format_string(out, n.name[..]);
    out.append(",\"uid\":");
    json::format_string(out, n.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", n.meta.version, "\",\"creationTimestamp\":\"", timestamp(n.meta.created_at_ms), "\",\"labels\":");
    format_node_labels(n,out);
    if n.external_ip.len > 0 {
        out.append(",\"annotations\":{\"flannel.alpha.coreos.com/public-ip-overwrite\":");
        json::format_string(out, n.external_ip[..]);
        out.push('}');
    }
    out.push('}');
    out.append(",\"spec\":{\"unschedulable\":");
    out.append(if n.schedulable { "false" } else { "true" });
    if n.pod_cidr.len > 0 {
        out.append(",\"podCIDR\":"); json::format_string(out, n.pod_cidr[..]);
        out.append(",\"podCIDRs\":["); json::format_string(out, n.pod_cidr[..]); out.push(']');
    }
    if n.taints_json.len > 2 && n.taints_json[0] == '[' {
        out.append(",\"taints\":");
        out.append(n.taints_json[..]);
    }
    out.append("},\"status\":{\"conditions\":[{\"type\":\"Ready\",\"status\":");
    out.append(if n.ready { "\"True\"" } else { "\"False\"" });
    out.append(",\"reason\":\"KubeletReady\"}],\"addresses\":[{\"type\":\"InternalIP\",\"address\":");
    json::format_string(out, n.internal_ip[..]);
    if n.internal_ip6.len > 0 {
        out.append("},{\"type\":\"InternalIP\",\"address\":");
        json::format_string(out, n.internal_ip6[..]);
    }
    if n.external_ip.len > 0 {
        out.append("},{\"type\":\"ExternalIP\",\"address\":");
        json::format_string(out, n.external_ip[..]);
    }
    out.append("},{\"type\":\"Hostname\",\"address\":");
    json::format_string(out, n.name[..]);
    if n.kubelet_port > 0 {
        format(out, "}],\"daemonEndpoints\":{\"kubeletEndpoint\":{\"Port\":", n.kubelet_port, "}},\"capacity\":{\"cpu\":\"4\",\"ephemeral-storage\":\"100Gi\",\"memory\":\"4Gi\",\"pods\":\"", n.capacity_pods, "\"},\"allocatable\":{\"cpu\":\"4\",\"ephemeral-storage\":\"100Gi\",\"memory\":\"4Gi\",\"pods\":\"");
    } else {
        format(out, "}],\"capacity\":{\"cpu\":\"4\",\"ephemeral-storage\":\"100Gi\",\"memory\":\"4Gi\",\"pods\":\"", n.capacity_pods, "\"},\"allocatable\":{\"cpu\":\"4\",\"ephemeral-storage\":\"100Gi\",\"memory\":\"4Gi\",\"pods\":\"");
    }
    format(out, n.capacity_pods, "\"},\"nodeInfo\":{\"kubeletVersion\":");
    json::format_string(out, n.kubelet_version[..]);
    out.append(",\"containerRuntimeVersion\":");
    json::format_string(out, n.runtime_version[..]);
    out.append(",\"osImage\":");
    json::format_string(out, n.os_image[..]);
    out.append(",\"architecture\":");
    json::format_string(out, n.arch[..]);
    out.append("}}}");
}

fn format_node_list(items: const cluster_ctx::NodeAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"NodeList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_node(items[i], out);
    }
    out.append("]}");
}

fn compute_pod_qos(extra: const u8[:]) -> const u8[:] {
    if extra.len < 2 || find(extra, "\"resources\"") < 0 { return "BestEffort"; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(extra, nodes, buf);
    if err.len > 0 || !root { return "BestEffort"; }
    let res = json::member(root, "resources");
    if !res { return "BestEffort"; }
    let lims = json::member(res, "limits");
    let reqs = json::member(res, "requests");
    let has_lim = lims && lims.first;
    let has_req = reqs && reqs.first;
    if !has_lim && !has_req { return "BestEffort"; }
    if has_lim {
        let lcpu = pod_wire::quantity(pod_wire::field(lims, "cpu"), true);
        let lmem = pod_wire::quantity(pod_wire::field(lims, "memory"), false);
        let rcpu = if reqs { pod_wire::quantity(pod_wire::field(reqs, "cpu"), true) } else { 0 };
        let rmem = if reqs { pod_wire::quantity(pod_wire::field(reqs, "memory"), false) } else { 0 };
        if lcpu > 0 && lmem > 0 && (rcpu == 0 || rcpu == lcpu) && (rmem == 0 || rmem == lmem) {
            return "Guaranteed";
        }
    }
    return "Burstable";
}

fn format_pod(p: const workload_ctx::PodAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":");
    json::format_string(out, p.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, p.ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, p.meta.id[..]);
    var pgen: i64 = 1;
    if p.extra.len > 2 && find(p.extra[..], "\"_podGen\":") >= 0 {
        var gn: json::Node[>..] = []; var gb: u8[>..] = [];
        let gr, ge = json::parse(p.extra[..], gn, gb);
        if ge.len == 0 && gr {
            let gv, gok = json::as_i64(json::member(gr, "_podGen"));
            if gok && gv > 0 { pgen = gv; }
        }
    }
    let pod_rv: i64 = if p.rv > 0 { p.rv } else { p.meta.version };
    format(out, ",\"resourceVersion\":\"", pod_rv, "\",\"generation\":", pgen, ",\"creationTimestamp\":\"", timestamp(p.meta.created_at_ms), "\"");
    if p.deletion_timestamp_ms > 0 {
        let del_tgp = pod_wire::pod_grace_period_sec(p.extra[..]);
        format(out, ",\"deletionTimestamp\":\"", timestamp(p.deletion_timestamp_ms), "\",\"deletionGracePeriodSeconds\":", del_tgp);
    }
    {
        var has_uf = false;
        var uf_out: u8[>..] = [];
        if p.extra.len > 2 && find(p.extra[..], "\"_userFinalizers\":[") >= 0 {
            var fn0: json::Node[>..] = []; var fb0: u8[>..] = [];
            let fr0, fe0 = json::parse(p.extra[..], fn0, fb0);
            let ufa = if fe0.len == 0 && fr0 { json::member(fr0, "_userFinalizers") } else { null };
            if ufa && ufa.first {
                var fi .= ufa.first;
                while fi {
                    let fs, fok = json::as_string(fi);
                    if fok && fs.len > 0 && fs != p.finalizer[..] {
                        if has_uf { uf_out.push(','); }
                        json::format_string(uf_out, fs);
                        has_uf = true;
                    }
                    fi .= fi.next;
                }
            }
        }
        if p.finalizer.len > 0 || has_uf {
            out.append(",\"finalizers\":[");
            if p.finalizer.len > 0 {
                json::format_string(out, p.finalizer[..]);
                if has_uf { out.push(','); }
            }
            if has_uf { out.append(uf_out[..]); }
            out.push(']');
        }
    }
    if p.labels_json.len >= 2 && p.labels_json[0] == '{' {
        out.append(",\"labels\":");
        out.append(p.labels_json[..]);
    }
    if p.annotations_json.len > 2 {
        out.append(",\"annotations\":"); out.append(p.annotations_json[..]);
    }
    if p.managed_fields_json.len > 2 && p.managed_fields_json[0] == '[' {
        out.append(",\"managedFields\":"); out.append(p.managed_fields_json[..]);
    }
    if p.extra.len > 2 && find(p.extra[..], "\"_ownerRefs\":[") >= 0 {
        var on0: json::Node[>..] = []; var ob0: u8[>..] = [];
        let or0, oe0 = json::parse(p.extra[..], on0, ob0);
        let ow_a = if oe0.len == 0 && or0 { json::member(or0, "_ownerRefs") } else { null };
        if ow_a && ow_a.first {
            out.append(",\"ownerReferences\":");
            pod_wire::append_raw_json(ow_a, out, 0);
        }
    } else if p.owner_uid.len > 0 {
        let is_rc = starts_with(p.owner_name[..], "rc:");
        let is_rs = starts_with(p.owner_name[..], "rs:");
        let okind: const u8[:] = if is_rc { "ReplicationController" }
                                 else if is_rs { "ReplicaSet" }
                                 else if starts_with(p.owner_uid[..], "ds_") { "DaemonSet" }
                                 else if starts_with(p.owner_uid[..], "sts_") { "StatefulSet" }
                                 else if starts_with(p.owner_uid[..], "job_") { "Job" }
                                 else { "Deployment" };
        let oapi: const u8[:] = if is_rc { "v1" }
                                else if starts_with(p.owner_uid[..], "job_") { "batch/v1" }
                                else { "apps/v1" };
        let oname: const u8[:] = if is_rc || is_rs { p.owner_name[3..] }
                                 else if p.owner_name.len > 0 { p.owner_name[..] }
                                 else { p.owner_uid[..] };
        if okind == "Deployment" && starts_with(p.owner_uid[..], "dep_") {
            out.append(",\"ownerReferences\":[{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"name\":");
            json::format_string(out, oname);
            out.append(",\"uid\":"); json::format_string(out, p.owner_uid[..]);
            out.append("},{\"apiVersion\":\"apps/v1\",\"kind\":\"ReplicaSet\",\"name\":");
            let rshash: const u8[:] = if p.template_hash.len > 0 { p.template_hash[..] } else { "v1" };
            json::format_string(out, str(oname, "-", rshash)[..]);
            out.append(",\"controller\":true,\"blockOwnerDeletion\":true,\"uid\":");
            json::format_string(out, str("rs_", p.owner_uid[..], "_", rshash)[..]);
            out.append("}]");
        } else {
            out.append(",\"ownerReferences\":[{\"apiVersion\":"); json::format_string(out, oapi);
            out.append(",\"kind\":"); json::format_string(out, okind);
            out.append(",\"name\":"); json::format_string(out, oname);
            out.append(",\"controller\":true,\"uid\":");
            json::format_string(out, p.owner_uid[..]);
            out.append("}]");
        }
    }
    out.append("},\"spec\":{\"nodeName\":");
    json::format_string(out, p.node_name[..]);
    out.append(",\"restartPolicy\":");
    json::format_string(out, p.restart_policy[..]);
    let pod_tgp = pod_wire::pod_grace_period_sec(p.extra[..]);
    format(out, ",\"terminationGracePeriodSeconds\":", pod_tgp, ",\"containers\":[{\"name\":");
    json::format_string(out,p.container_name[..]);
    out.append(",\"image\":");
    json::format_string(out, p.image[..]);
    if find(p.extra[..], "\"envFrom\"") < 0 {
        pod_wire::append_sources(p.configmap_ref[..],p.secret_ref[..],out);
    }
    pod_wire::append_spec_tail(p.command[..],p.args[..],p.env_json[..],p.container_port,p.host_port,p.security,p.extra[..],out);
    out.append("},\"status\":{\"phase\":");
    let pub_phase: const u8[:] = if p.phase[..] == "Scheduled" { "Pending" } else { p.phase[..] };
    json::format_string(out, pub_phase);
    format(out, ",\"observedGeneration\":", pgen);
    out.append(",\"qosClass\":");
    json::format_string(out, compute_pod_qos(p.extra[..]));
    out.append(",\"podIP\":");
    json::format_string(out, p.pod_ip[..]);
    if p.pod_ip.len > 0 {
        out.append(",\"podIPs\":[{\"ip\":");
        json::format_string(out, p.pod_ip[..]);
        out.push('}');
        if p.pod_ip6.len > 0 {
            out.append(",{\"ip\":");
            json::format_string(out, p.pod_ip6[..]);
            out.push('}');
        }
        out.push(']');
    }
    out.append(",\"hostIP\":\"127.0.0.1\",\"message\":");
    json::format_string(out, p.message[..]);
    if p.phase[..] == "Failed" && find(p.message[..], "deadline") >= 0 {
        out.append(",\"reason\":\"DeadlineExceeded\"");
    } else if p.extra.len > 2 && find(p.extra[..], "\"_statusReason\":") >= 0 {
        var rn: json::Node[>..] = []; var rb: u8[>..] = [];
        let rr, re = json::parse(p.extra[..], rn, rb);
        if re.len == 0 && rr {
            let rs, rok = json::as_string(json::member(rr, "_statusReason"));
            if rok && rs.len > 0 {
                out.append(",\"reason\":"); json::format_string(out, rs);
            }
        }
    }
    let is_ready = p.phase[..] == "Running" && p.deletion_timestamp_ms == 0 && p.ready != 0;
    let is_running = p.phase[..] == "Running" && p.deletion_timestamp_ms == 0;
    let is_sched = p.node_name.len > 0;
    let is_init = is_running || p.phase[..] == "Succeeded";
    let unready_vol = !is_ready && is_sched && p.deletion_timestamp_ms == 0 && p.phase[..] != "Succeeded" && p.phase[..] != "Failed" &&
                      find(p.extra[..], "\"volumes\"") >= 0;
    if p.phase[..] == "Pending" && p.extra.len > 2 && find(p.extra[..], "\"_nominatedNodeName\":") >= 0 {
        var nnn_n: json::Node[>..] = []; var nnn_b: u8[>..] = [];
        let nnn_r, nnn_e = json::parse(p.extra[..], nnn_n, nnn_b);
        if nnn_e.len == 0 && nnn_r {
            let nnn_s, nnn_ok = json::as_string(json::member(nnn_r, "_nominatedNodeName"));
            if nnn_ok && nnn_s.len > 0 {
                out.append(",\"nominatedNodeName\":");
                json::format_string(out, nnn_s);
            }
        }
    }
    out.append(",\"conditions\":[{\"type\":\"PodReadyToStartContainers\",\"status\":");
    out.append(if is_ready { "\"True\"" } else { "\"False\"" });
    format(out, ",\"lastTransitionTime\":\"", timestamp(p.meta.updated_at_ms), "\",\"observedGeneration\":", pgen, "},{\"type\":\"Initialized\",\"status\":");
    out.append(if is_init { "\"True\"" } else { "\"False\"" });
    format(out, ",\"lastTransitionTime\":\"", timestamp(p.meta.created_at_ms), "\",\"observedGeneration\":", pgen);
    let init_failed = (p.phase[..] == "Failed" || (p.phase[..] == "Scheduled" && p.restart_count > 0)) && starts_with(p.message[..], "initContainer failed");
    let init_restarting = init_failed && p.phase[..] == "Scheduled";
    var init_fail_idx: i64 = 0;
    if init_failed && p.message.len > 21 && p.message[20] == ':' {
        let fv, fok = parse_int(p.message[21..]);
        if fok && fv >= 0 { init_fail_idx = fv; }
    }
    if !is_init && p.extra.len > 2 && find(p.extra[..], "\"initContainers\"") >= 0 {
        var in_names: u8[>..] = [];
        var in_n: json::Node[>..] = []; var in_b: u8[>..] = [];
        let in_r, in_e = json::parse(p.extra[..], in_n, in_b);
        if in_e.len == 0 && in_r {
            let ics = json::member(in_r, "initContainers");
            if ics {
                var ic .= ics.first;
                var ic_i: i64 = 0;
                while ic {
                    let icnm, icok = json::as_string(json::member(ic, "name"));
                    if icok && icnm.len > 0 && (!init_failed || ic_i >= init_fail_idx) {
                        if in_names.len > 0 { in_names.push(' '); }
                        in_names.append(icnm);
                    }
                    ic_i += 1;
                    ic .= ic.next;
                }
            }
        }
        out.append(",\"reason\":\"ContainersNotInitialized\",\"message\":\"containers with incomplete status: [");
        out.append(if in_names.len > 0 { in_names[..] } else { "init" });
        out.append("]\"");
    }
    out.append("},{\"type\":\"Ready\",\"status\":");
    out.append(if is_ready { "\"True\"" } else { "\"False\"" });
    format(out, ",\"lastTransitionTime\":\"", timestamp(p.meta.updated_at_ms), "\",\"observedGeneration\":", pgen);
    if unready_vol {
        out.append(",\"reason\":\"ContainersNotReady\",\"message\":\"containers with unready status: [");
        out.append(p.container_name[..]);
        out.append("]\"");
    }
    out.append("},{\"type\":\"ContainersReady\",\"status\":");
    out.append(if is_ready { "\"True\"" } else { "\"False\"" });
    format(out, ",\"lastTransitionTime\":\"", timestamp(p.meta.updated_at_ms), "\",\"observedGeneration\":", pgen);
    if unready_vol {
        out.append(",\"reason\":\"ContainersNotReady\",\"message\":\"containers with unready status: [");
        out.append(p.container_name[..]);
        out.append("]\"");
    }
    out.append("},{\"type\":\"PodScheduled\",\"status\":");
    out.append(if is_sched { "\"True\"" } else { "\"False\"" });
    format(out, ",\"lastTransitionTime\":\"", timestamp(p.meta.created_at_ms), "\",\"observedGeneration\":", pgen);
    if !is_sched && p.phase[..] == "Pending" {
        out.append(",\"reason\":\"Unschedulable\",\"message\":\"0/2 nodes are available: pod could not be scheduled\"");
    }
    out.push('}');
    if p.extra.len > 2 && find(p.extra[..], "\"_extraConds\":[") >= 0 {
        var ecn: json::Node[>..] = []; var ecb: u8[>..] = [];
        let ecr, ece = json::parse(p.extra[..], ecn, ecb);
        let eca = if ece.len == 0 && ecr { json::member(ecr, "_extraConds") } else { null };
        if eca && eca.first {
            var eci .= eca.first;
            while eci {
                out.push(',');
                pod_wire::append_raw_json(eci, out, 0);
                eci .= eci.next;
            }
        }
    }
    out.append("],\"containerStatuses\":[{\"name\":");
    json::format_string(out,p.container_name[..]);
    out.append(",\"ready\":");
    out.append(if is_ready { "true" } else { "false" });
    format(out, ",\"restartCount\":", if init_failed { 0 } else { p.restart_count }, ",\"image\":");
    json::format_string(out, p.image[..]);
    out.append(",\"containerID\":");
    var cid_uri: u8[>..] = [];
    if p.runtime_container_id.len > 0 && !starts_with(p.runtime_container_id[..], "init-failed") {
        format(cid_uri, "krun://", p.runtime_container_id[..]);
    }
    json::format_string(out, cid_uri[..]);
    if is_running {
        format(out, ",\"state\":{\"running\":{\"startedAt\":\"", timestamp(p.meta.created_at_ms), "\"}}");
    } else if !init_failed && (p.phase[..] == "Succeeded" || p.phase[..] == "Failed") {
        let term_reason: const u8[:] = if p.exit_code == 0 { "Completed" }
            else if find(p.message[..], "OOMKilled") >= 0 { "OOMKilled" }
            else { "Error" };
        format(out,",\"state\":{\"terminated\":{\"exitCode\":",p.exit_code,",\"reason\":");
        json::format_string(out, term_reason);
        out.append(",\"message\":");
        let tmsg: const u8[:] = if p.message[..] == "completed (exit 0)" { "" } else { p.message[..] };
        json::format_string(out, tmsg);
        out.append(",\"containerID\":");
        json::format_string(out,cid_uri[..]);
        out.append("}}");
    } else {
        let wreason: const u8[:] = if p.message[..] == "ImagePullBackOff" { "ImagePullBackOff" }
            else if p.restart_count > 0 && p.backoff_until_ms > kboot_ddd::now_ms() { "CrashLoopBackOff" }
            else if find(p.message[..], "CreateContainerConfigError") >= 0 || find(p.extra[..], "\"subPathExpr\":\"/") >= 0 || (find(p.extra[..], "\"subPathExpr\"") >= 0 && (find(p.extra[..], "`") >= 0 || find(p.env_json[..], "`") >= 0 || find(p.env_json[..], ":\"/") >= 0 || find(p.env_json[..], ":\"..\"") >= 0 || find(p.env_json[..], "../") >= 0 || find(p.extra[..], "\"subPathExpr\":\"..") >= 0 || find(p.extra[..], "../") >= 0)) { "CreateContainerConfigError" }
            else if find(p.extra[..], "\"initContainers\"") >= 0 { "PodInitializing" }
            else { "ContainerCreating" };
        out.append(",\"state\":{\"waiting\":{\"reason\":");
        json::format_string(out, wreason);
        out.append("}}");
    }
    if p.restart_count > 0 && !init_failed {
        let last_reason: const u8[:] = if p.exit_code == 0 { "Completed" }
            else if find(p.message[..], "OOMKilled") >= 0 { "OOMKilled" }
            else { "Error" };
        format(out, ",\"lastState\":{\"terminated\":{\"exitCode\":", p.exit_code, ",\"reason\":");
        json::format_string(out, last_reason);
        out.append("}}");
    }
    let has_any_res = p.extra.len > 2 && find(p.extra[..], "\"resources\":") >= 0;
    if has_any_res {
        var rsn: json::Node[>..] = []; var rsb: u8[>..] = [];
        let rsr, rse = json::parse(p.extra[..], rsn, rsb);
        let res_n = if rse.len == 0 && rsr { json::member(rsr, "resources") } else { null };
        if res_n && res_n.first {
            out.append(",\"resources\":");
            pod_wire::append_raw_json(res_n, out, 0);
            let req_n = json::member(res_n, "requests");
            if req_n && req_n.first {
                out.append(",\"allocatedResources\":");
                pod_wire::append_raw_json(req_n, out, 0);
            }
        } else if is_running {
            out.append(",\"resources\":{}");
        }
    }
    if p.extra.len > 2 && find(p.extra[..], "\"sidecars\"") >= 0 {
        var snodes: json::Node[>..] = []; var sbuf: u8[>..] = [];
        let exr, serr = json::parse(p.extra[..], snodes, sbuf);
        if serr.len == 0 && exr {
            let sidecars = json::member(exr, "sidecars");
            if sidecars {
                var sc .= sidecars.first;
                while sc {
                    let snm = pod_wire::field(sc, "name");
                    let simg = pod_wire::field(sc, "image");
                    out.append("},{\"name\":"); json::format_string(out, snm);
                    out.append(",\"ready\":"); out.append(if is_running { "true" } else { "false" });
                    out.append(",\"restartCount\":0,\"image\":"); json::format_string(out, simg);
                    if is_running { out.append(",\"state\":{\"running\":{}}"); }
                    let sc_res = json::member(sc, "resources");
                    if sc_res && sc_res.first {
                        out.append(",\"resources\":");
                        pod_wire::append_raw_json(sc_res, out, 0);
                        let sc_req = json::member(sc_res, "requests");
                        if sc_req && sc_req.first {
                            out.append(",\"allocatedResources\":");
                            pod_wire::append_raw_json(sc_req, out, 0);
                        }
                    } else if has_any_res && is_running {
                        out.append(",\"resources\":{}");
                    }
                    sc .= sc.next;
                }
            }
        }
    }
    out.append("}]");
    if p.extra.len > 2 && find(p.extra[..], "\"ephemeralContainers\"") >= 0 {
        var enodes: json::Node[>..] = []; var ebuf: u8[>..] = [];
        let exr, eerr = json::parse(p.extra[..], enodes, ebuf);
        if eerr.len == 0 && exr {
            let ecs = json::member(exr, "ephemeralContainers");
            if ecs && ecs.first {
                out.append(",\"ephemeralContainerStatuses\":[");
                var ec .= ecs.first;
                var first_ec = true;
                while ec {
                    if !first_ec { out.push(','); }
                    first_ec = false;
                    out.append("{\"name\":"); json::format_string(out, pod_wire::field(ec, "name"));
                    out.append(",\"ready\":"); out.append(if is_running { "true" } else { "false" });
                    out.append(",\"restartCount\":0,\"image\":"); json::format_string(out, pod_wire::field(ec, "image"));
                    if is_running { out.append(",\"state\":{\"running\":{}}"); }
                    out.push('}');
                    ec .= ec.next;
                }
                out.push(']');
            }
        }
    }
    if p.extra.len > 2 && find(p.extra[..], "\"initContainers\"") >= 0 {
        var inodes: json::Node[>..] = []; var ibuf: u8[>..] = [];
        let exr, ierr = json::parse(p.extra[..], inodes, ibuf);
        if ierr.len == 0 && exr {
            let inits = json::member(exr, "initContainers");
            if inits && inits.first {
                out.append(",\"initContainerStatuses\":[");
                var ic .= inits.first;
                var first_ic = true;
                var ic_idx: i64 = 0;
                while ic {
                    if !first_ic { out.push(','); }
                    first_ic = false;
                    let ic_done = is_running || p.phase[..] == "Succeeded" || (init_failed && ic_idx < init_fail_idx);
                    let ic_rc = if init_failed && ic_idx == init_fail_idx { p.restart_count } else { 0 };
                    out.append("{\"name\":"); json::format_string(out, pod_wire::field(ic, "name"));
                    out.append(",\"ready\":"); out.append(if ic_done { "true" } else { "false" });
                    format(out, ",\"restartCount\":", ic_rc, ",\"image\":"); json::format_string(out, pod_wire::field(ic, "image"));
                    if ic_done {
                        out.append(",\"state\":{\"terminated\":{\"exitCode\":0,\"reason\":\"Completed\"}}");
                    } else if init_restarting && ic_idx == init_fail_idx {
                        out.append(",\"state\":{\"waiting\":{\"reason\":\"CrashLoopBackOff\"}}");
                        format(out, ",\"lastState\":{\"terminated\":{\"exitCode\":", p.exit_code, ",\"reason\":\"Error\"}}");
                    } else if init_failed && ic_idx == init_fail_idx {
                        format(out, ",\"state\":{\"terminated\":{\"exitCode\":", p.exit_code, ",\"reason\":\"Error\"}}");
                    } else {
                        out.append(",\"state\":{\"waiting\":{\"reason\":\"PodInitializing\"}}");
                    }
                    let ic_res = json::member(ic, "resources");
                    if ic_res && ic_res.first {
                        out.append(",\"resources\":");
                        pod_wire::append_raw_json(ic_res, out, 0);
                        let ic_req = json::member(ic_res, "requests");
                        if ic_req && ic_req.first {
                            out.append(",\"allocatedResources\":");
                            pod_wire::append_raw_json(ic_req, out, 0);
                        }
                    } else if has_any_res && is_running {
                        out.append(",\"resources\":{}");
                    }
                    out.push('}');
                    ic_idx += 1;
                    ic .= ic.next;
                }
                out.push(']');
            }
        }
    }
    out.append("}}");
}

fn format_pod_list(items: const workload_ctx::PodAggregate[:], rv: i64, out: u8[>..]&, cont: const u8[:] = "") {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"");
    if cont.len > 0 { out.append(",\"continue\":"); json::format_string(out, cont); }
    out.append("},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_pod(items[i], out);
    }
    out.append("]}");
}

fn dep_revision_num(d: const workload_ctx::DeploymentAggregate&) -> i64 {
    var off: i64 = 0;
    if d.extra.len > 2 && find(d.extra[..], "\"_revOffset\":") >= 0 {
        var en: json::Node[>..] = []; var eb: u8[>..] = [];
        let er, ee = json::parse(d.extra[..], en, eb);
        if ee.len == 0 && er {
            let rv, rok = json::as_i64(json::member(er, "_revOffset"));
            if rok && rv > 0 { off = rv; }
        }
    }
    return d.generation + off;
}

fn format_deployment(d: const workload_ctx::DeploymentAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"metadata\":{\"name\":");
    json::format_string(out, d.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, d.ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, d.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", d.meta.version, "\",\"generation\":", d.generation, ",\"creationTimestamp\":\"", timestamp(d.meta.created_at_ms), "\"");
    if d.extra.len > 2 && find(d.extra[..], "\"metaLabels\":") >= 0 {
        var mn: json::Node[>..] = []; var mb: u8[>..] = [];
        let mr, me = json::parse(d.extra[..], mn, mb);
        if me.len == 0 && mr {
            let ml_n = json::member(mr, "metaLabels");
            if ml_n && ml_n.first {
                out.append(",\"labels\":");
                pod_wire::append_raw_json(ml_n, out, 0);
            }
        }
    }
    out.append(",\"annotations\":{");
    var wrote_ann = false;
    if d.extra.len > 2 && find(d.extra[..], "\"metaAnnotations\":") >= 0 {
        var an: json::Node[>..] = []; var ab: u8[>..] = [];
        let ar, ae = json::parse(d.extra[..], an, ab);
        if ae.len == 0 && ar {
            let ma_n = json::member(ar, "metaAnnotations");
            if ma_n && ma_n.first {
                var af .= ma_n.first;
                while af {
                    let av, aok = json::as_string(af);
                    if aok && af.key.len > 0 && af.key != "deployment.kubernetes.io/revision" {
                        if wrote_ann { out.push(','); }
                        json::format_string(out, af.key); out.push(':'); json::format_string(out, av);
                        wrote_ann = true;
                    }
                    af .= af.next;
                }
            }
        }
    }
    if wrote_ann { out.push(','); }
    format(out, "\"deployment.kubernetes.io/revision\":\"", dep_revision_num(d), "\"}}");
    format(out, ",\"spec\":{\"replicas\":", d.replicas);
    if find(d.extra[..], "\"paused\":true") >= 0 {
        out.append(",\"paused\":true");
    }
    if find(d.extra[..], "\"type\":\"Recreate\"") >= 0 {
        out.append(",\"strategy\":{\"type\":\"Recreate\"}");
    } else if d.extra.len > 2 && find(d.extra[..], "\"strategy\":") >= 0 {
        var sn_s: json::Node[>..] = []; var sb_s: u8[>..] = [];
        let sr_s, se_s = json::parse(d.extra[..], sn_s, sb_s);
        let st_n = if se_s.len == 0 && sr_s { json::member(sr_s, "strategy") } else { null };
        if st_n && st_n.first {
            out.append(",\"strategy\":");
            pod_wire::append_raw_json(st_n, out, 0);
        } else {
            out.append(",\"strategy\":{\"type\":\"RollingUpdate\",\"rollingUpdate\":{\"maxUnavailable\":\"25%\",\"maxSurge\":\"25%\"}}");
        }
    } else {
        out.append(",\"strategy\":{\"type\":\"RollingUpdate\",\"rollingUpdate\":{\"maxUnavailable\":\"25%\",\"maxSurge\":\"25%\"}}");
    }
    out.append(",\"selector\":{\"matchLabels\":{");
    json::format_string(out, d.selector_key[..]);
    out.push(':');
    json::format_string(out, d.selector_val[..]);
    out.append("}},\"template\":{\"metadata\":{\"labels\":");
    var wrote_tl = false;
    if d.extra.len > 2 && find(d.extra[..], "\"templateLabels\":") >= 0 {
        var enodes: json::Node[>..] = [];
        var ebuf: u8[>..] = [];
        let eroot, eerr = json::parse(d.extra[..], enodes, ebuf);
        if eerr.len == 0 {
            let tl = json::member(eroot, "templateLabels");
            if tl && tl.first {
                out.push('{');
                var lcnt: i64 = 0;
                var lf .= tl.first;
                while lf {
                    let lv, lok = json::as_string(lf);
                    if lok && lf.key.len > 0 {
                        if lcnt > 0 { out.push(','); }
                        json::format_string(out, lf.key);
                        out.push(':');
                        json::format_string(out, lv);
                        lcnt += 1;
                    }
                    lf .= lf.next;
                }
                out.push('}');
                wrote_tl = lcnt > 0;
            }
        }
    }
    if !wrote_tl {
        out.push('{');
        json::format_string(out, d.selector_key[..]);
        out.push(':');
        json::format_string(out, d.selector_val[..]);
        out.push('}');
    }
    var tgp_d: i64 = 30;
    if d.extra.len > 2 && find(d.extra[..], "\"terminationGracePeriodSeconds\":") >= 0 {
        var tn_d: json::Node[>..] = []; var tb_d: u8[>..] = [];
        let tr_d, te_d = json::parse(d.extra[..], tn_d, tb_d);
        if te_d.len == 0 && tr_d {
            let tv_d, tok_d = json::as_i64(json::member(tr_d, "terminationGracePeriodSeconds"));
            if tok_d && tv_d >= 0 { tgp_d = tv_d; }
        }
    }
    format(out, "},\"spec\":{\"terminationGracePeriodSeconds\":", tgp_d, ",\"containers\":[{\"name\":");
    json::format_string(out,pod_wire::container_name(d.extra[..])[..]);
    out.append(",\"image\":");
    json::format_string(out, d.image[..]);
    pod_wire::append_sources(d.configmap_ref[..],d.secret_ref[..],out);
    pod_wire::append_spec_tail(d.command[..],d.args[..],d.env_json[..],d.container_port,0,d.security,d.extra[..],out);
    out.append("}}}");
    let unavail = if d.replicas > d.ready_replicas { d.replicas - d.ready_replicas } else { 0 };
    let is_avail = d.ready_replicas >= d.replicas;
    let st_reps = if d.observed_generation == 0 && d.ready_replicas == 0 { 0 } else { d.replicas };
    let st_upd = if d.observed_generation >= d.generation { st_reps } else { d.ready_replicas };
    format(out, ",\"status\":{\"observedGeneration\":", d.observed_generation, ",\"replicas\":", st_reps, ",\"updatedReplicas\":", st_upd, ",\"readyReplicas\":", d.ready_replicas, ",\"availableReplicas\":", d.ready_replicas, ",\"unavailableReplicas\":", unavail, ",\"conditions\":[{\"type\":\"Available\",\"status\":");
    out.append(if is_avail { "\"True\"" } else { "\"False\"" });
    out.append(if is_avail { ",\"reason\":\"MinimumReplicasAvailable\"},{\"type\":\"Progressing\",\"status\":\"True\",\"reason\":\"NewReplicaSetAvailable\"}]}}" } else { ",\"reason\":\"MinimumReplicasUnavailable\"},{\"type\":\"Progressing\",\"status\":\"True\",\"reason\":\"ReplicaSetUpdated\"}]}}" });
}

fn format_deployment_list(items: const workload_ctx::DeploymentAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"apps/v1\",\"kind\":\"DeploymentList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_deployment(items[i], out);
    }
    out.append("]}");
}

fn format_configmap(cm: const config_ctx::ConfigMapAggregate&, out: u8[>..]&) {
    format_configmap_fields(cm.meta,cm.ns[..],cm.name[..],cm.immutable,cm.rv,cm.data_json[..],out);
}

fn format_configmap_fields(meta: const kboot_ddd::AggregateMeta&, ns: const u8[:], name: const u8[:],
                           immutable: bool, rv: i64, data: const u8[:], out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":");
    json::format_string(out, name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, meta.id[..]);
    let cm_rv: i64 = if rv > 0 { rv } else { meta.version };
    format(out, ",\"resourceVersion\":\"", cm_rv, "\",\"creationTimestamp\":\"", timestamp(meta.created_at_ms), "\"},\"immutable\":");
    out.append(if immutable { "true" } else { "false" });
    if find(data, "\"__k3s_bin__:") >= 0 && data.len >= 2 && data[0] == '{' {
        var r = json::reader(data);
        var scratch: u8[>..] = [];
        var d_out: u8[>..] = [];
        var b_out: u8[>..] = [];
        json::each_member(r) { key =>
            scratch.clear();
            let val = json::read_string(r, scratch);
            if starts_with(key, "__k3s_bin__:") {
                if b_out.len > 0 { b_out.push(','); }
                json::format_string(b_out, key[12..]);
                b_out.push(':');
                json::format_string(b_out, val);
            } else {
                if d_out.len > 0 { d_out.push(','); }
                json::format_string(d_out, key);
                d_out.push(':');
                json::format_string(d_out, val);
            }
        }
        out.append(",\"data\":{"); out.append(d_out[..]); out.push('}');
        if b_out.len > 0 {
            out.append(",\"binaryData\":{"); out.append(b_out[..]); out.push('}');
        }
    } else {
        out.append(",\"data\":");
        out.append(data);
    }
    out.push('}');
}

fn format_configmap_list(items: const apiserver_service::ConfigMapRow[:], payload: const u8[:], rv: i64, out: u8[>..]&, cont: const u8[:] = "") {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMapList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"");
    if cont.len > 0 { out.append(",\"continue\":"); json::format_string(out, cont); }
    out.append("},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_configmap_row(items[i],payload,out);
    }
    out.append("]}");
}

fn format_configmap_row(row: const apiserver_service::ConfigMapRow&, payload: const u8[:], out: u8[>..]&) {
    format_configmap_fields(row.meta,row.ns[..],row.name[..],row.immutable,row.rv,payload[row.start..row.end],out);
}

fn format_secret(s: const config_ctx::SecretAggregate&, data_json: const u8[:], out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"name\":");
    json::format_string(out, s.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, s.ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, s.meta.id[..]);
    if s.labels_json.len > 2 { format(out,",\"labels\":",s.labels_json[..]); }
    if s.annotations_json.len > 2 && s.annotations_json[0] == '{' { format(out, ",\"annotations\":", s.annotations_json[..]); }
    if s.finalizers_json.len > 2 && s.finalizers_json[0] == '[' { format(out, ",\"finalizers\":", s.finalizers_json[..]); }
    if s.owner_refs_json.len > 2 && s.owner_refs_json[0] == '[' { format(out, ",\"ownerReferences\":", s.owner_refs_json[..]); }
    if s.managed_fields_json.len > 2 && s.managed_fields_json[0] == '[' { format(out, ",\"managedFields\":", s.managed_fields_json[..]); }
    let sec_rv: i64 = if s.rv > 0 { s.rv } else { s.meta.version };
    format(out, ",\"resourceVersion\":\"", sec_rv, "\",\"creationTimestamp\":\"", timestamp(s.meta.created_at_ms), "\"}");
    if s.immutable { out.append(",\"immutable\":true"); }
    out.append(",\"type\":");
    json::format_string(out, s.secret_type[..]);
    out.append(",\"data\":{");
    if data_json.len >= 2 && data_json[0] == '{' {
        let already_b64 = find(data_json, "\"__k3s_b64__\":\"1\"") >= 0;
        var r = json::reader(data_json);
        var scratch: u8[>..] = [];
        var cnt: i64 = 0;
        json::each_member(r) { key =>
            scratch.clear();
            let val = json::read_string(r, scratch);
            if key.len > 0 && key != "__k3s_b64__" {
                if cnt > 0 { out.push(','); }
                json::format_string(out, key);
                out.push(':');
                if already_b64 {
                    json::format_string(out, val);
                } else {
                    var b64: u8[>..] = [];
                    base64::encode(b64, val);
                    json::format_string(out, b64[..]);
                }
                cnt += 1;
            }
        }
    }
    out.append("}}");
}

fn format_service_ex(s: const config_ctx::ServiceAggregate&, lb_ips: const u8[..63][:], has_lb_ips: bool, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Service\",\"metadata\":{\"name\":");
    json::format_string(out, s.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, s.ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, s.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", s.meta.version, "\",\"creationTimestamp\":\"", timestamp(s.meta.created_at_ms), "\"");
    append_metadata(out, s.labels_json[..], s.annotations_json[..]);
    format(out, "}");
    out.append(",\"spec\":{\"type\":");
    json::format_string(out, s.service_type[..]);
    if s.service_type[..] == "ExternalName" {
        if s.external_ips.len > 0 {
            out.append(",\"externalName\":");
            json::format_string(out, s.external_ips[..]);
        }
    } else {
        out.append(",\"clusterIP\":");
        json::format_string(out, s.cluster_ip[..]);
        out.append(",\"clusterIPs\":[");
        json::format_string(out, s.cluster_ip[..]);
        if s.cluster_ip6.len > 0 {
            out.push(',');
            json::format_string(out, s.cluster_ip6[..]);
        }
        out.append("],\"ipFamilyPolicy\":");
        json::format_string(out, if s.ip_family_policy.len > 0 { s.ip_family_policy[..] } else { "SingleStack" });
        out.append(",\"ipFamilies\":");
        out.append(if s.ip_families_json.len >= 2 { s.ip_families_json[..] } else { "[\"IPv4\"]" });
        out.append(",\"internalTrafficPolicy\":");
        json::format_string(out, if s.internal_traffic_policy.len > 0 { s.internal_traffic_policy[..] } else { "Cluster" });
        out.append(",\"sessionAffinity\":\"None\"");
    }
    if s.service_type[..] != "ExternalName" && s.selector_key.len > 0 && s.selector_val.len > 0 {
        out.append(",\"selector\":{");
        json::format_string(out, s.selector_key[..]);
        out.push(':');
        json::format_string(out, s.selector_val[..]);
        out.push('}');
    }
    if s.ports_json.len > 0 {
        out.append(",\"ports\":");
        out.append(s.ports_json[..]);
    } else if s.port > 0 {
        out.append(",\"ports\":[{");
        if s.port_name.len > 0 {
            out.append("\"name\":");
            json::format_string(out, s.port_name[..]);
            out.push(',');
        }
        format(out, "\"protocol\":\"TCP\",\"port\":", s.port, ",\"targetPort\":", s.target_port);
        if s.node_port > 0 {
            format(out, ",\"nodePort\":", s.node_port);
        }
        out.append("}]");
    }
    if s.service_type[..] == "NodePort" || s.service_type[..] == "LoadBalancer" {
        out.append(",\"externalTrafficPolicy\":");
        json::format_string(out, if s.external_traffic_policy.len > 0 { s.external_traffic_policy[..] } else { "Cluster" });
    }
    if s.lb_source_ranges_json.len > 2 && s.lb_source_ranges_json[0] == '[' {
        out.append(",\"loadBalancerSourceRanges\":");
        out.append(s.lb_source_ranges_json[..]);
    }
    if s.service_type[..] != "ExternalName" && s.external_ips.len > 0 {
        out.append(",\"externalIPs\":[");
        let eips = s.external_ips[..];
        var ep: i64 = 0; var first_ip = true;
        while ep < eips.len {
            var ee = ep;
            while ee < eips.len && eips[ee] != ',' { ee += 1; }
            if ee > ep {
                if !first_ip { out.push(','); }
                first_ip = false;
                json::format_string(out, eips[ep..ee]);
            }
            ep = ee + 1;
        }
        out.push(']');
    }
    out.push('}');
    if s.service_type[..] == "LoadBalancer" {
        out.append(",\"status\":{\"loadBalancer\":{\"ingress\":[");
        if has_lb_ips {
            for i in lb_ips.len {
                if i > 0 { out.push(','); }
                out.append("{\"ip\":"); json::format_string(out, lb_ips[i][..]); out.push('}');
            }
        } else {
            out.append("{\"ip\":\"127.0.0.1\"}");
        }
        out.append("]}}");
    } else {
        out.append(",\"status\":{\"loadBalancer\":{}}");
    }
    out.push('}');
}

fn format_service(s: const config_ctx::ServiceAggregate&, out: u8[>..]&) {
    var empty: u8[..63][>..] = [];
    format_service_ex(s, empty[..], false, out);
}

fn format_service_list(items: const config_ctx::ServiceAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_service(items[i], out);
    }
    out.append("]}");
}

// ---------------------------------------------------------------------------
// Enterprise Resource Formatters (DaemonSet, Job, CronJob, PVC, Ingress, SA, RBAC, CRD, Event)
// ---------------------------------------------------------------------------

fn append_template(image: const u8[:], command: const u8[:], args: const u8[:],
                   env: const u8[:], port: i64, security: const workload_ctx::PodSecurityPosture&, out: u8[>..]&) {
    out.append("\"template\":{\"spec\":{\"containers\":[{\"name\":\"main\",\"image\":");
    json::format_string(out,image);
    pod_wire::append_execution(command,args,env,port,0,security,out);
    out.append("}]}}");
}

fn format_daemonset(d: const enterprise_ctx::DaemonSetAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSet\",\"metadata\":{\"name\":");
    json::format_string(out, d.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, d.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, d.meta.id[..]);
    format(out, ",\"generation\":", d.meta.version, ",\"resourceVersion\":\"", d.meta.version, "\",\"creationTimestamp\":\"", timestamp(d.meta.created_at_ms), "\"");
    append_metadata(out, d.labels_json[..], d.annotations_json[..]);
    out.append("},\"spec\":{\"selector\":{\"matchLabels\":{");
    json::format_string(out, d.selector_key[..]); out.push(':'); json::format_string(out, d.selector_val[..]);
    out.append("}},\"updateStrategy\":{\"type\":\"RollingUpdate\",\"rollingUpdate\":{\"maxUnavailable\":1,\"maxSurge\":0}},");
    append_template(d.image[..],d.command[..],d.args[..],d.env_json[..],d.container_port,d.security,out);
    format(out, "},\"status\":{\"observedGeneration\":", d.meta.version, ",\"desiredNumberScheduled\":", d.desired_scheduled, ",\"currentNumberScheduled\":", d.desired_scheduled, ",\"updatedNumberScheduled\":", d.desired_scheduled, ",\"numberReady\":", d.ready_count, ",\"numberAvailable\":", d.ready_count, ",\"numberMisscheduled\":0}}");
}

fn format_daemonset_list(items: const enterprise_ctx::DaemonSetAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSetList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_daemonset(items[i], out); }
    out.append("]}");
}

fn format_job(j: const enterprise_ctx::JobAggregate&, out: u8[>..]&, suspend: bool = false,
              comp_mode: const u8[:] = "", comp_idxs: const u8[:] = "", fail_idxs: const u8[:] = "",
              has_suc_pol: bool = false, ready_cnt: i64 = 0, term_cnt: i64 = 0,
              meta_lbls: const u8[:] = "", meta_anns: const u8[:] = "",
              extra_conds: const u8[:] = "") {
    out.append("{\"apiVersion\":\"batch/v1\",\"kind\":\"Job\",\"metadata\":{\"name\":");
    json::format_string(out, j.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, j.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, j.meta.id[..]);
    if meta_lbls.len > 2 && meta_lbls[0] == '{' { out.append(",\"labels\":"); out.append(meta_lbls); }
    if meta_anns.len > 2 && meta_anns[0] == '{' { out.append(",\"annotations\":"); out.append(meta_anns); }
    format(out, ",\"generation\":", j.meta.version, ",\"resourceVersion\":\"", j.meta.version, "\",\"creationTimestamp\":\"", timestamp(j.meta.created_at_ms), "\"},\"spec\":{\"completions\":", j.completions, ",\"parallelism\":", j.parallelism, ",\"backoffLimit\":", j.backoff_limit, ",\"suspend\":");
    out.append(if suspend { "true" } else { "false" });
    if comp_mode.len > 0 { out.append(",\"completionMode\":"); json::format_string(out, comp_mode); }
    out.append(",\"selector\":{\"matchLabels\":{\"controller-uid\":"); json::format_string(out, j.meta.id[..]); out.append("}},");
    append_template(j.image[..],j.command[..],j.args[..],j.env_json[..],0,j.security,out);
    format(out, "},\"status\":{\"active\":", j.active, ",\"ready\":", ready_cnt, ",\"terminating\":", term_cnt, ",\"succeeded\":", j.succeeded, ",\"failed\":", j.failed);
    if j.active > 0 || j.succeeded > 0 || j.failed > 0 || j.status[..] == "Complete" || j.status[..] == "Failed" {
        format(out, ",\"startTime\":\"", timestamp(j.meta.created_at_ms), "\"");
    }
    if j.status[..] == "Complete" {
        let comp_ts = if j.meta.updated_at_ms > 0 { j.meta.updated_at_ms } else { j.meta.created_at_ms };
        format(out, ",\"completionTime\":\"", timestamp(comp_ts), "\"");
    }
    if comp_mode == "Indexed" {
        out.append(",\"completedIndexes\":"); json::format_string(out, comp_idxs);
        if fail_idxs.len > 0 { out.append(",\"failedIndexes\":"); json::format_string(out, fail_idxs); }
    }
    if extra_conds.len > 2 && extra_conds[0] == '[' {
        out.append(",\"conditions\":"); out.append(extra_conds);
    } else if j.status[..] == "SuccessMet" {
        out.append(",\"conditions\":[{\"type\":\"SuccessCriteriaMet\",\"status\":\"True\",\"reason\":\"SuccessPolicy\"}]");
    } else if j.status[..] == "Complete" {
        if has_suc_pol {
            out.append(",\"conditions\":[{\"type\":\"SuccessCriteriaMet\",\"status\":\"True\",\"reason\":\"SuccessPolicy\"},{\"type\":\"Complete\",\"status\":\"True\",\"reason\":\"SuccessPolicy\"}]");
        } else {
            out.append(",\"conditions\":[{\"type\":\"SuccessCriteriaMet\",\"status\":\"True\",\"reason\":\"CompletionsReached\"},{\"type\":\"Complete\",\"status\":\"True\",\"reason\":\"CompletionsReached\"}]");
        }
    } else if j.status[..] == "Failed" {
        out.append(",\"conditions\":[{\"type\":\"FailureTarget\",\"status\":\"True\",\"reason\":\"BackoffLimitExceeded\"},{\"type\":\"Failed\",\"status\":\"True\",\"reason\":\"BackoffLimitExceeded\"}]");
    } else if suspend {
        out.append(",\"conditions\":[{\"type\":\"Suspended\",\"status\":\"True\",\"reason\":\"JobSuspended\"}]");
    }
    out.append("}}");
}

fn format_job_list(items: const enterprise_ctx::JobAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"batch/v1\",\"kind\":\"JobList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_job(items[i], out); }
    out.append("]}");
}

fn format_cronjob(c: const enterprise_ctx::CronJobAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"batch/v1\",\"kind\":\"CronJob\",\"metadata\":{\"name\":");
    json::format_string(out, c.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, c.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, c.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", c.meta.version, "\",\"creationTimestamp\":\"", timestamp(c.meta.created_at_ms), "\"},\"spec\":{\"schedule\":");
    json::format_string(out, c.schedule[..]);
    out.append(",\"suspend\":"); out.append(if c.suspend { "true" } else { "false" });
    out.append(",\"concurrencyPolicy\":"); json::format_string(out,c.concurrency_policy[..]);
    out.append(",\"jobTemplate\":{\"spec\":{");
    append_template(c.image[..],c.command[..],c.args[..],"{}",0,c.security,out);
    out.append("}}},\"status\":{");
    if c.last_schedule_minute > 0 {
        format(out, "\"lastScheduleTime\":\"", timestamp(c.last_schedule_minute * 60000), "\"");
    }
    out.append("}}");
}

fn format_cronjob_list(items: const enterprise_ctx::CronJobAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"batch/v1\",\"kind\":\"CronJobList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_cronjob(items[i], out); }
    out.append("]}");
}

fn format_pvc(p: const enterprise_ctx::PvcAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"PersistentVolumeClaim\",\"metadata\":{\"name\":");
    json::format_string(out, p.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, p.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, p.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", p.meta.version, "\",\"creationTimestamp\":\"", timestamp(p.meta.created_at_ms), "\"");
    append_metadata(out, p.labels_json[..], p.annotations_json[..]);
    format(out, "},\"spec\":{\"storageClassName\":");
    json::format_string(out, p.storage_class[..]);
    out.append(",\"volumeName\":"); json::format_string(out, p.volume_name[..]);
    format(out, ",\"resources\":{\"requests\":{\"storage\":\"", p.capacity_mb, "Mi\"}}");
    out.append(",\"accessModes\":[\"ReadWriteOnce\"]},\"status\":{\"phase\":");
    json::format_string(out, p.phase[..]);
    format(out, ",\"capacity\":{\"storage\":\"", p.capacity_mb, "Mi\"}}}");
}

fn format_pvc_list(items: const enterprise_ctx::PvcAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"PersistentVolumeClaimList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_pvc(items[i], out); }
    out.append("]}");
}

fn format_ingress(ing: const enterprise_ctx::IngressAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"networking.k8s.io/v1\",\"kind\":\"Ingress\",\"metadata\":{\"name\":");
    json::format_string(out, ing.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, ing.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, ing.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", ing.meta.version, "\",\"creationTimestamp\":\"", timestamp(ing.meta.created_at_ms), "\"");
    append_metadata(out, ing.labels_json[..], ing.annotations_json[..]);
    format(out, "},\"spec\":{\"ingressClassName\":");
    json::format_string(out, ing.ingress_class[..]);
    out.append(",\"rules\":[{\"host\":"); json::format_string(out, ing.host[..]);
    out.append(",\"http\":{\"paths\":[{\"path\":"); json::format_string(out, ing.path_prefix[..]);
    out.append(",\"pathType\":\"Prefix\",\"backend\":{\"service\":{\"name\":"); json::format_string(out, ing.service_name[..]);
    format(out, ",\"port\":{\"number\":", ing.service_port, "}}}}]}}]},\"status\":{\"loadBalancer\":{\"ingress\":[{\"ip\":\"127.0.0.1\"}]}}}");
}

fn format_ingress_list(items: const enterprise_ctx::IngressAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"networking.k8s.io/v1\",\"kind\":\"IngressList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_ingress(items[i], out); }
    out.append("]}");
}

fn format_sa(sa: const enterprise_ctx::ServiceAccountAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"ServiceAccount\",\"metadata\":{\"name\":");
    json::format_string(out, sa.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, sa.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, sa.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", sa.meta.version, "\",\"creationTimestamp\":\"", timestamp(sa.meta.created_at_ms), "\"}}");
}

fn format_sa_list(items: const enterprise_ctx::ServiceAccountAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ServiceAccountList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_sa(items[i], out); }
    out.append("]}");
}

fn format_crd(c: const enterprise_ctx::CrdAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"apiextensions.k8s.io/v1\",\"kind\":\"CustomResourceDefinition\",\"metadata\":{\"name\":");
    json::format_string(out, c.name[..]);
    out.append(",\"uid\":"); json::format_string(out, c.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", c.meta.version, "\",\"creationTimestamp\":\"", timestamp(c.meta.created_at_ms), "\"},\"spec\":{\"group\":");
    json::format_string(out, c.group_name[..]);
    out.append(",\"scope\":"); json::format_string(out, c.scope[..]);
    out.append(",\"names\":{\"plural\":"); json::format_string(out, c.plural[..]);
    out.append(",\"kind\":"); json::format_string(out, c.kind[..]);
    out.append("},\"versions\":[{\"name\":"); json::format_string(out, c.api_version[..]);
    out.append(",\"served\":true,\"storage\":true}]},\"status\":{\"conditions\":[{\"type\":\"NamesAccepted\",\"status\":\"True\",\"reason\":\"NoConflicts\"},{\"type\":\"Established\",\"status\":\"True\",\"reason\":\"InitialNamesAccepted\"}]}}");
}

fn format_crd_list(items: const enterprise_ctx::CrdAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"apiextensions.k8s.io/v1\",\"kind\":\"CustomResourceDefinitionList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_crd(items[i], out); }
    out.append("]}");
}

fn format_custom_obj(o: const enterprise_ctx::CustomObjectAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":"); json::format_string(out, str(o.group_name[..], "/", o.api_version[..])[..]);
    out.append(",\"kind\":"); json::format_string(out, o.kind[..]);
    out.append(",\"metadata\":{\"name\":"); json::format_string(out, o.name[..]);
    if o.ns.len > 0 {
        out.append(",\"namespace\":"); json::format_string(out, o.ns[..]);
    }
    out.append(",\"uid\":"); json::format_string(out, o.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", o.meta.version, "\",\"creationTimestamp\":\"", timestamp(o.meta.created_at_ms), "\"");
    var wrote_full_cr = false;
    var cn: json::Node[>..] = []; var cb: u8[>..] = [];
    var cr: json::Node? = null;
    let spec_s = enterprise_ctx::cr_spec(o);
    let stat_s = enterprise_ctx::cr_status(o);
    if spec_s.len >= 2 && spec_s[0] == '{' &&
       ((find(spec_s, "\"apiVersion\"") >= 0 && find(spec_s, "\"kind\"") >= 0) ||
        find(spec_s, "\"metadata\"") >= 0) {
        let parsed, ce = json::parse(spec_s, cn, cb);
        if ce.len == 0 && parsed {
            cr .= parsed;
            let cm = json::member(cr, "metadata");
            if cm {
                let lb = json::member(cm, "labels");
                if lb { out.append(",\"labels\":"); pod_wire::append_raw_json(lb, out, 0); }
                let an = json::member(cm, "annotations");
                if an { out.append(",\"annotations\":"); pod_wire::append_raw_json(an, out, 0); }
                let fn_n = json::member(cm, "finalizers");
                if fn_n { out.append(",\"finalizers\":"); pod_wire::append_raw_json(fn_n, out, 0); }
                let dt_n = json::member(cm, "deletionTimestamp");
                if dt_n { out.append(",\"deletionTimestamp\":"); pod_wire::append_raw_json(dt_n, out, 0); }
                let ow = json::member(cm, "ownerReferences");
                if ow { out.append(",\"ownerReferences\":"); pod_wire::append_raw_json(ow, out, 0); }
                let mf_n = json::member(cm, "managedFields");
                if mf_n { out.append(",\"managedFields\":"); pod_wire::append_raw_json(mf_n, out, 0); }
            }
            wrote_full_cr = true;
        }
    }
    out.push('}');
    if wrote_full_cr && cr {
        var cf .= cr.first;
        while cf {
            if cf.key != "apiVersion" && cf.key != "kind" && cf.key != "metadata" && cf.key != "status" {
                out.push(',');
                json::format_string(out, cf.key);
                out.push(':');
                pod_wire::append_raw_json(cf, out, 0);
            }
            cf .= cf.next;
        }
    }
    if !wrote_full_cr {
        out.append(",\"spec\":");
        if spec_s.len >= 2 && spec_s[0] == '{' { out.append(spec_s); } else { out.append("{}"); }
    }
    if stat_s.len >= 2 && stat_s[0] == '{' {
        out.append(",\"status\":");
        out.append(stat_s);
    } else if o.group_name[..] == "gateway.networking.k8s.io" && (o.kind[..] == "GatewayClass" || o.kind[..] == "Gateway") {
        out.append(",\"status\":{\"conditions\":[{\"type\":\"Accepted\",\"status\":\"True\",\"reason\":\"Accepted\"},{\"type\":\"Programmed\",\"status\":\"True\",\"reason\":\"Programmed\"}]}");
    } else if o.group_name[..] == "gateway.networking.k8s.io" && o.kind[..] == "HTTPRoute" {
        out.append(",\"status\":{\"parents\":[{\"parentRef\":{\"name\":\"traefik-gateway\"},\"controllerName\":\"traefik.io/gateway-controller\",\"conditions\":[{\"type\":\"Accepted\",\"status\":\"True\",\"reason\":\"Accepted\"},{\"type\":\"ResolvedRefs\",\"status\":\"True\",\"reason\":\"ResolvedRefs\"}]}]}");
    }
    out.push('}');
}

fn format_admission_webhook(w: const enterprise_service::AdmissionWebhookRecord&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"admissionregistration.k8s.io/v1\",\"kind\":");
    json::format_string(out, w.kind[..]);
    out.append(",\"metadata\":{\"name\":"); json::format_string(out, w.name[..]);
    out.append(",\"uid\":"); json::format_string(out, w.id[..]);
    format(out, ",\"resourceVersion\":\"", w.version, "\",\"creationTimestamp\":\"", timestamp(w.created_at_ms),
           "\"},\"webhooks\":[{\"name\":");
    json::format_string(out, w.name[..]);
    out.append(",\"failurePolicy\":"); json::format_string(out, w.failure_policy[..]);
    out.append(",\"clientConfig\":{\"url\":"); json::format_string(out, w.url[..]);
    out.append("},\"rules\":[{\"apiGroups\":[\"*\"],\"apiVersions\":[\"*\"],\"operations\":[\"CREATE\"],\"resources\":[");
    json::format_string(out, w.resource[..]);
    out.append("]}]}]}");
}

fn format_event_list(items: const enterprise_ctx::K8sEventRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"EventList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let e = items[i];
        out.append("{\"apiVersion\":\"v1\",\"kind\":\"Event\",\"metadata\":{\"name\":");
        json::format_string(out, e.id[..]);
        out.append(",\"namespace\":"); json::format_string(out, e.ns[..]);
        format(out, ",\"resourceVersion\":\"", rv, "\"},\"involvedObject\":{\"kind\":"); json::format_string(out, e.involved_kind[..]);
        out.append(",\"namespace\":"); json::format_string(out, e.ns[..]);
        out.append(",\"name\":"); json::format_string(out, e.involved_name[..]);
        out.append("},\"reason\":"); json::format_string(out, e.reason[..]);
        out.append(",\"message\":"); json::format_string(out, e.message[..]);
        out.append(",\"source\":{\"component\":");
        json::format_string(out, if e.reason[..] == "FailedScheduling" { "default-scheduler" } else { "kubelet" });
        out.append("},\"type\":"); json::format_string(out, e.event_type[..]);
        format(out, ",\"firstTimestamp\":\"", timestamp(e.created_at_ms), "\",\"lastTimestamp\":\"", timestamp(e.created_at_ms), "\",\"count\":", e.count, "}");
    }
    out.append("]}");
}

// ---------------------------------------------------------------------------
// Server-Side `meta.k8s.io/v1` Table Formatters (native `kubectl get` columns!)
// ---------------------------------------------------------------------------

fn format_pods_table(items: const workload_ctx::PodAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[");
    out.append("{\"name\":\"Name\",\"type\":\"string\"},{\"name\":\"Ready\",\"type\":\"string\"},{\"name\":\"Status\",\"type\":\"string\"},{\"name\":\"Restarts\",\"type\":\"integer\"},{\"name\":\"IP\",\"type\":\"string\"},{\"name\":\"Node\",\"type\":\"string\"}],\"rows\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let p = items[i];
        let rdy: const u8[:] = if p.phase[..] == "Running" && p.deletion_timestamp_ms == 0 { "1/1" } else { "0/1" };
        out.append("{\"cells\":[");
        json::format_string(out, p.name[..]); out.push(',');
        json::format_string(out, rdy); out.push(',');
        json::format_string(out, p.phase[..]); out.push(',');
        format(out, p.restart_count, ",");
        json::format_string(out, if p.pod_ip.len > 0 { p.pod_ip[..] } else { "<none>" }); out.push(',');
        json::format_string(out, if p.node_name.len > 0 { p.node_name[..] } else { "<none>" });
        out.append("],\"object\":");
        format_pod(p, out);
        out.push('}');
    }
    out.append("]}");
}

fn format_nodes_table(items: const cluster_ctx::NodeAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[");
    out.append("{\"name\":\"Name\",\"type\":\"string\"},{\"name\":\"Status\",\"type\":\"string\"},{\"name\":\"Roles\",\"type\":\"string\"},{\"name\":\"Version\",\"type\":\"string\"},{\"name\":\"Runtime\",\"type\":\"string\"}],\"rows\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let n = items[i];
        out.append("{\"cells\":[");
        json::format_string(out, n.name[..]); out.push(',');
        json::format_string(out, if n.ready { "Ready" } else { "NotReady" }); out.push(',');
        json::format_string(out, "control-plane,worker"); out.push(',');
        json::format_string(out, "v1.37.10+k3s1"); out.push(',');
        json::format_string(out, n.runtime_version[..]);
        out.append("],\"object\":");
        format_node(n, out);
        out.push('}');
    }
    out.append("]}");
}

fn format_deployments_table(items: const workload_ctx::DeploymentAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[");
    out.append("{\"name\":\"Name\",\"type\":\"string\"},{\"name\":\"Ready\",\"type\":\"string\"},{\"name\":\"Generation\",\"type\":\"integer\"},{\"name\":\"Image\",\"type\":\"string\"}],\"rows\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let d = items[i];
        var rdy: u8[>..] = []; format(rdy, d.ready_replicas, "/", d.replicas);
        out.append("{\"cells\":[");
        json::format_string(out, d.name[..]); out.push(',');
        json::format_string(out, rdy[..]); out.push(',');
        format(out, d.generation, ",");
        json::format_string(out, d.image[..]);
        out.append("],\"object\":");
        format_deployment(d, out);
        out.push('}');
    }
    out.append("]}");
}

fn format_events_table(items: const enterprise_ctx::K8sEventRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[");
    out.append("{\"name\":\"Type\",\"type\":\"string\"},{\"name\":\"Reason\",\"type\":\"string\"},{\"name\":\"Object\",\"type\":\"string\"},{\"name\":\"Message\",\"type\":\"string\"}],\"rows\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let e = items[i];
        var obj_ref: u8[>..] = [];
        format(obj_ref, e.involved_kind[..], "/", e.involved_name[..]);
        out.append("{\"cells\":[");
        json::format_string(out, e.event_type[..]); out.push(',');
        json::format_string(out, e.reason[..]); out.push(',');
        json::format_string(out, obj_ref[..]); out.push(',');
        json::format_string(out, e.message[..]);
        out.append("],\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Event\",\"metadata\":{\"name\":");
        json::format_string(out, e.id[..]);
        out.append(",\"namespace\":"); json::format_string(out, e.ns[..]);
        out.append("}}}");
    }
    out.append("]}");
}

fn format_pv_from_pvc(p: const enterprise_ctx::PvcAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"PersistentVolume\",\"metadata\":{\"name\":");
    json::format_string(out, p.volume_name[..]);
    out.append(",\"uid\":"); json::format_string(out, p.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", p.meta.version, "\",\"creationTimestamp\":\"", timestamp(p.meta.created_at_ms), "\"},\"spec\":{\"capacity\":{\"storage\":\"", p.capacity_mb, "Mi\"},\"accessModes\":[\"ReadWriteOnce\"],\"persistentVolumeReclaimPolicy\":\"Delete\",\"storageClassName\":");
    json::format_string(out, p.storage_class[..]);
    out.append(",\"hostPath\":{\"path\":"); json::format_string(out, p.host_path[..]);
    out.append("},\"claimRef\":{\"namespace\":"); json::format_string(out, p.ns[..]);
    out.append(",\"name\":"); json::format_string(out, p.name[..]);
    out.append("}},\"status\":{\"phase\":"); json::format_string(out, p.phase[..]);
    out.append("}}");
}

fn format_pv_list_from_pvcs(items: const enterprise_ctx::PvcAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"PersistentVolumeList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    var cnt: i64 = 0;
    for i in items.len {
        if items[i].phase[..] == "Bound" {
            if cnt > 0 { out.push(','); }
            format_pv_from_pvc(items[i], out);
            cnt += 1;
        }
    }
    out.append("]}");
}

fn format_storage_class(sc: const enterprise_service::StorageClassRecord&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"storage.k8s.io/v1\",\"kind\":\"StorageClass\",\"metadata\":{\"name\":");
    json::format_string(out, sc.name[..]);
    out.append(",\"uid\":"); json::format_string(out, sc.id[..]);
    format(out, ",\"resourceVersion\":\"", sc.version, "\",\"creationTimestamp\":\"", timestamp(sc.created_at_ms), "\"");
    if sc.is_default {
        out.append(",\"annotations\":{\"storageclass.kubernetes.io/is-default-class\":\"true\"}");
    }
    out.append("},\"provisioner\":"); json::format_string(out, sc.provisioner[..]);
    out.append(",\"reclaimPolicy\":"); json::format_string(out, sc.reclaim_policy[..]);
    out.append(",\"volumeBindingMode\":"); json::format_string(out, sc.volume_binding_mode[..]);
    out.push('}');
}

fn format_storage_class_list(items: const enterprise_service::StorageClassRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"storage.k8s.io/v1\",\"kind\":\"StorageClassList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_storage_class(items[i], out); }
    out.append("]}");
}

fn format_network_policy(np: const enterprise_service::NetworkPolicyRecord&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"networking.k8s.io/v1\",\"kind\":\"NetworkPolicy\",\"metadata\":{\"name\":");
    json::format_string(out, np.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, np.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, np.id[..]);
    format(out, ",\"resourceVersion\":\"", np.version, "\",\"creationTimestamp\":\"", timestamp(np.created_at_ms), "\"},\"spec\":");
    out.append(np.spec_json[..]);
    out.push('}');
}

fn format_network_policy_list(items: const enterprise_service::NetworkPolicyRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"networking.k8s.io/v1\",\"kind\":\"NetworkPolicyList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_network_policy(items[i], out); }
    out.append("]}");
}

fn format_services_table(items: const config_ctx::ServiceAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[");
    out.append("{\"name\":\"Name\",\"type\":\"string\"},{\"name\":\"Type\",\"type\":\"string\"},{\"name\":\"Cluster-IP\",\"type\":\"string\"},{\"name\":\"External-IP\",\"type\":\"string\"},{\"name\":\"Port(s)\",\"type\":\"string\"}],\"rows\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let s = items[i];
        var ps: u8[>..] = [];
        if s.ports_json.len > 0 { endpoint_view::append_extended_ports(s.ports_json[..],true,ps); }
        else if s.node_port > 0 { format(ps, s.port, ":", s.node_port, "/TCP"); }
        else { format(ps, s.port, "/TCP"); }
        let eip: const u8[:] = if s.service_type[..] == "LoadBalancer" { "127.0.0.1" } else { "<none>" };
        out.append("{\"cells\":[");
        json::format_string(out, s.name[..]); out.push(',');
        json::format_string(out, s.service_type[..]); out.push(',');
        json::format_string(out, s.cluster_ip[..]); out.push(',');
        json::format_string(out, eip); out.push(',');
        json::format_string(out, ps[..]);
        out.append("],\"object\":");
        format_service(s, out);
        out.push('}');
    }
    out.append("]}");
}

fn format_daemonsets_table(items: const enterprise_ctx::DaemonSetAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[");
    out.append("{\"name\":\"Name\",\"type\":\"string\"},{\"name\":\"Desired\",\"type\":\"integer\"},{\"name\":\"Current\",\"type\":\"integer\"},{\"name\":\"Ready\",\"type\":\"integer\"}],\"rows\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let d = items[i];
        out.append("{\"cells\":[");
        json::format_string(out, d.name[..]); out.push(',');
        format(out, d.desired_scheduled, ",", d.desired_scheduled, ",", d.ready_count);
        out.append("],\"object\":");
        format_daemonset(d, out);
        out.push('}');
    }
    out.append("]}");
}

fn format_pvcs_table(items: const enterprise_ctx::PvcAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[");
    out.append("{\"name\":\"Name\",\"type\":\"string\"},{\"name\":\"Status\",\"type\":\"string\"},{\"name\":\"Volume\",\"type\":\"string\"},{\"name\":\"Capacity\",\"type\":\"string\"},{\"name\":\"StorageClass\",\"type\":\"string\"}],\"rows\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let p = items[i];
        var cap: u8[>..] = []; format(cap, p.capacity_mb, "Mi");
        out.append("{\"cells\":[");
        json::format_string(out, p.name[..]); out.push(',');
        json::format_string(out, p.phase[..]); out.push(',');
        json::format_string(out, p.volume_name[..]); out.push(',');
        json::format_string(out, cap[..]); out.push(',');
        json::format_string(out, p.storage_class[..]);
        out.append("],\"object\":");
        format_pvc(p, out);
        out.push('}');
    }
    out.append("]}");
}

fn format_pvs_table(items: const enterprise_ctx::PvcAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[");
    out.append("{\"name\":\"Name\",\"type\":\"string\"},{\"name\":\"Capacity\",\"type\":\"string\"},{\"name\":\"Status\",\"type\":\"string\"},{\"name\":\"Claim\",\"type\":\"string\"},{\"name\":\"StorageClass\",\"type\":\"string\"}],\"rows\":[");
    var cnt: i64 = 0;
    for i in items.len {
        let p = items[i];
        if p.phase[..] == "Bound" {
            if cnt > 0 { out.push(','); }
            var cap: u8[>..] = []; format(cap, p.capacity_mb, "Mi");
            var clm: u8[>..] = []; format(clm, p.ns[..], "/", p.name[..]);
            out.append("{\"cells\":[");
            json::format_string(out, p.volume_name[..]); out.push(',');
            json::format_string(out, cap[..]); out.push(',');
            json::format_string(out, p.phase[..]); out.push(',');
            json::format_string(out, clm[..]); out.push(',');
            json::format_string(out, p.storage_class[..]);
            out.append("],\"object\":");
            format_pv_from_pvc(p, out);
            out.push('}');
            cnt += 1;
        }
    }
    out.append("]}");
}

fn format_storage_classes_table(items: const enterprise_service::StorageClassRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[");
    out.append("{\"name\":\"Name\",\"type\":\"string\"},{\"name\":\"Provisioner\",\"type\":\"string\"},{\"name\":\"ReclaimPolicy\",\"type\":\"string\"},{\"name\":\"VolumeBindingMode\",\"type\":\"string\"}],\"rows\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let sc = items[i];
        out.append("{\"cells\":[");
        json::format_string(out, sc.name[..]); out.push(',');
        json::format_string(out, sc.provisioner[..]); out.push(',');
        json::format_string(out, sc.reclaim_policy[..]); out.push(',');
        json::format_string(out, sc.volume_binding_mode[..]);
        out.append("],\"object\":");
        format_storage_class(sc, out);
        out.push('}');
    }
    out.append("]}");
}

fn format_ingresses_table(items: const enterprise_ctx::IngressAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[");
    out.append("{\"name\":\"Name\",\"type\":\"string\"},{\"name\":\"Class\",\"type\":\"string\"},{\"name\":\"Hosts\",\"type\":\"string\"},{\"name\":\"Address\",\"type\":\"string\"}],\"rows\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let ing = items[i];
        out.append("{\"cells\":[");
        json::format_string(out, ing.name[..]); out.push(',');
        json::format_string(out, ing.ingress_class[..]); out.push(',');
        json::format_string(out, if ing.host.len > 0 { ing.host[..] } else { "*" }); out.push(',');
        json::format_string(out, "127.0.0.1");
        out.append("],\"object\":");
        format_ingress(ing, out);
        out.push('}');
    }
    out.append("]}");
}

fn format_network_policies_table(items: const enterprise_service::NetworkPolicyRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[");
    out.append("{\"name\":\"Name\",\"type\":\"string\"},{\"name\":\"Pod-Selector\",\"type\":\"string\"}],\"rows\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let np = items[i];
        out.append("{\"cells\":[");
        json::format_string(out, np.name[..]); out.push(',');
        json::format_string(out, np.pod_selector_json[..]);
        out.append("],\"object\":");
        format_network_policy(np, out);
        out.push('}');
    }
    out.append("]}");
}

fn format_statefulset(s: const enterprise_ctx::StatefulSetAggregate&, out: u8[>..]&, rev_json: const u8[:] = "", extra_json: const u8[:] = "") {
    out.append("{\"apiVersion\":\"apps/v1\",\"kind\":\"StatefulSet\",\"metadata\":{\"name\":");
    json::format_string(out, s.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, s.ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, s.meta.id[..]);
    format(out, ",\"generation\":", s.meta.version, ",\"resourceVersion\":\"", s.meta.version, "\",\"creationTimestamp\":\"", timestamp(s.meta.created_at_ms), "\"},\"spec\":{\"replicas\":", s.replicas, ",\"serviceName\":");
    json::format_string(out, s.service_name[..]);
    format(out, ",\"podManagementPolicy\":\"OrderedReady\",\"updateStrategy\":{\"type\":\"RollingUpdate\",\"rollingUpdate\":{\"partition\":", s.update_partition, "}},\"selector\":{\"matchLabels\":{");
    json::format_string(out, s.selector_key[..]); out.push(':'); json::format_string(out, s.selector_val[..]);
    out.append("}},\"template\":{\"metadata\":{\"labels\":{");
    json::format_string(out, s.selector_key[..]); out.push(':'); json::format_string(out, s.selector_val[..]);
    out.append("}},\"spec\":{\"containers\":[{\"name\":\"main\",\"image\":");
    json::format_string(out, s.image[..]);
    pod_wire::append_spec_tail(s.command[..], s.args[..], s.env_json[..], s.container_port, 0, s.security, extra_json, out);
    var upd_rev_b: u8[>..] = [];
    enterprise_ctx::statefulset_revision_hash(s, upd_rev_b);
    var cur_rev_b: u8[>..] = [];
    var cur_reps = if s.update_partition > 0 && s.update_partition <= s.current_replicas { s.update_partition } else { s.current_replicas };
    var upd_reps = if s.update_partition > 0 { if s.current_replicas > s.update_partition { s.current_replicas - s.update_partition } else { 0 } } else { s.current_replicas };
    if rev_json.len > 2 {
        var rn: json::Node[>..] = []; var rb: u8[>..] = [];
        let rr, re = json::parse(rev_json, rn, rb);
        if re.len == 0 && rr {
            let crs, crok = json::as_string(json::member(rr, "currentRevision"));
            if crok && crs.len > 0 { cur_rev_b.append(crs); }
            let crv, crvok = json::as_i64(json::member(rr, "currentReplicas"));
            if crvok && crv >= 0 { cur_reps = crv; }
            let urv, urvok = json::as_i64(json::member(rr, "updatedReplicas"));
            if urvok && urv >= 0 { upd_reps = urv; }
        }
    }
    if cur_rev_b.len == 0 { cur_rev_b.append(upd_rev_b[..]); }
    format(out, "}}},\"status\":{\"observedGeneration\":", s.meta.version, ",\"replicas\":", s.current_replicas,
           ",\"readyReplicas\":", s.ready_replicas, ",\"currentReplicas\":", cur_reps,
           ",\"updatedReplicas\":", upd_reps, ",\"availableReplicas\":", s.ready_replicas,
           ",\"currentRevision\":\"", cur_rev_b[..], "\",\"updateRevision\":\"", upd_rev_b[..], "\"}}");
}

fn format_statefulset_list(items: const enterprise_ctx::StatefulSetAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"apps/v1\",\"kind\":\"StatefulSetList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_statefulset(items[i], out);
    }
    out.append("]}");
}

fn append_metadata(out: u8[>..]&, labels: const u8[:], annotations: const u8[:]) {
    if labels.len > 2 { out.append(",\"labels\":"); out.append(labels); }
    if annotations.len > 2 { out.append(",\"annotations\":"); out.append(annotations); }
}

fn format_hpa(h: const enterprise_service::HpaRecord&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"autoscaling/v2\",\"kind\":\"HorizontalPodAutoscaler\",\"metadata\":{\"name\":");
    json::format_string(out, h.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, h.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, h.id[..]);
    format(out, ",\"resourceVersion\":\"", h.version, "\",\"creationTimestamp\":\"", timestamp(h.created_at_ms),
           "\"},\"spec\":{\"scaleTargetRef\":{\"apiVersion\":\"apps/v1\",\"kind\":");
    json::format_string(out, h.target_kind[..]);
    out.append(",\"name\":"); json::format_string(out, h.target_name[..]);
    format(out, "},\"minReplicas\":", h.min_replicas, ",\"maxReplicas\":", h.max_replicas,
           ",\"metrics\":[{\"type\":\"Resource\",\"resource\":{\"name\":\"cpu\",\"target\":{\"type\":\"Utilization\",\"averageUtilization\":",
           h.target_cpu_pct, "}}}]},\"status\":{\"currentReplicas\":", h.current_replicas,
           ",\"desiredReplicas\":", h.desired_replicas, "}}");
}

fn format_hpa_list(items: const enterprise_service::HpaRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"autoscaling/v2\",\"kind\":\"HorizontalPodAutoscalerList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_hpa(items[i], out); }
    out.append("]}");
}

fn format_pdb(p: const enterprise_service::PdbRecord&, expected: i64, healthy: i64, desired: i64, allowed: i64, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"policy/v1\",\"kind\":\"PodDisruptionBudget\",\"metadata\":{\"name\":");
    json::format_string(out, p.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, p.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, p.id[..]);
    format(out, ",\"generation\":", p.version, ",\"resourceVersion\":\"", p.version, "\",\"creationTimestamp\":\"", timestamp(p.created_at_ms), "\"},\"spec\":{");
    var has_spec = false;
    if p.min_available >= 0 { format(out, "\"minAvailable\":", p.min_available); has_spec = true; }
    else if p.min_available <= -100 && p.min_available >= -200 { format(out, "\"minAvailable\":\"", -(p.min_available + 100), "%\""); has_spec = true; }
    if p.max_unavailable >= 0 { if has_spec { out.push(','); } format(out, "\"maxUnavailable\":", p.max_unavailable); has_spec = true; }
    else if p.max_unavailable <= -100 && p.max_unavailable >= -200 { if has_spec { out.push(','); } format(out, "\"maxUnavailable\":\"", -(p.max_unavailable + 100), "%\""); has_spec = true; }
    if has_spec { out.push(','); }
    out.append("\"selector\":{\"matchLabels\":{");
    if p.selector_key.len > 0 { json::format_string(out, p.selector_key[..]); out.push(':'); json::format_string(out, p.selector_val[..]); }
    format(out, "}}},\"status\":{\"observedGeneration\":", p.version, ",\"currentHealthy\":", healthy, ",\"desiredHealthy\":", desired,
           ",\"disruptionsAllowed\":", allowed, ",\"expectedPods\":", expected, "}}");
}

fn format_limit_range(lr: const enterprise_service::LimitRangeRecord&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"LimitRange\",\"metadata\":{\"name\":");
    json::format_string(out, lr.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, lr.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, lr.id[..]);
    format(out, ",\"resourceVersion\":\"", lr.version, "\",\"creationTimestamp\":\"", timestamp(lr.created_at_ms), "\"},\"spec\":", lr.spec_json[..], "}");
}

fn format_limit_range_list(items: const enterprise_service::LimitRangeRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"LimitRangeList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_limit_range(items[i], out); }
    out.append("]}");
}

fn format_cluster_members_info(items: const enterprise_service::ClusterMemberRecord[:], out: u8[>..]&) {
    out.append("{\"members\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let m = items[i];
        format(out, "{\"id\":", i + 1, ",\"name\":"); json::format_string(out, m.name[..]);
        out.append(",\"clientURLs\":["); json::format_string(out, m.client_url[..]);
        out.append("],\"peerURLs\":["); json::format_string(out, m.peer_url[..]);
        out.append("],\"isLearner\":"); out.append(if m.is_learner { "true" } else { "false" });
        out.push('}');
    }
    out.append("]}");
}

fn format_endpoint_slice_group(ep: const apiserver_service::EndpointRecord&, addrs_buf: const u8[:],
                               slice_name: const u8[:], ports_override: const u8[:],
                               svc_ports_json: const u8[:], svc_port_name: const u8[:], out: u8[>..]&) {
    let raw = addrs_buf[ep.address_start..ep.address_end];
    out.append("{\"apiVersion\":\"discovery.k8s.io/v1\",\"kind\":\"EndpointSlice\",\"metadata\":{\"name\":");
    json::format_string(out, slice_name);
    out.append(",\"namespace\":"); json::format_string(out, ep.ns[..]);
    out.append(",\"labels\":{\"kubernetes.io/service-name\":"); json::format_string(out, ep.name[..]);
    format(out, ",\"endpointslice.kubernetes.io/managed-by\":\"endpointslice-controller.k8s.io\"},\"resourceVersion\":\"", ep.version, "\"},\"addressType\":\"IPv4\",\"endpoints\":[");
    if raw.len >= 2 && raw[0] == '[' {
        var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let root, perr = json::parse(raw, nodes, jbuf);
        if perr.len == 0 && root {
            var cur = root.first; var idx: i64 = 0;
            while cur {
                var ep_ports: u8[>..] = [];
                let pn = json::member(cur, "ports");
                if pn { pod_wire::append_raw_json(pn, ep_ports, 0); }
                if ports_override.len == 0 || ep_ports[..] == ports_override {
                    let ip, ok = json::as_string(json::member(cur, "ip"));
                    let pod, _ = json::as_string(json::member(cur, "pod"));
                    let uid, _ = json::as_string(json::member(cur, "uid"));
                    if ok && ip.len > 0 {
                        if idx > 0 { out.push(','); }
                        out.append("{\"addresses\":["); json::format_string(out, ip);
                        out.append("],\"conditions\":{\"ready\":true}");
                        if pod.len > 0 {
                            out.append(",\"targetRef\":{\"kind\":\"Pod\",\"name\":"); json::format_string(out, pod);
                            out.append(",\"namespace\":"); json::format_string(out, ep.ns[..]);
                            if uid.len > 0 { out.append(",\"uid\":"); json::format_string(out, uid); }
                            out.push('}');
                        }
                        out.push('}');
                        idx += 1;
                    }
                }
                cur .= cur.next;
            }
        }
    }
    if ports_override.len > 2 {
        out.append("],\"ports\":");
        out.append(ports_override);
        out.push('}');
        return;
    }
    var wrote_ports = false;
    if svc_ports_json.len > 2 && svc_ports_json[0] == '[' {
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let pr, pe = json::parse(svc_ports_json, pn, pb);
        if pe.len == 0 && pr && pr.first {
            out.append("],\"ports\":[");
            var pi .= pr.first;
            var pcnt: i64 = 0;
            while pi {
                let pnm = pod_wire::field(pi, "name");
                let pproto_r = pod_wire::field(pi, "protocol");
                let pproto: const u8[:] = if pproto_r.len > 0 { pproto_r } else { "TCP" };
                let tp_v, tp_ok = json::as_i64(json::member(pi, "targetPort"));
                let sp_v, sp_ok = json::as_i64(json::member(pi, "port"));
                let eff_p: i64 = if tp_ok && tp_v > 0 { tp_v } else if sp_ok && sp_v > 0 { sp_v } else { ep.port };
                if pcnt > 0 { out.push(','); }
                out.append("{\"name\":"); json::format_string(out, pnm);
                out.append(",\"protocol\":"); json::format_string(out, pproto);
                format(out, ",\"port\":", eff_p, "}");
                pcnt += 1;
                pi .= pi.next;
            }
            out.append("]}");
            wrote_ports = pcnt > 0;
        }
    }
    if !wrote_ports {
        out.append("],\"ports\":[{\"name\":");
        json::format_string(out, svc_port_name);
        format(out, ",\"protocol\":\"TCP\",\"port\":", ep.port, "}]}");
    }
}

fn collect_endpoint_port_groups(ep: const apiserver_service::EndpointRecord&, addrs_buf: const u8[:],
                                groups_out: u8[..511][>..]&) {
    groups_out.clear();
    let raw = addrs_buf[ep.address_start..ep.address_end];
    if raw.len < 2 || raw[0] != '[' { return; }
    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let root, perr = json::parse(raw, nodes, jbuf);
    if perr.len != 0 || !root { return; }
    var cur = root.first;
    while cur {
        let pn = json::member(cur, "ports");
        if pn {
            var ep_ports: u8[>..] = [];
            pod_wire::append_raw_json(pn, ep_ports, 0);
            if ep_ports.len > 2 {
                var dup = false;
                for gi in groups_out.len {
                    if groups_out[gi][..] == ep_ports[..] { dup = true; break; }
                }
                if !dup && groups_out.len < 16 {
                    groups_out.push(kboot_ddd::clip(ep_ports[..], 511));
                }
            }
        }
        cur .= cur.next;
    }
}

fn format_endpoint_slice(ep: const apiserver_service::EndpointRecord&, addrs_buf: const u8[:], out: u8[>..]&, svc_ports_json: const u8[:] = "", svc_port_name: const u8[:] = "") {
    var groups: u8[..511][>..] = [];
    collect_endpoint_port_groups(ep, addrs_buf, groups);
    let po: const u8[:] = if groups.len == 1 { groups[0][..] } else { "" };
    format_endpoint_slice_group(ep, addrs_buf, str(ep.name[..], "-v4")[..], po, svc_ports_json, svc_port_name, out);
}

fn format_replicaset_from_dep(d: const workload_ctx::DeploymentAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"apps/v1\",\"kind\":\"ReplicaSet\",\"metadata\":{\"name\":");
    json::format_string(out, str(d.name[..], "-", d.template_hash[..])[..]);
    out.append(",\"namespace\":"); json::format_string(out, d.ns[..]);
    let rshash: const u8[:] = if d.template_hash.len > 0 { d.template_hash[..] } else { "v1" };
    out.append(",\"uid\":"); json::format_string(out, str("rs_", d.meta.id[..], "_", rshash)[..]);
    format(out, ",\"resourceVersion\":\"", d.meta.version, "\",\"creationTimestamp\":\"", timestamp(d.meta.created_at_ms),
           "\",\"labels\":{\"pod-template-hash\":");
    json::format_string(out, d.template_hash[..]);
    out.push(',');
    json::format_string(out, d.selector_key[..]); out.push(':'); json::format_string(out, d.selector_val[..]);
    format(out, "},\"annotations\":{\"deployment.kubernetes.io/revision\":\"", dep_revision_num(d),
           "\"},\"ownerReferences\":[{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"name\":");
    json::format_string(out, d.name[..]);
    out.append(",\"uid\":"); json::format_string(out, d.meta.id[..]);
    out.append(",\"controller\":true,\"blockOwnerDeletion\":true}]},\"spec\":{\"replicas\":");
    format(out, d.replicas, ",\"selector\":{\"matchLabels\":{\"pod-template-hash\":");
    json::format_string(out, d.template_hash[..]);
    out.push(',');
    json::format_string(out, d.selector_key[..]); out.push(':'); json::format_string(out, d.selector_val[..]);
    out.append("}},\"template\":{\"metadata\":{\"labels\":");
    var wrote_tl = false;
    if d.extra.len > 2 && find(d.extra[..], "\"templateLabels\":") >= 0 {
        var enodes: json::Node[>..] = [];
        var ebuf: u8[>..] = [];
        let eroot, eerr = json::parse(d.extra[..], enodes, ebuf);
        if eerr.len == 0 {
            let tl = json::member(eroot, "templateLabels");
            if tl && tl.first {
                out.append("{\"pod-template-hash\":");
                json::format_string(out, d.template_hash[..]);
                var lf .= tl.first;
                while lf {
                    let lv, lok = json::as_string(lf);
                    if lok && lf.key.len > 0 && lf.key != "pod-template-hash" {
                        out.push(',');
                        json::format_string(out, lf.key); out.push(':'); json::format_string(out, lv);
                    }
                    lf .= lf.next;
                }
                out.push('}');
                wrote_tl = true;
            }
        }
    }
    if !wrote_tl {
        out.append("{\"pod-template-hash\":");
        json::format_string(out, d.template_hash[..]);
        out.push(',');
        json::format_string(out, d.selector_key[..]); out.push(':'); json::format_string(out, d.selector_val[..]);
        out.push('}');
    }
    var tgp_rs: i64 = 30;
    if d.extra.len > 2 && find(d.extra[..], "\"terminationGracePeriodSeconds\":") >= 0 {
        var tn_rs: json::Node[>..] = []; var tb_rs: u8[>..] = [];
        let tr_rs, te_rs = json::parse(d.extra[..], tn_rs, tb_rs);
        if te_rs.len == 0 && tr_rs {
            let tv_rs, tok_rs = json::as_i64(json::member(tr_rs, "terminationGracePeriodSeconds"));
            if tok_rs && tv_rs >= 0 { tgp_rs = tv_rs; }
        }
    }
    format(out, "},\"spec\":{\"terminationGracePeriodSeconds\":", tgp_rs, ",\"containers\":[{\"name\":");
    json::format_string(out, pod_wire::container_name(d.extra[..])[..]);
    out.append(",\"image\":");
    json::format_string(out, d.image[..]);
    pod_wire::append_sources(d.configmap_ref[..], d.secret_ref[..], out);
    pod_wire::append_spec_tail(d.command[..], d.args[..], d.env_json[..], d.container_port, 0, d.security, d.extra[..], out);
    format(out, "}}},\"status\":{\"replicas\":", d.ready_replicas, ",\"fullyLabeledReplicas\":", d.ready_replicas,
           ",\"readyReplicas\":", d.ready_replicas, ",\"availableReplicas\":", d.ready_replicas,
           ",\"observedGeneration\":", d.observed_generation, "}}");
}

fn format_lease(l: const enterprise_service::LeaseRecord&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"coordination.k8s.io/v1\",\"kind\":\"Lease\",\"metadata\":{\"name\":");
    json::format_string(out, l.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, l.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, l.id[..]);
    format(out, ",\"resourceVersion\":\"", l.version, "\",\"creationTimestamp\":\"", timestamp(l.created_at_ms),
           "\"},\"spec\":{\"holderIdentity\":");
    json::format_string(out, l.holder_identity[..]);
    format(out, ",\"leaseDurationSeconds\":", l.lease_duration_seconds, ",\"leaseTransitions\":", l.lease_transitions);
    if l.acquire_time.len > 0 { out.append(",\"acquireTime\":"); json::format_string(out, l.acquire_time[..]); }
    if l.renew_time.len > 0 { out.append(",\"renewTime\":"); json::format_string(out, l.renew_time[..]); }
    out.append("}}");
}

fn format_lease_list(items: const enterprise_service::LeaseRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"coordination.k8s.io/v1\",\"kind\":\"LeaseList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_lease(items[i], out); }
    out.append("]}");
}

fn format_priority_class(p: const enterprise_service::PriorityClassRecord&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"scheduling.k8s.io/v1\",\"kind\":\"PriorityClass\",\"metadata\":{\"name\":");
    json::format_string(out, p.name[..]);
    out.append(",\"uid\":"); json::format_string(out, p.id[..]);
    format(out, ",\"resourceVersion\":\"", p.version, "\",\"creationTimestamp\":\"", timestamp(p.created_at_ms),
           "\"},\"value\":", p.value, ",\"globalDefault\":", if p.global_default { "true" } else { "false" }, ",\"description\":");
    json::format_string(out, p.description[..]);
    out.push('}');
}

fn format_priority_class_list(items: const enterprise_service::PriorityClassRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"scheduling.k8s.io/v1\",\"kind\":\"PriorityClassList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_priority_class(items[i], out); }
    out.append("]}");
}

fn format_ingress_class(ic: const enterprise_service::IngressClassRecord&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"networking.k8s.io/v1\",\"kind\":\"IngressClass\",\"metadata\":{\"name\":");
    json::format_string(out, ic.name[..]);
    out.append(",\"uid\":"); json::format_string(out, ic.id[..]);
    format(out, ",\"resourceVersion\":\"", ic.version, "\",\"creationTimestamp\":\"", timestamp(ic.created_at_ms), "\"");
    if ic.is_default { out.append(",\"annotations\":{\"ingressclass.kubernetes.io/is-default-class\":\"true\"}"); }
    out.append("},\"spec\":{\"controller\":");
    json::format_string(out, ic.controller[..]);
    out.append("}}");
}

fn format_ingress_class_list(items: const enterprise_service::IngressClassRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"networking.k8s.io/v1\",\"kind\":\"IngressClassList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_ingress_class(items[i], out); }
    out.append("]}");
}

fn format_api_service(a: const enterprise_service::ApiServiceRecord&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"apiregistration.k8s.io/v1\",\"kind\":\"APIService\",\"metadata\":{\"name\":");
    json::format_string(out, a.name[..]);
    out.append(",\"uid\":"); json::format_string(out, a.id[..]);
    format(out, ",\"resourceVersion\":\"", a.version, "\",\"creationTimestamp\":\"", timestamp(a.created_at_ms), "\"},\"spec\":{\"group\":");
    json::format_string(out, a.group_name[..]);
    out.append(",\"version\":"); json::format_string(out, a.api_version[..]);
    format(out, ",\"groupPriorityMinimum\":", a.group_priority, ",\"versionPriority\":", a.version_priority);
    if a.service_name.len > 0 {
        out.append(",\"service\":{\"namespace\":"); json::format_string(out, a.service_ns[..]);
        out.append(",\"name\":"); json::format_string(out, a.service_name[..]);
        format(out, ",\"port\":", a.service_port, "}");
    }
    out.append("},\"status\":{\"conditions\":[{\"type\":\"Available\",\"status\":\"True\",\"reason\":\"Passed\",\"message\":\"all checks passed\"}]}}");
}

fn format_api_service_list(items: const enterprise_service::ApiServiceRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"apiregistration.k8s.io/v1\",\"kind\":\"APIServiceList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_api_service(items[i], out); }
    out.append("]}");
}

fn format_runtime_class(r: const enterprise_service::RuntimeClassRecord&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"node.k8s.io/v1\",\"kind\":\"RuntimeClass\",\"metadata\":{\"name\":");
    json::format_string(out, r.name[..]);
    out.append(",\"uid\":"); json::format_string(out, r.id[..]);
    format(out, ",\"resourceVersion\":\"", r.version, "\",\"creationTimestamp\":\"", timestamp(r.created_at_ms), "\"},\"handler\":");
    json::format_string(out, r.handler[..]);
    out.push('}');
}

fn format_runtime_class_list(items: const enterprise_service::RuntimeClassRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"node.k8s.io/v1\",\"kind\":\"RuntimeClassList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_runtime_class(items[i], out); }
    out.append("]}");
}
