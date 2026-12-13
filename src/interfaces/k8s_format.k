// Interfaces Layer: Authentic Kubernetes v1 & apps/v1 JSON Serializers (kubectl v1.37.0 compatible)

namespace k8s_format;

import std;
import json;
import base64;
import kboot_ddd;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;
import src.domain.config_ctx;
import src.application.apiserver_service;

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
        else if code == 409 { "Conflict" }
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
    out.append("{\"name\":\"namespaces\",\"singularName\":\"namespace\",\"namespaced\":false,\"kind\":\"Namespace\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"nodes\",\"singularName\":\"node\",\"namespaced\":false,\"kind\":\"Node\",\"verbs\":[\"get\",\"list\",\"create\",\"update\"]},");
    out.append("{\"name\":\"pods\",\"singularName\":\"pod\",\"namespaced\":true,\"kind\":\"Pod\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"pods/log\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"Pod\",\"verbs\":[\"get\"]},");
    out.append("{\"name\":\"pods/status\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"Pod\",\"verbs\":[\"get\",\"update\"]},");
    out.append("{\"name\":\"configmaps\",\"singularName\":\"configmap\",\"namespaced\":true,\"kind\":\"ConfigMap\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"delete\"]},");
    out.append("{\"name\":\"secrets\",\"singularName\":\"secret\",\"namespaced\":true,\"kind\":\"Secret\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"services\",\"singularName\":\"service\",\"namespaced\":true,\"kind\":\"Service\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"endpoints\",\"singularName\":\"endpoints\",\"namespaced\":true,\"kind\":\"Endpoints\",\"verbs\":[\"get\",\"list\"]}");
    out.append("]}");
}

fn format_apis_groups(out: u8[>..]&) {
    out.append("{\"kind\":\"APIGroupList\",\"apiVersion\":\"v1\",\"groups\":[{\"name\":\"apps\",\"versions\":[{\"groupVersion\":\"apps/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"apps/v1\",\"version\":\"v1\"}}]}");
}

fn format_apps_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"apps/v1\",\"resources\":[");
    out.append("{\"name\":\"deployments\",\"singularName\":\"deployment\",\"namespaced\":true,\"kind\":\"Deployment\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\"]},");
    out.append("{\"name\":\"deployments/scale\",\"singularName\":\"\",\"namespaced\":true,\"group\":\"autoscaling\",\"version\":\"v1\",\"kind\":\"Scale\",\"verbs\":[\"get\",\"update\",\"patch\"]}");
    out.append("]}");
}

fn format_namespace(ns: const cluster_ctx::NamespaceAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":");
    json::format_string(out, ns.name[..]);
    out.append(",\"uid\":");
    json::format_string(out, ns.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", ns.meta.version, "\",\"creationTimestamp\":\"2026-12-13T00:00:00Z\",\"labels\":{\"pod-security.kubernetes.io/enforce\":");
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

fn format_node(n: const cluster_ctx::NodeAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":");
    json::format_string(out, n.name[..]);
    out.append(",\"uid\":");
    json::format_string(out, n.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", n.meta.version, "\",\"creationTimestamp\":\"2026-12-13T00:00:00Z\",\"labels\":{\"kubernetes.io/os\":\"linux\",\"kubernetes.io/arch\":");
    json::format_string(out, n.arch[..]);
    out.append(",\"node-role.kubernetes.io/control-plane\":\"true\",\"kk3s.io/runtime\":\"kiri\"}}");
    out.append(",\"spec\":{\"unschedulable\":");
    out.append(if n.schedulable { "false" } else { "true" });
    out.append("},\"status\":{\"conditions\":[{\"type\":\"Ready\",\"status\":");
    out.append(if n.ready { "\"True\"" } else { "\"False\"" });
    out.append(",\"reason\":\"KubeletReady\"}],\"addresses\":[{\"type\":\"InternalIP\",\"address\":");
    json::format_string(out, n.internal_ip[..]);
    out.append("},{\"type\":\"Hostname\",\"address\":");
    json::format_string(out, n.name[..]);
    out.append("}],\"capacity\":{\"pods\":\"110\"},\"allocatable\":{\"pods\":\"110\"},\"nodeInfo\":{\"kubeletVersion\":");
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

fn format_pod(p: const workload_ctx::PodAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":");
    json::format_string(out, p.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, p.ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, p.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", p.meta.version, "\",\"creationTimestamp\":\"2026-12-13T00:00:00Z\"");
    if p.deletion_timestamp_ms > 0 {
        out.append(",\"deletionTimestamp\":\"2026-12-13T00:00:01Z\"");
    }
    if p.finalizer.len > 0 {
        out.append(",\"finalizers\":[");
        json::format_string(out, p.finalizer[..]);
        out.push(']');
    }
    if p.labels_json.len >= 2 && p.labels_json[0] == '{' {
        out.append(",\"labels\":");
        out.append(p.labels_json[..]);
    }
    if p.owner_uid.len > 0 {
        out.append(",\"ownerReferences\":[{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"uid\":");
        json::format_string(out, p.owner_uid[..]);
        out.append("}]");
    }
    out.append("},\"spec\":{\"nodeName\":");
    json::format_string(out, p.node_name[..]);
    out.append(",\"restartPolicy\":");
    json::format_string(out, p.restart_policy[..]);
    out.append(",\"containers\":[{\"name\":\"main\",\"image\":");
    json::format_string(out, p.image[..]);
    if p.container_port > 0 {
        format(out, ",\"ports\":[{\"containerPort\":", p.container_port, "}]");
    }
    out.append("}]},\"status\":{\"phase\":");
    json::format_string(out, p.phase[..]);
    out.append(",\"podIP\":");
    json::format_string(out, p.pod_ip[..]);
    out.append(",\"message\":");
    json::format_string(out, p.message[..]);
    let is_ready = p.phase[..] == "Running" && p.deletion_timestamp_ms == 0;
    out.append(",\"containerStatuses\":[{\"name\":\"main\",\"ready\":");
    out.append(if is_ready { "true" } else { "false" });
    format(out, ",\"restartCount\":", p.restart_count, ",\"image\":");
    json::format_string(out, p.image[..]);
    out.append(",\"containerID\":");
    var cid_uri: u8[>..] = [];
    if p.kiri_container_id.len > 0 {
        format(cid_uri, "kiri://", p.kiri_container_id[..]);
    }
    json::format_string(out, cid_uri[..]);
    if is_ready {
        out.append(",\"state\":{\"running\":{\"startedAt\":\"2026-12-13T00:00:00Z\"}}");
    }
    out.append("}]}}");
}

fn format_pod_list(items: const workload_ctx::PodAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_pod(items[i], out);
    }
    out.append("]}");
}

fn format_deployment(d: const workload_ctx::DeploymentAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"metadata\":{\"name\":");
    json::format_string(out, d.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, d.ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, d.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", d.meta.version, "\",\"generation\":", d.generation, ",\"creationTimestamp\":\"2026-12-13T00:00:00Z\"}");
    format(out, ",\"spec\":{\"replicas\":", d.replicas, ",\"selector\":{\"matchLabels\":{");
    json::format_string(out, d.selector_key[..]);
    out.push(':');
    json::format_string(out, d.selector_val[..]);
    out.append("}},\"template\":{\"metadata\":{\"labels\":{");
    json::format_string(out, d.selector_key[..]);
    out.push(':');
    json::format_string(out, d.selector_val[..]);
    out.append("}},\"spec\":{\"containers\":[{\"name\":\"main\",\"image\":");
    json::format_string(out, d.image[..]);
    out.append("}]}}}");
    format(out, ",\"status\":{\"observedGeneration\":", d.observed_generation, ",\"replicas\":", d.replicas, ",\"readyReplicas\":", d.ready_replicas, ",\"availableReplicas\":", d.ready_replicas, "}}");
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
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":");
    json::format_string(out, cm.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, cm.ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, cm.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", cm.meta.version, "\",\"creationTimestamp\":\"2026-12-13T00:00:00Z\"},\"immutable\":");
    out.append(if cm.immutable { "true" } else { "false" });
    out.append(",\"data\":");
    out.append(cm.data_json[..]);
    out.push('}');
}

fn format_configmap_list(items: const config_ctx::ConfigMapAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMapList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_configmap(items[i], out);
    }
    out.append("]}");
}

fn format_secret(s: const config_ctx::SecretAggregate&, data_json: const u8[:], out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"name\":");
    json::format_string(out, s.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, s.ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, s.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", s.meta.version, "\",\"creationTimestamp\":\"2026-12-13T00:00:00Z\"},\"type\":");
    json::format_string(out, s.secret_type[..]);
    out.append(",\"data\":{");
    if data_json.len >= 2 && data_json[0] == '{' {
        var r = json::reader(data_json);
        var scratch: u8[>..] = [];
        var cnt: i64 = 0;
        json::each_member(r) { key =>
            scratch.clear();
            let val = json::read_string(r, scratch);
            if key.len > 0 {
                if cnt > 0 { out.push(','); }
                json::format_string(out, key);
                out.push(':');
                var b64: u8[>..] = [];
                base64::encode(b64, val);
                json::format_string(out, b64[..]);
                cnt += 1;
            }
        }
    }
    out.append("}}");
}

fn format_service(s: const config_ctx::ServiceAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Service\",\"metadata\":{\"name\":");
    json::format_string(out, s.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, s.ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, s.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", s.meta.version, "\",\"creationTimestamp\":\"2026-12-13T00:00:00Z\"}");
    out.append(",\"spec\":{\"type\":");
    json::format_string(out, s.service_type[..]);
    out.append(",\"clusterIP\":");
    json::format_string(out, s.cluster_ip[..]);
    out.append(",\"selector\":{");
    json::format_string(out, s.selector_key[..]);
    out.push(':');
    json::format_string(out, s.selector_val[..]);
    format(out, "},\"ports\":[{\"protocol\":\"TCP\",\"port\":", s.port, ",\"targetPort\":", s.target_port, "}]}}");
}

fn format_service_list(items: const config_ctx::ServiceAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_service(items[i], out);
    }
    out.append("]}");
}

fn format_endpoints(ep: const apiserver_service::EndpointRecord&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Endpoints\",\"metadata\":{\"name\":");
    json::format_string(out, ep.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, ep.ns[..]);
    format(out, ",\"resourceVersion\":\"", ep.version, "\"},\"subsets\":[{\"addresses\":");
    out.append(ep.addresses_json[..]);
    format(out, ",\"ports\":[{\"port\":", ep.port, ",\"protocol\":\"TCP\"}]}]}");
}

fn format_endpoints_list(items: const apiserver_service::EndpointRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"EndpointsList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_endpoints(items[i], out);
    }
    out.append("]}");
}
