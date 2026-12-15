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
    out.append("{\"name\":\"namespaces\",\"singularName\":\"namespace\",\"shortNames\":[\"ns\"],\"namespaced\":false,\"kind\":\"Namespace\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"nodes\",\"singularName\":\"node\",\"shortNames\":[\"no\"],\"namespaced\":false,\"kind\":\"Node\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\"]},");
    out.append("{\"name\":\"pods\",\"singularName\":\"pod\",\"shortNames\":[\"po\"],\"namespaced\":true,\"kind\":\"Pod\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]},");
    out.append("{\"name\":\"pods/log\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"Pod\",\"verbs\":[\"get\"]},");
    out.append("{\"name\":\"pods/exec\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"PodExecOptions\",\"verbs\":[\"create\",\"get\"]},");
    out.append("{\"name\":\"pods/status\",\"singularName\":\"\",\"namespaced\":true,\"kind\":\"Pod\",\"verbs\":[\"get\",\"update\"]},");
    out.append("{\"name\":\"configmaps\",\"singularName\":\"configmap\",\"shortNames\":[\"cm\"],\"namespaced\":true,\"kind\":\"ConfigMap\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\"]},");
    out.append("{\"name\":\"secrets\",\"singularName\":\"secret\",\"namespaced\":true,\"kind\":\"Secret\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\"]},");
    out.append("{\"name\":\"services\",\"singularName\":\"service\",\"shortNames\":[\"svc\"],\"namespaced\":true,\"kind\":\"Service\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\"]},");
    out.append("{\"name\":\"endpoints\",\"singularName\":\"endpoints\",\"shortNames\":[\"ep\"],\"namespaced\":true,\"kind\":\"Endpoints\",\"verbs\":[\"get\",\"list\"]},");
    out.append("{\"name\":\"serviceaccounts\",\"singularName\":\"serviceaccount\",\"shortNames\":[\"sa\"],\"namespaced\":true,\"kind\":\"ServiceAccount\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"serviceaccounts/token\",\"singularName\":\"\",\"namespaced\":true,\"group\":\"authentication.k8s.io\",\"version\":\"v1\",\"kind\":\"TokenRequest\",\"verbs\":[\"create\"]},");
    out.append("{\"name\":\"persistentvolumeclaims\",\"singularName\":\"persistentvolumeclaim\",\"shortNames\":[\"pvc\"],\"namespaced\":true,\"kind\":\"PersistentVolumeClaim\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"persistentvolumes\",\"singularName\":\"persistentvolume\",\"shortNames\":[\"pv\"],\"namespaced\":false,\"kind\":\"PersistentVolume\",\"verbs\":[\"get\",\"list\",\"delete\"]},");
    out.append("{\"name\":\"resourcequotas\",\"singularName\":\"resourcequota\",\"shortNames\":[\"quota\"],\"namespaced\":true,\"kind\":\"ResourceQuota\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"events\",\"singularName\":\"event\",\"shortNames\":[\"ev\"],\"namespaced\":true,\"kind\":\"Event\",\"verbs\":[\"get\",\"list\"]}");
    out.append("]}");
}

fn format_apis_groups_with_crds(crds: const enterprise_ctx::CrdAggregate[:], out: u8[>..]&) {
    out.append("{\"kind\":\"APIGroupList\",\"apiVersion\":\"v1\",\"groups\":[");
    out.append("{\"name\":\"apps\",\"versions\":[{\"groupVersion\":\"apps/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"apps/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"batch\",\"versions\":[{\"groupVersion\":\"batch/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"batch/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"networking.k8s.io\",\"versions\":[{\"groupVersion\":\"networking.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"networking.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"storage.k8s.io\",\"versions\":[{\"groupVersion\":\"storage.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"storage.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"authorization.k8s.io\",\"versions\":[{\"groupVersion\":\"authorization.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"authorization.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"rbac.authorization.k8s.io\",\"versions\":[{\"groupVersion\":\"rbac.authorization.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"rbac.authorization.k8s.io/v1\",\"version\":\"v1\"}},");
    out.append("{\"name\":\"apiextensions.k8s.io\",\"versions\":[{\"groupVersion\":\"apiextensions.k8s.io/v1\",\"version\":\"v1\"}],\"preferredVersion\":{\"groupVersion\":\"apiextensions.k8s.io/v1\",\"version\":\"v1\"}}");
    for i in crds.len {
        let g = crds[i].group_name[..];
        let v = crds[i].api_version[..];
        out.append(",{\"name\":"); json::format_string(out, g);
        out.append(",\"versions\":[{\"groupVersion\":"); json::format_string(out, str(g, "/", v)[..]);
        out.append(",\"version\":"); json::format_string(out, v);
        out.append("}],\"preferredVersion\":{\"groupVersion\":"); json::format_string(out, str(g, "/", v)[..]);
        out.append(",\"version\":"); json::format_string(out, v);
        out.append("}}");
    }
    out.append("]}");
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
    out.append("{\"name\":\"daemonsets\",\"singularName\":\"daemonset\",\"shortNames\":[\"ds\"],\"namespaced\":true,\"kind\":\"DaemonSet\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\",\"watch\"]}");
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
    out.append("{\"name\":\"ingresses\",\"singularName\":\"ingress\",\"shortNames\":[\"ing\"],\"namespaced\":true,\"kind\":\"Ingress\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]},");
    out.append("{\"name\":\"networkpolicies\",\"singularName\":\"networkpolicy\",\"shortNames\":[\"netpol\"],\"namespaced\":true,\"kind\":\"NetworkPolicy\",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\"]}");
    out.append("]}");
}

fn format_storage_v1_resources(out: u8[>..]&) {
    out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":\"storage.k8s.io/v1\",\"resources\":[");
    out.append("{\"name\":\"storageclasses\",\"singularName\":\"storageclass\",\"shortNames\":[\"sc\"],\"namespaced\":false,\"kind\":\"StorageClass\",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]}");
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

fn format_namespace(ns: const cluster_ctx::NamespaceAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":");
    json::format_string(out, ns.name[..]);
    out.append(",\"uid\":");
    json::format_string(out, ns.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", ns.meta.version, "\",\"creationTimestamp\":\"", timestamp(ns.meta.created_at_ms), "\",\"labels\":{\"pod-security.kubernetes.io/enforce\":");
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
    out.append(",\"node-role.kubernetes.io/control-plane\":\"true\",\"k3s.io/runtime\":\"krun\"");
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
    out.push('}');
    out.append(",\"spec\":{\"unschedulable\":");
    out.append(if n.schedulable { "false" } else { "true" });
    if n.taints_json.len > 2 && n.taints_json[0] == '[' {
        out.append(",\"taints\":");
        out.append(n.taints_json[..]);
    }
    out.append("},\"status\":{\"conditions\":[{\"type\":\"Ready\",\"status\":");
    out.append(if n.ready { "\"True\"" } else { "\"False\"" });
    out.append(",\"reason\":\"KubeletReady\"}],\"addresses\":[{\"type\":\"InternalIP\",\"address\":");
    json::format_string(out, n.internal_ip[..]);
    if n.external_ip.len > 0 {
        out.append("},{\"type\":\"ExternalIP\",\"address\":");
        json::format_string(out, n.external_ip[..]);
    }
    out.append("},{\"type\":\"Hostname\",\"address\":");
    json::format_string(out, n.name[..]);
    format(out, "}],\"capacity\":{\"pods\":\"", n.capacity_pods, "\"},\"allocatable\":{\"pods\":\"",
           n.capacity_pods, "\"},\"nodeInfo\":{\"kubeletVersion\":");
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
    format(out, ",\"resourceVersion\":\"", p.meta.version, "\",\"creationTimestamp\":\"", timestamp(p.meta.created_at_ms), "\"");
    if p.deletion_timestamp_ms > 0 {
        format(out, ",\"deletionTimestamp\":\"", timestamp(p.deletion_timestamp_ms), "\"");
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
    if p.annotations_json.len > 2 {
        out.append(",\"annotations\":"); out.append(p.annotations_json[..]);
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
    pod_wire::append_sources(p.configmap_ref[..],p.secret_ref[..],out);
    pod_wire::append_execution(p.command[..],p.args[..],p.env_json[..],p.container_port,p.host_port,p.security,out);
    out.append("}]},\"status\":{\"phase\":");
    json::format_string(out, p.phase[..]);
    out.append(",\"podIP\":");
    json::format_string(out, p.pod_ip[..]);
    out.append(",\"hostIP\":\"127.0.0.1\",\"message\":");
    json::format_string(out, p.message[..]);
    let is_ready = p.phase[..] == "Running" && p.deletion_timestamp_ms == 0;
    out.append(",\"conditions\":[{\"type\":\"Ready\",\"status\":");
    out.append(if is_ready { "\"True\"" } else { "\"False\"" });
    out.append("},{\"type\":\"ContainersReady\",\"status\":");
    out.append(if is_ready { "\"True\"" } else { "\"False\"" });
    out.append("}],\"containerStatuses\":[{\"name\":\"main\",\"ready\":");
    out.append(if is_ready { "true" } else { "false" });
    format(out, ",\"restartCount\":", p.restart_count, ",\"image\":");
    json::format_string(out, p.image[..]);
    out.append(",\"containerID\":");
    var cid_uri: u8[>..] = [];
    if p.runtime_container_id.len > 0 {
        format(cid_uri, "krun://", p.runtime_container_id[..]);
    }
    json::format_string(out, cid_uri[..]);
    if is_ready {
        out.append(",\"state\":{\"running\":{}}");
    } else if p.phase[..] == "Succeeded" || p.phase[..] == "Failed" {
        format(out,",\"state\":{\"terminated\":{\"exitCode\":",p.exit_code,",\"reason\":");
        json::format_string(out,if p.exit_code == 0 { "Completed" } else { "Error" });
        out.append(",\"message\":");
        json::format_string(out,p.message[..]);
        out.append(",\"containerID\":");
        json::format_string(out,cid_uri[..]);
        out.append("}}");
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
    format(out, ",\"resourceVersion\":\"", d.meta.version, "\",\"generation\":", d.generation, ",\"creationTimestamp\":\"", timestamp(d.meta.created_at_ms), "\"}");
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
    pod_wire::append_sources(d.configmap_ref[..],d.secret_ref[..],out);
    pod_wire::append_execution(d.command[..],d.args[..],d.env_json[..],d.container_port,0,d.security,out);
    out.append("}]}}}");
    let unavail = if d.replicas > d.ready_replicas { d.replicas - d.ready_replicas } else { 0 };
    let is_avail = d.ready_replicas >= d.replicas && d.observed_generation >= d.generation;
    format(out, ",\"status\":{\"observedGeneration\":", d.observed_generation, ",\"replicas\":", d.replicas, ",\"updatedReplicas\":", d.ready_replicas, ",\"readyReplicas\":", d.ready_replicas, ",\"availableReplicas\":", d.ready_replicas, ",\"unavailableReplicas\":", unavail, ",\"conditions\":[{\"type\":\"Available\",\"status\":");
    out.append(if is_avail { "\"True\"" } else { "\"False\"" });
    out.append(",\"reason\":\"MinimumReplicasAvailable\"},{\"type\":\"Progressing\",\"status\":\"True\",\"reason\":\"NewReplicaSetAvailable\"}]}}");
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
    format(out, ",\"resourceVersion\":\"", cm.meta.version, "\",\"creationTimestamp\":\"", timestamp(cm.meta.created_at_ms), "\"},\"immutable\":");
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
    format(out, ",\"resourceVersion\":\"", s.meta.version, "\",\"creationTimestamp\":\"", timestamp(s.meta.created_at_ms), "\"},\"type\":");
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
    format(out, ",\"resourceVersion\":\"", s.meta.version, "\",\"creationTimestamp\":\"", timestamp(s.meta.created_at_ms), "\"");
    append_metadata(out, s.labels_json[..], s.annotations_json[..]);
    format(out, "}");
    out.append(",\"spec\":{\"type\":");
    json::format_string(out, s.service_type[..]);
    out.append(",\"clusterIP\":");
    json::format_string(out, s.cluster_ip[..]);
    out.append(",\"selector\":{");
    json::format_string(out, s.selector_key[..]);
    out.push(':');
    json::format_string(out, s.selector_val[..]);
    out.append("},\"ports\":[{");
    if s.port_name.len > 0 {
        out.append("\"name\":");
        json::format_string(out, s.port_name[..]);
        out.push(',');
    }
    format(out, "\"protocol\":\"TCP\",\"port\":", s.port, ",\"targetPort\":", s.target_port);
    if s.node_port > 0 {
        format(out, ",\"nodePort\":", s.node_port);
    }
    out.append("}]}");
    if s.service_type[..] == "LoadBalancer" {
        out.append(",\"status\":{\"loadBalancer\":{\"ingress\":[{\"ip\":\"127.0.0.1\"}]}}");
    } else {
        out.append(",\"status\":{\"loadBalancer\":{}}");
    }
    out.push('}');
}

fn format_service_list(items: const config_ctx::ServiceAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_service(items[i], out);
    }
    out.append("]}");
}

fn format_endpoints(ep: const apiserver_service::EndpointRecord&, addresses: const u8[:], out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Endpoints\",\"metadata\":{\"name\":");
    json::format_string(out, ep.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, ep.ns[..]);
    format(out, ",\"resourceVersion\":\"", ep.version, "\"},\"subsets\":[{\"addresses\":");
    out.append(addresses[ep.address_start..ep.address_end]);
    format(out, ",\"ports\":[{\"port\":", ep.port, ",\"protocol\":\"TCP\"}]}]}");
}

fn format_endpoints_list(items: const apiserver_service::EndpointRecord[:], addresses: const u8[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"EndpointsList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_endpoints(items[i], addresses, out);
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
    format(out, ",\"resourceVersion\":\"", d.meta.version, "\",\"creationTimestamp\":\"", timestamp(d.meta.created_at_ms), "\"");
    append_metadata(out, d.labels_json[..], d.annotations_json[..]);
    out.append("},\"spec\":{");
    append_template(d.image[..],d.command[..],d.args[..],d.env_json[..],d.container_port,d.security,out);
    format(out, "},\"status\":{\"desiredNumberScheduled\":", d.desired_scheduled, ",\"currentNumberScheduled\":", d.desired_scheduled, ",\"numberReady\":", d.ready_count, "}}");
}

fn format_daemonset_list(items: const enterprise_ctx::DaemonSetAggregate[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSetList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len { if i > 0 { out.push(','); } format_daemonset(items[i], out); }
    out.append("]}");
}

fn format_job(j: const enterprise_ctx::JobAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"batch/v1\",\"kind\":\"Job\",\"metadata\":{\"name\":");
    json::format_string(out, j.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, j.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, j.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", j.meta.version, "\",\"creationTimestamp\":\"", timestamp(j.meta.created_at_ms), "\"},\"spec\":{\"completions\":", j.completions, ",\"parallelism\":", j.parallelism, ",\"backoffLimit\":", j.backoff_limit, ",");
    append_template(j.image[..],j.command[..],j.args[..],j.env_json[..],0,j.security,out);
    format(out, "},\"status\":{\"active\":", j.active, ",\"succeeded\":", j.succeeded, ",\"failed\":", j.failed);
    if j.status[..] == "Complete" { out.append(",\"conditions\":[{\"type\":\"Complete\",\"status\":\"True\"}]"); }
    else if j.status[..] == "Failed" { out.append(",\"conditions\":[{\"type\":\"Failed\",\"status\":\"True\"}]"); }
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
    out.append("}}}}");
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
    out.append(",\"served\":true,\"storage\":true}]}}");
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
    out.append(",\"namespace\":"); json::format_string(out, o.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, o.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", o.meta.version, "\",\"creationTimestamp\":\"", timestamp(o.meta.created_at_ms), "\"},\"spec\":");
    if o.spec_json.len >= 2 && o.spec_json[0] == '{' { out.append(o.spec_json[..]); } else { out.append("{}"); }
    out.push('}');
}

fn format_event_list(items: const enterprise_ctx::K8sEventRecord[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"EventList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        let e = items[i];
        out.append("{\"apiVersion\":\"v1\",\"kind\":\"Event\",\"metadata\":{\"name\":");
        json::format_string(out, e.id[..]);
        out.append(",\"namespace\":"); json::format_string(out, e.ns[..]);
        out.append("},\"involvedObject\":{\"kind\":"); json::format_string(out, e.involved_kind[..]);
        out.append(",\"name\":"); json::format_string(out, e.involved_name[..]);
        out.append("},\"reason\":"); json::format_string(out, e.reason[..]);
        out.append(",\"message\":"); json::format_string(out, e.message[..]);
        out.append(",\"type\":"); json::format_string(out, e.event_type[..]);
        format(out, ",\"count\":", e.count, "}");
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
        json::format_string(out, "v1.37.9+k3s1"); out.push(',');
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
        if s.node_port > 0 { format(ps, s.port, ":", s.node_port, "/TCP"); }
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

fn append_metadata(out: u8[>..]&, labels: const u8[:], annotations: const u8[:]) {
    if labels.len > 2 { out.append(",\"labels\":"); out.append(labels); }
    if annotations.len > 2 { out.append(",\"annotations\":"); out.append(annotations); }
}
