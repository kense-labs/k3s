// Unit Tests: KK3s Pure DDD Domain Layer & Authenticated Secret Cipher

import std;
import kboot_ddd;
import kk3s from "..";
import kk3s.src.domain.cluster_ctx;
import kk3s.src.domain.workload_ctx;
import kk3s.src.domain.config_ctx;
import kk3s.src.domain.runtime_ctx;
import kk3s.src.infrastructure.secret_cipher;

fn test_cluster_ctx() {
    assert(cluster_ctx::dns_label_valid("kk3s-node-1"));
    assert(!cluster_ctx::dns_label_valid("-bad"));
    assert(!cluster_ctx::dns_label_valid("BAD"));
    assert(!cluster_ctx::dns_label_valid(""));

    let corr = kboot_ddd::correlation_new("user", "tester", "cluster");
    var evs = kboot_ddd::EventCollector { .. };
    var ns, err = cluster_ctx::namespace_create("prod", "restricted", evs, corr);
    assert(!kboot_ddd::is_err(err) && ns.name[..] == "prod" && ns.psa_enforce[..] == "restricted");
    assert(evs.records.len == 1 && cluster_ctx::spec_namespace_active(ns).satisfied);

    var sys_ns = cluster_ctx::NamespaceAggregate { name: "kube-system", phase: "Active", .. };
    assert(kboot_ddd::is_err(cluster_ctx::namespace_mark_terminating(sys_ns, evs, corr)));

    assert(!kboot_ddd::is_err(cluster_ctx::namespace_mark_terminating(ns, evs, corr)));
    assert(!cluster_ctx::spec_namespace_active(ns).satisfied);

    var node, nerr = cluster_ctx::node_register("node-a", "10.0.0.1", "kiri://0.1", "arm64", 10000, 1000, evs, corr);
    assert(!kboot_ddd::is_err(nerr));
    assert(cluster_ctx::spec_node_schedulable(node, 0, 5000).satisfied);
    assert(!cluster_ctx::spec_node_schedulable(node, 110, 5000).satisfied);
    assert(!cluster_ctx::spec_node_schedulable(node, 0, 15000).satisfied);
    assert(cluster_ctx::node_expire_if_stale(node, 15000, evs, corr) && !node.ready);

    assert(cluster_ctx::policy_can_access("system:masters", "DELETE", "secrets"));
    assert(cluster_ctx::policy_can_access("viewer", "GET", "pods"));
    assert(!cluster_ctx::policy_can_access("viewer", "GET", "secrets"));
    assert(!cluster_ctx::policy_can_access("viewer", "DELETE", "pods"));
}

fn test_workload_ctx() {
    let corr = kboot_ddd::correlation_new("user", "tester", "prod");
    var evs = kboot_ddd::EventCollector { .. };
    let ns, _ = cluster_ctx::namespace_create("prod", "restricted", evs, corr);
    let node, _ = cluster_ctx::node_register("node-1", "127.0.0.1", "kiri://0.1", "arm64", 30000, 1000, evs, corr);

    let bad_priv = workload_ctx::PodSecurityPosture { privileged: true, run_as_non_root: true, .. };
    let _, e1 = workload_ctx::pod_create(ns, "p1", "alpine:3.10", "", "", "{}", "{}", "", "", 0, 0, "Always", "", bad_priv, evs, corr);
    assert(kboot_ddd::is_err(e1));

    let bad_root = workload_ctx::PodSecurityPosture { run_as_non_root: false, .. };
    let _, e2 = workload_ctx::pod_create(ns, "p1", "alpine:3.10", "", "", "{}", "{}", "", "", 0, 0, "Always", "", bad_root, evs, corr);
    assert(kboot_ddd::is_err(e2));

    let good_posture = workload_ctx::PodSecurityPosture { run_as_non_root: true, allow_priv_esc: false, .. };
    var pod, e3 = workload_ctx::pod_create(ns, "web", "alpine:3.10", "/bin/sh", "echo hi", "{}", "{\"app\":\"web\"}", "", "", 80, 0, "Always", "", good_posture, evs, corr);
    assert(!kboot_ddd::is_err(e3) && pod.phase[..] == "Pending" && pod.finalizer[..] == workload_ctx::FINALIZER_KIRI);

    assert(!kboot_ddd::is_err(workload_ctx::pod_schedule(pod, node, 0, 2000, evs, corr)));
    assert(pod.phase[..] == "Scheduled" && pod.node_name[..] == "node-1");
    assert(kboot_ddd::is_err(workload_ctx::pod_schedule(pod, node, 1, 2000, evs, corr)));

    assert(!kboot_ddd::is_err(workload_ctx::pod_mark_running(pod, "kiri_ctr_123", "10.42.0.5", evs, corr)));
    assert(pod.phase[..] == "Running" && pod.kiri_container_id[..] == "kiri_ctr_123");

    assert(!kboot_ddd::is_err(workload_ctx::pod_request_delete(pod, 3000, evs, corr)));
    assert(pod.phase[..] == "Terminating" && !workload_ctx::pod_can_purge(pod));
    assert(kboot_ddd::is_err(workload_ctx::pod_mark_running(pod, "zombie_ctr", "10.42.0.9", evs, corr)));

    let ok_fail, efail = workload_ctx::pod_complete_cleanup(pod, false, evs, corr);
    assert(!ok_fail && kboot_ddd::is_err(efail) && !workload_ctx::pod_can_purge(pod));

    let ok_done, edone = workload_ctx::pod_complete_cleanup(pod, true, evs, corr);
    assert(ok_done && !kboot_ddd::is_err(edone) && workload_ctx::pod_can_purge(pod));
}

fn test_config_and_secret_cipher() {
    let corr = kboot_ddd::correlation_new("user", "tester", "default");
    var evs = kboot_ddd::EventCollector { .. };
    let ns, _ = cluster_ctx::namespace_create("app", "baseline", evs, corr);

    var cm, cerr = config_ctx::configmap_create(ns, "cfg1", "{\"K\":\"V1\"}", true, evs, corr);
    assert(!kboot_ddd::is_err(cerr) && cm.immutable);
    assert(kboot_ddd::is_err(config_ctx::configmap_update(cm, "{\"K\":\"V2\"}", true, evs, corr)));

    let key = "0123456789abcdef0123456789abcdef";
    let wrong_key = "ffffffffffffffffffffffffffffffff";
    let pt = "{\"API_KEY\":\"super-secret-value-42\"}";
    var env_blob: u8[>..] = [];
    assert(!kboot_ddd::is_err(secret_cipher::encrypt_secret(key, "k1", pt, env_blob)));
    assert(starts_with(env_blob[..], "kk3s:enc:v1:k1:"));
    assert(find(env_blob[..], "super-secret-value-42") < 0);

    var tampered = str(env_blob[..]);
    tampered[20] = if tampered[20] == 'a' { 'b' } else { 'a' };
    var dec: u8[>..] = str("untouched");
    assert(kboot_ddd::is_err(secret_cipher::decrypt_secret(key, "k1", tampered[..], dec)) && dec[..] == "untouched");
    assert(kboot_ddd::is_err(secret_cipher::decrypt_secret(wrong_key, "k1", env_blob[..], dec)) && dec[..] == "untouched");
    assert(!kboot_ddd::is_err(secret_cipher::decrypt_secret(key, "k1", env_blob[..], dec)) && dec[..] == pt);

    let _, eplain = config_ctx::secret_create_encrypted(ns, "s1", "Opaque", pt, "k1", evs, corr);
    assert(kboot_ddd::is_err(eplain));
    let sec, esec = config_ctx::secret_create_encrypted(ns, "s1", "Opaque", env_blob[..], "k1", evs, corr);
    assert(!kboot_ddd::is_err(esec) && sec.name[..] == "s1");

    var ip0: u8[>..] = []; var ip1: u8[>..] = []; var ip2: u8[>..] = [];
    assert(config_ctx::cluster_ip_for_slot(0, ip0) && ip0[..] == "10.43.0.1");
    assert(config_ctx::cluster_ip_for_slot(1, ip1) && ip1[..] == "10.43.0.10");
    assert(config_ctx::cluster_ip_for_slot(2, ip2) && ip2[..] == "10.43.0.11");
}

fn test_runtime_ctx() {
    let corr = kboot_ddd::correlation_new("user", "tester", "default");
    var evs = kboot_ddd::EventCollector { .. };
    let ns, _ = cluster_ctx::namespace_create("demo", "baseline", evs, corr);
    let posture = workload_ctx::PodSecurityPosture { .. };
    let pod, _ = workload_ctx::pod_create(ns, "api", "alpine:3.10", "/bin/sh", "echo hello", "{\"A\":\"1\"}", "{}", "", "", 8080, 18080, "Always", "", posture, evs, corr);

    var cname: u8[>..] = [];
    assert(runtime_ctx::kiri_container_name(pod, cname));
    assert(starts_with(cname[..], "kk3s_demo_api_"));
    assert(runtime_ctx::is_kk3s_owned_container(cname[..]));
    assert(!runtime_ctx::is_kk3s_owned_container("my-user-nginx"));
    assert(!runtime_ctx::is_kk3s_owned_container("kiri-plugin-dns"));

    var body: u8[>..] = [];
    assert(!kboot_ddd::is_err(runtime_ctx::build_kiri_create_body(pod, "{\"CM\":\"yes\"}", "{\"SEC\":\"ok\"}", body)));
    assert(find(body[..], "\"Image\":\"alpine:3.10\"") >= 0);
    assert(find(body[..], "\"CM=yes\"") >= 0 && find(body[..], "\"SEC=ok\"") >= 0 && find(body[..], "\"A=1\"") >= 0);
    assert(find(body[..], "\"kk3s.io/managed-by\":\"kk3s\"") >= 0);
    assert(find(body[..], "\"HostPort\":\"18080\"") >= 0);
}

fn main() {
    test_cluster_ctx();
    test_workload_ctx();
    test_config_and_secret_cipher();
    test_runtime_ctx();
    print("test_domain OK");
}
