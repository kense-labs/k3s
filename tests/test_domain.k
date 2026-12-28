// Unit Tests: K3s Pure DDD Domain Layer & Authenticated Secret Cipher

import std;
import kboot_auth;
import crypto_tls;
import kboot_ddd;
import k3s from "..";
import k3s.src.domain.cluster_ctx;
import k3s.src.domain.raft_ctx;
import k3s.src.domain.workload_ctx;
import k3s.src.domain.config_ctx;
import k3s.src.domain.enterprise_ctx;
import k3s.src.domain.runtime_ctx;
import k3s.src.infrastructure.cri_runtime;
import k3s.src.infrastructure.secret_cipher;

fn test_cluster_ctx() {
    assert(cluster_ctx::heartbeat_wait_ms(-1) == 0);
    assert(cluster_ctx::heartbeat_wait_ms(4000) == 8500);
    assert(cluster_ctx::heartbeat_wait_ms(11500) == 8500);
    assert(cluster_ctx::heartbeat_wait_ms(11501) == 8499);
    assert(cluster_ctx::heartbeat_wait_ms(19999) == 1);
    assert(cluster_ctx::heartbeat_wait_ms(20000) == 0);
    assert(cluster_ctx::heartbeat_wait_ms(20001) == 0);
    assert(raft_ctx::pair_indexes(0, 2, 3));
    assert(raft_ctx::pair_indexes(1, 2, 3));
    assert(!raft_ctx::pair_indexes(0, 0, 3));
    assert(!raft_ctx::pair_indexes(-1, 1, 3));
    assert(!raft_ctx::pair_indexes(1, 3, 3));
    assert(!raft_ctx::pair_indexes(0, 1, 2));
    assert(!config_ctx::stream_body_started(16777217, 0));
    assert(config_ctx::stream_body_started(16777217, 1));
    assert(config_ctx::stream_body_started(16777217, 16777217));
    assert(!config_ctx::stream_body_started(16777217, 16777218));
    assert(config_ctx::pool_frontend(true, 30000, 31000) == 30000);
    assert(config_ctx::pool_frontend(true, 32767, 31000) == 32767);
    assert(config_ctx::pool_frontend(true, 80, 31000) == 31000);
    assert(config_ctx::pool_frontend(false, 30000, 31000) == 31000);
    assert(enterprise_ctx::job_cancelled_pod(1, true, true));
    assert(!enterprise_ctx::job_cancelled_pod(0, true, true));
    assert(!enterprise_ctx::job_cancelled_pod(1, false, true));
    assert(!enterprise_ctx::job_cancelled_pod(1, true, false));
    assert(raft_ctx::tick_image_covered(3,3,7,7,9,9,9,64));
    assert(!raft_ctx::tick_image_covered(0,3,7,7,9,9,9,64));
    assert(!raft_ctx::tick_image_covered(2,3,7,7,9,9,9,64));
    assert(!raft_ctx::tick_image_covered(3,3,8,7,9,9,9,64));
    assert(!raft_ctx::tick_image_covered(3,3,7,7,9,8,9,64));
    assert(!raft_ctx::tick_image_covered(3,3,7,7,9,9,10,64));
    assert(!raft_ctx::tick_image_covered(3,3,7,7,9,9,9,0));
    assert(raft_ctx::lease_window_safe(5000, 10000, 100));
    assert(!raft_ctx::lease_window_safe(10000, 10000, 100));
    assert(cluster_ctx::node_role_valid(cluster_ctx::NODE_ROLE_CONTROL_PLANE));
    assert(cluster_ctx::node_role_valid(cluster_ctx::NODE_ROLE_WORKER));
    assert(!cluster_ctx::node_role_valid("control-plane"));
    assert(cluster_ctx::node_role_is_control_plane(cluster_ctx::NODE_ROLE_CONTROL_PLANE));
    assert(!cluster_ctx::node_role_is_control_plane(cluster_ctx::NODE_ROLE_WORKER));

    assert(cluster_ctx::dns_label_valid("k3s-node-1"));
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

    var node, nerr = cluster_ctx::node_register("node-a", "10.0.0.1", "krun://0.1", "arm64", 10000, 1000, evs, corr, true);
    assert(!kboot_ddd::is_err(nerr));
    assert(node.node_role[..] == cluster_ctx::NODE_ROLE_WORKER);
    let cp_node, cp_err = cluster_ctx::node_register("node-cp", "10.0.0.2", "krun://0.1", "arm64", 10000, 1000, evs, corr, true, cluster_ctx::NODE_ROLE_CONTROL_PLANE);
    assert(!kboot_ddd::is_err(cp_err) && cp_node.node_role[..] == cluster_ctx::NODE_ROLE_CONTROL_PLANE);
    let _, bad_role = cluster_ctx::node_register("node-bad-role", "10.0.0.3", "krun://0.1", "arm64", 10000, 1000, evs, corr, true, "control-plane");
    assert(kboot_ddd::is_err(bad_role));
    assert(cluster_ctx::spec_node_schedulable(node, 0, 5000).satisfied);
    assert(!cluster_ctx::spec_node_schedulable(node, 110, 5000).satisfied);
    assert(!cluster_ctx::spec_node_schedulable(node, 0, 15000).satisfied);
    assert(cluster_ctx::node_expire_if_stale(node, 15000, evs, corr) && !node.ready);

    assert(cluster_ctx::policy_can_access("system:masters", "DELETE", "secrets"));
    assert(cluster_ctx::policy_can_access("viewer", "GET", "pods"));
    assert(!cluster_ctx::policy_can_access("viewer", "GET", "secrets"));
    assert(!cluster_ctx::policy_can_access("viewer", "DELETE", "pods"));
}

fn test_first_container_observation() {
    let corr = kboot_ddd::correlation_new("kubelet", "node-1", "default");
    let cid = "0123456789abcdef0123456789abcdef";
    let scheduled = workload_ctx::PodAggregate { phase: "Scheduled", node_name: "node-1", restart_policy: "Never", .. };
    for code in [0,7,137] {
        var pod = scheduled;
        var evs = kboot_ddd::EventCollector { .. };
        let state = runtime_ctx::ContainerState { status: "exited", exit_code: code, .. };
        let phase,ec,msg = runtime_ctx::observation(true,state,"",true);
        assert(!kboot_ddd::is_err(workload_ctx::pod_observe(pod,phase,cid,"",ec,msg,evs,corr)));
        assert(pod.phase[..] == (if code == 0 { "Succeeded" } else { "Failed" }));
        assert(pod.runtime_container_id[..] == cid && pod.exit_code == code && pod.meta.version == scheduled.meta.version + 1);
        assert(evs.records.len == 1 && evs.records[0].event_type[..] == "workload.pod.exited");
        assert(kboot_ddd::is_err(workload_ctx::pod_observe(pod,phase,cid,"",ec,msg,evs,corr)));
        assert(evs.records.len == 1 && pod.meta.version == scheduled.meta.version + 1);
    }
    var pod = scheduled;
    var evs = kboot_ddd::EventCollector { .. };
    assert(kboot_ddd::is_err(workload_ctx::pod_observe(pod,"Failed",cid,"",0,"",evs,corr)));
    assert(kboot_ddd::is_err(workload_ctx::pod_observe(pod,"Succeeded","","",0,"",evs,corr)));
    pod.deletion_timestamp_ms = 1;
    assert(kboot_ddd::is_err(workload_ctx::pod_observe(pod,"Failed",cid,"",7,"",evs,corr)));
    assert(pod.runtime_container_id.len == 0 && evs.records.len == 0);
}

fn test_workload_ctx() {
    let corr = kboot_ddd::correlation_new("user", "tester", "prod");
    var evs = kboot_ddd::EventCollector { .. };
    let ns, _ = cluster_ctx::namespace_create("prod", "restricted", evs, corr);
    let node, _ = cluster_ctx::node_register("node-1", "127.0.0.1", "krun://0.1", "arm64", 30000, 1000, evs, corr, true);

    let bad_priv = workload_ctx::PodSecurityPosture { privileged: true, run_as_non_root: true, .. };
    let _, e1 = workload_ctx::pod_create(ns, "p1", "alpine:3.10", "", "", "{}", "{}", "", "", 0, 0, "Always", "", bad_priv, evs, corr);
    assert(kboot_ddd::is_err(e1));

    let bad_root = workload_ctx::PodSecurityPosture { run_as_non_root: false, .. };
    let _, e2 = workload_ctx::pod_create(ns, "p1", "alpine:3.10", "", "", "{}", "{}", "", "", 0, 0, "Always", "", bad_root, evs, corr);
    assert(kboot_ddd::is_err(e2));

    let good_posture = workload_ctx::PodSecurityPosture { run_as_non_root: true, uid: 1001, deny_escalation: true, .. };
    var pod, e3 = workload_ctx::pod_create(ns, "web", "alpine:3.10", "[\"/bin/sh\"]", "[\"echo hi\"]", "{}", "{\"app\":\"web\"}", "", "", 80, 0, "Always", "", good_posture, evs, corr);
    assert(!kboot_ddd::is_err(e3) && pod.phase[..] == "Pending" && pod.finalizer[..] == workload_ctx::FINALIZER_RUNTIME);

    assert(!kboot_ddd::is_err(workload_ctx::pod_schedule(pod, node, 0, 2000, evs, corr)));
    assert(pod.phase[..] == "Scheduled" && pod.node_name[..] == "node-1");
    assert(kboot_ddd::is_err(workload_ctx::pod_schedule(pod, node, 1, 2000, evs, corr)));

    assert(!kboot_ddd::is_err(workload_ctx::pod_mark_running(pod, "krun_ctr_123", "10.42.0.5", evs, corr)));
    assert(pod.phase[..] == "Running" && pod.runtime_container_id[..] == "krun_ctr_123");

    assert(!kboot_ddd::is_err(workload_ctx::pod_request_delete(pod, 3000, evs, corr)));
    assert(pod.phase[..] == "Terminating" && !workload_ctx::pod_can_purge(pod));
    assert(kboot_ddd::is_err(workload_ctx::pod_mark_running(pod, "zombie_ctr", "10.42.0.9", evs, corr)));

    let ok_fail, efail = workload_ctx::pod_complete_cleanup(pod, false, evs, corr);
    assert(!ok_fail && kboot_ddd::is_err(efail) && !workload_ctx::pod_can_purge(pod));

    let ok_done, edone = workload_ctx::pod_complete_cleanup(pod, true, evs, corr);
    assert(ok_done && !kboot_ddd::is_err(edone) && workload_ctx::pod_can_purge(pod));

    assert(cluster_ctx::follower_pass_current(7, 7, 1, 15000));
    assert(!cluster_ctx::follower_pass_current(7, 8, 1, 100));
    assert(!cluster_ctx::follower_pass_current(7, 7, 1, 15001));
    assert(!cluster_ctx::follower_pass_current(7, 7, 10, 9));
    assert(cluster_ctx::renewal_due(0, 0));
    assert(cluster_ctx::renewal_due(100, 99));
    assert(!cluster_ctx::renewal_due(100, 4099));
    assert(cluster_ctx::renewal_due(100, 4100));
    assert(cluster_ctx::local_lease_covers_observation(1000, 61000, true));
    assert(!cluster_ctx::local_lease_covers_observation(1000, 56000, true));
    assert(!cluster_ctx::local_lease_covers_observation(1000, 61001, true));
    assert(!cluster_ctx::local_lease_covers_observation(1000, 61000, false));
    assert(!cluster_ctx::local_lease_covers_observation(1000, 16000, true));
    assert(workload_ctx::rollback_new_sandbox(404, false));
    assert(!workload_ctx::rollback_new_sandbox(404, true));
    assert(!workload_ctx::rollback_new_sandbox(409, false));
    assert(!workload_ctx::rollback_new_sandbox(422, false));
    assert(!workload_ctx::rollback_new_sandbox(200, false));
    assert(workload_ctx::graceful_cleanup_allowed(30, true));
    assert(!workload_ctx::graceful_cleanup_allowed(30, false));
    assert(workload_ctx::graceful_cleanup_allowed(0, false));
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
    assert(starts_with(env_blob[..], "k3s:enc:v1:k1:"));
    assert(find(env_blob[..], "super-secret-value-42") < 0);

    var tampered = str(env_blob[..]);
    tampered[20] = if tampered[20] == 'a' { 'b' } else { 'a' };
    var dec: u8[>..] = str("untouched");
    assert(kboot_ddd::is_err(secret_cipher::decrypt_secret(key, "k1", tampered[..], dec)) && dec[..] == "untouched");
    assert(kboot_ddd::is_err(secret_cipher::decrypt_secret(wrong_key, "k1", env_blob[..], dec)) && dec[..] == "untouched");
    assert(!kboot_ddd::is_err(secret_cipher::decrypt_secret(key, "k1", env_blob[..], dec)) && dec[..] == pt);

    var sec = config_ctx::SecretAggregate { .. };
    let eplain = config_ctx::secret_write(ns, "s1", "Opaque", pt, "k1", true, evs, corr, sec);
    assert(kboot_ddd::is_err(eplain));
    let esec = config_ctx::secret_write(ns, "s1", "Opaque", env_blob[..], "k1", true, evs, corr, sec);
    assert(!kboot_ddd::is_err(esec) && sec.name[..] == "s1");

    var ip0: u8[>..] = []; var ip1: u8[>..] = []; var ip2: u8[>..] = [];
    assert(config_ctx::cluster_ip_for_slot(0, ip0) && ip0[..] == "10.43.0.1");
    assert(config_ctx::cluster_ip_for_slot(1, ip1) && ip1[..] == "10.43.0.10");
    assert(!config_ctx::cluster_ip_for_slot(-1,ip2));
    assert(config_ctx::cluster_ip_for_slot(245,ip2) && ip2[..] == "10.43.0.254");
    assert(config_ctx::cluster_ip_for_slot(246,ip2) && ip2[..] == "10.43.1.1");
    assert(config_ctx::cluster_ip_for_slot(65015,ip2) && ip2[..] == "10.43.255.254");
    assert(!config_ctx::cluster_ip_for_slot(65016,ip2));
    assert(config_ctx::cluster_ip_for_slot(2, ip2) && ip2[..] == "10.43.0.11");
}

fn test_runtime_ctx() {
    let corr = kboot_ddd::correlation_new("user", "tester", "default");
    var evs = kboot_ddd::EventCollector { .. };
    let ns, _ = cluster_ctx::namespace_create("demo", "baseline", evs, corr);
    let posture = workload_ctx::PodSecurityPosture { .. };
    let pod, _ = workload_ctx::pod_create(ns, "api", "alpine:3.10", "[\"/bin/sh\"]", "[\"echo hello\"]", "{\"A\":\"1\"}", "{}", "", "", 8080, 18080, "Always", "", posture, evs, corr);

    var config: u8[>..] = [];
    assert(cri_runtime::container_config(pod,"{\"CM\":\"yes\"}","{\"SEC\":\"ok\"}","","192.0.2.18",config));
    var v: u8[>..] = [];
    assert(cri_runtime::value(config[..],3,v) && v[..] == "/bin/sh");
    assert(cri_runtime::value(config[..],4,v) && v[..] == "echo hello");
    assert(cri_runtime::label(config[..],6,"A",v) && v[..] == "1");
    assert(cri_runtime::label(config[..],6,"CM",v) && v[..] == "yes");
    assert(cri_runtime::label(config[..],6,"SEC",v) && v[..] == "ok");
    assert(cri_runtime::label(config[..],9,"k3s.io/uid",v) && v[..] == pod.meta.id[..]);
    var sandbox: u8[>..] = [];
    cri_runtime::sandbox_config(pod,sandbox);
    assert(cri_runtime::value(sandbox[..],5,v) && v.len > 0);

    var live=pod;
    live.phase="Running";live.node_uid="worker";live.pod_ip="10.88.0.2";live.runtime_container_id="cid";
    var state=runtime_ctx::ContainerState {image_ref:pod.image[..],
        image_id:"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        id:"cid",uid:pod.meta.id[..],running:true,ip_address:"10.88.0.2",..};
    var witness=runtime_ctx::RuntimeIdentity { .. };
    assert(runtime_ctx::live_identity(live,state,witness));
    assert(witness.node[..]=="worker" && witness.container[..]=="cid" && witness.digest[..]==state.image_id[..]);
    state.running=false;
    assert(!runtime_ctx::live_identity(live,state,witness));
    state.running=true;state.id="old";
    assert(!runtime_ctx::live_identity(live,state,witness));
    state.id="cid";state.ip_address="10.88.0.3";
    assert(!runtime_ctx::live_identity(live,state,witness));
    state.ip_address="10.88.0.2";state.uid="other";
    assert(!runtime_ctx::live_identity(live,state,witness));
    state.uid=pod.meta.id[..];state.image_id="sha256:bad";
    assert(!runtime_ctx::live_identity(live,state,witness));
}

fn test_tls_records() {
    // RFC 8439 §2.8.2, including the 12-byte AAD and a partial final block.
    var key: u8[32] = [0; 32];
    for i in 32 { key[i] = (128+i) as u8; }
    var nonce: u8[12] = [7,0,0,0,64,65,66,67,68,69,70,71];
    let aad: u8[12] = [80,81,82,83,192,193,194,195,196,197,198,199];
    var record: u8[>..] = [];
    assert(kboot_auth::hex_decode("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691",record));
    var plain: u8[>..] = [];
    assert(crypto_tls::open_message(key,nonce,aad,record[..],plain));
    assert(plain.len == 114 && starts_with(plain[..],"Ladies and Gentlemen"));
    var sealed: u8[>..] = [];
    assert(crypto_tls::seal_message(key,nonce,aad,plain[..],sealed));
    assert(sealed[..] == record[..]);
    plain.clear();
    for i in record.len {
        record[i] ^= 1;
        assert(!crypto_tls::open_message(key,nonce,aad,record[..],plain) && plain.len == 0);
        record[i] ^= 1;
    }

    // tests/aead_vectors.py computes the same digest independently.
    var digest = crypto_tls::sha256_init();
    let large: i64[4] = [4095,4096,16384,16385];
    var header: u8[67] = [0; 67];
    var input: u8[>..] = [];
    for i in 1024 {
        let n = if i < 1020 { i } else { large[i-1020] };
        for j in 32 { key[j] = (j*71+i*13) as! u8; }
        for j in 12 { nonce[j] = 0; }
        nonce[0] = i as! u8;
        nonce[1] = (i >> 8) as u8;
        for j in 67 { header[j] = (i+j*29) as! u8; }
        input.clear(); sealed.clear(); plain.clear();
        for j in n { input.push((j*7+i*43) as! u8); }
        assert(crypto_tls::seal_message(key,nonce,header[..(i%67)],input[..],sealed));
        crypto_tls::sha256_update(digest,sealed[..]);
        assert(crypto_tls::open_message(key,nonce,header[..(i%67)],sealed[..],plain));
        assert(plain[..] == input[..]);
    }
    let result = crypto_tls::sha256_final(digest);
    var hex: u8[>..] = [];
    crypto_tls::hex_encode(result[..],hex);
    assert(hex[..] == "94c6efc3233da55f9f78d455fa3cece007de08622d3cbf1b5abba9870aff0169");
}

fn main() {
    assert(cluster_ctx::selectable_leader(0, 1, true, true));
    assert(cluster_ctx::selectable_leader(15, 16, true, true));
    assert(!cluster_ctx::selectable_leader(0, 17, true, true));
    assert(!cluster_ctx::selectable_leader(3, 3, true, true));
    assert(!cluster_ctx::selectable_leader(-1, 3, true, true));
    assert(!cluster_ctx::selectable_leader(1, 3, false, true));
    assert(!cluster_ctx::selectable_leader(1, 3, true, false));
    assert(!enterprise_ctx::pvc_path_fits(0));
    assert(enterprise_ctx::pvc_path_fits(1));
    assert(enterprise_ctx::pvc_path_fits(255));
    assert(!enterprise_ctx::pvc_path_fits(256));
    assert(!enterprise_ctx::review_audience_allowed(false,true,false));
    assert(enterprise_ctx::review_audience_allowed(false,false,true));
    assert(!enterprise_ctx::review_audience_allowed(true,false,true));
    assert(enterprise_ctx::review_audience_allowed(true,true,false));
    assert(config_ctx::should_create_slice(true,true));
    assert(!config_ctx::should_create_slice(true,false));
    assert(!config_ctx::should_create_slice(false,true));
    assert(!config_ctx::should_create_slice(false,false));
    test_tls_records();
    test_cluster_ctx();
    test_workload_ctx();
    test_first_container_observation();
    test_config_and_secret_cipher();
    test_runtime_ctx();
    print("test_domain OK");
}
