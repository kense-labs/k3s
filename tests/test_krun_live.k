// Live krun Runtime Integration Test: Real Container Create/Start/Inspect/Logs/Exec/Finalizer-Cleanup

import std;
import os;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import k3s from "..";
import k3s.src.domain.cluster_ctx;
import k3s.src.domain.workload_ctx;
import k3s.src.domain.config_ctx;
import k3s.src.infrastructure.schema;
import k3s.src.infrastructure.cri_runtime;
import k3s.src.application.apiserver_service;
import k3s.src.application.enterprise_service;
import k3s.src.application.scheduler_service;
import k3s.src.application.controller_service;
import k3s.src.application.kubelet_service;

fn main() {
    var endpoint: u8[>..] = [];
    assert(env("K3S_TEST_CRI",endpoint));
    let rt, rerr = cri_runtime::connect(endpoint[..], 10000);
    assert(!kboot_ddd::is_err(rerr) && cri_runtime::ready(rt));

    var db, eopen = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(eopen));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    var hub = kboot_realtime::WakeHub { .. };
    let corr = kboot_ddd::correlation_new("test", "krun-live", "default");
    let mkey = "k3s-live-master-key-32-bytes!!!";
    let now = kboot_ddd::now_ms();

    var broken = cri_runtime::RuntimeClient { socket_path: "/missing/cri.sock", timeout_ms: 50 };
    assert(!kboot_ddd::is_err(kubelet_service::register_local_node(db, broken, hub, "k3s-krun-test", now)));

    // 2. Create ConfigMap + encrypted Secret, then create Pod referencing both
    var cm = config_ctx::ConfigMapAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_write_configmap(db, hub, "default", "live-cm", "{\"GREET\":\"HELLO_K3S\"}", false, corr, cm)));
    let keys = enterprise_service::EncStateRecord { exists: true, enabled: true,
        primary_key_id: "k1", primary_key: kboot_ddd::clip(mkey,127), .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_save_enc_state(db,keys,true)));
    var sec = config_ctx::SecretAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_write_secret(db, hub, "default", "live-sec", "Opaque", "{\"TOKEN\":\"TOK_9911\"}", corr, sec)));

    let posture = workload_ctx::PodSecurityPosture { .. };
    var pod = workload_ctx::PodAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_pod(
        db, hub, "default", "guest-live", "krun-demo:test", "[\"/bin/hello\"]",
        "[]", "{}", "{\"app\":\"live\"}",
        "live-cm", "live-sec", 8080, 0, "Always", "",
        posture, corr, pod,
    )));

    // Recover through the same lease and scheduler transitions used by the server.
    assert(scheduler_service::schedule_pending_pods(db, hub, now) == 0);
    assert(!kboot_ddd::is_err(kubelet_service::register_local_node(db,rt,hub,"k3s-krun-test",now+1)));
    assert(scheduler_service::schedule_pending_pods(db, hub, now+1) == 1);
    assert(kubelet_service::sync_node_at(db, rt, hub, "k3s-krun-test", "127.0.0.1", now) >= 1);

    var live = workload_ctx::PodAggregate { .. };
    let found, _ = apiserver_service::qry_get_pod(db, "default", "guest-live", live);
    assert(found && live.phase[..] == "Running" && live.runtime_container_id.len > 10);

    assert(live.pod_ip[..] == "10.88.0.2");

    // 4. Verify live container stdout logs contain BOTH ConfigMap & decrypted Secret env values!
    sleep_ms(300);
    var logs: u8[>..] = [];
    assert(kboot_ddd::is_err(cri_runtime::container_logs(rt,live.runtime_container_id[..],"wrong",live.node_name[..],logs)));
    assert(kboot_ddd::is_err(cri_runtime::container_logs(rt,live.runtime_container_id[..],live.meta.id[..],"wrong",logs)));
    assert(logs.len == 0);
    assert(!kboot_ddd::is_err(cri_runtime::container_logs(rt, live.runtime_container_id[..], live.meta.id[..], live.node_name[..], logs)));
    assert(find(logs[..], "LIVE:HELLO_K3S:TOK_9911") >= 0);

    // 5. Verify live exec inside the running container!
    var exec_out: u8[>..] = [];
    var stderr_out: u8[>..] = []; var code: i64 = 0;
    assert(kboot_ddd::is_err(cri_runtime::exec_container_argv(rt,live.runtime_container_id[..], live.meta.id[..], live.node_name[..],
        "[\"/bin/hello\",\"exec\"]",exec_out,stderr_out,code,"other-node-uid")));
    assert(!kboot_ddd::is_err(cri_runtime::exec_container_argv(rt,live.runtime_container_id[..], live.meta.id[..], live.node_name[..],
        "[\"/bin/hello\",\"exec\"]",exec_out,stderr_out,code)));
    assert(code == 7 && trim(exec_out[..]) == "guest-exec");

    // 6. Delete Pod -> Terminating (finalizer held) -> Kubelet stops/removes container in krun -> Pod purged!
    var term = workload_ctx::PodAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, "default", "guest-live", now + 1000, corr, term, live.meta.id[..], "")));
    assert(term.phase[..] == "Terminating" && term.finalizer[..] == workload_ctx::FINALIZER_RUNTIME);

    // Delayed acknowledgements cannot purge another UID, assignment or revision.
    assert(kboot_ddd::is_err(apiserver_service::cmd_finalize_pod(db,hub,"default","guest-live",
        "stale-uid",term.node_name[..],term.meta.version,corr,term.node_uid[..])));
    assert(kboot_ddd::is_err(apiserver_service::cmd_finalize_pod(db,hub,"default","guest-live",
        term.meta.id[..],"other-node",term.meta.version,corr,term.node_uid[..])));
    assert(kboot_ddd::is_err(apiserver_service::cmd_finalize_pod(db,hub,"default","guest-live",
        term.meta.id[..],term.node_name[..],live.meta.version,corr,term.node_uid[..])));
    assert(!kubelet_service::cleanup_terminating_pod(db,broken,hub,term,corr));
    var retained = workload_ctx::PodAggregate { .. };
    let held, _ = apiserver_service::qry_get_pod(db,"default","guest-live",retained);
    assert(held && retained.finalizer[..] == workload_ctx::FINALIZER_RUNTIME);

    assert(kubelet_service::sync_node_at(db, rt, hub, "k3s-krun-test", "127.0.0.1", now + 2000) >= 1);
    let still_exists, _ = apiserver_service::qry_get_pod(db, "default", "guest-live", live);
    assert(!still_exists);
    print("test_krun_live OK");
}
