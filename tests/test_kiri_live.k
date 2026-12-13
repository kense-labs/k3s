// Live Kiri Runtime Integration Test: Real Container Create/Start/Inspect/Logs/Exec/Finalizer-Cleanup

import std;
import os;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import kk3s from "..";
import kk3s.src.domain.cluster_ctx;
import kk3s.src.domain.workload_ctx;
import kk3s.src.domain.config_ctx;
import kk3s.src.infrastructure.schema;
import kk3s.src.infrastructure.kiri_runtime;
import kk3s.src.application.apiserver_service;
import kk3s.src.application.scheduler_service;
import kk3s.src.application.controller_service;
import kk3s.src.application.kubelet_service;

fn main() {
    let rt, rerr = kiri_runtime::connect("", 10000);
    assert(!kboot_ddd::is_err(rerr) && kiri_runtime::kiri_ping(rt));

    var db, eopen = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(eopen));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    var hub = kboot_realtime::WakeHub { .. };
    let corr = kboot_ddd::correlation_new("test", "kiri-live", "default");
    let mkey = "kk3s-live-master-key-32-bytes!!!";
    let now = kboot_ddd::now_ms();

    // 1. Register node via Kubelet (reads live Kiri version over Unix socket)
    assert(!kboot_ddd::is_err(kubelet_service::register_local_node(db, rt, hub, "kk3s-kiri-test", now)));

    // 2. Create ConfigMap + encrypted Secret, then create Pod referencing both
    var cm = config_ctx::ConfigMapAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_upsert_configmap(db, hub, "default", "live-cm", "{\"GREET\":\"HELLO_KK3S\"}", false, corr, cm)));
    var sec = config_ctx::SecretAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_secret(db, hub, mkey, "k1", "default", "live-sec", "Opaque", "{\"TOKEN\":\"TOK_9911\"}", corr, sec)));

    let posture = workload_ctx::PodSecurityPosture { .. };
    var pod = workload_ctx::PodAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_pod(
        db, hub, "default", "alpine-live", "alpine:3.10", "/bin/sh",
        "echo LIVE:$GREET:$TOKEN && sleep 30", "{}", "{\"app\":\"live\"}",
        "live-cm", "live-sec", 8080, 0, "Always", "",
        posture, corr, pod,
    )));

    // 3. Schedule + Kubelet sync -> starts REAL alpine:3.10 container via Kiri Unix socket!
    assert(scheduler_service::schedule_pending_pods(db, hub, now) == 1);
    assert(kubelet_service::kubelet_sync_once(db, rt, hub, "kk3s-kiri-test", mkey, now) >= 1);

    var live = workload_ctx::PodAggregate { .. };
    let found, _ = apiserver_service::qry_get_pod(db, "default", "alpine-live", live);
    assert(found && live.phase[..] == "Running" && live.kiri_container_id.len > 10);

    // 4. Verify live container stdout logs contain BOTH ConfigMap & decrypted Secret env values!
    sleep_ms(300);
    var logs: u8[>..] = [];
    assert(!kboot_ddd::is_err(kiri_runtime::kiri_container_logs(rt, live.kiri_container_id[..], logs)));
    assert(find(logs[..], "LIVE:HELLO_KK3S:TOK_9911") >= 0);

    // 5. Verify live exec inside the running container!
    var exec_out: u8[>..] = [];
    assert(!kboot_ddd::is_err(kiri_runtime::kiri_exec_container(rt, live.kiri_container_id[..], "uname -s", exec_out)));
    assert(find(exec_out[..], "Linux") >= 0);

    // 6. Delete Pod -> Terminating (finalizer held) -> Kubelet stops/removes container in Kiri -> Pod purged!
    var term = workload_ctx::PodAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, "default", "alpine-live", now + 1000, corr, term)));
    assert(term.phase[..] == "Terminating" && term.finalizer[..] == workload_ctx::FINALIZER_KIRI);

    assert(kubelet_service::kubelet_sync_once(db, rt, hub, "kk3s-kiri-test", mkey, now + 2000) >= 1);
    let still_exists, _ = apiserver_service::qry_get_pod(db, "default", "alpine-live", live);
    assert(!still_exists);
    print("test_kiri_live OK container_logs=", trim(logs[..]));
}
