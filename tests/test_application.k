// Application Integration Tests: SQLite3 WAL + KBoot UoW + CAS 409 + Outbox + Scheduler + Controllers

import std;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import kk3s from "..";
import kk3s.src.domain.cluster_ctx;
import kk3s.src.domain.workload_ctx;
import kk3s.src.domain.config_ctx;
import kk3s.src.infrastructure.schema;
import kk3s.src.application.apiserver_service;
import kk3s.src.application.scheduler_service;
import kk3s.src.application.controller_service;

fn main() {
    var db, eopen = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(eopen));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    var hub = kboot_realtime::WakeHub { .. };
    let corr = kboot_ddd::correlation_new("user", "admin", "cluster");
    let now = kboot_ddd::now_ms();

    var ns = cluster_ctx::NamespaceAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_namespace(db, hub, "work", "baseline", corr, ns)));
    assert(kboot_orm::outbox_count_status(db, "pending") >= 1);

    var node = cluster_ctx::NodeAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "kiri-n1", "127.0.0.1", "kiri://0.1", "arm64", 60000, now, corr, node)));

    var dep = workload_ctx::DeploymentAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_deployment(db, hub, "work", "web", 2, "alpine:3.10", "/bin/sh", "sleep 60", "{}", "", "", 80, "app", "web", corr, dep)));

    let c_ops = controller_service::reconcile_controllers_once(db, hub, now);
    assert(c_ops >= 2);
    let s_ops = scheduler_service::schedule_pending_pods(db, hub, now);
    assert(s_ops == 2);

    var pods: workload_ctx::PodAggregate[>..] = [];
    assert(!kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "work", pods)));
    assert(pods.len == 2 && pods[0].phase[..] == "Scheduled" && pods[0].node_name[..] == "kiri-n1");

    var scaled = workload_ctx::DeploymentAggregate { .. };
    let stale_err = apiserver_service::cmd_scale_deployment(db, hub, "work", "web", 1, 999, corr, scaled);
    assert(kboot_ddd::is_err(stale_err) && kboot_ddd::error_http_status(stale_err) == 409);

    assert(!kboot_ddd::is_err(apiserver_service::cmd_scale_deployment(db, hub, "work", "web", 1, 1, corr, scaled)));
    assert(scaled.replicas == 1 && scaled.meta.version == 2);

    let _ = controller_service::reconcile_controllers_once(db, hub, now + 100);
    pods.clear();
    assert(!kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "work", pods)));
    var term_cnt: i64 = 0;
    var active_cnt: i64 = 0;
    for i in pods.len {
        if pods[i].deletion_timestamp_ms > 0 { term_cnt += 1; } else { active_cnt += 1; }
    }
    assert(term_cnt == 1 && active_cnt == 1);

    let mkey = "kk3s-test-master-key-32-bytes!!!";
    var sec = config_ctx::SecretAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_secret(db, hub, mkey, "k1", "work", "db-creds", "Opaque", "{\"PASS\":\"topsecret777\"}", corr, sec)));
    assert(find(sec.encrypted_blob[..], "topsecret777") < 0 && starts_with(sec.encrypted_blob[..], "kk3s:enc:v1:k1:"));

    var sec_meta = config_ctx::SecretAggregate { .. };
    var dec: u8[>..] = [];
    let found_s, serr = apiserver_service::qry_get_secret_decrypted(db, mkey, "work", "db-creds", sec_meta, dec);
    assert(!kboot_ddd::is_err(serr) && found_s && dec[..] == "{\"PASS\":\"topsecret777\"}");

    var svc = config_ctx::ServiceAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_service(db, hub, "work", "web-svc", "ClusterIP", 80, 80, "app", "web", corr, svc)));
    assert(starts_with(svc.cluster_ip[..], "10.43."));

    var cm = config_ctx::ConfigMapAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_upsert_configmap(db, hub, "work", "locked-cm", "{\"A\":\"1\"}", true, corr, cm)));
    assert(kboot_ddd::is_err(apiserver_service::cmd_upsert_configmap(db, hub, "work", "locked-cm", "{\"A\":\"2\"}", true, corr, cm)));
    print("test_application OK");
}
