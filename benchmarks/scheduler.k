// Only the scheduler cycle is timed. Check every resulting placement.
import std;
import os;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import k3s from "..";
import k3s.src.domain.cluster_ctx;
import k3s.src.domain.workload_ctx;
import k3s.src.infrastructure.schema;
import k3s.src.application.apiserver_service;
import k3s.src.application.scheduler_service;

fn bench(n: i64, replicas: i64) {
    var db, err = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(err));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    var hub = kboot_realtime::WakeHub { .. };
    let corr = kboot_ddd::correlation_new("bench","scheduler","cluster");
    let now = kboot_ddd::now_ms();
    for i in n {
        var node = cluster_ctx::NodeAggregate { .. };
        let name = str("worker-",i);
        let ip = str("192.168.",i / 250,".",1 + i % 250);
        let prefix = str("10.",88 + i / 254,".");
        assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(
            db,hub,name[..],ip[..],"krun://1","amd64",60000,now,corr,node,true,
            "",0,"","",prefix[..])));
    }
    let posture = workload_ctx::PodSecurityPosture { .. };
    for i in replicas {
        let name = str("pod-",i);
        var pod = workload_ctx::PodAggregate { .. };
        assert(!kboot_ddd::is_err(apiserver_service::cmd_create_pod(
            db,hub,"default",name[..],"alpine:3.10","/bin/sh","sleep 10","{}","{}",
            "","",80,0,"Always","",posture,corr,pod)));
    }
    let t = clock_ns();
    let count = scheduler_service::schedule_pending_pods(db,hub,now);
    let elapsed = clock_ns()-t;
    assert(count == replicas);
    for i in n {
        let name = str("worker-",i);
        assert(apiserver_service::qry_count_node_pods(db,name[..]) == replicas/n);
    }
    print(n," ",replicas," ",elapsed);
}

fn main() {
    bench(8,32);
    bench(100,300);
    if args().len > 1 { bench(1000,3000); }
}
