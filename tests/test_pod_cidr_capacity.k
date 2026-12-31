// Exercise registration and rollback against a real migrated database.
import std;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import k3s from "..";
import k3s.src.domain.cluster_ctx;
import k3s.src.infrastructure.schema;
import k3s.src.application.apiserver_service;

fn main() {
    var db, err = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(err));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    var hub = kboot_realtime::WakeHub { .. };
    let corr = kboot_ddd::correlation_new("test","cidr","cluster");
    let now = kboot_ddd::now_ms();
    var node = cluster_ctx::NodeAggregate { .. };
    for i in 1..255 {
        let name = str("worker-",i);
        let ip = str("192.0.2.",i);
        assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(
            db,hub,name[..],ip[..],"krun://1","amd64",60000,now,corr,node,true)));
        assert(node.pod_cidr[..] == str("10.88.",i,".0/24")[..]);
    }
    let before = schema::current_rv(db);
    assert(kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(
        db,hub,"overflow","192.0.3.1","krun://1","amd64",60000,now,corr,node,true)));
    assert(kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(
        db,hub,"overflow","192.0.3.1","krun://1","amd64",60000,now,corr,node,true,
        "",0,"","10.88.254.0/24")));
    let found, query_err = apiserver_service::qry_get_node(db,"overflow",node);
    assert(!found && !kboot_ddd::is_err(query_err) && schema::current_rv(db) == before);
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(
        db,hub,"worker-254","192.0.2.254","krun://1","amd64",60000,now+1,corr,node,true)));
    assert(node.pod_cidr[..] == "10.88.254.0/24");
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(
        db,hub,"overflow","192.0.3.1","krun://1","amd64",60000,now,corr,node,true,
        "",0,"","","10.89.")));
    assert(node.pod_cidr[..] == "10.89.1.0/24");
    print("PASS subnet allocation, exhaustion, rollback, renewal and second pool");
}
