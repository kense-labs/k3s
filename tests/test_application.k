// Application Integration Tests: SQLite3 WAL + KBoot UoW + CAS 409 + Outbox + Scheduler + Controllers

import std;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import k3s from "..";
import k3s.src.domain.cluster_ctx;
import k3s.src.domain.workload_ctx;
import k3s.src.domain.config_ctx;
import k3s.src.infrastructure.schema;
import k3s.src.application.apiserver_service;
import k3s.src.application.enterprise_service;
import k3s.src.application.scheduler_service;
import k3s.src.application.controller_service;

import k3s.src.application.kubelet_service;
import k3s.src.interfaces.k8s_router;
import k3s.src.application.raft_cluster;
import k3s.src.interfaces.k8s_proto;

fn check_kubelet_pass_gate() {
    assert(k8s_router::kubelet_pass_admitted(true, false, true));
    assert(!k8s_router::kubelet_pass_admitted(true, false, false));
    assert(!k8s_router::kubelet_pass_admitted(false, false, true));
    assert(!k8s_router::kubelet_pass_admitted(true, true, true));
}

fn check_host_port_conflicts() {
    var db, open_err = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(open_err));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    var hub = kboot_realtime::WakeHub { .. };
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"""
        INSERT INTO k3s_pods(id,namespace,name,image,run_uid,run_gid,non_root,deny_escalation,read_only_root,
            created_at_ms,updated_at_ms,node_name,node_uid,host_port,phase,template_extra)
        VALUES ('a','default','candidate','img',405,405,1,1,1,1,1,'node','n',4000,'Scheduled',''),
               ('b','other','holder','img',405,405,1,1,1,1,1,'node','n',5000,'Running',
                '{"ports":[{"hostPort":5000},{"hostIP":"127.0.0.1","hostPort":4000}]}'),
               ('c','other','remote','img',405,405,1,1,1,1,1,'remote','r',4000,'Running','');
    """)));
    var pod = workload_ctx::PodAggregate { .. };
    let found, err = apiserver_service::qry_get_pod(db,"default","candidate",pod);
    assert(found && !kboot_ddd::is_err(err));
    let conflict, ok = kubelet_service::running_host_port_conflict(db,pod);
    assert(ok && conflict);
    let udp = "{\"ports\":[{\"hostPort\":4000,\"protocol\":\"UDP\"}]}";
    let tcp = "{\"ports\":[{\"hostPort\":4000,\"hostIP\":\"127.0.0.1\"}]}";
    let other = "{\"ports\":[{\"hostPort\":4000,\"hostIP\":\"127.0.0.2\"}]}";
    assert(!kubelet_service::hostport_entries_conflict(udp,4000,tcp,4000));
    assert(!kubelet_service::hostport_entries_conflict(other,4000,tcp,4000));
    assert(kubelet_service::hostport_entries_conflict(tcp,4000,"",4000));
    let before = schema::current_rv(db);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"UPDATE k3s_pods SET deletion_timestamp_ms=7 WHERE id='b'")));
    let released, read_ok = kubelet_service::running_host_port_conflict(db,pod);
    assert(read_ok && !released);
    assert(!kubelet_service::fail_host_port_conflict(db,hub,pod,8));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"UPDATE k3s_pods SET deletion_timestamp_ms=0,version=version+1")));
    assert(!kubelet_service::fail_host_port_conflict(db,hub,pod,9));
    assert(schema::current_rv(db)==before);
    let fresh, reread = apiserver_service::qry_get_pod(db,"default","candidate",pod);
    assert(fresh && !kboot_ddd::is_err(reread) && pod.phase[..]=="Scheduled");
    assert(kubelet_service::fail_host_port_conflict(db,hub,pod,10));
    assert(!kubelet_service::fail_host_port_conflict(db,hub,pod,11));
    assert(schema::current_rv(db)==before+1);
    let failed, final_err = apiserver_service::qry_get_pod(db,"default","candidate",pod);
    assert(failed && !kboot_ddd::is_err(final_err) && pod.phase[..]=="Failed");
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"DROP TABLE k3s_pods")));
    let missing, available = kubelet_service::running_host_port_conflict(db,pod);
    assert(!missing && !available);
}

fn check_slice_events(db: const kboot_orm::Db&, expected: i64) {
    let stmt, err = kboot_orm::db_prepare(db, """
        SELECT count(*), sum(rv = CAST(json_extract(obj_json,'$.metadata.resourceVersion') AS INTEGER)),
               sum(ev_type = 'ADDED'), sum(ev_type = 'MODIFIED')
        FROM k3s_watch_events WHERE namespace='work' AND name='web-svc-v4'
          AND gvk_key='discovery.k8s.io/v1/endpointslices'
    """);
    assert(!kboot_ddd::is_err(err));
    defer kboot_orm::sqlite_finalize(stmt);
    assert(kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW);
    assert(kboot_orm::sqlite_col_int(stmt,0) == expected);
    assert(kboot_orm::sqlite_col_int(stmt,1) == expected);
    assert(kboot_orm::sqlite_col_int(stmt,2) == 1);
    assert(kboot_orm::sqlite_col_int(stmt,3) == expected - 1);
}

fn check_debug_contract_boundaries() {
    var db, err = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(err));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    assert(!raft_cluster::append_raft_log_entry(db,0,1,1));
    assert(!raft_cluster::append_raft_log_entry(db,1,-1,1));
    assert(!raft_cluster::append_raft_log_entry(db,-1,1,1));
    assert(!raft_cluster::append_raft_log_entry(db,1,0,1));
    assert(raft_cluster::append_raft_log_entry(db,1,1,2));
    let st, e = kboot_orm::db_prepare(db, "SELECT idx,term,rv FROM k3s_raft_log");
    assert(!kboot_ddd::is_err(e));
    assert(kboot_orm::sqlite_step(st)==kboot_orm::SQLITE_ROW);
    assert(kboot_orm::sqlite_col_int(st,0)==1 && kboot_orm::sqlite_col_int(st,1)==1 && kboot_orm::sqlite_col_int(st,2)==2);
    assert(kboot_orm::sqlite_step(st)==kboot_orm::SQLITE_DONE);
    kboot_orm::sqlite_finalize(st);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TABLE k3s_raft_log")));
    assert(!raft_cluster::append_raft_log_entry(db,1,1,3));

    var out: u8[>..] = [];
    var first = true;
    assert(k8s_proto::decode_msg_fields("",0,out,first,24));
    assert(!k8s_proto::decode_msg_fields("",0,out,first,25));
    assert(!k8s_proto::decode_msg_fields("\x80",0,out,first,24));
    assert(out.len == 0 && first);

    let envelope = "k8s\x00\x0a\x13\x0a\x02v1\x12\x0dDeleteOptions\x12";
    assert(k8s_proto::transcode_envelope(str(envelope,"\x00")[..],out));
    assert(k8s_proto::transcode_envelope(str(envelope,"\x02\x08\x00")[..],out));
    assert(find(out[..],"\"gracePeriodSeconds\":0") >= 0);
    assert(k8s_proto::transcode_envelope(str(envelope,"\x02\x08\x01")[..],out));
    assert(find(out[..],"\"gracePeriodSeconds\":1") >= 0);
    assert(!k8s_proto::transcode_envelope(str(envelope,"\x02\x0a\x00")[..],out));
    assert(!k8s_proto::transcode_envelope(str(envelope,"\x04\x08\x00\x08\x01")[..],out));
    assert(!k8s_proto::transcode_envelope(str(envelope,"\x02\x08\x80")[..],out));
}

fn main() {
    check_debug_contract_boundaries();
    check_kubelet_pass_gate();
    check_host_port_conflicts();
    var db, eopen = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(eopen));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    // Grow the connection table while a prepared statement is outstanding.
    let active, prep = kboot_orm::db_prepare(db, "SELECT 42");
    assert(!kboot_ddd::is_err(prep));
    var other, second = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(second) && other.handle != db.handle);
    let released = other.handle;
    kboot_orm::db_close(other);
    var replacement, third = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(third) && replacement.handle == released);
    assert(kboot_orm::sqlite_step(active) == kboot_orm::SQLITE_ROW);
    kboot_orm::sqlite_finalize(active);
    kboot_orm::db_close(replacement);

    var hub = kboot_realtime::WakeHub { .. };
    let corr = kboot_ddd::correlation_new("user", "admin", "cluster");
    let now = kboot_ddd::now_ms();

    var ns = cluster_ctx::NamespaceAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_namespace(db, hub, "work", "baseline", corr, ns)));
    assert(kboot_orm::outbox_count_status(db, "pending") >= 1);
    var ca: u8[>..] = [];
    for _ in 4096 { ca.push('A'); }
    assert(apiserver_service::cmd_seed_root_ca_configmaps(db,ca[..]));
    var root_cm = config_ctx::ConfigMapAggregate { .. };
    let root_found, root_err = apiserver_service::qry_get_configmap(db,"work","kube-root-ca.crt",root_cm);
    assert(root_found && !kboot_ddd::is_err(root_err));
    assert(root_cm.data_json[..] == str("{\"ca.crt\":\"",ca[..],"\"}")[..]);
    assert(!apiserver_service::cmd_seed_root_ca_configmaps(db,""));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"""
        CREATE TRIGGER ignore_ca BEFORE UPDATE ON k3s_configmaps
        WHEN OLD.namespace='work' AND OLD.name='kube-root-ca.crt' BEGIN SELECT RAISE(IGNORE); END;
    """)));
    assert(!apiserver_service::cmd_seed_root_ca_configmaps(db,"replacement"));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"DROP TRIGGER ignore_ca")));
    let same_ca, same_err = apiserver_service::qry_get_configmap(db,"work","kube-root-ca.crt",root_cm);
    assert(same_ca && !kboot_ddd::is_err(same_err));
    assert(root_cm.data_json[..] == str("{\"ca.crt\":\"",ca[..],"\"}")[..]);

    var node = cluster_ctx::NodeAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "krun-n1", "127.0.0.1", "krun://0.1", "arm64", 60000, now, corr, node,true)));

    let first_id = node.meta.id;
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "krun-n1", "192.0.2.41", "krun://0.2", "amd64", 60000, now, corr, node,true)));
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "krun-n1", "", "krun://0.2", "", 60000, now, corr, node,true)));
    var observed = cluster_ctx::NodeAggregate { .. };
    let exists, lookup = apiserver_service::qry_get_node(db, "krun-n1", observed);
    assert(exists && !kboot_ddd::is_err(lookup));
    assert(observed.meta.id[..] == first_id[..] && observed.internal_ip[..] == "192.0.2.41");
    assert(observed.arch[..] == "amd64" && observed.runtime_version[..] == "krun://0.2");

    var dep = workload_ctx::DeploymentAggregate { .. };
    let template_security = workload_ctx::PodSecurityPosture { uid: 405, gid: 100, .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_deployment(db, hub, "work", "web", 2, "alpine:3.10", "[\"/bin/sh\"]", "[\"sleep 60\"]", "{}", "", "", 80, "app", "web", template_security, corr, dep)));

    let c_ops = controller_service::reconcile_controllers_once(db, hub, now);
    assert(c_ops >= 2);
    // Invalidate the snapshot after placement and before the guarded SQL.
    // A rejected binding must also roll back the resource version and event.
    let before = kboot_orm::outbox_count_status(db, "pending");
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, """
        CREATE TRIGGER exhaust AFTER UPDATE ON k3s_seq BEGIN
            UPDATE k3s_nodes SET capacity_pods=0 WHERE name='krun-n1';
        END;
    """)));
    assert(scheduler_service::schedule_pending_pods(db, hub, now) == 0);
    assert(kboot_orm::outbox_count_status(db, "pending") == before);
    assert(apiserver_service::qry_count_node_pods(db, "krun-n1") == 0);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER exhaust")));
    let s_ops = scheduler_service::schedule_pending_pods(db, hub, now);
    assert(s_ops == 2);

    var pods: workload_ctx::PodAggregate[>..] = [];
    assert(!kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "work", pods)));
    assert(pods.len == 2 && pods[0].security.uid == 405 && pods[0].security.gid == 100);
    assert(pods.len == 2 && pods[0].phase[..] == "Scheduled" && pods[0].node_name[..] == "krun-n1");

    var scaled = dep;
    assert(!kboot_ddd::is_err(apiserver_service::cmd_change_deployment(db,hub,scaled,1,"","",corr)));
    assert(scaled.replicas == 1 && scaled.meta.version == 2);
    let stale_err = apiserver_service::cmd_change_deployment(db,hub,dep,3,"","",corr);
    assert(kboot_ddd::is_err(stale_err) && kboot_ddd::error_http_status(stale_err) == 409);
    assert(dep.replicas == 2 && dep.meta.version == 1);
    let before_stale = schema::current_rv(db);
    var late = workload_ctx::PodAggregate { .. };
    let posture_late = workload_ctx::PodSecurityPosture { .. };
    let stale_create = apiserver_service::cmd_create_pod_ext(
        db, hub, dep.ns[..], "late", dep.image[..], dep.command[..], dep.args[..],
        dep.env_json[..], "{}", "", "", dep.container_port, 0, "Always", dep.meta.id[..],
        "", "", dep.template_hash[..], "", "", posture_late, corr, late, dep.extra[..], "{}", "", dep.meta.version,
    );
    assert(kboot_ddd::is_err(stale_create) && kboot_ddd::error_http_status(stale_create) == 409);
    assert(schema::current_rv(db) == before_stale);


    let _ = controller_service::reconcile_controllers_once(db, hub, now + 100);
    pods.clear();
    assert(!kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "work", pods)));
    var term_cnt: i64 = 0;
    var active_cnt: i64 = 0;
    for i in pods.len {
        if pods[i].deletion_timestamp_ms > 0 { term_cnt += 1; } else { active_cnt += 1; }
    }
    assert(term_cnt == 1 && active_cnt == 1);

    let mkey = "k3s-test-master-key-32-bytes!!!";
    let keys = enterprise_service::EncStateRecord { exists: true, enabled: true,
        primary_key_id: "k1", primary_key: kboot_ddd::clip(mkey,127), .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_save_enc_state(db,keys,true)));
    var sec = config_ctx::SecretAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_write_secret(db, hub, "work", "db-creds", "Opaque", "{\"PASS\":\"topsecret777\"}", corr, sec)));
    assert(find(sec.encrypted_blob[..], "topsecret777") < 0 && starts_with(sec.encrypted_blob[..], "k3s:enc:v2:k1:"));

    var sec_meta = config_ctx::SecretAggregate { .. };
    var dec: u8[>..] = [];
    let found_s, serr = apiserver_service::qry_get_secret_decrypted(db, "work", "db-creds", sec_meta, dec);
    assert(!kboot_ddd::is_err(serr) && found_s && dec[..] == "{\"PASS\":\"topsecret777\"}");

    var pressure = config_ctx::ServiceAggregate { .. };
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, """
        WITH RECURSIVE seq(n) AS (VALUES(30000) UNION ALL SELECT n+1 FROM seq WHERE n<32767)
        INSERT INTO k3s_services(id,namespace,name,service_type,cluster_slot,node_port,port,target_port,created_at_ms,updated_at_ms)
        SELECT 'p'||n,'pressure','p'||n,'NodePort',n,n,80,80,1,1 FROM seq
    """)));
    assert(kboot_ddd::is_err(apiserver_service::cmd_create_service(db,hub,"work","gap","NodePort",80,80,"app","web",corr,pressure)));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"DELETE FROM k3s_services WHERE node_port=32767")));
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_service(db,hub,"work","gap","NodePort",80,80,"app","web",corr,pressure)));
    assert(pressure.node_port == 32767);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"DELETE FROM k3s_services WHERE node_port>0")));
    var svc = config_ctx::ServiceAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_service(db, hub, "work", "web-svc", "ClusterIP", 80, 80, "app", "web", corr, svc)));
    assert(starts_with(svc.cluster_ip[..], "10.43."));
    // Two passes see the same Service and IP but different backend generations.
    let before_replace = schema::current_rv(db);
    let old_addr = "[{\"ip\":\"10.88.0.2\",\"uid\":\"old\"}]";
    let new_addr = "[{\"ip\":\"10.88.0.2\",\"uid\":\"new\"}]";
    assert(controller_service::publish_endpoints(db,svc,old_addr,now,before_replace));
    let after_replace, revision_err = schema::next_rv(db);
    assert(!kboot_ddd::is_err(revision_err) && after_replace > before_replace);
    assert(controller_service::publish_endpoints(db,svc,new_addr,now+1,after_replace));
    assert(!controller_service::publish_endpoints(db,svc,old_addr,now+2,before_replace));
    assert(!controller_service::publish_endpoints(db,svc,new_addr,now+3,after_replace));
    assert(controller_service::publish_endpoints(db,svc,"[]",now+4,after_replace));
    // Force two distinct changes even when the current inventory is empty.
    for pass in 2 {
        assert(controller_service::publish_endpoints(db,svc,old_addr,now+5,schema::current_rv(db)));
        assert(controller_service::reconcile_endpoints(db,now+6) > 0);
        check_slice_events(db,pass+1);
    }
    let meta_rv = schema::current_rv(db);
    let meta_events = kboot_orm::outbox_count_status(db,"pending");
    var stale = svc.meta;
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, """
        CREATE TRIGGER fail_metadata BEFORE INSERT ON _kboot_outbox
        WHEN NEW.event_type='metadata.updated' BEGIN
            SELECT RAISE(ABORT, 'event unavailable');
        END;
    """)));
    let labels = "{\"app\":\"test\"}";
    assert(kboot_ddd::is_err(apiserver_service::cmd_write_metadata(db,hub,apiserver_service::MetaResource.Services,svc.meta,labels,"{}",corr)));
    assert(svc.meta.version == stale.version && schema::current_rv(db) == meta_rv);
    assert(kboot_orm::outbox_count_status(db,"pending") == meta_events);
    var check_svc = config_ctx::ServiceAggregate { .. };
    let persisted, read_svc = apiserver_service::qry_get_service(db,"work","web-svc",check_svc);
    assert(persisted && !kboot_ddd::is_err(read_svc) && check_svc.meta.version == stale.version);
    assert(check_svc.labels_json[..] == "{}");
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"DROP TRIGGER fail_metadata")));
    assert(!kboot_ddd::is_err(apiserver_service::cmd_write_metadata(db,hub,apiserver_service::MetaResource.Services,svc.meta,labels,"{}",corr)));
    let stale_write = apiserver_service::cmd_write_metadata(db,hub,apiserver_service::MetaResource.Services,stale,"{}","{}",corr);
    assert(kboot_ddd::error_http_status(stale_write) == 409);
    assert(svc.meta.version == stale.version+1 && schema::current_rv(db) == meta_rv+1);
    assert(kboot_orm::outbox_count_status(db,"pending") == meta_events+1);

    var cm = config_ctx::ConfigMapAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_write_configmap(db, hub, "work", "locked-cm", "{\"A\":\"1\"}", true, corr, cm)));
    assert(kboot_ddd::is_err(apiserver_service::cmd_write_configmap(db, hub, "work", "locked-cm", "{\"A\":\"2\"}", true, corr, cm, true)));
    // A late SQL failure must undo the namespace transition, Pod marks,
    // cascaded deletes, resource version increment and outbox changes.
    let previous_rv = schema::current_rv(db);
    let previous_events = kboot_orm::outbox_count_status(db,"pending");
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, """
        CREATE TRIGGER refuse_cleanup BEFORE UPDATE ON k3s_pods BEGIN
            SELECT RAISE(ABORT, 'injected cleanup failure');
        END;
    """)));
    assert(kboot_ddd::is_err(apiserver_service::cmd_delete_namespace(db,hub,"work",corr,"","")));
    assert(schema::current_rv(db) == previous_rv);
    assert(kboot_orm::outbox_count_status(db,"pending") == previous_events);
    let kept, read_err = apiserver_service::qry_get_namespace(db,"work",ns);
    assert(kept && !kboot_ddd::is_err(read_err) && ns.phase[..] == "Active");
    let kept_cm, cm_err = apiserver_service::qry_get_configmap(db,"work","locked-cm",cm);
    assert(kept_cm && !kboot_ddd::is_err(cm_err));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"DROP TRIGGER refuse_cleanup")));
    assert(!kboot_ddd::is_err(apiserver_service::cmd_delete_namespace(db,hub,"work",corr,"","")));
    let next_rv = schema::current_rv(db);
    assert(next_rv == previous_rv+1);
    assert(!kboot_ddd::is_err(apiserver_service::cmd_delete_namespace(db,hub,"work",corr,"","")));
    assert(schema::current_rv(db) == next_rv);
    let held, held_err = apiserver_service::qry_get_namespace(db,"work",ns);
    assert(held && !kboot_ddd::is_err(held_err) && ns.phase[..] == "Terminating");
    assert(kboot_ddd::is_err(apiserver_service::cmd_create_namespace(db,hub,"work","baseline",corr,ns)));
    for i in pods.len {
        var marked = workload_ctx::PodAggregate { .. };
        let exists, get_err = apiserver_service::qry_get_pod(db,"work",pods[i].name[..],marked);
        assert(exists && !kboot_ddd::is_err(get_err) && marked.phase[..] == "Terminating");
        if pods[i].deletion_timestamp_ms == 0 {
            assert(marked.meta.version == pods[i].meta.version+1);
            assert(kboot_ddd::is_err(apiserver_service::cmd_finalize_pod(db,hub,"work",marked.name[..],
                marked.meta.id[..],marked.node_name[..],pods[i].meta.version,corr,marked.node_uid[..])));
        } else { assert(marked.meta.version == pods[i].meta.version); }
        assert(!kboot_ddd::is_err(apiserver_service::cmd_finalize_pod(db,hub,"work",marked.name[..],
            marked.meta.id[..],marked.node_name[..],marked.meta.version,corr,marked.node_uid[..])));
        let reserved, query_err = apiserver_service::qry_get_namespace(db,"work",ns);
        assert(!kboot_ddd::is_err(query_err) && reserved == (i+1 < pods.len));
    }
    print("test_application OK");
}
