// Enterprise GA Integration Tests: Dynamic RBAC, ServiceAccounts, Quotas, DaemonSet,
// Job/CronJob, PVC 1-to-1 Binding, CRD/CustomObject, Join Tokens, Secret Key Rotation & Online Snapshots

import std;
import os;
import json;
import crypto_tls;
import kboot_ddd;
import kboot_http;
import kboot_orm;
import kboot_realtime;
import k3s from "..";
import k3s.src.domain.cluster_ctx;
import k3s.src.domain.workload_ctx;
import k3s.src.domain.config_ctx;
import k3s.src.domain.runtime_ctx;
import k3s.src.domain.enterprise_ctx;
import k3s.src.infrastructure.schema;
import k3s.src.infrastructure.secret_cipher;
import k3s.src.infrastructure.tls_pki;
import k3s.src.infrastructure.snapshot_io;
import k3s.src.infrastructure.yaml_parser;
import k3s.src.infrastructure.net_services;
import k3s.src.infrastructure.cri_runtime;
import k3s.src.application.raft_cluster;
import k3s.src.infrastructure.node_relay;
import k3s.src.infrastructure.pod_wire;
import k3s.src.application.apiserver_service;
import k3s.src.application.enterprise_service;
import k3s.src.application.controller_service;
import k3s.src.application.scheduler_service;
import k3s.src.interfaces.auth_middleware;
import k3s.src.interfaces.k8s_router;
import k3s.src.interfaces.api_write;

fn main() {
    var db, eopen = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(eopen));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    var hub = kboot_realtime::WakeHub { .. };
    let corr = kboot_ddd::correlation_new("user", "admin", "cluster");
    let now = kboot_ddd::now_ms();

    // 1. Dynamic RBAC + ServiceAccount TokenRequest
    var sa = enterprise_ctx::ServiceAccountAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_service_account(db, "default", "ci-bot", sa)));
    var sa_jwt: u8[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::cmd_mint_sa_token(db, "jwt-secret-123456", "default", "ci-bot", 3600, sa_jwt)));
    assert(sa_jwt.len > 40);

    assert(!enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:default:ci-bot", "GET", "pods", "default"));
    // RBAC system names must survive storage and exact roleRef joins.
    assert(!cluster_ctx::dns_label_valid("system:coredns"));
    var system_role = enterprise_ctx::RbacRoleAggregate { .. };
    var system_binding = enterprise_ctx::RbacBindingAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_role(db, true, "", "system:coredns", "list", "services", system_role)));
    assert(system_role.name[..] == "system:coredns");
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_role_binding(db, true, "", "dns:reader", "system:coredns", "dns-worker", system_binding)));
    assert(system_binding.role_name[..] == "system:coredns");
    assert(enterprise_service::authorize_dynamic_rbac(db, "dns-worker", "GET", "services", ""));
    assert(!enterprise_service::authorize_dynamic_rbac(db, "dns-worker", "DELETE", "services", ""));
    assert(!enterprise_service::authorize_dynamic_rbac(db, "other-worker", "GET", "services", ""));
    assert(kboot_ddd::is_err(enterprise_service::cmd_create_role_binding(db, true, "", "dns:reader", "system/coredns", "other-worker", system_binding)));
    assert(enterprise_service::authorize_dynamic_rbac(db, "dns-worker", "GET", "services", ""));

    var role = enterprise_ctx::RbacRoleAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_role(db, false, "default", "pod-reader", "get,list", "pods", role)));
    var rb = enterprise_ctx::RbacBindingAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_role_binding(db, false, "default", "bind-ci", "pod-reader", "system:serviceaccount:default:ci-bot", rb)));
    assert(enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:default:ci-bot", "GET", "pods", "default"));
    assert(!enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:default:ci-bot", "GET", "pods", ""));
    assert(!enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:default:ci-bot", "GET", "pods", "kube-system"));
    assert(!enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:default:ci-bot", "DELETE", "pods", "default"));
    assert(!enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:default:ci-bot", "GET", "secrets", "default"));

    // 2. ResourceQuota admission guard (hard_pods=2 across 2 nodes, plus multi-quota enforcement)
    var q = enterprise_ctx::ResourceQuotaAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_quota(db, "default", "lim", 2, 1, 2, 1, q)));
    assert(!kboot_ddd::is_err(enterprise_service::check_namespace_quota(db, "default", "pods")));

    // 3. Multi-node DaemonSet scheduling (2 Ready nodes -> 2 pinned Pods)
    var n1 = cluster_ctx::NodeAggregate { .. };
    var n2 = cluster_ctx::NodeAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "srv-1", "10.0.0.1", "krun://1", "arm64", 60000, now, corr, n1,true)));
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "worker-1", "10.0.0.2", "krun://1", "arm64", 60000, now, corr, n2,true)));

    var ds = enterprise_ctx::DaemonSetAggregate { .. };
    let template_security = workload_ctx::PodSecurityPosture { uid: 405, gid: 100, .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_daemonset(db, hub, "default", "node-agent", "alpine:3.10", "[\"/bin/sh\"]", "[\"sleep 30\"]", "{}", "app", "agent", 0, template_security, corr, ds)));
    let ops = controller_service::reconcile_controllers_ext(db, hub, "/tmp/k3s-unit-storage", now);
    assert(ops >= 2);
    var ds_pods: workload_ctx::PodAggregate[>..] = [];
    assert(!kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db, ds.meta.id[..], ds_pods)));
    assert(ds_pods.len == 2);
    assert(ds_pods[0].node_name[..] != ds_pods[1].node_name[..]);
    for i in ds_pods.len {
        let owner = if ds_pods[i].node_name[..] == n1.name[..] { n1.meta.id[..] } else { n2.meta.id[..] };
        assert(ds_pods[i].security.uid == 405 && ds_pods[i].security.gid == 100);
        assert(ds_pods[i].node_uid[..] == owner);
        assert(ds_pods[i].template_hash[..] == "v1" && ds_pods[i].liveness_cmd.len == 0);
    }

    // 4. Quota now blocks additional pod in `default` (hard_pods=2, already 2) including controller spawns
    assert(kboot_ddd::is_err(enterprise_service::check_namespace_quota(db, "default", "pods")));
    var qjob = enterprise_ctx::JobAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_job(db, hub, "default", "blocked-job", "alpine:3.10", "", "", "{}", 1, 1, 1, template_security, corr, qjob)));
    let _ = controller_service::reconcile_controllers_ext(db, hub, "/tmp/k3s-unit-storage", now);
    var blocked_pods: workload_ctx::PodAggregate[>..] = [];
    assert(!kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db, qjob.meta.id[..], blocked_pods)));
    assert(blocked_pods.len == 0);
    // Stricter second quota in same namespace must also be enforced (q1 allows 2 configmaps, q2 allows 1)
    var cm1 = config_ctx::ConfigMapAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_write_configmap(db, hub, "default", "cm-1", "{\"k\":\"v\"}", false, corr, cm1)));
    var q2 = enterprise_ctx::ResourceQuotaAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_quota(db, "default", "lim-strict", 10, 10, 1, 10, q2)));
    assert(kboot_ddd::is_err(enterprise_service::check_namespace_quota(db, "default", "configmaps")));

    // 5. Job terminal convergence + CronJob 5-field matcher
    var job = enterprise_ctx::JobAggregate { completions: 2, parallelism: 1, backoff_limit: 2, status: "Active", .. };
    assert(enterprise_ctx::job_reconcile_evaluate(job, 0, 0, 0) == 1);
    assert(enterprise_ctx::job_reconcile_evaluate(job, 1, 0, 0) == 0);
    assert(enterprise_ctx::job_reconcile_evaluate(job, 0, 2, 0) == 0 && job.status[..] == "Complete");
    var fjob = enterprise_ctx::JobAggregate { completions: 1, parallelism: 1, backoff_limit: 1, status: "Active", .. };
    assert(enterprise_ctx::job_reconcile_evaluate(fjob, 0, 0, 2) == 0 && fjob.status[..] == "Failed");
    assert(enterprise_ctx::cron_matches_epoch_minute("*/5 * * * *", 100));
    assert(!enterprise_ctx::cron_matches_epoch_minute("*/5 * * * *", 101));
    // DOM & Month matching: epoch minute 0 is 1970-01-01 00:00 UTC (dom=1, month=1)
    assert(enterprise_ctx::cron_matches_epoch_minute("0 0 1 1 *", 0));
    assert(!enterprise_ctx::cron_matches_epoch_minute("0 0 1 1 *", 1440));
    assert(!enterprise_ctx::cron_matches_epoch_minute("0 0 1 1 *", 31 * 1440));

    // 6. PVC 1-to-1 exclusive binding invariant
    var evs = kboot_ddd::EventCollector { .. };
    var pvc = enterprise_ctx::PvcAggregate { name: "data", phase: "Pending", .. };
    var long_path: u8[>..] = [];
    for i in 256 { long_path.push(97); }
    assert(kboot_ddd::is_err(enterprise_ctx::pvc_bind(pvc, "pv-long", long_path[..], evs, corr)));
    assert(pvc.phase[..] == "Pending" && pvc.host_path.len == 0 && pvc.volume_name.len == 0);
    assert(!kboot_ddd::is_err(enterprise_ctx::pvc_bind(pvc, "pv-1", "/tmp/p1", evs, corr)));
    assert(pvc.phase[..] == "Bound" && pvc.volume_name[..] == "pv-1");
    assert(kboot_ddd::is_err(enterprise_ctx::pvc_bind(pvc, "pv-2", "/tmp/p2", evs, corr)));

    // 7. CRD + Dynamic Custom Resource CRUD
    var crd = enterprise_ctx::CrdAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_crd(db, "apps.k3s.io", "v1", "widgets", "Widget", "Namespaced", crd)));
    var cr = enterprise_ctx::CustomObjectAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_custom_object(db, crd, "default", "w1", "{\"size\":\"large\"}", cr)));
    var crs: enterprise_ctx::CustomObjectRow[>..] = [];
    var cr_payload: u8[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::qry_list_custom_objects(db, "apps.k3s.io", "v1", "widgets", "default", crs, cr_payload)));
    assert(crs.len == 1 && crs[0].name[..] == "w1");

    // 8. Join Token creation & SHA-256 verification
    var raw_jt: u8[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_join_token(db, "", "system:nodes", "", 3600, "worker-1", raw_jt)));
    var grant = enterprise_service::JoinTokenRecord { .. };
    assert(enterprise_service::qry_verify_join_token(db, raw_jt[..], now, grant) && grant.role[..] == "system:nodes" && grant.node_name[..] == "worker-1" && grant.node_uid[..] == n2.meta.id[..]);
    assert(!enterprise_service::qry_verify_join_token(db, "K10wrongtoken", now, grant));

    // 9. Secret Encryption Key Rotation (k1 -> k2)
    let k1 = "old-master-key-0123456789abcdef!";
    let k2 = "new-master-key-fedcba9876543210!";
    var sec = config_ctx::SecretAggregate { .. };
    var keys = enterprise_service::EncStateRecord { exists: true, enabled: true,
        primary_key_id: "k1", primary_key: kboot_ddd::clip(k1,127), .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_save_enc_state(db,keys,true)));
    assert(!kboot_ddd::is_err(apiserver_service::cmd_write_secret(db, hub, "default", "rot-sec", "Opaque", "{\"PW\":\"topsecret\"}", corr, sec)));
    keys.primary_key_id = "k2"; keys.primary_key = kboot_ddd::clip(k2,127);
    var rotated: i64 = 0;
    assert(!kboot_ddd::is_err(enterprise_service::cmd_apply_enc_state(db,keys,rotated)));
    assert(rotated == 1);
    var dec_sec = config_ctx::SecretAggregate { .. };
    var dec_pt: u8[>..] = [];
    let ok_new, e_new = apiserver_service::qry_get_secret_decrypted(db, "default", "rot-sec", dec_sec, dec_pt);
    assert(ok_new && !kboot_ddd::is_err(e_new));
    var wrong: u8[>..] = [];
    assert(kboot_ddd::is_err(secret_cipher::decrypt_secret(k1,"k2",dec_sec.encrypted_blob[..],wrong)));
    assert(dec_pt[..] == "{\"PW\":\"topsecret\"}");

    // 10. Security Regression Tests: RBAC worker scoping, HTTP chunked overflow, Protobuf varint OOB,
    //     X.509 EKU/hostname/issuer verification, krun container ID validation, atomic snapshot preservation.
    var node_id = auth_middleware::AuthIdentity { authenticated: true, subject: "system:node:worker-1", node_name: "worker-1", node_uid: n2.meta.id, worker_grant: "grant", role: "system:nodes", .. };
    assert(auth_middleware::authorize_full(db, node_id, "PUT", "pods/status", "default"));
    assert(auth_middleware::authorize_full(db, node_id, "POST", "pods/finalize", "default"));
    assert(!auth_middleware::authorize_full(db, node_id, "POST", "pods", "default"));
    assert(!auth_middleware::authorize_full(db, node_id, "POST", "pods/exec", "default"));

    var chunk_ovf: u8[>..] = [];
    chunk_ovf.append("POST /api/v1/namespaces/default/pods HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n");
    var parsed_req = kboot_http::RequestSync { .. };
    var wclose = false;
    assert(net_services::try_parse_http_request(chunk_ovf, parsed_req, "", "", "", wclose) < 0);

    var bad_pb: u8[>..] = [];
    bad_pb.append("k8s\x00");
    // Field 1 length-delimited with negative/huge varint 0xffffffffffffffff
    let evil_varint: u8[11] = [0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
    bad_pb.append(evil_varint[..]);
    var pb_out: u8[>..] = [];
    assert(!k8s_router::decode_k8s_pb_to_json(bad_pb[..], "ConfigMap", pb_out));

    assert(cri_runtime::is_safe_container_id("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"));
    assert(!cri_runtime::is_safe_container_id("../info"));
    assert(!cri_runtime::is_safe_container_id("a1b2c3d4e5f6\r\n"));
    assert(!cri_runtime::is_safe_container_id("short"));

    let tmp_pki = "/tmp/k3s-test-sec-pki";
    var issued_ca: u8[>..] = []; var issued_srv: u8[>..] = []; var issued_key: u8[>..] = [];
    assert(!kboot_ddd::is_err(tls_pki::issue_pki(tmp_pki,"",true,"",issued_ca,issued_srv,issued_key)));
    var ca_der: u8[>..] = []; var srv_der: u8[>..] = []; var srv_key: u8[>..] = [];
    assert(tls_pki::load_pki_der(tmp_pki, ca_der, srv_der, srv_key));
    assert(issued_ca[..] == ca_der[..] && issued_srv[..] == srv_der[..] && issued_key[..] == srv_key[..]);
    var lpub: u8[>..] = []; var lcn: u8[>..] = []; var lorg: u8[>..] = [];
    // Server cert valid for 127.0.0.1 serverAuth, rejected for wrong host and rejected as clientAuth!
    assert(crypto_tls::x509_verify_signed_by_ca(srv_der[..], ca_der[..], false, "127.0.0.1", lpub, lcn, lorg));
    assert(!crypto_tls::x509_verify_signed_by_ca(srv_der[..], ca_der[..], false, "evil.example.com", lpub, lcn, lorg));
    assert(!crypto_tls::x509_verify_signed_by_ca(srv_der[..], ca_der[..], true, "", lpub, lcn, lorg));
    var cinfo: u8[>..] = [];
    assert(!kboot_ddd::is_err(tls_pki::cert_info(str(tmp_pki, "/serving.crt")[..], cinfo)));
    assert(find(cinfo[..], "issuer=CN=k3s-ca") >= 0);
    assert(find(cinfo[..], "notBefore=") >= 0 && find(cinfo[..], "notBefore=250101000000Z") < 0);
    assert(find(cinfo[..], "notAfter=") >= 0 && find(cinfo[..], "Z") >= 0);

    // Atomic snapshot preserves destination when source fails
    let dst_snap = "/tmp/k3s-test-preserve-snap.db";
    assert(write_file(dst_snap, "EXISTING-GOOD-DB"));
    assert(kboot_ddd::is_err(tls_pki::sqlite_snapshot("/tmp/does-not-exist-k3s-src.db", dst_snap)));
    var after_snap: u8[>..] = [];
    assert(read_file(dst_snap, after_snap) && after_snap[..] == "EXISTING-GOOD-DB");
    let _ = delete_file(dst_snap);

    // 11. k3s-go Enterprise GA Parity Unit Tests
    // 11a. RFC 6455 Section 1.3 WebSocket SHA-1 Accept Test Vector
    var ws_acc: u8[>..] = [];
    net_services::ws_compute_accept("dGhlIHNhbXBsZSBub25jZQ==", ws_acc);
    assert(ws_acc[..] == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    var exec_cmd: u8[>..] = [];
    assert(net_services::parse_exec_query_cmd_json("command=sh&command=-c&command=echo%20ok&stdout=true", exec_cmd));
    assert(exec_cmd[..] == "[\"sh\",\"-c\",\"echo ok\"]");

    // 11b. Label & Field Selector matching
    assert(k8s_router::matches_label_selector("{\"k8s-app\":\"nginx-app-clusterip\"}", "k8s-app=nginx-app-clusterip"));
    assert(!k8s_router::matches_label_selector("{\"k8s-app\":\"other\"}", "k8s-app=nginx-app-clusterip"));
    assert(k8s_router::matches_label_selector("{\"k8s-app\":\"other\"}", "k8s-app!=nginx-app-clusterip"));
    let sample_pod = workload_ctx::PodAggregate { ns: "default", name: "web-0", phase: "Running", node_name: "srv-1", .. };
    var fields: k8s_router::PodField[>..] = [];
    assert(k8s_router::parse_pod_fields("status.phase=Running",fields));
    assert(k8s_router::matches_pod_fields(sample_pod,fields[..]));
    fields.clear();
    assert(k8s_router::parse_pod_fields("status.phase=Pending",fields));
    assert(!k8s_router::matches_pod_fields(sample_pod,fields[..]));
    fields.clear();
    assert(k8s_router::parse_pod_fields("status.phase=Running,metadata.name=web-0",fields));
    assert(k8s_router::matches_pod_fields(sample_pod,fields[..]));
    fields.clear();
    assert(!k8s_router::parse_pod_fields("metadata.name=web-0,spec.unsupported=1",fields));

    // 11c. NodePort + LoadBalancer Service + StorageClass + NetworkPolicy
    var np_svc = config_ctx::ServiceAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_service_ext(db, hub, "default", "np-svc", "NodePort", 80, 80, 30096, "http", "k8s-app", "np", corr, np_svc)));
    assert(np_svc.node_port == 30096 && np_svc.port_name[..] == "http");
    var lb_svc = config_ctx::ServiceAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_service_ext(db, hub, "default", "lb-svc", "LoadBalancer", 81, 80, 0, "http", "k8s-app", "lb", corr, lb_svc)));
    assert(lb_svc.service_type[..] == "LoadBalancer" && lb_svc.node_port >= 30000);
    assert(!kboot_ddd::is_err(apiserver_service::cmd_delete_core(db,hub,apiserver_service::CoreResource.Services,"default","lb-svc","","",corr)));

    var scs: enterprise_service::StorageClassRecord[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::qry_list_storage_classes(db, scs)));
    assert(scs.len >= 1 && scs[0].name[..] == "local-path" && scs[0].is_default);

    var npr = enterprise_service::NetworkPolicyRecord { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_write_network_policy(db, "default", "intra-ns", "{\"spec\":{\"podSelector\":{}}}", false, npr)));
    var nps: enterprise_service::NetworkPolicyRecord[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::qry_list_network_policies(db, "default", nps)));
    assert(nps.len == 1 && nps[0].name[..] == "intra-ns");
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_network_policy(db, "default", "intra-ns")));

    // 11d. Bootstrap Token TTL=0 / List / Delete
    var bt_raw: u8[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_join_token(db, "abcdef.0123456789abcdef", "system:nodes", "forever-tok", 0, "worker-2", bt_raw)));
    assert(bt_raw[..] == "abcdef.0123456789abcdef");
    var bt_list: enterprise_service::JoinTokenRecord[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::qry_list_join_tokens(db, now, bt_list)));
    assert(bt_list.len >= 2);
    assert(enterprise_service::qry_verify_join_token(db,bt_raw[..],now,grant));
    assert(grant.node_uid.len == 0);
    let pending = grant.id;
    var del_tid: u8[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_join_token(db, "abcdef", del_tid)));
    assert(del_tid[..] == "abcdef");
    // Simulate a grant revoked between authentication and the writer transaction.
    var delayed = cluster_ctx::NodeAggregate { .. };
    assert(kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db,hub,
        "worker-2","10.0.0.3","krun://1","arm64",60000,now,corr,delayed,true,pending[..])));
    let registered, query = apiserver_service::qry_get_node(db,"worker-2",delayed);
    assert(!registered && !kboot_ddd::is_err(query));
    assert(enterprise_service::qry_verify_join_token(db,raw_jt[..],now,grant));
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_join_token(db,grant.id[..],del_tid)));
    assert(kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db,hub,
        "worker-1","10.0.0.9","krun://1","arm64",60000,now,corr,delayed,true,grant.id[..])));
    let present, checked = apiserver_service::qry_get_node(db,"worker-1",delayed);
    assert(present && !kboot_ddd::is_err(checked) && delayed.internal_ip[..] == "10.0.0.2");

    // 11e. Secrets Encryption disable -> plaintext -> enable -> encrypted roundtrip
    let dis_st = enterprise_service::EncStateRecord {
        exists: true, enabled: false, stage: "reencrypt_finished", provider: "k3s:enc:v1",
        primary_key_id: "k2", primary_key: kboot_ddd::clip(k2, 127),
    };
    var upd_n: i64 = 0;
    assert(!kboot_ddd::is_err(enterprise_service::cmd_apply_enc_state(db, dis_st, upd_n)));
    assert(upd_n == 1);
    let ok_plain, e_plain = apiserver_service::qry_get_secret_decrypted(db, "default", "rot-sec", dec_sec, dec_pt);
    assert(ok_plain && !kboot_ddd::is_err(e_plain) && dec_pt[..] == "{\"PW\":\"topsecret\"}");
    let en_st = enterprise_service::EncStateRecord {
        exists: true, enabled: true, stage: "reencrypt_finished", provider: "k3s:enc:v1",
        primary_key_id: "k3", primary_key: "brand-new-k3-master-key-0123456789!",
    };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_apply_enc_state(db, en_st, upd_n)));
    assert(upd_n == 1);
    let ok_k3, e_k3 = apiserver_service::qry_get_secret_decrypted(db, "default", "rot-sec", dec_sec, dec_pt);
    assert(ok_k3 && !kboot_ddd::is_err(e_k3) && dec_pt[..] == "{\"PW\":\"topsecret\"}");

    // 11f. Certificate Check + Rotate-CA
    var chk_out: u8[>..] = [];
    assert(!kboot_ddd::is_err(tls_pki::cert_check(tmp_pki, chk_out)));
    assert(find(chk_out[..], "serving.crt is ok") >= 0);
    assert(!kboot_ddd::is_err(tls_pki::issue_pki(tmp_pki,"",true,"",issued_ca,issued_srv,issued_key)));
    var new_ca_der: u8[>..] = []; var new_srv_der: u8[>..] = []; var new_srv_key: u8[>..] = [];
    assert(tls_pki::load_pki_der(tmp_pki, new_ca_der, new_srv_der, new_srv_key));
    assert(new_ca_der[..] != ca_der[..]);
    assert(crypto_tls::x509_verify_signed_by_ca(new_srv_der[..], new_ca_der[..], false, "127.0.0.1", lpub, lcn, lorg));

    // 11g. K8s $(VAR) expansion in container args (hardened-ingress.yaml)
    var exp_out: u8[>..] = [];
    runtime_ctx::expand_k8s_var_refs("$(NODE_IP) $(POD_NAMESPACE)/$(POD_NAME)", sample_pod, "192.0.2.18", exp_out);
    assert(exp_out[..] == "192.0.2.18 default/web-0");

    // 11h. Full Multi-Rule / Multi-Subject RBAC + Group matching + CRUD
    var mrole = enterprise_ctx::RbacRoleAggregate { .. };
    let mrules = "[{\"apiGroups\":[\"\"],\"resources\":[\"pods\"],\"verbs\":[\"get\",\"watch\"]},{\"apiGroups\":[\"\"],\"resources\":[\"configmaps\"],\"verbs\":[\"create\"]},{\"apiGroups\":[\"\"],\"resources\":[\"services\"],\"verbs\":[\"*\"]}]";
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_role(db, true, "", "system:multi-reader", "get", "pods", mrole, mrules)));
    var mrb = enterprise_ctx::RbacBindingAggregate { .. };
    let msubjs = "[{\"kind\":\"User\",\"name\":\"alice\"},{\"kind\":\"ServiceAccount\",\"name\":\"reader\",\"namespace\":\"kube-system\"},{\"kind\":\"Group\",\"name\":\"system:serviceaccounts:kube-system\"}]";
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_role_binding(db, true, "", "system:multi-bind", "system:multi-reader", "alice", mrb, msubjs)));
    assert(enterprise_service::authorize_dynamic_rbac(db, "alice", "GET", "pods", "default"));
    assert(enterprise_service::authorize_dynamic_rbac(db, "alice", "POST", "configmaps", "default"));
    assert(enterprise_service::authorize_dynamic_rbac(db, "alice", "DELETE", "services", "kube-system"));
    assert(!enterprise_service::authorize_dynamic_rbac(db, "alice", "DELETE", "pods", "default"));
    assert(enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:kube-system:reader", "POST", "configmaps", "default"));
    assert(enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:kube-system:other", "GET", "pods", "default"));
    assert(!enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:default:other", "GET", "pods", "default"));
    var got_r = enterprise_ctx::RbacRoleAggregate { .. };
    let found_r, _ = enterprise_service::qry_get_role(db, true, "", "system:multi-reader", got_r);
    assert(found_r && got_r.rules_json[..] == mrules);
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_role_binding(db, true, "", "system:multi-bind")));
    assert(!enterprise_service::authorize_dynamic_rbac(db, "alice", "GET", "pods", "default"));
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_role(db, true, "", "system:multi-reader")));

    // 11i. Pure-K Metrics Server formatting (metrics.k8s.io/v1beta1)
    var mres: u8[>..] = [];
    k8s_format::format_metrics_v1beta1_resources(mres);
    assert(find(mres[..], "\"NodeMetrics\"") >= 0 && find(mres[..], "\"PodMetrics\"") >= 0);
    var mnode = cluster_ctx::NodeAggregate { name: "node-1", .. };
    var nm_out: u8[>..] = [];
    k8s_format::format_node_metrics(mnode, 12500000, 4194304, 1700000000000, nm_out);
    assert(find(nm_out[..], "\"cpu\":\"12500000n\"") >= 0 && find(nm_out[..], "\"memory\":\"4096Ki\"") >= 0);
    var pm_out: u8[>..] = [];
    k8s_format::format_pod_metrics(sample_pod, 5000000, 2097152, 1700000000000, pm_out);
    assert(find(pm_out[..], "\"PodMetrics\"") >= 0 && find(pm_out[..], "\"memory\":\"2048Ki\"") >= 0);

    // 11j. Cluster-scoped & Namespaced Gateway API CRDs + HTTPRoute L7 matching
    var gwc_crd = enterprise_ctx::CrdAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_crd(db, "gateway.networking.k8s.io", "v1", "gatewayclasses", "GatewayClass", "Cluster", gwc_crd)));
    var hr_crd = enterprise_ctx::CrdAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_crd(db, "gateway.networking.k8s.io", "v1", "httproutes", "HTTPRoute", "Namespaced", hr_crd)));
    var gwc = enterprise_ctx::CustomObjectAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_custom_object(db, gwc_crd, "", "traefik", "{\"controllerName\":\"traefik.io/gateway-controller\"}", gwc)));
    var gwc_json: u8[>..] = [];
    k8s_format::format_custom_obj(gwc, gwc_json);
    assert(find(gwc_json[..], "\"Accepted\"") >= 0 && find(gwc_json[..], "\"Programmed\"") >= 0);
    var hr = enterprise_ctx::CustomObjectAggregate { .. };
    let hr_body = "{\"spec\":{\"hostnames\":[\"api.example.com\"],\"rules\":[{\"matches\":[{\"path\":{\"type\":\"PathPrefix\",\"value\":\"/v1\"}}],\"backendRefs\":[{\"name\":\"api-svc\",\"port\":8080}]}]}}";
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_custom_object(db, hr_crd, "default", "api-route", hr_body, hr)));
    var r_ns: u8[>..] = []; var r_svc: u8[>..] = []; var r_port: i64 = 0;
    assert(net_services::match_httproute(db, "api.example.com", "/v1/items", r_ns, r_svc, r_port));
    assert(r_ns[..] == "default" && r_svc[..] == "api-svc" && r_port == 8080);
    assert(!net_services::match_httproute(db, "other.example.com", "/v1/items", r_ns, r_svc, r_port));
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_custom_object(db, "gateway.networking.k8s.io", "v1", "httproutes", "default", "api-route")));
    assert(!net_services::match_httproute(db, "api.example.com", "/v1/items", r_ns, r_svc, r_port));

    // 11k. /apis CRD group deduplication, Custom CA CN/Org adoption, Service externalTrafficPolicy/externalIPs, Bootstrap Token Secret auth
    var all_crds: enterprise_ctx::CrdAggregate[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::qry_list_crds(db, all_crds)));
    var apis_json: u8[>..] = [];
    k8s_format::format_apis_groups_with_crds(all_crds[..], apis_json);
    let first_gw = find(apis_json[..], "\"name\":\"gateway.networking.k8s.io\"");
    assert(first_gw >= 0 && find(apis_json[first_gw + 1..], "\"name\":\"gateway.networking.k8s.io\"") < 0);

    var custom_ca_key: u8[121] = [0; 121];
    var custom_ca_der: u8[>..] = [];
    assert(crypto_tls::ecdsa_generate_sec1(custom_ca_key[..]));
    assert(tls_pki::build_x509_p256("acme-root-ca", "acme-org", "acme-root-ca", "acme-org", custom_ca_key[56..121], custom_ca_key[..], 0, "", custom_ca_der));
    let custom_pki = "/tmp/k3s_test_custom_ca";
    assert(tls_pki::mkdir_p(custom_pki));
    assert(tls_pki::write_pem_pair(str(custom_pki, "/server-ca.crt")[..], str(custom_pki, "/server-ca.key")[..], custom_ca_der[..], custom_ca_key[..]));
    var cca_out: u8[>..] = []; var csrv_out: u8[>..] = []; var ckey_out: u8[>..] = [];
    assert(!kboot_ddd::is_err(tls_pki::issue_pki(custom_pki, "", false, custom_pki, cca_out, csrv_out, ckey_out)));
    assert(tls_pki::load_pki_der(custom_pki, cca_out, csrv_out, ckey_out));
    assert(crypto_tls::x509_verify_signed_by_ca(csrv_out[..], custom_ca_der[..], false, "127.0.0.1", lpub, lcn, lorg));
    let _ = delete_file(str(custom_pki, "/server-ca.crt")[..]); let _ = delete_file(str(custom_pki, "/server-ca.key")[..]);
    let _ = delete_file(str(custom_pki, "/serving.crt")[..]); let _ = delete_file(str(custom_pki, "/serving.key")[..]);
    let _ = delete_file(str(custom_pki, "/client-admin.crt")[..]); let _ = delete_file(str(custom_pki, "/client-admin.key")[..]);

    var loc_svc = config_ctx::ServiceAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_service_ext(db, hub, "default", "local-np", "NodePort", 8080, 8080, 30097, "http", "app", "local", corr, loc_svc, "{}", "{}", 0, "", "Local", "203.0.113.10,198.51.100.7")));
    var got_loc = config_ctx::ServiceAggregate { .. };
    let found_loc, _ = apiserver_service::qry_get_service(db, "default", "local-np", got_loc);
    assert(found_loc && got_loc.external_traffic_policy[..] == "Local" && got_loc.external_ips[..] == "203.0.113.10,198.51.100.7");
    var loc_json: u8[>..] = [];
    k8s_format::format_service(got_loc, loc_json);
    assert(find(loc_json[..], "\"externalTrafficPolicy\":\"Local\"") >= 0);
    assert(find(loc_json[..], "\"externalIPs\":[\"203.0.113.10\",\"198.51.100.7\"]") >= 0);

    var bt_sec = config_ctx::SecretAggregate { .. };
    let bt_plain = "{\"token-id\":\"07401b\",\"token-secret\":\"f395accd246ae52d\",\"usage-bootstrap-authentication\":\"true\"}";
    assert(!kboot_ddd::is_err(apiserver_service::cmd_write_secret(db, hub, "kube-system", "bootstrap-token-07401b", "bootstrap.kubernetes.io/token", bt_plain, corr, bt_sec)));
    var bt_raw_req: u8[>..] = [];
    bt_raw_req.append("GET /api/v1/nodes HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer 07401b.f395accd246ae52d\r\n\r\n");
    var bt_req = kboot_http::RequestSync { .. };
    var bt_close = false;
    assert(net_services::try_parse_http_request(bt_raw_req, bt_req, "", "", "", bt_close) > 0);
    let bt_id = auth_middleware::authenticate_full(db, bt_req, "admin-secret", "jwt-secret", "tls-secret", 1700000000);
    assert(bt_id.authenticated && bt_id.subject[..] == "system:bootstrap:07401b" && bt_id.role[..] == "system:bootstrappers" && bt_id.method[..] == "bootstrap-token");
    var bt_bad_raw: u8[>..] = [];
    bt_bad_raw.append("GET /api/v1/nodes HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer 07401b.wrongsecret12345\r\n\r\n");
    var bt_bad_req = kboot_http::RequestSync { .. };
    assert(net_services::try_parse_http_request(bt_bad_raw, bt_bad_req, "", "", "", bt_close) > 0);
    let bt_bad = auth_middleware::authenticate_full(db, bt_bad_req, "admin-secret", "jwt-secret", "tls-secret", 1700000000);
    assert(!bt_bad.authenticated);

    // Bootstrap-token expiration must reject impossible calendar dates and
    // non-canonical timestamp suffixes instead of silently accepting them.
    var bt_exp_sec = config_ctx::SecretAggregate { .. };
    let bt_exp_plain = "{\"token-id\":\"074002\",\"token-secret\":\"abcdef1234567890\",\"usage-bootstrap-authentication\":\"true\",\"expiration\":\"2024-04-31T00:00:00Z\"}";
    assert(!kboot_ddd::is_err(apiserver_service::cmd_write_secret(db, hub, "kube-system", "bootstrap-token-074002", "bootstrap.kubernetes.io/token", bt_exp_plain, corr, bt_exp_sec)));
    var bt_exp_raw: u8[>..] = [];
    bt_exp_raw.append("GET /api/v1/nodes HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer 074002.abcdef1234567890\r\n\r\n");
    var bt_exp_req = kboot_http::RequestSync { .. };
    assert(net_services::try_parse_http_request(bt_exp_raw, bt_exp_req, "", "", "", bt_close) > 0);
    let bt_exp_id = auth_middleware::authenticate_full(db, bt_exp_req, "admin-secret", "jwt-secret", "tls-secret", 1700000000);
    assert(!bt_exp_id.authenticated);

    let bt_suffix_plain = "{\"token-id\":\"074003\",\"token-secret\":\"abcdef1234567890\",\"usage-bootstrap-authentication\":\"true\",\"expiration\":\"2099-01-01T00:00:00Z+00:00\"}";
    assert(!kboot_ddd::is_err(apiserver_service::cmd_write_secret(db, hub, "kube-system", "bootstrap-token-074003", "bootstrap.kubernetes.io/token", bt_suffix_plain, corr, bt_exp_sec)));
    var bt_suffix_raw: u8[>..] = [];
    bt_suffix_raw.append("GET /api/v1/nodes HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer 074003.abcdef1234567890\r\n\r\n");
    var bt_suffix_req = kboot_http::RequestSync { .. };
    assert(net_services::try_parse_http_request(bt_suffix_raw, bt_suffix_req, "", "", "", bt_close) > 0);
    let bt_suffix_id = auth_middleware::authenticate_full(db, bt_suffix_req, "admin-secret", "jwt-secret", "tls-secret", 1700000000);
    assert(!bt_suffix_id.authenticated);

    // 11l. Pure-K RFC 1952 Gzip Compress/Decompress + CRC tamper rejection + AWS SigV4
    var sample_snap: u8[>..] = [];
    sample_snap.append("SQLite format 3\0");
    for _ in 512 { sample_snap.push(0); }
    sample_snap.append("K3s-Enterprise-GA-Snapshot-Payload-Repeat-");
    for _ in 64 { sample_snap.push('A'); }
    var gz_buf: u8[>..] = [];
    assert(snapshot_io::crc32("") == 0);
    assert(snapshot_io::crc32("123456789") == 0xcbf43926);
    var all_bytes: u8[>..] = [];
    for i in 256 { all_bytes.push(i as u8); }
    assert(snapshot_io::crc32(all_bytes[..]) == 0x29058c73);
    // zlib reference values across the bulk CRC threshold and all tail sizes.
    var bulk_crc: u8[>..] = [];
    for _ in 65 { bulk_crc.append(all_bytes[..]); }
    assert(snapshot_io::crc32(bulk_crc[1..16384]) == 0xc9c65f7f);
    assert(snapshot_io::crc32(bulk_crc[1..16385]) == 0x1271457f);
    assert(snapshot_io::crc32(bulk_crc[1..16386]) == 0x65adc2f3);
    assert(snapshot_io::crc32(bulk_crc[1..16387]) == 0x18dd80c5);
    assert(snapshot_io::crc32(bulk_crc[1..16388]) == 0xa01d5588);
    assert(snapshot_io::crc32(bulk_crc[1..16389]) == 0x36ac3dd3);
    assert(snapshot_io::crc32(bulk_crc[1..16390]) == 0xbd843451);
    assert(snapshot_io::crc32(bulk_crc[1..16391]) == 0x27b0afee);
    assert(snapshot_io::crc32(bulk_crc[1..16392]) == 0x0bf305fe);
    snapshot_io::gzip_compress(sample_snap[..], gz_buf);
    assert(snapshot_io::is_gzip(gz_buf[..]) && gz_buf.len < sample_snap.len);
    var ungz_buf: u8[>..] = [];
    assert(snapshot_io::gzip_decompress(gz_buf[..], ungz_buf) && ungz_buf[..] == sample_snap[..]);
    gz_buf[gz_buf.len - 5] ^= 0xff; // Flip CRC byte
    assert(!snapshot_io::gzip_decompress(gz_buf[..], ungz_buf));
    let s3_cfg = snapshot_io::S3Config {
        enabled: true, endpoint: "http://127.0.0.1:9000", bucket: "k3s-snaps",
        region: "us-east-1", access_key: "minioadmin", secret_key: "miniosecret", folder: "prod", insecure: true,
    };
    var auth_sig: u8[>..] = [];
    snapshot_io::s3_sigv4_auth(s3_cfg, "PUT", "/k3s-snaps/prod/s1.gz", "", "127.0.0.1:9000",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "20261217", "20261217T120000Z", auth_sig);
    assert(starts_with(auth_sig[..], "AWS4-HMAC-SHA256 Credential=minioadmin/20261217/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));

    // 11m. Real NetworkPolicy Ingress Enforcement + StatefulSet Ordinal Reconciliation
    var np_deny = enterprise_service::NetworkPolicyRecord { .. };
    let deny_spec = "{\"spec\":{\"podSelector\":{},\"policyTypes\":[\"Ingress\"]}}";
    assert(!kboot_ddd::is_err(enterprise_service::cmd_write_network_policy(db, "default", "default-deny", deny_spec, false, np_deny)));
    assert(!enterprise_service::networkpolicy_allows_ingress(db, "default", "{\"app\":\"web\"}", 8080));
    var np_allow = enterprise_service::NetworkPolicyRecord { .. };
    let allow_spec = "{\"spec\":{\"podSelector\":{\"matchLabels\":{\"app\":\"web\"}},\"ingress\":[{\"ports\":[{\"port\":8080,\"protocol\":\"TCP\"}]}],\"policyTypes\":[\"Ingress\"]}}";
    assert(!kboot_ddd::is_err(enterprise_service::cmd_write_network_policy(db, "default", "allow-web-8080", allow_spec, false, np_allow)));
    assert(enterprise_service::networkpolicy_allows_ingress(db, "default", "{\"app\":\"web\"}", 8080));
    assert(!enterprise_service::networkpolicy_allows_ingress(db, "default", "{\"app\":\"web\"}", 9090));
    assert(!enterprise_service::networkpolicy_allows_ingress(db, "default", "{\"app\":\"other\"}", 8080));
    // A partial result must never authorize a connection, even after allow-web-8080.
    var bad_policy = enterprise_service::NetworkPolicyRecord { .. };
    assert(kboot_ddd::is_err(enterprise_service::cmd_write_network_policy(db,"default","bad","{\"spec\":{\"podSelector\":{},\"ingress\":[null]}}",false,bad_policy)));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"SAVEPOINT policy_fault")));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"UPDATE k3s_network_policies SET spec_json='{' WHERE name='default-deny'")));
    assert(!enterprise_service::networkpolicy_allows_ingress(db,"default","{\"app\":\"web\"}",8080));
    assert(!enterprise_service::networkpolicy_allows_egress(db,"default","{}",8080));
    assert(kboot_ddd::is_err(enterprise_service::qry_list_network_policies(db,"default",nps)));
    assert(nps.len == 0);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"ROLLBACK TO policy_fault")));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"ALTER TABLE k3s_network_policies RENAME TO unavailable_policies")));
    assert(!enterprise_service::networkpolicy_allows_ingress(db,"default","{}",8080));
    assert(!enterprise_service::networkpolicy_allows_egress(db,"default","{}",8080));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"ROLLBACK TO policy_fault; RELEASE policy_fault")));
    assert(enterprise_service::networkpolicy_allows_ingress(db,"default","{\"app\":\"web\"}",8080));
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_network_policy(db, "default", "default-deny")));
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_network_policy(db, "default", "allow-web-8080")));

    var sts = enterprise_ctx::StatefulSetAggregate { .. };
    let sts_sec = workload_ctx::PodSecurityPosture { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_statefulset(db, "default", "db", "db-hl", 2, "alpine:3.10", "", "", "{}", "app", "db", 5432, sts_sec, sts)));
    // Wave E: StatefulSet must respect the active hard_pods=2 ResourceQuota in default before quota is cleared.
    let _ = controller_service::reconcile_controllers_once(db, hub, now + 45000);
    var sts_p0_q = workload_ctx::PodAggregate { .. };
    let f_p0_q, _ = apiserver_service::qry_get_pod(db, "default", "db-0", sts_p0_q);
    assert(!f_p0_q);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DELETE FROM k3s_resource_quotas WHERE namespace='default'")));
    assert(controller_service::reconcile_controllers_once(db, hub, now + 50000) >= 1);
    var sts_p0 = workload_ctx::PodAggregate { .. }; var sts_p1 = workload_ctx::PodAggregate { .. };
    let f_p0, _ = apiserver_service::qry_get_pod(db, "default", "db-0", sts_p0);
    let f_p1_early, _ = apiserver_service::qry_get_pod(db, "default", "db-1", sts_p1);
    assert(f_p0 && !f_p1_early && sts_p0.owner_uid[..] == sts.meta.id[..]);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "UPDATE k3s_pods SET phase='Running', ready=1 WHERE namespace='default' AND name='db-0'")));
    assert(controller_service::reconcile_controllers_once(db, hub, now + 55000) >= 1);
    let f_p1, _ = apiserver_service::qry_get_pod(db, "default", "db-1", sts_p1);
    assert(f_p1 && sts_p1.owner_uid[..] == sts.meta.id[..]);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "UPDATE k3s_pods SET phase='Running', ready=1 WHERE namespace='default' AND name='db-1'")));
    assert(!kboot_ddd::is_err(enterprise_service::cmd_scale_statefulset(db, "default", "db", 1, sts)));
    let _ = controller_service::reconcile_controllers_once(db, hub, now + 70000);
    let f_p1_after, _ = apiserver_service::qry_get_pod(db, "default", "db-1", sts_p1);
    assert(!f_p1_after || sts_p1.deletion_timestamp_ms > 0);
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_statefulset(db, hub, "default", "db", corr)));

    // 11n. Pure-K YAML-to-JSON Multi-Doc, HelmChart CRD, HPA Reconcile, PDB Eviction, LimitRange & Cluster Members
    let y_multi = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: auto-cm\n  namespace: default\ndata:\n  mode: prod\n  note: |\n    line1\n    line2\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: ydep\nspec:\n  replicas: 2\n  template:\n    spec:\n      containers:\n      - name: c1\n        image: alpine:3.10\n        ports:\n        - containerPort: 8080\n";
    var yds: i64[>..] = []; var yde: i64[>..] = [];
    yaml_parser::split_yaml_docs(y_multi, yds, yde);
    assert(yds.len == 2);
    var yj0: u8[>..] = []; var yj1: u8[>..] = [];
    assert(yaml_parser::yaml_doc_to_json(y_multi[yds[0]..yde[0]], yj0));
    assert(yaml_parser::yaml_doc_to_json(y_multi[yds[1]..yde[1]], yj1));
    assert(yj0.len > 40 && yj1.len > 40 && starts_with(yj0[..], "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\""));
    assert(starts_with(yj1[..], "{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\""));

    var hc_crd = enterprise_ctx::CrdAggregate { .. };
    assert(enterprise_service::qry_find_crd(db, "helm.cattle.io", "v1", "helmcharts", hc_crd));
    assert(hc_crd.kind[..] == "HelmChart");

    var hdep = workload_ctx::DeploymentAggregate { .. };
    var sec_hpa = workload_ctx::PodSecurityPosture { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_deployment(db, hub, "default", "hpa-web", 1, "alpine:3.10", "", "", "{}", "", "", 8080, "app", "hpa-web", sec_hpa, corr, hdep)));
    var hpa = enterprise_service::HpaRecord { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_hpa(db, "default", "hpa-web", "Deployment", "hpa-web", 3, 5, 70, 0, hpa)));
    let _ = controller_service::reconcile_controllers_once(db, hub, now + 90000);
    let fd_h, _ = apiserver_service::qry_get_deployment(db, "default", "hpa-web", hdep);
    assert(fd_h && hdep.replicas == 3);
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_hpa(db, "default", "hpa-web")));

    var pdb = enterprise_service::PdbRecord { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_pdb(db, "default", "web-pdb", 2, -1, "app", "hpa-web", pdb)));
    var p_exp: i64 = 0; var p_hlth: i64 = 0; var p_des: i64 = 0; var p_allow: i64 = 0;
    enterprise_service::pdb_compute_health(db, pdb, p_exp, p_hlth, p_des, p_allow);
    assert(p_des == 2 && p_allow == 0);
    var sample_hpa_pod = workload_ctx::PodAggregate { ns: "default", labels_json: "{\"app\":\"hpa-web\"}" };
    assert(!enterprise_service::pdb_allows_eviction(db, sample_hpa_pod));
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_pdb(db, "default", "web-pdb")));
    assert(enterprise_service::pdb_allows_eviction(db, sample_hpa_pod));

    var lr = enterprise_service::LimitRangeRecord { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_limit_range(db, "default", "mem-limits", "{\"limits\":[{\"type\":\"Container\",\"default\":{\"memory\":\"256Mi\"}}]}", lr)));
    var lrs: enterprise_service::LimitRangeRecord[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::qry_list_limit_ranges(db, "default", lrs)) && lrs.len == 1);
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_limit_range(db, "default", "mem-limits")));

    enterprise_service::cmd_register_cluster_member(db, "srv-1", "https://127.0.0.1:6443", "https://127.0.0.1:2380");
    enterprise_service::cmd_register_cluster_member(db, "srv-2", "https://127.0.0.1:6444", "https://127.0.0.1:2381");
    var mems: enterprise_service::ClusterMemberRecord[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::qry_list_cluster_members(db, mems)) && mems.len == 2);
    enterprise_service::cmd_remove_cluster_member(db, "srv-2");
    mems.clear();
    assert(!kboot_ddd::is_err(enterprise_service::qry_list_cluster_members(db, mems)) && mems.len == 1 && mems[0].name[..] == "srv-1");

    // 11o. Pure-K IPv6/CIDR/AAAA DNS, loadBalancerSourceRanges Firewall, Dual-Stack Services, & Conformance CRUD
    var v6_b: u8[16] = [0; 16];
    assert(net_services::parse_ipv6_bytes("2001:cafe:43::10", v6_b[..]));
    assert(v6_b[0] == 0x20 && v6_b[1] == 0x01 && v6_b[14] == 0x00 && v6_b[15] == 0x10);
    assert(!net_services::parse_ipv6_bytes("2001::cafe::1", v6_b[..]));
    var v6_d: u8[>..] = [];
    assert(net_services::derive_ipv6_from_cidr("2001:cafe:43::/112", 16, v6_d) && v6_d[..] == "2001:cafe:43::10");
    assert(net_services::ipv4_in_cidr("10.20.30.40", "10.20.0.0/16"));
    assert(!net_services::ipv4_in_cidr("127.0.0.1", "10.0.0.0/8"));
    assert(net_services::lb_source_allowed("[\"10.0.0.0/8\",\"127.0.0.0/8\"]", "127.0.0.1"));
    assert(!net_services::lb_source_allowed("[\"10.0.0.0/8\"]", "127.0.0.1"));

    var dsvc = config_ctx::ServiceAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_service_ext(
        db, hub, "default", "ds-web", "ClusterIP", 80, 80, 0, "", "app", "ds-web", corr, dsvc,
        "{}", "{}", 0, "", "Cluster", "", "Local", "[\"10.0.0.0/8\"]", "RequireDualStack", "[\"IPv4\",\"IPv6\"]", "2001:cafe:43::42"
    )));
    assert(dsvc.cluster_ip6[..] == "2001:cafe:43::42" && dsvc.internal_traffic_policy[..] == "Local");
    // Build RFC 3596 AAAA query (QTYPE=28) for ds-web.default.svc.cluster.local
    var q6: u8[>..] = [];
    let q6_hdr: u8[12] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    q6.append(q6_hdr[..]);
    var q6_name: u8[>..] = [];
    net_services::dns_encode_fqdn("ds-web", "default", "svc", q6_name);
    q6.append(q6_name[..]);
    let q6_tail: u8[4] = [0, 28, 0, 1];
    q6.append(q6_tail[..]);
    var r6: u8[>..] = [];
    assert(net_services::build_dns_response(db, q6[..], r6) && r6.len >= 32);
    assert(r6[3] == 0x80 && r6[7] == 1); // NOERROR + 1 AAAA answer
    assert(r6[r6.len - 16] == 0x20 && r6[r6.len - 15] == 0x01 && r6[r6.len - 1] == 0x42);

    var lse = enterprise_service::LeaseRecord { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_upsert_lease(db, "kube-system", "k3s-leader", "srv-1", 15, "2026-01-01T00:00:00Z", "2026-01-01T00:00:05Z", 1, lse)));
    assert(lse.holder_identity[..] == "srv-1" && lse.lease_transitions == 1);
    assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_lease(db, "kube-system", "k3s-leader")));

    var pc = enterprise_service::PriorityClassRecord { .. };
    let f_pc, _ = enterprise_service::qry_get_priority_class(db, "system-cluster-critical", pc);
    assert(f_pc && pc.value == 2000000000);
    var ic = enterprise_service::IngressClassRecord { .. };
    let f_ic, _ = enterprise_service::qry_get_ingress_class(db, "traefik", ic);
    assert(f_ic && ic.is_default);
    var rc_rec = enterprise_service::RuntimeClassRecord { .. };
    let f_rc, _ = enterprise_service::qry_get_runtime_class(db, "krun", rc_rec);
    assert(f_rc && rc_rec.handler[..] == "krun");
    var as_rec = enterprise_service::ApiServiceRecord { .. };
    let f_as, _ = enterprise_service::qry_get_api_service(db, "v1beta1.metrics.k8s.io", as_rec);
    assert(f_as && as_rec.group_name[..] == "metrics.k8s.io");

    // 11p. M17-M19 Pure-K Unit Tests: Raft HA, Node Relay, Disjoint Pod CIDRs, Taints/Affinity, RFC 6902 Patch, emptyDir/initContainers/sidecars/probes
    assert(raft_cluster::quorum_size(1) == 1);
    assert(raft_cluster::quorum_size(2) == 2);
    assert(raft_cluster::quorum_size(3) == 2);
    assert(raft_cluster::quorum_size(5) == 3);
    var rpeers: raft_cluster::RaftPeer[>..] = [];
    raft_cluster::parse_peers("s1=https://10.0.0.1:6443,s2=https://10.0.0.2:6443", rpeers);
    assert(rpeers.len == 2);
    raft_cluster::upsert_peer(rpeers, "s3", "https://10.0.0.3:6443");
    assert(rpeers.len == 3);

    // Raft RPC unit verification (vote grant + higher-term step-down + stale-term rejection)
    assert(raft_cluster::init_meta_mutex());
    defer raft_cluster::release_meta_mutex();
    let rdir = "/tmp/k3s-unit-raft-test";
    let _ = make_dir_all(rdir);
    let init_rm = raft_cluster::RaftMeta {
        enabled: true, term: 2, voted_for: "", role: "leader",
        self_name: "s1", self_url: "https://10.0.0.1:6443",
        leader_name: "s1", leader_url: "https://10.0.0.1:6443",
        commit_index: 5, last_applied: 5, last_rv: 1, last_hb_ms: 1000,
        cluster_secret: "unit-raft-sec", peers_csv: "s1=https://10.0.0.1:6443,s2=https://10.0.0.2:6443,s3=https://10.0.0.3:6443",
    };
    assert(raft_cluster::save_meta(rdir, init_rm));
    var rreq = kboot_http::RequestSync { method: "POST", path: "/_k3s/raft/vote", .. };
    rreq.headers.push(kboot_http::HeaderKV { name: "Authorization", value: "Bearer unit-raft-sec" });
    rreq.body.append("{\"term\":3,\"candidateName\":\"s2\",\"lastCommitIndex\":5}");
    var rresp = kboot_http::ResponseSync { .. };
    assert(raft_cluster::handle_raft_rpc(db, rdir, "", rreq, rresp));
    assert(rresp.status == 200 && find(rresp.body[..], "\"voteGranted\":true") >= 0);
    var after_rm = raft_cluster::RaftMeta { .. };
    assert(raft_cluster::load_meta(rdir, after_rm) && after_rm.term == 3 && after_rm.role[..] == "follower" && after_rm.voted_for[..] == "s2");
    // Stale term append must be rejected
    var areq = kboot_http::RequestSync { method: "POST", path: "/_k3s/raft/append", .. };
    areq.headers.push(kboot_http::HeaderKV { name: "Authorization", value: "Bearer unit-raft-sec" });
    areq.body.append("{\"term\":2,\"leaderName\":\"s1\",\"leaderUrl\":\"https://10.0.0.1:6443\",\"commitIndex\":6}");
    var aresp = kboot_http::ResponseSync { .. };
    assert(raft_cluster::handle_raft_rpc(db, rdir, "", areq, aresp));
    assert(aresp.status == 200 && find(aresp.body[..], "\"ok\":false") >= 0);
    let _ = delete_file("/tmp/k3s-unit-raft-test/raft-meta.json");

    // Node Relay secret derivation & disjoint per-node /24 Pod CIDR allocation
    let rs1 = node_relay::derive_relay_secret("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    let rs2 = node_relay::derive_relay_secret("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    assert(rs1.len == 63 && node_relay::ct_eq(rs1[..], rs2[..]));
    var mn1 = cluster_ctx::NodeAggregate { .. };
    var mn2 = cluster_ctx::NodeAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "m17-n1", "10.0.0.11", "krun://1.0", "arm64", 60000, now, corr, mn1, true, "", 10251)));
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "m17-n2", "10.0.0.12", "krun://1.0", "arm64", 60000, now, corr, mn2, true, "", 10252)));
    assert(mn1.pod_cidr.len > 0 && mn2.pod_cidr.len > 0 && mn1.pod_cidr[..] != mn2.pod_cidr[..]);
    assert(mn1.kubelet_port == 10251 && mn2.kubelet_port == 10252);

    // Taints/Tolerations + nodeSelector + nodeAffinity scheduler predicate
    var tnode = mn1;
    tnode.taints_json = "[{\"key\":\"env\",\"value\":\"prod\",\"effect\":\"NoSchedule\"}]";
    tnode.labels_json = "{\"tier\":\"gpu\",\"zone\":\"us-a\"}";
    assert(!scheduler_service::node_matches_pod_constraints(tnode, "{}"));
    assert(scheduler_service::node_matches_pod_constraints(tnode, "{\"tolerations\":[{\"key\":\"env\",\"operator\":\"Equal\",\"value\":\"prod\",\"effect\":\"NoSchedule\"}],\"nodeSelector\":{\"tier\":\"gpu\"}}"));
    assert(!scheduler_service::node_matches_pod_constraints(tnode, "{\"tolerations\":[{\"key\":\"env\",\"operator\":\"Exists\",\"effect\":\"NoSchedule\"}],\"nodeSelector\":{\"tier\":\"cpu\"}}"));
    assert(scheduler_service::node_matches_pod_constraints(tnode, "{\"tolerations\":[{\"operator\":\"Exists\"}],\"affinity\":{\"nodeAffinity\":{\"requiredDuringSchedulingIgnoredDuringExecution\":{\"nodeSelectorTerms\":[{\"matchExpressions\":[{\"key\":\"zone\",\"operator\":\"In\",\"values\":[\"us-a\",\"us-b\"]},{\"key\":\"tier\",\"operator\":\"Exists\"}]}]}}}}"));
    assert(!scheduler_service::node_matches_pod_constraints(tnode, "{\"tolerations\":[{\"operator\":\"Exists\"}],\"affinity\":{\"nodeAffinity\":{\"requiredDuringSchedulingIgnoredDuringExecution\":{\"nodeSelectorTerms\":[{\"matchExpressions\":[{\"key\":\"zone\",\"operator\":\"NotIn\",\"values\":[\"us-a\"]}]}]}}}}"));

    // RFC 6902 JSON Patch engine
    var jp_out: u8[>..] = [];
    assert(!api_write::apply_json_patch("{\"metadata\":{\"labels\":{\"a\":\"1\"}}}", "{}", jp_out));
    assert(api_write::apply_json_patch("{\"metadata\":{\"labels\":{\"a\":\"1\"}}}", "[{\"op\":\"add\",\"path\":\"/metadata/labels/b\",\"value\":\"2\"},{\"op\":\"replace\",\"path\":\"/metadata/labels/a\",\"value\":\"9\"}]", jp_out));
    assert(find(jp_out[..], "\"b\":\"2\"") >= 0 && find(jp_out[..], "\"a\":\"9\"") >= 0);

    // M19 pod_wire parsing (emptyDir, initContainers, sidecars, readinessProbe, livenessProbe, nodeSelector, tolerations)
    var pwn: json::Node[>..] = []; var pwb: u8[>..] = [];
    let pw_spec, pw_err = json::parse("{\"nodeSelector\":{\"tier\":\"gpu\"},\"tolerations\":[{\"key\":\"env\",\"operator\":\"Exists\",\"effect\":\"NoSchedule\"}],\"volumes\":[{\"name\":\"work\",\"emptyDir\":{}}],\"initContainers\":[{\"name\":\"prep\",\"image\":\"busybox\",\"command\":[\"sh\",\"-c\",\"echo hi > /work/msg\"],\"volumeMounts\":[{\"name\":\"work\",\"mountPath\":\"/work\"}]}],\"containers\":[{\"name\":\"app\",\"image\":\"busybox\",\"command\":[\"sleep\",\"60\"],\"ports\":[{\"containerPort\":8080}],\"volumeMounts\":[{\"name\":\"work\",\"mountPath\":\"/work\"}],\"readinessProbe\":{\"httpGet\":{\"path\":\"/healthz\",\"port\":8080}},\"livenessProbe\":{\"tcpSocket\":{\"port\":8080}}},{\"name\":\"side\",\"image\":\"busybox\",\"command\":[\"sleep\",\"60\"]}]}", pwn, pwb);
    assert(pw_err.len == 0 && pw_spec);
    var pw_c = pod_wire::Container { .. };
    assert(pod_wire::container(pw_spec, pw_c));
    assert(find(pw_c.extra[..], "\"initContainers\"") >= 0 && find(pw_c.extra[..], "\"sidecars\"") >= 0);
    assert(find(pw_c.extra[..], "\"emptyDir\"") >= 0 && find(pw_c.extra[..], "\"readinessProbe\"") >= 0);

    check_daemon_deletion();
    print("test_enterprise OK");
}

// Use fresh node leases, independent of the simulated expiry above.
fn check_daemon_deletion() {
    var db, eopen = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(eopen));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    var hub = kboot_realtime::WakeHub { .. };
    let corr = kboot_ddd::correlation_new("user", "admin", "cluster");
    let now = kboot_ddd::now_ms();

    var n1 = cluster_ctx::NodeAggregate { .. };
    var n2 = cluster_ctx::NodeAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "srv-1", "10.0.0.1", "krun://1", "arm64", 60000, now, corr, n1,true)));
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "worker-1", "10.0.0.2", "krun://1", "arm64", 60000, now, corr, n2,true)));

    var ds = enterprise_ctx::DaemonSetAggregate { .. };
    let template_security = workload_ctx::PodSecurityPosture { uid: 405, gid: 100, .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_daemonset(db, hub, "default", "node-agent", "alpine:3.10", "[\"/bin/sh\"]", "[\"sleep 30\"]", "{}", "app", "agent", 0, template_security, corr, ds)));
    assert(controller_service::reconcile_controllers_ext(db,hub,"/tmp/k3s-unit-storage",now) >= 2);
    var ds_pods: workload_ctx::PodAggregate[>..] = [];
    // Force a storage error after both children have been updated. Neither
    // those updates nor the controller deletion may escape the transaction.
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "CREATE TEMP TRIGGER reject_daemon BEFORE DELETE ON k3s_daemonsets BEGIN SELECT RAISE(ABORT,'delete failed'); END;")));
    assert(kboot_ddd::is_err(enterprise_service::cmd_delete_daemonset(db,hub,"default","node-agent",now,corr)));
    var controllers: enterprise_ctx::DaemonSetAggregate[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::qry_list_daemonsets(db,"default",controllers,"node-agent")));
    assert(controllers.len == 1 && controllers[0].meta.id[..] == ds.meta.id[..]);
    ds_pods.clear();
    assert(!kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db,ds.meta.id[..],ds_pods)));
    assert(ds_pods.len == 2);
    for i in ds_pods.len { assert(ds_pods[i].deletion_timestamp_ms == 0); }
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,"DROP TRIGGER reject_daemon;")));
    var stale_ds = workload_ctx::PodAggregate { .. };
    for phase in 2 {
        if phase == 1 {
            assert(!kboot_ddd::is_err(enterprise_service::cmd_delete_daemonset(db,hub,"default","node-agent",now,corr)));
            ds_pods.clear();
            assert(!kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db,ds.meta.id[..],ds_pods)));
            assert(ds_pods.len == 2);
            for i in ds_pods.len { assert(ds_pods[i].deletion_timestamp_ms == now); }
        }
        // A concurrent decision can race another placement or final deletion.
        let denied = apiserver_service::cmd_create_pod_ext(db,hub,"default","stale-daemon",ds.image[..],
            ds.command[..],ds.args[..],"{}","{}","","",0,0,"Always",ds.meta.id[..],"","","v1","",
            n1.name[..],ds.security,corr,stale_ds,"{}","{}",n1.meta.id[..],0,"main",ds.meta.version);
        assert(kboot_ddd::is_err(denied) && denied.message[..] == "daemonset owner or placement changed");
    }
}
