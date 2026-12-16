// Enterprise GA Integration Tests: Dynamic RBAC, ServiceAccounts, Quotas, DaemonSet,
// Job/CronJob, PVC 1-to-1 Binding, CRD/CustomObject, Join Tokens, Secret Key Rotation & Online Snapshots

import std;
import os;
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
import k3s.src.infrastructure.net_services;
import k3s.src.infrastructure.cri_runtime;
import k3s.src.application.apiserver_service;
import k3s.src.application.enterprise_service;
import k3s.src.application.controller_service;
import k3s.src.interfaces.auth_middleware;
import k3s.src.interfaces.k8s_router;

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
    var crs: enterprise_ctx::CustomObjectAggregate[>..] = [];
    assert(!kboot_ddd::is_err(enterprise_service::qry_list_custom_objects(db, "apps.k3s.io", "v1", "widgets", "default", crs)));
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
    var parsed_req = kboot_http::Request { .. };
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
    assert(find(cinfo[..], "notBefore=250101000000Z") >= 0);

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

    print("test_enterprise OK");
}
