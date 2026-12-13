// Enterprise GA Integration Tests: Dynamic RBAC, ServiceAccounts, Quotas, DaemonSet,
// Job/CronJob, PVC 1-to-1 Binding, CRD/CustomObject, Join Tokens, Secret Key Rotation & Online Snapshots

import std;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import k3s from "..";
import k3s.src.domain.cluster_ctx;
import k3s.src.domain.workload_ctx;
import k3s.src.domain.config_ctx;
import k3s.src.domain.enterprise_ctx;
import k3s.src.infrastructure.schema;
import k3s.src.infrastructure.secret_cipher;
import k3s.src.infrastructure.tls_pki;
import k3s.src.application.apiserver_service;
import k3s.src.application.enterprise_service;
import k3s.src.application.controller_service;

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
    var role = enterprise_ctx::RbacRoleAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_role(db, false, "default", "pod-reader", "get,list", "pods", role)));
    var rb = enterprise_ctx::RbacBindingAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_role_binding(db, false, "default", "bind-ci", "pod-reader", "system:serviceaccount:default:ci-bot", rb)));
    assert(enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:default:ci-bot", "GET", "pods", "default"));
    assert(!enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:default:ci-bot", "DELETE", "pods", "default"));
    assert(!enterprise_service::authorize_dynamic_rbac(db, "system:serviceaccount:default:ci-bot", "GET", "secrets", "default"));

    // 2. ResourceQuota admission guard
    var q = enterprise_ctx::ResourceQuotaAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_quota(db, "default", "lim", 1, 1, 2, 1, q)));
    assert(!kboot_ddd::is_err(enterprise_service::check_namespace_quota(db, "default", "pods")));

    // 3. Multi-node DaemonSet scheduling (2 Ready nodes -> 2 pinned Pods)
    var n1 = cluster_ctx::NodeAggregate { .. };
    var n2 = cluster_ctx::NodeAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "srv-1", "10.0.0.1", "kiri://1", "arm64", 60000, now, corr, n1)));
    assert(!kboot_ddd::is_err(apiserver_service::cmd_register_or_renew_node(db, hub, "worker-1", "10.0.0.2", "kiri://1", "arm64", 60000, now, corr, n2)));

    var ds = enterprise_ctx::DaemonSetAggregate { .. };
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_daemonset(db, hub, "default", "node-agent", "alpine:3.10", "/bin/sh", "sleep 30", "{}", "app", "agent", 0, corr, ds)));
    let ops = controller_service::reconcile_controllers_ext(db, hub, "/tmp/k3s-unit-storage", now);
    assert(ops >= 2);
    var ds_pods: workload_ctx::PodAggregate[>..] = [];
    assert(!kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db, ds.meta.id[..], ds_pods)));
    assert(ds_pods.len == 2);
    assert(ds_pods[0].node_name[..] != ds_pods[1].node_name[..]);

    // 4. Quota now blocks additional pod in `default` (hard_pods=1, already 2)
    assert(kboot_ddd::is_err(enterprise_service::check_namespace_quota(db, "default", "pods")));

    // 5. Job terminal convergence + CronJob 5-field matcher
    var job = enterprise_ctx::JobAggregate { completions: 2, parallelism: 1, backoff_limit: 2, status: "Active", .. };
    assert(enterprise_ctx::job_reconcile_evaluate(job, 0, 0, 0) == 1);
    assert(enterprise_ctx::job_reconcile_evaluate(job, 1, 0, 0) == 0);
    assert(enterprise_ctx::job_reconcile_evaluate(job, 0, 2, 0) == 0 && job.status[..] == "Complete");
    var fjob = enterprise_ctx::JobAggregate { completions: 1, parallelism: 1, backoff_limit: 1, status: "Active", .. };
    assert(enterprise_ctx::job_reconcile_evaluate(fjob, 0, 0, 2) == 0 && fjob.status[..] == "Failed");
    assert(enterprise_ctx::cron_matches_epoch_minute("*/5 * * * *", 100));
    assert(!enterprise_ctx::cron_matches_epoch_minute("*/5 * * * *", 101));

    // 6. PVC 1-to-1 exclusive binding invariant
    var evs = kboot_ddd::EventCollector { .. };
    var pvc = enterprise_ctx::PvcAggregate { name: "data", phase: "Pending", .. };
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
    assert(!kboot_ddd::is_err(enterprise_service::cmd_create_join_token(db, "system:nodes", 3600, raw_jt)));
    var role_out: u8[>..] = [];
    assert(enterprise_service::qry_verify_join_token(db, raw_jt[..], now, role_out) && role_out[..] == "system:nodes");
    assert(!enterprise_service::qry_verify_join_token(db, "K10wrongtoken", now, role_out));

    // 9. Secret Encryption Key Rotation (k1 -> k2)
    let k1 = "old-master-key-0123456789abcdef!";
    let k2 = "new-master-key-fedcba9876543210!";
    var sec = config_ctx::SecretAggregate { .. };
    assert(!kboot_ddd::is_err(apiserver_service::cmd_create_secret(db, hub, k1, "k1", "default", "rot-sec", "Opaque", "{\"PW\":\"topsecret\"}", corr, sec)));
    var rotated: i64 = 0;
    assert(!kboot_ddd::is_err(enterprise_service::cmd_rotate_secret_encryption(db, k1, "k1", k2, "k2", rotated)));
    assert(rotated == 1);
    var dec_sec = config_ctx::SecretAggregate { .. };
    var dec_pt: u8[>..] = [];
    // Old key must now fail, new key succeeds!
    let _, e_old = apiserver_service::qry_get_secret_decrypted(db, k1, "default", "rot-sec", dec_sec, dec_pt);
    assert(kboot_ddd::is_err(e_old));
    let ok_new, e_new = apiserver_service::qry_get_secret_decrypted(db, k2, "default", "rot-sec", dec_sec, dec_pt);
    assert(ok_new && !kboot_ddd::is_err(e_new));
    assert(dec_pt[..] == "{\"PW\":\"topsecret\"}");

    print("test_enterprise OK");
}
