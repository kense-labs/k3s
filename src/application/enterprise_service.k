// Application Layer: Enterprise CQRS Services (RBAC, ServiceAccounts, ResourceQuotas,
// DaemonSets, Jobs, CronJobs, PVCs, Ingresses, CRDs, Custom Objects, Events, Join Tokens & Key Rotation)

namespace enterprise_service;

import std;
import json;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;
import src.domain.enterprise_ctx;
import src.infrastructure.schema;
import src.infrastructure.secret_cipher;
import src.application.apiserver_service;

fn col_s(stmt: u64, col: i32, out: u8[>..]&) {
    out.clear();
    kboot_orm::stmt_text(stmt, col, out);
}

// ---------------------------------------------------------------------------
// 1. Kubernetes Events (`v1/events`)
// ---------------------------------------------------------------------------

fn emit_k8s_event(db: const kboot_orm::Db&, ns: const u8[:], kind: const u8[:],
                  name: const u8[:], reason: const u8[:], message: const u8[:],
                  event_type: const u8[:]) {
    let now = kboot_ddd::now_ms();
    let ev_meta = kboot_ddd::aggregate_create("ev");
    let stmt, err = kboot_orm::db_prepare(db, "INSERT INTO k3s_events (id, namespace, involved_kind, involved_name, reason, message, event_type, count, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ev_meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, if ns.len > 0 { ns } else { "default" });
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, kind);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, reason);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, message);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, if event_type.len > 0 { event_type } else { "Normal" });
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, now);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
}

fn prune_old_events(db: const kboot_orm::Db&, max_rows: i64) {
    if max_rows <= 0 { return; }
    let stmt, err = kboot_orm::db_prepare(db, "DELETE FROM k3s_events WHERE id NOT IN (SELECT id FROM k3s_events ORDER BY created_at_ms DESC LIMIT ?)");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, max_rows);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
}

fn qry_list_events(db: const kboot_orm::Db&, ns: const u8[:],
                   out: enterprise_ctx::K8sEventRecord[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sql: const u8[:] = if ns.len > 0 {
        "SELECT id, namespace, involved_kind, involved_name, reason, message, event_type, count, created_at_ms FROM k3s_events WHERE namespace = ? ORDER BY created_at_ms DESC LIMIT 200"
    } else {
        "SELECT id, namespace, involved_kind, involved_name, reason, message, event_type, count, created_at_ms FROM k3s_events ORDER BY created_at_ms DESC LIMIT 200"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var ik: u8[>..] = []; var inm: u8[>..] = [];
    var rsn: u8[>..] = []; var msg: u8[>..] = []; var et: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, nsb); col_s(stmt, 2, ik); col_s(stmt, 3, inm);
        col_s(stmt, 4, rsn); col_s(stmt, 5, msg); col_s(stmt, 6, et);
        out.push(enterprise_ctx::K8sEventRecord {
            id: kboot_ddd::clip(id[..], 63),
            ns: kboot_ddd::clip(nsb[..], 63),
            involved_kind: kboot_ddd::clip(ik[..], 31),
            involved_name: kboot_ddd::clip(inm[..], 63),
            reason: kboot_ddd::clip(rsn[..], 63),
            message: kboot_ddd::clip(msg[..], 255),
            event_type: kboot_ddd::clip(et[..], 15),
            count: kboot_orm::sqlite_col_int(stmt, 7),
            created_at_ms: kboot_orm::sqlite_col_int(stmt, 8),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 2. Cluster Join Tokens (`k3s token create` — SHA-256 hashed at rest!)
// ---------------------------------------------------------------------------

fn hash_token_hex(raw_tok: const u8[:], out: u8[>..]&) {
    let d = kboot_auth::sha256(raw_tok);
    out.clear();
    kboot_auth::hex_encode(d[..], out);
}

fn cmd_create_join_token(db: const kboot_orm::Db&, role: const u8[:], ttl_sec: i64,
                         raw_token_out: u8[>..]&) -> kboot_ddd::DomainError {
    let now = kboot_ddd::now_ms();
    let tid = kboot_ddd::aggregate_create("jt");
    var raw: u8[>..] = [];
    var rbytes: u8[24] = [0; 24];
    var r1: u8[>..] = [];
    if !random_bytes(rbytes[..]) {
        return kboot_ddd::err_infra("csprng_failed", "system CSPRNG unavailable for join token");
    }
    kboot_auth::hex_encode(rbytes[..], r1);
    format(raw, "K10", r1[..]);
    var thash: u8[>..] = [];
    hash_token_hex(raw[..], thash);
    let r = if role.len > 0 { role } else { "system:nodes" };
    let exp = if ttl_sec > 0 { now + ttl_sec * 1000 } else { now + 86400 * 1000 };

    let stmt, err = kboot_orm::db_prepare(db, "INSERT INTO k3s_join_tokens (id, token_hash, role, expires_at_ms, revoked, created_at_ms) VALUES (?, ?, ?, ?, 0, ?)");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, tid.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, thash[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, r);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, exp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, now);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("token_insert_failed", "failed creating join token"); }
    raw_token_out.clear();
    raw_token_out.append(raw[..]);
    return kboot_ddd::ok_err();
}

fn qry_verify_join_token(db: const kboot_orm::Db&, raw_tok: const u8[:], now_ms: i64,
                         role_out: u8[>..]&) -> bool {
    if raw_tok.len < 8 { return false; }
    var thash: u8[>..] = [];
    hash_token_hex(raw_tok, thash);
    let stmt, err = kboot_orm::db_prepare(db, "SELECT role, expires_at_ms, revoked FROM k3s_join_tokens WHERE token_hash = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, thash[..]);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false;
    }
    var r: u8[>..] = []; col_s(stmt, 0, r);
    let exp = kboot_orm::sqlite_col_int(stmt, 1);
    let rev = kboot_orm::sqlite_col_int(stmt, 2);
    kboot_orm::sqlite_finalize(stmt);
    if rev != 0 || (exp > 0 && now_ms > exp) { return false; }
    role_out.clear();
    role_out.append(r[..]);
    return true;
}

// ---------------------------------------------------------------------------
// 3. Dynamic RBAC (`rbac.authorization.k8s.io/v1`)
// ---------------------------------------------------------------------------

fn cmd_create_role(db: const kboot_orm::Db&, cluster_scoped: bool, ns: const u8[:],
                   name: const u8[:], verbs_csv: const u8[:], resources_csv: const u8[:],
                   out: enterprise_ctx::RbacRoleAggregate&) -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    let meta = kboot_ddd::aggregate_create("role");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let nsv: const u8[:] = if cluster_scoped { "" } else if ns.len > 0 { ns } else { "default" };
    let vcsv: const u8[:] = if verbs_csv.len > 0 { verbs_csv } else { "get,list" };
    let rcsv: const u8[:] = if resources_csv.len > 0 { resources_csv } else { "pods" };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT OR REPLACE INTO k3s_roles (id, cluster_scoped, namespace, name, verbs_csv, resources_csv, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, if cluster_scoped { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, nsv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, vcsv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, rcsv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("role_save_failed", "failed saving Role"); }
    out = enterprise_ctx::RbacRoleAggregate {
        meta: meta, cluster_scoped: cluster_scoped, ns: kboot_ddd::clip(nsv, 63),
        name: lbl.raw, verbs_csv: kboot_ddd::clip(vcsv, 127), resources_csv: kboot_ddd::clip(rcsv, 255),
    };
    return kboot_ddd::ok_err();
}

fn cmd_create_role_binding(db: const kboot_orm::Db&, cluster_scoped: bool, ns: const u8[:],
                           name: const u8[:], role_name: const u8[:], subject_name: const u8[:],
                           out: enterprise_ctx::RbacBindingAggregate&) -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    if role_name.len == 0 || subject_name.len == 0 {
        return kboot_ddd::err_validation("binding", "roleRef.name and subjects[0].name are required");
    }
    let meta = kboot_ddd::aggregate_create("rb");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let nsv: const u8[:] = if cluster_scoped { "" } else if ns.len > 0 { ns } else { "default" };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT OR REPLACE INTO k3s_role_bindings (id, cluster_scoped, namespace, name, role_name, subject_name, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, if cluster_scoped { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, nsv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, role_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, subject_name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("rb_save_failed", "failed saving RoleBinding"); }
    out = enterprise_ctx::RbacBindingAggregate {
        meta: meta, cluster_scoped: cluster_scoped, ns: kboot_ddd::clip(nsv, 63),
        name: lbl.raw, role_name: kboot_ddd::clip(role_name, 63), subject_name: kboot_ddd::clip(subject_name, 127),
    };
    return kboot_ddd::ok_err();
}

// Dynamic SQLite RBAC evaluator: checks ClusterRoleBindings + namespace RoleBindings for `subject`.
fn authorize_dynamic_rbac(db: const kboot_orm::Db&, subject: const u8[:],
                          method: const u8[:], resource: const u8[:], req_ns: const u8[:]) -> bool {
    if subject.len == 0 { return false; }
    let stmt, err = kboot_orm::db_prepare(db, """
        SELECT r.cluster_scoped, r.namespace, r.name, r.verbs_csv, r.resources_csv
        FROM k3s_role_bindings b
        JOIN k3s_roles r ON r.name = b.role_name AND (r.cluster_scoped = 1 OR r.namespace = b.namespace)
        WHERE b.subject_name = ? AND (b.cluster_scoped = 1 OR b.namespace = ?)
        """);
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, subject);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, req_ns);
    var rns: u8[>..] = []; var rnm: u8[>..] = []; var vcsv: u8[>..] = []; var rcsv: u8[>..] = [];
    var allowed = false;
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        let cs = kboot_orm::sqlite_col_int(stmt, 0) != 0;
        col_s(stmt, 1, rns); col_s(stmt, 2, rnm); col_s(stmt, 3, vcsv); col_s(stmt, 4, rcsv);
        let role = enterprise_ctx::RbacRoleAggregate {
            cluster_scoped: cs,
            ns: kboot_ddd::clip(rns[..], 63),
            name: kboot_ddd::clip(rnm[..], 63),
            verbs_csv: kboot_ddd::clip(vcsv[..], 127),
            resources_csv: kboot_ddd::clip(rcsv[..], 255),
        };
        if enterprise_ctx::rbac_role_allows(role, method, resource, req_ns) {
            allowed = true;
            break;
        }
    }
    kboot_orm::sqlite_finalize(stmt);
    return allowed;
}

// ---------------------------------------------------------------------------
// 4. ServiceAccounts & TokenRequest JWT Minting (`v1/serviceaccounts`)
// ---------------------------------------------------------------------------

fn cmd_create_service_account(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                              out: enterprise_ctx::ServiceAccountAggregate&) -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    let meta = kboot_ddd::aggregate_create("sa");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT OR IGNORE INTO k3s_service_accounts (id, namespace, name, automount_token, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, 1, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("sa_write_failed", "failed saving service account"); }
    out = enterprise_ctx::ServiceAccountAggregate { meta: meta, ns: kboot_ddd::clip(ns, 63), name: lbl.raw, automount_token: true };
    return kboot_ddd::ok_err();
}

fn qry_list_service_accounts(db: const kboot_orm::Db&, ns: const u8[:],
                             out: enterprise_ctx::ServiceAccountAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, namespace, name, automount_token, version, created_at_ms, updated_at_ms FROM k3s_service_accounts WHERE namespace = ? ORDER BY name ASC");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, nsb); col_s(stmt, 2, nm);
        out.push(enterprise_ctx::ServiceAccountAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 4), kboot_orm::sqlite_col_int(stmt, 5), kboot_orm::sqlite_col_int(stmt, 6), 0),
            ns: kboot_ddd::clip(nsb[..], 63),
            name: kboot_ddd::clip(nm[..], 63),
            automount_token: kboot_orm::sqlite_col_int(stmt, 3) != 0,
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn cmd_mint_sa_token(db: const kboot_orm::Db&, jwt_secret: const u8[:],
                     ns: const u8[:], sa_name: const u8[:], ttl_sec: i64,
                     token_out: u8[>..]&) -> kboot_ddd::DomainError {
    // Verify ServiceAccount exists
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id FROM k3s_service_accounts WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, sa_name);
    let found = kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW;
    kboot_orm::sqlite_finalize(stmt);
    if !found { return kboot_ddd::err_not_found("serviceaccount", sa_name); }

    var sub: u8[>..] = [];
    enterprise_ctx::sa_subject(ns, sa_name, sub);
    let now_sec = kboot_ddd::now_ms() / 1000;
    let exp_sec = now_sec + (if ttl_sec > 0 { ttl_sec } else { 3600 });
    var payload: u8[>..] = [];
    payload.append("{\"iss\":\"kubernetes/serviceaccount\",\"sub\":");
    json::format_string(payload, sub[..]);
    payload.append(",\"role\":\"serviceaccount\",\"kubernetes.io/serviceaccount/namespace\":");
    json::format_string(payload, ns);
    format(payload, ",\"iat\":", now_sec, ",\"exp\":", exp_sec, "}");
    token_out.clear();
    kboot_auth::jwt_sign_hs256(payload[..], jwt_secret, token_out);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 5. ResourceQuotas (`v1/resourcequotas`)
// ---------------------------------------------------------------------------

fn cmd_create_quota(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                    hard_pods: i64, hard_secrets: i64, hard_configmaps: i64, hard_pvcs: i64,
                    out: enterprise_ctx::ResourceQuotaAggregate&) -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    let meta = kboot_ddd::aggregate_create("rq");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT OR REPLACE INTO k3s_resource_quotas (id, namespace, name, hard_pods, hard_secrets, hard_configmaps, hard_pvcs, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, hard_pods);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, hard_secrets);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, hard_configmaps);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, hard_pvcs);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("quota_write_failed", "failed saving resource quota"); }
    out = enterprise_ctx::ResourceQuotaAggregate {
        meta: meta, ns: kboot_ddd::clip(ns, 63), name: lbl.raw,
        hard_pods: hard_pods, hard_secrets: hard_secrets, hard_configmaps: hard_configmaps, hard_pvcs: hard_pvcs,
    };
    return kboot_ddd::ok_err();
}

fn check_namespace_quota(db: const kboot_orm::Db&, ns: const u8[:], resource: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT hard_pods, hard_secrets, hard_configmaps, hard_pvcs FROM k3s_resource_quotas WHERE namespace = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    var quotas: enterprise_ctx::ResourceQuotaAggregate[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var q = enterprise_ctx::ResourceQuotaAggregate { .. };
        q.hard_pods = kboot_orm::sqlite_col_int(stmt, 0);
        q.hard_secrets = kboot_orm::sqlite_col_int(stmt, 1);
        q.hard_configmaps = kboot_orm::sqlite_col_int(stmt, 2);
        q.hard_pvcs = kboot_orm::sqlite_col_int(stmt, 3);
        quotas.push(q);
    }
    kboot_orm::sqlite_finalize(stmt);
    if quotas.len == 0 { return kboot_ddd::ok_err(); }

    let csql: const u8[:] = if resource == "pods" { "SELECT COUNT(*) FROM k3s_pods WHERE namespace = ? AND deletion_timestamp_ms = 0" }
        else if resource == "secrets" { "SELECT COUNT(*) FROM k3s_secrets WHERE namespace = ?" }
        else if resource == "configmaps" { "SELECT COUNT(*) FROM k3s_configmaps WHERE namespace = ?" }
        else if resource == "persistentvolumeclaims" { "SELECT COUNT(*) FROM k3s_pvcs WHERE namespace = ?" }
        else { "" };
    if csql.len == 0 { return kboot_ddd::ok_err(); }
    let cs, cerr = kboot_orm::db_prepare(db, csql);
    if kboot_ddd::is_err(cerr) { return cerr; }
    let _ = kboot_orm::sqlite_bind_text(cs, 1, ns);
    var cnt: i64 = 0;
    if kboot_orm::sqlite_step(cs) == kboot_orm::SQLITE_ROW { cnt = kboot_orm::sqlite_col_int(cs, 0); }
    kboot_orm::sqlite_finalize(cs);

    for qi in quotas.len {
        let spec = enterprise_ctx::spec_quota_allows(quotas[qi], resource, cnt);
        if !spec.satisfied {
            return kboot_ddd::err_forbidden(spec.reason[..]);
        }
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 6. DaemonSets (`apps/v1`), Jobs & CronJobs (`batch/v1`), PVCs (`v1`), Ingresses (`networking.k8s.io/v1`)
// ---------------------------------------------------------------------------

fn cmd_create_daemonset(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        ns_name: const u8[:], name: const u8[:], image: const u8[:],
                        command: const u8[:], args: const u8[:], env_json: const u8[:],
                        selector_key: const u8[:], selector_val: const u8[:], container_port: i64,
                        corr: const kboot_ddd::CorrelationContext&,
                        out: enterprise_ctx::DaemonSetAggregate&) -> kboot_ddd::DomainError {
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found, qerr = apiserver_service::qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("namespace", ns_name); }

    var events = kboot_ddd::EventCollector { .. };
    var ds, derr = enterprise_ctx::daemonset_create(ns, name, image, command, args, env_json, selector_key, selector_val, container_port, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_daemonsets (id, namespace, name, image, command, args, env_json, selector_key, selector_val, container_port, desired_scheduled, ready_count, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ds.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ds.ns[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, ds.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, ds.image[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, ds.command[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, ds.args[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, ds.env_json[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, ds.selector_key[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 9, ds.selector_val[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, ds.container_port);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 12, ds.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 13, ds.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 14, ds.meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_conflict("daemonset_exists", "daemonset already exists"); }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = apiserver_service::commit_uow(db, uow, events, hub, "daemonsets");
    if kboot_ddd::is_err(ec) { return ec; }
    out = ds;
    return kboot_ddd::ok_err();
}

fn qry_list_daemonsets(db: const kboot_orm::Db&, ns: const u8[:],
                       out: enterprise_ctx::DaemonSetAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sql: const u8[:] = if ns.len > 0 {
        "SELECT id, namespace, name, image, command, args, env_json, selector_key, selector_val, container_port, desired_scheduled, ready_count, version, created_at_ms, updated_at_ms FROM k3s_daemonsets WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, image, command, args, env_json, selector_key, selector_val, container_port, desired_scheduled, ready_count, version, created_at_ms, updated_at_ms FROM k3s_daemonsets ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = []; var img: u8[>..] = [];
    var cmd: u8[>..] = []; var arg: u8[>..] = []; var env: u8[>..] = []; var sk: u8[>..] = []; var sv: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, nsb); col_s(stmt, 2, nm); col_s(stmt, 3, img);
        col_s(stmt, 4, cmd); col_s(stmt, 5, arg); col_s(stmt, 6, env); col_s(stmt, 7, sk); col_s(stmt, 8, sv);
        out.push(enterprise_ctx::DaemonSetAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 12), kboot_orm::sqlite_col_int(stmt, 13), kboot_orm::sqlite_col_int(stmt, 14), 0),
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 63),
            image: kboot_ddd::clip(img[..], 255), command: kboot_ddd::clip(cmd[..], 255),
            args: kboot_ddd::clip(arg[..], 511), env_json: kboot_ddd::clip(env[..], 1023),
            selector_key: kboot_ddd::clip(sk[..], 63), selector_val: kboot_ddd::clip(sv[..], 63),
            container_port: kboot_orm::sqlite_col_int(stmt, 9),
            desired_scheduled: kboot_orm::sqlite_col_int(stmt, 10),
            ready_count: kboot_orm::sqlite_col_int(stmt, 11),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn cmd_delete_daemonset(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        ns: const u8[:], name: const u8[:], now_ms: i64,
                        corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var list: enterprise_ctx::DaemonSetAggregate[>..] = [];
    let _ = qry_list_daemonsets(db, ns, list);
    var found_id: u8[..63] = "";
    for i in list.len { if list[i].name[..] == name { found_id = list[i].meta.id; break; } }
    if found_id.len == 0 { return kboot_ddd::err_not_found("daemonset", name); }
    var owned: workload_ctx::PodAggregate[>..] = [];
    let _ = apiserver_service::qry_list_pods_by_owner(db, found_id[..], owned);
    for i in owned.len {
        var dummy = workload_ctx::PodAggregate { .. };
        let _ = apiserver_service::cmd_delete_pod(db, hub, owned[i].ns[..], owned[i].name[..], now_ms, corr, dummy);
    }
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_daemonsets WHERE id = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, found_id[..]);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("daemonset_delete_failed", "failed deleting daemonset"); }
    return kboot_ddd::ok_err();
}

fn cmd_create_job(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                  ns_name: const u8[:], name: const u8[:], image: const u8[:],
                  command: const u8[:], args: const u8[:], env_json: const u8[:],
                  completions: i64, parallelism: i64, backoff_limit: i64,
                  corr: const kboot_ddd::CorrelationContext&,
                  out: enterprise_ctx::JobAggregate&) -> kboot_ddd::DomainError {
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found, qerr = apiserver_service::qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("namespace", ns_name); }

    var events = kboot_ddd::EventCollector { .. };
    var job, derr = enterprise_ctx::job_create(ns, name, image, command, args, env_json, completions, parallelism, backoff_limit, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_jobs (id, namespace, name, image, command, args, env_json, completions, parallelism, backoff_limit, active, succeeded, failed, status, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 'Active', ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, job.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, job.ns[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, job.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, job.image[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, job.command[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, job.args[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, job.env_json[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, job.completions);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, job.parallelism);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, job.backoff_limit);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 12, job.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 13, job.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 14, job.meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_conflict("job_exists", "job already exists"); }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = apiserver_service::commit_uow(db, uow, events, hub, "jobs");
    if kboot_ddd::is_err(ec) { return ec; }
    out = job;
    return kboot_ddd::ok_err();
}

fn qry_list_jobs(db: const kboot_orm::Db&, ns: const u8[:],
                 out: enterprise_ctx::JobAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sql: const u8[:] = if ns.len > 0 {
        "SELECT id, namespace, name, image, command, args, env_json, completions, parallelism, backoff_limit, active, succeeded, failed, status, version, created_at_ms, updated_at_ms FROM k3s_jobs WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, image, command, args, env_json, completions, parallelism, backoff_limit, active, succeeded, failed, status, version, created_at_ms, updated_at_ms FROM k3s_jobs ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = []; var img: u8[>..] = [];
    var cmd: u8[>..] = []; var arg: u8[>..] = []; var env: u8[>..] = []; var st: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, nsb); col_s(stmt, 2, nm); col_s(stmt, 3, img);
        col_s(stmt, 4, cmd); col_s(stmt, 5, arg); col_s(stmt, 6, env); col_s(stmt, 13, st);
        out.push(enterprise_ctx::JobAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 14), kboot_orm::sqlite_col_int(stmt, 15), kboot_orm::sqlite_col_int(stmt, 16), 0),
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 63),
            image: kboot_ddd::clip(img[..], 255), command: kboot_ddd::clip(cmd[..], 255),
            args: kboot_ddd::clip(arg[..], 511), env_json: kboot_ddd::clip(env[..], 1023),
            completions: kboot_orm::sqlite_col_int(stmt, 7),
            parallelism: kboot_orm::sqlite_col_int(stmt, 8),
            backoff_limit: kboot_orm::sqlite_col_int(stmt, 9),
            active: kboot_orm::sqlite_col_int(stmt, 10),
            succeeded: kboot_orm::sqlite_col_int(stmt, 11),
            failed: kboot_orm::sqlite_col_int(stmt, 12),
            status: kboot_ddd::clip(st[..], 31),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn cmd_delete_job(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                  ns: const u8[:], name: const u8[:], now_ms: i64,
                  corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var list: enterprise_ctx::JobAggregate[>..] = [];
    let _ = qry_list_jobs(db, ns, list);
    var found_id: u8[..63] = "";
    for i in list.len { if list[i].name[..] == name { found_id = list[i].meta.id; break; } }
    if found_id.len == 0 { return kboot_ddd::err_not_found("job", name); }
    var owned: workload_ctx::PodAggregate[>..] = [];
    let _ = apiserver_service::qry_list_pods_by_owner(db, found_id[..], owned);
    for i in owned.len {
        var dummy = workload_ctx::PodAggregate { .. };
        let _ = apiserver_service::cmd_delete_pod(db, hub, owned[i].ns[..], owned[i].name[..], now_ms, corr, dummy);
    }
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_jobs WHERE id = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, found_id[..]);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("job_delete_failed", "failed deleting job"); }
    return kboot_ddd::ok_err();
}

fn cmd_create_cronjob(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                      schedule: const u8[:], image: const u8[:], command: const u8[:],
                      args: const u8[:], concurrency: const u8[:],
                      out: enterprise_ctx::CronJobAggregate&) -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    if !workload_ctx::image_ref_valid(image) { return kboot_ddd::err_validation("image", "invalid image"); }
    let meta = kboot_ddd::aggregate_create("cj");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let sch: const u8[:] = if schedule.len > 0 { schedule } else { "*/1 * * * *" };
    let cp: const u8[:] = if concurrency.len > 0 { concurrency } else { "Allow" };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_cronjobs (id, namespace, name, schedule, image, command, args, concurrency_policy, suspend, last_schedule_minute, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, sch);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, image);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, command);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, args);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, cp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_conflict("cronjob_exists", "cronjob already exists"); }
    out = enterprise_ctx::CronJobAggregate {
        meta: meta, ns: kboot_ddd::clip(ns, 63), name: lbl.raw, schedule: kboot_ddd::clip(sch, 63),
        image: kboot_ddd::clip(image, 255), command: kboot_ddd::clip(command, 255),
        args: kboot_ddd::clip(args, 511), concurrency_policy: kboot_ddd::clip(cp, 31),
    };
    return kboot_ddd::ok_err();
}

fn cmd_delete_cronjob(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_cronjobs WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("cronjob_delete_failed", "failed deleting cronjob"); }
    return kboot_ddd::ok_err();
}

fn qry_list_cronjobs(db: const kboot_orm::Db&, ns: const u8[:],
                     out: enterprise_ctx::CronJobAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sql: const u8[:] = if ns.len > 0 {
        "SELECT id, namespace, name, schedule, image, command, args, concurrency_policy, suspend, last_schedule_minute, version, created_at_ms, updated_at_ms FROM k3s_cronjobs WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, schedule, image, command, args, concurrency_policy, suspend, last_schedule_minute, version, created_at_ms, updated_at_ms FROM k3s_cronjobs ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = []; var sch: u8[>..] = [];
    var img: u8[>..] = []; var cmd: u8[>..] = []; var arg: u8[>..] = []; var cp: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, nsb); col_s(stmt, 2, nm); col_s(stmt, 3, sch);
        col_s(stmt, 4, img); col_s(stmt, 5, cmd); col_s(stmt, 6, arg); col_s(stmt, 7, cp);
        out.push(enterprise_ctx::CronJobAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 10), kboot_orm::sqlite_col_int(stmt, 11), kboot_orm::sqlite_col_int(stmt, 12), 0),
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 63),
            schedule: kboot_ddd::clip(sch[..], 63), image: kboot_ddd::clip(img[..], 255),
            command: kboot_ddd::clip(cmd[..], 255), args: kboot_ddd::clip(arg[..], 511),
            concurrency_policy: kboot_ddd::clip(cp[..], 31),
            suspend: kboot_orm::sqlite_col_int(stmt, 8) != 0,
            last_schedule_minute: kboot_orm::sqlite_col_int(stmt, 9),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 7. PersistentVolumeClaims (`v1/persistentvolumeclaims` — local-path storage)
// ---------------------------------------------------------------------------

fn cmd_create_pvc(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                  storage_class: const u8[:], capacity_mb: i64,
                  out: enterprise_ctx::PvcAggregate&) -> kboot_ddd::DomainError {
    let qerr = check_namespace_quota(db, ns, "persistentvolumeclaims");
    if kboot_ddd::is_err(qerr) { return qerr; }
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    let meta = kboot_ddd::aggregate_create("pvc");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let sc: const u8[:] = if storage_class.len > 0 { storage_class } else { "local-path" };
    let cap = if capacity_mb > 0 { capacity_mb } else { 1024 };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_pvcs (id, namespace, name, storage_class, access_mode, capacity_mb, phase, volume_name, host_path, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, 'ReadWriteOnce', ?, 'Pending', '', '', ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, sc);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, cap);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_conflict("pvc_exists", "PVC already exists"); }
    out = enterprise_ctx::PvcAggregate {
        meta: meta, ns: kboot_ddd::clip(ns, 63), name: lbl.raw,
        storage_class: kboot_ddd::clip(sc, 63), capacity_mb: cap, phase: "Pending",
    };
    return kboot_ddd::ok_err();
}

fn qry_list_pvcs(db: const kboot_orm::Db&, ns: const u8[:],
                 out: enterprise_ctx::PvcAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sql: const u8[:] = if ns.len > 0 {
        "SELECT id, namespace, name, storage_class, access_mode, capacity_mb, phase, volume_name, host_path, version, created_at_ms, updated_at_ms FROM k3s_pvcs WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, storage_class, access_mode, capacity_mb, phase, volume_name, host_path, version, created_at_ms, updated_at_ms FROM k3s_pvcs ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = []; var sc: u8[>..] = [];
    var am: u8[>..] = []; var ph: u8[>..] = []; var vn: u8[>..] = []; var hp: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, nsb); col_s(stmt, 2, nm); col_s(stmt, 3, sc);
        col_s(stmt, 4, am); col_s(stmt, 6, ph); col_s(stmt, 7, vn); col_s(stmt, 8, hp);
        out.push(enterprise_ctx::PvcAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 9), kboot_orm::sqlite_col_int(stmt, 10), kboot_orm::sqlite_col_int(stmt, 11), 0),
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 63),
            storage_class: kboot_ddd::clip(sc[..], 63), access_mode: kboot_ddd::clip(am[..], 31),
            capacity_mb: kboot_orm::sqlite_col_int(stmt, 5), phase: kboot_ddd::clip(ph[..], 31),
            volume_name: kboot_ddd::clip(vn[..], 63), host_path: kboot_ddd::clip(hp[..], 255),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn qry_get_pvc(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
               out: enterprise_ctx::PvcAggregate&) -> bool, kboot_ddd::DomainError {
    var list: enterprise_ctx::PvcAggregate[>..] = [];
    let err = qry_list_pvcs(db, ns, list);
    if kboot_ddd::is_err(err) { return false, err; }
    for i in list.len {
        if list[i].name[..] == name { out = list[i]; return true, kboot_ddd::ok_err(); }
    }
    return false, kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 8. Ingress (`networking.k8s.io/v1`), CRD (`apiextensions.k8s.io/v1`) & Custom Objects
// ---------------------------------------------------------------------------

fn cmd_create_ingress(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                      host: const u8[:], path_prefix: const u8[:],
                      service_name: const u8[:], service_port: i64,
                      out: enterprise_ctx::IngressAggregate&) -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    if service_name.len == 0 { return kboot_ddd::err_validation("serviceName", "backend service name required"); }
    let meta = kboot_ddd::aggregate_create("ing");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let pp: const u8[:] = if path_prefix.len > 0 { path_prefix } else { "/" };
    let sp = if service_port > 0 { service_port } else { 80 };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT OR REPLACE INTO k3s_ingresses (id, namespace, name, host, path_prefix, service_name, service_port, ingress_class, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 'k3s', ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, host);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, pp);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, service_name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, sp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("ingress_write_failed", "failed saving ingress"); }
    out = enterprise_ctx::IngressAggregate {
        meta: meta, ns: kboot_ddd::clip(ns, 63), name: lbl.raw,
        host: kboot_ddd::clip(host, 127), path_prefix: kboot_ddd::clip(pp, 127),
        service_name: kboot_ddd::clip(service_name, 63), service_port: sp, ingress_class: "k3s",
    };
    return kboot_ddd::ok_err();
}

fn qry_list_ingresses(db: const kboot_orm::Db&, ns: const u8[:],
                      out: enterprise_ctx::IngressAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sql: const u8[:] = if ns.len > 0 {
        "SELECT id, namespace, name, host, path_prefix, service_name, service_port, ingress_class, version, created_at_ms, updated_at_ms FROM k3s_ingresses WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, host, path_prefix, service_name, service_port, ingress_class, version, created_at_ms, updated_at_ms FROM k3s_ingresses ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = []; var h: u8[>..] = [];
    var pp: u8[>..] = []; var sn: u8[>..] = []; var ic: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, nsb); col_s(stmt, 2, nm); col_s(stmt, 3, h);
        col_s(stmt, 4, pp); col_s(stmt, 5, sn); col_s(stmt, 7, ic);
        out.push(enterprise_ctx::IngressAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 8), kboot_orm::sqlite_col_int(stmt, 9), kboot_orm::sqlite_col_int(stmt, 10), 0),
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 63),
            host: kboot_ddd::clip(h[..], 127), path_prefix: kboot_ddd::clip(pp[..], 127),
            service_name: kboot_ddd::clip(sn[..], 63), service_port: kboot_orm::sqlite_col_int(stmt, 6),
            ingress_class: kboot_ddd::clip(ic[..], 63),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn cmd_create_crd(db: const kboot_orm::Db&, group_name: const u8[:], api_version: const u8[:],
                  plural: const u8[:], kind: const u8[:], scope: const u8[:],
                  out: enterprise_ctx::CrdAggregate&) -> kboot_ddd::DomainError {
    if group_name.len == 0 || plural.len == 0 || kind.len == 0 {
        return kboot_ddd::err_validation("crd", "group, plural, and kind are required");
    }
    let ver: const u8[:] = if api_version.len > 0 { api_version } else { "v1" };
    let sc: const u8[:] = if scope.len > 0 { scope } else { "Namespaced" };
    let full_name = str(plural, ".", group_name);
    let meta = kboot_ddd::aggregate_create("crd");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT OR REPLACE INTO k3s_crds (id, name, group_name, api_version, plural, kind, scope, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, full_name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, group_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, ver);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, plural);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, kind);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, sc);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("crd_write_failed", "failed saving CRD"); }
    out = enterprise_ctx::CrdAggregate {
        meta: meta, name: kboot_ddd::clip(full_name[..], 127), group_name: kboot_ddd::clip(group_name, 63),
        api_version: kboot_ddd::clip(ver, 31), plural: kboot_ddd::clip(plural, 63),
        kind: kboot_ddd::clip(kind, 63), scope: kboot_ddd::clip(sc, 31),
    };
    return kboot_ddd::ok_err();
}

fn qry_list_crds(db: const kboot_orm::Db&, out: enterprise_ctx::CrdAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, name, group_name, api_version, plural, kind, scope, version, created_at_ms, updated_at_ms FROM k3s_crds ORDER BY name ASC");
    if kboot_ddd::is_err(err) { return err; }
    var id: u8[>..] = []; var nm: u8[>..] = []; var grp: u8[>..] = []; var ver: u8[>..] = [];
    var pl: u8[>..] = []; var knd: u8[>..] = []; var sc: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, nm); col_s(stmt, 2, grp); col_s(stmt, 3, ver);
        col_s(stmt, 4, pl); col_s(stmt, 5, knd); col_s(stmt, 6, sc);
        out.push(enterprise_ctx::CrdAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 7), kboot_orm::sqlite_col_int(stmt, 8), kboot_orm::sqlite_col_int(stmt, 9), 0),
            name: kboot_ddd::clip(nm[..], 127), group_name: kboot_ddd::clip(grp[..], 63),
            api_version: kboot_ddd::clip(ver[..], 31), plural: kboot_ddd::clip(pl[..], 63),
            kind: kboot_ddd::clip(knd[..], 63), scope: kboot_ddd::clip(sc[..], 31),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn qry_find_crd(db: const kboot_orm::Db&, group_name: const u8[:], api_version: const u8[:],
                plural: const u8[:], out: enterprise_ctx::CrdAggregate&) -> bool {
    var list: enterprise_ctx::CrdAggregate[>..] = [];
    let _ = qry_list_crds(db, list);
    for i in list.len {
        if list[i].group_name[..] == group_name && list[i].api_version[..] == api_version && list[i].plural[..] == plural {
            out = list[i];
            return true;
        }
    }
    return false;
}

fn cmd_create_custom_object(db: const kboot_orm::Db&, crd: const enterprise_ctx::CrdAggregate&,
                            ns: const u8[:], name: const u8[:], spec_json: const u8[:],
                            out: enterprise_ctx::CustomObjectAggregate&) -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    let meta = kboot_ddd::aggregate_create("cr");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let sj: const u8[:] = if spec_json.len > 0 { spec_json } else { "{}" };
    if sj.len > 2047 { return kboot_ddd::err_validation("spec", "custom object spec exceeds 2047 byte limit"); }
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT OR REPLACE INTO k3s_custom_objects (id, group_name, api_version, plural, kind, namespace, name, spec_json, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, crd.group_name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, crd.api_version[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, crd.plural[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, crd.kind[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, sj);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("custom_object_write_failed", "failed saving custom object"); }
    out = enterprise_ctx::CustomObjectAggregate {
        meta: meta, group_name: crd.group_name, api_version: crd.api_version,
        plural: crd.plural, kind: crd.kind, ns: kboot_ddd::clip(ns, 63),
        name: lbl.raw, spec_json: kboot_ddd::clip(sj, 2047),
    };
    return kboot_ddd::ok_err();
}

fn qry_list_custom_objects(db: const kboot_orm::Db&, group_name: const u8[:],
                           api_version: const u8[:], plural: const u8[:], ns: const u8[:],
                           out: enterprise_ctx::CustomObjectAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, kind, namespace, name, spec_json, version, created_at_ms, updated_at_ms FROM k3s_custom_objects WHERE group_name = ? AND api_version = ? AND plural = ? AND namespace = ? ORDER BY name ASC");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, group_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, api_version);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, plural);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, ns);
    var id: u8[>..] = []; var knd: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = []; var sj: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, knd); col_s(stmt, 2, nsb); col_s(stmt, 3, nm); col_s(stmt, 4, sj);
        out.push(enterprise_ctx::CustomObjectAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 5), kboot_orm::sqlite_col_int(stmt, 6), kboot_orm::sqlite_col_int(stmt, 7), 0),
            group_name: kboot_ddd::clip(group_name, 63), api_version: kboot_ddd::clip(api_version, 31),
            plural: kboot_ddd::clip(plural, 63), kind: kboot_ddd::clip(knd[..], 63),
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 63),
            spec_json: kboot_ddd::clip(sj[..], 2047),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 9. Atomic Secret Encryption Key Rotation (`k3s secrets-encrypt rotate`)
// ---------------------------------------------------------------------------

fn cmd_rotate_secret_encryption(db: const kboot_orm::Db&,
                                old_key: const u8[:], old_kid: const u8[:],
                                new_key: const u8[:], new_kid: const u8[:],
                                rotated_out: i64&) -> kboot_ddd::DomainError {
    rotated_out = 0;
    if new_key.len < 16 || !secret_cipher::valid_key_id(new_kid) {
        return kboot_ddd::err_validation("key", "new_key must be >=16 bytes with valid key_id");
    }
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var ids: u8[..63][>..] = [];
    var blobs: u8[..4095][>..] = [];
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id, encrypted_blob FROM k3s_secrets");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    var idb: u8[>..] = []; var blb: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, idb); col_s(stmt, 1, blb);
        ids.push(kboot_ddd::clip(idb[..], 63));
        blobs.push(kboot_ddd::clip(blb[..], 4095));
    }
    kboot_orm::sqlite_finalize(stmt);

    let now = kboot_ddd::now_ms();
    for i in ids.len {
        var pt: u8[>..] = [];
        let derr = secret_cipher::decrypt_secret_with_fallback(old_key, old_kid, new_key, new_kid, blobs[i][..], pt);
        if kboot_ddd::is_err(derr) {
            let _ = kboot_orm::db_rollback(db);
            return derr;
        }
        var new_env: u8[>..] = [];
        let eerr = secret_cipher::encrypt_secret(new_key, new_kid, pt[..], new_env);
        if kboot_ddd::is_err(eerr) {
            let _ = kboot_orm::db_rollback(db);
            return eerr;
        }
        let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_secrets SET encrypted_blob = ?, key_id = ?, version = version + 1, updated_at_ms = ? WHERE id = ?");
        if kboot_ddd::is_err(uerr) { let _ = kboot_orm::db_rollback(db); return uerr; }
        let _ = kboot_orm::sqlite_bind_text(ust, 1, new_env[..]);
        let _ = kboot_orm::sqlite_bind_text(ust, 2, new_kid);
        let _ = kboot_orm::sqlite_bind_int(ust, 3, now);
        let _ = kboot_orm::sqlite_bind_text(ust, 4, ids[i][..]);
        let rc = kboot_orm::sqlite_step(ust);
        kboot_orm::sqlite_finalize(ust);
        if rc != kboot_orm::SQLITE_DONE {
            let _ = kboot_orm::db_rollback(db);
            return kboot_ddd::err_infra("rotate_update_failed", "failed updating rotated secret");
        }
        rotated_out += 1;
    }
    return kboot_orm::db_commit(db);
}
