// Application Layer: Enterprise CQRS Services (RBAC, ServiceAccounts, ResourceQuotas,
// DaemonSets, Jobs, CronJobs, PVCs, Ingresses, CRDs, Custom Objects, Events, Join Tokens & Key Rotation)

namespace enterprise_service;

import std;
import os;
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

struct JoinTokenRecord {
    id: u8[..63] = "",
    token_id: u8[..31] = "",
    role: u8[..63] = "",
    node_name: u8[..63] = "",
    node_uid: u8[..63] = "",
    description: u8[..127] = "",
    expires_at_ms: i64 = 0,
    created_at_ms: i64 = 0,
}

fn is_bootstrap_token_part(s: const u8[:], want_len: i64) -> bool {
    if s.len != want_len { return false; }
    for c in s {
        let ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if !ok { return false; }
    }
    return true;
}

fn cmd_create_join_token(db: const kboot_orm::Db&, explicit_tok: const u8[:],
                             role: const u8[:], description: const u8[:], ttl_sec: i64,
                             node_name: const u8[:], raw_token_out: u8[>..]&) -> kboot_ddd::DomainError {
    if role.len == 0 || role.len > 63 || contains(role,0) { return kboot_ddd::err_validation("role","invalid role"); }
    if role == "system:nodes" {
        if !cluster_ctx::dns_label_valid(node_name) {
            return kboot_ddd::err_validation("node","system:nodes requires --node with a valid node name");
        }
    } else if node_name.len > 0 {
        return kboot_ddd::err_validation("node","--node requires system:nodes");
    }
    let now = kboot_ddd::now_ms();
    let tid = kboot_ddd::aggregate_create("jt");
    var raw: u8[>..] = [];
    var tok_id: u8[>..] = [];

    if explicit_tok.len > 0 {
        let dot = find(explicit_tok, ".");
        if dot > 0 {
            let p1 = explicit_tok[..dot];
            let p2 = explicit_tok[dot + 1..];
            if !is_bootstrap_token_part(p1, 6) || !is_bootstrap_token_part(p2, 16) {
                return kboot_ddd::err_validation("token", "bootstrap token must be <6-char-id>.<16-char-secret> lowercase alphanumeric");
            }
            tok_id.append(p1);
            raw.append(explicit_tok);
        } else {
            if explicit_tok.len < 4 {
                return kboot_ddd::err_validation("token", "token too short");
            }
            tok_id.append(if explicit_tok.len > 6 { explicit_tok[..6] } else { explicit_tok });
            raw.append(explicit_tok);
        }
    } else {
        var rbytes: u8[11] = [0; 11];
        if !random_bytes(rbytes[..]) {
            return kboot_ddd::err_infra("csprng_failed", "system CSPRNG unavailable for join token");
        }
        var hex: u8[>..] = [];
        kboot_auth::hex_encode(rbytes[..], hex);
        tok_id.append(hex[..6]);
        format(raw, hex[..6], ".", hex[6..22]);
    }

    var thash: u8[>..] = [];
    hash_token_hex(raw[..], thash);
    // ttl_sec == 0 means permanent (<forever>); ttl_sec < 0 defaults to 24h (86400s)
    let exp = if ttl_sec == 0 { 0 } else if ttl_sec > 0 { now + ttl_sec * 1000 } else { now + 86400 * 1000 };

    let stmt, err = kboot_orm::db_prepare(db, "INSERT INTO k3s_join_tokens (id, token_id, token_hash, role, description, expires_at_ms, revoked, created_at_ms, node_name, node_uid) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?8, COALESCE((SELECT id FROM k3s_nodes WHERE name=?8),''))");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, tid.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, tok_id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, thash[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, role);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, node_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, description);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, exp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, now);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_conflict("token_exists", "join token already exists"); }
    raw_token_out.clear();
    raw_token_out.append(raw[..]);
    return kboot_ddd::ok_err();
}

fn qry_list_join_tokens(db: const kboot_orm::Db&, now_ms: i64, out: JoinTokenRecord[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    // Auto-purge expired bootstrap tokens (matches K3s token GC)
    let del_st, del_err = kboot_orm::db_prepare(db, "DELETE FROM k3s_join_tokens WHERE expires_at_ms > 0 AND expires_at_ms <= ?");
    if !kboot_ddd::is_err(del_err) {
        let _ = kboot_orm::sqlite_bind_int(del_st, 1, now_ms);
        let _ = kboot_orm::sqlite_step(del_st);
        kboot_orm::sqlite_finalize(del_st);
    }
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, token_id, role, description, expires_at_ms, created_at_ms, node_name FROM k3s_join_tokens WHERE revoked = 0 ORDER BY created_at_ms ASC");
    if kboot_ddd::is_err(err) { return err; }
    var id: u8[>..] = []; var tid: u8[>..] = []; var rl: u8[>..] = []; var ds: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, tid); col_s(stmt, 2, rl); col_s(stmt, 3, ds);
        var node: u8[>..] = []; col_s(stmt,6,node);
        out.push(JoinTokenRecord {
            id: kboot_ddd::clip(id[..], 63),
            token_id: kboot_ddd::clip(if tid.len > 0 { tid[..] } else { id[..] }, 31),
            role: kboot_ddd::clip(rl[..], 63),
            node_name: kboot_ddd::clip(node[..],63),
            description: kboot_ddd::clip(ds[..], 127),
            expires_at_ms: kboot_orm::sqlite_col_int(stmt, 4),
            created_at_ms: kboot_orm::sqlite_col_int(stmt, 5),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn cmd_delete_join_token(db: const kboot_orm::Db&, token_or_id: const u8[:], deleted_id_out: u8[>..]&) -> kboot_ddd::DomainError {
    deleted_id_out.clear();
    if token_or_id.len == 0 { return kboot_ddd::err_validation("token", "token id or value required"); }
    let dot = find(token_or_id, ".");
    let want_id: const u8[:] = if dot > 0 { token_or_id[..dot] } else { token_or_id };
    var thash: u8[>..] = [];
    hash_token_hex(token_or_id, thash);
    let stmt, err = kboot_orm::db_prepare(db, "DELETE FROM k3s_join_tokens WHERE token_id = ? OR token_hash = ? OR id = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, want_id);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, thash[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, token_or_id);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("token_delete", "failed deleting token"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found("token", want_id); }
    deleted_id_out.append(want_id);
    return kboot_ddd::ok_err();
}

fn qry_verify_join_token(db: const kboot_orm::Db&, raw_tok: const u8[:], now_ms: i64,
                         grant: JoinTokenRecord&) -> bool {
    grant = JoinTokenRecord { .. };
    if raw_tok.len < 8 { return false; }
    var thash: u8[>..] = [];
    hash_token_hex(raw_tok, thash);
    let stmt, err = kboot_orm::db_prepare(db, "SELECT t.role,t.expires_at_ms,t.revoked,t.node_name,t.node_uid,t.id FROM k3s_join_tokens t LEFT JOIN k3s_nodes n ON n.name=t.node_name WHERE t.token_hash=? AND t.node_uid=COALESCE(n.id,'')");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, thash[..]);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false;
    }
    var r: u8[>..] = []; col_s(stmt, 0, r);
    let exp = kboot_orm::sqlite_col_int(stmt, 1);
    let rev = kboot_orm::sqlite_col_int(stmt, 2);
    var node: u8[>..] = []; col_s(stmt,3,node);
    var uid: u8[>..] = []; col_s(stmt,4,uid);
    var key: u8[>..] = []; col_s(stmt,5,key);
    kboot_orm::sqlite_finalize(stmt);
    if rev != 0 || (exp > 0 && now_ms >= exp) || r.len == 0 || r.len > 63 ||
       (r[..] == "system:nodes" && !cluster_ctx::dns_label_valid(node[..])) { return false; }
    if key.len == 0 || key.len > 63 || uid.len > 63 { return false; }
    grant = JoinTokenRecord {
        id: kboot_ddd::clip(key[..],63), role: kboot_ddd::clip(r[..],63),
        node_name: kboot_ddd::clip(node[..],63), node_uid: kboot_ddd::clip(uid[..],63),
        expires_at_ms: exp, ..
    };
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
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, namespace, name, automount_token, version, created_at_ms, updated_at_ms FROM k3s_service_accounts WHERE (?1 = '' OR namespace = ?1) ORDER BY namespace, name");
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
                        security: const workload_ctx::PodSecurityPosture&,
                        corr: const kboot_ddd::CorrelationContext&,
                        out: enterprise_ctx::DaemonSetAggregate&,
                      labels_json: const u8[:] = "{}", annotations_json: const u8[:] = "{}") -> kboot_ddd::DomainError {
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found, qerr = apiserver_service::qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("namespace", ns_name); }

    let psa = workload_ctx::spec_pod_security(ns.psa_enforce[..],security);
    if !psa.satisfied { return kboot_ddd::err_forbidden(psa.reason[..]); }
    var events = kboot_ddd::EventCollector { .. };
    var ds, derr = enterprise_ctx::daemonset_create(ns, name, image, command, args, env_json, selector_key, selector_val, container_port, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    ds.security = security;
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_daemonsets (id, namespace, name, image, command, args, env_json, selector_key, selector_val, container_port, desired_scheduled, ready_count, rv, version, created_at_ms, updated_at_ms, labels_json, annotations_json, run_uid, run_gid, non_root, deny_escalation, read_only_root) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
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
    let _ = kboot_orm::sqlite_bind_text(stmt, 15, labels_json);
    let _ = kboot_orm::sqlite_bind_text(stmt, 16, annotations_json);
    schema::bind_security(stmt,17,security);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_conflict("daemonset_exists", "daemonset already exists"); }
    let ec = apiserver_service::commit_uow(db, events, hub, "daemonsets");
    if kboot_ddd::is_err(ec) { return ec; }
    ds.labels_json = kboot_ddd::clip(labels_json,511);
    ds.annotations_json = kboot_ddd::clip(annotations_json,4095);
    out = ds;
    return kboot_ddd::ok_err();
}

fn qry_list_daemonsets(db: const kboot_orm::Db&, ns: const u8[:],
                       out: enterprise_ctx::DaemonSetAggregate[>..]&, name: const u8[:] = "") -> kboot_ddd::DomainError {
    out.clear();
    let filter: const u8[:] = if name.len > 0 { " WHERE namespace=? AND name=?" }
        else if ns.len > 0 { " WHERE namespace=? ORDER BY name" }
        else { " ORDER BY namespace,name" };
    let sql = str("SELECT id, namespace, name, image, command, args, env_json, selector_key, selector_val, container_port, desired_scheduled, ready_count, version, created_at_ms, updated_at_ms, labels_json, annotations_json, run_uid, run_gid, non_root, deny_escalation, read_only_root FROM k3s_daemonsets",filter);
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    defer { kboot_orm::sqlite_finalize(stmt); }
    if (ns.len > 0 && kboot_orm::sqlite_bind_text(stmt,1,ns) != 0) ||
       (name.len > 0 && kboot_orm::sqlite_bind_text(stmt,2,name) != 0) {
        return kboot_ddd::err_infra("query","failed binding resource identity");
    }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = []; var img: u8[>..] = [];
    var cmd: u8[>..] = []; var arg: u8[>..] = []; var env: u8[>..] = []; var sk: u8[>..] = []; var sv: u8[>..] = [];
    while true {
        let step = kboot_orm::sqlite_step(stmt);
        if step == kboot_orm::SQLITE_DONE { break; }
        if step != kboot_orm::SQLITE_ROW { return kboot_ddd::err_infra("query","failed reading resource"); }
        col_s(stmt, 0, id); col_s(stmt, 1, nsb); col_s(stmt, 2, nm); col_s(stmt, 3, img);
        col_s(stmt, 4, cmd); col_s(stmt, 5, arg); col_s(stmt, 6, env); col_s(stmt, 7, sk); col_s(stmt, 8, sv);
        out.push(enterprise_ctx::DaemonSetAggregate {
            security: schema::read_security(stmt,17),
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 12), kboot_orm::sqlite_col_int(stmt, 13), kboot_orm::sqlite_col_int(stmt, 14), 0),
            labels_json: kboot_ddd::clip(apiserver_service::read_metadata(stmt,15)[..],511),
            annotations_json: kboot_ddd::clip(apiserver_service::read_metadata(stmt,16)[..],4095),
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 63),
            image: kboot_ddd::clip(img[..], 255), command: kboot_ddd::clip(cmd[..], 255),
            args: kboot_ddd::clip(arg[..], 511), env_json: kboot_ddd::clip(env[..], 1023),
            selector_key: kboot_ddd::clip(sk[..], 63), selector_val: kboot_ddd::clip(sv[..], 63),
            container_port: kboot_orm::sqlite_col_int(stmt, 9),
            desired_scheduled: kboot_orm::sqlite_col_int(stmt, 10),
            ready_count: kboot_orm::sqlite_col_int(stmt, 11),
        });
    }
    return kboot_ddd::ok_err();
}

fn cmd_delete_daemonset(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        ns: const u8[:], name: const u8[:], now_ms: i64,
                        corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var list: enterprise_ctx::DaemonSetAggregate[>..] = [];
    let read_err = qry_list_daemonsets(db, ns, list, name);
    if kboot_ddd::is_err(read_err) { return read_err; }
    var found_id: u8[..63] = "";
    for i in list.len { if list[i].name[..] == name { found_id = list[i].meta.id; break; } }
    if found_id.len == 0 { return kboot_ddd::err_not_found("daemonset", name); }
    var owned: workload_ctx::PodAggregate[>..] = [];
    let inventory = apiserver_service::qry_list_pods_by_owner(db, found_id[..], owned);
    if kboot_ddd::is_err(inventory) { return inventory; }
    for i in owned.len {
        var dummy = workload_ctx::PodAggregate { .. };
        let _ = apiserver_service::cmd_delete_pod(db, hub, owned[i].ns[..], owned[i].name[..], now_ms, corr, dummy, owned[i].meta.id[..], str(owned[i].meta.version)[..]);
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
                  security: const workload_ctx::PodSecurityPosture&,
                  corr: const kboot_ddd::CorrelationContext&,
                  out: enterprise_ctx::JobAggregate&) -> kboot_ddd::DomainError {
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found, qerr = apiserver_service::qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("namespace", ns_name); }

    let psa = workload_ctx::spec_pod_security(ns.psa_enforce[..],security);
    if !psa.satisfied { return kboot_ddd::err_forbidden(psa.reason[..]); }
    var events = kboot_ddd::EventCollector { .. };
    var job, derr = enterprise_ctx::job_create(ns, name, image, command, args, env_json, completions, parallelism, backoff_limit, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    job.security = security;
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_jobs (id, namespace, name, image, command, args, env_json, completions, parallelism, backoff_limit, active, succeeded, failed, status, rv, version, created_at_ms, updated_at_ms, run_uid, run_gid, non_root, deny_escalation, read_only_root) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 'Active', ?, ?, ?, ?, ?, ?, ?, ?, ?)");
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
    schema::bind_security(stmt,15,security);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_conflict("job_exists", "job already exists"); }
    let ec = apiserver_service::commit_uow(db, events, hub, "jobs");
    if kboot_ddd::is_err(ec) { return ec; }
    out = job;
    return kboot_ddd::ok_err();
}

fn qry_list_jobs(db: const kboot_orm::Db&, ns: const u8[:],
                 out: enterprise_ctx::JobAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sql: const u8[:] = if ns.len > 0 {
        "SELECT id, namespace, name, image, command, args, env_json, completions, parallelism, backoff_limit, active, succeeded, failed, status, version, created_at_ms, updated_at_ms, run_uid, run_gid, non_root, deny_escalation, read_only_root FROM k3s_jobs WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, image, command, args, env_json, completions, parallelism, backoff_limit, active, succeeded, failed, status, version, created_at_ms, updated_at_ms, run_uid, run_gid, non_root, deny_escalation, read_only_root FROM k3s_jobs ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if ns.len > 0 && kboot_orm::sqlite_bind_text(stmt,1,ns) != 0 {
        return kboot_ddd::err_infra("job_list","cannot bind namespace");
    }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = []; var img: u8[>..] = [];
    var cmd: u8[>..] = []; var arg: u8[>..] = []; var env: u8[>..] = []; var st: u8[>..] = [];
    loop {
        let rc = kboot_orm::sqlite_step(stmt);
        if rc == kboot_orm::SQLITE_DONE { break; }
        if rc != kboot_orm::SQLITE_ROW { return kboot_ddd::err_infra("job_list","incomplete job inventory"); }
        col_s(stmt, 0, id); col_s(stmt, 1, nsb); col_s(stmt, 2, nm); col_s(stmt, 3, img);
        col_s(stmt, 4, cmd); col_s(stmt, 5, arg); col_s(stmt, 6, env); col_s(stmt, 13, st);
        out.push(enterprise_ctx::JobAggregate {
            security: schema::read_security(stmt,17),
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

    return kboot_ddd::ok_err();
}

fn cmd_delete_job(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                  ns: const u8[:], name: const u8[:], now_ms: i64,
                  corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var list: enterprise_ctx::JobAggregate[>..] = [];
    let read_err = qry_list_jobs(db, ns, list);
    if kboot_ddd::is_err(read_err) { return read_err; }
    var found_id: u8[..63] = "";
    for i in list.len { if list[i].name[..] == name { found_id = list[i].meta.id; break; } }
    if found_id.len == 0 { return kboot_ddd::err_not_found("job", name); }
    var owned: workload_ctx::PodAggregate[>..] = [];
    let inventory = apiserver_service::qry_list_pods_by_owner(db, found_id[..], owned);
    if kboot_ddd::is_err(inventory) { return inventory; }
    for i in owned.len {
        var dummy = workload_ctx::PodAggregate { .. };
        let _ = apiserver_service::cmd_delete_pod(db, hub, owned[i].ns[..], owned[i].name[..], now_ms, corr, dummy, owned[i].meta.id[..], str(owned[i].meta.version)[..]);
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
                      security: const workload_ctx::PodSecurityPosture&,
                      out: enterprise_ctx::CronJobAggregate&) -> kboot_ddd::DomainError {
    var space = cluster_ctx::NamespaceAggregate { .. };
    let found, qerr = apiserver_service::qry_get_namespace(db,ns,space);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("namespace",ns); }
    let psa = workload_ctx::spec_pod_security(space.psa_enforce[..],security);
    if !psa.satisfied { return kboot_ddd::err_forbidden(psa.reason[..]); }
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    if !workload_ctx::image_ref_valid(image) { return kboot_ddd::err_validation("image", "invalid image"); }
    let meta = kboot_ddd::aggregate_create("cj");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let sch: const u8[:] = if schedule.len > 0 { schedule } else { "*/1 * * * *" };
    let cp: const u8[:] = if concurrency.len > 0 { concurrency } else { "Allow" };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_cronjobs (id, namespace, name, schedule, image, command, args, concurrency_policy, suspend, last_schedule_minute, rv, version, created_at_ms, updated_at_ms, run_uid, run_gid, non_root, deny_escalation, read_only_root) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, 1, ?, ?, ?, ?, ?, ?, ?)");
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
    schema::bind_security(stmt,12,security);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_conflict("cronjob_exists", "cronjob already exists"); }
    out = enterprise_ctx::CronJobAggregate {
        security: security,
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
        "SELECT id, namespace, name, schedule, image, command, args, concurrency_policy, suspend, last_schedule_minute, version, created_at_ms, updated_at_ms, run_uid, run_gid, non_root, deny_escalation, read_only_root FROM k3s_cronjobs WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, schedule, image, command, args, concurrency_policy, suspend, last_schedule_minute, version, created_at_ms, updated_at_ms, run_uid, run_gid, non_root, deny_escalation, read_only_root FROM k3s_cronjobs ORDER BY namespace ASC, name ASC"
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
            security: schema::read_security(stmt,13),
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
                  out: enterprise_ctx::PvcAggregate&,
                      labels_json: const u8[:] = "{}", annotations_json: const u8[:] = "{}") -> kboot_ddd::DomainError {
    if capacity_mb <= 0 { return kboot_ddd::err_validation("storage","invalid or unsupported storage quantity"); }
    let qerr = check_namespace_quota(db, ns, "persistentvolumeclaims");
    if kboot_ddd::is_err(qerr) { return qerr; }
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    let meta = kboot_ddd::aggregate_create("pvc");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let sc: const u8[:] = if storage_class.len > 0 { storage_class } else { "local-path" };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_pvcs (id, namespace, name, storage_class, access_mode, capacity_mb, phase, volume_name, host_path, rv, version, created_at_ms, updated_at_ms, labels_json, annotations_json) VALUES (?, ?, ?, ?, 'ReadWriteOnce', ?, 'Pending', '', '', ?, 1, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, sc);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, capacity_mb);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 9, labels_json);
    let _ = kboot_orm::sqlite_bind_text(stmt, 10, annotations_json);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_conflict("pvc_exists", "PVC already exists"); }
    out = enterprise_ctx::PvcAggregate {
        meta: meta, ns: kboot_ddd::clip(ns, 63), name: lbl.raw,
        storage_class: kboot_ddd::clip(sc, 63), capacity_mb: capacity_mb, phase: "Pending",
    };
    out.labels_json = kboot_ddd::clip(labels_json,511);
    out.annotations_json = kboot_ddd::clip(annotations_json,4095);
    return kboot_ddd::ok_err();
}

fn qry_list_pvcs(db: const kboot_orm::Db&, ns: const u8[:],
                 out: enterprise_ctx::PvcAggregate[>..]&, name: const u8[:] = "") -> kboot_ddd::DomainError {
    out.clear();
    let filter: const u8[:] = if name.len > 0 { " WHERE namespace=? AND name=?" }
        else if ns.len > 0 { " WHERE namespace=? ORDER BY name" }
        else { " ORDER BY namespace,name" };
    let sql = str("SELECT id, namespace, name, storage_class, access_mode, capacity_mb, phase, volume_name, host_path, version, created_at_ms, updated_at_ms, labels_json, annotations_json FROM k3s_pvcs",filter);
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    defer { kboot_orm::sqlite_finalize(stmt); }
    if (ns.len > 0 && kboot_orm::sqlite_bind_text(stmt,1,ns) != 0) ||
       (name.len > 0 && kboot_orm::sqlite_bind_text(stmt,2,name) != 0) {
        return kboot_ddd::err_infra("query","failed binding resource identity");
    }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = []; var sc: u8[>..] = [];
    var am: u8[>..] = []; var ph: u8[>..] = []; var vn: u8[>..] = []; var hp: u8[>..] = [];
    while true {
        let step = kboot_orm::sqlite_step(stmt);
        if step == kboot_orm::SQLITE_DONE { break; }
        if step != kboot_orm::SQLITE_ROW { return kboot_ddd::err_infra("query","failed reading resource"); }
        col_s(stmt, 0, id); col_s(stmt, 1, nsb); col_s(stmt, 2, nm); col_s(stmt, 3, sc);
        col_s(stmt, 4, am); col_s(stmt, 6, ph); col_s(stmt, 7, vn); col_s(stmt, 8, hp);
        out.push(enterprise_ctx::PvcAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 9), kboot_orm::sqlite_col_int(stmt, 10), kboot_orm::sqlite_col_int(stmt, 11), 0),
            labels_json: kboot_ddd::clip(apiserver_service::read_metadata(stmt,12)[..],511),
            annotations_json: kboot_ddd::clip(apiserver_service::read_metadata(stmt,13)[..],4095),
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 63),
            storage_class: kboot_ddd::clip(sc[..], 63), access_mode: kboot_ddd::clip(am[..], 31),
            capacity_mb: kboot_orm::sqlite_col_int(stmt, 5), phase: kboot_ddd::clip(ph[..], 31),
            volume_name: kboot_ddd::clip(vn[..], 63), host_path: kboot_ddd::clip(hp[..], 255),
        });
    }
    return kboot_ddd::ok_err();
}

fn qry_get_pvc(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
               out: enterprise_ctx::PvcAggregate&) -> bool, kboot_ddd::DomainError {
    var list: enterprise_ctx::PvcAggregate[>..] = [];
    let err = qry_list_pvcs(db, ns, list, name);
    if kboot_ddd::is_err(err) { return false, err; }
    for i in list.len {
        if list[i].name[..] == name { out = list[i]; return true, kboot_ddd::ok_err(); }
    }
    return false, kboot_ddd::ok_err();
}

fn cmd_delete_pvc(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                  uid: const u8[:], version: const u8[:]) -> kboot_ddd::DomainError {
    var pvc = enterprise_ctx::PvcAggregate { .. };
    let found, qerr = qry_get_pvc(db, ns, name, pvc);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("persistentvolumeclaim", name); }
    // Check the caller's snapshot before the SQL compare-and-delete. The
    // SQL predicate below protects that same snapshot during concurrent writes.
    if (uid.len > 0 && uid != pvc.meta.id[..]) ||
       (version.len > 0 && version != str(pvc.meta.version)[..]) {
        return kboot_ddd::err_conflict("preconditions","claim identity or revision changed");
    }
    // Check references and lifetime in the same statement that enqueues
    // reclamation. A Pod retains its claim until finalizer cleanup completes.
    let st, perr = kboot_orm::db_prepare(db,
        "DELETE FROM k3s_pvcs WHERE namespace=?1 AND name=?2 AND id=?3 AND version=?4 AND NOT EXISTS (SELECT 1 FROM k3s_pods WHERE namespace=?1 AND pvc_name=?2)");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(st);
    if kboot_orm::sqlite_bind_text(st,1,ns) != 0 || kboot_orm::sqlite_bind_text(st,2,name) != 0 ||
       kboot_orm::sqlite_bind_text(st,3,pvc.meta.id[..]) != 0 || kboot_orm::sqlite_bind_int(st,4,pvc.meta.loaded_version) != 0 ||
       kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_infra("pvc_delete","failed deleting PVC");
    }
    if kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_conflict("pvc_in_use","claim changed or still referenced by a Pod");
    }
    return kboot_ddd::ok_err();
}

fn cmd_delete_ingress(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let st, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_ingresses WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, name);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("ingress_delete", "failed deleting ingress"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found("ingress", name); }
    return kboot_ddd::ok_err();
}

fn cmd_delete_sa(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let st, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_service_accounts WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, name);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("sa_delete", "failed deleting serviceaccount"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found("serviceaccount", name); }
    return kboot_ddd::ok_err();
}

struct NetworkPolicyRecord {
    id: u8[..63] = "",
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    pod_selector_json: u8[..511] = "{}",
    spec_json: u8[..2047] = "{}",
    version: i64 = 1,
    created_at_ms: i64 = 0,
}

// Keep one authoritative spec. Derive the table selector from that same JSON.
fn cmd_write_network_policy(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                            body: const u8[:], merge: bool, out: NetworkPolicyRecord&) -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    let create = out.id.len == 0;
    let read_sql = "WITH doc(d) AS (SELECT CASE WHEN ?1 THEN json_patch(json_object('spec',json(?2)),?3) ELSE json(?3) END) SELECT json_extract(d,'$.spec'), json_extract(d,'$.spec.podSelector') FROM doc WHERE json_type(d,'$.spec.podSelector')='object' AND coalesce(json_type(d,'$.spec.policyTypes'),'array')='array' AND coalesce(json_type(d,'$.spec.ingress'),'array')='array' AND coalesce(json_type(d,'$.spec.egress'),'array')='array'";
    let read, re = kboot_orm::db_prepare(db, read_sql);
    if kboot_ddd::is_err(re) { return re; }
    var spec: u8[>..] = []; var selector: u8[>..] = [];
    let valid = kboot_orm::sqlite_bind_int(read,1,if merge { 1 } else { 0 }) == 0 &&
                kboot_orm::sqlite_bind_text(read,2,out.spec_json[..]) == 0 &&
                kboot_orm::sqlite_bind_text(read,3,body) == 0 &&
                kboot_orm::sqlite_step(read) == kboot_orm::SQLITE_ROW;
    if valid { col_s(read,0,spec); col_s(read,1,selector); }
    kboot_orm::sqlite_finalize(read);
    if !valid || spec.len > 2047 || selector.len > 511 {
        return kboot_ddd::err_validation("spec","invalid or oversized NetworkPolicy spec");
    }
    let begin = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(begin) { return begin; }
    var committed = false;
    defer { if !committed { let _ = kboot_orm::db_rollback(db); } }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    var next = out;
    let now = kboot_ddd::now_ms();
    if create {
        let meta = kboot_ddd::aggregate_create("np");
        next.id = meta.id; next.ns = kboot_ddd::clip(ns,63); next.name = lbl.raw;
        next.created_at_ms = now;
    } else { next.version++; }
    let sql: const u8[:] = if create {
        "INSERT INTO k3s_network_policies (id,namespace,name,spec_json,rv,created_at_ms,updated_at_ms) VALUES (?1,?2,?3,?4,?5,?6,?6) ON CONFLICT(namespace,name) DO NOTHING"
    } else {
        "UPDATE k3s_network_policies SET spec_json=?4,rv=?5,updated_at_ms=?6,version=version+1 WHERE id=?1 AND namespace=?2 AND name=?3 AND version=?7"
    };
    let st, perr = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(perr) { return perr; }
    let saved = kboot_orm::sqlite_bind_text(st,1,next.id[..]) == 0 &&
                kboot_orm::sqlite_bind_text(st,2,ns) == 0 &&
                kboot_orm::sqlite_bind_text(st,3,name) == 0 &&
                kboot_orm::sqlite_bind_text(st,4,spec[..]) == 0 &&
                kboot_orm::sqlite_bind_int(st,5,rv) == 0 &&
                kboot_orm::sqlite_bind_int(st,6,now) == 0 &&
                (create || kboot_orm::sqlite_bind_int(st,7,out.version) == 0) &&
                kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(st);
    if !saved { return kboot_ddd::err_infra("netpol_write","failed saving NetworkPolicy"); }
    if kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_conflict("networkpolicy",name); }
    let ce = kboot_orm::db_commit(db);
    if kboot_ddd::is_err(ce) { return ce; }
    committed = true;
    next.spec_json = kboot_ddd::clip(spec[..],2047);
    next.pod_selector_json = kboot_ddd::clip(selector[..],511);
    out = next;
    return kboot_ddd::ok_err();
}

fn qry_list_network_policies(db: const kboot_orm::Db&, ns: const u8[:],
                             out: NetworkPolicyRecord[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sql: const u8[:] = if ns.len > 0 {
        "SELECT id, namespace, name, json_extract(spec_json,'$.podSelector'), spec_json, version, created_at_ms FROM k3s_network_policies WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, json_extract(spec_json,'$.podSelector'), spec_json, version, created_at_ms FROM k3s_network_policies ORDER BY namespace ASC, name ASC"
    };
    let st, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(st, 1, ns); }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = [];
    var ps: u8[>..] = []; var sj: u8[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        col_s(st, 0, id); col_s(st, 1, nsb); col_s(st, 2, nm);
        col_s(st, 3, ps); col_s(st, 4, sj);
        out.push(NetworkPolicyRecord {
            id: kboot_ddd::clip(id[..], 63), ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 63),
            pod_selector_json: kboot_ddd::clip(ps[..], 511),
            spec_json: kboot_ddd::clip(sj[..], 2047), version: kboot_orm::sqlite_col_int(st, 5), created_at_ms: kboot_orm::sqlite_col_int(st, 6),
        });
    }
    kboot_orm::sqlite_finalize(st);
    return kboot_ddd::ok_err();
}

fn cmd_delete_network_policy(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let st, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_network_policies WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, name);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("netpol_delete", "failed deleting NetworkPolicy"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found("networkpolicy", name); }
    return kboot_ddd::ok_err();
}

struct StorageClassRecord {
    id: u8[..63] = "",
    name: u8[..63] = "",
    provisioner: u8[..127] = "rancher.io/local-path",
    reclaim_policy: u8[..31] = "Delete",
    volume_binding_mode: u8[..63] = "WaitForFirstConsumer",
    is_default: bool = true,
    version: i64 = 1,
    created_at_ms: i64 = 0,
}

fn qry_list_storage_classes(db: const kboot_orm::Db&, out: StorageClassRecord[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let st, err = kboot_orm::db_prepare(db, "SELECT id, name, provisioner, reclaim_policy, volume_binding_mode, is_default, version, created_at_ms FROM k3s_storage_classes ORDER BY name ASC");
    if kboot_ddd::is_err(err) { return err; }
    var id: u8[>..] = []; var nm: u8[>..] = []; var pr: u8[>..] = []; var rp: u8[>..] = []; var vbm: u8[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        col_s(st, 0, id); col_s(st, 1, nm); col_s(st, 2, pr); col_s(st, 3, rp); col_s(st, 4, vbm);
        out.push(StorageClassRecord {
            id: kboot_ddd::clip(id[..], 63), name: kboot_ddd::clip(nm[..], 63),
            provisioner: kboot_ddd::clip(pr[..], 127), reclaim_policy: kboot_ddd::clip(rp[..], 31),
            volume_binding_mode: kboot_ddd::clip(vbm[..], 63),
            is_default: kboot_orm::sqlite_col_int(st, 5) != 0,
            version: kboot_orm::sqlite_col_int(st, 6), created_at_ms: kboot_orm::sqlite_col_int(st, 7),
        });
    }
    kboot_orm::sqlite_finalize(st);
    return kboot_ddd::ok_err();
}

struct EncStateRecord {
    exists: bool = false,
    enabled: bool = true,
    stage: u8[..31] = "reencrypt_finished",
    provider: u8[..31] = "k3s:enc:v1",
    primary_key_id: u8[..31] = "k1",
    primary_key: u8[..127] = "",
    prev_key_id: u8[..31] = "",
    prev_key: u8[..127] = "",
}

fn qry_get_enc_state(db: const kboot_orm::Db&, out: EncStateRecord&) -> bool {
    out = EncStateRecord { .. };
    let st, err = kboot_orm::db_prepare(db, "SELECT enabled, stage, provider, primary_key_id, primary_key, prev_key_id, prev_key FROM k3s_enc_state WHERE id = 1");
    if kboot_ddd::is_err(err) { return false; }
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(st);
        return false;
    }
    var stg: u8[>..] = []; var prv: u8[>..] = []; var pkid: u8[>..] = []; var pk: u8[>..] = [];
    var okid: u8[>..] = []; var ok: u8[>..] = [];
    col_s(st, 1, stg); col_s(st, 2, prv); col_s(st, 3, pkid); col_s(st, 4, pk); col_s(st, 5, okid); col_s(st, 6, ok);
    out = EncStateRecord {
        exists: true,
        enabled: kboot_orm::sqlite_col_int(st, 0) != 0,
        stage: kboot_ddd::clip(stg[..], 31),
        provider: kboot_ddd::clip(prv[..], 31),
        primary_key_id: kboot_ddd::clip(pkid[..], 31),
        primary_key: kboot_ddd::clip(pk[..], 127),
        prev_key_id: kboot_ddd::clip(okid[..], 31),
        prev_key: kboot_ddd::clip(ok[..], 127),
    };
    kboot_orm::sqlite_finalize(st);
    return true;
}

fn cmd_save_enc_state(db: const kboot_orm::Db&, rec: const EncStateRecord&, initialize: bool = false) -> kboot_ddd::DomainError {
    let sql: const u8[:] = if initialize {
        "INSERT INTO k3s_enc_state (id,enabled,stage,provider,primary_key_id,primary_key,prev_key_id,prev_key,updated_at_ms) SELECT 1,?,?,?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM k3s_secrets)"
    } else {
        "UPDATE k3s_enc_state SET enabled=?,stage=?,provider=?,primary_key_id=?,primary_key=?,prev_key_id=?,prev_key=?,updated_at_ms=? WHERE id=1"
    };
    let st, err = kboot_orm::db_prepare(db,sql);
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, if rec.enabled { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(st, 2, rec.stage[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 3, rec.provider[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 4, rec.primary_key_id[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 5, rec.primary_key[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 6, rec.prev_key_id[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 7, rec.prev_key[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 8, kboot_ddd::now_ms());
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_infra("enc_state_save", "failed saving secrets encryption state"); }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 8. Ingress (`networking.k8s.io/v1`), CRD (`apiextensions.k8s.io/v1`) & Custom Objects
// ---------------------------------------------------------------------------

fn cmd_create_ingress(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                      host: const u8[:], path_prefix: const u8[:],
                      service_name: const u8[:], service_port: i64,
                      out: enterprise_ctx::IngressAggregate&,
                      labels_json: const u8[:] = "{}", annotations_json: const u8[:] = "{}") -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    if service_name.len == 0 { return kboot_ddd::err_validation("serviceName", "backend service name required"); }
    let meta = kboot_ddd::aggregate_create("ing");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let pp: const u8[:] = if path_prefix.len > 0 { path_prefix } else { "/" };
    let sp = if service_port > 0 { service_port } else { 80 };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_ingresses (id, namespace, name, host, path_prefix, service_name, service_port, ingress_class, rv, version, created_at_ms, updated_at_ms, labels_json, annotations_json) VALUES (?, ?, ?, ?, ?, ?, ?, 'k3s', ?, 1, ?, ?, ?, ?) ON CONFLICT(namespace,name) DO NOTHING");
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
    let _ = kboot_orm::sqlite_bind_text(stmt, 11, labels_json);
    let _ = kboot_orm::sqlite_bind_text(stmt, 12, annotations_json);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("ingress_write_failed", "failed saving ingress"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_conflict("ingress_exists","ingress already exists"); }
    out = enterprise_ctx::IngressAggregate {
        meta: meta, ns: kboot_ddd::clip(ns, 63), name: lbl.raw,
        host: kboot_ddd::clip(host, 127), path_prefix: kboot_ddd::clip(pp, 127),
        service_name: kboot_ddd::clip(service_name, 63), service_port: sp, ingress_class: "k3s",
    };
    out.labels_json = kboot_ddd::clip(labels_json,511);
    out.annotations_json = kboot_ddd::clip(annotations_json,4095);
    return kboot_ddd::ok_err();
}

fn qry_list_ingresses(db: const kboot_orm::Db&, ns: const u8[:],
                      out: enterprise_ctx::IngressAggregate[>..]&, name: const u8[:] = "") -> kboot_ddd::DomainError {
    out.clear();
    let filter: const u8[:] = if name.len > 0 { " WHERE namespace=? AND name=?" }
        else if ns.len > 0 { " WHERE namespace=? ORDER BY name" }
        else { " ORDER BY namespace,name" };
    let sql = str("SELECT id, namespace, name, host, path_prefix, service_name, service_port, ingress_class, version, created_at_ms, updated_at_ms, labels_json, annotations_json FROM k3s_ingresses",filter);
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    defer { kboot_orm::sqlite_finalize(stmt); }
    if (ns.len > 0 && kboot_orm::sqlite_bind_text(stmt,1,ns) != 0) ||
       (name.len > 0 && kboot_orm::sqlite_bind_text(stmt,2,name) != 0) {
        return kboot_ddd::err_infra("query","failed binding resource identity");
    }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = []; var h: u8[>..] = [];
    var pp: u8[>..] = []; var sn: u8[>..] = []; var ic: u8[>..] = [];
    while true {
        let step = kboot_orm::sqlite_step(stmt);
        if step == kboot_orm::SQLITE_DONE { break; }
        if step != kboot_orm::SQLITE_ROW { return kboot_ddd::err_infra("query","failed reading resource"); }
        col_s(stmt, 0, id); col_s(stmt, 1, nsb); col_s(stmt, 2, nm); col_s(stmt, 3, h);
        col_s(stmt, 4, pp); col_s(stmt, 5, sn); col_s(stmt, 7, ic);
        out.push(enterprise_ctx::IngressAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 8), kboot_orm::sqlite_col_int(stmt, 9), kboot_orm::sqlite_col_int(stmt, 10), 0),
            labels_json: kboot_ddd::clip(apiserver_service::read_metadata(stmt,11)[..],511),
            annotations_json: kboot_ddd::clip(apiserver_service::read_metadata(stmt,12)[..],4095),
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 63),
            host: kboot_ddd::clip(h[..], 127), path_prefix: kboot_ddd::clip(pp[..], 127),
            service_name: kboot_ddd::clip(sn[..], 63), service_port: kboot_orm::sqlite_col_int(stmt, 6),
            ingress_class: kboot_ddd::clip(ic[..], 63),
        });
    }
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
// Re-encrypt (or decrypt to plaintext when `target_enabled == false`) every Secret in SQLite atomically
// and persist the updated `k3s_enc_state` record in the same transaction.
fn cmd_apply_enc_state(db: const kboot_orm::Db&,
                       next_state: const EncStateRecord&,
                       updated_out: i64&) -> kboot_ddd::DomainError {
    updated_out = 0;
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var cur = EncStateRecord { .. };
    if !qry_get_enc_state(db,cur) || cur.primary_key.len < 16 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_infra("enc_state","missing encryption state");
    }
    let dkey1 = cur.primary_key[..];
    let dkey2 = cur.prev_key[..];

    var ids: u8[..63][>..] = [];
    var blobs: u8[..4095][>..] = [];
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id, encrypted_blob FROM k3s_secrets");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    var idb: u8[>..] = []; var blb: u8[>..] = [];
    loop {
        let rc = kboot_orm::sqlite_step(stmt);
        if rc == kboot_orm::SQLITE_DONE { break; }
        if rc != kboot_orm::SQLITE_ROW {
            kboot_orm::sqlite_finalize(stmt);
            let _ = kboot_orm::db_rollback(db);
            return kboot_ddd::err_infra("reencrypt_scan","failed reading secrets");
        }
        col_s(stmt, 0, idb); col_s(stmt, 1, blb);
        ids.push(kboot_ddd::clip(idb[..], 63));
        blobs.push(kboot_ddd::clip(blb[..], 4095));
    }
    kboot_orm::sqlite_finalize(stmt);

    // Only the storage envelope changes. Keep the API version and modification time
    // stable so a concurrent logical update can use its original precondition.
    for i in ids.len {
        var pt: u8[>..] = [];
        var derr = secret_cipher::decrypt_secret_with_fallback(dkey1, "", dkey2, "", blobs[i][..], pt);
        if kboot_ddd::is_err(derr) { let _ = kboot_orm::db_rollback(db); return derr; }

        var new_blob: u8[>..] = [];
        if next_state.enabled {
            let eerr = secret_cipher::encrypt_secret(next_state.primary_key[..], next_state.primary_key_id[..], pt[..], new_blob);
            if kboot_ddd::is_err(eerr) { let _ = kboot_orm::db_rollback(db); return eerr; }
        } else {
            new_blob.append(secret_cipher::PLAIN_PREFIX);
            new_blob.append(pt[..]);
        }
        let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_secrets SET encrypted_blob=?,key_id=? WHERE id=?");
        if kboot_ddd::is_err(uerr) { let _ = kboot_orm::db_rollback(db); return uerr; }
        let kid: const u8[:] = if next_state.enabled { next_state.primary_key_id[..] } else { "plain" };
        let saved = kboot_orm::sqlite_bind_text(ust,1,new_blob[..]) == 0 &&
                    kboot_orm::sqlite_bind_text(ust,2,kid) == 0 &&
                    kboot_orm::sqlite_bind_text(ust,3,ids[i][..]) == 0 &&
                    kboot_orm::sqlite_step(ust) == kboot_orm::SQLITE_DONE;
        kboot_orm::sqlite_finalize(ust);
        if !saved || kboot_orm::sqlite_changes(db.handle) != 1 {
            let _ = kboot_orm::db_rollback(db);
            return kboot_ddd::err_infra("reencrypt_failed", "failed updating secret blob");
        }
        updated_out += 1;
    }
    let serr = cmd_save_enc_state(db, next_state);
    if kboot_ddd::is_err(serr) { let _ = kboot_orm::db_rollback(db); return serr; }
    return kboot_orm::db_commit(db);
}
