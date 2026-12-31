// Application Layer: Enterprise CQRS Services (RBAC, ServiceAccounts, ResourceQuotas,
// DaemonSets, Jobs, CronJobs, PVCs, Ingresses, CRDs, Custom Objects, Events, Join Tokens & Key Rotation)

namespace enterprise_service;

import std;
import os;
import json;
import base64;
import crypto_tls;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.config_ctx;
import src.domain.workload_ctx;
import src.domain.enterprise_ctx;
import src.infrastructure.schema;
import src.infrastructure.network_policy_store;
import src.infrastructure.pod_wire;
import src.infrastructure.secret_cipher;
import src.infrastructure.tls_pki;
import src.application.apiserver_service;
import src.application.generic_store;

fn col_s(stmt: u64, col: i32, out: u8[>..]&) {
    out.clear();
    kboot_orm::stmt_text(stmt, col, out);
}

// ---------------------------------------------------------------------------
// 1. Kubernetes Events (`v1/events`)
// ---------------------------------------------------------------------------

fn emit_k8s_event(db: const kboot_orm::Db&, ns: const u8[:], kind: const u8[:],
                  name: const u8[:], reason: const u8[:], message: const u8[:],
                  event_type: const u8[:], involved_uid: const u8[:] = "") {
    let now = kboot_ddd::now_ms();
    let ev_meta = kboot_ddd::aggregate_create("ev");
    var ev_name: u8[>..] = [];
    if name.len > 0 {
        let pfx: const u8[:] = if name.len > 235 { name[..235] } else { name };
        let suf: const u8[:] = if ev_meta.id.len > 8 { ev_meta.id[ev_meta.id.len - 8..] } else { ev_meta.id[..] };
        format(ev_name, pfx, ".", suf);
    } else {
        ev_name.append(ev_meta.id[..]);
    }
    let stmt, err = kboot_orm::db_prepare(db, "INSERT INTO k3s_events (id, namespace, involved_kind, involved_name, reason, message, event_type, count, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ev_name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, if ns.len > 0 { ns } else { "default" });
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, kind);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, reason);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, message);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, if event_type.len > 0 { event_type } else { "Normal" });
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, now);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    let rv_ev, _ = schema::next_rv(db);
    var ts_ev: u8[>..] = [];
    generic_store::format_ts(now, ts_ev);
    let eff_ns: const u8[:] = if ns.len > 0 { ns } else { "default" };
    let eff_tp: const u8[:] = if event_type.len > 0 { event_type } else { "Normal" };
    let eff_comp: const u8[:] = if reason == "FailedScheduling" { "default-scheduler" } else { "kubelet" };
    var ev_doc: u8[>..] = [];
    ev_doc.append("{\"apiVersion\":\"v1\",\"kind\":\"Event\",\"metadata\":{\"name\":");
    json::format_string(ev_doc, ev_name[..]);
    ev_doc.append(",\"namespace\":"); json::format_string(ev_doc, eff_ns);
    format(ev_doc, ",\"resourceVersion\":\"", rv_ev, "\"},\"involvedObject\":{\"kind\":");
    json::format_string(ev_doc, kind);
    ev_doc.append(",\"namespace\":"); json::format_string(ev_doc, eff_ns);
    ev_doc.append(",\"name\":"); json::format_string(ev_doc, name);
    if involved_uid.len > 0 {
        ev_doc.append(",\"uid\":"); json::format_string(ev_doc, involved_uid);
    }
    ev_doc.append("},\"reason\":"); json::format_string(ev_doc, reason);
    ev_doc.append(",\"message\":"); json::format_string(ev_doc, message);
    ev_doc.append(",\"source\":{\"component\":"); json::format_string(ev_doc, eff_comp);
    ev_doc.append("},\"type\":"); json::format_string(ev_doc, eff_tp);
    format(ev_doc, ",\"firstTimestamp\":\"", ts_ev[..], "\",\"lastTimestamp\":\"", ts_ev[..], "\",\"count\":1}");
    generic_store::record_watch_event(db, rv_ev, "v1/events", eff_ns, ev_name[..], "ADDED", ev_doc[..]);
}

fn emit_k8s_event_once(db: const kboot_orm::Db&, ns: const u8[:], kind: const u8[:],
                       name: const u8[:], reason: const u8[:], message: const u8[:],
                       event_type: const u8[:], involved_uid: const u8[:] = "") {
    let eff_ns: const u8[:] = if ns.len > 0 { ns } else { "default" };
    let chk, cerr = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_events WHERE namespace=? AND involved_name=? AND reason=? LIMIT 1");
    if !kboot_ddd::is_err(cerr) {
        let _ = kboot_orm::sqlite_bind_text(chk, 1, eff_ns);
        let _ = kboot_orm::sqlite_bind_text(chk, 2, name);
        let _ = kboot_orm::sqlite_bind_text(chk, 3, reason);
        let exists = kboot_orm::sqlite_step(chk) == kboot_orm::SQLITE_ROW;
        kboot_orm::sqlite_finalize(chk);
        if exists { return; }
    }
    emit_k8s_event(db, eff_ns, kind, name, reason, message, event_type, involved_uid);
    let _, _ = schema::next_rv(db);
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
                             node_name: const u8[:], raw_token_out: u8[>..]&,
                             allow_unbound: bool = false) -> kboot_ddd::DomainError {
    if role.len == 0 || role.len > 63 || contains(role,0) { return kboot_ddd::err_validation("role","invalid role"); }
    if role == "system:nodes" {
        if node_name.len > 0 {
            if !cluster_ctx::dns_label_valid(node_name) {
                return kboot_ddd::err_validation("node","system:nodes requires --node with a valid node name");
            }
        } else if !allow_unbound {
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
    let _, _ = schema::next_rv(db);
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
    let _, _ = schema::next_rv(db);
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
       (r[..] == "system:nodes" && ((node.len > 0 && !cluster_ctx::dns_label_valid(node[..])) || (node.len == 0 && uid.len > 0))) { return false; }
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
                   out: enterprise_ctx::RbacRoleAggregate&, rules_json: const u8[:] = "",
                   labels_json: const u8[:] = "{}", aggregation_json: const u8[:] = "") -> kboot_ddd::DomainError {
    if !enterprise_ctx::rbac_name_valid(name) {
        return kboot_ddd::err_validation("name", "invalid RBAC name");
    }
    if rules_json.len > 4095 {
        return kboot_ddd::err_validation("rules", "RBAC rules exceed 4095 byte limit");
    }
    let meta = kboot_ddd::aggregate_create("role");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let nsv: const u8[:] = if cluster_scoped { "" } else if ns.len > 0 { ns } else { "default" };
    let vcsv: const u8[:] = if verbs_csv.len > 0 { verbs_csv } else { "get,list" };
    let rcsv: const u8[:] = if resources_csv.len > 0 { resources_csv } else { "pods" };
    let ljs: const u8[:] = if labels_json.len > 0 { labels_json } else { "{}" };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_roles (id, cluster_scoped, namespace, name, verbs_csv, resources_csv, rules_json, labels_json, aggregation_json, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, if cluster_scoped { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, nsv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, vcsv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, rcsv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, rules_json);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, ljs);
    let _ = kboot_orm::sqlite_bind_text(stmt, 9, aggregation_json);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 12, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_conflict("role_exists", "Role already exists"); }
    out = enterprise_ctx::RbacRoleAggregate {
        meta: meta, cluster_scoped: cluster_scoped, ns: kboot_ddd::clip(nsv, 63),
        name: kboot_ddd::clip(name, 63), verbs_csv: kboot_ddd::clip(vcsv, 127),
        resources_csv: kboot_ddd::clip(rcsv, 255), rules_json: kboot_ddd::clip(rules_json, 4095),
        labels_json: kboot_ddd::clip(ljs, 511), aggregation_json: kboot_ddd::clip(aggregation_json, 511),
    };
    return kboot_ddd::ok_err();
}

fn qry_list_roles(db: const kboot_orm::Db&, cluster_scoped: bool, ns: const u8[:],
                  out: enterprise_ctx::RbacRoleAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sql = if cluster_scoped {
        "SELECT id, cluster_scoped, namespace, name, verbs_csv, resources_csv, rules_json, created_at_ms, updated_at_ms, labels_json, aggregation_json FROM k3s_roles WHERE cluster_scoped = 1 ORDER BY name"
    } else if ns.len > 0 {
        "SELECT id, cluster_scoped, namespace, name, verbs_csv, resources_csv, rules_json, created_at_ms, updated_at_ms, labels_json, aggregation_json FROM k3s_roles WHERE cluster_scoped = 0 AND namespace = ? ORDER BY name"
    } else {
        "SELECT id, cluster_scoped, namespace, name, verbs_csv, resources_csv, rules_json, created_at_ms, updated_at_ms, labels_json, aggregation_json FROM k3s_roles WHERE cluster_scoped = 0 ORDER BY namespace, name"
    };
    let stmt, perr = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    if !cluster_scoped && ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    var id: u8[>..] = []; var rns: u8[>..] = []; var nm: u8[>..] = [];
    var vc: u8[>..] = []; var rc_s: u8[>..] = []; var rj: u8[>..] = [];
    var lj: u8[>..] = []; var aj: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 2, rns); col_s(stmt, 3, nm);
        col_s(stmt, 4, vc); col_s(stmt, 5, rc_s); col_s(stmt, 6, rj);
        col_s(stmt, 9, lj); col_s(stmt, 10, aj);
        out.push(enterprise_ctx::RbacRoleAggregate {
            meta: kboot_ddd::AggregateMeta {
                id: kboot_ddd::clip(id[..], 63),
                created_at_ms: kboot_orm::sqlite_col_int(stmt, 7),
                updated_at_ms: kboot_orm::sqlite_col_int(stmt, 8), ..
            },
            cluster_scoped: kboot_orm::sqlite_col_int(stmt, 1) != 0,
            ns: kboot_ddd::clip(rns[..], 63), name: kboot_ddd::clip(nm[..], 63),
            verbs_csv: kboot_ddd::clip(vc[..], 127), resources_csv: kboot_ddd::clip(rc_s[..], 255),
            rules_json: kboot_ddd::clip(rj[..], 4095),
            labels_json: kboot_ddd::clip(if lj.len > 0 { lj[..] } else { "{}" }, 511),
            aggregation_json: kboot_ddd::clip(aj[..], 511),
        });
    }
    return kboot_ddd::ok_err();
}

fn qry_get_role(db: const kboot_orm::Db&, cluster_scoped: bool, ns: const u8[:], name: const u8[:],
                out: enterprise_ctx::RbacRoleAggregate&) -> bool, kboot_ddd::DomainError {
    let nsv: const u8[:] = if cluster_scoped { "" } else { ns };
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id, cluster_scoped, namespace, name, verbs_csv, resources_csv, rules_json, created_at_ms, updated_at_ms, labels_json, aggregation_json FROM k3s_roles WHERE cluster_scoped = ? AND namespace = ? AND name = ?");
    if kboot_ddd::is_err(perr) { return false, perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, if cluster_scoped { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, nsv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    var id: u8[>..] = []; var rns: u8[>..] = []; var nm: u8[>..] = [];
    var vc: u8[>..] = []; var rc_s: u8[>..] = []; var rj: u8[>..] = [];
    var lj: u8[>..] = []; var aj: u8[>..] = [];
    col_s(stmt, 0, id); col_s(stmt, 2, rns); col_s(stmt, 3, nm);
    col_s(stmt, 4, vc); col_s(stmt, 5, rc_s); col_s(stmt, 6, rj);
    col_s(stmt, 9, lj); col_s(stmt, 10, aj);
    out = enterprise_ctx::RbacRoleAggregate {
        meta: kboot_ddd::AggregateMeta {
            id: kboot_ddd::clip(id[..], 63),
            created_at_ms: kboot_orm::sqlite_col_int(stmt, 7),
            updated_at_ms: kboot_orm::sqlite_col_int(stmt, 8), ..
        },
        cluster_scoped: kboot_orm::sqlite_col_int(stmt, 1) != 0,
        ns: kboot_ddd::clip(rns[..], 63), name: kboot_ddd::clip(nm[..], 63),
        verbs_csv: kboot_ddd::clip(vc[..], 127), resources_csv: kboot_ddd::clip(rc_s[..], 255),
        rules_json: kboot_ddd::clip(rj[..], 4095),
        labels_json: kboot_ddd::clip(if lj.len > 0 { lj[..] } else { "{}" }, 511),
        aggregation_json: kboot_ddd::clip(aj[..], 511),
    };
    return true, kboot_ddd::ok_err();
}

fn cmd_delete_role(db: const kboot_orm::Db&, cluster_scoped: bool, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let nsv: const u8[:] = if cluster_scoped { "" } else { ns };
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_roles WHERE cluster_scoped = ? AND namespace = ? AND name = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, if cluster_scoped { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, nsv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, name);
    let rc = kboot_orm::sqlite_step(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("role_del", "failed deleting Role"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found(if cluster_scoped { "clusterrole" } else { "role" }, name); }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

fn cmd_create_role_binding(db: const kboot_orm::Db&, cluster_scoped: bool, ns: const u8[:],
                           name: const u8[:], role_name: const u8[:], subject_name: const u8[:],
                           out: enterprise_ctx::RbacBindingAggregate&, subjects_json: const u8[:] = "",
                           role_ref_kind: const u8[:] = "") -> kboot_ddd::DomainError {
    if !enterprise_ctx::rbac_name_valid(name) {
        return kboot_ddd::err_validation("name", "invalid RBAC name");
    }
    if !enterprise_ctx::rbac_name_valid(role_name) || subject_name.len == 0 {
        return kboot_ddd::err_validation("binding", "valid roleRef.name and subjects[0].name are required");
    }
    if subjects_json.len > 2047 {
        return kboot_ddd::err_validation("subjects", "RBAC subjects exceed 2047 byte limit");
    }
    let eff_rrk: const u8[:] = if role_ref_kind.len > 0 { role_ref_kind }
                               else if cluster_scoped { "ClusterRole" } else { "Role" };
    if !enterprise_ctx::rbac_bind_kind_valid(cluster_scoped, eff_rrk == "ClusterRole", eff_rrk == "Role") {
        return kboot_ddd::err_validation("roleRef.kind", "roleRef.kind must be ClusterRole (or Role for namespaced RoleBinding)");
    }
    let meta = kboot_ddd::aggregate_create("rb");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let nsv: const u8[:] = if cluster_scoped { "" } else if ns.len > 0 { ns } else { "default" };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_role_bindings (id, cluster_scoped, namespace, name, role_name, subject_name, subjects_json, role_ref_kind, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, if cluster_scoped { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, nsv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, role_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, subject_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, subjects_json);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, eff_rrk);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_conflict("rb_exists", "RoleBinding already exists"); }
    out = enterprise_ctx::RbacBindingAggregate {
        meta: meta, cluster_scoped: cluster_scoped, ns: kboot_ddd::clip(nsv, 63),
        name: kboot_ddd::clip(name, 63), role_name: kboot_ddd::clip(role_name, 63),
        role_ref_kind: kboot_ddd::clip(eff_rrk, 15),
        subject_name: kboot_ddd::clip(subject_name, 127), subjects_json: kboot_ddd::clip(subjects_json, 2047),
    };
    return kboot_ddd::ok_err();
}

fn qry_list_role_bindings(db: const kboot_orm::Db&, cluster_scoped: bool, ns: const u8[:],
                          out: enterprise_ctx::RbacBindingAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sql = if cluster_scoped {
        "SELECT id, cluster_scoped, namespace, name, role_name, subject_name, subjects_json, created_at_ms, updated_at_ms FROM k3s_role_bindings WHERE cluster_scoped = 1 ORDER BY name"
    } else if ns.len > 0 {
        "SELECT id, cluster_scoped, namespace, name, role_name, subject_name, subjects_json, created_at_ms, updated_at_ms FROM k3s_role_bindings WHERE cluster_scoped = 0 AND namespace = ? ORDER BY name"
    } else {
        "SELECT id, cluster_scoped, namespace, name, role_name, subject_name, subjects_json, created_at_ms, updated_at_ms FROM k3s_role_bindings WHERE cluster_scoped = 0 ORDER BY namespace, name"
    };
    let stmt, perr = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    if !cluster_scoped && ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    var id: u8[>..] = []; var rns: u8[>..] = []; var nm: u8[>..] = [];
    var rn: u8[>..] = []; var sn: u8[>..] = []; var sj: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 2, rns); col_s(stmt, 3, nm);
        col_s(stmt, 4, rn); col_s(stmt, 5, sn); col_s(stmt, 6, sj);
        out.push(enterprise_ctx::RbacBindingAggregate {
            meta: kboot_ddd::AggregateMeta {
                id: kboot_ddd::clip(id[..], 63),
                created_at_ms: kboot_orm::sqlite_col_int(stmt, 7),
                updated_at_ms: kboot_orm::sqlite_col_int(stmt, 8), ..
            },
            cluster_scoped: kboot_orm::sqlite_col_int(stmt, 1) != 0,
            ns: kboot_ddd::clip(rns[..], 63), name: kboot_ddd::clip(nm[..], 63),
            role_name: kboot_ddd::clip(rn[..], 63), subject_name: kboot_ddd::clip(sn[..], 127),
            subjects_json: kboot_ddd::clip(sj[..], 2047),
        });
    }
    return kboot_ddd::ok_err();
}

fn qry_get_role_binding(db: const kboot_orm::Db&, cluster_scoped: bool, ns: const u8[:], name: const u8[:],
                        out: enterprise_ctx::RbacBindingAggregate&) -> bool, kboot_ddd::DomainError {
    let nsv: const u8[:] = if cluster_scoped { "" } else { ns };
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id, cluster_scoped, namespace, name, role_name, subject_name, subjects_json, created_at_ms, updated_at_ms FROM k3s_role_bindings WHERE cluster_scoped = ? AND namespace = ? AND name = ?");
    if kboot_ddd::is_err(perr) { return false, perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, if cluster_scoped { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, nsv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    var id: u8[>..] = []; var rns: u8[>..] = []; var nm: u8[>..] = [];
    var rn: u8[>..] = []; var sn: u8[>..] = []; var sj: u8[>..] = [];
    col_s(stmt, 0, id); col_s(stmt, 2, rns); col_s(stmt, 3, nm);
    col_s(stmt, 4, rn); col_s(stmt, 5, sn); col_s(stmt, 6, sj);
    out = enterprise_ctx::RbacBindingAggregate {
        meta: kboot_ddd::AggregateMeta {
            id: kboot_ddd::clip(id[..], 63),
            created_at_ms: kboot_orm::sqlite_col_int(stmt, 7),
            updated_at_ms: kboot_orm::sqlite_col_int(stmt, 8), ..
        },
        cluster_scoped: kboot_orm::sqlite_col_int(stmt, 1) != 0,
        ns: kboot_ddd::clip(rns[..], 63), name: kboot_ddd::clip(nm[..], 63),
        role_name: kboot_ddd::clip(rn[..], 63), subject_name: kboot_ddd::clip(sn[..], 127),
        subjects_json: kboot_ddd::clip(sj[..], 2047),
    };
    return true, kboot_ddd::ok_err();
}

fn cmd_delete_role_binding(db: const kboot_orm::Db&, cluster_scoped: bool, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let nsv: const u8[:] = if cluster_scoped { "" } else { ns };
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_role_bindings WHERE cluster_scoped = ? AND namespace = ? AND name = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, if cluster_scoped { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, nsv);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, name);
    let rc = kboot_orm::sqlite_step(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("rb_del", "failed deleting RoleBinding"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found(if cluster_scoped { "clusterrolebinding" } else { "rolebinding" }, name); }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

// Dynamic SQLite RBAC evaluator: checks all ClusterRoleBindings + namespace RoleBindings across all rules and subjects.
fn authorize_dynamic_rbac(db: const kboot_orm::Db&, subject: const u8[:],
                          method: const u8[:], resource: const u8[:], req_ns: const u8[:],
                          group: const u8[:] = "", req_name: const u8[:] = "",
                          api_group: const u8[:] = "", req_path: const u8[:] = "") -> bool {
    if subject.len == 0 { return false; }
    let stmt, err = kboot_orm::db_prepare(db, """
        SELECT r.cluster_scoped, r.namespace, r.name, r.verbs_csv, r.resources_csv, r.rules_json,
               b.namespace, b.subject_name, b.subjects_json, r.aggregation_json
        FROM k3s_role_bindings b
        JOIN k3s_roles r ON r.name = b.role_name
          AND ((b.role_ref_kind = 'ClusterRole' AND r.cluster_scoped = 1)
            OR (b.role_ref_kind = 'Role' AND r.cluster_scoped = 0 AND r.namespace = b.namespace))
        WHERE b.cluster_scoped = 1 OR b.namespace = ?
        """);
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, req_ns);
    var rns: u8[>..] = []; var rnm: u8[>..] = []; var vcsv: u8[>..] = []; var rcsv: u8[>..] = [];
    var rj: u8[>..] = []; var bns: u8[>..] = []; var bsub: u8[>..] = []; var bsj: u8[>..] = [];
    var agg_j: u8[>..] = [];
    var agg_pending: u8[..511][>..] = [];
    var allowed = false;
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        let cs = kboot_orm::sqlite_col_int(stmt, 0) != 0;
        col_s(stmt, 1, rns); col_s(stmt, 2, rnm); col_s(stmt, 3, vcsv); col_s(stmt, 4, rcsv);
        col_s(stmt, 5, rj); col_s(stmt, 6, bns); col_s(stmt, 7, bsub); col_s(stmt, 8, bsj); col_s(stmt, 9, agg_j);
        if !enterprise_ctx::rbac_subject_matches(bsj[..], bsub[..], bns[..], subject, group) { continue; }
        let role = enterprise_ctx::RbacRoleAggregate {
            cluster_scoped: cs,
            ns: kboot_ddd::clip(rns[..], 63),
            name: kboot_ddd::clip(rnm[..], 63),
            verbs_csv: kboot_ddd::clip(vcsv[..], 127),
            resources_csv: kboot_ddd::clip(rcsv[..], 255),
            rules_json: kboot_ddd::clip(rj[..], 4095),
        };
        if enterprise_ctx::rbac_role_allows(role, method, resource, req_ns, req_name, api_group, req_path) {
            allowed = true;
            break;
        }
        if cs && agg_j.len > 4 { agg_pending.push(kboot_ddd::clip(agg_j[..], 511)); }
    }
    kboot_orm::sqlite_finalize(stmt);
    if !allowed && agg_pending.len > 0 {
        var all_cr: enterprise_ctx::RbacRoleAggregate[>..] = [];
        if !kboot_ddd::is_err(qry_list_roles(db, true, "", all_cr)) {
            for ai in agg_pending.len {
                for ci in all_cr.len {
                    if enterprise_ctx::rbac_aggregation_matches(agg_pending[ai][..], all_cr[ci].labels_json[..]) &&
                       enterprise_ctx::rbac_role_allows(all_cr[ci], method, resource, req_ns, req_name, api_group, req_path) {
                        return true;
                    }
                }
            }
        }
    }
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
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_service_accounts (id, namespace, name, automount_token, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, 1, ?, 1, ?, ?) ON CONFLICT(namespace, name) DO NOTHING");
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

fn ensure_oidc_key(db: const kboot_orm::Db&, sec1_out: u8[>..]&) -> bool {
    sec1_out.clear();
    var enc_st = EncStateRecord { .. };
    let has_enc = qry_get_enc_state(db, enc_st) && enc_st.primary_key.len >= 16;
    var doc: u8[>..] = [];
    let found, _ = generic_store::qry_get(db, "_internal/oidc-key", "", "primary", doc);
    if found && doc.len > 2 {
        var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
        let dr, de = json::parse(doc[..], dn, dbuf);
        if de.len == 0 && dr {
            let ek, eok = json::as_string(json::member(dr, "encKey"));
            if eok && ek.len > 0 && has_enc {
                var plain_b64: u8[>..] = [];
                let derr = secret_cipher::decrypt_secret_with_fallback(enc_st.primary_key[..], enc_st.primary_key_id[..], enc_st.prev_key[..], enc_st.prev_key_id[..], ek, plain_b64, "_internal|oidc-key|primary");
                var dec: u8[>..] = [];
                if !kboot_ddd::is_err(derr) && base64::decode(dec, plain_b64[..]) && dec.len == 121 {
                    sec1_out.append(dec[..]);
                    return true;
                }
            }
            let kb64, kok = json::as_string(json::member(dr, "keyB64"));
            var dec: u8[>..] = [];
            if kok && kb64.len > 0 && base64::decode(dec, kb64) && dec.len == 121 {
                sec1_out.append(dec[..]);
                return true;
            }
        }
        sec1_out.clear();
    }
    var fresh: u8[121] = [0; 121];
    if !crypto_tls::ecdsa_generate_sec1(fresh[..]) { return false; }
    var kb64: u8[>..] = [];
    base64::encode(kb64, fresh[..]);
    var body: u8[>..] = []; var out_d: u8[>..] = [];
    if has_enc {
        var enc_val: u8[>..] = [];
        let eerr = secret_cipher::encrypt_secret_v2(enc_st.primary_key[..], enc_st.primary_key_id[..], kb64[..], "_internal|oidc-key|primary", enc_val);
        if !kboot_ddd::is_err(eerr) && enc_val.len > 0 {
            body.append("{\"metadata\":{\"name\":\"primary\"},\"encKey\":");
            json::format_string(body, enc_val[..]);
            body.push('}');
            let cerr = generic_store::cmd_create(db, "_internal/oidc-key", "v1", "OidcKey", "", body[..], out_d);
            if !kboot_ddd::is_err(cerr) {
                sec1_out.append(fresh[..]);
                return true;
            }
            // Concurrent create race: re-read winning key rather than returning an unpersisted ephemeral key.
            var doc2: u8[>..] = [];
            let f2, _ = generic_store::qry_get(db, "_internal/oidc-key", "", "primary", doc2);
            if f2 && doc2.len > 2 {
                var dn2: json::Node[>..] = []; var db2: u8[>..] = [];
                let dr2, de2 = json::parse(doc2[..], dn2, db2);
                if de2.len == 0 && dr2 {
                    let ek2, ok2 = json::as_string(json::member(dr2, "encKey"));
                    if ok2 && ek2.len > 0 {
                        var pb2: u8[>..] = [];
                        let d2 = secret_cipher::decrypt_secret_with_fallback(enc_st.primary_key[..], enc_st.primary_key_id[..], enc_st.prev_key[..], enc_st.prev_key_id[..], ek2, pb2, "_internal|oidc-key|primary");
                        var dec2: u8[>..] = [];
                        if !kboot_ddd::is_err(d2) && base64::decode(dec2, pb2[..]) && dec2.len == 121 {
                            sec1_out.append(dec2[..]);
                            return true;
                        }
                    }
                }
            }
            return false;
        }
    }
    format(body, "{\"metadata\":{\"name\":\"primary\"},\"keyB64\":\"", kb64[..], "\"}");
    let cerr2 = generic_store::cmd_create(db, "_internal/oidc-key", "v1", "OidcKey", "", body[..], out_d);
    if kboot_ddd::is_err(cerr2) { return false; }
    sec1_out.append(fresh[..]);
    return true;
}

fn cmd_mint_sa_token(db: const kboot_orm::Db&, jwt_secret: const u8[:],
                     ns: const u8[:], sa_name: const u8[:], ttl_sec: i64,
                     token_out: u8[>..]&, pod_name: const u8[:] = "", pod_uid: const u8[:] = "",
                     node_name: const u8[:] = "", node_uid: const u8[:] = "",
                     audience: const u8[:] = "") -> kboot_ddd::DomainError {
    // Verify ServiceAccount exists and capture its UID for immediate revocation on delete/recreate.
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id FROM k3s_service_accounts WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, sa_name);
    var sa_uid: u8[>..] = [];
    var found = false;
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        found = true;
        let _ = kboot_orm::sqlite_col_text(stmt, 0, sa_uid);
    }
    kboot_orm::sqlite_finalize(stmt);
    if !found { return kboot_ddd::err_not_found("serviceaccount", sa_name); }

    var sub: u8[>..] = [];
    enterprise_ctx::sa_subject(ns, sa_name, sub);
    let now_sec = kboot_ddd::now_ms() / 1000;
    let clamped_ttl: i64 = if ttl_sec <= 0 { 3600 } else if ttl_sec > 31536000 { 31536000 } else { ttl_sec };
    let exp_sec = now_sec + clamped_ttl;
    if audience.len > 0 {
        var sec1: u8[>..] = [];
        if !ensure_oidc_key(db, sec1) {
            return kboot_ddd::err_infra("oidc_key", "failed initializing OIDC signing key");
        }
        var payload: u8[>..] = [];
        payload.append("{\"aud\":["); json::format_string(payload, audience);
        format(payload, "],\"exp\":", exp_sec, ",\"iat\":", now_sec, ",\"iss\":\"https://kubernetes.default.svc.cluster.local\",\"kubernetes.io\":{\"namespace\":");
        json::format_string(payload, ns);
        payload.append(",\"serviceaccount\":{\"name\":"); json::format_string(payload, sa_name);
        if sa_uid.len > 0 { payload.append(",\"uid\":"); json::format_string(payload, sa_uid[..]); }
        format(payload, "}},\"nbf\":", now_sec, ",\"sub\":");
        json::format_string(payload, sub[..]);
        payload.push('}');
        if !tls_pki::jwt_sign_es256(sec1[..], "k3s-sa-key-1", payload[..], token_out) {
            return kboot_ddd::err_infra("oidc_sign", "failed signing audience-scoped OIDC token");
        }
        return kboot_ddd::ok_err();
    }
    var payload: u8[>..] = [];
    payload.append("{\"iss\":\"k8s/sa\",\"aud\":\"https://kubernetes.default.svc.cluster.local\",\"sub\":");
    json::format_string(payload, sub[..]);
    payload.append(",\"role\":\"serviceaccount\",\"ns\":");
    json::format_string(payload, ns);
    if sa_uid.len > 0 { payload.append(",\"saUID\":"); json::format_string(payload, sa_uid[..]); }
    if pod_uid.len > 0 { payload.append(",\"pu\":"); json::format_string(payload, pod_uid); }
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
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_resource_quotas (id, namespace, name, hard_pods, hard_secrets, hard_configmaps, hard_pvcs, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?) ON CONFLICT(namespace, name) DO UPDATE SET hard_pods=excluded.hard_pods, hard_secrets=excluded.hard_secrets, hard_configmaps=excluded.hard_configmaps, hard_pvcs=excluded.hard_pvcs, rv=excluded.rv, version=k3s_resource_quotas.version+1, updated_at_ms=excluded.updated_at_ms");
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

fn pod_matches_quota_scopes(extra_json: const u8[:], scopes_node: json::Node?) -> bool {
    if !scopes_node || !scopes_node.first { return true; }
    let has_res = find(extra_json, "\"requests\"") >= 0 || find(extra_json, "\"limits\"") >= 0;
    let is_be = !has_res;
    let is_term = find(extra_json, "\"activeDeadlineSeconds\"") >= 0;
    var sc .= scopes_node.first;
    while sc {
        let s, ok = json::as_string(sc);
        if ok {
            if s == "BestEffort" && !is_be { return false; }
            if s == "NotBestEffort" && is_be { return false; }
            if s == "Terminating" && !is_term { return false; }
            if s == "NotTerminating" && is_term { return false; }
        }
        sc .= sc.next;
    }
    return true;
}

fn quota_parse_cpu_m(s: const u8[:]) -> i64 {
    if s.len == 0 { return 0; }
    if s[s.len - 1] == 'm' {
        let v, ok = parse_int(s[..s.len - 1]);
        return if ok && v >= 0 { v } else { 0 };
    }
    let dot = find(s, ".");
    if dot > 0 {
        let whole, wok = parse_int(s[..dot]);
        if !wok || whole < 0 { return 0; }
        let frac = s[dot + 1..];
        var fval: i64 = 0; var mult: i64 = 100;
        for i in frac.len {
            if frac[i] < '0' || frac[i] > '9' || mult == 0 { break; }
            fval += (frac[i] - '0') * mult;
            mult /= 10;
        }
        return whole * 1000 + fval;
    }
    let v, ok = parse_int(s);
    return if ok && v >= 0 { v * 1000 } else { 0 };
}

fn quota_parse_mem_b(s: const u8[:]) -> i64 {
    if s.len == 0 { return 0; }
    if ends_with(s, "Gi") { let v, ok = parse_int(s[..s.len - 2]); return if ok && v >= 0 { v * 1073741824 } else { 0 }; }
    if ends_with(s, "Mi") { let v, ok = parse_int(s[..s.len - 2]); return if ok && v >= 0 { v * 1048576 } else { 0 }; }
    if ends_with(s, "Ki") { let v, ok = parse_int(s[..s.len - 2]); return if ok && v >= 0 { v * 1024 } else { 0 }; }
    if ends_with(s, "G") { let v, ok = parse_int(s[..s.len - 1]); return if ok && v >= 0 { v * 1000000000 } else { 0 }; }
    if ends_with(s, "M") { let v, ok = parse_int(s[..s.len - 1]); return if ok && v >= 0 { v * 1000000 } else { 0 }; }
    if ends_with(s, "K") || ends_with(s, "k") { let v, ok = parse_int(s[..s.len - 1]); return if ok && v >= 0 { v * 1000 } else { 0 }; }
    let v, ok = parse_int(s);
    return if ok && v >= 0 { v } else { 0 };
}

fn quota_res_from_container(res: json::Node?, section: const u8[:], key: const u8[:], is_cpu: bool, is_mem: bool, has_out: bool&) -> i64 {
    has_out = false;
    if !res { return 0; }
    var sec = json::member(res, section);
    var vn = if sec { json::member(sec, key) } else { null };
    // Kubernetes semantics: if requests.<key> is omitted, default to limits.<key>.
    if !vn && section == "requests" {
        let lim = json::member(res, "limits");
        if lim { vn .= json::member(lim, key); }
    }
    if !vn { return 0; }
    let vs, vok = json::as_string(vn);
    if !vok || vs.len == 0 { return 0; }
    has_out = true;
    if is_cpu { return quota_parse_cpu_m(vs); }
    if is_mem { return quota_parse_mem_b(vs); }
    let iv, iok = parse_int(vs);
    return if iok && iv >= 0 { iv } else { 0 };
}

fn quota_pod_res_val(pex: const u8[:], section: const u8[:], key: const u8[:], is_cpu: bool, is_mem: bool, has_out: bool&) -> i64 {
    has_out = false;
    if pex.len < 4 || find(pex, "\"resources\"") < 0 { return 0; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let er, ee = json::parse(pex, en, eb);
    if ee.len > 0 || !er { return 0; }
    var h0 = false;
    var sum_v = quota_res_from_container(json::member(er, "resources"), section, key, is_cpu, is_mem, h0);
    if h0 { has_out = true; }
    let scs = json::member(er, "sidecars");
    if scs {
        var sc .= scs.first;
        while sc {
            var hs = false;
            sum_v += quota_res_from_container(json::member(sc, "resources"), section, key, is_cpu, is_mem, hs);
            if hs { has_out = true; }
            sc .= sc.next;
        }
    }
    var max_init: i64 = 0;
    let inits = json::member(er, "initContainers");
    if inits {
        var ic .= inits.first;
        while ic {
            var hi = false;
            let iv = quota_res_from_container(json::member(ic, "resources"), section, key, is_cpu, is_mem, hi);
            if hi { has_out = true; if iv > max_init { max_init = iv; } }
            ic .= ic.next;
        }
    }
    return if max_init > sum_v { max_init } else { sum_v };
}

fn check_container_lr_bounds(cur_res: json::Node?, min_node: json::Node?, max_node: json::Node?,
                             ratio_node: json::Node?) -> kboot_ddd::DomainError {
    let m_lim = if cur_res { json::member(cur_res, "limits") } else { null };
    let m_req = if cur_res { json::member(cur_res, "requests") } else { null };
    if min_node {
        var f .= min_node.first;
        while f {
            let is_cpu = f.key == "cpu";
            let mv = pod_wire::quantity(pod_wire::field(min_node, f.key), is_cpu);
            let rv = if m_req { pod_wire::quantity(pod_wire::field(m_req, f.key), is_cpu) } else { 0 };
            let lv = if m_lim { pod_wire::quantity(pod_wire::field(m_lim, f.key), is_cpu) } else { 0 };
            if mv > 0 && ((rv > 0 && rv < mv) || (lv > 0 && lv < mv) || (rv == 0 && lv == 0)) {
                return kboot_ddd::err_forbidden("minimum resource usage per Container violated");
            }
            f .= f.next;
        }
    }
    if max_node {
        var f .= max_node.first;
        while f {
            let is_cpu = f.key == "cpu";
            let mv = pod_wire::quantity(pod_wire::field(max_node, f.key), is_cpu);
            let rv = if m_req { pod_wire::quantity(pod_wire::field(m_req, f.key), is_cpu) } else { 0 };
            let lv = if m_lim { pod_wire::quantity(pod_wire::field(m_lim, f.key), is_cpu) } else { 0 };
            if mv > 0 && (rv > mv || lv > mv) {
                return kboot_ddd::err_forbidden("maximum resource usage per Container violated");
            }
            f .= f.next;
        }
    }
    if ratio_node {
        var f .= ratio_node.first;
        while f {
            let is_cpu = f.key == "cpu";
            let rat_s = pod_wire::field(ratio_node, f.key);
            let rat_v, rok = parse_int(rat_s);
            let rv = if m_req { pod_wire::quantity(pod_wire::field(m_req, f.key), is_cpu) } else { 0 };
            let lv = if m_lim { pod_wire::quantity(pod_wire::field(m_lim, f.key), is_cpu) } else { 0 };
            if rok && rat_v >= 1 && rv > 0 && lv > rv * rat_v {
                return kboot_ddd::err_forbidden("maxLimitRequestRatio per Container violated");
            }
            f .= f.next;
        }
    }
    return kboot_ddd::ok_err();
}

fn validate_pvc_limit_range(db: const kboot_orm::Db&, ns: const u8[:], storage_mb: i64) -> kboot_ddd::DomainError {
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='v1/limitranges' AND namespace=?");
    if kboot_ddd::is_err(err) { return kboot_ddd::ok_err(); }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let req_bytes = storage_mb * 1048576;
    var doc: u8[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        doc.clear();
        let _ = kboot_orm::sqlite_col_text(st, 0, doc);
        var ns_n: json::Node[>..] = []; var bs: u8[>..] = [];
        let root, pe = json::parse(doc[..], ns_n, bs);
        let lims = if pe.len == 0 && root { json::member(json::member(root, "spec"), "limits") } else { null };
        if !lims { continue; }
        var li .= lims.first;
        while li {
            if pod_wire::field(li, "type") == "PersistentVolumeClaim" {
                let mn = json::member(li, "min");
                if mn {
                    let mv = pod_wire::quantity(pod_wire::field(mn, "storage"), false);
                    if mv > 0 && req_bytes < mv { return kboot_ddd::err_forbidden("minimum storage usage per PersistentVolumeClaim violated"); }
                }
                let mx = json::member(li, "max");
                if mx {
                    let mv = pod_wire::quantity(pod_wire::field(mx, "storage"), false);
                    if mv > 0 && req_bytes > mv { return kboot_ddd::err_forbidden("maximum storage usage per PersistentVolumeClaim violated"); }
                }
            }
            li .= li.next;
        }
    }
    return kboot_ddd::ok_err();
}

fn apply_limit_range_defaults(db: const kboot_orm::Db&, ns: const u8[:], extra: u8[..65535]&) -> kboot_ddd::DomainError {
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='v1/limitranges' AND namespace=?");
    if kboot_ddd::is_err(err) { return kboot_ddd::err_infra("admission_read", "cannot load LimitRange configuration"); }
    defer kboot_orm::sqlite_finalize(st);
    if kboot_orm::sqlite_bind_text(st, 1, ns) != 0 { return kboot_ddd::err_infra("admission_read", "cannot load LimitRange configuration"); }
    // Keep one complete snapshot for both defaulting and bounds checks.
    var documents: u8[>..] = [];
    var ends: i64[>..] = [];
    var def_lim_s: u8[>..] = []; var def_req_s: u8[>..] = [];
    var doc: u8[>..] = [];
    while true {
        let rc = kboot_orm::sqlite_step(st);
        if rc == kboot_orm::SQLITE_DONE { break; }
        doc.clear();
        if rc != kboot_orm::SQLITE_ROW || kboot_orm::sqlite_col_text(st, 0, doc) != 1 || doc.len == 0 {
            return kboot_ddd::err_infra("admission_read", "cannot load LimitRange configuration");
        }
        var ns_n: json::Node[>..] = []; var bs: u8[>..] = [];
        let root, pe = json::parse(doc[..], ns_n, bs);
        if pe.len > 0 || !root || !pod_wire::valid_limit_range(root) { return kboot_ddd::err_infra("admission_read", "cannot load LimitRange configuration"); }
        documents.append(doc[..]);
        ends.push(documents.len);
        let lims = json::member(json::member(root, "spec"), "limits");
        if !lims { continue; }
        var li .= lims.first;
        while li {
            if pod_wire::field(li, "type") == "Container" {
                let dl = json::member(li, "default");
                let dr = json::member(li, "defaultRequest");
                if dl && def_lim_s.len == 0 { generic_store::write_json(dl, def_lim_s, 0); }
                if dr && def_req_s.len == 0 { generic_store::write_json(dr, def_req_s, 0); }
            }
            li .= li.next;
        }
    }
    if ends.len == 0 { return kboot_ddd::ok_err(); }
    var dln: json::Node[>..] = []; var dlb: u8[>..] = [];
    var dl_node: json::Node? = null;
    if def_lim_s.len > 0 { let p, pe = json::parse(def_lim_s[..], dln, dlb); if pe.len == 0 { dl_node .= p; } }
    var drn: json::Node[>..] = []; var drb: u8[>..] = [];
    var dr_node: json::Node? = null;
    if def_req_s.len > 0 { let p, pe = json::parse(def_req_s[..], drn, drb); if pe.len == 0 { dr_node .= p; } }
    var exn: json::Node[>..] = []; var exb: u8[>..] = [];
    var ex_root: json::Node? = null;
    if extra.len >= 2 { let p, pe = json::parse(extra[..], exn, exb); if pe.len == 0 { ex_root .= p; } }
    let cur_res = if ex_root { json::member(ex_root, "resources") } else { null };
    let cur_lim = if cur_res { json::member(cur_res, "limits") } else { null };
    let cur_req = if cur_res { json::member(cur_res, "requests") } else { null };
    var lim_out: u8[>..] = []; lim_out.push('{'); var lf = false;
    if cur_lim {
        var f .= cur_lim.first;
        while f {
            if lf { lim_out.push(','); } lf = true;
            json::format_string(lim_out, f.key); lim_out.push(':'); generic_store::write_json(f, lim_out, 0);
            f .= f.next;
        }
    }
    if dl_node {
        var f .= dl_node.first;
        while f {
            if !cur_lim || !json::member(cur_lim, f.key) {
                if lf { lim_out.push(','); } lf = true;
                json::format_string(lim_out, f.key); lim_out.push(':'); generic_store::write_json(f, lim_out, 0);
            }
            f .= f.next;
        }
    }
    lim_out.push('}');
    var req_out: u8[>..] = []; req_out.push('{'); var rf = false;
    if cur_req {
        var f .= cur_req.first;
        while f {
            if rf { req_out.push(','); } rf = true;
            json::format_string(req_out, f.key); req_out.push(':'); generic_store::write_json(f, req_out, 0);
            f .= f.next;
        }
    }
    if dr_node {
        var f .= dr_node.first;
        while f {
            if !cur_req || !json::member(cur_req, f.key) {
                if rf { req_out.push(','); } rf = true;
                json::format_string(req_out, f.key); req_out.push(':');
                let lim_match = if cur_lim { json::member(cur_lim, f.key) } else { null };
                if lim_match { generic_store::write_json(lim_match, req_out, 0); }
                else { generic_store::write_json(f, req_out, 0); }
            }
            f .= f.next;
        }
    }
    if cur_lim {
        var f .= cur_lim.first;
        while f {
            if (!cur_req || !json::member(cur_req, f.key)) && (!dr_node || !json::member(dr_node, f.key)) {
                if rf { req_out.push(','); } rf = true;
                json::format_string(req_out, f.key); req_out.push(':'); generic_store::write_json(f, req_out, 0);
            }
            f .= f.next;
        }
    }
    req_out.push('}');
    var next_ex: u8[>..] = []; next_ex.push('{'); var ef = false;
    if ex_root {
        var f .= ex_root.first;
        while f {
            if f.key != "resources" {
                if ef { next_ex.push(','); } ef = true;
                json::format_string(next_ex, f.key); next_ex.push(':'); generic_store::write_json(f, next_ex, 0);
            }
            f .= f.next;
        }
    }
    if lf || rf {
        if ef { next_ex.push(','); }
        next_ex.append("\"resources\":{");
        var has_sub = false;
        if lf { next_ex.append("\"limits\":"); next_ex.append(lim_out[..]); has_sub = true; }
        if rf {
            if has_sub { next_ex.push(','); }
            next_ex.append("\"requests\":"); next_ex.append(req_out[..]);
        }
        next_ex.push('}');
    }
    next_ex.push('}');
    if !cluster_ctx::admitted_extra_fits(next_ex.len) {
        return kboot_ddd::err_validation("resources", "container defaults exceed storage capacity");
    }
    // Enforce ALL LimitRange objects (Container min/max/maxLimitRequestRatio across main+sidecars+initContainers, AND Pod min/max/ratio).
    var fn_ex: json::Node[>..] = []; var fb_ex: u8[>..] = [];
    let fin_ex, fin_err = json::parse(next_ex[..], fn_ex, fb_ex);
    if fin_err.len > 0 || !fin_ex { return kboot_ddd::err_infra("admission_read", "invalid merged resources"); }
    if fin_ex {
        var start: i64 = 0;
        for stop in ends {
            if !cluster_ctx::valid_limit_span(start, stop, documents.len) {
                return kboot_ddd::err_infra("admission_read", "invalid LimitRange document bounds");
            }
            var ns_n: json::Node[>..] = []; var bs: u8[>..] = [];
            let root, pe = json::parse(documents[start..stop], ns_n, bs);
            if pe.len > 0 || !root { return kboot_ddd::err_infra("admission_read", "cannot decode LimitRange"); }
            start = stop;
            let lims = json::member(json::member(root, "spec"), "limits");
            if !lims { continue; }
            var li .= lims.first;
            while li {
                let ltype = pod_wire::field(li, "type");
                let mn = json::member(li, "min");
                let mx = json::member(li, "max");
                let mlrr = json::member(li, "maxLimitRequestRatio");
                if ltype == "Container" {
                    let ce0 = check_container_lr_bounds(json::member(fin_ex, "resources"), mn, mx, mlrr);
                    if kboot_ddd::is_err(ce0) { return ce0; }
                    let sub_ks = ["sidecars", "initContainers"];
                    for sk in sub_ks {
                        let sl = json::member(fin_ex, sk);
                        if !sl { continue; }
                        var sc .= sl.first;
                        while sc {
                            let ce1 = check_container_lr_bounds(json::member(sc, "resources"), mn, mx, mlrr);
                            if kboot_ddd::is_err(ce1) { return ce1; }
                            sc .= sc.next;
                        }
                    }
                } else if ltype == "Pod" {
                    if mn {
                        var f .= mn.first;
                        while f {
                            let is_cpu = f.key == "cpu";
                            let mv = pod_wire::quantity(pod_wire::field(mn, f.key), is_cpu);
                            var h0 = false;
                            let prv = quota_pod_res_val(next_ex[..], "requests", f.key, is_cpu, !is_cpu, h0);
                            let plv = quota_pod_res_val(next_ex[..], "limits", f.key, is_cpu, !is_cpu, h0);
                            if mv > 0 && ((prv > 0 && prv < mv) || (plv > 0 && plv < mv) || (prv == 0 && plv == 0)) {
                                return kboot_ddd::err_forbidden("minimum resource usage per Pod violated");
                            }
                            f .= f.next;
                        }
                    }
                    if mx {
                        var f .= mx.first;
                        while f {
                            let is_cpu = f.key == "cpu";
                            let mv = pod_wire::quantity(pod_wire::field(mx, f.key), is_cpu);
                            var h0 = false;
                            let prv = quota_pod_res_val(next_ex[..], "requests", f.key, is_cpu, !is_cpu, h0);
                            let plv = quota_pod_res_val(next_ex[..], "limits", f.key, is_cpu, !is_cpu, h0);
                            if mv > 0 && (prv > mv || plv > mv) {
                                return kboot_ddd::err_forbidden("maximum resource usage per Pod violated");
                            }
                            f .= f.next;
                        }
                    }
                    if mlrr {
                        var f .= mlrr.first;
                        while f {
                            let is_cpu = f.key == "cpu";
                            let rat_v, rok = parse_int(pod_wire::field(mlrr, f.key));
                            var h0 = false;
                            let prv = quota_pod_res_val(next_ex[..], "requests", f.key, is_cpu, !is_cpu, h0);
                            let plv = quota_pod_res_val(next_ex[..], "limits", f.key, is_cpu, !is_cpu, h0);
                            if rok && rat_v >= 1 && prv > 0 && plv > prv * rat_v {
                                return kboot_ddd::err_forbidden("maxLimitRequestRatio per Pod violated");
                            }
                            f .= f.next;
                        }
                    }
                }
                li .= li.next;
            }
        }
    }
    extra = kboot_ddd::clip(next_ex[..], 65535);
    return kboot_ddd::ok_err();
}

// JSON integer quantities have the same admission semantics as decimal strings.
fn quota_limit_text(node: json::Node?, digits: u8[>..]&) -> const u8[:], bool {
    guard node else { return "", false; }
    match node.val {
        Int n => { digits.clear(); format(digits, n.v); return digits[..], true; },
        _ => { return json::as_string(node); },
    }
}

fn check_namespace_quota(db: const kboot_orm::Db&, ns: const u8[:], resource: const u8[:], pod_extra: const u8[:] = "") -> kboot_ddd::DomainError {
    // 1. Enforce generic ResourceQuota specs (`v1/resourcequotas`: pods with scopes + compute/storage/extended resources, services, replicationcontrollers)
    let gq, gqerr = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='v1/resourcequotas' AND namespace=?");
    if kboot_ddd::is_err(gqerr) { return gqerr; }
    else {
        if kboot_orm::sqlite_bind_text(gq, 1, ns) != 0 { kboot_orm::sqlite_finalize(gq); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
        var qdoc: u8[>..] = [];
        var hit_limit = false;
        while true {
            let gq_rc = kboot_orm::sqlite_step(gq);
            if gq_rc == kboot_orm::SQLITE_DONE { break; }
            if gq_rc != kboot_orm::SQLITE_ROW { kboot_orm::sqlite_finalize(gq); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
            qdoc.clear();
            let _ = kboot_orm::sqlite_col_text(gq, 0, qdoc);
            var qn: json::Node[>..] = []; var qb: u8[>..] = [];
            let qr, qpe = json::parse(qdoc[..], qn, qb);
            if qpe.len > 0 || !qr { kboot_orm::sqlite_finalize(gq); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
            let spec_n = json::member(qr, "spec");
            let hard = json::member(spec_n, "hard");
            if !hard || !enterprise_ctx::valid_quota_hard(hard) {
                kboot_orm::sqlite_finalize(gq);
                return kboot_ddd::err_infra("quota_read_failed", "invalid ResourceQuota hard limits");
            }
            let scopes = json::member(spec_n, "scopes");
            if resource == "pods" && !pod_matches_quota_scopes(pod_extra, scopes) { continue; }
            if resource == "pods" {
                let ps, pserr = kboot_orm::db_prepare(db, "SELECT template_extra FROM k3s_pods WHERE namespace=? AND deletion_timestamp_ms=0 AND phase!='Succeeded' AND phase!='Failed'");
                var gcnt: i64 = 0;
                var used_rcpu: i64 = 0; var used_lcpu: i64 = 0;
                var used_rmem: i64 = 0; var used_lmem: i64 = 0;
                var used_reph: i64 = 0; var used_leph: i64 = 0;
                var pex_all: u8[>..] = [];
                if kboot_ddd::is_err(pserr) { kboot_orm::sqlite_finalize(gq); return pserr; }
                else {
                    if kboot_orm::sqlite_bind_text(ps, 1, ns) != 0 { kboot_orm::sqlite_finalize(ps); kboot_orm::sqlite_finalize(gq); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
                    var pex: u8[>..] = [];
                    while true {
                        let ps_rc = kboot_orm::sqlite_step(ps);
                        if ps_rc == kboot_orm::SQLITE_DONE { break; }
                        if ps_rc != kboot_orm::SQLITE_ROW { kboot_orm::sqlite_finalize(ps); kboot_orm::sqlite_finalize(gq); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
                        pex.clear();
                        let _ = kboot_orm::sqlite_col_text(ps, 0, pex);
                        if !pod_matches_quota_scopes(pex[..], scopes) { continue; }
                        gcnt += 1;
                        if pex.len > 2 && find(pex[..], "\"resources\"") >= 0 {
                            if pex_all.len > 0 { pex_all.push('\n'); }
                            pex_all.append(pex[..]);
                            var h0 = false;
                            used_rcpu += quota_pod_res_val(pex[..], "requests", "cpu", true, false, h0);
                            used_lcpu += quota_pod_res_val(pex[..], "limits", "cpu", true, false, h0);
                            used_rmem += quota_pod_res_val(pex[..], "requests", "memory", false, true, h0);
                            used_lmem += quota_pod_res_val(pex[..], "limits", "memory", false, true, h0);
                            used_reph += quota_pod_res_val(pex[..], "requests", "ephemeral-storage", false, true, h0);
                            used_leph += quota_pod_res_val(pex[..], "limits", "ephemeral-storage", false, true, h0);
                        }
                    }
                    kboot_orm::sqlite_finalize(ps);
                }
                var hf .= hard.first;
                while hf {
                    var digits: u8[>..] = [];
                    let hs, hsok = quota_limit_text(hf, digits);
                    if hsok && hs.len > 0 {
                        if hf.key == "pods" || hf.key == "count/pods" {
                            let hlim, hok = parse_int(hs);
                            if !hok || !enterprise_ctx::quota_fits(gcnt, 1, hlim) { hit_limit = true; break; }
                        } else if hf.key == "cpu" || hf.key == "requests.cpu" {
                            var has_v = false;
                            let pv = quota_pod_res_val(pod_extra, "requests", "cpu", true, false, has_v);
                            if !has_v || !enterprise_ctx::quota_fits(used_rcpu, pv, quota_parse_cpu_m(hs)) { hit_limit = true; break; }
                        } else if hf.key == "limits.cpu" {
                            var has_v = false;
                            let pv = quota_pod_res_val(pod_extra, "limits", "cpu", true, false, has_v);
                            if !has_v || !enterprise_ctx::quota_fits(used_lcpu, pv, quota_parse_cpu_m(hs)) { hit_limit = true; break; }
                        } else if hf.key == "memory" || hf.key == "requests.memory" {
                            var has_v = false;
                            let pv = quota_pod_res_val(pod_extra, "requests", "memory", false, true, has_v);
                            if !has_v || !enterprise_ctx::quota_fits(used_rmem, pv, quota_parse_mem_b(hs)) { hit_limit = true; break; }
                        } else if hf.key == "limits.memory" {
                            var has_v = false;
                            let pv = quota_pod_res_val(pod_extra, "limits", "memory", false, true, has_v);
                            if !has_v || !enterprise_ctx::quota_fits(used_lmem, pv, quota_parse_mem_b(hs)) { hit_limit = true; break; }
                        } else if hf.key == "ephemeral-storage" || hf.key == "requests.ephemeral-storage" {
                            var has_v = false;
                            let pv = quota_pod_res_val(pod_extra, "requests", "ephemeral-storage", false, true, has_v);
                            if !has_v || !enterprise_ctx::quota_fits(used_reph, pv, quota_parse_mem_b(hs)) { hit_limit = true; break; }
                        } else if hf.key == "limits.ephemeral-storage" {
                            var has_v = false;
                            let pv = quota_pod_res_val(pod_extra, "limits", "ephemeral-storage", false, true, has_v);
                            if !has_v || !enterprise_ctx::quota_fits(used_leph, pv, quota_parse_mem_b(hs)) { hit_limit = true; break; }
                        } else if starts_with(hf.key, "requests.") && find(hf.key, "/") > 0 {
                            let ext_k = hf.key[9..];
                            let hlim, hok = parse_int(hs);
                            if hok && hlim >= 0 {
                                var has_v = false;
                                let pv = quota_pod_res_val(pod_extra, "requests", ext_k, false, false, has_v);
                                var used_ext: i64 = 0;
                                var ep0: i64 = 0;
                                while ep0 < pex_all.len {
                                    var ee0 = ep0;
                                    while ee0 < pex_all.len && pex_all[ee0] != '\n' { ee0 += 1; }
                                    var h1 = false;
                                    used_ext += quota_pod_res_val(pex_all[ep0..ee0], "requests", ext_k, false, false, h1);
                                    ep0 = ee0 + 1;
                                }
                                if !enterprise_ctx::quota_fits(used_ext, pv, hlim) { hit_limit = true; break; }
                            }
                        }
                    }
                    hf .= hf.next;
                }
                if hit_limit { break; }
                continue;
            }
            let hv_node = json::member(hard, resource);
            if !hv_node { continue; }
            var digits: u8[>..] = [];
            let hs, hsok = quota_limit_text(hv_node, digits);
            let hlim, hok = parse_int(if hsok { hs } else { "" });
            if !hok || hlim < 0 { hit_limit = true; break; }
            let gsql: const u8[:] = if resource == "services" { "SELECT COUNT(*) FROM k3s_services WHERE namespace=?" }
                else if resource == "services.nodeports" { "SELECT COUNT(*) FROM k3s_services WHERE namespace=? AND (service_type='NodePort' OR service_type='LoadBalancer')" }
                else if resource == "services.loadbalancers" { "SELECT COUNT(*) FROM k3s_services WHERE namespace=? AND service_type='LoadBalancer'" }
                else if resource == "replicationcontrollers" { "SELECT COUNT(*) FROM k3s_generic_docs WHERE gvk_key='v1/replicationcontrollers' AND namespace=?" }
                else if resource == "configmaps" { "SELECT COUNT(*) FROM k3s_configmaps WHERE namespace=?" }
                else if resource == "secrets" { "SELECT COUNT(*) FROM k3s_secrets WHERE namespace=?" }
                else if resource == "persistentvolumeclaims" { "SELECT COUNT(*) FROM k3s_pvcs WHERE namespace=?" }
                else { "" };
            if gsql.len > 0 {
                let gs, gserr = kboot_orm::db_prepare(db, gsql);
                if kboot_ddd::is_err(gserr) { kboot_orm::sqlite_finalize(gq); return gserr; }
                else {
                    if kboot_orm::sqlite_bind_text(gs, 1, ns) != 0 { kboot_orm::sqlite_finalize(gs); kboot_orm::sqlite_finalize(gq); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
                    if kboot_orm::sqlite_step(gs) != kboot_orm::SQLITE_ROW { kboot_orm::sqlite_finalize(gs); kboot_orm::sqlite_finalize(gq); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
                    let gcnt = kboot_orm::sqlite_col_int(gs, 0);
                    if gcnt < 0 || kboot_orm::sqlite_step(gs) != kboot_orm::SQLITE_DONE { kboot_orm::sqlite_finalize(gs); kboot_orm::sqlite_finalize(gq); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
                    kboot_orm::sqlite_finalize(gs);
                    if !enterprise_ctx::quota_fits(gcnt, 1, hlim) { hit_limit = true; break; }
                }
            }
        }
        kboot_orm::sqlite_finalize(gq);
        if hit_limit { return kboot_ddd::err_forbidden("exceeded quota"); }
    }

    // 2. Enforce legacy table-backed ResourceQuotas (only unscoped)
    let stmt, err = kboot_orm::db_prepare(db, "SELECT hard_pods, hard_secrets, hard_configmaps, hard_pvcs FROM k3s_resource_quotas WHERE namespace = ?");
    if kboot_ddd::is_err(err) { return err; }
    if kboot_orm::sqlite_bind_text(stmt, 1, ns) != 0 { kboot_orm::sqlite_finalize(stmt); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
    var quotas: enterprise_ctx::ResourceQuotaAggregate[>..] = [];
    while true {
        let stmt_rc = kboot_orm::sqlite_step(stmt);
        if stmt_rc == kboot_orm::SQLITE_DONE { break; }
        if stmt_rc != kboot_orm::SQLITE_ROW { kboot_orm::sqlite_finalize(stmt); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
        var q = enterprise_ctx::ResourceQuotaAggregate { .. };
        q.hard_pods = kboot_orm::sqlite_col_int(stmt, 0);
        q.hard_secrets = kboot_orm::sqlite_col_int(stmt, 1);
        q.hard_configmaps = kboot_orm::sqlite_col_int(stmt, 2);
        q.hard_pvcs = kboot_orm::sqlite_col_int(stmt, 3);
        quotas.push(q);
    }
    kboot_orm::sqlite_finalize(stmt);
    if quotas.len == 0 { return kboot_ddd::ok_err(); }

    let csql: const u8[:] = if resource == "pods" { "SELECT COUNT(*) FROM k3s_pods WHERE namespace = ? AND deletion_timestamp_ms = 0 AND phase != 'Succeeded' AND phase != 'Failed'" }
        else if resource == "secrets" { "SELECT COUNT(*) FROM k3s_secrets WHERE namespace = ?" }
        else if resource == "configmaps" { "SELECT COUNT(*) FROM k3s_configmaps WHERE namespace = ?" }
        else if resource == "persistentvolumeclaims" { "SELECT COUNT(*) FROM k3s_pvcs WHERE namespace = ?" }
        else { "" };
    if csql.len == 0 { return kboot_ddd::ok_err(); }
    let cs, cerr = kboot_orm::db_prepare(db, csql);
    if kboot_ddd::is_err(cerr) { return cerr; }
    if kboot_orm::sqlite_bind_text(cs, 1, ns) != 0 { kboot_orm::sqlite_finalize(cs); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
    if kboot_orm::sqlite_step(cs) != kboot_orm::SQLITE_ROW { kboot_orm::sqlite_finalize(cs); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
    let cnt = kboot_orm::sqlite_col_int(cs, 0);
    if cnt < 0 || kboot_orm::sqlite_step(cs) != kboot_orm::SQLITE_DONE { kboot_orm::sqlite_finalize(cs); return kboot_ddd::err_infra("quota_read_failed", "cannot read ResourceQuota state"); }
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

fn upsert_ds_extra_in_tx(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                         body_json: const u8[:], rv: i64, now_ms: i64) -> bool {
    if body_json.len <= 2 { return true; }
    let st, err = kboot_orm::db_prepare(db,
        "INSERT INTO k3s_generic_docs (id, gvk_key, namespace, name, body_json, rv, version, created_at_ms, updated_at_ms) VALUES (?, '_internal/ds-extra', ?, ?, ?, ?, 1, ?, ?) ON CONFLICT(gvk_key, namespace, name) DO UPDATE SET body_json=excluded.body_json, rv=excluded.rv, version=version+1, updated_at_ms=excluded.updated_at_ms");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    return kboot_orm::sqlite_bind_text(st, 1, uid[..]) == 0 &&
           kboot_orm::sqlite_bind_text(st, 2, ns) == 0 &&
           kboot_orm::sqlite_bind_text(st, 3, name) == 0 &&
           kboot_orm::sqlite_bind_text(st, 4, body_json) == 0 &&
           kboot_orm::sqlite_bind_int(st, 5, rv) == 0 &&
           kboot_orm::sqlite_bind_int(st, 6, now_ms) == 0 &&
           kboot_orm::sqlite_bind_int(st, 7, now_ms) == 0 &&
           kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_DONE;
}

fn cmd_create_daemonset(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        ns_name: const u8[:], name: const u8[:], image: const u8[:],
                        command: const u8[:], args: const u8[:], env_json: const u8[:],
                        selector_key: const u8[:], selector_val: const u8[:], container_port: i64,
                        security: const workload_ctx::PodSecurityPosture&,
                        corr: const kboot_ddd::CorrelationContext&,
                        out: enterprise_ctx::DaemonSetAggregate&,
                        labels_json: const u8[:] = "{}", annotations_json: const u8[:] = "{}",
                        ds_extra_doc: const u8[:] = "") -> kboot_ddd::DomainError {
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
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_daemonsets (id, namespace, name, image, command, args, env_json, selector_key, selector_val, container_port, desired_scheduled, ready_count, rv, version, created_at_ms, updated_at_ms, labels_json, annotations_json, run_uid, run_gid, non_root, deny_escalation, read_only_root) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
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
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_conflict("daemonset_exists", "daemonset already exists"); }
    if !upsert_ds_extra_in_tx(db, ds.ns[..], ds.name[..], ds_extra_doc, rv, ds.meta.updated_at_ms) {
        return kboot_ddd::err_infra("ds_extra", "failed saving daemonset extra");
    }
    committing = true;
    let ec = apiserver_service::commit_uow(db, events, hub, "daemonsets", own_tx);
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
    let own_tx, begin = schema::tx_begin(db);
    if kboot_ddd::is_err(begin) { return begin; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    var list: enterprise_ctx::DaemonSetAggregate[>..] = [];
    let read_err = qry_list_daemonsets(db, ns, list, name);
    if kboot_ddd::is_err(read_err) { return read_err; }
    var found_id: u8[..63] = "";
    for i in list.len { if list[i].name[..] == name { found_id = list[i].meta.id; break; } }
    if found_id.len == 0 { return kboot_ddd::err_not_found("daemonset", name); }
    var owned: workload_ctx::PodAggregate[>..] = [];
    let inventory = apiserver_service::qry_list_pods_by_owner(db, found_id[..], owned);
    if kboot_ddd::is_err(inventory) { return inventory; }
    var events = kboot_ddd::EventCollector { .. };
    for i in owned.len {
        if owned[i].deletion_timestamp_ms != 0 { continue; }
        let rv, re = schema::next_rv(db);
        if kboot_ddd::is_err(re) { return re; }
        let err = apiserver_service::mark_pod_terminating(db,owned[i],now_ms,rv,events,corr);
        if kboot_ddd::is_err(err) { return err; }
    }
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_daemonsets WHERE id = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let saved = kboot_orm::sqlite_bind_text(stmt,1,found_id[..]) == 0 &&
                kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(stmt);
    if !saved { return kboot_ddd::err_infra("daemonset_delete_failed", "failed deleting daemonset"); }
    if kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_concurrency("daemonset changed"); }
    committing = true;
    return apiserver_service::commit_uow(db,events,hub,"daemonsets",own_tx);
}

fn cmd_update_daemonset(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        ns: const u8[:], name: const u8[:],
                        image: const u8[:], command: const u8[:], args: const u8[:], env_json: const u8[:],
                        labels_json: const u8[:], annotations_json: const u8[:],
                        out: enterprise_ctx::DaemonSetAggregate&,
                        ds_extra_doc: const u8[:] = "") -> kboot_ddd::DomainError {
    var list: enterprise_ctx::DaemonSetAggregate[>..] = [];
    let read_err = qry_list_daemonsets(db, ns, list, name);
    if kboot_ddd::is_err(read_err) { return read_err; }
    if list.len == 0 { return kboot_ddd::err_not_found("daemonset", name); }
    let cur = list[0];
    let img: const u8[:] = if image.len > 0 { image } else { cur.image[..] };
    if !workload_ctx::image_ref_valid(img) { return kboot_ddd::err_validation("image", "invalid image"); }
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committed = false;
    defer { if !committed { schema::tx_rollback(db, own_tx); } }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now_m = kboot_ddd::now_ms();
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_daemonsets SET image=?, command=?, args=?, env_json=?, labels_json=?, annotations_json=?, rv=?, version=version+1, updated_at_ms=? WHERE id=?");
    if kboot_ddd::is_err(perr) { return perr; }
    let ok_u = kboot_orm::sqlite_bind_text(stmt, 1, img) == 0 &&
               kboot_orm::sqlite_bind_text(stmt, 2, command) == 0 &&
               kboot_orm::sqlite_bind_text(stmt, 3, args) == 0 &&
               kboot_orm::sqlite_bind_text(stmt, 4, env_json) == 0 &&
               kboot_orm::sqlite_bind_text(stmt, 5, labels_json) == 0 &&
               kboot_orm::sqlite_bind_text(stmt, 6, annotations_json) == 0 &&
               kboot_orm::sqlite_bind_int(stmt, 7, rv) == 0 &&
               kboot_orm::sqlite_bind_int(stmt, 8, now_m) == 0 &&
               kboot_orm::sqlite_bind_text(stmt, 9, cur.meta.id[..]) == 0 &&
               kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(stmt);
    if !ok_u { return kboot_ddd::err_infra("daemonset_update_failed", "failed updating daemonset"); }
    if !upsert_ds_extra_in_tx(db, ns, name, ds_extra_doc, rv, now_m) {
        return kboot_ddd::err_infra("ds_extra", "failed saving daemonset extra");
    }
    let ec = schema::tx_commit(db, own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    committed = true;
    let _ = kboot_realtime::hub_publish(hub, "daemonsets", "MODIFIED", "{}");
    list.clear();
    let _ = qry_list_daemonsets(db, ns, list, name);
    if list.len > 0 { out = list[0]; }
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
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_jobs (id, namespace, name, image, command, args, env_json, completions, parallelism, backoff_limit, active, succeeded, failed, status, rv, version, created_at_ms, updated_at_ms, run_uid, run_gid, non_root, deny_escalation, read_only_root) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 'Active', ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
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
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_conflict("job_exists", "job already exists"); }
    committing = true;
    let ec = apiserver_service::commit_uow(db, events, hub, "jobs", own_tx);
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

// Only the Job controller owns this finalizer. Preserve arbitrary nested
// Pod fields verbatim and keep the order of every unrelated finalizer.
// An empty result means the Pod has no tracker to release.
fn without_job_tracker(extra: const u8[:], cleaned: u8[>..]&) -> bool {
    cleaned.clear();
    if extra.len == 0 || find(extra, "\"_userFinalizers\"") < 0 { return true; }
    var reader = json::reader(extra);
    var seen = false;
    var removed = false;
    cleaned.push('{');
    json::each_member(reader) { key =>
        let start = reader.pos;
        json::skip_value(reader);
        if key == "_userFinalizers" {
            if seen { return false; }
            seen = true;
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let list, err = json::parse(extra[start..reader.pos],nodes,buf);
            if err.len > 0 || !list { return false; }
            match list.val { Arr => {}, _ => { return false; }, }
            var kept: u8[>..] = [];
            var item .= list.first;
            while item {
                let name, ok = json::as_string(item);
                if !ok { return false; }
                if name == "batch.kubernetes.io/job-tracking" {
                    removed = true;
                } else {
                    if kept.len > 0 { kept.push(','); }
                    json::format_string(kept,name);
                }
                item .= item.next;
            }
            if kept.len > 0 {
                if cleaned.len > 1 { cleaned.push(','); }
                cleaned.append("\"_userFinalizers\":["); cleaned.append(kept[..]); cleaned.push(']');
            }
        } else {
            if cleaned.len > 1 { cleaned.push(','); }
            json::format_string(cleaned,key); cleaned.push(':');
            cleaned.append(extra[start..reader.pos]);
        }
    }
    if !json::finish(reader) { return false; }
    cleaned.push('}');
    if !removed { cleaned.clear(); }
    return cleaned.len <= 65535;
}

fn release_job_tracker(db: const kboot_orm::Db&, p: const workload_ctx::PodAggregate&) -> kboot_ddd::DomainError {
    var cleaned: u8[>..] = [];
    if !without_job_tracker(p.extra[..],cleaned) {
        return kboot_ddd::err_infra("job_tracker","invalid Pod finalizers");
    }
    if cleaned.len == 0 { return kboot_ddd::ok_err(); }
    let stmt, err = kboot_orm::db_prepare(db,"UPDATE k3s_pods SET template_extra=?, version=version+1 WHERE id=? AND version=? AND owner_uid=?");
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,cleaned[..]) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,2,p.meta.id[..]) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,3,p.meta.version) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,4,p.owner_uid[..]) != 0 ||
       kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_infra("job_tracker","cannot release Job tracker");
    }
    if kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_concurrency("Job Pod changed"); }
    return kboot_ddd::ok_err();
}

fn cmd_delete_job(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                  ns: const u8[:], name: const u8[:], now_ms: i64,
                  corr: const kboot_ddd::CorrelationContext&,
                  expected_uid: const u8[:] = "") -> kboot_ddd::DomainError {
    // Select the owner and mark all of its children under the same writer.
    // Do not publish individual Pod events before the parent delete commits.
    let own_tx, begin = schema::tx_begin(db);
    if kboot_ddd::is_err(begin) { return begin; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    var found_id: u8[>..] = [];
    let query, qe = kboot_orm::db_prepare(db, "SELECT id FROM k3s_jobs WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(qe) { return qe; }
    let bound = kboot_orm::sqlite_bind_text(query,1,ns) == 0 &&
                kboot_orm::sqlite_bind_text(query,2,name) == 0;
    let rc = if bound { kboot_orm::sqlite_step(query) } else { -1 };
    if rc == kboot_orm::SQLITE_ROW { col_s(query,0,found_id); }
    kboot_orm::sqlite_finalize(query);
    if rc == kboot_orm::SQLITE_DONE { return kboot_ddd::err_not_found("job",name); }
    if found_id.len == 0 { return kboot_ddd::err_infra("job_lookup","failed reading job identity"); }
    if expected_uid.len > 0 && expected_uid != found_id[..] {
        return kboot_ddd::err_concurrency("job owner changed");
    }
    var owned: workload_ctx::PodAggregate[>..] = [];
    let inventory = apiserver_service::qry_list_pods_by_owner(db,found_id[..],owned);
    if kboot_ddd::is_err(inventory) { return inventory; }
    var events = kboot_ddd::EventCollector { .. };
    for i in owned.len {
        if owned[i].deletion_timestamp_ms > 0 {
            let released = release_job_tracker(db,owned[i]);
            if kboot_ddd::is_err(released) { return released; }
            continue;
        }
        var cleaned: u8[>..] = [];
        if !without_job_tracker(owned[i].extra[..],cleaned) {
            return kboot_ddd::err_infra("job_tracker","invalid Pod finalizers");
        }
        if cleaned.len > 0 { owned[i].extra = kboot_ddd::clip(cleaned[..],65535); }
        let rv, re = schema::next_rv(db);
        if kboot_ddd::is_err(re) { return re; }
        let mark = apiserver_service::mark_pod_terminating(db,owned[i],now_ms,rv,events,corr);
        if kboot_ddd::is_err(mark) { return mark; }
    }
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_jobs WHERE id = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let saved = kboot_orm::sqlite_bind_text(stmt,1,found_id[..]) == 0 &&
                kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(stmt);
    if !saved { return kboot_ddd::err_infra("job_delete_failed","failed deleting job"); }
    if kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_concurrency("job changed"); }
    let _, revision_error = schema::next_rv(db);
    if kboot_ddd::is_err(revision_error) { return revision_error; }
    committing = true;
    return apiserver_service::commit_uow(db,events,hub,"jobs",own_tx);
}

fn cmd_create_cronjob(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                      schedule: const u8[:], image: const u8[:], command: const u8[:],
                      args: const u8[:], concurrency: const u8[:],
                      security: const workload_ctx::PodSecurityPosture&,
                      out: enterprise_ctx::CronJobAggregate&,
                      suspend: bool = false) -> kboot_ddd::DomainError {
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
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_cronjobs (id, namespace, name, schedule, image, command, args, concurrency_policy, suspend, last_schedule_minute, rv, version, created_at_ms, updated_at_ms, run_uid, run_gid, non_root, deny_escalation, read_only_root) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, sch);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, image);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, command);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, args);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, cp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, if suspend { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 12, meta.updated_at_ms);
    schema::bind_security(stmt,13,security);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_conflict("cronjob_exists", "cronjob already exists"); }
    out = enterprise_ctx::CronJobAggregate {
        security: security,
        meta: meta, ns: kboot_ddd::clip(ns, 63), name: lbl.raw, schedule: kboot_ddd::clip(sch, 63),
        image: kboot_ddd::clip(image, 255), command: kboot_ddd::clip(command, 255),
        args: kboot_ddd::clip(args, 511), concurrency_policy: kboot_ddd::clip(cp, 31),
        suspend: suspend,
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
    let _, _ = schema::next_rv(db);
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
    let lbl, err = cluster_ctx::dns_subdomain_parse(name);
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
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 253),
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
    let _, _ = schema::next_rv(db);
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
    let _, _ = schema::next_rv(db);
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
    let _, _ = schema::next_rv(db);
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
    var spec: u8[>..] = []; var selector: u8[>..] = [];
    var valid = false;
    if db.driver[..] == "postgres" {
        var doc_eff: u8[>..] = [];
        if merge {
            var base_doc: u8[>..] = [];
            format(base_doc, "{\"spec\":", if out.spec_json.len > 0 { out.spec_json[..] } else { "{}" }, "}");
            var bn: json::Node[>..] = []; var bb: u8[>..] = [];
            let br, be = json::parse(base_doc[..], bn, bb);
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let pr, pe = json::parse(body, pn, pb);
            if be.len == 0 && br && pe.len == 0 && pr {
                generic_store::merge_json_nodes(br, pr, doc_eff, 0);
            }
        } else {
            doc_eff.append(body);
        }
        var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
        let dr, de = json::parse(doc_eff[..], dn, dbuf);
        let spn = if de.len == 0 && dr { json::member(dr, "spec") } else { null };
        let psn = if spn { json::member(spn, "podSelector") } else { null };
        if spn && psn {
            var ps_is_obj = false;
            match psn.val { Obj => { ps_is_obj = true; }, _ => {}, }
            if ps_is_obj {
                generic_store::write_json(spn, spec, 0);
                generic_store::write_json(psn, selector, 0);
                valid = true;
            }
        }
    } else {
        let read_sql = "WITH doc(d) AS (SELECT CASE WHEN ?1 THEN json_patch(json_object('spec',json(?2)),?3) ELSE json(?3) END) SELECT json_extract(d,'$.spec'), json_extract(d,'$.spec.podSelector') FROM doc WHERE json_type(d,'$.spec.podSelector')='object' AND coalesce(json_type(d,'$.spec.policyTypes'),'array')='array' AND coalesce(json_type(d,'$.spec.ingress'),'array')='array' AND coalesce(json_type(d,'$.spec.egress'),'array')='array'";
        let read, re = kboot_orm::db_prepare(db, read_sql);
        if kboot_ddd::is_err(re) { return re; }
        valid = kboot_orm::sqlite_bind_int(read,1,if merge { 1 } else { 0 }) == 0 &&
                kboot_orm::sqlite_bind_text(read,2,out.spec_json[..]) == 0 &&
                kboot_orm::sqlite_bind_text(read,3,body) == 0 &&
                kboot_orm::sqlite_step(read) == kboot_orm::SQLITE_ROW;
        if valid { col_s(read,0,spec); col_s(read,1,selector); }
        kboot_orm::sqlite_finalize(read);
    }
    var policy_nodes: json::Node[>..] = []; var policy_buf: u8[>..] = [];
    let policy, policy_err = json::parse(spec[..],policy_nodes,policy_buf);
    if !valid || spec.len > 2047 || selector.len > 511 || policy_err.len > 0 || !enterprise_ctx::valid_policy_spec(policy) {
        return kboot_ddd::err_validation("spec","invalid or oversized NetworkPolicy spec");
    }
    let own_tx, begin = schema::tx_begin(db);
    if kboot_ddd::is_err(begin) { return begin; }
    var committed = false;
    defer { if !committed { schema::tx_rollback(db, own_tx); } }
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
    let ce = schema::tx_commit(db, own_tx);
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
    let is_pg = db.driver[..] == "postgres";
    let sql: const u8[:] = if ns.len > 0 {
        if is_pg {
            "SELECT id, namespace, name, (spec_json::jsonb -> 'podSelector')::text, spec_json, version, created_at_ms FROM k3s_network_policies WHERE namespace = ? ORDER BY name ASC"
        } else {
            "SELECT id, namespace, name, json_extract(spec_json,'$.podSelector'), spec_json, version, created_at_ms FROM k3s_network_policies WHERE namespace = ? ORDER BY name ASC"
        }
    } else {
        if is_pg {
            "SELECT id, namespace, name, (spec_json::jsonb -> 'podSelector')::text, spec_json, version, created_at_ms FROM k3s_network_policies ORDER BY namespace ASC, name ASC"
        } else {
            "SELECT id, namespace, name, json_extract(spec_json,'$.podSelector'), spec_json, version, created_at_ms FROM k3s_network_policies ORDER BY namespace ASC, name ASC"
        }
    };
    let st, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(st);
    if ns.len > 0 && kboot_orm::sqlite_bind_text(st,1,ns) != 0 {
        return kboot_ddd::err_infra("policy_read_failed","cannot bind policy namespace");
    }
    var id: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = [];
    var ps: u8[>..] = []; var sj: u8[>..] = [];
    loop {
        let rc = kboot_orm::sqlite_step(st);
        if rc == kboot_orm::SQLITE_DONE { break; }
        if rc != kboot_orm::SQLITE_ROW {
            out.clear();
            return kboot_ddd::err_infra("policy_read_failed","incomplete NetworkPolicy scan");
        }
        col_s(st, 0, id); col_s(st, 1, nsb); col_s(st, 2, nm);
        col_s(st, 3, ps); col_s(st, 4, sj);
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let spec, parse_err = json::parse(sj[..],nodes,buf);
        if parse_err.len > 0 || sj.len > 2047 || ps.len > 511 || !enterprise_ctx::valid_policy_spec(spec) {
            out.clear();
            return kboot_ddd::err_infra("policy_read_failed","invalid stored NetworkPolicy");
        }
        out.push(NetworkPolicyRecord {
            id: kboot_ddd::clip(id[..], 63), ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 63),
            pod_selector_json: kboot_ddd::clip(ps[..], 511),
            spec_json: kboot_ddd::clip(sj[..], 2047), version: kboot_orm::sqlite_col_int(st, 5), created_at_ms: kboot_orm::sqlite_col_int(st, 6),
        });
    }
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
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

struct StorageClassRecord {
    id: u8[..63] = "",
    name: u8[..253] = "",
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
            id: kboot_ddd::clip(id[..], 63), name: kboot_ddd::clip(nm[..], 253),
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
    out.exists = true;
    var primary: u8[>..] = []; var previous: u8[>..] = [];
    if !secret_cipher::open_key(pkid[..],pk[..],primary) ||
       !secret_cipher::open_key(okid[..],ok[..],previous) ||
       (secret_cipher::external_keys() && (primary.len != 64 || kboot_orm::sqlite_col_int(st,0) != 1)) {
        kboot_orm::sqlite_finalize(st);
        return false;
    }
    out = EncStateRecord {
        exists: true,
        enabled: kboot_orm::sqlite_col_int(st, 0) != 0,
        stage: kboot_ddd::clip(stg[..], 31),
        provider: kboot_ddd::clip(prv[..], 31),
        primary_key_id: kboot_ddd::clip(pkid[..], 31),
        primary_key: kboot_ddd::clip(primary[..], 127),
        prev_key_id: kboot_ddd::clip(okid[..], 31),
        prev_key: kboot_ddd::clip(previous[..], 127),
    };
    kboot_orm::sqlite_finalize(st);
    return true;
}

fn cmd_save_enc_state(db: const kboot_orm::Db&, rec: const EncStateRecord&, initialize: bool = false) -> kboot_ddd::DomainError {
    var primary: u8[>..] = []; var previous: u8[>..] = [];
    if (secret_cipher::external_keys() && (!rec.enabled || rec.primary_key.len != 64)) ||
       !secret_cipher::store_key(rec.primary_key_id[..],rec.primary_key[..],primary) ||
       !secret_cipher::store_key(rec.prev_key_id[..],rec.prev_key[..],previous) {
        return kboot_ddd::err_infra("enc_state_wrap","cannot wrap Secret data keys");
    }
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
    let _ = kboot_orm::sqlite_bind_text(st, 5, primary[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 6, rec.prev_key_id[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 7, previous[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 8, kboot_ddd::now_ms());
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_infra("enc_state_save", "failed saving secrets encryption state"); }
    if !initialize { let _, _ = schema::next_rv(db); }
    return kboot_ddd::ok_err();
}

fn cmd_upsert_enc_node_hash(db: const kboot_orm::Db&, node_name: const u8[:], hash: const u8[:]) -> bool {
    if node_name.len == 0 || hash.len == 0 { return false; }
    let st, err = kboot_orm::db_prepare(db, "INSERT INTO k3s_enc_nodes (node_name, hash, updated_at_ms) VALUES (?, ?, ?) ON CONFLICT(node_name) DO UPDATE SET hash=excluded.hash, updated_at_ms=excluded.updated_at_ms");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, node_name);
    let _ = kboot_orm::sqlite_bind_text(st, 2, hash);
    let _ = kboot_orm::sqlite_bind_int(st, 3, kboot_ddd::now_ms());
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE { return false; }
    let _, _ = schema::next_rv(db);
    return true;
}

fn qry_enc_hashes_match(db: const kboot_orm::Db&, expected_hash: const u8[:]) -> bool {
    if expected_hash.len == 0 { return false; }
    var member_cnt: i64 = 0;
    let mst, merr = kboot_orm::db_prepare(db, "SELECT COUNT(*) FROM k3s_cluster_members");
    if !kboot_ddd::is_err(merr) {
        if kboot_orm::sqlite_step(mst) == kboot_orm::SQLITE_ROW {
            member_cnt = kboot_orm::sqlite_col_int(mst, 0);
        }
        kboot_orm::sqlite_finalize(mst);
    }
    let st, err = kboot_orm::db_prepare(db, "SELECT hash FROM k3s_enc_nodes");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    var cnt: i64 = 0;
    var h: u8[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        cnt += 1;
        h.clear();
        col_s(st, 0, h);
        if h[..] != expected_hash { return false; }
    }
    if member_cnt > 1 && cnt < member_cnt { return false; }
    return cnt > 0;
}

fn qry_enc_node_hash_matches(db: const kboot_orm::Db&, node_name: const u8[:], expected_hash: const u8[:]) -> bool {
    if node_name.len == 0 || expected_hash.len == 0 { return false; }
    let st, err = kboot_orm::db_prepare(db, "SELECT hash FROM k3s_enc_nodes WHERE node_name=?");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, node_name);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return false; }
    var h: u8[>..] = [];
    col_s(st, 0, h);
    return h[..] == expected_hash;
}

// ---------------------------------------------------------------------------
// 8. Ingress (`networking.k8s.io/v1`), CRD (`apiextensions.k8s.io/v1`) & Custom Objects
// ---------------------------------------------------------------------------

fn cmd_create_ingress(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                      host: const u8[:], path_prefix: const u8[:],
                      service_name: const u8[:], service_port: i64,
                      out: enterprise_ctx::IngressAggregate&,
                      labels_json: const u8[:] = "{}", annotations_json: const u8[:] = "{}") -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_subdomain_parse(name);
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

fn cmd_update_ingress(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                      host: const u8[:], path_prefix: const u8[:],
                      service_name: const u8[:], service_port: i64,
                      out: enterprise_ctx::IngressAggregate&) -> kboot_ddd::DomainError {
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let pp: const u8[:] = if path_prefix.len > 0 { path_prefix } else { "/" };
    let sp = if service_port > 0 { service_port } else { 80 };
    let now = kboot_ddd::now_ms();
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_ingresses SET host=?, path_prefix=?, service_name=?, service_port=?, rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, host);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, pp);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, service_name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, sp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, now);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, name);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("ingress_update_failed", "failed updating ingress"); }
    var list: enterprise_ctx::IngressAggregate[>..] = [];
    let qerr = qry_list_ingresses(db, ns, list, name);
    if !kboot_ddd::is_err(qerr) && list.len > 0 { out = list[0]; }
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
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 253),
            host: kboot_ddd::clip(h[..], 127), path_prefix: kboot_ddd::clip(pp[..], 127),
            service_name: kboot_ddd::clip(sn[..], 63), service_port: kboot_orm::sqlite_col_int(stmt, 6),
            ingress_class: kboot_ddd::clip(ic[..], 63),
        });
    }
    return kboot_ddd::ok_err();
}

fn cmd_create_crd(db: const kboot_orm::Db&, group_name: const u8[:], api_version: const u8[:],
                  plural: const u8[:], kind: const u8[:], scope: const u8[:],
                  out: enterprise_ctx::CrdAggregate&, required_csv: const u8[:] = "") -> kboot_ddd::DomainError {
    if group_name.len == 0 || plural.len == 0 || kind.len == 0 {
        return kboot_ddd::err_validation("crd", "group, plural, and kind are required");
    }
    let ver: const u8[:] = if api_version.len > 0 { api_version } else { "v1" };
    let sc: const u8[:] = if scope.len > 0 { scope } else { "Namespaced" };
    let full_name = str(plural, ".", group_name);
    let meta = kboot_ddd::aggregate_create("crd");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_crds (id, name, group_name, api_version, plural, kind, scope, required_csv, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?) ON CONFLICT(name) DO UPDATE SET group_name=excluded.group_name, api_version=excluded.api_version, plural=excluded.plural, kind=excluded.kind, scope=excluded.scope, required_csv=excluded.required_csv, rv=excluded.rv, version=k3s_crds.version+1, updated_at_ms=excluded.updated_at_ms");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, full_name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, group_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, ver);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, plural);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, kind);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, sc);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, required_csv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("crd_write_failed", "failed saving CRD"); }
    var out_meta = meta;
    out_meta.version = rv;
    out = enterprise_ctx::CrdAggregate {
        meta: out_meta, name: kboot_ddd::clip(full_name[..], 127), group_name: kboot_ddd::clip(group_name, 63),
        api_version: kboot_ddd::clip(ver, 31), plural: kboot_ddd::clip(plural, 63),
        kind: kboot_ddd::clip(kind, 63), scope: kboot_ddd::clip(sc, 31),
        required_csv: kboot_ddd::clip(required_csv, 255),
    };
    return kboot_ddd::ok_err();
}

fn cmd_delete_crd(db: const kboot_orm::Db&, name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_crds WHERE name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_not_found("customresourcedefinition", name);
    }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

fn qry_list_crds(db: const kboot_orm::Db&, out: enterprise_ctx::CrdAggregate[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, name, group_name, api_version, plural, kind, scope, required_csv, rv, created_at_ms, updated_at_ms FROM k3s_crds ORDER BY name ASC");
    if kboot_ddd::is_err(err) { return err; }
    var id: u8[>..] = []; var nm: u8[>..] = []; var grp: u8[>..] = []; var ver: u8[>..] = [];
    var pl: u8[>..] = []; var knd: u8[>..] = []; var sc: u8[>..] = []; var reqc: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, nm); col_s(stmt, 2, grp); col_s(stmt, 3, ver);
        col_s(stmt, 4, pl); col_s(stmt, 5, knd); col_s(stmt, 6, sc); col_s(stmt, 7, reqc);
        out.push(enterprise_ctx::CrdAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 8), kboot_orm::sqlite_col_int(stmt, 9), kboot_orm::sqlite_col_int(stmt, 10), 0),
            name: kboot_ddd::clip(nm[..], 127), group_name: kboot_ddd::clip(grp[..], 63),
            api_version: kboot_ddd::clip(ver[..], 31), plural: kboot_ddd::clip(pl[..], 63),
            kind: kboot_ddd::clip(knd[..], 63), scope: kboot_ddd::clip(sc[..], 31),
            required_csv: kboot_ddd::clip(reqc[..], 255),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn crd_storage_version(db: const kboot_orm::Db&, crd_name: const u8[:], fallback_ver: const u8[:], out_ver: u8[>..]&) {
    out_ver.clear();
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='apiextensions.k8s.io/v1/customresourcedefinitions' AND name=?");
    if !kboot_ddd::is_err(err) {
        defer kboot_orm::sqlite_finalize(st);
        let _ = kboot_orm::sqlite_bind_text(st, 1, crd_name);
        if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
            var doc: u8[>..] = [];
            col_s(st, 0, doc);
            var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
            let dr, de = json::parse(doc[..], dn, dbuf);
            let vers = if de.len == 0 && dr { json::member(json::member(dr, "spec"), "versions") } else { null };
            if vers {
                var vi .= vers.first;
                while vi {
                    let st_v, ok_st = json::as_bool(json::member(vi, "storage"));
                    let vn, ok_vn = json::as_string(json::member(vi, "name"));
                    if ok_st && st_v && ok_vn && vn.len > 0 {
                        out_ver.append(vn);
                        return;
                    }
                    vi .= vi.next;
                }
            }
        }
    }
    out_ver.append(fallback_ver);
}

fn crd_subresource_info(db: const kboot_orm::Db&, crd_name: const u8[:], ver: const u8[:],
                        has_status: bool&, has_scale: bool&,
                        spec_path: u8[>..]&, status_path: u8[>..]&, label_path: u8[>..]&) {
    has_status = false;
    has_scale = false;
    spec_path.clear();
    status_path.clear();
    label_path.clear();
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='apiextensions.k8s.io/v1/customresourcedefinitions' AND name=?");
    if kboot_ddd::is_err(err) { return; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, crd_name);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return; }
    var doc: u8[>..] = [];
    col_s(st, 0, doc);
    var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
    let dr, de = json::parse(doc[..], dn, dbuf);
    let vers = if de.len == 0 && dr { json::member(json::member(dr, "spec"), "versions") } else { null };
    if !vers { return; }
    var target: json::Node? = null;
    var vi .= vers.first;
    while vi {
        let vn, okv = json::as_string(json::member(vi, "name"));
        if okv && vn == ver { target .= vi; break; }
        if !target { target .= vi; }
        vi .= vi.next;
    }
    if !target { return; }
    let sub = json::member(target, "subresources");
    if !sub { return; }
    if json::member(sub, "status") { has_status = true; }
    let sc = json::member(sub, "scale");
    if sc {
        has_scale = true;
        let sp, ok1 = json::as_string(json::member(sc, "specReplicasPath"));
        if ok1 && sp.len > 0 { spec_path.append(sp); }
        let stp, ok2 = json::as_string(json::member(sc, "statusReplicasPath"));
        if ok2 && stp.len > 0 { status_path.append(stp); }
        let lp, ok3 = json::as_string(json::member(sc, "labelSelectorPath"));
        if ok3 && lp.len > 0 { label_path.append(lp); }
    }
}

fn crd_serves_version(db: const kboot_orm::Db&, crd_name: const u8[:], ver: const u8[:]) -> bool {
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='apiextensions.k8s.io/v1/customresourcedefinitions' AND name=?");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, crd_name);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return false; }
    var doc: u8[>..] = [];
    col_s(st, 0, doc);
    var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
    let dr, de = json::parse(doc[..], dn, dbuf);
    let vers = if de.len == 0 && dr { json::member(json::member(dr, "spec"), "versions") } else { null };
    if !vers { return false; }
    var vi .= vers.first;
    while vi {
        let vn, okv = json::as_string(json::member(vi, "name"));
        if okv && vn == ver {
            let sv, oks = json::as_bool(json::member(vi, "served"));
            if !oks || sv { return true; }
        }
        vi .= vi.next;
    }
    return false;
}

fn qry_find_crd(db: const kboot_orm::Db&, group_name: const u8[:], api_version: const u8[:],
                plural: const u8[:], out: enterprise_ctx::CrdAggregate&) -> bool {
    var list: enterprise_ctx::CrdAggregate[>..] = [];
    let _ = qry_list_crds(db, list);
    for i in list.len {
        if list[i].group_name[..] == group_name && list[i].plural[..] == plural &&
           (list[i].api_version[..] == api_version || crd_serves_version(db, list[i].name[..], api_version)) {
            out = list[i];
            out.api_version = kboot_ddd::clip(api_version, 31);
            return true;
        }
    }
    return false;
}

fn validate_crd_required(required_csv: const u8[:], body_json: const u8[:]) -> kboot_ddd::DomainError {
    if required_csv.len == 0 { return kboot_ddd::ok_err(); }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(body_json, nodes, buf);
    if err.len > 0 || !root { return kboot_ddd::err_validation("spec", "invalid custom object JSON"); }
    let spec = json::member(root, "spec");
    var p: i64 = 0;
    while p < required_csv.len {
        var e = p;
        while e < required_csv.len && required_csv[e] != ',' { e += 1; }
        let req_key = trim(required_csv[p..e]);
        p = e + 1;
        if req_key.len > 0 && (!spec || !json::member(spec, req_key)) {
            return kboot_ddd::err_validation("spec", str("missing required OpenAPI field: ", req_key)[..]);
        }
    }
    return kboot_ddd::ok_err();
}

fn cmd_create_custom_object(db: const kboot_orm::Db&, crd: const enterprise_ctx::CrdAggregate&,
                            ns: const u8[:], name: const u8[:], spec_json: const u8[:],
                            out: enterprise_ctx::CustomObjectAggregate&) -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_subdomain_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    let verr = validate_crd_required(crd.required_csv[..], spec_json);
    if kboot_ddd::is_err(verr) { return verr; }
    let meta = kboot_ddd::aggregate_create("cr");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let sj: const u8[:] = if spec_json.len > 0 { spec_json } else { "{}" };
    if sj.len > 1572864 { return kboot_ddd::err_validation("spec", "custom object spec exceeds 1.5 MiB limit"); }
    var store_ver: u8[>..] = [];
    crd_storage_version(db, crd.name[..], crd.api_version[..], store_ver);
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_custom_objects (id, group_name, api_version, plural, kind, namespace, name, spec_json, status_json, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, crd.group_name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, store_ver[..]);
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
    if (rc & 255) == 19 { return kboot_ddd::err_conflict(crd.plural[..], lbl.raw[..]); }
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("custom_object_write_failed", "failed saving custom object"); }
    let _, _ = qry_get_custom_object(db, crd.group_name[..], store_ver[..], crd.plural[..], ns, lbl.raw[..], out);
    return kboot_ddd::ok_err();
}

fn cmd_update_custom_object(db: const kboot_orm::Db&, crd: const enterprise_ctx::CrdAggregate&,
                            ns: const u8[:], name: const u8[:], spec_json: const u8[:],
                            out: enterprise_ctx::CustomObjectAggregate&,
                            expected_rv: i64 = 0) -> kboot_ddd::DomainError {
    let verr = validate_crd_required(crd.required_csv[..], spec_json);
    if kboot_ddd::is_err(verr) { return verr; }
    let sj: const u8[:] = if spec_json.len > 0 { spec_json } else { "{}" };
    if sj.len > 1572864 { return kboot_ddd::err_validation("spec", "custom object spec exceeds 1.5 MiB limit"); }
    var cur = enterprise_ctx::CustomObjectAggregate { .. };
    let found_cur, qerr = qry_get_custom_object(db, crd.group_name[..], crd.api_version[..], crd.plural[..], ns, name, cur);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found_cur { return kboot_ddd::err_not_found(crd.plural[..], name); }
    if expected_rv > 0 && cur.meta.version != expected_rv {
        return kboot_ddd::err_conflict("resourceVersion", "custom object modified concurrently");
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let was_deleting = generic_store::doc_has_deletion_timestamp(enterprise_ctx::cr_spec(cur)) ||
                       generic_store::doc_has_deletion_timestamp(sj);
    if was_deleting && !generic_store::doc_has_finalizers(sj) {
        let dst, derr = kboot_orm::db_prepare(db, "DELETE FROM k3s_custom_objects WHERE group_name = ? AND plural = ? AND namespace = ? AND name = ? AND rv = ?");
        if kboot_ddd::is_err(derr) { return derr; }
        defer kboot_orm::sqlite_finalize(dst);
        let _ = kboot_orm::sqlite_bind_text(dst, 1, crd.group_name[..]);
        let _ = kboot_orm::sqlite_bind_text(dst, 2, crd.plural[..]);
        let _ = kboot_orm::sqlite_bind_text(dst, 3, ns);
        let _ = kboot_orm::sqlite_bind_text(dst, 4, name);
        let _ = kboot_orm::sqlite_bind_int(dst, 5, cur.meta.version);
        if kboot_orm::sqlite_step(dst) != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("cr_del", "failed finalizing custom object"); }
        if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_conflict("resourceVersion", "custom object modified concurrently"); }
        out = copy(cur);
        out.spec_len = sj.len;
        out.raw_json = enterprise_ctx::cr_pack_raw(sj, enterprise_ctx::cr_status(cur));
        out.meta.version = rv;
        return kboot_ddd::ok_err();
    }
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_custom_objects SET spec_json = ?, rv = ?, version = version + 1, updated_at_ms = ? WHERE group_name = ? AND plural = ? AND namespace = ? AND name = ? AND (? = 0 OR rv = ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, sj);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, crd.group_name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, crd.plural[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, expected_rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, expected_rv);
    let rc = kboot_orm::sqlite_step(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("custom_object_update_failed", "failed updating custom object"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 {
        if expected_rv > 0 { return kboot_ddd::err_conflict("resourceVersion", "custom object modified concurrently"); }
        return kboot_ddd::err_not_found(crd.plural[..], name);
    }
    let _, _ = qry_get_custom_object(db, crd.group_name[..], crd.api_version[..], crd.plural[..], ns, name, out);
    return kboot_ddd::ok_err();
}

fn qry_list_custom_objects(db: const kboot_orm::Db&, group_name: const u8[:],
                           api_version: const u8[:], plural: const u8[:], ns: const u8[:],
                           out: enterprise_ctx::CustomObjectRow[>..]&, payload: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    payload.clear();
    let sql = if ns.len > 0 {
        "SELECT id, kind, namespace, name, spec_json, status_json, rv, created_at_ms, updated_at_ms, api_version FROM k3s_custom_objects WHERE group_name = ? AND plural = ? AND namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, kind, namespace, name, spec_json, status_json, rv, created_at_ms, updated_at_ms, api_version FROM k3s_custom_objects WHERE group_name = ? AND plural = ? ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, group_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, plural);
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 3, ns); }
    var id: u8[>..] = []; var knd: u8[>..] = []; var nsb: u8[>..] = []; var nm: u8[>..] = []; var sj: u8[>..] = []; var stj: u8[>..] = []; var av: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, knd); col_s(stmt, 2, nsb); col_s(stmt, 3, nm); col_s(stmt, 4, sj); col_s(stmt, 5, stj); col_s(stmt, 9, av);
        let eff_av: const u8[:] = if av.len > 0 { av[..] } else { api_version };
        let r_ver = kboot_orm::sqlite_col_int(stmt, 6);
        let r_cat = kboot_orm::sqlite_col_int(stmt, 7);
        let r_uat = kboot_orm::sqlite_col_int(stmt, 8);
        let ss = payload.len;
        payload.append(sj[..]);
        let se = payload.len;
        let ts = payload.len;
        payload.append(stj[..]);
        let te = payload.len;
        out.push(enterprise_ctx::CustomObjectRow {
            meta: kboot_ddd::aggregate_reconstitute(id[..], r_ver, r_cat, r_uat, 0),
            group_name: kboot_ddd::clip(group_name, 63), api_version: kboot_ddd::clip(eff_av, 31),
            plural: kboot_ddd::clip(plural, 63), kind: kboot_ddd::clip(knd[..], 63),
            ns: kboot_ddd::clip(nsb[..], 63), name: kboot_ddd::clip(nm[..], 253),
            spec_start: ss, spec_end: se, status_start: ts, status_end: te,
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn qry_get_custom_object(db: const kboot_orm::Db&, group_name: const u8[:], api_version: const u8[:],
                         plural: const u8[:], ns: const u8[:], name: const u8[:],
                         out: enterprise_ctx::CustomObjectAggregate&) -> bool, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, kind, namespace, name, spec_json, status_json, rv, created_at_ms, updated_at_ms, api_version FROM k3s_custom_objects WHERE group_name = ? AND plural = ? AND namespace = ? AND name = ? LIMIT 1");
    if kboot_ddd::is_err(err) { return false, err; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, group_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, plural);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    var id: u8[>..] = []; var knd: u8[>..] = []; var ons: u8[>..] = []; var onm: u8[>..] = []; var sj: u8[>..] = []; var stj: u8[>..] = []; var av: u8[>..] = [];
    col_s(stmt, 0, id); col_s(stmt, 1, knd); col_s(stmt, 2, ons); col_s(stmt, 3, onm); col_s(stmt, 4, sj); col_s(stmt, 5, stj); col_s(stmt, 9, av);
    let eff_av: const u8[:] = if av.len > 0 { av[..] } else { api_version };
    let r_ver = kboot_orm::sqlite_col_int(stmt, 6);
    let r_cat = kboot_orm::sqlite_col_int(stmt, 7);
    let r_uat = kboot_orm::sqlite_col_int(stmt, 8);
    let res = enterprise_ctx::CustomObjectAggregate {
        meta: kboot_ddd::AggregateMeta {
            id: kboot_ddd::clip(id[..], 63),
            version: r_ver,
            created_at_ms: r_cat,
            updated_at_ms: r_uat,
        },
        group_name: kboot_ddd::clip(group_name, 63), api_version: kboot_ddd::clip(eff_av, 31),
        plural: kboot_ddd::clip(plural, 63), kind: kboot_ddd::clip(knd[..], 63),
        ns: kboot_ddd::clip(ons[..], 63), name: kboot_ddd::clip(onm[..], 253),
        spec_len: sj.len, raw_json: enterprise_ctx::cr_pack_raw(sj[..], stj[..]),
    };
    out = copy(res);
    return true, kboot_ddd::ok_err();
}

fn cmd_update_custom_object_status(db: const kboot_orm::Db&, group_name: const u8[:], api_version: const u8[:],
                                   plural: const u8[:], ns: const u8[:], name: const u8[:],
                                   body_json: const u8[:], out: enterprise_ctx::CustomObjectAggregate&,
                                   expected_rv: i64 = 0, is_patch: bool = false) -> kboot_ddd::DomainError {
    if body_json.len > 1572864 { return kboot_ddd::err_validation("status", "status exceeds 1.5 MiB limit"); }
    var eff_status: u8[>..] = [];
    {
        var bn: json::Node[>..] = []; var bb: u8[>..] = [];
        let br, be = json::parse(body_json, bn, bb);
        if be.len == 0 && br {
            let st_n = json::member(br, "status");
            var inc_n .= br;
            if st_n { inc_n .= st_n; }
            if is_patch {
                var cur_obj = enterprise_ctx::CustomObjectAggregate { .. };
                let found_c, qerr = qry_get_custom_object(db, group_name, api_version, plural, ns, name, cur_obj);
                if kboot_ddd::is_err(qerr) { return qerr; }
                if !found_c { return kboot_ddd::err_not_found(plural, name); }
                let cur_st = enterprise_ctx::cr_status(cur_obj);
                let cur_st_j: const u8[:] = if cur_st.len >= 2 && cur_st[0] == '{' { cur_st } else { "{}" };
                var cn: json::Node[>..] = []; var cb: u8[>..] = [];
                let cr, ce = json::parse(cur_st_j, cn, cb);
                if ce.len == 0 && cr {
                    generic_store::merge_json_nodes(cr, inc_n, eff_status, 0);
                } else {
                    generic_store::write_json(inc_n, eff_status, 0);
                }
            } else {
                generic_store::write_json(inc_n, eff_status, 0);
            }
        } else {
            eff_status.append(body_json);
        }
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_custom_objects SET status_json = ?, rv = ?, version = version + 1, updated_at_ms = ? WHERE group_name = ? AND plural = ? AND namespace = ? AND name = ? AND (? = 0 OR rv = ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, eff_status[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, group_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, plural);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, expected_rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, expected_rv);
    let rc = kboot_orm::sqlite_step(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("cr_status", "failed updating custom object status"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 {
        if expected_rv > 0 { return kboot_ddd::err_conflict("resourceVersion", "custom object modified concurrently"); }
        return kboot_ddd::err_not_found(plural, name);
    }
    let _, _ = qry_get_custom_object(db, group_name, api_version, plural, ns, name, out);
    return kboot_ddd::ok_err();
}

fn sanitize_json_dot_path(dot_path: const u8[:], sql_path_out: u8[>..]&) -> bool {
    sql_path_out.clear();
    if dot_path.len == 0 || dot_path.len > 128 { return false; }
    let p = if dot_path[0] == '$' { dot_path[1..] } else { dot_path };
    if p.len < 2 || p[0] != '.' { return false; }
    sql_path_out.push('$');
    for i in p.len {
        let c = p[i];
        let ok = c == '.' || c == '_' || c == '-' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if !ok { return false; }
        sql_path_out.push(c);
    }
    return true;
}

fn cmd_update_custom_object_scale(db: const kboot_orm::Db&, group_name: const u8[:], api_version: const u8[:],
                                  plural: const u8[:], ns: const u8[:], name: const u8[:],
                                  replicas: i64, out: enterprise_ctx::CustomObjectAggregate&,
                                  spec_replicas_path: const u8[:] = ".spec.replicas") -> kboot_ddd::DomainError {
    if replicas < 0 { return kboot_ddd::err_validation("replicas", "replicas must be >= 0"); }
    var sql_path: u8[>..] = [];
    let custom_path = spec_replicas_path.len > 0 && spec_replicas_path != ".spec.replicas" && sanitize_json_dot_path(spec_replicas_path, sql_path);
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let is_pg_sc = db.driver[..] == "postgres";
    var pg_path: u8[>..] = [];
    if is_pg_sc && custom_path {
        // Convert "$.a.b" -> "{a,b}" for PostgreSQL jsonb_set
        pg_path.push('{');
        var pi: i64 = 2; // skip "$."
        while pi < sql_path.len {
            pg_path.push(if sql_path[pi] == '.' { ',' } else { sql_path[pi] });
            pi += 1;
        }
        pg_path.push('}');
    }
    let sql = if is_pg_sc {
        if custom_path {
            str("UPDATE k3s_custom_objects SET spec_json = jsonb_set((CASE WHEN spec_json LIKE '{%' THEN spec_json ELSE '{}' END)::jsonb, '", pg_path[..], "', to_jsonb(?::bigint), true)::text, rv = ?, version = version + 1, updated_at_ms = ? WHERE group_name = ? AND plural = ? AND namespace = ? AND name = ?")
        } else {
            str("UPDATE k3s_custom_objects SET spec_json = (CASE WHEN (spec_json::jsonb -> 'spec') IS NOT NULL THEN jsonb_set(spec_json::jsonb, '{spec,replicas}', to_jsonb(?::bigint), true) ELSE jsonb_set((CASE WHEN spec_json LIKE '{%' THEN spec_json ELSE '{}' END)::jsonb, '{replicas}', to_jsonb(?::bigint), true) END)::text, rv = ?, version = version + 1, updated_at_ms = ? WHERE group_name = ? AND plural = ? AND namespace = ? AND name = ?")
        }
    } else if custom_path {
        str("UPDATE k3s_custom_objects SET spec_json = json_set(CASE WHEN spec_json LIKE '{%' THEN spec_json ELSE '{}' END, '", sql_path[..], "', ?), rv = ?, version = version + 1, updated_at_ms = ? WHERE group_name = ? AND plural = ? AND namespace = ? AND name = ?")
    } else {
        str("UPDATE k3s_custom_objects SET spec_json = CASE WHEN json_extract(spec_json, '$.spec') IS NOT NULL THEN json_set(spec_json, '$.spec.replicas', ?) ELSE json_set(CASE WHEN spec_json LIKE '{%' THEN spec_json ELSE '{}' END, '$.replicas', ?) END, rv = ?, version = version + 1, updated_at_ms = ? WHERE group_name = ? AND plural = ? AND namespace = ? AND name = ?")
    };
    let stmt, perr = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    if custom_path {
        let _ = kboot_orm::sqlite_bind_int(stmt, 1, replicas);
        let _ = kboot_orm::sqlite_bind_int(stmt, 2, rv);
        let _ = kboot_orm::sqlite_bind_int(stmt, 3, kboot_ddd::now_ms());
        let _ = kboot_orm::sqlite_bind_text(stmt, 4, group_name);
        let _ = kboot_orm::sqlite_bind_text(stmt, 5, plural);
        let _ = kboot_orm::sqlite_bind_text(stmt, 6, ns);
        let _ = kboot_orm::sqlite_bind_text(stmt, 7, name);
    } else {
        let _ = kboot_orm::sqlite_bind_int(stmt, 1, replicas);
        let _ = kboot_orm::sqlite_bind_int(stmt, 2, replicas);
        let _ = kboot_orm::sqlite_bind_int(stmt, 3, rv);
        let _ = kboot_orm::sqlite_bind_int(stmt, 4, kboot_ddd::now_ms());
        let _ = kboot_orm::sqlite_bind_text(stmt, 5, group_name);
        let _ = kboot_orm::sqlite_bind_text(stmt, 6, plural);
        let _ = kboot_orm::sqlite_bind_text(stmt, 7, ns);
        let _ = kboot_orm::sqlite_bind_text(stmt, 8, name);
    }
    let rc = kboot_orm::sqlite_step(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("cr_scale", "failed scaling custom object"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found(plural, name); }
    let _, _ = qry_get_custom_object(db, group_name, api_version, plural, ns, name, out);
    return kboot_ddd::ok_err();
}

struct AdmissionWebhookRecord {
    id: u8[..63] = "",
    name: u8[..63] = "",
    kind: u8[..63] = "ValidatingWebhookConfiguration",
    url: u8[..255] = "",
    resource: u8[..63] = "pods",
    failure_policy: u8[..15] = "Fail",
    version: i64 = 1,
    created_at_ms: i64 = 0,
}

fn cmd_create_admission_webhook(db: const kboot_orm::Db&, kind: const u8[:], name: const u8[:],
                                url: const u8[:], resource: const u8[:], failure_policy: const u8[:],
                                out: AdmissionWebhookRecord&) -> kboot_ddd::DomainError {
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    if url.len == 0 || url.len > 255 { return kboot_ddd::err_validation("url", "webhook clientConfig.url required"); }
    let eff_res: const u8[:] = if resource.len > 0 { resource } else { "pods" };
    let eff_fp: const u8[:] = if failure_policy == "Ignore" { "Ignore" } else { "Fail" };
    let meta = kboot_ddd::aggregate_create("wh");
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_admission_webhooks (id, name, kind, url, resource, failure_policy, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, kind);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, url);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, eff_res);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, eff_fp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, meta.updated_at_ms);
    let wrc = kboot_orm::sqlite_step(stmt);
    if (wrc & 255) == 19 { return kboot_ddd::err_conflict(kind, lbl.raw[..]); }
    if wrc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("wh_write", "failed saving admission webhook"); }
    out = AdmissionWebhookRecord {
        id: meta.id, name: kboot_ddd::clip(lbl.raw[..], 63), kind: kboot_ddd::clip(kind, 63),
        url: kboot_ddd::clip(url, 255), resource: kboot_ddd::clip(eff_res, 63),
        failure_policy: kboot_ddd::clip(eff_fp, 15), version: 1, created_at_ms: meta.created_at_ms,
    };
    return kboot_ddd::ok_err();
}

fn qry_list_admission_webhooks(db: const kboot_orm::Db&, kind_filter: const u8[:],
                               out: AdmissionWebhookRecord[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    let sql: const u8[:] = if kind_filter.len > 0 {
        "SELECT id, name, kind, url, resource, failure_policy, version, created_at_ms FROM k3s_admission_webhooks WHERE kind = ? ORDER BY name ASC"
    } else {
        "SELECT id, name, kind, url, resource, failure_policy, version, created_at_ms FROM k3s_admission_webhooks ORDER BY CASE WHEN kind = 'MutatingWebhookConfiguration' THEN 0 ELSE 1 END, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kind_filter.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, kind_filter); }
    var id: u8[>..] = []; var nm: u8[>..] = []; var knd: u8[>..] = []; var u: u8[>..] = []; var rs: u8[>..] = []; var fp: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, id); col_s(stmt, 1, nm); col_s(stmt, 2, knd); col_s(stmt, 3, u); col_s(stmt, 4, rs); col_s(stmt, 5, fp);
        out.push(AdmissionWebhookRecord {
            id: kboot_ddd::clip(id[..], 63), name: kboot_ddd::clip(nm[..], 63), kind: kboot_ddd::clip(knd[..], 63),
            url: kboot_ddd::clip(u[..], 255), resource: kboot_ddd::clip(rs[..], 63), failure_policy: kboot_ddd::clip(fp[..], 15),
            version: kboot_orm::sqlite_col_int(stmt, 6), created_at_ms: kboot_orm::sqlite_col_int(stmt, 7),
        });
    }
    return kboot_ddd::ok_err();
}

fn cmd_delete_admission_webhook(db: const kboot_orm::Db&, kind: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "DELETE FROM k3s_admission_webhooks WHERE kind = ? AND name = ?");
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, kind);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("wh_del", "failed deleting admission webhook"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found(kind, name); }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

fn cmd_delete_custom_object(db: const kboot_orm::Db&, group_name: const u8[:], api_version: const u8[:],
                            plural: const u8[:], ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    var cur = enterprise_ctx::CustomObjectAggregate { .. };
    let found, qerr = qry_get_custom_object(db, group_name, api_version, plural, ns, name, cur);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found(plural, name); }
    let cur_spec = enterprise_ctx::cr_spec(cur);
    if generic_store::doc_has_finalizers(cur_spec) {
        if !generic_store::doc_has_deletion_timestamp(cur_spec) {
            let now_m = kboot_ddd::now_ms();
            var ts: u8[>..] = [];
            generic_store::format_ts(now_m, ts);
            var patch: u8[>..] = [];
            patch.append("{\"metadata\":{\"deletionTimestamp\":");
            json::format_string(patch, ts[..]);
            patch.append("}}");
            var bn: json::Node[>..] = []; var bb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let br, be = json::parse(cur_spec, bn, bb);
            let pr, pe = json::parse(patch[..], pn, pb);
            if be.len == 0 && pe.len == 0 && br && pr {
                var merged: u8[>..] = [];
                generic_store::merge_json_nodes(br, pr, merged, 0);
                let rv, rerr = schema::next_rv(db);
                if kboot_ddd::is_err(rerr) { return rerr; }
                let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_custom_objects SET spec_json = ?, rv = ?, version = version + 1, updated_at_ms = ? WHERE group_name = ? AND plural = ? AND namespace = ? AND name = ?");
                if kboot_ddd::is_err(uerr) { return uerr; }
                defer kboot_orm::sqlite_finalize(ust);
                let _ = kboot_orm::sqlite_bind_text(ust, 1, merged[..]);
                let _ = kboot_orm::sqlite_bind_int(ust, 2, rv);
                let _ = kboot_orm::sqlite_bind_int(ust, 3, now_m);
                let _ = kboot_orm::sqlite_bind_text(ust, 4, group_name);
                let _ = kboot_orm::sqlite_bind_text(ust, 5, plural);
                let _ = kboot_orm::sqlite_bind_text(ust, 6, ns);
                let _ = kboot_orm::sqlite_bind_text(ust, 7, name);
                if kboot_orm::sqlite_step(ust) != kboot_orm::SQLITE_DONE {
                    return kboot_ddd::err_infra("cr_del", "failed marking custom object deletionTimestamp");
                }
            }
        }
        return kboot_ddd::ok_err();
    }
    let _, _ = schema::next_rv(db);
    let stmt, err = kboot_orm::db_prepare(db, "DELETE FROM k3s_custom_objects WHERE group_name = ? AND plural = ? AND namespace = ? AND name = ?");
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, group_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, plural);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, name);
    let rc = kboot_orm::sqlite_step(stmt);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("cr_del", "failed deleting custom object"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found(plural, name); }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Re-encrypt (or decrypt to plaintext when `target_enabled == false`) every Secret in SQLite atomically
// and persist the updated `k3s_enc_state` record in the same transaction.
fn cmd_apply_enc_state(db: const kboot_orm::Db&,
                       next_state: const EncStateRecord&,
                       updated_out: i64&) -> kboot_ddd::DomainError {
    return rewrite_secret_rows(db,next_state,updated_out,"");
}

// Migration runs only on the private in-memory backup, before any workers.
// Authenticate the source with the legacy state and switch to external
// wrapping exactly once, before writing the first new envelope.
fn rewrite_secret_rows(db: const kboot_orm::Db&, next_state: const EncStateRecord&,
                       updated_out: i64&, migration_key: const u8[:]) -> kboot_ddd::DomainError {
    updated_out = 0;
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committed = false;
    defer { if !committed { schema::tx_rollback(db, own_tx); } }
    var cur = EncStateRecord { .. };
    if !qry_get_enc_state(db,cur) || cur.primary_key.len < 16 {
        return kboot_ddd::err_infra("enc_state","missing encryption state");
    }
    if migration_key.len > 0 && !secret_cipher::configure_keys(migration_key) {
        return kboot_ddd::err_infra("migration_key","cannot load external key");
    }
    // Freeze only row identifiers. Never update through an active scan of
    // the same table or retain the entire Secret payload set in memory.
    let is_pg = db.driver[..] == "postgres";
    var rows: i64[>..] = [];
    var row_ids: u8[..63][>..] = [];
    let scan_sql: const u8[:] = if is_pg { "SELECT id FROM k3s_secrets" } else { "SELECT rowid FROM k3s_secrets" };
    let scan, perr = kboot_orm::db_prepare(db, scan_sql);
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(scan);
    var sid_tmp: u8[>..] = [];
    loop {
        let rc = kboot_orm::sqlite_step(scan);
        if rc == kboot_orm::SQLITE_DONE { break; }
        if rc != kboot_orm::SQLITE_ROW {
            return kboot_ddd::err_infra("reencrypt_scan","failed reading secrets");
        }
        if is_pg {
            col_s(scan, 0, sid_tmp);
            row_ids.push(kboot_ddd::clip(sid_tmp[..], 63));
        } else {
            rows.push(kboot_orm::sqlite_col_int(scan,0));
        }
    }
    let read_sql: const u8[:] = if is_pg { "SELECT encrypted_blob,key_id,namespace,name,secret_type FROM k3s_secrets WHERE id=?" } else { "SELECT encrypted_blob,key_id,namespace,name,secret_type FROM k3s_secrets WHERE rowid=?" };
    let read_stmt, rerr = kboot_orm::db_prepare(db, read_sql);
    if kboot_ddd::is_err(rerr) { return rerr; }
    defer kboot_orm::sqlite_finalize(read_stmt);
    let upd_sql: const u8[:] = if is_pg { "UPDATE k3s_secrets SET encrypted_blob=?,key_id=? WHERE id=?" } else { "UPDATE k3s_secrets SET encrypted_blob=?,key_id=? WHERE rowid=?" };
    let ust, uerr = kboot_orm::db_prepare(db, upd_sql);
    if kboot_ddd::is_err(uerr) { return uerr; }
    defer kboot_orm::sqlite_finalize(ust);
    var blob: u8[>..] = []; var stored_id: u8[>..] = [];
    var s_ns: u8[>..] = []; var s_nm: u8[>..] = []; var s_ty: u8[>..] = [];
    let total_rows: i64 = if is_pg { row_ids.len } else { rows.len };
    for ri in total_rows {
        let bind_ok = if is_pg { kboot_orm::sqlite_bind_text(read_stmt, 1, row_ids[ri][..]) == 0 } else { kboot_orm::sqlite_bind_int(read_stmt, 1, rows[ri]) == 0 };
        if !bind_ok ||
           kboot_orm::sqlite_step(read_stmt) != kboot_orm::SQLITE_ROW {
            return kboot_ddd::err_infra("reencrypt_scan","failed reading secret");
        }
        col_s(read_stmt,0,blob); col_s(read_stmt,1,stored_id);
        col_s(read_stmt,2,s_ns); col_s(read_stmt,3,s_nm); col_s(read_stmt,4,s_ty);
        if kboot_orm::sqlite_reset(read_stmt) != 0 || blob.len > 2162688 {
            return kboot_ddd::err_infra("reencrypt_scan","invalid stored Secret");
        }
        var aad: u8[>..] = [];
        secret_cipher::build_secret_aad(s_ns[..], s_nm[..], s_ty[..], aad);
        var pt: u8[>..] = [];
        let derr = secret_cipher::decrypt_secret_with_fallback(cur.primary_key[..],cur.primary_key_id[..],
            cur.prev_key[..],cur.prev_key_id[..],blob[..],pt,aad[..]);
        if kboot_ddd::is_err(derr) { return derr; }
        let plain = starts_with(blob[..],secret_cipher::PLAIN_PREFIX);
        let is_v1 = starts_with(blob[..],str(secret_cipher::ENVELOPE_PREFIX,stored_id[..],":")[..]);
        let is_v2 = starts_with(blob[..],str(secret_cipher::ENVELOPE_V2_PREFIX,stored_id[..],":")[..]);
        if !plain && (!secret_cipher::valid_key_id(stored_id[..]) || (!is_v1 && !is_v2)) {
            return kboot_ddd::err_infra("enc_state","Secret key_id mismatch");
        }
        var new_blob: u8[>..] = [];
        if next_state.enabled {
            // Preserve the legacy plaintext import bound for unexpected
            // plaintext in an enabled store. Valid rows use the API limit.
            let limit: i64 = if plain && cur.enabled { 1800 } else { secret_cipher::MAX_SECRET_BYTES };
            let eerr = if secret_cipher::use_aead_v2() || is_v2 {
                secret_cipher::encrypt_secret_v2(next_state.primary_key[..],next_state.primary_key_id[..],pt[..],aad[..],new_blob,limit)
            } else {
                secret_cipher::encrypt_secret(next_state.primary_key[..],next_state.primary_key_id[..],pt[..],new_blob,limit)
            };
            if kboot_ddd::is_err(eerr) { return eerr; }
        } else {
            new_blob.append(secret_cipher::PLAIN_PREFIX);
            new_blob.append(pt[..]);
        }
        if plain == cur.enabled || (plain && stored_id[..] != "plain") || new_blob.len > 2162688 {
            return kboot_ddd::err_infra("enc_state","inconsistent Secret encryption state");
        }
        let kid: const u8[:] = if next_state.enabled { next_state.primary_key_id[..] } else { "plain" };
        let upd_key_ok = if is_pg { kboot_orm::sqlite_bind_text(ust, 3, row_ids[ri][..]) == 0 } else { kboot_orm::sqlite_bind_int(ust, 3, rows[ri]) == 0 };
        if kboot_orm::sqlite_bind_text(ust,1,new_blob[..]) != 0 ||
           kboot_orm::sqlite_bind_text(ust,2,kid) != 0 ||
           !upd_key_ok ||
           kboot_orm::sqlite_step(ust) != kboot_orm::SQLITE_DONE ||
           kboot_orm::sqlite_changes(db.handle) != 1 || kboot_orm::sqlite_reset(ust) != 0 {
            return kboot_ddd::err_infra("reencrypt_failed", "failed updating secret blob");
        }
    }
    // Atomically re-encrypt `_internal/oidc-key` in the same transaction so key rotation never breaks OIDC JWKS / TokenRequest!
    {
        var oidc_doc: u8[>..] = [];
        let ofound, oerr = generic_store::qry_get(db, "_internal/oidc-key", "", "primary", oidc_doc);
        if kboot_ddd::is_err(oerr) { return oerr; }
        if ofound && oidc_doc.len > 2 {
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            let oroot, oe = json::parse(oidc_doc[..], on, ob);
            if oe.len != 0 || !oroot { return kboot_ddd::err_infra("reencrypt_failed", "corrupt _internal/oidc-key document"); }
            let ek_o, ek_ok = json::as_string(json::member(oroot, "encKey"));
            let kb_o, kb_ok = json::as_string(json::member(oroot, "keyB64"));
            var ek_copy: u8[>..] = [];
            if ek_ok && ek_o.len > 0 { ek_copy.append(ek_o); }
            var kb_copy: u8[>..] = [];
            if kb_ok && kb_o.len > 0 { kb_copy.append(kb_o); }
            var plain_b64: u8[>..] = [];
            if ek_copy.len > 0 {
                let derr_o = secret_cipher::decrypt_secret_with_fallback(cur.primary_key[..], cur.primary_key_id[..], cur.prev_key[..], cur.prev_key_id[..], ek_copy[..], plain_b64, "_internal|oidc-key|primary");
                if kboot_ddd::is_err(derr_o) { return derr_o; }
            } else if kb_copy.len > 0 {
                plain_b64.append(kb_copy[..]);
            }
            if plain_b64.len > 0 {
                var new_oidc: u8[>..] = [];
                if next_state.enabled {
                    var new_ek: u8[>..] = [];
                    let eerr_o = secret_cipher::encrypt_secret_v2(next_state.primary_key[..], next_state.primary_key_id[..], plain_b64[..], "_internal|oidc-key|primary", new_ek);
                    if kboot_ddd::is_err(eerr_o) || new_ek.len == 0 { return kboot_ddd::err_infra("reencrypt_failed", "failed re-encrypting OIDC key"); }
                    new_oidc.append("{\"metadata\":{\"name\":\"primary\"},\"encKey\":");
                    json::format_string(new_oidc, new_ek[..]);
                    new_oidc.push('}');
                } else {
                    new_oidc.append("{\"metadata\":{\"name\":\"primary\"},\"keyB64\":");
                    json::format_string(new_oidc, plain_b64[..]);
                    new_oidc.push('}');
                }
                let ost, oerr2 = kboot_orm::db_prepare(db, "UPDATE k3s_generic_docs SET body_json=? WHERE gvk_key='_internal/oidc-key' AND namespace='' AND name='primary'");
                if kboot_ddd::is_err(oerr2) { return oerr2; }
                defer kboot_orm::sqlite_finalize(ost);
                if kboot_orm::sqlite_bind_text(ost, 1, new_oidc[..]) != 0 ||
                   kboot_orm::sqlite_step(ost) != kboot_orm::SQLITE_DONE {
                    return kboot_ddd::err_infra("reencrypt_failed", "failed updating OIDC key row");
                }
            }
        }
    }
    let serr = cmd_save_enc_state(db,next_state);
    if kboot_ddd::is_err(serr) { return serr; }
    let _, _ = schema::next_rv(db);
    let result = schema::tx_commit(db, own_tx);
    if !kboot_ddd::is_err(result) {
        committed = true;
        updated_out = total_rows;
    }
    return result;
}

// ---------------------------------------------------------------------------
// 13. Real NetworkPolicy Ingress Enforcement & StatefulSet CRUD (`apps/v1`)
// ---------------------------------------------------------------------------

fn networkpolicy_allows_dir(db: const kboot_orm::Db&, ns: const u8[:], pod_labels_json: const u8[:],
                            dst_port: i32, peer_ns: const u8[:], is_egress: bool,
                            peer_ip: const u8[:] = "", peer_labels_json: const u8[:] = "{}") -> bool {
    return network_policy_store::allows(db,ns,pod_labels_json,dst_port,peer_ns,is_egress,peer_ip,peer_labels_json);
}

fn networkpolicy_allows_ingress(db: const kboot_orm::Db&, ns: const u8[:], pod_labels_json: const u8[:],
                                dst_port: i32, src_ns: const u8[:] = "kube-system",
                                src_ip: const u8[:] = "", src_labels_json: const u8[:] = "{}") -> bool {
    return networkpolicy_allows_dir(db, ns, pod_labels_json, dst_port, src_ns, false, src_ip, src_labels_json);
}

fn networkpolicy_allows_egress(db: const kboot_orm::Db&, ns: const u8[:], pod_labels_json: const u8[:],
                               dst_port: i32, dst_ns: const u8[:] = "",
                               dst_ip: const u8[:] = "", dst_labels_json: const u8[:] = "{}") -> bool {
    return networkpolicy_allows_dir(db, ns, pod_labels_json, dst_port, dst_ns, true, dst_ip, dst_labels_json);
}

fn read_statefulset(stmt: u64) -> enterprise_ctx::StatefulSetAggregate {
    var id: u8[>..] = []; var ns: u8[>..] = []; var nm: u8[>..] = []; var sn: u8[>..] = [];
    var img: u8[>..] = []; var cmd: u8[>..] = []; var ag: u8[>..] = []; var env: u8[>..] = [];
    var sk: u8[>..] = []; var sv: u8[>..] = []; var vn: u8[>..] = []; var vm: u8[>..] = [];
    col_s(stmt, 0, id); col_s(stmt, 1, ns); col_s(stmt, 2, nm); col_s(stmt, 3, sn);
    col_s(stmt, 7, img); col_s(stmt, 8, cmd); col_s(stmt, 9, ag); col_s(stmt, 15, env);
    col_s(stmt, 16, sk); col_s(stmt, 17, sv); col_s(stmt, 22, vn); col_s(stmt, 23, vm);
    return enterprise_ctx::StatefulSetAggregate {
        security: schema::read_security(stmt, 10),
        meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt, 19), kboot_orm::sqlite_col_int(stmt, 20), kboot_orm::sqlite_col_int(stmt, 21), 0),
        ns: kboot_ddd::clip(ns[..], 63), name: kboot_ddd::clip(nm[..], 63),
        service_name: kboot_ddd::clip(sn[..], 63),
        replicas: kboot_orm::sqlite_col_int(stmt, 4),
        ready_replicas: kboot_orm::sqlite_col_int(stmt, 5),
        current_replicas: kboot_orm::sqlite_col_int(stmt, 6),
        image: kboot_ddd::clip(img[..], 255), command: kboot_ddd::clip(cmd[..], 255),
        args: kboot_ddd::clip(ag[..], 511), env_json: kboot_ddd::clip(env[..], 1023),
        selector_key: kboot_ddd::clip(sk[..], 63), selector_val: kboot_ddd::clip(sv[..], 63),
        container_port: kboot_orm::sqlite_col_int(stmt, 18),
        vct_name: kboot_ddd::clip(vn[..], 63),
        vct_mount_path: kboot_ddd::clip(vm[..], 127),
        vct_storage_mb: kboot_orm::sqlite_col_int(stmt, 24),
        update_partition: kboot_orm::sqlite_col_int(stmt, 25),
    };
}

fn cmd_create_statefulset(db: const kboot_orm::Db&, ns_name: const u8[:], name: const u8[:],
                          service_name: const u8[:], replicas: i64, image: const u8[:],
                          command: const u8[:], args: const u8[:], env_json: const u8[:],
                          sel_key: const u8[:], sel_val: const u8[:], container_port: i64,
                          security: const workload_ctx::PodSecurityPosture&,
                          out: enterprise_ctx::StatefulSetAggregate&,
                          vct_name: const u8[:] = "", vct_mount_path: const u8[:] = "",
                          vct_storage_mb: i64 = 64, update_partition: i64 = 0) -> kboot_ddd::DomainError {
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found, nerr = apiserver_service::qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !found { return kboot_ddd::err_not_found("namespace", ns_name); }
    let sts, serr = enterprise_ctx::statefulset_create(ns, name, service_name, replicas, image, command, args, env_json, sel_key, sel_val, container_port, security, vct_name, vct_mount_path, vct_storage_mb, update_partition);
    if kboot_ddd::is_err(serr) { return serr; }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_statefulsets (id,namespace,name,service_name,replicas,ready_replicas,current_replicas,image,command,args,run_uid,run_gid,non_root,deny_escalation,read_only_root,env_json,selector_key,selector_val,container_port,vct_name,vct_mount_path,vct_storage_mb,update_partition,rv,version,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?,0,0,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?)");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, sts.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, sts.ns[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, sts.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, sts.service_name[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, sts.replicas);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, sts.image[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, sts.command[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, sts.args[..]);
    schema::bind_security(stmt, 9, sts.security);
    let _ = kboot_orm::sqlite_bind_text(stmt, 14, sts.env_json[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 15, sts.selector_key[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 16, sts.selector_val[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 17, sts.container_port);
    let _ = kboot_orm::sqlite_bind_text(stmt, 18, sts.vct_name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 19, sts.vct_mount_path[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 20, sts.vct_storage_mb);
    let _ = kboot_orm::sqlite_bind_int(stmt, 21, sts.update_partition);
    let _ = kboot_orm::sqlite_bind_int(stmt, 22, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 23, sts.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 24, sts.meta.updated_at_ms);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_conflict("statefulset_exists", name);
    }
    out = sts;
    return kboot_ddd::ok_err();
}

fn qry_list_statefulsets(db: const kboot_orm::Db&, ns: const u8[:],
                         out: enterprise_ctx::StatefulSetAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT id,namespace,name,service_name,replicas,ready_replicas,current_replicas,image,command,args,run_uid,run_gid,non_root,deny_escalation,read_only_root,env_json,selector_key,selector_val,container_port,version,created_at_ms,updated_at_ms,vct_name,vct_mount_path,vct_storage_mb,update_partition FROM k3s_statefulsets WHERE namespace=? ORDER BY name ASC"
    } else {
        "SELECT id,namespace,name,service_name,replicas,ready_replicas,current_replicas,image,command,args,run_uid,run_gid,non_root,deny_escalation,read_only_root,env_json,selector_key,selector_val,container_port,version,created_at_ms,updated_at_ms,vct_name,vct_mount_path,vct_storage_mb,update_partition FROM k3s_statefulsets ORDER BY namespace ASC, name ASC"
    };
    let stmt, perr = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        out.push(read_statefulset(stmt));
    }
    return kboot_ddd::ok_err();
}

fn qry_get_statefulset(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                       out: enterprise_ctx::StatefulSetAggregate&) -> bool, kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,namespace,name,service_name,replicas,ready_replicas,current_replicas,image,command,args,run_uid,run_gid,non_root,deny_escalation,read_only_root,env_json,selector_key,selector_val,container_port,version,created_at_ms,updated_at_ms,vct_name,vct_mount_path,vct_storage_mb,update_partition FROM k3s_statefulsets WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return false, perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    out = read_statefulset(stmt);
    return true, kboot_ddd::ok_err();
}

fn cmd_patch_statefulset(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                         new_image: const u8[:], new_partition: i64,
                         out: enterprise_ctx::StatefulSetAggregate&,
                         new_cmd: const u8[:] = "", new_args: const u8[:] = "",
                         new_env: const u8[:] = "", has_tpl: bool = false) -> kboot_ddd::DomainError {
    var cur = enterprise_ctx::StatefulSetAggregate { .. };
    let found, qerr = qry_get_statefulset(db, ns, name, cur);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("statefulset", name); }
    let img: const u8[:] = if new_image.len > 0 { new_image } else { cur.image[..] };
    if !workload_ctx::image_ref_valid(img) { return kboot_ddd::err_validation("image", "invalid image"); }
    let cmd_s: const u8[:] = if has_tpl { new_cmd } else { cur.command[..] };
    let args_s: const u8[:] = if has_tpl { new_args } else { cur.args[..] };
    let env_s: const u8[:] = if has_tpl && new_env.len > 0 { new_env } else { cur.env_json[..] };
    let part = if new_partition >= 0 { new_partition } else { cur.update_partition };
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_statefulsets SET image=?,command=?,args=?,env_json=?,update_partition=?,rv=?,version=version+1,updated_at_ms=? WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, img);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, cmd_s);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, args_s);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, env_s);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, part);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 9, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("sts_patch", "failed updating StatefulSet"); }
    let _, _ = qry_get_statefulset(db, ns, name, out);
    return kboot_ddd::ok_err();
}

fn cmd_scale_statefulset(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:], replicas: i64,
                         out: enterprise_ctx::StatefulSetAggregate&) -> kboot_ddd::DomainError {
    if replicas < 0 || replicas > 64 {
        return kboot_ddd::err_validation("replicas", "StatefulSet replicas must be 0..64");
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_statefulsets SET replicas=?,rv=?,version=version+1,updated_at_ms=? WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, replicas);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_not_found("statefulset", name);
    }
    let ok, gerr = qry_get_statefulset(db, ns, name, out);
    if kboot_ddd::is_err(gerr) { return gerr; }
    return if ok { kboot_ddd::ok_err() } else { kboot_ddd::err_not_found("statefulset", name) };
}

fn cmd_delete_statefulset(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                          ns: const u8[:], name: const u8[:],
                          corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var sts = enterprise_ctx::StatefulSetAggregate { .. };
    let found, gerr = qry_get_statefulset(db, ns, name, sts);
    if kboot_ddd::is_err(gerr) { return gerr; }
    if !found { return kboot_ddd::err_not_found("statefulset", name); }
    var pods: workload_ctx::PodAggregate[>..] = [];
    let _ = apiserver_service::qry_list_pods(db, ns, pods);
    for i in pods.len {
        if pods[i].owner_uid[..] == sts.meta.id[..] && pods[i].deletion_timestamp_ms == 0 {
            var del_out = workload_ctx::PodAggregate { .. };
            let _ = apiserver_service::cmd_delete_pod(db, hub, ns, pods[i].name[..], kboot_ddd::now_ms(), corr, del_out, "", "");
        }
    }
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_statefulsets WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    let _ = kboot_orm::sqlite_step(stmt);
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 14. HPA (`autoscaling/v2`), PDB (`policy/v1`), LimitRange (`v1`) & Cluster Members (`/db/info`)
// ---------------------------------------------------------------------------

struct HpaRecord {
    id: u8[..63] = "",
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    target_kind: u8[..31] = "Deployment",
    target_name: u8[..63] = "",
    min_replicas: i64 = 1,
    max_replicas: i64 = 10,
    target_cpu_pct: i64 = 80,
    target_mem_mib: i64 = 0,
    current_replicas: i64 = 0,
    desired_replicas: i64 = 0,
    version: i64 = 1,
    created_at_ms: i64 = 0,
}

fn hydrate_hpa(stmt: u64) -> HpaRecord {
    var id: u8[>..] = []; col_s(stmt, 0, id);
    var ns: u8[>..] = []; col_s(stmt, 1, ns);
    var nm: u8[>..] = []; col_s(stmt, 2, nm);
    var tk: u8[>..] = []; col_s(stmt, 3, tk);
    var tn: u8[>..] = []; col_s(stmt, 4, tn);
    return HpaRecord {
        id: kboot_ddd::clip(id[..], 63), ns: kboot_ddd::clip(ns[..], 63), name: kboot_ddd::clip(nm[..], 63),
        target_kind: kboot_ddd::clip(tk[..], 31), target_name: kboot_ddd::clip(tn[..], 63),
        min_replicas: kboot_orm::sqlite_col_int(stmt, 5), max_replicas: kboot_orm::sqlite_col_int(stmt, 6),
        target_cpu_pct: kboot_orm::sqlite_col_int(stmt, 7), target_mem_mib: kboot_orm::sqlite_col_int(stmt, 8),
        current_replicas: kboot_orm::sqlite_col_int(stmt, 9), desired_replicas: kboot_orm::sqlite_col_int(stmt, 10),
        version: kboot_orm::sqlite_col_int(stmt, 11), created_at_ms: kboot_orm::sqlite_col_int(stmt, 12),
    };
}

fn cmd_create_hpa(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                  target_kind: const u8[:], target_name: const u8[:],
                  min_rep: i64, max_rep: i64, target_cpu: i64, target_mem_mib: i64,
                  out: HpaRecord&) -> kboot_ddd::DomainError {
    let lbl, lerr = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(lerr) { return lerr; }
    if target_name.len == 0 { return kboot_ddd::err_validation("scaleTargetRef", "target name required"); }
    if min_rep < 1 || max_rep < min_rep || max_rep > 64 {
        return kboot_ddd::err_validation("replicas", "HPA requires 1 <= minReplicas <= maxReplicas <= 64");
    }
    var nsa = cluster_ctx::NamespaceAggregate { .. };
    let fns, nerr = apiserver_service::qry_get_namespace(db, ns, nsa);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !fns || !cluster_ctx::spec_namespace_active(nsa).satisfied {
        return kboot_ddd::err_not_found("namespace", ns);
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now = kboot_ddd::now_ms();
    let uid = kboot_ddd::aggregate_create("hpa").id;
    let tk: const u8[:] = if target_kind.len > 0 { target_kind } else { "Deployment" };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_hpas (id,namespace,name,target_kind,target_name,min_replicas,max_replicas,target_cpu_pct,target_mem_mib,current_replicas,desired_replicas,rv,version,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1,?,?)");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, uid[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, tk);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, target_name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, min_rep);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, max_rep);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, target_cpu);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, target_mem_mib);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, 0);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, min_rep);
    let _ = kboot_orm::sqlite_bind_int(stmt, 12, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 13, now);
    let _ = kboot_orm::sqlite_bind_int(stmt, 14, now);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_conflict("hpa_exists", name);
    }
    out = HpaRecord {
        id: uid, ns: kboot_ddd::clip(ns, 63), name: kboot_ddd::clip(lbl.raw[..], 63),
        target_kind: kboot_ddd::clip(tk, 31), target_name: kboot_ddd::clip(target_name, 63),
        min_replicas: min_rep, max_replicas: max_rep, target_cpu_pct: target_cpu,
        target_mem_mib: target_mem_mib, current_replicas: 0, desired_replicas: min_rep,
        version: 1, created_at_ms: now,
    };
    return kboot_ddd::ok_err();
}

fn qry_list_hpas(db: const kboot_orm::Db&, ns: const u8[:], out: HpaRecord[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT id,namespace,name,target_kind,target_name,min_replicas,max_replicas,target_cpu_pct,target_mem_mib,current_replicas,desired_replicas,version,created_at_ms FROM k3s_hpas WHERE namespace=? ORDER BY name ASC"
    } else {
        "SELECT id,namespace,name,target_kind,target_name,min_replicas,max_replicas,target_cpu_pct,target_mem_mib,current_replicas,desired_replicas,version,created_at_ms FROM k3s_hpas ORDER BY namespace,name ASC"
    };
    let stmt, perr = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW { out.push(hydrate_hpa(stmt)); }
    return kboot_ddd::ok_err();
}

fn qry_get_hpa(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:], out: HpaRecord&) -> bool, kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,namespace,name,target_kind,target_name,min_replicas,max_replicas,target_cpu_pct,target_mem_mib,current_replicas,desired_replicas,version,created_at_ms FROM k3s_hpas WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return false, perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    out = hydrate_hpa(stmt);
    return true, kboot_ddd::ok_err();
}

fn cmd_delete_hpa(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_hpas WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_not_found("hpa", name);
    }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

struct PdbRecord {
    id: u8[..63] = "",
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    min_available: i64 = -1,
    max_unavailable: i64 = -1,
    selector_key: u8[..63] = "app",
    selector_val: u8[..63] = "",
    version: i64 = 1,
    created_at_ms: i64 = 0,
}

fn hydrate_pdb(stmt: u64) -> PdbRecord {
    var id: u8[>..] = []; col_s(stmt, 0, id);
    var ns: u8[>..] = []; col_s(stmt, 1, ns);
    var nm: u8[>..] = []; col_s(stmt, 2, nm);
    var sk: u8[>..] = []; col_s(stmt, 5, sk);
    var sv: u8[>..] = []; col_s(stmt, 6, sv);
    return PdbRecord {
        id: kboot_ddd::clip(id[..], 63), ns: kboot_ddd::clip(ns[..], 63), name: kboot_ddd::clip(nm[..], 63),
        min_available: kboot_orm::sqlite_col_int(stmt, 3), max_unavailable: kboot_orm::sqlite_col_int(stmt, 4),
        selector_key: kboot_ddd::clip(sk[..], 63), selector_val: kboot_ddd::clip(sv[..], 63),
        version: kboot_orm::sqlite_col_int(stmt, 7), created_at_ms: kboot_orm::sqlite_col_int(stmt, 8),
    };
}

fn cmd_create_pdb(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                  min_avail: i64, max_unavail: i64, sel_key: const u8[:], sel_val: const u8[:],
                  out: PdbRecord&) -> kboot_ddd::DomainError {
    let lbl, lerr = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(lerr) { return lerr; }
    let min_set = min_avail >= 0 || (min_avail <= -100 && min_avail >= -200);
    let max_set = max_unavail >= 0 || (max_unavail <= -100 && max_unavail >= -200);
    if !min_set && !max_set {
        return kboot_ddd::err_validation("spec", "minAvailable or maxUnavailable is required");
    }
    var nsa = cluster_ctx::NamespaceAggregate { .. };
    let fns, nerr = apiserver_service::qry_get_namespace(db, ns, nsa);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !fns || !cluster_ctx::spec_namespace_active(nsa).satisfied {
        return kboot_ddd::err_not_found("namespace", ns);
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now = kboot_ddd::now_ms();
    let uid = kboot_ddd::aggregate_create("pdb").id;
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_pdbs (id,namespace,name,min_available,max_unavailable,selector_key,selector_val,rv,version,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?,?,?,?,1,?,?)");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, uid[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, min_avail);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, max_unavail);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, sel_key);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, sel_val);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, now);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, now);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_conflict("pdb_exists", name);
    }
    out = PdbRecord {
        id: uid, ns: kboot_ddd::clip(ns, 63), name: kboot_ddd::clip(lbl.raw[..], 63),
        min_available: min_avail, max_unavailable: max_unavail,
        selector_key: kboot_ddd::clip(sel_key, 63), selector_val: kboot_ddd::clip(sel_val, 63),
        version: 1, created_at_ms: now,
    };
    return kboot_ddd::ok_err();
}

fn qry_list_pdbs(db: const kboot_orm::Db&, ns: const u8[:], out: PdbRecord[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT id,namespace,name,min_available,max_unavailable,selector_key,selector_val,version,created_at_ms FROM k3s_pdbs WHERE namespace=? ORDER BY name ASC"
    } else {
        "SELECT id,namespace,name,min_available,max_unavailable,selector_key,selector_val,version,created_at_ms FROM k3s_pdbs ORDER BY namespace,name ASC"
    };
    let stmt, perr = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW { out.push(hydrate_pdb(stmt)); }
    return kboot_ddd::ok_err();
}

fn qry_get_pdb(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:], out: PdbRecord&) -> bool, kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,namespace,name,min_available,max_unavailable,selector_key,selector_val,version,created_at_ms FROM k3s_pdbs WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return false, perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    out = hydrate_pdb(stmt);
    return true, kboot_ddd::ok_err();
}

fn cmd_update_pdb(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                  min_avail: i64, max_unavail: i64, sel_key: const u8[:], sel_val: const u8[:],
                  out: PdbRecord&) -> kboot_ddd::DomainError {
    var existing = PdbRecord { .. };
    let found, qerr = qry_get_pdb(db, ns, name, existing);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("pdb", name); }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now = kboot_ddd::now_ms();
    let eff_sk: const u8[:] = if sel_key.len > 0 { sel_key } else { existing.selector_key[..] };
    let eff_sv: const u8[:] = if sel_key.len > 0 { sel_val } else { existing.selector_val[..] };
    let next_ver = existing.version + 1;
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_pdbs SET min_available=?, max_unavailable=?, selector_key=?, selector_val=?, rv=?, version=?, updated_at_ms=? WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, min_avail);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, max_unavail);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, eff_sk);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, eff_sv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, next_ver);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, now);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 9, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_infra("pdb_update", "failed updating PDB");
    }
    out = PdbRecord {
        id: existing.id, ns: existing.ns, name: existing.name,
        min_available: min_avail, max_unavailable: max_unavail,
        selector_key: kboot_ddd::clip(eff_sk, 63), selector_val: kboot_ddd::clip(eff_sv, 63),
        version: next_ver, created_at_ms: existing.created_at_ms,
    };
    return kboot_ddd::ok_err();
}

fn cmd_delete_pdb(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_pdbs WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_not_found("pdb", name);
    }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

fn pdb_pod_matches(pdb: const PdbRecord&, pod_labels_json: const u8[:]) -> bool {
    if pdb.selector_key.len == 0 { return true; }
    var pn: json::Node[>..] = []; var pb: u8[>..] = [];
    let pl, err = json::parse(if pod_labels_json.len > 0 { pod_labels_json } else { "{}" }, pn, pb);
    if err.len > 0 || !pl { return false; }
    let v, ok = json::as_string(json::member(pl, pdb.selector_key[..]));
    return ok && v == pdb.selector_val[..];
}

fn pdb_pod_matches_sel_json(db: const kboot_orm::Db&, pdb: const PdbRecord&, pod_labels_json: const u8[:]) -> bool {
    var ov: u8[>..] = [];
    let has_ov, _ = generic_store::qry_get(db, "_internal/pdb-ov", pdb.ns[..], pdb.name[..], ov);
    if has_ov && ov.len > 2 && find(ov[..], "\"selector\"") >= 0 {
        var on: json::Node[>..] = []; var ob: u8[>..] = [];
        let or_, oe = json::parse(ov[..], on, ob);
        let sel = if oe.len == 0 && or_ { json::member(json::member(or_, "spec"), "selector") } else { null };
        let ml = if sel { json::member(sel, "matchLabels") } else { null };
        let me = if sel { json::member(sel, "matchExpressions") } else { null };
        if (ml && ml.first) || (me && me.first) {
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let pl, err = json::parse(if pod_labels_json.len > 0 { pod_labels_json } else { "{}" }, pn, pb);
            if err.len > 0 || !pl { return false; }
            if ml {
                var f .= ml.first;
                while f {
                    let want, wok = json::as_string(f);
                    let got, gok = json::as_string(json::member(pl, f.key));
                    if !wok || !gok || got != want { return false; }
                    f .= f.next;
                }
            }
            if me {
                var e .= me.first;
                while e {
                    let ek, _ = json::as_string(json::member(e, "key"));
                    let op, _ = json::as_string(json::member(e, "operator"));
                    let has_k = json::member(pl, ek) != null;
                    let actual, _ = json::as_string(json::member(pl, ek));
                    if op == "Exists" { if !has_k { return false; } }
                    else if op == "DoesNotExist" { if has_k { return false; } }
                    else if op == "In" || op == "NotIn" {
                        let vals = json::member(e, "values");
                        var hit = false;
                        if has_k && vals {
                            var v .= vals.first;
                            while v {
                                let vs, vok = json::as_string(v);
                                if vok && vs == actual { hit = true; break; }
                                v .= v.next;
                            }
                        }
                        if (op == "In" && !hit) || (op == "NotIn" && hit) { return false; }
                    } else { return false; }
                    e .= e.next;
                }
            }
            return true;
        }
    }
    return pdb_pod_matches(pdb, pod_labels_json);
}

fn pdb_compute_health(db: const kboot_orm::Db&, pdb: const PdbRecord&,
                      expected_out: i64&, healthy_out: i64&, desired_out: i64&, allowed_out: i64&) {
    expected_out = 0; healthy_out = 0; desired_out = 0; allowed_out = 0;
    var pods: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, pdb.ns[..], pods)) { return; }
    for i in pods.len {
        if pods[i].deletion_timestamp_ms > 0 { continue; }
        if !pdb_pod_matches_sel_json(db, pdb, pods[i].labels_json[..]) { continue; }
        expected_out += 1;
        if pods[i].phase[..] == "Running" && pods[i].ready != 0 { healthy_out += 1; }
    }
    let exp_c = if expected_out < 0 { 0 } else if expected_out > 100000 { 100000 } else { expected_out };
    let min_c = if pdb.min_available < -200 { -1 } else if pdb.min_available > 100000 { 100000 } else { pdb.min_available };
    let max_c = if pdb.max_unavailable < -200 { -1 } else if pdb.max_unavailable > 100000 { 100000 } else { pdb.max_unavailable };
    desired_out = enterprise_ctx::pdb_desired_healthy(exp_c, min_c, max_c);
    allowed_out = if healthy_out > desired_out { healthy_out - desired_out } else { 0 };
}

fn pdb_allows_eviction(db: const kboot_orm::Db&, pod: const workload_ctx::PodAggregate&) -> bool {
    var pdbs: PdbRecord[>..] = [];
    if kboot_ddd::is_err(qry_list_pdbs(db, pod.ns[..], pdbs)) { return false; }
    for i in pdbs.len {
        if !pdb_pod_matches_sel_json(db, pdbs[i], pod.labels_json[..]) { continue; }
        var exp: i64 = 0; var hlth: i64 = 0; var des: i64 = 0; var allow: i64 = 0;
        pdb_compute_health(db, pdbs[i], exp, hlth, des, allow);
        if allow <= 0 { return false; }
    }
    return true;
}

struct LimitRangeRecord {
    id: u8[..63] = "",
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    spec_json: u8[..2047] = "{}",
    version: i64 = 1,
    created_at_ms: i64 = 0,
}

fn hydrate_limit_range(stmt: u64) -> LimitRangeRecord {
    var id: u8[>..] = []; col_s(stmt, 0, id);
    var ns: u8[>..] = []; col_s(stmt, 1, ns);
    var nm: u8[>..] = []; col_s(stmt, 2, nm);
    var sp: u8[>..] = []; col_s(stmt, 3, sp);
    return LimitRangeRecord {
        id: kboot_ddd::clip(id[..], 63), ns: kboot_ddd::clip(ns[..], 63), name: kboot_ddd::clip(nm[..], 63),
        spec_json: kboot_ddd::clip(sp[..], 2047), version: kboot_orm::sqlite_col_int(stmt, 4),
        created_at_ms: kboot_orm::sqlite_col_int(stmt, 5),
    };
}

fn cmd_create_limit_range(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                          spec_json: const u8[:], out: LimitRangeRecord&) -> kboot_ddd::DomainError {
    let lbl, lerr = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(lerr) { return lerr; }
    var nsa = cluster_ctx::NamespaceAggregate { .. };
    let fns, nerr = apiserver_service::qry_get_namespace(db, ns, nsa);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !fns || !cluster_ctx::spec_namespace_active(nsa).satisfied {
        return kboot_ddd::err_not_found("namespace", ns);
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now = kboot_ddd::now_ms();
    let uid = kboot_ddd::aggregate_create("lr").id;
    let sp: const u8[:] = if spec_json.len > 0 { spec_json } else { "{}" };
    let lr_sql: const u8[:] = if db.driver[..] == "postgres" {
        "INSERT INTO k3s_limit_ranges (id,namespace,name,spec_json,rv,version,created_at_ms,updated_at_ms) VALUES (?,?,?,COALESCE((?::jsonb -> 'spec')::text,?),?,1,?,?)"
    } else {
        "INSERT INTO k3s_limit_ranges (id,namespace,name,spec_json,rv,version,created_at_ms,updated_at_ms) VALUES (?,?,?,COALESCE(json_extract(?,'$.spec'),?),?,1,?,?)"
    };
    let stmt, perr = kboot_orm::db_prepare(db, lr_sql);
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, uid[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, sp);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, sp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, now);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, now);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_conflict("limitrange_exists", name);
    }
    let _, _ = qry_get_limit_range(db, ns, lbl.raw[..], out);
    return kboot_ddd::ok_err();
}

fn qry_list_limit_ranges(db: const kboot_orm::Db&, ns: const u8[:], out: LimitRangeRecord[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT id,namespace,name,spec_json,version,created_at_ms FROM k3s_limit_ranges WHERE namespace=? ORDER BY name ASC"
    } else {
        "SELECT id,namespace,name,spec_json,version,created_at_ms FROM k3s_limit_ranges ORDER BY namespace,name ASC"
    };
    let stmt, perr = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW { out.push(hydrate_limit_range(stmt)); }
    return kboot_ddd::ok_err();
}

fn qry_get_limit_range(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:], out: LimitRangeRecord&) -> bool, kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,namespace,name,spec_json,version,created_at_ms FROM k3s_limit_ranges WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return false, perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    out = hydrate_limit_range(stmt);
    return true, kboot_ddd::ok_err();
}

fn cmd_delete_limit_range(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_limit_ranges WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_not_found("limitrange", name);
    }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

struct ClusterMemberRecord {
    name: u8[..63] = "",
    client_url: u8[..127] = "",
    peer_url: u8[..127] = "",
    is_learner: bool = false,
    updated_at_ms: i64 = 0,
}

fn cmd_register_cluster_member(db: const kboot_orm::Db&, name: const u8[:], client_url: const u8[:], peer_url: const u8[:]) {
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_cluster_members (name,client_url,peer_url,is_learner,updated_at_ms) VALUES (?,?,?,0,?) ON CONFLICT(name) DO UPDATE SET client_url=excluded.client_url,peer_url=excluded.peer_url,updated_at_ms=excluded.updated_at_ms");
    if kboot_ddd::is_err(perr) { return; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, client_url);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, peer_url);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_step(stmt);
    let _, _ = schema::next_rv(db);
}

fn cmd_delete_cluster_member(db: const kboot_orm::Db&, name: const u8[:]) -> bool {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_cluster_members WHERE name=?");
    if kboot_ddd::is_err(perr) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    let _ = kboot_orm::sqlite_step(stmt);
    let changed = kboot_orm::sqlite_changes(db.handle) > 0;
    if changed { let _, _ = schema::next_rv(db); }
    return changed;
}

fn cmd_remove_cluster_member(db: const kboot_orm::Db&, name: const u8[:]) {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_cluster_members WHERE name=?");
    if kboot_ddd::is_err(perr) { return; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    let _ = kboot_orm::sqlite_step(stmt);
    if kboot_orm::sqlite_changes(db.handle) > 0 { let _, _ = schema::next_rv(db); }
}

fn qry_list_cluster_members(db: const kboot_orm::Db&, out: ClusterMemberRecord[>..]&) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT name,client_url,peer_url,is_learner,updated_at_ms FROM k3s_cluster_members ORDER BY name ASC");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var nm: u8[>..] = []; col_s(stmt, 0, nm);
        var cu: u8[>..] = []; col_s(stmt, 1, cu);
        var pu: u8[>..] = []; col_s(stmt, 2, pu);
        out.push(ClusterMemberRecord {
            name: kboot_ddd::clip(nm[..], 63), client_url: kboot_ddd::clip(cu[..], 127),
            peer_url: kboot_ddd::clip(pu[..], 127), is_learner: kboot_orm::sqlite_col_int(stmt, 3) != 0,
            updated_at_ms: kboot_orm::sqlite_col_int(stmt, 4),
        });
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Conformance & Addon Resources: Lease, PriorityClass, IngressClass, APIService, RuntimeClass, StorageClass CRUD
// ---------------------------------------------------------------------------

struct LeaseRecord {
    id: u8[..63] = "",
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    holder_identity: u8[..127] = "",
    lease_duration_seconds: i64 = 15,
    acquire_time: u8[..63] = "",
    renew_time: u8[..63] = "",
    lease_transitions: i64 = 0,
    version: i64 = 1,
    created_at_ms: i64 = 0,
}

fn hydrate_lease(stmt: u64) -> LeaseRecord {
    var id: u8[>..] = []; col_s(stmt, 0, id);
    var ns: u8[>..] = []; col_s(stmt, 1, ns);
    var nm: u8[>..] = []; col_s(stmt, 2, nm);
    var hi: u8[>..] = []; col_s(stmt, 3, hi);
    var at: u8[>..] = []; col_s(stmt, 5, at);
    var rt: u8[>..] = []; col_s(stmt, 6, rt);
    return LeaseRecord {
        id: kboot_ddd::clip(id[..], 63), ns: kboot_ddd::clip(ns[..], 63), name: kboot_ddd::clip(nm[..], 63),
        holder_identity: kboot_ddd::clip(hi[..], 127), lease_duration_seconds: kboot_orm::sqlite_col_int(stmt, 4),
        acquire_time: kboot_ddd::clip(at[..], 63), renew_time: kboot_ddd::clip(rt[..], 63),
        lease_transitions: kboot_orm::sqlite_col_int(stmt, 7), version: kboot_orm::sqlite_col_int(stmt, 8),
        created_at_ms: kboot_orm::sqlite_col_int(stmt, 9),
    };
}

fn cmd_upsert_lease(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                    holder: const u8[:], dur_s: i64, acquire: const u8[:], renew: const u8[:],
                    transitions: i64, out: LeaseRecord&) -> kboot_ddd::DomainError {
    let lbl, lerr = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(lerr) { return lerr; }
    var nsa = cluster_ctx::NamespaceAggregate { .. };
    let fns, nerr = apiserver_service::qry_get_namespace(db, ns, nsa);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !fns || !cluster_ctx::spec_namespace_active(nsa).satisfied {
        return kboot_ddd::err_not_found("namespace", ns);
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now = kboot_ddd::now_ms();
    let uid = kboot_ddd::aggregate_create("lse").id;
    let eff_d = if dur_s > 0 { dur_s } else { 15 };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_leases (id,namespace,name,holder_identity,lease_duration_seconds,acquire_time,renew_time,lease_transitions,rv,version,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?,?,?,?,?,1,?,?) ON CONFLICT(namespace,name) DO UPDATE SET holder_identity=excluded.holder_identity,lease_duration_seconds=excluded.lease_duration_seconds,acquire_time=excluded.acquire_time,renew_time=excluded.renew_time,lease_transitions=excluded.lease_transitions,rv=excluded.rv,version=version+1,updated_at_ms=excluded.updated_at_ms");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, uid[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, lbl.raw[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, holder);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, eff_d);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, acquire);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, renew);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, transitions);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, now);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, now);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_infra("lease_write", "failed writing lease");
    }
    let _, _ = qry_get_lease(db, ns, lbl.raw[..], out);
    return kboot_ddd::ok_err();
}

fn qry_list_leases(db: const kboot_orm::Db&, ns: const u8[:], out: LeaseRecord[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT id,namespace,name,holder_identity,lease_duration_seconds,acquire_time,renew_time,lease_transitions,version,created_at_ms FROM k3s_leases WHERE namespace=? ORDER BY name ASC"
    } else {
        "SELECT id,namespace,name,holder_identity,lease_duration_seconds,acquire_time,renew_time,lease_transitions,version,created_at_ms FROM k3s_leases ORDER BY namespace,name ASC"
    };
    let stmt, perr = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW { out.push(hydrate_lease(stmt)); }
    return kboot_ddd::ok_err();
}

fn qry_get_lease(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:], out: LeaseRecord&) -> bool, kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,namespace,name,holder_identity,lease_duration_seconds,acquire_time,renew_time,lease_transitions,version,created_at_ms FROM k3s_leases WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return false, perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    out = hydrate_lease(stmt);
    return true, kboot_ddd::ok_err();
}

fn cmd_delete_lease(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_leases WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_not_found("lease", name);
    }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

struct PriorityClassRecord {
    id: u8[..63] = "",
    name: u8[..63] = "",
    value: i64 = 0,
    global_default: bool = false,
    description: u8[..255] = "",
    version: i64 = 1,
    created_at_ms: i64 = 0,
}

fn cmd_upsert_priority_class(db: const kboot_orm::Db&, name: const u8[:], value: i64,
                             global_default: bool, desc: const u8[:], out: PriorityClassRecord&) -> kboot_ddd::DomainError {
    if name.len == 0 || name.len > 63 { return kboot_ddd::err_validation("name", "invalid PriorityClass name"); }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now = kboot_ddd::now_ms();
    let uid = kboot_ddd::aggregate_create("pc").id;
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_priority_classes (id,name,value,global_default,description,rv,version,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?,?,1,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,global_default=excluded.global_default,description=excluded.description,rv=excluded.rv,version=version+1,updated_at_ms=excluded.updated_at_ms");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, uid[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, value);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, if global_default { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, desc);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, now);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, now);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("pc_write", "failed writing PriorityClass"); }
    let _, _ = qry_get_priority_class(db, name, out);
    return kboot_ddd::ok_err();
}

fn qry_list_priority_classes(db: const kboot_orm::Db&, out: PriorityClassRecord[>..]&) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,name,value,global_default,description,version,created_at_ms FROM k3s_priority_classes ORDER BY name ASC");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; col_s(stmt, 0, id);
        var nm: u8[>..] = []; col_s(stmt, 1, nm);
        var ds: u8[>..] = []; col_s(stmt, 4, ds);
        out.push(PriorityClassRecord {
            id: kboot_ddd::clip(id[..], 63), name: kboot_ddd::clip(nm[..], 63),
            value: kboot_orm::sqlite_col_int(stmt, 2), global_default: kboot_orm::sqlite_col_int(stmt, 3) != 0,
            description: kboot_ddd::clip(ds[..], 255), version: kboot_orm::sqlite_col_int(stmt, 5),
            created_at_ms: kboot_orm::sqlite_col_int(stmt, 6),
        });
    }
    return kboot_ddd::ok_err();
}

fn qry_get_priority_class(db: const kboot_orm::Db&, name: const u8[:], out: PriorityClassRecord&) -> bool, kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,name,value,global_default,description,version,created_at_ms FROM k3s_priority_classes WHERE name=?");
    if kboot_ddd::is_err(perr) { return false, perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    var id: u8[>..] = []; col_s(stmt, 0, id);
    var nm: u8[>..] = []; col_s(stmt, 1, nm);
    var ds: u8[>..] = []; col_s(stmt, 4, ds);
    out = PriorityClassRecord {
        id: kboot_ddd::clip(id[..], 63), name: kboot_ddd::clip(nm[..], 63),
        value: kboot_orm::sqlite_col_int(stmt, 2), global_default: kboot_orm::sqlite_col_int(stmt, 3) != 0,
        description: kboot_ddd::clip(ds[..], 255), version: kboot_orm::sqlite_col_int(stmt, 5),
        created_at_ms: kboot_orm::sqlite_col_int(stmt, 6),
    };
    return true, kboot_ddd::ok_err();
}

fn cmd_delete_priority_class(db: const kboot_orm::Db&, name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_priority_classes WHERE name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_not_found("priorityclass", name);
    }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

struct IngressClassRecord {
    id: u8[..63] = "",
    name: u8[..63] = "",
    controller: u8[..127] = "",
    is_default: bool = false,
    version: i64 = 1,
    created_at_ms: i64 = 0,
}

fn cmd_upsert_ingress_class(db: const kboot_orm::Db&, name: const u8[:], controller: const u8[:],
                            is_def: bool, out: IngressClassRecord&) -> kboot_ddd::DomainError {
    if name.len == 0 || name.len > 63 { return kboot_ddd::err_validation("name", "invalid IngressClass name"); }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now = kboot_ddd::now_ms();
    let uid = kboot_ddd::aggregate_create("ic").id;
    let eff_c: const u8[:] = if controller.len > 0 { controller } else { "traefik.io/ingress-controller" };
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_ingress_classes (id,name,controller,is_default,rv,version,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?,1,?,?) ON CONFLICT(name) DO UPDATE SET controller=excluded.controller,is_default=excluded.is_default,rv=excluded.rv,version=version+1,updated_at_ms=excluded.updated_at_ms");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, uid[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, eff_c);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, if is_def { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, now);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, now);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("ic_write", "failed writing IngressClass"); }
    let _, _ = qry_get_ingress_class(db, name, out);
    return kboot_ddd::ok_err();
}

fn qry_list_ingress_classes(db: const kboot_orm::Db&, out: IngressClassRecord[>..]&) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,name,controller,is_default,version,created_at_ms FROM k3s_ingress_classes ORDER BY name ASC");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; col_s(stmt, 0, id);
        var nm: u8[>..] = []; col_s(stmt, 1, nm);
        var ct: u8[>..] = []; col_s(stmt, 2, ct);
        out.push(IngressClassRecord {
            id: kboot_ddd::clip(id[..], 63), name: kboot_ddd::clip(nm[..], 63),
            controller: kboot_ddd::clip(ct[..], 127), is_default: kboot_orm::sqlite_col_int(stmt, 3) != 0,
            version: kboot_orm::sqlite_col_int(stmt, 4), created_at_ms: kboot_orm::sqlite_col_int(stmt, 5),
        });
    }
    return kboot_ddd::ok_err();
}

fn qry_get_ingress_class(db: const kboot_orm::Db&, name: const u8[:], out: IngressClassRecord&) -> bool, kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,name,controller,is_default,version,created_at_ms FROM k3s_ingress_classes WHERE name=?");
    if kboot_ddd::is_err(perr) { return false, perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    var id: u8[>..] = []; col_s(stmt, 0, id);
    var nm: u8[>..] = []; col_s(stmt, 1, nm);
    var ct: u8[>..] = []; col_s(stmt, 2, ct);
    out = IngressClassRecord {
        id: kboot_ddd::clip(id[..], 63), name: kboot_ddd::clip(nm[..], 63),
        controller: kboot_ddd::clip(ct[..], 127), is_default: kboot_orm::sqlite_col_int(stmt, 3) != 0,
        version: kboot_orm::sqlite_col_int(stmt, 4), created_at_ms: kboot_orm::sqlite_col_int(stmt, 5),
    };
    return true, kboot_ddd::ok_err();
}

fn cmd_delete_ingress_class(db: const kboot_orm::Db&, name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_ingress_classes WHERE name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_not_found("ingressclass", name);
    }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

struct ApiServiceRecord {
    id: u8[..63] = "",
    name: u8[..127] = "",
    group_name: u8[..63] = "",
    api_version: u8[..31] = "v1",
    service_ns: u8[..63] = "",
    service_name: u8[..63] = "",
    service_port: i64 = 443,
    group_priority: i64 = 100,
    version_priority: i64 = 100,
    ca_bundle_b64: u8[..4095] = "",
    insecure_skip_tls_verify: bool = false,
    version: i64 = 1,
    created_at_ms: i64 = 0,
}

fn cmd_upsert_api_service(db: const kboot_orm::Db&, name: const u8[:], grp: const u8[:], ver: const u8[:],
                          sns: const u8[:], snm: const u8[:], sport: i64, gprio: i64, vprio: i64,
                          out: ApiServiceRecord&, ca_bundle_b64: const u8[:] = "",
                          insecure_skip_tls_verify: bool = false) -> kboot_ddd::DomainError {
    if name.len == 0 || name.len > 127 { return kboot_ddd::err_validation("name", "invalid APIService name"); }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now = kboot_ddd::now_ms();
    let uid = kboot_ddd::aggregate_create("as").id;
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_api_services (id,name,group_name,api_version,service_ns,service_name,service_port,group_priority,version_priority,ca_bundle_b64,insecure_skip_tls_verify,rv,version,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1,?,?) ON CONFLICT(name) DO UPDATE SET group_name=excluded.group_name,api_version=excluded.api_version,service_ns=excluded.service_ns,service_name=excluded.service_name,service_port=excluded.service_port,group_priority=excluded.group_priority,version_priority=excluded.version_priority,ca_bundle_b64=excluded.ca_bundle_b64,insecure_skip_tls_verify=excluded.insecure_skip_tls_verify,rv=excluded.rv,version=version+1,updated_at_ms=excluded.updated_at_ms");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, uid[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, grp);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, if ver.len > 0 { ver } else { "v1" });
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, sns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, snm);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, if sport > 0 { sport } else { 443 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, if gprio > 0 { gprio } else { 100 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, if vprio > 0 { vprio } else { 100 });
    let _ = kboot_orm::sqlite_bind_text(stmt, 10, ca_bundle_b64);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, if insecure_skip_tls_verify { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 12, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 13, now);
    let _ = kboot_orm::sqlite_bind_int(stmt, 14, now);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("as_write", "failed writing APIService"); }
    let _, _ = qry_get_api_service(db, name, out);
    return kboot_ddd::ok_err();
}

fn qry_list_api_services(db: const kboot_orm::Db&, out: ApiServiceRecord[>..]&) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,name,group_name,api_version,service_ns,service_name,service_port,group_priority,version_priority,version,created_at_ms,ca_bundle_b64,insecure_skip_tls_verify FROM k3s_api_services ORDER BY name ASC");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; col_s(stmt, 0, id);
        var nm: u8[>..] = []; col_s(stmt, 1, nm);
        var gr: u8[>..] = []; col_s(stmt, 2, gr);
        var vr: u8[>..] = []; col_s(stmt, 3, vr);
        var sn: u8[>..] = []; col_s(stmt, 4, sn);
        var sm: u8[>..] = []; col_s(stmt, 5, sm);
        var cab: u8[>..] = []; col_s(stmt, 11, cab);
        out.push(ApiServiceRecord {
            id: kboot_ddd::clip(id[..], 63), name: kboot_ddd::clip(nm[..], 127),
            group_name: kboot_ddd::clip(gr[..], 63), api_version: kboot_ddd::clip(vr[..], 31),
            service_ns: kboot_ddd::clip(sn[..], 63), service_name: kboot_ddd::clip(sm[..], 63),
            service_port: kboot_orm::sqlite_col_int(stmt, 6), group_priority: kboot_orm::sqlite_col_int(stmt, 7),
            version_priority: kboot_orm::sqlite_col_int(stmt, 8),
            ca_bundle_b64: kboot_ddd::clip(cab[..], 4095),
            insecure_skip_tls_verify: kboot_orm::sqlite_col_int(stmt, 12) != 0,
            version: kboot_orm::sqlite_col_int(stmt, 9),
            created_at_ms: kboot_orm::sqlite_col_int(stmt, 10),
        });
    }
    return kboot_ddd::ok_err();
}

fn qry_get_api_service(db: const kboot_orm::Db&, name: const u8[:], out: ApiServiceRecord&) -> bool, kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,name,group_name,api_version,service_ns,service_name,service_port,group_priority,version_priority,version,created_at_ms,ca_bundle_b64,insecure_skip_tls_verify FROM k3s_api_services WHERE name=?");
    if kboot_ddd::is_err(perr) { return false, perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    var id: u8[>..] = []; col_s(stmt, 0, id);
    var nm: u8[>..] = []; col_s(stmt, 1, nm);
    var gr: u8[>..] = []; col_s(stmt, 2, gr);
    var vr: u8[>..] = []; col_s(stmt, 3, vr);
    var sn: u8[>..] = []; col_s(stmt, 4, sn);
    var sm: u8[>..] = []; col_s(stmt, 5, sm);
    var cab: u8[>..] = []; col_s(stmt, 11, cab);
    out = ApiServiceRecord {
        id: kboot_ddd::clip(id[..], 63), name: kboot_ddd::clip(nm[..], 127),
        group_name: kboot_ddd::clip(gr[..], 63), api_version: kboot_ddd::clip(vr[..], 31),
        service_ns: kboot_ddd::clip(sn[..], 63), service_name: kboot_ddd::clip(sm[..], 63),
        service_port: kboot_orm::sqlite_col_int(stmt, 6), group_priority: kboot_orm::sqlite_col_int(stmt, 7),
        version_priority: kboot_orm::sqlite_col_int(stmt, 8),
        ca_bundle_b64: kboot_ddd::clip(cab[..], 4095),
        insecure_skip_tls_verify: kboot_orm::sqlite_col_int(stmt, 12) != 0,
        version: kboot_orm::sqlite_col_int(stmt, 9),
        created_at_ms: kboot_orm::sqlite_col_int(stmt, 10),
    };
    return true, kboot_ddd::ok_err();
}

fn cmd_delete_api_service(db: const kboot_orm::Db&, name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_api_services WHERE name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_not_found("apiservice", name);
    }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

struct RuntimeClassRecord {
    id: u8[..63] = "",
    name: u8[..253] = "",
    handler: u8[..63] = "krun",
    version: i64 = 1,
    created_at_ms: i64 = 0,
}

fn cmd_upsert_runtime_class(db: const kboot_orm::Db&, name: const u8[:], handler: const u8[:],
                            out: RuntimeClassRecord&) -> kboot_ddd::DomainError {
    if !cluster_ctx::dns_subdomain_valid(name) { return kboot_ddd::err_validation("name", "invalid RuntimeClass name"); }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now = kboot_ddd::now_ms();
    let uid = kboot_ddd::aggregate_create("rc").id;
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_runtime_classes (id,name,handler,rv,version,created_at_ms,updated_at_ms) VALUES (?,?,?,?,1,?,?) ON CONFLICT(name) DO UPDATE SET handler=excluded.handler,rv=excluded.rv,version=version+1,updated_at_ms=excluded.updated_at_ms");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, uid[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, if handler.len > 0 { handler } else { "krun" });
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, now);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, now);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("rc_write", "failed writing RuntimeClass"); }
    let _, _ = qry_get_runtime_class(db, name, out);
    return kboot_ddd::ok_err();
}

fn qry_list_runtime_classes(db: const kboot_orm::Db&, out: RuntimeClassRecord[>..]&) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,name,handler,version,created_at_ms FROM k3s_runtime_classes ORDER BY name ASC");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; col_s(stmt, 0, id);
        var nm: u8[>..] = []; col_s(stmt, 1, nm);
        var hn: u8[>..] = []; col_s(stmt, 2, hn);
        out.push(RuntimeClassRecord {
            id: kboot_ddd::clip(id[..], 63), name: kboot_ddd::clip(nm[..], 253),
            handler: kboot_ddd::clip(hn[..], 63), version: kboot_orm::sqlite_col_int(stmt, 3),
            created_at_ms: kboot_orm::sqlite_col_int(stmt, 4),
        });
    }
    return kboot_ddd::ok_err();
}

fn qry_get_runtime_class(db: const kboot_orm::Db&, name: const u8[:], out: RuntimeClassRecord&) -> bool, kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT id,name,handler,version,created_at_ms FROM k3s_runtime_classes WHERE name=?");
    if kboot_ddd::is_err(perr) { return false, perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false, kboot_ddd::ok_err(); }
    var id: u8[>..] = []; col_s(stmt, 0, id);
    var nm: u8[>..] = []; col_s(stmt, 1, nm);
    var hn: u8[>..] = []; col_s(stmt, 2, hn);
    out = RuntimeClassRecord {
        id: kboot_ddd::clip(id[..], 63), name: kboot_ddd::clip(nm[..], 253),
        handler: kboot_ddd::clip(hn[..], 63), version: kboot_orm::sqlite_col_int(stmt, 3),
        created_at_ms: kboot_orm::sqlite_col_int(stmt, 4),
    };
    return true, kboot_ddd::ok_err();
}

fn cmd_delete_runtime_class(db: const kboot_orm::Db&, name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_runtime_classes WHERE name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_not_found("runtimeclass", name);
    }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}

// Commit the API document, its revision and any typed projection together.
fn cmd_create_document(db: const kboot_orm::Db&, gvk: const u8[:], api_ver: const u8[:],
                       kind: const u8[:], ns: const u8[:], body: const u8[:],
                       out: u8[>..]&) -> kboot_ddd::DomainError {
    let own_tx, begin_err = schema::tx_begin(db);
    if kboot_ddd::is_err(begin_err) { return begin_err; }
    var committed = false;
    defer { if !committed { schema::tx_rollback(db, own_tx); out.clear(); } }
    let err = generic_store::cmd_create(db,gvk,api_ver,kind,ns,body,out);
    if kboot_ddd::is_err(err) { return err; }
    if gvk == "node.k8s.io/v1/runtimeclasses" || gvk == "storage.k8s.io/v1/storageclasses" {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(out[..],nodes,buf);
        if perr.len > 0 || !root { return kboot_ddd::err_infra("document_parse","invalid stored document"); }
        let meta = json::member(root,"metadata");
        let name = generic_store::jstr(meta,"name");
        if gvk == "node.k8s.io/v1/runtimeclasses" {
            var rc = RuntimeClassRecord { .. };
            let re = cmd_upsert_runtime_class(db,name,generic_store::jstr(root,"handler"),rc);
            if kboot_ddd::is_err(re) { return re; }
        } else {
            var sc = StorageClassRecord { .. };
            let is_def = generic_store::jstr(json::member(meta,"annotations"),"storageclass.kubernetes.io/is-default-class") == "true";
            let se = cmd_upsert_storage_class(db,name,generic_store::jstr(root,"provisioner"),
                generic_store::jstr(root,"reclaimPolicy"),generic_store::jstr(root,"volumeBindingMode"),is_def,sc);
            if kboot_ddd::is_err(se) { return se; }
        }
    }
    let ce = schema::tx_commit(db, own_tx);
    committed = !kboot_ddd::is_err(ce);
    return ce;
}

fn cmd_upsert_storage_class(db: const kboot_orm::Db&, name: const u8[:], provisioner: const u8[:],
                            reclaim: const u8[:], bind_mode: const u8[:], is_def: bool,
                            out: StorageClassRecord&) -> kboot_ddd::DomainError {
    if !cluster_ctx::dns_subdomain_valid(name) { return kboot_ddd::err_validation("name", "invalid StorageClass name"); }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now = kboot_ddd::now_ms();
    let uid = kboot_ddd::aggregate_create("sc").id;
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_storage_classes (id,name,provisioner,reclaim_policy,volume_binding_mode,is_default,rv,version,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?,?,?,1,?,?) ON CONFLICT(name) DO UPDATE SET provisioner=excluded.provisioner,reclaim_policy=excluded.reclaim_policy,volume_binding_mode=excluded.volume_binding_mode,is_default=excluded.is_default,rv=excluded.rv,version=version+1,updated_at_ms=excluded.updated_at_ms");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, uid[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, if provisioner.len > 0 { provisioner } else { "rancher.io/local-path" });
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, if reclaim.len > 0 { reclaim } else { "Delete" });
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, if bind_mode.len > 0 { bind_mode } else { "WaitForFirstConsumer" });
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, if is_def { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, now);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, now);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("sc_write", "failed writing StorageClass"); }
    var scs: StorageClassRecord[>..] = [];
    let _ = qry_list_storage_classes(db, scs);
    for i in scs.len { if scs[i].name[..] == name { out = scs[i]; break; } }
    return kboot_ddd::ok_err();
}

fn cmd_delete_storage_class(db: const kboot_orm::Db&, name: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_storage_classes WHERE name=?");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        return kboot_ddd::err_not_found("storageclass", name);
    }
    let _, _ = schema::next_rv(db);
    return kboot_ddd::ok_err();
}
