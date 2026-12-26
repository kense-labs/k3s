// Stream authoritative specs without hydrating full API records or sorting.
// An allow is provisional until the complete namespace scan succeeds.
namespace network_policy_store;

import std;
import kboot_orm;
import kboot_ddd;
import src.domain.enterprise_ctx;

fn load_ns_doc(db: const kboot_orm::Db&, ns: const u8[:], out: u8[>..]&) {
    out.clear();
    if ns.len == 0 { out.append("{}"); return; }
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='core/v1/namespaces_ov' AND namespace='' AND name=?");
    if kboot_ddd::is_err(err) { out.append("{}"); return; }
    defer kboot_orm::sqlite_finalize(st);
    if kboot_orm::sqlite_bind_text(st, 1, ns) == 0 && kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        if kboot_orm::sqlite_col_text(st, 0, out) == 1 && out.len > 1 { return; }
    }
    out.clear();
    out.append("{}");
}

fn allows(db: const kboot_orm::Db&, ns: const u8[:], labels: const u8[:], port: i32,
          peer_ns: const u8[:], egress: bool, peer_ip: const u8[:], peer_labels: const u8[:], udp: bool = false) -> bool {
    if ns.len == 0 { return false; }
    var peer_ns_doc: u8[>..] = [];
    load_ns_doc(db, peer_ns, peer_ns_doc);
    let stmt, err = kboot_orm::db_prepare(db,"SELECT spec_json FROM k3s_network_policies WHERE namespace=?");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,ns) != 0 { return false; }
    var spec: u8[>..] = [];
    var isolated = false;
    var allowed = false;
    loop {
        let rc = kboot_orm::sqlite_step(stmt);
        if rc != kboot_orm::SQLITE_ROW {
            return enterprise_ctx::policy_scan_allows(rc == kboot_orm::SQLITE_DONE,isolated,allowed);
        }
        spec.clear();
        if kboot_orm::sqlite_col_text(stmt,0,spec) != 1 { return false; }
        var selected = false;
        var valid = false;
        let hit = enterprise_ctx::netpol_eval_spec(spec[..],labels,port,peer_ns,selected,valid,egress,peer_ip,peer_labels,udp,peer_ns_doc[..],ns);
        if !valid { return false; }
        if selected {
            isolated = true;
            if hit { allowed = true; }
        }
    }
}

// Keep the destination read open until both policy scans have finished,
// so all statements on the connection see one SQLite read snapshot.
fn flow_allowed(db: const kboot_orm::Db&, uid: const u8[:], port: i32,
                src_ip: const u8[:], udp: bool) -> bool {
    if uid.len == 0 || port <= 0 || port > 65535 { return false; }
    let dst, err = kboot_orm::db_prepare(db,"SELECT namespace,labels_json,pod_ip FROM k3s_pods WHERE id=? AND phase='Running' AND deletion_timestamp_ms=0");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(dst);
    var ns: u8[>..] = []; var labels: u8[>..] = []; var ip: u8[>..] = [];
    if kboot_orm::sqlite_bind_text(dst,1,uid) != 0 || kboot_orm::sqlite_step(dst) != kboot_orm::SQLITE_ROW ||
       kboot_orm::sqlite_col_text(dst,0,ns) != 1 || ns.len == 0 ||
       kboot_orm::sqlite_col_text(dst,1,labels) != 1 || labels.len == 0 ||
       kboot_orm::sqlite_col_text(dst,2,ip) != 1 || ip.len == 0 { return false; }
    return destination_allowed(db,ns[..],labels[..],ip[..],port,src_ip,udp) &&
        kboot_orm::sqlite_step(dst) == kboot_orm::SQLITE_DONE;
}

// Call while the destination cursor is positioned on the live Pod. Never
// borrow the labels of an unrelated Pod on the same node or in the same namespace.
fn destination_allowed(db: const kboot_orm::Db&, ns: const u8[:], labels: const u8[:],
                       ip: const u8[:], port: i32, src_ip: const u8[:], udp: bool) -> bool {
    if port <= 0 || port > 65535 || ns.len == 0 || labels.len == 0 || ip.len == 0 { return false; }
    var src_ns: u8[>..] = []; var src_labels: u8[>..] = [];
    if src_ip.len > 0 {
        let src, se = kboot_orm::db_prepare(db,"SELECT namespace,labels_json FROM k3s_pods WHERE pod_ip=? AND phase='Running' AND deletion_timestamp_ms=0");
        if kboot_ddd::is_err(se) { return false; }
        defer kboot_orm::sqlite_finalize(src);
        if kboot_orm::sqlite_bind_text(src,1,src_ip) != 0 { return false; }
        let rc = kboot_orm::sqlite_step(src);
        if rc == kboot_orm::SQLITE_ROW {
            if kboot_orm::sqlite_col_text(src,0,src_ns) != 1 || src_ns.len == 0 ||
               kboot_orm::sqlite_col_text(src,1,src_labels) != 1 || src_labels.len == 0 ||
               kboot_orm::sqlite_step(src) != kboot_orm::SQLITE_DONE { return false; }
        } else if rc != kboot_orm::SQLITE_DONE { return false; }
    }
    // Never spoof "kube-system" for unresolved/external sources; keep peer_ns empty for non-Pod callers.
    let from_ns: const u8[:] = src_ns[..];
    let ingress = allows(db,ns,labels,port,from_ns,false,src_ip,src_labels[..],udp);
    let pod_source = src_ns.len > 0;
    let egress = ingress && pod_source && allows(db,src_ns[..],src_labels[..],port,ns,true,ip,labels,udp);
    return enterprise_ctx::policy_flow_allowed(ingress,pod_source,egress);
}
