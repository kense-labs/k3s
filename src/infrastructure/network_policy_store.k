// Stream authoritative specs without hydrating full API records or sorting.
// An allow is provisional until the complete namespace scan succeeds.
namespace network_policy_store;

import std;
import kboot_orm;
import kboot_ddd;
import src.domain.enterprise_ctx;

fn allows(db: const kboot_orm::Db&, ns: const u8[:], labels: const u8[:], port: i32,
          peer_ns: const u8[:], egress: bool, peer_ip: const u8[:], peer_labels: const u8[:]) -> bool {
    if ns.len == 0 { return false; }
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
        let hit = enterprise_ctx::netpol_eval_spec(spec[..],labels,port,peer_ns,selected,valid,egress,peer_ip,peer_labels);
        if !valid { return false; }
        if selected {
            isolated = true;
            if hit { allowed = true; }
        }
    }
}
