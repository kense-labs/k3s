namespace service_routes;

import std;
import os;
import json;
import kboot_auth;
import kboot_ddd;
import kboot_orm;
import src.domain.config_ctx;
import src.domain.runtime_ctx;
import src.domain.workload_ctx;
import src.infrastructure.cri_runtime;
import src.infrastructure.tls_pki;
import src.application.apiserver_service;
import src.application.controller_service;
import src.application.generic_store;

// Managed krun only. knix resolves remote addresses as <network>/<ip hex>/[tu]<port>.
// Pin a public listener to the immutable sandbox generation, not its reusable IP.
struct Route {
    dir: u8[..63] = "",
    key: u8[..7] = "",
    target: u8[..63] = "",
}

fn sandbox(rt: const cri_runtime::RuntimeClient&, pod: const workload_ctx::PodAggregate&, path: u8[>..]&) -> bool {
    var st = runtime_ctx::ContainerState { .. };
    var info: u8[>..] = [];
    let ok, err = cri_runtime::inspect_with_info(rt,pod.runtime_container_id[..],pod.meta.id[..],pod.node_name[..],st,true,info,pod.node_uid[..]);
    if !ok || kboot_ddd::is_err(err) || !st.running || st.ip_address[..] != pod.pod_ip[..] { return false; }
    var r = json::reader(info[..]); var scratch: u8[>..] = [];
    let dir = json::read_string(r,scratch);
    if !json::finish(r) || dir.len != 79 || dir[..14] != "/tmp/knix-pod-" || dir[38] != '/' || dir[47..] != st.sandbox_id[..] { return false; }
    for i in dir.len {
        if i < 14 || i == 38 { continue; }
        let c = dir[i];
        if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') { return false; }
    }
    var ip: u8[4] = [0;4]; var hex: u8[>..] = [];
    if !tls_pki::parse_ipv4(pod.pod_ip[..],ip[..]) { return false; }
    kboot_auth::hex_encode(ip[..],hex);
    if hex[..] != dir[39..47] || stat_kind(dir[..38],false) != 2 || stat_kind(dir,false) != 2 { return false; }
    path.append(dir);
    return true;
}

fn add(routes: Route[>..]&, dir: const u8[:], generation: const u8[:], proto: const u8[:], port: i64, target: i64) {
    if port < 1 || port > 65535 || target < 1 || target > 65535 || (proto != "UDP" && proto != "TCP") { return; }
    let kind = if proto == "UDP" { "u" } else { "t" };
    routes.push(Route { dir: dir, key: str(kind,port)[..], target: str("../",generation,"/",kind,target)[..] });
}

fn collect(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&, node: const u8[:], routes: Route[>..]&) -> bool {
    // Disable bare knix symlinks whenever ANY NetworkPolicy exists so all ClusterIP
    // traffic flows through the NetPol-enforcing overlay bridge (eliminates NetPol bypass
    // and 1->2 scale-up VIP directory/symlink collisions).
    {
        let np_st, np_err = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_network_policies LIMIT 1");
        if !kboot_ddd::is_err(np_err) {
            let has_np = kboot_orm::sqlite_step(np_st) == kboot_orm::SQLITE_ROW;
            kboot_orm::sqlite_finalize(np_st);
            if has_np { return true; }
        }
    }
    var services: config_ctx::ServiceAggregate[>..] = [];
    var pods: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_services(db,"",services)) { return false; }
    // Load candidates lazily. A successful empty snapshot retires old routes;
    // a failed query leaves the last known routes intact.
    for i in services.len {
        let svc = services[i];
        var ip: u8[4] = [0;4]; var hex: u8[>..] = [];
        if svc.service_type[..] == "ExternalName" || !tls_pki::parse_ipv4(svc.cluster_ip[..],ip[..]) ||
           config_ctx::service_slot(svc.cluster_ip[..],ip[..]) <= 0 { continue; }
        if pods.len == 0 {
            if kboot_ddd::is_err(apiserver_service::qry_endpoint_pods(db,kboot_ddd::now_ms(),pods)) { return false; }
            if pods.len == 0 { return true; }
        }
        kboot_auth::hex_encode(ip[..],hex);
        var smeta: u8[>..] = [];
        let has_smeta, _ = generic_store::qry_get(db, "_internal/svc-meta", svc.ns[..], svc.name[..], smeta);
        var sm_nodes: json::Node[>..] = []; var sm_buf: u8[>..] = [];
        var full_sel: json::Node? = null;
        var bypass_symlink = false;
        if has_smeta && smeta.len > 2 {
            let smr, sme = json::parse(smeta[..], sm_nodes, sm_buf);
            if sme.len == 0 && smr {
                let sp_n = json::member(smr, "spec");
                let sn = json::member(sp_n, "selector");
                if sn && sn.first { full_sel .= sn; }
                let saff, sok = json::as_string(json::member(sp_n, "sessionAffinity"));
                let pnr, pok = json::as_bool(json::member(sp_n, "publishNotReadyAddresses"));
                if (sok && saff == "ClientIP") || (pok && pnr) { bypass_symlink = true; }
            }
        }
        if bypass_symlink || svc.internal_traffic_policy[..] == "Local" { continue; }
        // Yield Services that have remote-node Pods OR >1 local Pod to the overlay mesh bridge
        // so round-robin load-balancing distributes across ALL ready Pods (multi-label aware).
        var has_remote = false;
        var local_cnt: i64 = 0;
        var single_local_idx: i64 = -1;
        for j in pods.len {
            let p = pods[j];
            if p.ns[..] != svc.ns[..] { continue; }
            let matched = if full_sel { controller_service::selector_map_matches(p.labels_json[..], full_sel) }
                          else { controller_service::label_matches(p.labels_json[..], svc.selector_key[..], svc.selector_val[..]) };
            if !matched { continue; }
            if p.node_name[..] != node {
                has_remote = true;
                break;
            }
            local_cnt += 1;
            single_local_idx = j;
        }
        if has_remote || local_cnt != 1 || single_local_idx < 0 { continue; }
        let p = pods[single_local_idx];
        var path: u8[>..] = [];
        if !sandbox(rt,p,path) { continue; }
        let dir = str(path[..39],hex[..]);
        if svc.ports_json.len == 0 {
            add(routes,dir[..],path[39..],"TCP",svc.port,svc.target_port);
        } else {
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let ports, err = json::parse(svc.ports_json[..],nodes,buf);
            if err.len > 0 || !ports { return false; }
            var cur = ports.first;
            while cur {
                let proto, _ = json::as_string(json::member(cur,"protocol"));
                let port, _ = json::as_i64(json::member(cur,"port"));
                let target, _ = json::as_i64(json::member(cur,"targetPort"));
                add(routes,dir[..],path[39..],proto,port,target);
                cur .= cur.next;
            }
        }
    }
    return true;
}

fn retire(route: const Route&) {
    if stat_kind(route.dir[..],false) != 2 { return; }
    let path = str(route.dir[..],"/",route.key[..]);
    var target: u8[>..] = [];
    if readlink(path[..],target) && target[..] == route.target[..] {
        let _ = delete_file(path[..]);
        let _ = delete_dir(route.dir[..]);
    }
}

fn sync(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&, node: const u8[:], active: Route[>..]&) {
    var wanted: Route[>..] = [];
    if !collect(db,rt,node,wanted) { return; }
    for i in active.len {
        var keep = false;
        for j in wanted.len {
            if active[i].dir[..] == wanted[j].dir[..] && active[i].key[..] == wanted[j].key[..] && active[i].target[..] == wanted[j].target[..] { keep = true; break; }
        }
        if !keep { retire(active[i]); }
    }
    active.clear();
    for i in wanted.len {
        let route = wanted[i];
        let kind = stat_kind(route.dir[..],false);
        if kind == 0 {
            if !make_dir(route.dir[..]) || stat_kind(route.dir[..],false) != 2 { continue; }
        } else if kind != 2 { continue; }
        let path = str(route.dir[..],"/",route.key[..]);
        var target: u8[>..] = [];
        if readlink(path[..],target) && target[..] == route.target[..] || symlink(route.target[..],path[..]) { active.push(route); }
    }
}
