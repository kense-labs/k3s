// Shared v1 representation for API responses and local Service discovery.
namespace endpoint_view;
import std;
import json;
import src.application.apiserver_service;

fn append_extended_ports(raw: const u8[:], table: bool, out: u8[>..]&) {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let arr, err = json::parse(raw,nodes,buf);
    if err.len > 0 || !arr { return; }
    var cur = arr.first;
    while cur {
        let protocol, _ = json::as_string(json::member(cur,"protocol"));
        let name, _ = json::as_string(json::member(cur,"name"));
        let port, _ = json::as_i64(json::member(cur,if table { "port" } else { "targetPort" }));
        if table { format(out,port,"/",protocol); }
        else {
            out.append("{\"name\":"); json::format_string(out,name);
            out.append(",\"protocol\":"); json::format_string(out,protocol);
            format(out,",\"port\":",port,"}");
        }
        cur .= cur.next;
        if cur { out.push(','); }
    }
}

recursive fn write_addr_without_ports(node: json::Node?, out: u8[>..]&) {
    guard node else { return; }
    out.push('{');
    var f .= node.first;
    var first = true;
    while f {
        if f.key != "ports" {
            if !first { out.push(','); }
            first = false;
            json::format_string(out, f.key);
            out.push(':');
            match f.val {
                Str => { let s, _ = json::as_string(f); json::format_string(out, s); },
                Bool => { let b, _ = json::as_bool(f); out.append(if b { "true" } else { "false" }); },
                Null => { out.append("null"); },
                Obj => { write_addr_without_ports(f, out); },
                Arr => {
                    out.push('[');
                    var e .= f.first;
                    var ef = true;
                    while e {
                        if !ef { out.push(','); }
                        ef = false;
                        write_addr_without_ports(e, out);
                        e .= e.next;
                    }
                    out.push(']');
                },
                _ => { let v, _ = json::as_i64(f); format(out, v); },
            }
        }
        f .= f.next;
    }
    out.push('}');
}

fn write_ports_array(pnode: json::Node?, out: u8[>..]&) {
    out.push('[');
    if pnode {
        var cur .= pnode.first;
        var first = true;
        while cur {
            if !first { out.push(','); }
            first = false;
            let pnm, _ = json::as_string(json::member(cur, "name"));
            let pproto_r, pproto_ok = json::as_string(json::member(cur, "protocol"));
            let pproto: const u8[:] = if pproto_ok && pproto_r.len > 0 { pproto_r } else { "TCP" };
            let pv, _ = json::as_i64(json::member(cur, "port"));
            out.append("{\"name\":"); json::format_string(out, pnm);
            out.append(",\"protocol\":"); json::format_string(out, pproto);
            format(out, ",\"port\":", pv, "}");
            cur .= cur.next;
        }
    }
    out.push(']');
}

fn format_endpoints(ep: const apiserver_service::EndpointRecord&, addresses: const u8[:], out: u8[>..]&, not_ready: const u8[:] = "") {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Endpoints\",\"metadata\":{\"name\":");
    json::format_string(out, ep.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, ep.ns[..]);
    format(out, ",\"resourceVersion\":\"", ep.version, "\"},\"subsets\":[");
    let raw_addrs = addresses[ep.address_start..ep.address_end];
    if find(raw_addrs, "\"ports\":[") >= 0 {
        var an: json::Node[>..] = []; var ab: u8[>..] = [];
        let arr, aerr = json::parse(raw_addrs, an, ab);
        if aerr.len == 0 && arr && arr.first {
            // Unbounded multi-group subset builder (no 4095-byte per-group truncation limit).
            var grp_ports: u8[..1023][>..] = [];
            var item_grp: i64[>..] = [];
            var item_clean: u8[>..] = [];
            var item_starts: i64[>..] = [];
            var item_ends: i64[>..] = [];
            var it .= arr.first;
            while it {
                var pkey: u8[>..] = [];
                let pn = json::member(it, "ports");
                if pn && pn.first {
                    write_ports_array(pn, pkey);
                } else {
                    pkey.push('[');
                    if ep.ports_json.len > 0 { append_extended_ports(ep.ports_json[..], false, pkey); }
                    else {
                        pkey.append("{\"port\":"); format(pkey, ep.port);
                        if ep.port_name.len > 0 { pkey.append(",\"name\":"); json::format_string(pkey, ep.port_name[..]); }
                        pkey.append(",\"protocol\":\"TCP\"}");
                    }
                    pkey.push(']');
                }
                var gidx: i64 = -1;
                for gi in grp_ports.len {
                    if grp_ports[gi][..] == pkey[..] { gidx = gi; break; }
                }
                if gidx < 0 {
                    var pk_c: u8[..1023] = "";
                    let pkn = if pkey.len > 1023 { 1023 } else { pkey.len };
                    pk_c.append(pkey[..pkn]);
                    gidx = grp_ports.len;
                    grp_ports.push(pk_c);
                }
                item_grp.push(gidx);
                item_starts.push(item_clean.len);
                write_addr_without_ports(it, item_clean);
                item_ends.push(item_clean.len);
                it .= it.next;
            }
            for gi in grp_ports.len {
                if gi > 0 { out.push(','); }
                out.append("{\"addresses\":[");
                var first_a = true;
                for ii in item_grp.len {
                    if item_grp[ii] != gi { continue; }
                    if !first_a { out.push(','); }
                    first_a = false;
                    out.append(item_clean[item_starts[ii]..item_ends[ii]]);
                }
                out.append("]");
                if gi == 0 && not_ready.len > 2 {
                    out.append(",\"notReadyAddresses\":");
                    out.append(not_ready);
                }
                out.append(",\"ports\":");
                out.append(grp_ports[gi][..]);
                out.push('}');
            }
            out.append("]}");
            return;
        }
    }
    out.append("{\"addresses\":");
    out.append(raw_addrs);
    if not_ready.len > 2 {
        out.append(",\"notReadyAddresses\":");
        out.append(not_ready);
    }
    out.append(",\"ports\":[");
    if ep.ports_json.len > 0 { append_extended_ports(ep.ports_json[..],false,out); }
    else {
        out.append("{\"port\":"); format(out, ep.port);
        if ep.port_name.len > 0 { out.append(",\"name\":"); json::format_string(out, ep.port_name[..]); }
        out.append(",\"protocol\":\"TCP\"}");
    }
    out.append("]}]}");
}

fn format_endpoints_list(items: const apiserver_service::EndpointRecord[:], addresses: const u8[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"EndpointsList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_endpoints(items[i], addresses, out);
    }
    out.append("]}");
}
