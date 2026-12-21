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

fn format_endpoints(ep: const apiserver_service::EndpointRecord&, addresses: const u8[:], out: u8[>..]&) {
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
            var grp_ports: u8[..1023][>..] = [];
            var grp_addrs: u8[..4095][>..] = [];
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
                var a_clean: u8[>..] = [];
                write_addr_without_ports(it, a_clean);
                if gidx < 0 {
                    var pk_c: u8[..1023] = "";
                    let pkn = if pkey.len > 1023 { 1023 } else { pkey.len };
                    pk_c.append(pkey[..pkn]);
                    grp_ports.push(pk_c);
                    var ga_c: u8[..4095] = "";
                    let gan = if a_clean.len > 4095 { 4095 } else { a_clean.len };
                    ga_c.append(a_clean[..gan]);
                    grp_addrs.push(ga_c);
                } else if grp_addrs[gidx].len + 1 + a_clean.len <= 4095 {
                    grp_addrs[gidx].push(',');
                    grp_addrs[gidx].append(a_clean[..]);
                }
                it .= it.next;
            }
            for gi in grp_ports.len {
                if gi > 0 { out.push(','); }
                out.append("{\"addresses\":[");
                out.append(grp_addrs[gi][..]);
                out.append("],\"ports\":");
                out.append(grp_ports[gi][..]);
                out.push('}');
            }
            out.append("]}");
            return;
        }
    }
    out.append("{\"addresses\":");
    out.append(raw_addrs);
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
