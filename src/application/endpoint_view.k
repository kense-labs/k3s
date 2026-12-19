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

fn format_endpoints(ep: const apiserver_service::EndpointRecord&, addresses: const u8[:], out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Endpoints\",\"metadata\":{\"name\":");
    json::format_string(out, ep.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, ep.ns[..]);
    format(out, ",\"resourceVersion\":\"", ep.version, "\"},\"subsets\":[{\"addresses\":");
    out.append(addresses[ep.address_start..ep.address_end]);
    out.append(",\"ports\":[");
    if ep.ports_json.len > 0 { append_extended_ports(ep.ports_json[..],false,out); }
    else { format(out,"{\"port\":",ep.port,",\"protocol\":\"TCP\"}"); }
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
