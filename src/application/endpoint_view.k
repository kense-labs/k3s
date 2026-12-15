// Shared v1 representation for API responses and local Service discovery.
namespace endpoint_view;
import std;
import json;
import src.application.apiserver_service;

fn format_endpoints(ep: const apiserver_service::EndpointRecord&, addresses: const u8[:], out: u8[>..]&) {
    out.append("{\"apiVersion\":\"v1\",\"kind\":\"Endpoints\",\"metadata\":{\"name\":");
    json::format_string(out, ep.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, ep.ns[..]);
    format(out, ",\"resourceVersion\":\"", ep.version, "\"},\"subsets\":[{\"addresses\":");
    out.append(addresses[ep.address_start..ep.address_end]);
    format(out, ",\"ports\":[{\"port\":", ep.port, ",\"protocol\":\"TCP\"}]}]}");
}

fn format_endpoints_list(items: const apiserver_service::EndpointRecord[:], addresses: const u8[:], rv: i64, out: u8[>..]&) {
    format(out, "{\"apiVersion\":\"v1\",\"kind\":\"EndpointsList\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"items\":[");
    for i in items.len {
        if i > 0 { out.push(','); }
        format_endpoints(items[i], addresses, out);
    }
    out.append("]}");
}
