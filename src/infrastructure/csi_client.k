// Infrastructure: Container Storage Interface (CSI v1) Volume Mount Policy & Request Builder
namespace csi_client;

import std;
import json;
import net;
import src.domain.enterprise_ctx;

struct CsiMountSpec {
    driver_name: u8[..127] = "",
    volume_id: u8[..255] = "",
    target_path: u8[..511] = "",
    read_only: bool = false,
    staged: bool = false,
}

fn path_has_traversal(p: const u8[:]) -> bool {
    if p.len == 0 { return true; }
    for ch in p { if ch == 0 { return true; } }
    return find(p, "..") >= 0;
}

fn validate_node_publish(spec: const CsiMountSpec&) -> bool {
    let abs = spec.target_path.len > 1 && spec.target_path[0] == '/';
    let trav = path_has_traversal(spec.target_path[..]);
    return enterprise_ctx::csi_volume_mount_allowed(spec.volume_id.len > 0, abs, trav, spec.staged, true);
}

fn format_node_publish_json(spec: const CsiMountSpec&, out: u8[>..]&) -> bool {
    if !validate_node_publish(spec) { return false; }
    out.clear();
    out.append("{\"driver\":");
    json::format_string(out, spec.driver_name[..]);
    out.append(",\"volumeId\":");
    json::format_string(out, spec.volume_id[..]);
    out.append(",\"targetPath\":");
    json::format_string(out, spec.target_path[..]);
    out.append(if spec.read_only { ",\"readonly\":true}" } else { ",\"readonly\":false}" });
    return true;
}

// Perform a live Unix Domain Socket CSI v1 NodePublishVolume RPC (fail-closed on traversal/unstaged).
fn node_publish_unix(socket_path: const u8[:], spec: const CsiMountSpec&, resp_out: u8[>..]&) -> bool {
    resp_out.clear();
    if socket_path.len == 0 { return false; }
    var req: u8[>..] = [];
    if !format_node_publish_json(spec, req) { return false; }
    req.push('\n');
    let fd = net::connect_unix(socket_path);
    if fd <= 0 { return false; }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 3000, 3000);
    if net::write(fd, req[..]) != req.len { return false; }
    let n = net::read(fd, resp_out, 4096);
    if n <= 0 { return false; }
    return find(resp_out[..], "\"published\":true") >= 0 || find(resp_out[..], "\"published\": true") >= 0;
}
