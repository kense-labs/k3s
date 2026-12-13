// Infrastructure: Pure-K Kiri Container Runtime Adapter (HTTP/1.1 over Unix Domain Socket)
// Speaks Kiri's exact Docker Engine API + Kiri `/kiri/wake` & `X-Kiri-Op` header.

namespace kiri_runtime;

import std;
import os;
import net;
import json;
import kboot_ddd;
import src.domain.runtime_ctx;

struct KiriClient {
    socket_path: u8[..255] = "",
    timeout_ms: i32 = 10000,
    is_kiri_daemon: bool = false,
}

fn socket_exists(path: const u8[:]) -> bool {
    if path.len == 0 || path.len > 255 { return false; }
    // stat_kind returns > 0 for sockets/files on POSIX; also try a fast connect check
    let fd = net::connect_unix(path);
    if fd > 0 {
        net::close(fd);
        return true;
    }
    return false;
}

// Discover Kiri / Docker-compatible Unix socket following Kiri's client.rs precedence:
// 1. explicit configured path
// 2. $KIRI_SOCKET
// 3. $DOCKER_HOST (unix://...)
// 4. $HOME/.kiri/run/docker.sock (macOS Kiri default)
// 5. /run/kiri/docker.sock (Linux Kiri service default)
// 6. $HOME/.orbstack/run/docker.sock (macOS compatible runtime)
// 7. /var/run/docker.sock
fn discover_socket(configured: const u8[:], out: u8[>..]&) -> bool {
    if configured.len > 0 {
        var p = configured;
        if starts_with(p, "unix://") { p = p[7..]; }
        let snap = kboot_ddd::clip(p, 255);
        if socket_exists(snap[..]) { out.clear(); out.append(snap[..]); return true; }
        return false;
    }
    var env_kiri: u8[>..] = [];
    if env("KIRI_SOCKET", env_kiri) && env_kiri.len > 0 {
        var p = env_kiri[..];
        if starts_with(p, "unix://") { p = p[7..]; }
        if socket_exists(p) { out.clear(); out.append(p); return true; }
    }
    var env_dh: u8[>..] = [];
    if env("DOCKER_HOST", env_dh) && starts_with(env_dh[..], "unix://") {
        let p = env_dh[7..];
        if socket_exists(p) { out.clear(); out.append(p); return true; }
    }
    var home: u8[>..] = [];
    let has_home = env("HOME", home) && home.len > 0;
    if has_home {
        let p1 = str(home[..], "/.kiri/run/docker.sock");
        if socket_exists(p1[..]) { out.clear(); out.append(p1[..]); return true; }
    }
    if socket_exists("/run/kiri/docker.sock") {
        out.clear(); out.append("/run/kiri/docker.sock"); return true;
    }
    if has_home {
        let p2 = str(home[..], "/.orbstack/run/docker.sock");
        if socket_exists(p2[..]) { out.clear(); out.append(p2[..]); return true; }
    }
    if socket_exists("/var/run/docker.sock") {
        out.clear(); out.append("/var/run/docker.sock"); return true;
    }
    return false;
}

fn connect(configured: const u8[:], timeout_ms: i32) -> KiriClient, kboot_ddd::DomainError {
    var path: u8[>..] = [];
    if !discover_socket(configured, path) {
        return KiriClient { .. }, kboot_ddd::err_infra("kiri_socket_unavailable", "no reachable Kiri or Docker-compatible Unix socket found");
    }
    var client = KiriClient {
        socket_path: kboot_ddd::clip(path[..], 255),
        timeout_ms: if timeout_ms > 0 { timeout_ms } else { 10000 },
        is_kiri_daemon: find(path[..], "kiri") >= 0,
    };
    return client, kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Low-Level HTTP/1.1 over Unix Domain Socket (with Chunked Transfer Decoding)
// ---------------------------------------------------------------------------

fn hex_char_val(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return (c - '0') as i64; }
    if c >= 'a' && c <= 'f' { return (c - 'a') as i64 + 10; }
    if c >= 'A' && c <= 'F' { return (c - 'A') as i64 + 10; }
    return -1;
}

fn decode_chunked(raw: const u8[:], out: u8[>..]&) -> bool {
    var pos: i64 = 0;
    while pos < raw.len {
        let crlf = find(raw[pos..], "\r\n");
        if crlf < 0 { return false; }
        let line = raw[pos..pos + crlf];
        var sz: i64 = 0;
        var has_digit = false;
        for c in line {
            if c == ';' || c == ' ' { break; }
            let d = hex_char_val(c);
            if d < 0 { return false; }
            sz = (sz << 4) | d;
            has_digit = true;
        }
        if !has_digit { return false; }
        pos += crlf + 2;
        if sz == 0 { return true; }
        if pos + sz > raw.len { return false; }
        out.append(raw[pos..pos + sz]);
        pos += sz;
        if pos + 2 <= raw.len && raw[pos] == '\r' && raw[pos + 1] == '\n' {
            pos += 2;
        }
    }
    return true;
}

fn header_is_chunked(hdrs: const u8[:]) -> bool {
    // Case-insensitive search for "transfer-encoding:" and "chunked"
    var low: u8[>..] = [];
    for c in hdrs {
        if c >= 'A' && c <= 'Z' { low.push(c + 32); } else { low.push(c); }
    }
    return find(low[..], "transfer-encoding:") >= 0 && find(low[..], "chunked") >= 0;
}

fn header_content_length(hdrs: const u8[:]) -> i64 {
    var pos: i64 = 0;
    while pos < hdrs.len {
        var end = pos;
        while end < hdrs.len && hdrs[end] != '\n' { end += 1; }
        let line = hdrs[pos..end];
        if line.len > 15 {
            var low: u8[15] = [0; 15];
            for j in 15 {
                let c = line[j];
                low[j] = if c >= 'A' && c <= 'Z' { c + 32 } else { c };
            }
            if low[..] == "content-length:" {
                let v, ok = parse_int(trim(line[15..]));
                if ok && v >= 0 { return v; }
            }
        }
        pos = end + 1;
    }
    return -1;
}

fn kiri_request(rt: const KiriClient&, method: const u8[:], target: const u8[:],
                op_name: const u8[:], body: const u8[:],
                status_out: i32&, resp_body_out: u8[>..]&) -> kboot_ddd::DomainError {
    if rt.socket_path.len == 0 {
        return kboot_ddd::err_infra("kiri_unconfigured", "Kiri socket path is empty");
    }
    let fd = net::connect_unix(rt.socket_path[..]);
    if fd <= 0 {
        return kboot_ddd::err_infra("kiri_connect_failed", "failed to connect to Kiri Unix socket");
    }
    defer net::close(fd);
    let _ = net::set_timeout(fd, rt.timeout_ms, rt.timeout_ms);

    var req: u8[>..] = [];
    format(req, method, " ", target, " HTTP/1.1\r\nHost: localhost\r\nUser-Agent: k3s/0.1.0\r\nConnection: close\r\n");
    if op_name.len > 0 {
        format(req, "X-Kiri-Op: ", op_name, "\r\n");
    }
    if body.len > 0 {
        format(req, "Content-Type: application/json\r\nContent-Length: ", body.len, "\r\n\r\n");
        req.append(body);
    } else {
        req.append("Content-Length: 0\r\n\r\n");
    }
    if !net::write_all(fd, req[..]) {
        return kboot_ddd::err_infra("kiri_write_failed", "failed writing request to Kiri Unix socket");
    }

    var raw: u8[>..] = [];
    var sep: i64 = -1;
    var clen: i64 = -1;
    var is_chunked = false;
    var no_body = false;
    loop {
        if raw.len >= 4194304 { break; }
        let n = net::read(fd, raw, 16384);
        if n < 0 {
            if sep >= 12 { break; }
            return kboot_ddd::err_infra("kiri_read_failed", "failed reading response from Kiri Unix socket");
        }
        if n == 0 { break; }
        if sep < 0 {
            sep = find(raw[..], "\r\n\r\n");
            if sep >= 12 {
                let h = raw[..sep];
                let sp = find(h, " ");
                if sp > 0 && sp + 4 <= h.len {
                    let code_s = h[sp + 1..sp + 4];
                    if code_s == "204" || code_s == "304" { no_body = true; }
                }
                clen = header_content_length(h);
                is_chunked = header_is_chunked(h);
            }
        }
        if sep >= 12 {
            if no_body { break; }
            if clen >= 0 && raw.len >= sep + 4 + clen { break; }
            if is_chunked && raw.len >= sep + 9 && raw[raw.len - 5..] == "0\r\n\r\n" { break; }
        }
    }
    if sep < 12 {
        return kboot_ddd::err_infra("kiri_bad_http", "malformed HTTP response from Kiri daemon");
    }
    let hdrs = raw[..sep];
    let sp1 = find(hdrs, " ");
    if sp1 < 0 || sp1 + 4 > hdrs.len {
        return kboot_ddd::err_infra("kiri_bad_status", "missing HTTP status code from Kiri daemon");
    }
    var st: i32 = 0;
    for i in 3 {
        let c = hdrs[sp1 + 1 + i];
        if c < '0' || c > '9' { return kboot_ddd::err_infra("kiri_bad_status", "non-numeric HTTP status"); }
        st = st * 10 + (c - '0');
    }
    status_out = st;
    let body_raw = raw[sep + 4..];
    resp_body_out.clear();
    if header_is_chunked(hdrs) {
        if !decode_chunked(body_raw, resp_body_out) {
            resp_body_out.clear();
            resp_body_out.append(body_raw);
        }
    } else {
        resp_body_out.append(body_raw);
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// High-Level Kiri Container Runtime Operations
// ---------------------------------------------------------------------------

fn kiri_wake(rt: const KiriClient&) {
    if !rt.is_kiri_daemon { return; }
    var st: i32 = 0;
    var body: u8[>..] = [];
    let _ = kiri_request(rt, "POST", "/kiri/wake", "k3s-wake", "", st, body);
}

fn kiri_ping(rt: const KiriClient&) -> bool {
    var st: i32 = 0;
    var body: u8[>..] = [];
    let err = kiri_request(rt, "GET", "/_ping", "k3s-ping", "", st, body);
    return !kboot_ddd::is_err(err) && st == 200;
}

fn kiri_version(rt: const KiriClient&, version_out: u8[>..]&) -> kboot_ddd::DomainError {
    var st: i32 = 0;
    var body: u8[>..] = [];
    let err = kiri_request(rt, "GET", "/version", "k3s-version", "", st, body);
    if kboot_ddd::is_err(err) { return err; }
    if st != 200 {
        return kboot_ddd::err_infra("kiri_version_failed", body[..]);
    }
    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, perr = json::parse(body[..], nodes, buf);
    var vbuf: u8[>..] = [];
    if perr.len == 0 {
        let ver, ok = json::as_string(json::member(root, "Version"));
        if ok && ver.len > 0 {
            let pref = if rt.is_kiri_daemon { "kiri://" } else { "kiri-docker://" };
            format(vbuf, pref, ver);
        }
    }
    version_out.clear();
    if vbuf.len > 0 { version_out.append(vbuf[..]); } else { version_out.append("kiri://unknown"); }
    return kboot_ddd::ok_err();
}

fn kiri_pull_image(rt: const KiriClient&, image: const u8[:]) -> bool {
    if image.len == 0 || rt.socket_path.len == 0 { return false; }
    var pull_rt = rt;
    pull_rt.timeout_ms = 120000;
    var target: u8[>..] = [];
    format(target, "/images/create?fromImage=", image);
    var st: i32 = 0;
    var body: u8[>..] = [];
    let err = kiri_request(pull_rt, "POST", target[..], "k3s-pull", "", st, body);
    return !kboot_ddd::is_err(err) && st == 200;
}

fn kiri_create_container(rt: const KiriClient&, name: const u8[:], create_json: const u8[:],
                         id_out: u8[>..]&) -> kboot_ddd::DomainError {
    if !runtime_ctx::is_k3s_owned_container(name) {
        return kboot_ddd::err_forbidden("refusing to create container outside k3s_ namespace");
    }
    kiri_wake(rt);
    var target: u8[>..] = [];
    format(target, "/containers/create?name=", name);
    var st: i32 = 0;
    var body: u8[>..] = [];
    var err = kiri_request(rt, "POST", target[..], "k3s-create", create_json, st, body);
    if kboot_ddd::is_err(err) { return err; }
    // Auto-pull missing image (404 No such image) just like kubelet/containerd
    if st == 404 {
        var inodes: json::Node[>..] = [];
        var ibuf: u8[>..] = [];
        let iroot, iperr = json::parse(create_json, inodes, ibuf);
        if iperr.len == 0 {
            let img_s, ok_img = json::as_string(json::member(iroot, "Image"));
            if ok_img && img_s.len > 0 && kiri_pull_image(rt, img_s) {
                st = 0;
                body.clear();
                err = kiri_request(rt, "POST", target[..], "k3s-create", create_json, st, body);
                if kboot_ddd::is_err(err) { return err; }
            }
        }
    }
    if st != 201 && st != 200 {
        return kboot_ddd::err_infra("kiri_create_failed", body[..]);
    }
    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, perr = json::parse(body[..], nodes, buf);
    if perr.len > 0 { return kboot_ddd::err_infra("kiri_bad_json", perr); }
    let cid, ok = json::as_string(json::member(root, "Id"));
    if !ok || cid.len == 0 {
        return kboot_ddd::err_infra("kiri_missing_id", "create response missing Id");
    }
    var cid_copy: u8[>..] = [];
    cid_copy.append(cid);
    id_out.clear();
    id_out.append(cid_copy[..]);
    return kboot_ddd::ok_err();
}

fn kiri_start_container(rt: const KiriClient&, container_id: const u8[:]) -> kboot_ddd::DomainError {
    var target: u8[>..] = [];
    format(target, "/containers/", container_id, "/start");
    var st: i32 = 0;
    var body: u8[>..] = [];
    let err = kiri_request(rt, "POST", target[..], "k3s-start", "", st, body);
    if kboot_ddd::is_err(err) { return err; }
    if st == 204 || st == 304 || st == 200 { return kboot_ddd::ok_err(); }
    return kboot_ddd::err_infra("kiri_start_failed", body[..]);
}

fn kiri_inspect_container(rt: const KiriClient&, container_id: const u8[:],
                          out: runtime_ctx::KiriContainerState&) -> bool, kboot_ddd::DomainError {
    var target: u8[>..] = [];
    format(target, "/containers/", container_id, "/json");
    var st: i32 = 0;
    var body: u8[>..] = [];
    let err = kiri_request(rt, "GET", target[..], "k3s-inspect", "", st, body);
    if kboot_ddd::is_err(err) { return false, err; }
    if st == 404 { return false, kboot_ddd::ok_err(); }
    if st != 200 { return false, kboot_ddd::err_infra("kiri_inspect_failed", body[..]); }

    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, perr = json::parse(body[..], nodes, buf);
    if perr.len > 0 { return false, kboot_ddd::err_infra("kiri_bad_json", perr); }

    let cid, _ = json::as_string(json::member(root, "Id"));
    let cname, _ = json::as_string(json::member(root, "Name"));
    let state_obj = json::member(root, "State");
    let status_s, _ = json::as_string(json::member(state_obj, "Status"));
    let running, _ = json::as_bool(json::member(state_obj, "Running"));
    let exit_c, _ = json::as_i64(json::member(state_obj, "ExitCode"));

    var ip: u8[..63] = "";
    let net_obj = json::member(root, "NetworkSettings");
    let direct_ip, ok_ip = json::as_string(json::member(net_obj, "IPAddress"));
    if ok_ip && direct_ip.len > 0 {
        ip = kboot_ddd::clip(direct_ip, 63);
    } else {
        // Fallback: inspect NetworkSettings.Networks.<first>.IPAddress
        let nets = json::member(net_obj, "Networks");
        if nets {
            var nf = nets.first;
            while nf {
                let nip, nok = json::as_string(json::member(nf, "IPAddress"));
                if nok && nip.len > 0 {
                    ip = kboot_ddd::clip(nip, 63);
                    break;
                }
                nf .= nf.next;
            }
        }
    }

    out = runtime_ctx::KiriContainerState {
        id: kboot_ddd::clip(cid, 127),
        name: kboot_ddd::clip(cname, 127),
        status: kboot_ddd::clip(status_s, 31),
        running: running,
        exit_code: exit_c,
        ip_address: ip,
    };
    return true, kboot_ddd::ok_err();
}

// Demultiplex Docker/Kiri 8-byte multiplexed log frames: [stream(1), 0, 0, 0, be32_len(4), payload...]
fn demux_docker_stream(raw: const u8[:], out: u8[>..]&) {
    if raw.len < 8 {
        out.append(raw);
        return;
    }
    var pos: i64 = 0;
    var demuxed = false;
    var tmp: u8[>..] = [];
    while pos + 8 <= raw.len {
        let stype = raw[pos];
        if (stype == 1 || stype == 2) && raw[pos + 1] == 0 && raw[pos + 2] == 0 && raw[pos + 3] == 0 {
            let flen: i64 = ((raw[pos + 4] as i64) << 24) | ((raw[pos + 5] as i64) << 16) | ((raw[pos + 6] as i64) << 8) | raw[pos + 7];
            if flen >= 0 && pos + 8 + flen <= raw.len {
                tmp.append(raw[pos + 8..pos + 8 + flen]);
                pos += 8 + flen;
                demuxed = true;
                continue;
            }
        }
        break;
    }
    if demuxed && pos == raw.len {
        out.append(tmp[..]);
    } else {
        out.append(raw);
    }
}

fn is_safe_container_id(cid: const u8[:]) -> bool {
    if cid.len < 12 || cid.len > 64 { return false; }
    for i in cid.len {
        let c = cid[i];
        let hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if !hex { return false; }
    }
    return true;
}

fn kiri_container_logs(rt: const KiriClient&, container_id: const u8[:],
                       out: u8[>..]&) -> kboot_ddd::DomainError {
    if !is_safe_container_id(container_id) {
        return kboot_ddd::err_validation("container_id", "invalid hex container ID");
    }
    var info = runtime_ctx::KiriContainerState { .. };
    let exists, ierr = kiri_inspect_container(rt, container_id, info);
    if kboot_ddd::is_err(ierr) { return ierr; }
    if !exists { return kboot_ddd::err_not_found("container", container_id); }
    if !runtime_ctx::is_k3s_owned_container(info.name[..]) {
        return kboot_ddd::err_forbidden("refusing to read logs of non-k3s container");
    }
    var target: u8[>..] = [];
    format(target, "/containers/", container_id, "/logs?stdout=1&stderr=1&tail=200");
    var st: i32 = 0;
    var body: u8[>..] = [];
    let err = kiri_request(rt, "GET", target[..], "k3s-logs", "", st, body);
    if kboot_ddd::is_err(err) { return err; }
    if st == 404 { return kboot_ddd::err_not_found("container", container_id); }
    if st != 200 { return kboot_ddd::err_infra("kiri_logs_failed", body[..]); }
    out.clear();
    demux_docker_stream(body[..], out);
    return kboot_ddd::ok_err();
}

// Demultiplex Docker/Kiri 8-byte multiplexed log frames into separate stdout (1) & stderr (2).
fn demux_docker_stream_split(raw: const u8[:], stdout_out: u8[>..]&, stderr_out: u8[>..]&) {
    if raw.len < 8 {
        stdout_out.append(raw);
        return;
    }
    var pos: i64 = 0;
    var demuxed = false;
    var tmp_out: u8[>..] = [];
    var tmp_err: u8[>..] = [];
    while pos + 8 <= raw.len {
        let stype = raw[pos];
        if (stype == 1 || stype == 2) && raw[pos + 1] == 0 && raw[pos + 2] == 0 && raw[pos + 3] == 0 {
            let flen: i64 = ((raw[pos + 4] as i64) << 24) | ((raw[pos + 5] as i64) << 16) | ((raw[pos + 6] as i64) << 8) | raw[pos + 7];
            if flen >= 0 && pos + 8 + flen <= raw.len {
                if stype == 2 { tmp_err.append(raw[pos + 8..pos + 8 + flen]); }
                else { tmp_out.append(raw[pos + 8..pos + 8 + flen]); }
                pos += 8 + flen;
                demuxed = true;
                continue;
            }
        }
        break;
    }
    if demuxed && pos == raw.len {
        stdout_out.append(tmp_out[..]);
        stderr_out.append(tmp_err[..]);
    } else {
        stdout_out.append(raw);
    }
}

fn kiri_exec_container_argv(rt: const KiriClient&, container_id: const u8[:], cmd_json_arr: const u8[:],
                            stdout_out: u8[>..]&, stderr_out: u8[>..]&, exit_code_out: i64&) -> kboot_ddd::DomainError {
    stdout_out.clear(); stderr_out.clear(); exit_code_out = 0;
    if cmd_json_arr.len < 3 || cmd_json_arr[0] != '[' {
        return kboot_ddd::err_validation("cmd", "exec argv JSON array required");
    }
    if !is_safe_container_id(container_id) {
        return kboot_ddd::err_validation("container_id", "invalid hex container ID");
    }
    var info = runtime_ctx::KiriContainerState { .. };
    let exists, ierr = kiri_inspect_container(rt, container_id, info);
    if kboot_ddd::is_err(ierr) { return ierr; }
    if !exists { return kboot_ddd::err_not_found("container", container_id); }
    if !runtime_ctx::is_k3s_owned_container(info.name[..]) {
        return kboot_ddd::err_forbidden("refusing to exec inside non-k3s container");
    }
    var target: u8[>..] = [];
    format(target, "/containers/", container_id, "/exec");
    var req_body: u8[>..] = [];
    req_body.append("{\"AttachStdout\":true,\"AttachStderr\":true,\"Cmd\":");
    req_body.append(cmd_json_arr);
    req_body.push('}');
    var st: i32 = 0;
    var body: u8[>..] = [];
    let err = kiri_request(rt, "POST", target[..], "k3s-exec-create", req_body[..], st, body);
    if kboot_ddd::is_err(err) { return err; }
    if st != 201 && st != 200 { return kboot_ddd::err_infra("kiri_exec_create_failed", body[..]); }

    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, perr = json::parse(body[..], nodes, buf);
    if perr.len > 0 { return kboot_ddd::err_infra("kiri_bad_json", perr); }
    let eid, ok = json::as_string(json::member(root, "Id"));
    if !ok || eid.len == 0 { return kboot_ddd::err_infra("kiri_exec_no_id", "exec create missing Id"); }
    let eid_copy = kboot_ddd::clip(eid, 127);

    var exec_rt = rt;
    exec_rt.timeout_ms = 30000;
    var start_target: u8[>..] = [];
    format(start_target, "/exec/", eid_copy[..], "/start");
    var insp_target: u8[>..] = [];
    format(insp_target, "/exec/", eid_copy[..], "/json");
    var start_body: u8[>..] = [];
    let serr = kiri_request(exec_rt, "POST", start_target[..], "k3s-exec-start", "{\"Detach\":false,\"Tty\":false}", st, start_body);
    if kboot_ddd::is_err(serr) { return serr; }
    if st != 200 { return kboot_ddd::err_infra("kiri_exec_start_failed", start_body[..]); }
    demux_docker_stream_split(start_body[..], stdout_out, stderr_out);

    var insp_body: u8[>..] = [];
    let i2err = kiri_request(rt, "GET", insp_target[..], "k3s-exec-inspect", "", st, insp_body);
    if !kboot_ddd::is_err(i2err) && st == 200 {
        var inodes: json::Node[>..] = []; var ibuf: u8[>..] = [];
        let iroot, iperr = json::parse(insp_body[..], inodes, ibuf);
        if iperr.len == 0 {
            let ec, ok_ec = json::as_i64(json::member(iroot, "ExitCode"));
            if ok_ec { exit_code_out = ec; }
        }
    }
    return kboot_ddd::ok_err();
}

fn kiri_exec_container(rt: const KiriClient&, container_id: const u8[:], cmd_str: const u8[:],
                       out: u8[>..]&) -> kboot_ddd::DomainError {
    if cmd_str.len == 0 { return kboot_ddd::err_validation("cmd", "exec command required"); }
    if !is_safe_container_id(container_id) {
        return kboot_ddd::err_validation("container_id", "invalid hex container ID");
    }
    var info = runtime_ctx::KiriContainerState { .. };
    let exists, ierr = kiri_inspect_container(rt, container_id, info);
    if kboot_ddd::is_err(ierr) { return ierr; }
    if !exists { return kboot_ddd::err_not_found("container", container_id); }
    if !runtime_ctx::is_k3s_owned_container(info.name[..]) {
        return kboot_ddd::err_forbidden("refusing to exec inside non-k3s container");
    }
    var target: u8[>..] = [];
    format(target, "/containers/", container_id, "/exec");
    var req_body: u8[>..] = [];
    req_body.append("{\"AttachStdout\":true,\"AttachStderr\":true,\"Cmd\":[\"/bin/sh\",\"-c\",");
    json::format_string(req_body, cmd_str);
    req_body.append("]}");
    var st: i32 = 0;
    var body: u8[>..] = [];
    let err = kiri_request(rt, "POST", target[..], "k3s-exec-create", req_body[..], st, body);
    if kboot_ddd::is_err(err) { return err; }
    if st != 201 && st != 200 { return kboot_ddd::err_infra("kiri_exec_create_failed", body[..]); }

    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, perr = json::parse(body[..], nodes, buf);
    if perr.len > 0 { return kboot_ddd::err_infra("kiri_bad_json", perr); }
    let eid, ok = json::as_string(json::member(root, "Id"));
    if !ok || eid.len == 0 { return kboot_ddd::err_infra("kiri_exec_no_id", "exec create missing Id"); }

    var start_target: u8[>..] = [];
    format(start_target, "/exec/", eid, "/start");
    var start_body: u8[>..] = [];
    let serr = kiri_request(rt, "POST", start_target[..], "k3s-exec-start", "{\"Detach\":false,\"Tty\":false}", st, start_body);
    if kboot_ddd::is_err(serr) { return serr; }
    if st != 200 { return kboot_ddd::err_infra("kiri_exec_start_failed", start_body[..]); }
    out.clear();
    demux_docker_stream(start_body[..], out);
    return kboot_ddd::ok_err();
}

// Idempotent stop + force-remove: returns ok if container removed OR already 404.
fn kiri_stop_and_remove(rt: const KiriClient&, container_id: const u8[:]) -> kboot_ddd::DomainError {
    if container_id.len == 0 { return kboot_ddd::ok_err(); }
    // Verify container ownership before stopping/removing if it still exists
    var info = runtime_ctx::KiriContainerState { .. };
    let exists, ierr = kiri_inspect_container(rt, container_id, info);
    if kboot_ddd::is_err(ierr) { return ierr; }
    if !exists { return kboot_ddd::ok_err(); }
    if !runtime_ctx::is_k3s_owned_container(info.name[..]) {
        return kboot_ddd::err_forbidden("refusing to remove non-k3s container in Kiri");
    }

    var stop_t: u8[>..] = [];
    format(stop_t, "/containers/", container_id, "/stop?t=1");
    var st: i32 = 0;
    var body: u8[>..] = [];
    let _ = kiri_request(rt, "POST", stop_t[..], "k3s-stop", "", st, body);

    var del_t: u8[>..] = [];
    format(del_t, "/containers/", container_id, "?force=true&v=true");
    let derr = kiri_request(rt, "DELETE", del_t[..], "k3s-rm", "", st, body);
    if kboot_ddd::is_err(derr) { return derr; }
    if st == 204 || st == 200 || st == 404 { return kboot_ddd::ok_err(); }
    return kboot_ddd::err_infra("kiri_rm_failed", body[..]);
}

// List ONLY k3s-managed containers owned by `owner_node` (if non-empty, skips containers labeled for other K3s clusters/nodes).
fn kiri_list_managed_for_node(rt: const KiriClient&, owner_node: const u8[:],
                              ids_out: u8[..127][>..]&, names_out: u8[..127][>..]&) -> kboot_ddd::DomainError {
    var st: i32 = 0;
    var body: u8[>..] = [];
    let err = kiri_request(rt, "GET", "/containers/json?all=true", "k3s-ps", "", st, body);
    if kboot_ddd::is_err(err) { return err; }
    if st != 200 { return kboot_ddd::err_infra("kiri_ps_failed", body[..]); }

    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, perr = json::parse(body[..], nodes, buf);
    if perr.len > 0 { return kboot_ddd::err_infra("kiri_bad_json", perr); }
    if root {
        var item = root.first;
        while item {
            let cid, ok_id = json::as_string(json::member(item, "Id"));
            let names_arr = json::member(item, "Names");
            var cname: u8[..127] = "";
            if names_arr {
                var nfirst .= names_arr.first;
                if nfirst {
                    let n0, ok_n = json::as_string(nfirst);
                    if ok_n { cname = kboot_ddd::clip(n0, 127); }
                }
            }
            var other_cluster = false;
            if owner_node.len > 0 {
                let labels = json::member(item, "Labels");
                if labels {
                    let cnode, ok_cn = json::as_string(json::member(labels, "k3s.io/node"));
                    if ok_cn && cnode.len > 0 && cnode != owner_node {
                        other_cluster = true;
                    }
                }
            }
            if !other_cluster && ok_id && cid.len > 0 && runtime_ctx::is_k3s_owned_container(cname[..]) {
                ids_out.push(kboot_ddd::clip(cid, 127));
                names_out.push(cname);
            }
            item .= item.next;
        }
    }
    return kboot_ddd::ok_err();
}

// List ONLY k3s-managed containers in Kiri (for safe orphan garbage collection).
fn kiri_list_managed(rt: const KiriClient&, ids_out: u8[..127][>..]&, names_out: u8[..127][>..]&) -> kboot_ddd::DomainError {
    return kiri_list_managed_for_node(rt, "", ids_out, names_out);
}
