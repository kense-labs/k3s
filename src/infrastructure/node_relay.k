namespace node_relay;

import std;
import src.domain.cluster_ctx;
import os;
import net;
import base64;
import channel;
import kboot_ddd;
import kboot_auth;
import src.infrastructure.cri_runtime;

fn derive_relay_secret(jwt_secret: const u8[:]) -> u8[..63] {
    var hex: u8[>..] = [];
    kboot_auth::hmac_sha256_hex(jwt_secret, "k3s-node-relay-v1", hex);
    return kboot_ddd::clip(hex[..], 63);
}

fn ct_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len == 0 || a.len != b.len { return false; }
    var diff: u8 = 0;
    for i in a.len { diff |= a[i] ^ b[i]; }
    return diff == 0;
}

fn read_line(fd: i64, out: u8[>..]&, max_bytes: i64) -> bool {
    out.clear();
    var ch: u8[>..] = [];
    while out.len < max_bytes {
        ch.clear();
        let n = net::read(fd, ch, 1);
        if n <= 0 { return false; }
        if ch[0] == '\n' {
            if out.len > 0 && out[out.len - 1] == '\r' { out.pop(); }
            return true;
        }
        out.push(ch[0]);
    }
    return false;
}

fn read_exact(fd: i64, n_want: i64, out: u8[>..]&) -> bool {
    out.clear();
    if n_want <= 0 { return true; }
    var tmp: u8[>..] = [];
    while out.len < n_want {
        let need = n_want - out.len;
        let take = if need > 16384 { 16384 } else { need };
        tmp.clear();
        let n = net::read(fd, tmp, take);
        if n <= 0 { return false; }
        out.append(tmp[..]);
    }
    return out.len == n_want;
}

fn next_tok(line: const u8[:], pos: i64&) -> const u8[:] {
    while pos < line.len && line[pos] == ' ' { pos += 1; }
    let s = pos;
    while pos < line.len && line[pos] != ' ' { pos += 1; }
    return line[s..pos];
}

// Relay raw TCP streams bidirectionally between `a` and `b`.
fn pump_pair(a: i64, b: i64) {
    let _ = net::set_timeout(a, 50, 5000);
    let _ = net::set_timeout(b, 50, 5000);
    var buf: u8[>..] = [];
    var a_eof = false;
    var b_eof = false;
    var last_active = clock_ns();
    while !(a_eof && b_eof) && (clock_ns() - last_active) < 600000000000 {
        var moved = false;
        if !a_eof {
            buf.clear();
            let n = net::read_some(a, buf, 16384);
            if n > 0 {
                if !net::write_all(b, buf[..]) { break; }
                moved = true;
            } else if n == 0 {
                a_eof = true;
                let _ = net::shutdown_write(b);
            } else if n != -2 {
                break;
            }
        }
        if !b_eof {
            buf.clear();
            let n = net::read_some(b, buf, 16384);
            if n > 0 {
                if !net::write_all(a, buf[..]) { break; }
                moved = true;
            } else if n == 0 {
                b_eof = true;
                let _ = net::shutdown_write(a);
            } else if n != -2 {
                break;
            }
        }
        if moved { last_active = clock_ns(); }
        else { sleep_ms(2); }
    }
}

fn handle_relay_conn(cfd: i64, rt: const cri_runtime::RuntimeClient&, secret: const u8[:]) {
    defer net::close(cfd);
    let _ = net::set_timeout(cfd, 10000, 10000);
    var line: u8[>..] = [];
    if !read_line(cfd, line, 65536) { return; }
    var pos: i64 = 0;
    let op = next_tok(line[..], pos);
    let tok = next_tok(line[..], pos);
    if !ct_eq(tok, secret) {
        let _ = net::write_all(cfd, "ERR unauthorized\n");
        return;
    }
    if op == "DIAL" {
        let cid = next_tok(line[..], pos);
        let pod_uid = next_tok(line[..], pos);
        let node = next_tok(line[..], pos);
        let pod_ip = next_tok(line[..], pos);
        let port_s = next_tok(line[..], pos);
        let node_uid = next_tok(line[..], pos);
        let src_ip = next_tok(line[..], pos);
        let port_i, ok = parse_int(port_s);
        if !ok || port_i <= 0 || port_i > 65535 {
            let _ = net::write_all(cfd, "ERR bad_port\n");
            return;
        }
        let ufd = cri_runtime::dial_pod_tcp(rt, cid, pod_uid, node, pod_ip, port_i as! i32, node_uid, src_ip);
        if ufd <= 0 {
            let _ = net::write_all(cfd, "ERR dial_failed\n");
            return;
        }
        defer net::close(ufd);
        if !net::write_all(cfd, "OK\n") { return; }
        pump_pair(cfd, ufd);
        return;
    }
    if op == "LOGS" {
        let cid = next_tok(line[..], pos);
        let pod_uid = next_tok(line[..], pos);
        let node = next_tok(line[..], pos);
        let node_uid = next_tok(line[..], pos);
        let cname = next_tok(line[..], pos);
        var eff_cid: u8[>..] = [];
        if cname.len > 0 {
            var found_c = false;
            for _ in 24 {
                if cri_runtime::find_pod_container_id(rt, pod_uid, node, node_uid, cname, eff_cid) {
                    found_c = true;
                    break;
                }
                sleep_ms(250);
            }
            if !found_c {
                let _ = net::write_all(cfd, "ERR container_not_found\n");
                return;
            }
        } else {
            eff_cid.append(cid);
        }
        var logs: u8[>..] = [];
        let err = cri_runtime::container_logs(rt, eff_cid[..], pod_uid, node, logs, node_uid);
        if kboot_ddd::is_err(err) {
            let _ = net::write_all(cfd, str("ERR ", err.message[..], "\n")[..]);
            return;
        }
        let _ = net::write_all(cfd, str("OK ", logs.len, "\n")[..]);
        if logs.len > 0 { let _ = net::write_all(cfd, logs[..]); }
        return;
    }
    if op == "POD_RESIZE" {
        let cid = next_tok(line[..], pos);
        let mem_s = next_tok(line[..], pos);
        let quota_s = next_tok(line[..], pos);
        let period_s = next_tok(line[..], pos);
        let shares_s = next_tok(line[..], pos);
        let pod_uid = next_tok(line[..], pos);
        let node = next_tok(line[..], pos);
        let node_uid = next_tok(line[..], pos);
        let cname = next_tok(line[..], pos);
        let mv, _ = parse_int(mem_s);
        let qv, _ = parse_int(quota_s);
        let pv, _ = parse_int(period_s);
        let sv, _ = parse_int(shares_s);
        var eff_cid: u8[>..] = [];
        if cname.len > 0 && pod_uid.len > 0 {
            if !cri_runtime::find_pod_container_id(rt, pod_uid, node, node_uid, cname, eff_cid) {
                let _ = net::write_all(cfd, "ERR container_not_found\n");
                return;
            }
        } else {
            eff_cid.append(cid);
        }
        let ok = cri_runtime::update_container_resources(rt, eff_cid[..], mv, qv, pv, sv);
        let _ = net::write_all(cfd, if ok { "OK\n" } else { "ERR resize_failed\n" });
        return;
    }
    if op == "EXEC" {
        let cid = next_tok(line[..], pos);
        let pod_uid = next_tok(line[..], pos);
        let node = next_tok(line[..], pos);
        let node_uid = next_tok(line[..], pos);
        let cmd_b64 = next_tok(line[..], pos);
        let cname = next_tok(line[..], pos);
        var eff_cid: u8[>..] = [];
        if cname.len > 0 {
            var found_c = false;
            for _ in 24 {
                if cri_runtime::find_pod_container_id(rt, pod_uid, node, node_uid, cname, eff_cid) {
                    found_c = true;
                    break;
                }
                sleep_ms(250);
            }
            if !found_c {
                let _ = net::write_all(cfd, "ERR container_not_found\n");
                return;
            }
        } else {
            eff_cid.append(cid);
        }
        var cmd_json: u8[>..] = [];
        if !base64::decode(cmd_json, cmd_b64) || cmd_json.len == 0 {
            let _ = net::write_all(cfd, "ERR bad_cmd\n");
            return;
        }
        var ob: u8[>..] = [];
        var eb: u8[>..] = [];
        var code: i64 = 0;
        let err = cri_runtime::exec_container_argv(rt, eff_cid[..], pod_uid, node, cmd_json[..], ob, eb, code, node_uid);
        if kboot_ddd::is_err(err) {
            eb.append(err.message[..]);
            eb.push('\n');
            code = 1;
        }
        var ob64: u8[>..] = [];
        var eb64: u8[>..] = [];
        base64::encode(ob64, ob[..]);
        base64::encode(eb64, eb[..]);
        let hdr = str("OK ", code, " ", ob64.len, " ", eb64.len, "\n");
        let _ = net::write_all(cfd, hdr[..]);
        if ob64.len > 0 { let _ = net::write_all(cfd, ob64[..]); }
        if eb64.len > 0 { let _ = net::write_all(cfd, eb64[..]); }
        return;
    }
    if op == "POD_UDP" {
        let cid = next_tok(line[..], pos);
        let pod_uid = next_tok(line[..], pos);
        let node = next_tok(line[..], pos);
        let node_uid = next_tok(line[..], pos);
        let pod_ip = next_tok(line[..], pos);
        let port_s = next_tok(line[..], pos);
        let pl_b64 = next_tok(line[..], pos);
        let port_i, ok = parse_int(port_s);
        var payload: u8[>..] = [];
        if !ok || port_i <= 0 || port_i > 65535 || pod_ip.len == 0 || !base64::decode(payload, pl_b64) {
            let _ = net::write_all(cfd, "ERR bad_pod_udp\n"); return;
        }
        var reply: u8[>..] = [];
        if !cri_runtime::udp_pod_roundtrip(rt, cid, pod_uid, node, pod_ip, port_i as! i32, payload[..], reply, node_uid) {
            let _ = net::write_all(cfd, "ERR udp_failed\n"); return;
        }
        var rb64: u8[>..] = [];
        base64::encode(rb64, reply[..]);
        let _ = net::write_all(cfd, str("OK ", rb64[..], "\n")[..]);
        return;
    }
    if op == "UDP" {
        let dst_ip = next_tok(line[..], pos);
        let port_s = next_tok(line[..], pos);
        let pl_b64 = next_tok(line[..], pos);
        let port_i, ok = parse_int(port_s);
        var payload: u8[>..] = [];
        if !ok || port_i <= 0 || port_i > 65535 || dst_ip.len == 0 || !base64::decode(payload, pl_b64) {
            let _ = net::write_all(cfd, "ERR bad_udp\n"); return;
        }
        let ufd = net::bind_udp("0.0.0.0", 0);
        if ufd <= 0 { let _ = net::write_all(cfd, "ERR udp_bind\n"); return; }
        defer net::close(ufd);
        if net::sendto_some(ufd, payload[..], dst_ip, port_i as! i32) <= 0 { let _ = net::write_all(cfd, "ERR udp_send\n"); return; }
        var reply: u8[>..] = []; var rpeer: u8[>..] = []; var rport: i32 = 0;
        if net::recvfrom(ufd, reply, 4096, rpeer, rport, 400) <= 0 { let _ = net::write_all(cfd, "ERR udp_timeout\n"); return; }
        var rb64: u8[>..] = [];
        base64::encode(rb64, reply[..]);
        let _ = net::write_all(cfd, str("OK ", rb64[..], "\n")[..]);
        return;
    }
    let _ = net::write_all(cfd, "ERR unknown_op\n");
}

struct RelayStop { stop: bool }

struct RelayPool {
    ch: channel::Channel<i64> = channel::Channel<i64> { .. },
    accept_tid: i64 = -1,
    workers: i64[8] = [0; 8],
    active: bool = false,
}

thread_fn relay_worker_thread(ch: channel::Channel<i64>, rt: cri_runtime::RuntimeClient, secret: u8[]) {
    task_scope(relay_receive(ch,rt,secret[..])) { sc => sc.join(); }
}

// A closed channel drains queued descriptors before the worker exits.
async fn relay_receive(ch: channel::Channel<i64>, rt: cri_runtime::RuntimeClient, secret: const u8[:]) {
    loop {
        let cfd, received = await channel::recv_async<i64>(ch);
        if !received { return; }
        if cfd > 0 { handle_relay_conn(cfd,rt,secret); }
    }
}

thread_fn relay_accept_thread(lfd: i64, ch: channel::Channel<i64>) {
    defer net::close(lfd);
    loop {
        let _, stopped = qpoll<RelayStop>();
        if stopped { channel::close(ch); return; }
        let cfd = net::accept(lfd, 200);
        if cfd > 0 {
            if channel::try_send<i64>(ch, cfd) != 1 { net::close(cfd); }
        }
    }
}

// Spawn accept + worker threads directly from the caller (main) thread so all workers
// inherit initialized module globals (zero nested thread_spawn) and clean shutdown reaping.
fn start_relay_pool(lfd: i64, rt: const cri_runtime::RuntimeClient&, secret: const u8[:], pool: RelayPool&) {
    pool.ch = channel::open<i64>(64);
    pool.accept_tid = thread_spawn(relay_accept_thread, lfd, pool.ch);
    for i in 8 {
        var sc: u8[>..] = [];
        sc.append(secret);
        pool.workers[i] = thread_spawn(relay_worker_thread, pool.ch, rt, sc[..]);
    }
    pool.active = true;
}

fn stop_relay_pool(pool: RelayPool&) {
    if !pool.active { return; }
    qput(RelayStop { stop: true });
    if cluster_ctx::proxy_thread_started(pool.accept_tid) { thread_wait(pool.accept_tid); }
    channel::close(pool.ch);
    for i in 8 {
        if cluster_ctx::proxy_thread_started(pool.workers[i]) { thread_wait(pool.workers[i]); }
    }
    channel::release(pool.ch);
    pool.active = false;
}

// Client: open a raw relayed TCP connection to a Pod on a remote node.
// Returns a live connected fd (>0) or -1 on error.
fn remote_dial_pod(node_ip: const u8[:], relay_port: i32, secret: const u8[:],
                   cid: const u8[:], pod_uid: const u8[:], node: const u8[:],
                   pod_ip: const u8[:], port: i32, node_uid: const u8[:],
                   src_ip: const u8[:] = "") -> i64 {
    if node_ip.len == 0 || relay_port <= 0 || secret.len == 0 { return -1; }
    let fd = net::connect_tcp(node_ip, relay_port, 5000);
    if fd <= 0 { return -1; }
    let _ = net::set_timeout(fd, 5000, 5000);
    var req: u8[>..] = [];
    if src_ip.len > 0 {
        format(req, "DIAL ", secret, " ", cid, " ", pod_uid, " ", node, " ", pod_ip, " ", port, " ", node_uid, " ", src_ip, "\n");
    } else {
        format(req, "DIAL ", secret, " ", cid, " ", pod_uid, " ", node, " ", pod_ip, " ", port, " ", node_uid, "\n");
    }
    if !net::write_all(fd, req[..]) { net::close(fd); return -1; }
    var resp: u8[>..] = [];
    if !read_line(fd, resp, 512) || resp[..] != "OK" {
        net::close(fd);
        return -1;
    }
    return fd;
}

fn remote_udp_pod_roundtrip(node_ip: const u8[:], relay_port: i32, secret: const u8[:],
                            cid: const u8[:], pod_uid: const u8[:], node: const u8[:],
                            pod_ip: const u8[:], port: i32, node_uid: const u8[:],
                            payload: const u8[:], reply_out: u8[>..]&) -> bool {
    reply_out.clear();
    if node_ip.len == 0 || relay_port <= 0 || secret.len == 0 { return false; }
    let fd = net::connect_tcp(node_ip, relay_port, 3000);
    if fd <= 0 { return false; }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 3000, 3000);
    var pb64: u8[>..] = [];
    base64::encode(pb64, payload);
    var req: u8[>..] = [];
    format(req, "POD_UDP ", secret, " ", cid, " ", pod_uid, " ", node, " ", node_uid, " ", pod_ip, " ", port, " ", pb64[..], "\n");
    if !net::write_all(fd, req[..]) { return false; }
    var resp: u8[>..] = [];
    if !read_line(fd, resp, 8192) || !starts_with(resp[..], "OK ") { return false; }
    return base64::decode(reply_out, resp[3..]);
}

// Client: fetch container logs from a remote node's relay.
fn remote_container_logs(node_ip: const u8[:], relay_port: i32, secret: const u8[:],
                         cid: const u8[:], pod_uid: const u8[:], node: const u8[:],
                         node_uid: const u8[:], logs_out: u8[>..]&, cname: const u8[:] = "") -> kboot_ddd::DomainError {
    logs_out.clear();
    if node_ip.len == 0 || relay_port <= 0 || secret.len == 0 {
        return kboot_ddd::err_infra("remote_logs", "remote node relay unavailable");
    }
    let fd = net::connect_tcp(node_ip, relay_port, 5000);
    if fd <= 0 { return kboot_ddd::err_infra("remote_logs", "failed connecting to remote node relay"); }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 10000, 10000);
    var req: u8[>..] = [];
    if cname.len > 0 {
        format(req, "LOGS ", secret, " ", cid, " ", pod_uid, " ", node, " ", node_uid, " ", cname, "\n");
    } else {
        format(req, "LOGS ", secret, " ", cid, " ", pod_uid, " ", node, " ", node_uid, "\n");
    }
    if !net::write_all(fd, req[..]) { return kboot_ddd::err_infra("remote_logs", "write failed"); }
    var hdr: u8[>..] = [];
    if !read_line(fd, hdr, 1024) { return kboot_ddd::err_infra("remote_logs", "read header failed"); }
    var pos: i64 = 0;
    let status = next_tok(hdr[..], pos);
    if status != "OK" { return kboot_ddd::err_infra("remote_logs", hdr[..]); }
    let len_s = next_tok(hdr[..], pos);
    let n_bytes, ok = parse_int(len_s);
    if !ok || n_bytes < 0 || n_bytes > 16777216 { return kboot_ddd::err_infra("remote_logs", "invalid log length"); }
    if n_bytes > 0 && !read_exact(fd, n_bytes, logs_out) {
        return kboot_ddd::err_infra("remote_logs", "truncated log payload");
    }
    return kboot_ddd::ok_err();
}

// Client: update container resources (live cgroup resize) on a remote node's relay.
fn remote_update_resources(node_ip: const u8[:], relay_port: i32, secret: const u8[:],
                           cid: const u8[:], mem_bytes: i64, cpu_quota: i64, cpu_period: i64, cpu_shares: i64,
                           pod_uid: const u8[:] = "", node: const u8[:] = "", node_uid: const u8[:] = "", cname: const u8[:] = "") -> bool {
    if node_ip.len == 0 || relay_port <= 0 || secret.len == 0 || (cid.len == 0 && cname.len == 0) { return false; }
    let fd = net::connect_tcp(node_ip, relay_port, 5000);
    if fd <= 0 { return false; }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 5000, 5000);
    var req: u8[>..] = [];
    if cname.len > 0 && pod_uid.len > 0 {
        format(req, "POD_RESIZE ", secret, " ", if cid.len > 0 { cid } else { "-" }, " ", mem_bytes, " ", cpu_quota, " ", cpu_period, " ", cpu_shares, " ", pod_uid, " ", node, " ", node_uid, " ", cname, "\n");
    } else {
        format(req, "POD_RESIZE ", secret, " ", cid, " ", mem_bytes, " ", cpu_quota, " ", cpu_period, " ", cpu_shares, "\n");
    }
    if !net::write_all(fd, req[..]) { return false; }
    var resp: u8[>..] = [];
    return read_line(fd, resp, 256) && starts_with(resp[..], "OK");
}

// Client: execute a command inside a container running on a remote node.
fn remote_exec_container(node_ip: const u8[:], relay_port: i32, secret: const u8[:],
                         cid: const u8[:], pod_uid: const u8[:], node: const u8[:],
                         node_uid: const u8[:], cmd_json: const u8[:],
                         out_buf: u8[>..]&, err_buf: u8[>..]&, exit_code: i64&, cname: const u8[:] = "") -> kboot_ddd::DomainError {
    out_buf.clear(); err_buf.clear(); exit_code = 1;
    if node_ip.len == 0 || relay_port <= 0 || secret.len == 0 {
        return kboot_ddd::err_infra("remote_exec", "remote node relay unavailable");
    }
    let fd = net::connect_tcp(node_ip, relay_port, 5000);
    if fd <= 0 { return kboot_ddd::err_infra("remote_exec", "failed connecting to remote node relay"); }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 30000, 30000);
    var cb64: u8[>..] = [];
    base64::encode(cb64, cmd_json);
    var req: u8[>..] = [];
    if cname.len > 0 {
        format(req, "EXEC ", secret, " ", cid, " ", pod_uid, " ", node, " ", node_uid, " ", cb64[..], " ", cname, "\n");
    } else {
        format(req, "EXEC ", secret, " ", cid, " ", pod_uid, " ", node, " ", node_uid, " ", cb64[..], "\n");
    }
    if !net::write_all(fd, req[..]) { return kboot_ddd::err_infra("remote_exec", "write failed"); }
    var hdr: u8[>..] = [];
    if !read_line(fd, hdr, 1024) { return kboot_ddd::err_infra("remote_exec", "read header failed"); }
    var pos: i64 = 0;
    let status = next_tok(hdr[..], pos);
    if status != "OK" { return kboot_ddd::err_infra("remote_exec", hdr[..]); }
    let c_s = next_tok(hdr[..], pos);
    let ol_s = next_tok(hdr[..], pos);
    let el_s = next_tok(hdr[..], pos);
    let ec, ok1 = parse_int(c_s);
    let olen, ok2 = parse_int(ol_s);
    let elen, ok3 = parse_int(el_s);
    if !ok1 || !ok2 || !ok3 || olen < 0 || elen < 0 || olen > 16777216 || elen > 16777216 {
        return kboot_ddd::err_infra("remote_exec", "invalid exec header");
    }
    var ob64: u8[>..] = [];
    var eb64: u8[>..] = [];
    if olen > 0 && !read_exact(fd, olen, ob64) { return kboot_ddd::err_infra("remote_exec", "truncated stdout"); }
    if elen > 0 && !read_exact(fd, elen, eb64) { return kboot_ddd::err_infra("remote_exec", "truncated stderr"); }
    if ob64.len > 0 { let _ = base64::decode(out_buf, ob64[..]); }
    if eb64.len > 0 { let _ = base64::decode(err_buf, eb64[..]); }
    exit_code = ec;
    return kboot_ddd::ok_err();
}
