// Infrastructure Layer: 100% Pure-K Network Services
// - UDP/TCP Service DNS (ClusterIP A and named TCP/UDP SRV records)
// - L7 HTTP Ingress Reverse Proxy (`Host` + `Path` prefix -> live container IP)
// - HTTP/1.1 framing over Pure-K TLS 1.3 + mTLS Channel

namespace net_services;

import std;
import os;
import net;
import json;
import base64;
import channel;
import kboot_ddd;
import kboot_http;
import kboot_orm;
import crypto_tls;
import src.infrastructure.cri_runtime;
import src.infrastructure.node_relay;
import src.domain.config_ctx;

// ---------------------------------------------------------------------------
// 1. Pure-K HTTP/1.1 Request Parser & Wire Serializer over TLS 1.3 Channel
// ---------------------------------------------------------------------------

fn find_crlfcrlf(buf: const u8[:]) -> i64 {
    if buf.len < 4 { return -1; }
    for i in buf.len - 3 {
        if buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n' {
            return i;
        }
    }
    return -1;
}

fn ci_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        var ca = a[i];
        var cb = b[i];
        if ca >= 'A' && ca <= 'Z' { ca += 32; }
        if cb >= 'A' && cb <= 'Z' { cb += 32; }
        if ca != cb { return false; }
    }
    return true;
}

fn ci_starts_with(a: const u8[:], pfx: const u8[:]) -> bool {
    if a.len < pfx.len { return false; }
    return ci_eq(a[..pfx.len], pfx);
}

fn trim_ws(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n') { b -= 1; }
    return s[a..b];
}

// API and ingress accept exactly the same message boundaries. A positive
// result is the byte offset of the next request, zero means incomplete.
fn request_frame(buf: const u8[:], hdr_end: i64, first_nl: i64,
                 body_bytes: u8[>..]&, want_close: bool&) -> i64 {
    let hdr_block = buf[..hdr_end];
    let MAX_HTTP_BODY: i64 = 16 * 1024 * 1024;
    // Scan headers for Content-Length, Transfer-Encoding, Connection
    var clen: i64 = 0;
    var has_length = false;
    var is_chunked = false;
    want_close = false;
    var hpos: i64 = if first_nl >= 0 { first_nl + 2 } else { hdr_end };
    while hpos < hdr_end {
        var lend = hpos;
        while lend < hdr_end && hdr_block[lend] != '\r' { lend += 1; }
        let line = hdr_block[hpos..lend];
        let col = find(line, ":");
        if col <= 0 || (lend < hdr_end && (lend + 1 >= hdr_end || hdr_block[lend+1] != '\n')) { return -1; }
        for c in line {
            if (c < 32 && c != '\t') || c == 127 { return -1; }
        }
        for c in line[..col] { if c <= 32 { return -1; } }
        let k = trim_ws(line[..col]);
        let v = trim_ws(line[col + 1..]);
        if ci_eq(k, "content-length") {
            if has_length || is_chunked || v.len == 0 { return -1; }
            has_length = true;
            for digit in v {
                if digit < '0' || digit > '9' { return -1; }
                clen = clen * 10 + (digit - '0');
                if clen > MAX_HTTP_BODY { return -1; }
            }
        } else if ci_eq(k, "transfer-encoding") {
            if has_length || is_chunked || !ci_eq(v,"chunked") { return -1; }
            is_chunked = true;
        } else if ci_eq(k, "connection") && ci_eq(v, "close") {
            want_close = true;
        }
        hpos = lend + 2;
    }

    let body_start = hdr_end + 4;
    var consumed: i64 = 0;
    body_bytes.clear();

    if is_chunked {
        var cp = body_start;
        var done_chunks = false;
        while cp < buf.len {
            let nl = find(buf[cp..], "\r\n");
            if nl < 0 { return 0; }
            var hex_s = trim_ws(buf[cp..cp + nl]);
            let semi = find(hex_s, ";");
            if semi >= 0 { hex_s = hex_s[..semi]; }
            if hex_s.len == 0 || hex_s.len > 8 { return -1; }
            var sz: i64 = 0;
            for j in hex_s.len {
                let c = hex_s[j];
                let d: i64 = if c >= '0' && c <= '9' { c - '0' }
                    else if c >= 'a' && c <= 'f' { 10 + (c - 'a') }
                    else if c >= 'A' && c <= 'F' { 10 + (c - 'A') }
                    else { return -1; };
                sz = sz * 16 + d;
            }
            if body_bytes.len + sz > MAX_HTTP_BODY { return -1; }
            cp += nl + 2;
            if buf.len - cp < sz + 2 { return 0; }
            if buf[cp+sz] != '\r' || buf[cp+sz+1] != '\n' { return -1; }
            if sz == 0 {
                consumed = cp + 2;
                done_chunks = true;
                break;
            }
            body_bytes.append(buf[cp..cp + sz]);
            cp += sz + 2;
        }
        if !done_chunks { return 0; }
    } else {
        if buf.len - body_start < clen { return 0; }
        body_bytes.append(buf[body_start..body_start + clen]);
        consumed = body_start + clen;
    }

    return consumed;
}

// Parse one HTTP/1.1 request from `buf`, consuming bytes used and populating `req`.
// Strips any untrusted client `X-K3s-*` headers and injects verified mTLS CN/Org + internal secret.
// Returns: 1 = complete request parsed, 0 = need more bytes, -1 = malformed.
fn try_parse_http_request(buf: u8[>..]&, req: kboot_http::Request&,
                          client_cn: const u8[:], client_org: const u8[:],
                          tls_secret: const u8[:], want_close: bool&) -> i32 {
    let hdr_end = find_crlfcrlf(buf[..]);
    if hdr_end < 0 {
        return if buf.len > 65536 { -1 } else { 0 };
    }
    if hdr_end > 65536 { return -1; }
    let hdr_block = buf[..hdr_end];
    let first_nl = find(hdr_block, "\r\n");
    let req_line = if first_nl >= 0 { hdr_block[..first_nl] } else { hdr_block };
    let sp1 = find(req_line, " ");
    if sp1 <= 0 { return -1; }
    let rest1 = req_line[sp1 + 1..];
    let sp2 = find(rest1, " ");
    if sp2 <= 0 { return -1; }
    let method = req_line[..sp1];
    let raw_target = rest1[..sp2];

    var body_bytes: u8[>..] = [];
    let consumed = request_frame(buf[..],hdr_end,first_nl,body_bytes,want_close);
    if consumed <= 0 { return consumed as! i32; }

    // Populate kboot_http::Request cleanly
    kboot_http::req_reset(req);
    req.method = kboot_ddd::clip(method, 15);
    req.raw_target = kboot_ddd::clip(raw_target, 1023);
    let qm = find(raw_target, "?");
    if qm >= 0 {
        req.path = kboot_ddd::clip(raw_target[..qm], 511);
        req.query = kboot_ddd::clip(raw_target[qm + 1..], 511);
    } else {
        req.path = kboot_ddd::clip(raw_target, 511);
    }

    var hpos = if first_nl >= 0 { first_nl + 2 } else { hdr_end };
    while hpos < hdr_end {
        var lend = hpos;
        while lend < hdr_end && hdr_block[lend] != '\r' { lend += 1; }
        let line = hdr_block[hpos..lend];
        let col = find(line, ":");
        if col > 0 {
            let k = trim_ws(line[..col]);
            let v = trim_ws(line[col + 1..]);
            // Security: strip any client-supplied X-K3s-* headers!
            if !ci_starts_with(k, "x-k3s-") {
                req.headers.push(kboot_http::HeaderKV {
                    name: kboot_ddd::clip(k, 63),
                    value: kboot_ddd::clip(v, 511),
                });
            }
        }
        hpos = lend + 2;
    }
    // Inject verified mTLS identity headers
    if tls_secret.len > 0 && client_cn.len > 0 {
        req.headers.push(kboot_http::HeaderKV { name: "X-K3s-TLS-Secret", value: kboot_ddd::clip(tls_secret, 511) });
        req.headers.push(kboot_http::HeaderKV { name: "X-K3s-Client-CN", value: kboot_ddd::clip(client_cn, 511) });
        req.headers.push(kboot_http::HeaderKV { name: "X-K3s-Client-Org", value: kboot_ddd::clip(client_org, 511) });
    }
    req.body.append(body_bytes[..]);

    // Shift remaining pipelined bytes
    if consumed >= buf.len {
        buf.clear();
    } else {
        var rem: u8[>..] = [];
        rem.append(buf[consumed..]);
        buf.clear();
        buf.append(rem[..]);
    }
    return 1;
}

fn format_http_response(resp: const kboot_http::Response&, keep_alive: bool, out: u8[>..]&) {
    out.clear();
    let code = if resp.status > 0 { resp.status } else { 200 };
    let reason: const u8[:] = if code == 200 { "OK" }
        else if code == 201 { "Created" }
        else if code == 204 { "No Content" }
        else if code == 400 { "Bad Request" }
        else if code == 401 { "Unauthorized" }
        else if code == 403 { "Forbidden" }
        else if code == 404 { "Not Found" }
        else if code == 502 { "Bad Gateway" }
        else if code == 503 { "Service Unavailable" }
        else if code == 409 { "Conflict" }
        else if code == 410 { "Gone" }
        else if code == 422 { "Unprocessable Entity" }
        else { "Internal Server Error" };
    format(out, "HTTP/1.1 ", code, " ", reason, "\r\n");
    var has_ct = false;
    for i in resp.headers.len {
        let k = resp.headers[i].name[..];
        let v = resp.headers[i].value[..];
        if ci_eq(k, "content-length") || ci_eq(k, "connection") { continue; }
        if ci_eq(k, "content-type") { has_ct = true; }
        format(out, k, ": ", v, "\r\n");
    }
    if !has_ct {
        let ct: const u8[:] = if resp.content_type.len > 0 { resp.content_type[..] } else { "application/json; charset=utf-8" };
        format(out, "Content-Type: ", ct, "\r\n");
    }
    format(out, "Content-Length: ", resp.body.len, "\r\n");
    if keep_alive { out.append("Connection: keep-alive\r\n\r\n"); }
    else { out.append("Connection: close\r\n\r\n"); }
    if resp.body.len > 0 { out.append(resp.body[..]); }
}

// ---------------------------------------------------------------------------
// 2. Pure-K Built-in RFC 1035 DNS-over-TCP Server (`<svc>.<ns>.svc.cluster.local`)
// ---------------------------------------------------------------------------

// Parse dashed IPv4 label (`10-88-0-2`) into 4 octets and canonical dotted text.
fn parse_dashed_ipv4(label: const u8[:], ip_out: u8[:], dotted: u8[>..]&) -> bool {
    if ip_out.len != 4 || label.len < 7 || label.len > 15 { return false; }
    dotted.clear();
    var p: i64 = 0;
    for oct in 4 {
        var e = p;
        while e < label.len && label[e] != '-' { e += 1; }
        if e == p || e - p > 3 || (oct < 3 && e >= label.len) || (oct == 3 && e != label.len) { return false; }
        if e - p > 1 && label[p] == '0' { return false; }
        var v: i64 = 0;
        for k in p..e {
            let c = label[k];
            if c < '0' || c > '9' { return false; }
            v = v * 10 + (c - '0');
        }
        if v > 255 { return false; }
        ip_out[oct] = v as! u8;
        if oct > 0 { dotted.push('.'); }
        dotted.append(label[p..e]);
        p = e + 1;
    }
    return true;
}

fn dns_push_label(lbl: const u8[:], out: u8[>..]&) {
    out.push(lbl.len as! u8);
    out.append(lbl);
}

fn dns_encode_fqdn(l0: const u8[:], l1: const u8[:], l2: const u8[:], out: u8[>..]&) {
    out.clear();
    dns_push_label(l0, out); dns_push_label(l1, out); dns_push_label(l2, out);
    dns_push_label("cluster", out); dns_push_label("local", out);
    out.push(0);
}

fn dns_lookup_pod(db: const kboot_orm::Db&, ip_label: const u8[:], ns: const u8[:], ip_out: u8[:]) -> u8 {
    var dotted: u8[>..] = [];
    if !parse_dashed_ipv4(ip_label, ip_out, dotted) { return 3; }
    let stmt, err = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_pods WHERE namespace=? AND pod_ip=? AND phase='Running' AND deletion_timestamp_ms=0 LIMIT 1");
    if kboot_ddd::is_err(err) { return 2; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt, 1, ns) != 0 || kboot_orm::sqlite_bind_text(stmt, 2, dotted[..]) != 0 { return 2; }
    let rc = kboot_orm::sqlite_step(stmt);
    if rc == kboot_orm::SQLITE_DONE { return 3; }
    return if rc == kboot_orm::SQLITE_ROW { 0 } else { 2 };
}

fn dns_lookup_ptr(db: const kboot_orm::Db&, parts_s: const i64[:], parts_e: const i64[:], qname: const u8[:], ptr_wire: u8[>..]&) -> u8 {
    ptr_wire.clear();
    var octs: u8[4] = [0; 4];
    var dotted: u8[>..] = [];
    var dashed: u8[>..] = [];
    for idx in 4 {
        let seg = qname[parts_s[3 - idx]..parts_e[3 - idx]];
        if seg.len == 0 || seg.len > 3 || (seg.len > 1 && seg[0] == '0') { return 3; }
        var v: i64 = 0;
        for c in seg {
            if c < '0' || c > '9' { return 3; }
            v = v * 10 + (c - '0');
        }
        if v > 255 { return 3; }
        octs[idx] = v as! u8;
        if idx > 0 { dotted.push('.'); dashed.push('-'); }
        dotted.append(seg); dashed.append(seg);
    }
    var slot: i64 = -1;
    if octs[0] == 10 && octs[1] == 43 && octs[2] == 0 && octs[3] == 1 { slot = 0; }
    else { slot = config_ctx::service_slot(dotted[..], octs[..]); }
    if slot >= 0 {
        let stmt, err = kboot_orm::db_prepare(db, "SELECT name, namespace FROM k3s_services WHERE cluster_slot=? LIMIT 1");
        if kboot_ddd::is_err(err) { return 2; }
        defer kboot_orm::sqlite_finalize(stmt);
        let _ = kboot_orm::sqlite_bind_int(stmt, 1, slot);
        let rc = kboot_orm::sqlite_step(stmt);
        if rc == kboot_orm::SQLITE_ROW {
            var svc: u8[>..] = []; var ns: u8[>..] = [];
            let _ = kboot_orm::sqlite_col_text(stmt, 0, svc);
            let _ = kboot_orm::sqlite_col_text(stmt, 1, ns);
            dns_encode_fqdn(svc[..], ns[..], "svc", ptr_wire);
            return 0;
        }
        if rc != kboot_orm::SQLITE_DONE { return 2; }
    }
    let pstmt, perr = kboot_orm::db_prepare(db, "SELECT namespace FROM k3s_pods WHERE pod_ip=? AND phase='Running' AND deletion_timestamp_ms=0 LIMIT 1");
    if kboot_ddd::is_err(perr) { return 2; }
    defer kboot_orm::sqlite_finalize(pstmt);
    if kboot_orm::sqlite_bind_text(pstmt, 1, dotted[..]) != 0 { return 2; }
    let prc = kboot_orm::sqlite_step(pstmt);
    if prc == kboot_orm::SQLITE_DONE { return 3; }
    if prc != kboot_orm::SQLITE_ROW { return 2; }
    var pns: u8[>..] = [];
    let _ = kboot_orm::sqlite_col_text(pstmt, 0, pns);
    dns_encode_fqdn(dashed[..], pns[..], "pod", ptr_wire);
    return 0;
}

// Return the DNS RCODE, not a boolean: storage failures must not become
// cacheable NXDOMAIN replies. Only named queries need the port metadata.
fn dns_lookup_service(db: const kboot_orm::Db&, qname: const u8[:], ip_out: u8[:],
                      name: const u8[:], proto: const u8[:], port: i64&) -> u8 {
    port = 0;
    // Parse `<svc>.<ns>.svc.cluster.local`, `<svc>.<ns>`, or `<ip-dashed>.<ns>.pod.cluster.local`
    var parts_s: i64[8] = [0; 8];
    var parts_e: i64[8] = [0; 8];
    var pc: i64 = 0;
    var p: i64 = 0;
    while p < qname.len && pc < 8 {
        var e = p;
        while e < qname.len && qname[e] != '.' { e += 1; }
        if e > p {
            parts_s[pc] = p;
            parts_e[pc] = e;
            pc += 1;
        }
        p = e + 1;
    }
    if pc < 1 || (name.len > 0 && pc != 5) { return 3; }
    if pc >= 3 {
        let p2 = qname[parts_s[2]..parts_e[2]];
        if p2 == "pod" {
            if name.len > 0 || pc != 5 || qname[parts_s[3]..parts_e[3]] != "cluster" || qname[parts_s[4]..parts_e[4]] != "local" { return 3; }
            return dns_lookup_pod(db, qname[parts_s[0]..parts_e[0]], qname[parts_s[1]..parts_e[1]], ip_out);
        }
        if p2 != "svc" { return 3; }
        if pc == 5 {
            if qname[parts_s[3]..parts_e[3]] != "cluster" || qname[parts_s[4]..parts_e[4]] != "local" { return 3; }
        } else if pc != 3 {
            return 3;
        }
    }
    let svc = qname[parts_s[0]..parts_e[0]];
    let ns: const u8[:] = if pc >= 2 { qname[parts_s[1]..parts_e[1]] } else { "default" };

    let sql = if name.len == 0 { "SELECT cluster_slot FROM k3s_services WHERE namespace=? AND name=?" }
              else { "SELECT cluster_slot,port_name,port,ports_json FROM k3s_services WHERE namespace=? AND name=?" };
    let stmt, err = kboot_orm::db_prepare(db,sql);
    if kboot_ddd::is_err(err) { return 2; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,ns) != 0 || kboot_orm::sqlite_bind_text(stmt,2,svc) != 0 { return 2; }
    let rc = kboot_orm::sqlite_step(stmt);
    if rc == kboot_orm::SQLITE_DONE { return 3; }
    if rc != kboot_orm::SQLITE_ROW || !config_ctx::cluster_address(kboot_orm::sqlite_col_int(stmt,0),ip_out) { return 2; }
    if name.len == 0 { return 0; }
    var raw: u8[>..] = [];
    let _ = kboot_orm::sqlite_col_text(stmt,3,raw);
    if raw.len == 0 {
        let _ = kboot_orm::sqlite_col_text(stmt,1,raw);
        if proto != "TCP" || raw[..] != name { return 3; }
        port = kboot_orm::sqlite_col_int(stmt,2);
    } else {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let ports, parse_err = json::parse(raw[..],nodes,buf);
        if parse_err.len > 0 || !ports { return 2; }
        var entry = ports.first;
        while entry {
            let label, _ = json::as_string(json::member(entry,"name"));
            let protocol, _ = json::as_string(json::member(entry,"protocol"));
            if label == name && protocol == proto {
                let number, ok = json::as_i64(json::member(entry,"port"));
                if !ok { return 2; }
                port = number;
                break;
            }
            entry .= entry.next;
        }
        if !entry { return 3; }
    }
    return if port > 0 && port <= 65535 { 0 } else { 2 };
}

// Pure-K RFC 4291 IPv6 parser (supports `::` compression) -> 16 network-order bytes.
fn parse_ipv6_bytes(s: const u8[:], out: u8[:]) -> bool {
    if s.len < 2 || s.len > 45 || out.len < 16 { return false; }
    for i in 16 { out[i] = 0; }
    var left: u16[8] = [0; 8]; var lc: i64 = 0;
    var right: u16[8] = [0; 8]; var rc: i64 = 0;
    var seen_dc = false;
    var pos: i64 = 0;
    if s[0] == ':' {
        if s[1] != ':' { return false; }
        seen_dc = true;
        pos = 2;
    }
    while pos < s.len {
        var val: i64 = 0;
        var digits: i64 = 0;
        while pos < s.len && s[pos] != ':' {
            let d = hex_nib(s[pos]);
            if d < 0 || digits >= 4 { return false; }
            val = (val << 4) | d;
            digits += 1;
            pos += 1;
        }
        if digits == 0 { return false; }
        if !seen_dc {
            if lc >= 8 { return false; }
            left[lc] = val as u16;
            lc += 1;
        } else {
            if rc >= 8 { return false; }
            right[rc] = val as u16;
            rc += 1;
        }
        if pos == s.len { break; }
        // s[pos] == ':'
        if pos + 1 < s.len && s[pos + 1] == ':' {
            if seen_dc { return false; }
            seen_dc = true;
            pos += 2;
            if pos == s.len { break; }
        } else {
            pos += 1;
            if pos == s.len { return false; }
        }
    }
    if seen_dc {
        if lc + rc >= 8 { return false; }
    } else {
        if lc != 8 { return false; }
    }
    var groups: u16[8] = [0; 8];
    for i in lc { groups[i] = left[i]; }
    for i in rc { groups[8 - rc + i] = right[i]; }
    for i in 8 {
        out[i * 2] = ((groups[i] >> 8) & 0xff) as u8;
        out[i * 2 + 1] = (groups[i] & 0xff) as u8;
    }
    return true;
}

fn format_ipv6_bytes(b: const u8[:], out: u8[>..]&) {
    if b.len < 16 { return; }
    var g: u16[8] = [0; 8];
    for i in 8 { g[i] = (((b[i * 2] as u16) << 8) | b[i * 2 + 1]); }
    // Find longest run of zero groups >= 2 for RFC 5952 compression
    var best_s: i64 = -1; var best_l: i64 = 0;
    var cur_s: i64 = -1; var cur_l: i64 = 0;
    for i in 8 {
        if g[i] == 0 {
            if cur_s < 0 { cur_s = i; cur_l = 1; } else { cur_l += 1; }
            if cur_l > best_l { best_s = cur_s; best_l = cur_l; }
        } else { cur_s = -1; cur_l = 0; }
    }
    if best_l < 2 { best_s = -1; best_l = 0; }
    let hex = "0123456789abcdef";
    var i: i64 = 0;
    while i < 8 {
        if i == best_s {
            out.append("::");
            i += best_l;
            continue;
        }
        if i > 0 && !(best_s >= 0 && i == best_s + best_l) { out.push(':'); }
        let v = g[i];
        var started = false;
        for sh in [12, 8, 4, 0] {
            let nib = ((v >> (sh as u16)) & 0xf) as i64;
            if nib != 0 || started || sh == 0 {
                out.push(hex[nib]);
                started = true;
            }
        }
        i += 1;
    }
}

fn derive_ipv6_from_cidr(cidr: const u8[:], host_id: i64, out: u8[>..]&) -> bool {
    out.clear();
    let sl = find(cidr, "/");
    if sl <= 0 || sl + 1 >= cidr.len { return false; }
    var base: u8[16] = [0; 16];
    if !parse_ipv6_bytes(cidr[..sl], base[..]) { return false; }
    let plen, pok = parse_int(cidr[sl + 1..]);
    if !pok || plen < 16 || plen > 112 { return false; }
    let eff = if host_id <= 0 { 1 } else { host_id & 0xffff };
    base[14] = ((eff >> 8) & 0xff) as u8;
    base[15] = (eff & 0xff) as u8;
    format_ipv6_bytes(base[..], out);
    return out.len > 0;
}

fn parse_ipv4_u32(s: const u8[:], out: u32&) -> bool {
    var oct: u8[4] = [0; 4];
    if !tls_pki::parse_ipv4(s, oct[..]) { return false; }
    out = ((oct[0] as u32) << 24) | ((oct[1] as u32) << 16) | ((oct[2] as u32) << 8) | oct[3];
    return true;
}

fn ipv4_in_cidr(ip_s: const u8[:], cidr_s: const u8[:]) -> bool {
    var ip_u: u32 = 0;
    if !parse_ipv4_u32(ip_s, ip_u) { return false; }
    let sl = find(cidr_s, "/");
    if sl <= 0 || sl + 1 >= cidr_s.len { return false; }
    var net_u: u32 = 0;
    if !parse_ipv4_u32(cidr_s[..sl], net_u) { return false; }
    let plen, pok = parse_int(cidr_s[sl + 1..]);
    if !pok || plen < 0 || plen > 32 { return false; }
    if plen == 0 { return true; }
    let shift = (32 - plen) as u32;
    let mask: u32 = (0xffffffff as u32) << shift;
    return (ip_u & mask) == (net_u & mask);
}

fn lb_source_allowed(ranges_json: const u8[:], peer_ip: const u8[:]) -> bool {
    if ranges_json.len < 4 || ranges_json == "[]" { return true; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(ranges_json, nodes, buf);
    if perr.len > 0 || !root || !root.first { return true; }
    var cur = root.first;
    var has_any = false;
    while cur {
        let cidr, ok = json::as_string(cur);
        if ok && cidr.len > 0 {
            has_any = true;
            if ipv4_in_cidr(peer_ip, cidr) { return true; }
        }
        cur .= cur.next;
    }
    return !has_any;
}

fn dns_lookup_ipv6(db: const kboot_orm::Db&, qname: const u8[:], ip6_out: u8[:]) -> bool {
    var parts_s: i64[8] = [0; 8]; var parts_e: i64[8] = [0; 8];
    var pc: i64 = 0; var p: i64 = 0;
    while p < qname.len && pc < 8 {
        var e = p;
        while e < qname.len && qname[e] != '.' { e += 1; }
        if e > p { parts_s[pc] = p; parts_e[pc] = e; pc += 1; }
        p = e + 1;
    }
    if pc < 1 { return false; }
    if pc == 5 && qname[parts_s[2]..parts_e[2]] == "pod" && qname[parts_s[3]..parts_e[3]] == "cluster" && qname[parts_s[4]..parts_e[4]] == "local" {
        var ip4: u8[4] = [0; 4]; var dotted: u8[>..] = [];
        if !parse_dashed_ipv4(qname[parts_s[0]..parts_e[0]], ip4[..], dotted) { return false; }
        let st, err = kboot_orm::db_prepare(db, "SELECT pod_ip6 FROM k3s_pods WHERE namespace=? AND pod_ip=? AND deletion_timestamp_ms=0 LIMIT 1");
        if kboot_ddd::is_err(err) { return false; }
        defer kboot_orm::sqlite_finalize(st);
        let _ = kboot_orm::sqlite_bind_text(st, 1, qname[parts_s[1]..parts_e[1]]);
        let _ = kboot_orm::sqlite_bind_text(st, 2, dotted[..]);
        if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return false; }
        var ip6_s: u8[>..] = [];
        let _ = kboot_orm::sqlite_col_text(st, 0, ip6_s);
        return parse_ipv6_bytes(ip6_s[..], ip6_out);
    }
    let svc = qname[parts_s[0]..parts_e[0]];
    let ns: const u8[:] = if pc >= 2 { qname[parts_s[1]..parts_e[1]] } else { "default" };
    let st, err = kboot_orm::db_prepare(db, "SELECT cluster_ip6 FROM k3s_services WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, svc);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return false; }
    var ip6_s: u8[>..] = [];
    let _ = kboot_orm::sqlite_col_text(st, 0, ip6_s);
    return parse_ipv6_bytes(ip6_s[..], ip6_out);
}

fn build_dns_response(db: const kboot_orm::Db&, q: const u8[:], resp: u8[>..]&) -> bool {
    resp.clear();
    if q.len < 17 || (q[2] & 0xfa) != 0 || q[4] != 0 || q[5] != 1 { return false; }
    // Decode QNAME starting at byte 12
    var qname: u8[>..] = [];
    var pos: i64 = 12;
    while pos < q.len {
        let l = q[pos] as i64;
        pos += 1;
        if l == 0 { break; }
        if l > 63 || pos + l > q.len || pos+l >= 267 { return false; }
        if qname.len > 0 { qname.push('.'); }
        for j in l {
            var c = q[pos + j];
            if c == '.' || c == 0 { return false; }
            if c >= 'A' && c <= 'Z' { c += 32; }
            qname.push(c);
        }
        pos += l;
    }
    if pos > 267 || pos + 4 > q.len || q[pos+2] != 0 || q[pos+3] != 1 { return false; }
    let q_end = pos + 4;
    let qtype = ((q[pos] as i64) << 8) | q[pos + 1];

    var ip4: u8[4] = [0; 4];
    var ptr_wire: u8[>..] = [];
    var port: i64 = 0; var rcode: u8 = 3;
    var target: i64 = 12;
    if ends_with(qname[..], ".in-addr.arpa") {
        var ps: i64[8] = [0; 8]; var pe: i64[8] = [0; 8]; var pc: i64 = 0; var i: i64 = 0;
        while i < qname.len && pc < 8 {
            var e = i;
            while e < qname.len && qname[e] != '.' { e += 1; }
            if e > i { ps[pc] = i; pe[pc] = e; pc += 1; }
            i = e + 1;
        }
        if pc == 6 && qname[ps[4]..pe[4]] == "in-addr" && qname[ps[5]..pe[5]] == "arpa" {
            rcode = dns_lookup_ptr(db, ps[..], pe[..], qname[..], ptr_wire);
        }
    } else if qname.len > 0 && qname[0] == '_' {
        // _port._proto.service.namespace.svc.cluster.local. Wire labels
        // use length octets; the normalized name uses dots in their place.
        let first = q[12] as i64;
        if first > 1 && qname.len > first+6 && q[13+first] == 4 {
            let protocol = qname[first+1..first+5];
            if protocol == "_tcp" || protocol == "_udp" {
                target = 12+first+6;
                rcode = dns_lookup_service(db,qname[first+6..],ip4[..],qname[1..first],
                    if protocol == "_tcp" { "TCP" } else { "UDP" },port);
            }
        }
    } else {
        rcode = dns_lookup_service(db,qname[..],ip4[..],"","",port);
    }
    var ip6: u8[16] = [0; 16];
    let found_a = rcode == 0 && port == 0 && ptr_wire.len == 0 && qtype == 1;
    let found_aaaa = rcode == 0 && port == 0 && ptr_wire.len == 0 && qtype == 28 && dns_lookup_ipv6(db, qname[..], ip6[..]);
    let found_srv = rcode == 0 && port > 0 && qtype == 33;
    let found_ptr = rcode == 0 && ptr_wire.len > 0 && qtype == 12;

    // Header (12 bytes): RFC 4074 — return NOERROR (empty answer) for non-A/AAAA queries on existing names
    resp.push(q[0]); resp.push(q[1]); // ID
    resp.push(0x80 | (q[2] & 1)); // QR, echo RD
    resp.push(0x80 | rcode);
    resp.push(0); resp.push(1);       // QDCOUNT=1
    resp.push(0); resp.push(if found_a || found_aaaa || found_srv || found_ptr { 1 } else { 0 }); // ANCOUNT
    resp.push(0); resp.push(0);       // NSCOUNT=0
    resp.push(0); resp.push(0);       // ARCOUNT=0
    // Question echo
    resp.append(q[12..q_end]);
    if found_a {
        // Answer RR: pointer 0xC00C, Type A(1), Class IN(1), TTL 30s, RDLENGTH 4, IPv4
        let rr: u8[12] = [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4];
        resp.append(rr[..]);
        resp.append(ip4[..]);
    } else if found_aaaa {
        // Answer RR: pointer 0xC00C, Type AAAA(28), Class IN(1), TTL 30s, RDLENGTH 16, IPv6
        let rr: u8[12] = [0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16];
        resp.append(rr[..]);
        resp.append(ip6[..]);
    } else if found_srv {
        // RFC 2782 forbids compressing the target. Copy the validated suffix
        // including its root label; do not expose the backend targetPort.
        let size = 6+pos-target;
        let rr: u8[18] = [0xc0,12,0,33,0,1,0,0,0,30,(size >> 8) as! u8,(size & 255) as! u8,
                         0,0,0,0,(port >> 8) as! u8,(port & 255) as! u8];
        resp.append(rr[..]);
        resp.append(q[target..pos]);
    } else if found_ptr {
        let size = ptr_wire.len;
        let rr: u8[12] = [0xc0, 0x0c, 0, 12, 0, 1, 0, 0, 0, 30, (size >> 8) as! u8, (size & 255) as! u8];
        resp.append(rr[..]);
        resp.append(ptr_wire[..]);
    }
    return true;
}

// ExecSync can wait on a guest that is itself waiting for a UDP or TCP DNS reply.
struct DnsReady { ok: bool }
struct DnsStop { stop: bool }
struct DnsTcpReady { ok: bool }
struct DnsTcpStop { stop: bool }

thread_fn serve_dns_udp(fd: i64, path: u8[]) {
    var db, err = kboot_orm::db_open_sqlite(path[..]);
    qput(DnsReady { ok: !kboot_ddd::is_err(err) });
    if kboot_ddd::is_err(err) { return; }
    defer kboot_orm::db_close(db);
    var q: u8[>..] = []; var peer: u8[>..] = []; var port: i32 = 0;
    var ans: u8[>..] = [];
    loop {
        let _, stop = qpoll<DnsStop>();
        if stop { return; }
        q.clear(); peer.clear();
        let n = net::recvfrom(fd,q,4096,peer,port,200);
        if n == -2 { continue; }
        if n < 0 { abort("DNS receive failed"); }
        if build_dns_response(db,q[..],ans) {
            let _ = net::sendto_some(fd,ans[..],peer[..],port);
        }
    }
}

fn handle_dns_tcp_sync(fd: i64, db: const kboot_orm::Db&) {
    defer net::close(fd);
    let _ = net::set_timeout(fd, 2000, 2000);
    var hdr: u8[>..] = [];
    while hdr.len < 2 {
        let n = net::read(fd, hdr, 2 - hdr.len);
        if n <= 0 { return; }
    }
    let mlen = ((hdr[0] as i64) << 8) | hdr[1];
    if mlen < 12 || mlen > 4096 { return; }
    var q: u8[>..] = [];
    while q.len < mlen {
        let n = net::read(fd, q, mlen - q.len);
        if n <= 0 { return; }
    }
    var ans: u8[>..] = [];
    if !build_dns_response(db, q[..], ans) { return; }
    var framed: u8[>..] = [];
    framed.push(((ans.len >> 8) & 0xff) as! u8);
    framed.push((ans.len & 0xff) as! u8);
    framed.append(ans[..]);
    let _ = net::write_all(fd, framed[..]);
}

thread_fn serve_dns_tcp(fd: i64, path: u8[]) {
    var db, err = kboot_orm::db_open_sqlite(path[..]);
    qput(DnsTcpReady { ok: !kboot_ddd::is_err(err) });
    if kboot_ddd::is_err(err) { return; }
    defer kboot_orm::db_close(db);
    loop {
        let _, stop = qpoll<DnsTcpStop>();
        if stop { return; }
        let cfd = net::accept(fd, 200);
        if cfd <= 0 { continue; }
        handle_dns_tcp_sync(cfd, db);
    }
}

// ---------------------------------------------------------------------------
// 2b. Pure-K SHA-1 & RFC 6455 WebSocket Framing for Native `kubectl exec`
//     (`v5.channel.k8s.io` — 100% Pure K, zero C!)
// ---------------------------------------------------------------------------

fn rotl32(x: u32, n: u32) -> u32 {
    return (x << n) | (x >> (32 - n));
}

fn sha1_digest(msg: const u8[:]) -> u8[20] {
    var h0: u32 = 0x67452301;
    var h1: u32 = 0xefcdab89;
    var h2: u32 = 0x98badcfe;
    var h3: u32 = 0x10325476;
    var h4: u32 = 0xc3d2e1f0;

    var buf: u8[>..] = [];
    buf.append(msg);
    let bit_len: u64 = (msg.len as! u64) * 8;
    buf.push(0x80);
    while (buf.len % 64) != 56 { buf.push(0); }
    for bi in 8 {
        let shift = (56 - bi * 8) as! u32;
        buf.push(((bit_len >> shift) & 0xff) as! u8);
    }

    var w: u32[80] = [0; 80];
    var off: i64 = 0;
    while off < buf.len {
        for i in 16 {
            let p = off + i * 4;
            w[i] = ((buf[p] as u32) << 24) | ((buf[p + 1] as u32) << 16) | ((buf[p + 2] as u32) << 8) | buf[p + 3];
        }
        var i: i64 = 16;
        while i < 80 {
            w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
            i += 1;
        }
        var a = h0; var b = h1; var c = h2; var d = h3; var e = h4;
        for t in 80 {
            var f: u32 = 0;
            var k: u32 = 0;
            if t < 20 { f = (b & c) | ((~b) & d); k = 0x5a827999; }
            else if t < 40 { f = b ^ c ^ d; k = 0x6ed9eba1; }
            else if t < 60 { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
            else { f = b ^ c ^ d; k = 0xca62c1d6; }
            let temp = rotl32(a, 5) + f + e + k + w[t];
            e = d; d = c; c = rotl32(b, 30); b = a; a = temp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
        off += 64;
    }

    var out: u8[20] = [0; 20];
    let hs: u32[5] = [h0, h1, h2, h3, h4];
    for i in 5 {
        out[i * 4] = ((hs[i] >> 24) & 0xff) as! u8;
        out[i * 4 + 1] = ((hs[i] >> 16) & 0xff) as! u8;
        out[i * 4 + 2] = ((hs[i] >> 8) & 0xff) as! u8;
        out[i * 4 + 3] = (hs[i] & 0xff) as! u8;
    }
    return out;
}

fn ws_compute_accept(client_key: const u8[:], out: u8[>..]&) {
    out.clear();
    var combined: u8[>..] = [];
    combined.append(client_key);
    combined.append("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let dig = sha1_digest(combined[..]);
    base64::encode(out, dig[..]);
}

// One Kubernetes channel byte per frame. Keep frame lengths within 16 bits.
fn ws_append_channel(channel_id: u8, payload: const u8[:], out: u8[>..]&) {
    var off: i64 = 0;
    while off < payload.len {
        let take = if payload.len - off > 16384 { 16384 } else { payload.len - off };
        let total = take + 1;
        out.push(0x82);
        if total < 126 {
            out.push(total as! u8);
        } else {
            out.push(126);
            out.push((total >> 8) as! u8);
            out.push((total & 0xff) as! u8);
        }
        out.push(channel_id);
        out.append(payload[off..off + take]);
        off += take;
    }
}

fn ws_append_close_frame(out: u8[>..]&) {
    out.push(0x88);
    out.push(0x02);
    out.push(0x03);
    out.push(0xe8); // 1000 Normal Closure
}

fn hex_nib(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return (c - '0') as! i32; }
    if c >= 'a' && c <= 'f' { return (c - 'a' + 10) as! i32; }
    if c >= 'A' && c <= 'F' { return (c - 'A' + 10) as! i32; }
    return -1;
}

fn parse_exec_query_cmd_json(query: const u8[:], out_json: u8[>..]&) -> bool {
    out_json.clear();
    out_json.push('[');
    var pos: i64 = 0;
    var cnt: i64 = 0;
    var dec: u8[>..] = [];
    while pos < query.len {
        var amp = pos;
        while amp < query.len && query[amp] != '&' { amp += 1; }
        let part = query[pos..amp];
        if starts_with(part, "command=") {
            let raw = part[8..];
            dec.clear();
            var i: i64 = 0;
            while i < raw.len {
                if raw[i] == '%' {
                    if i + 2 >= raw.len { return false; }
                    let hi = hex_nib(raw[i + 1]);
                    let lo = hex_nib(raw[i + 2]);
                    if hi < 0 || lo < 0 || (hi == 0 && lo == 0) { return false; }
                    dec.push(((hi << 4) | lo) as! u8);
                    i += 3;
                    continue;
                }
                if raw[i] == '+' { dec.push(' '); }
                else { dec.push(raw[i]); }
                i += 1;
            }
            if cnt == 0 && dec.len == 0 { return false; }
            if cnt > 0 { out_json.push(','); }
            json::format_string(out_json, dec[..]);
            cnt += 1;
        }
        pos = amp + 1;
    }
    out_json.push(']');
    if cnt == 0 { out_json.clear(); return false; }
    return true;
}

// ---------------------------------------------------------------------------
// 3. Pure-K Built-in L7 HTTP Ingress Reverse Proxy (`k3s_ingresses` + `k3s_endpoints`)
// ---------------------------------------------------------------------------

// Match Gateway API `HTTPRoute` custom objects (`gateway.networking.k8s.io/v1`) when no Ingress matches.
fn match_httproute(db: const kboot_orm::Db&, host: const u8[:], path: const u8[:],
                   ns_out: u8[>..]&, svc_out: u8[>..]&, port_out: i64&) -> bool {
    ns_out.clear(); svc_out.clear(); port_out = 80;
    let stmt, err = kboot_orm::db_prepare(db, "SELECT namespace, spec_json FROM k3s_custom_objects WHERE group_name='gateway.networking.k8s.io' AND plural='httproutes'");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    var r_ns: u8[>..] = []; var raw: u8[>..] = [];
    var best_ns: u8[..63] = ""; var best_svc: u8[..63] = "";
    var best_len: i64 = -1;
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        r_ns.clear(); raw.clear();
        let _ = kboot_orm::sqlite_col_text(stmt, 0, r_ns);
        let _ = kboot_orm::sqlite_col_text(stmt, 1, raw);
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(raw[..], nodes, buf);
        if perr.len > 0 || !root { continue; }
        var spec: json::Node? = json::member(root, "spec");
        if !spec { spec .= root; }
        let hnames = json::member(spec, "hostnames");
        var host_ok = true;
        if hnames && hnames.first {
            host_ok = false;
            var hn = hnames.first;
            while hn {
                let hs, ok = json::as_string(hn);
                if ok && ci_eq(hs, host) { host_ok = true; break; }
                hn .= hn.next;
            }
        }
        if !host_ok { continue; }
        let rules = json::member(spec, "rules");
        if !rules { continue; }
        var rule = rules.first;
        while rule {
            let brefs = json::member(rule, "backendRefs");
            var bref: json::Node? = null;
            if brefs { bref .= brefs.first; }
            if bref {
                let bname, nok = json::as_string(json::member(bref, "name"));
                let bns, nsok = json::as_string(json::member(bref, "namespace"));
                let bport, pok = json::as_i64(json::member(bref, "port"));
                if nok && bname.len > 0 {
                    let matches = json::member(rule, "matches");
                    if !matches || !matches.first {
                        if best_len < 0 {
                            best_len = 0;
                            best_ns = kboot_ddd::clip(if nsok && bns.len > 0 { bns } else { r_ns[..] }, 63);
                            best_svc = kboot_ddd::clip(bname, 63);
                            port_out = if pok && bport > 0 { bport } else { 80 };
                        }
                    } else {
                        var m = matches.first;
                        while m {
                            let pnode = json::member(m, "path");
                            let pval, pvok = json::as_string(json::member(pnode, "value"));
                            let pfx: const u8[:] = if pvok && pval.len > 0 { pval } else { "/" };
                            if starts_with(path, pfx) && pfx.len > best_len {
                                best_len = pfx.len;
                                best_ns = kboot_ddd::clip(if nsok && bns.len > 0 { bns } else { r_ns[..] }, 63);
                                best_svc = kboot_ddd::clip(bname, 63);
                                port_out = if pok && bport > 0 { bport } else { 80 };
                            }
                            m .= m.next;
                        }
                    }
                }
            }
            rule .= rule.next;
        }
    }
    if best_len >= 0 && best_svc.len > 0 {
        ns_out.append(best_ns[..]);
        svc_out.append(best_svc[..]);
        return true;
    }
    return false;
}

fn connect_ingress(rt: const cri_runtime::RuntimeClient&, db: const kboot_orm::Db&, host: const u8[:], path: const u8[:],
                           ip_out: u8[>..]&, port_out: i32&,
                           local_node: const u8[:] = "", relay_secret: const u8[:] = "") -> i64 {
    ip_out.clear();
    port_out = 80;
    let stmt, err = kboot_orm::db_prepare(db, "SELECT namespace, host, path_prefix, service_name, service_port FROM k3s_ingresses ORDER BY LENGTH(path_prefix) DESC");
    if kboot_ddd::is_err(err) { return -2; }
    var matched_ns: u8[>..] = [];
    var matched_svc: u8[>..] = [];
    var matched_port: i64 = 80;
    var found = false;
    var r_ns: u8[>..] = []; var r_h: u8[>..] = []; var r_p: u8[>..] = []; var r_svc: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        r_ns.clear(); r_h.clear(); r_p.clear(); r_svc.clear();
        let _ = kboot_orm::sqlite_col_text(stmt, 0, r_ns);
        let _ = kboot_orm::sqlite_col_text(stmt, 1, r_h);
        let _ = kboot_orm::sqlite_col_text(stmt, 2, r_p);
        let _ = kboot_orm::sqlite_col_text(stmt, 3, r_svc);
        let r_sp = kboot_orm::sqlite_col_int(stmt, 4);
        let host_ok = r_h.len == 0 || ci_eq(r_h[..], host);
        let path_ok = r_p.len == 0 || starts_with(path, r_p[..]);
        if host_ok && path_ok {
            matched_ns.append(r_ns[..]);
            matched_svc.append(r_svc[..]);
            matched_port = r_sp;
            found = true;
            break;
        }
    }
    kboot_orm::sqlite_finalize(stmt);
    if !found && !match_httproute(db, host, path, matched_ns, matched_svc, matched_port) { return -2; }

    port_out = matched_port as! i32;
    return connect_service(rt,db,matched_ns[..],matched_svc[..],kboot_ddd::now_ms(),ip_out,port_out,"",str(matched_port),local_node,relay_secret);
}

fn dial_backend(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                ip: const u8[:], uid: const u8[:], port: i32,
                local_node: const u8[:] = "", relay_secret: const u8[:] = "",
                src_ip: const u8[:] = "127.0.0.1", src_ns: const u8[:] = "kube-system",
                src_labels: const u8[:] = "{}") -> i64 {
    if uid.len == 0 || ip.len == 0 { return -1; }
    let stmt,err = kboot_orm::db_prepare(db,"SELECT p.runtime_container_id,p.node_name,p.node_uid,p.namespace,p.labels_json,n.internal_ip,n.kubelet_port FROM k3s_pods p JOIN k3s_nodes n ON n.id=p.node_uid AND n.name=p.node_name WHERE p.id=? AND p.pod_ip=? AND p.phase='Running' AND p.deletion_timestamp_ms=0 AND n.ready=1 AND n.lease_expires_at_ms>=?");
    if kboot_ddd::is_err(err) { return -1; }
    let _ = kboot_orm::sqlite_bind_text(stmt,1,uid);
    let _ = kboot_orm::sqlite_bind_text(stmt,2,ip);
    let _ = kboot_orm::sqlite_bind_int(stmt,3,kboot_ddd::now_ms());
    var cid: u8[>..] = []; var node: u8[>..] = []; var node_uid: u8[>..] = [];
    var pod_ns: u8[>..] = []; var pod_labels: u8[>..] = [];
    var node_ip: u8[>..] = []; var kport: i64 = 0;
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        let _ = kboot_orm::sqlite_col_text(stmt,0,cid);
        let _ = kboot_orm::sqlite_col_text(stmt,1,node);
        let _ = kboot_orm::sqlite_col_text(stmt,2,node_uid);
        let _ = kboot_orm::sqlite_col_text(stmt,3,pod_ns);
        let _ = kboot_orm::sqlite_col_text(stmt,4,pod_labels);
        let _ = kboot_orm::sqlite_col_text(stmt,5,node_ip);
        kport = kboot_orm::sqlite_col_int(stmt,6);
    }
    kboot_orm::sqlite_finalize(stmt);
    if cid.len == 0 || node_uid.len == 0 { return -1; }
    var r_src_ns: u8[>..] = []; var r_src_lbl: u8[>..] = [];
    var has_cross_src = false;
    if local_node.len > 0 && node[..] != local_node {
        let est, eerr = kboot_orm::db_prepare(db, "SELECT namespace,labels_json FROM k3s_pods WHERE node_name=? AND namespace=? AND phase='Running' AND deletion_timestamp_ms=0 LIMIT 1");
        if !kboot_ddd::is_err(eerr) {
            let _ = kboot_orm::sqlite_bind_text(est, 1, local_node);
            let _ = kboot_orm::sqlite_bind_text(est, 2, pod_ns[..]);
            has_cross_src = kboot_orm::sqlite_step(est) == kboot_orm::SQLITE_ROW;
            if has_cross_src {
                let _ = kboot_orm::sqlite_col_text(est, 0, r_src_ns);
                let _ = kboot_orm::sqlite_col_text(est, 1, r_src_lbl);
            }
            kboot_orm::sqlite_finalize(est);
        }
    }
    let eff_src_ns: const u8[:] = if has_cross_src && r_src_ns.len > 0 { r_src_ns[..] } else { src_ns };
    let eff_src_lbl: const u8[:] = if has_cross_src && r_src_lbl.len > 0 { r_src_lbl[..] } else { src_labels };
    if !enterprise_service::networkpolicy_allows_ingress(db, pod_ns[..], pod_labels[..], port, eff_src_ns, src_ip, eff_src_lbl) ||
       (has_cross_src && !enterprise_service::networkpolicy_allows_egress(db, pod_ns[..], r_src_lbl[..], port, pod_ns[..], ip, pod_labels[..])) { return -1; }
    if local_node.len > 0 && node[..] != local_node && kport > 0 && relay_secret.len > 0 {
        return node_relay::remote_dial_pod(node_ip[..], kport as! i32, relay_secret, cid[..], uid, node[..], ip, port, node_uid[..]);
    }
    return cri_runtime::dial_pod_tcp(rt,cid[..],uid,node[..],ip,port,node_uid[..]);
}

async fn proxy_error(fd: i64, code: i32, msg: const u8[:]) {
    var resp = kboot_http::Response { .. };
    var wire: u8[>..] = [];
    kboot_http::resp_bytes(resp,code,"text/plain",msg);
    format_http_response(resp,false,wire);
    let _ = await net::write_async(fd,wire[..],3000);
}

async fn handle_ingress_client(fd: i64, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient,
                               local_node: const u8[:] = "", relay_secret: const u8[:] = "") {
    defer net::close(fd);
    var req_raw: u8[>..] = [];
    var hend: i64 = -1;
    var nl: i64 = -1;
    var body: u8[>..] = [];
    var close = false;
    while true {
        let n = await net::read_async(fd,req_raw,16384,3000);
        if n <= 0 || req_raw.len > 17 * 1024 * 1024 { break; }
        if hend < 0 {
            hend = find_crlfcrlf(req_raw[..]);
            if hend > 65536 { break; }
            if hend < 0 {
                if req_raw.len > 65536 { break; }
                continue;
            }
            nl = find(req_raw[..hend],"\r\n");
            if nl <= 0 { break; }
        }
        let consumed = request_frame(req_raw[..],hend,nl,body,close);
        if consumed < 0 { break; }
        if consumed == 0 { continue; }
        // One upstream request per connection. Do not forward pipelined bytes.
        await forward_ingress(fd,db,rt,req_raw[..hend],nl,body[..],local_node,relay_secret);
        return;
    }
    await proxy_error(fd,400,"k3s ingress: invalid request\n");
}

async fn forward_ingress(fd: i64, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient,
                         headers: const u8[:], nl: i64, body: const u8[:],
                         local_node: const u8[:] = "", relay_secret: const u8[:] = "") {
    let rline = headers[..nl];
    let sp1 = find(rline," ");
    let sp2 = find(rline[sp1+1..]," ");
    if sp1 <= 0 || sp2 <= 0 || find(rline,"\n") >= 0 || find(rline,"\r") >= 0 {
        await proxy_error(fd,400,"k3s ingress: invalid request line\n");
        return;
    }
    let path = rline[sp1+1..sp1+1+sp2];
    var host: u8[>..] = [];
    var fwd_hdrs: u8[>..] = [];
    fwd_hdrs.append(rline);
    fwd_hdrs.append("\r\n");
    var hp = nl + 2;
    while hp < headers.len {
        var le = hp;
        while le < headers.len && headers[le] != '\r' { le += 1; }
        let ln = headers[hp..le];
        let col = find(ln, ":");
        let hk = ln[..col];
        if ci_eq(hk,"host") {
            let hv = trim_ws(ln[col+1..]);
            let pcol = find(hv,":");
            if host.len > 0 || hv.len == 0 || pcol == 0 {
                await proxy_error(fd,400,"k3s ingress: invalid host\n");
                return;
            }
            host.append(if pcol > 0 { hv[..pcol] } else { hv });
        }
        if !ci_eq(hk,"connection") && !ci_eq(hk,"content-length") && !ci_eq(hk,"transfer-encoding") &&
           !ci_eq(hk,"trailer") && !ci_eq(hk,"expect") {
            fwd_hdrs.append(ln);
            fwd_hdrs.append("\r\n");
        }
        hp = le + 2;
    }
    format(fwd_hdrs,"Content-Length: ",body.len,"\r\nConnection: close\r\n\r\n");
    var pod_ip: u8[>..] = [];
    var pod_port: i32 = 80;
    let ufd = connect_ingress(rt,db, host[..], path, pod_ip, pod_port, local_node, relay_secret);
    if ufd == -2 {
        await proxy_error(fd,404,"k3s ingress: no route/pod\n");
        return;
    }

    if ufd <= 0 {
        await proxy_error(fd,502,"k3s ingress: upstream error\n");
        return;
    }
    defer net::close(ufd);

    if await net::write_async(ufd,fwd_hdrs[..],5000) != fwd_hdrs.len { return; }
    if body.len > 0 && await net::write_async(ufd,body,5000) != body.len { return; }
    var chunk: u8[>..] = [];
    while !is_cancelled() {
        chunk.clear();
        let n = await net::read_async(ufd, chunk, 16384, 5000);
        if n <= 0 { break; }
        if await net::write_async(fd, chunk[..], 5000) != chunk.len { break; }
    }
}

// ---------------------------------------------------------------------------
// 4. Pure-K L4 Service TCP Proxy (`NodePort` & `LoadBalancer` -> Ready Pods)
// ---------------------------------------------------------------------------

struct ServiceProxyConn {
    client_fd: i64 = 0,
    service_uid: u8[..63] = "",
    rr_seq: i64 = 0,
}

fn pod_on_node(db: const kboot_orm::Db&, uid: const u8[:], node_name: const u8[:]) -> bool {
    if node_name.len == 0 { return true; }
    let st, err = kboot_orm::db_prepare(db, "SELECT node_name FROM k3s_pods WHERE id=?");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, uid);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return false; }
    var nd: u8[>..] = [];
    let _ = kboot_orm::sqlite_col_text(st, 0, nd);
    return nd[..] == node_name;
}

fn connect_service(rt: const cri_runtime::RuntimeClient&, db: const kboot_orm::Db&, ns: const u8[:], svc_name: const u8[:],
                    rr_seq: i64, ip_out: u8[>..]&, port_out: i32&, service_uid: const u8[:] = "", requested: const u8[:] = "",
                    local_node: const u8[:] = "", relay_secret: const u8[:] = "") -> i64 {
    ip_out.clear();
    // Accepted sockets stay bound to the Service lifetime observed on accept.
    // HTTP Ingress and API proxy requests resolve the current name instead.
    let sql = if service_uid.len > 0 {
        "SELECT e.addresses_json,e.port,s.ports_json,s.external_traffic_policy,s.internal_traffic_policy FROM k3s_services s JOIN k3s_endpoints e ON e.namespace=s.namespace AND e.name=s.name WHERE s.id=?"
    } else {
        "SELECT e.addresses_json,e.port,s.ports_json,s.external_traffic_policy,s.internal_traffic_policy FROM k3s_endpoints e JOIN k3s_services s USING(namespace,name) WHERE namespace=? AND name=?"
    };
    let st, err = kboot_orm::db_prepare(db,sql);
    if kboot_ddd::is_err(err) { return -2; }
    if service_uid.len > 0 {
        let _ = kboot_orm::sqlite_bind_text(st,1,service_uid);
    } else {
        let _ = kboot_orm::sqlite_bind_text(st,1,ns);
        let _ = kboot_orm::sqlite_bind_text(st,2,svc_name);
    }
    var addrs_j: u8[>..] = [];
    var extended: u8[>..] = [];
    var etp: u8[>..] = [];
    var itp: u8[>..] = [];
    var ep_port: i64 = 0;
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let _ = kboot_orm::sqlite_col_text(st, 0, addrs_j);
        ep_port = kboot_orm::sqlite_col_int(st, 1);
        let _ = kboot_orm::sqlite_col_text(st,2,extended);
        let _ = kboot_orm::sqlite_col_text(st,3,etp);
        let _ = kboot_orm::sqlite_col_text(st,4,itp);
    }
    kboot_orm::sqlite_finalize(st);
    let require_local = local_node.len > 0 && ((service_uid.len > 0 && etp[..] == "Local") || (service_uid.len == 0 && itp[..] == "Local"));
    if addrs_j.len < 4 { return -2; }
    if extended.len > 0 {
        // HTTP callers must never dial a datagram target as TCP.
        var entries: json::Node[>..] = []; var scratch: u8[>..] = [];
        let ports, err_ports = json::parse(extended[..],entries,scratch);
        if err_ports.len > 0 || !ports { return -2; }
        var entry = ports.first;
        ep_port = 0;
        while entry {
            let protocol, _ = json::as_string(json::member(entry,"protocol"));
            let name, _ = json::as_string(json::member(entry,"name"));
            let number, _ = json::as_i64(json::member(entry,"port"));
            if protocol == "TCP" && (requested == name || requested == str(number)) {
                let target, valid = json::as_i64(json::member(entry,"targetPort"));
                if !valid || target <= 0 || target > 65535 { return -2; }
                ep_port = target;
                break;
            }
            entry .= entry.next;
        }
        if ep_port == 0 { return -2; }
    }
    if ep_port > 0 { port_out = ep_port as! i32; }

    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let root, perr = json::parse(addrs_j[..], nodes, jbuf);
    if perr.len > 0 || !root { return -2; }
    var count: i64 = 0;
    var cur .= root.first;
    while cur { count += 1; cur .= cur.next; }
    if count == 0 { return -2; }
    let pick = (rr_seq % count + count) % count;
    // Try each eligible backend once. Never replay a request after sending any bytes.
    cur .= root.first;
    for _ in pick { if !cur { return -2; } cur .= cur.next; }
    var eligible: i64 = 0;
    for _ in count {
        if !cur { cur .= root.first; }
        if !cur { return -2; }
        let pip,ok = json::as_string(json::member(cur,"ip"));
        let uid,owned = json::as_string(json::member(cur,"uid"));
        if ok && owned && pip.len > 0 && uid.len > 0 {
            if require_local && !pod_on_node(db, uid, local_node) {
                cur .= cur.next;
                continue;
            }
            eligible += 1;
            let fd = dial_backend(db,rt,pip,uid,port_out,local_node,relay_secret);
            if fd > 0 { ip_out.append(pip); return fd; }
        }
        cur .= cur.next;
    }
    if eligible == 0 { return -2; }
    return -1;
}

async fn handle_service_proxy_conn(job: ServiceProxyConn, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient, local_node: const u8[:], relay_secret: const u8[:] = "") {
    let fd = job.client_fd;
    defer net::close(fd);
    // Enforce `spec.loadBalancerSourceRanges` CIDR firewall on external Service connections.
    let fstmt, ferr = kboot_orm::db_prepare(db, "SELECT lb_source_ranges_json FROM k3s_services WHERE id=?");
    if !kboot_ddd::is_err(ferr) {
        let _ = kboot_orm::sqlite_bind_text(fstmt, 1, job.service_uid[..]);
        var ranges: u8[>..] = [];
        if kboot_orm::sqlite_step(fstmt) == kboot_orm::SQLITE_ROW {
            let _ = kboot_orm::sqlite_col_text(fstmt, 0, ranges);
        }
        kboot_orm::sqlite_finalize(fstmt);
        if ranges.len >= 4 && ranges[..] != "[]" {
            var peer_ip: u8[>..] = []; var peer_port: i32 = 0;
            let got_peer = net::peer_addr(fd, peer_ip, peer_port);
            if !got_peer || !lb_source_allowed(ranges[..], peer_ip[..]) {
                await proxy_error(fd, 403, "k3s proxy: blocked by loadBalancerSourceRanges\n");
                return;
            }
        }
    }
    var pod_ip: u8[>..] = [];
    var pod_port: i32 = 0;
    let ufd = connect_service(rt,db,"","",job.rr_seq,pod_ip,pod_port,job.service_uid[..],"",local_node,relay_secret);
    if ufd == -2 {
        await proxy_error(fd,503,"k3s proxy: no endpoints\n");
        return;
    }
    if ufd <= 0 {
        await proxy_error(fd,502,"k3s proxy: backend error\n");
        return;
    }
    defer net::close(ufd);

    // Both directions share one owner. Bound outstanding data per direction
    // and let the peer finish after a half-close, including server-first protocols.
    var upload = RelayBuffer { .. };
    var download = RelayBuffer { .. };
    var idle = clock_ns();
    var burst: i32 = 0;
    while !is_cancelled() {
        let sent = relay_step(fd,ufd,upload);
        if sent < 0 { break; }
        let received = relay_step(ufd,fd,download);
        if received < 0 || (upload.eof && download.eof) { break; }
        if sent + received == 0 {
            if clock_ns() - idle >= 30000000000 { break; }
            let _ = await delay_ms(2);
            burst = 0;
        } else {
            idle = clock_ns();
            burst += 1;
            if burst >= 16 { let _ = await delay_ms(1); burst = 0; }
        }
    }
}

struct RelayBuffer {
    offset: i64 = 0,
    eof: bool = false,
    bytes: u8[>..] = [],
}

fn relay_step(src: i64, dst: i64, pending: RelayBuffer&) -> i64 {
    if pending.eof { return 0; }
    if pending.offset == pending.bytes.len {
        pending.bytes.clear();
        pending.offset = 0;
        let n = net::read_some(src,pending.bytes,16384);
        if n == -2 { return 0; }
        if n < 0 { return -1; }
        if n == 0 {
            pending.eof = true;
            let _ = net::shutdown_write(dst);
            return 0;
        }
    }
    let written = net::write_some(dst,pending.bytes[pending.offset..]);
    if written > 0 { pending.offset += written; }
    return written;
}

async fn service_proxy_worker_task(ch: channel::Channel<ServiceProxyConn>, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient, local_node: const u8[:], relay_secret: const u8[:] = "") {
    while true {
        let job, ok = await channel::recv_async<ServiceProxyConn>(ch);
        if !ok { break; }
        await handle_service_proxy_conn(job, db, rt, local_node, relay_secret);
    }
}

struct ServiceListener {
    port: i32 = 0,
    uid: u8[..63] = "",
    fd: i64 = 0,
}

fn read_listeners(db: const kboot_orm::Db&, wanted: ServiceListener[>..]&) -> bool {
    let stmt, err = kboot_orm::db_prepare(db,"SELECT listen_port,service_id FROM k3s_listeners ORDER BY listen_port");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    var uid: u8[>..] = [];
    var previous: i64 = 0;
    while true {
        let rc = kboot_orm::sqlite_step(stmt);
        if rc == kboot_orm::SQLITE_DONE { return true; }
        if rc != kboot_orm::SQLITE_ROW { return false; }
        let port = kboot_orm::sqlite_col_int(stmt,0);
        uid.clear();
        let _ = kboot_orm::sqlite_col_text(stmt,1,uid);
        if port <= previous || port > 65535 || uid.len == 0 || uid.len > 63 { return false; }
        wanted.push(ServiceListener { port: port as i32, uid: uid[..], .. });
        previous = port;
    }
    return false;
}

// Merge two ordered sets. A different owner must get a new socket so the
// old accept queue cannot cross a delete/recreate boundary.
fn sync_listeners(db: const kboot_orm::Db&, bind_addr: const u8[:], active: ServiceListener[>..]&) {
    var wanted: ServiceListener[>..] = [];
    if !read_listeners(db,wanted) { return; }
    var i: i64 = 0;
    for w in wanted.len {
        while i < active.len && active[i].port < wanted[w].port {
            net::close(active[i].fd);
            i += 1;
        }
        if i < active.len && active[i].port == wanted[w].port {
            if active[i].uid[..] == wanted[w].uid[..] {
                wanted[w].fd = active[i].fd;
            } else {
                net::close(active[i].fd);
            }
            i += 1;
        }
    }
    while i < active.len { net::close(active[i].fd); i += 1; }
    active.clear();
    for w in wanted.len {
        if wanted[w].fd <= 0 { wanted[w].fd = net::listen_tcp(bind_addr,wanted[w].port); }
        if wanted[w].fd > 0 { active.push(wanted[w]); }
    }
}

async fn service_proxy_sync_task(db: kboot_orm::Db, bind_addr: const u8[:], ch: channel::Channel<ServiceProxyConn>) {
    var active: ServiceListener[>..] = [];
    var rr_seq: i64 = 0;
    var next_sync: i64 = 0;
    while !is_cancelled() {
        let now = clock_ns();
        if now >= next_sync {
            sync_listeners(db,bind_addr,active);
            next_sync = now + 250000000;
        }
        for i in active.len {
            let cfd = net::accept(active[i].fd,0);
            if cfd > 0 {
                rr_seq += 1;
                let job = ServiceProxyConn { client_fd: cfd, service_uid: active[i].uid, rr_seq: rr_seq };
                if !(await channel::send_async(ch,job)) { net::close(cfd); }
            }
        }
        let _ = await delay_ms(if active.len > 0 { 15 } else { 50 });
    }
    for i in active.len { net::close(active[i].fd); }
    channel::close(ch);
}

// ---------------------------------------------------------------------------
// 5. Pure-K Cross-Node Flat Pod & ClusterIP Overlay Mesh (`overlay-routes.txt`)
// ---------------------------------------------------------------------------

struct OverlayRoute {
    vip: u8[..31] = "",
    vport: i32 = 0,
    kind: i32 = 0, // 1 = remote Pod, 2 = ClusterIP Service
    pod_uid: u8[..63] = "",
    svc_ns: u8[..63] = "",
    svc_name: u8[..63] = "",
    listen_port: i32 = 0,
    fd: i64 = 0,
}

struct OverlayProxyConn {
    client_fd: i64 = 0,
    kind: i32 = 0,
    vip: u8[..31] = "",
    vport: i32 = 0,
    pod_uid: u8[..63] = "",
    svc_ns: u8[..63] = "",
    svc_name: u8[..63] = "",
    rr_seq: i64 = 0,
}

fn push_overlay_unique(list: OverlayRoute[>..]&, item: OverlayRoute) {
    if list.len >= 60 || item.vip.len == 0 || item.vport <= 0 || item.vport > 65535 { return; }
    for i in list.len {
        if list[i].vip[..] == item.vip[..] && list[i].vport == item.vport { return; }
    }
    list.push(item);
}

fn read_overlay_routes(db: const kboot_orm::Db&, local_node: const u8[:], wanted: OverlayRoute[>..]&) -> bool {
    wanted.clear();
    if local_node.len == 0 { return true; }
    let now = kboot_ddd::now_ms();
    // 1. Remote Running Pods on other Ready nodes
    let st, err = kboot_orm::db_prepare(db, "SELECT p.id,p.pod_ip,p.container_port FROM k3s_pods p JOIN k3s_nodes n ON n.id=p.node_uid AND n.name=p.node_name WHERE p.phase='Running' AND p.deletion_timestamp_ms=0 AND p.pod_ip!='' AND p.node_name!=? AND n.ready=1 AND n.lease_expires_at_ms>=? ORDER BY p.pod_ip");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, local_node);
    let _ = kboot_orm::sqlite_bind_int(st, 2, now);
    var uid: u8[>..] = []; var pip: u8[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        uid.clear(); pip.clear();
        let _ = kboot_orm::sqlite_col_text(st, 0, uid);
        let _ = kboot_orm::sqlite_col_text(st, 1, pip);
        let cport = kboot_orm::sqlite_col_int(st, 2);
        let eff_p = if cport > 0 && cport <= 65535 { cport as! i32 } else { 80 };
        push_overlay_unique(wanted, OverlayRoute { vip: kboot_ddd::clip(pip[..], 31), vport: eff_p, kind: 1, pod_uid: kboot_ddd::clip(uid[..], 63), .. });
    }
    kboot_orm::sqlite_finalize(st);

    // 2. ClusterIP Services that have at least one remote endpoint (and register remote Pod targetPort too)
    let sst, serr = kboot_orm::db_prepare(db, "SELECT s.namespace,s.name,s.cluster_slot,s.port,e.port,e.addresses_json FROM k3s_services s JOIN k3s_endpoints e ON e.namespace=s.namespace AND e.name=s.name WHERE s.service_type!='ExternalName' AND s.cluster_slot>0 ORDER BY s.cluster_slot");
    if kboot_ddd::is_err(serr) { return true; }
    var sns: u8[>..] = []; var snm: u8[>..] = []; var cip: u8[>..] = []; var addrs: u8[>..] = [];
    while kboot_orm::sqlite_step(sst) == kboot_orm::SQLITE_ROW {
        sns.clear(); snm.clear(); cip.clear(); addrs.clear();
        let _ = kboot_orm::sqlite_col_text(sst, 0, sns);
        let _ = kboot_orm::sqlite_col_text(sst, 1, snm);
        let cslot = kboot_orm::sqlite_col_int(sst, 2);
        let sport = kboot_orm::sqlite_col_int(sst, 3);
        let tport = kboot_orm::sqlite_col_int(sst, 4);
        let _ = kboot_orm::sqlite_col_text(sst, 5, addrs);
        if (sns[..] == "kube-system" && snm[..] == "kube-dns") || !config_ctx::cluster_ip_for_slot(cslot, cip) { continue; }
        if addrs.len < 4 || sport <= 0 || sport > 65535 { continue; }
        var jnodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let root, perr = json::parse(addrs[..], jnodes, jbuf);
        if perr.len > 0 || !root { continue; }
        var has_remote = false;
        var cur .= root.first;
        while cur {
            let eip, ok1 = json::as_string(json::member(cur, "ip"));
            let euid, ok2 = json::as_string(json::member(cur, "uid"));
            if ok1 && ok2 && eip.len > 0 && euid.len > 0 && !pod_on_node(db, euid, local_node) {
                has_remote = true;
                if tport > 0 && tport <= 65535 {
                    push_overlay_unique(wanted, OverlayRoute { vip: kboot_ddd::clip(eip, 31), vport: tport as! i32, kind: 1, pod_uid: kboot_ddd::clip(euid, 63), .. });
                }
            }
            cur .= cur.next;
        }
        if has_remote {
            push_overlay_unique(wanted, OverlayRoute {
                vip: kboot_ddd::clip(cip[..], 31), vport: sport as! i32, kind: 2,
                svc_ns: kboot_ddd::clip(sns[..], 63), svc_name: kboot_ddd::clip(snm[..], 63), ..
            });
        }
    }
    kboot_orm::sqlite_finalize(sst);
    return true;
}

fn sync_overlay_routes_local(db: const kboot_orm::Db&, local_node: const u8[:], routes_file: const u8[:],
                             active: OverlayRoute[>..]&, last_manifest: u8[>..]&) {
    var wanted: OverlayRoute[>..] = [];
    if !read_overlay_routes(db, local_node, wanted) { return; }
    var next: OverlayRoute[>..] = [];
    for i in active.len {
        var keep = false;
        for w in wanted.len {
            if wanted[w].vip[..] == active[i].vip[..] && wanted[w].vport == active[i].vport &&
               wanted[w].kind == active[i].kind && wanted[w].pod_uid[..] == active[i].pod_uid[..] &&
               wanted[w].svc_ns[..] == active[i].svc_ns[..] && wanted[w].svc_name[..] == active[i].svc_name[..] {
                wanted[w].fd = active[i].fd;
                wanted[w].listen_port = active[i].listen_port;
                keep = true;
                break;
            }
        }
        if !keep && active[i].fd > 0 { net::close(active[i].fd); }
    }
    for w in wanted.len {
        if wanted[w].fd <= 0 {
            let lfd = net::listen_tcp("127.0.0.1", 0);
            if lfd > 0 {
                wanted[w].fd = lfd;
                wanted[w].listen_port = net::local_port(lfd);
            }
        }
        if wanted[w].fd > 0 && wanted[w].listen_port > 0 { next.push(wanted[w]); }
    }
    active.clear();
    for i in next.len { active.push(next[i]); }

    var manifest: u8[>..] = [];
    for i in active.len {
        format(manifest, active[i].vip[..], " ", active[i].vport, " 127.0.0.1 ", active[i].listen_port, "\n");
    }
    if manifest[..] != last_manifest[..] {
        if manifest.len > 0 || file_exists(routes_file) {
            let _ = write_file_atomic(routes_file, manifest[..]);
        }
        last_manifest.clear();
        last_manifest.append(manifest[..]);
    }
}

struct OverlayStop { stop: bool }

struct OverlayPool {
    ch: channel::Channel<OverlayProxyConn> = channel::Channel<OverlayProxyConn> { .. },
    sync_tid: i64 = 0,
    workers: i64[4] = [0; 4],
    active: bool = false,
}

thread_fn overlay_worker_thread(ch: channel::Channel<OverlayProxyConn>, db_path: u8[],
                                rt: cri_runtime::RuntimeClient, local_node: u8[], relay_secret: u8[]) {
    var wdb, oerr = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(oerr) { return; }
    defer kboot_orm::db_close(wdb);
    loop {
        let job, r = channel::try_recv<OverlayProxyConn>(ch);
        if r < 0 { return; }
        if r == 0 { sleep_ms(2); continue; }
        let fd = job.client_fd;
        if fd <= 0 { continue; }
        var ufd: i64 = -1;
        if job.kind == 1 {
            ufd = dial_backend(wdb, rt, job.vip[..], job.pod_uid[..], job.vport, local_node[..], relay_secret[..]);
        } else if job.kind == 2 {
            var pip: u8[>..] = []; var pport: i32 = 0;
            ufd = connect_service(rt, wdb, job.svc_ns[..], job.svc_name[..], job.rr_seq, pip, pport, "", str(job.vport), local_node[..], relay_secret[..]);
        }
        if ufd > 0 {
            node_relay::pump_pair(fd, ufd);
            net::close(ufd);
        }
        net::close(fd);
    }
}

thread_fn overlay_sync_thread(db_path: u8[], local_node: u8[], routes_file: u8[],
                              ch: channel::Channel<OverlayProxyConn>) {
    var odb, oerr = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(oerr) { channel::close(ch); return; }
    defer kboot_orm::db_close(odb);
    var active: OverlayRoute[>..] = [];
    var last_manifest: u8[>..] = [];
    var rr_seq: i64 = 0;
    var next_sync: i64 = 0;
    loop {
        let _, stopped = qpoll<OverlayStop>();
        if stopped { break; }
        let now = clock_ns();
        if now >= next_sync {
            if routes_file.len > 0 {
                sync_overlay_routes_local(odb, local_node[..], routes_file[..], active, last_manifest);
            }
            next_sync = now + 350000000;
        }
        for i in active.len {
            let cfd = net::accept(active[i].fd, 0);
            if cfd > 0 {
                rr_seq += 1;
                let job = OverlayProxyConn {
                    client_fd: cfd,
                    kind: active[i].kind,
                    vip: active[i].vip,
                    vport: active[i].vport,
                    pod_uid: active[i].pod_uid,
                    svc_ns: active[i].svc_ns,
                    svc_name: active[i].svc_name,
                    rr_seq: rr_seq,
                };
                if channel::try_send<OverlayProxyConn>(ch, job) != 1 { net::close(cfd); }
            }
        }
        sleep_ms(if active.len > 0 { 5 } else { 50 });
    }
    for i in active.len { net::close(active[i].fd); }
    channel::close(ch);
}

fn start_overlay_pool(db_path: const u8[:], rt: const cri_runtime::RuntimeClient&,
                      local_node: const u8[:], relay_secret: const u8[:],
                      routes_file: const u8[:], pool: OverlayPool&) {
    if routes_file.len == 0 { return; }
    pool.ch = channel::open<OverlayProxyConn>(64);
    var db1: u8[>..] = []; db1.append(db_path);
    var ln1: u8[>..] = []; ln1.append(local_node);
    var rf1: u8[>..] = []; rf1.append(routes_file);
    pool.sync_tid = thread_spawn(overlay_sync_thread, db1[..], ln1[..], rf1[..], pool.ch);
    for i in 4 {
        var dbw: u8[>..] = []; dbw.append(db_path);
        var lnw: u8[>..] = []; lnw.append(local_node);
        var rsw: u8[>..] = []; rsw.append(relay_secret);
        pool.workers[i] = thread_spawn(overlay_worker_thread, pool.ch, dbw[..], rt, lnw[..], rsw[..]);
    }
    pool.active = true;
}

fn stop_overlay_pool(pool: OverlayPool&) {
    if !pool.active { return; }
    qput(OverlayStop { stop: true });
    if pool.sync_tid > 0 { thread_wait(pool.sync_tid); }
    channel::close(pool.ch);
    for i in 4 {
        if pool.workers[i] > 0 { thread_wait(pool.workers[i]); }
    }
    channel::release(pool.ch);
    pool.active = false;
}
