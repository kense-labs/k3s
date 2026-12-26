// Infrastructure Layer: 100% Pure-K Network Services
// - UDP/TCP Service DNS (ClusterIP A and named TCP/UDP SRV records)
// - L7 HTTP Ingress Reverse Proxy (`Host` + `Path` prefix -> live container IP)
// - HTTP/1.1 framing over Pure-K TLS 1.3 + mTLS Channel

namespace net_services;

import std;
import src.domain.cluster_ctx;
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
import src.infrastructure.network_policy_store;
import src.infrastructure.node_relay;
import src.domain.config_ctx;
import src.domain.enterprise_ctx;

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
            if sz == 0 {
                // RFC 9112: last-chunk may be followed by optional trailer-section then CRLF.
                if buf.len - cp < 2 { return 0; }
                if buf[cp] == '\r' && buf[cp + 1] == '\n' {
                    consumed = cp + 2;
                    done_chunks = true;
                    break;
                }
                let tr_end = find_crlfcrlf(buf[cp..]);
                if tr_end < 0 {
                    return if buf.len - cp > 16384 { -1 } else { 0 };
                }
                if tr_end > 16384 { return -1; }
                consumed = cp + tr_end + 4;
                done_chunks = true;
                break;
            }
            if buf.len - cp < sz + 2 { return 0; }
            if buf[cp+sz] != '\r' || buf[cp+sz+1] != '\n' { return -1; }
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
fn try_parse_http_request(buf: u8[>..]&, req: kboot_http::RequestSync&,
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

    // Populate kboot_http::RequestSync cleanly
    kboot_http::req_reset(req);
    req.method = kboot_ddd::clip(method, 15);
    req.raw_target = kboot_ddd::clip(raw_target, 1023);
    let qm = find(raw_target, "?");
    if qm >= 0 {
        req.path = kboot_ddd::clip(raw_target[..qm], 511);
        let qraw = raw_target[qm + 1..];
        req.query = kboot_ddd::clip(qraw, 511);
        if qraw.len > 511 {
            req.long_query.append(qraw);
        }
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
            // Store client headers in req.raw_hdrs without 511-byte truncation (supports large OIDC JWTs).
            if !ci_starts_with(k, "x-k3s-") {
                req.raw_hdrs.append(k);
                req.raw_hdrs.append(": ");
                req.raw_hdrs.append(v);
                req.raw_hdrs.append("\r\n");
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

fn format_http_response(resp: const kboot_http::ResponseSync&, keep_alive: bool, out: u8[>..]&) {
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
    if pc == 6 && name.len == 0 &&
       qname[parts_s[3]..parts_e[3]] == "svc" && qname[parts_s[4]..parts_e[4]] == "cluster" && qname[parts_s[5]..parts_e[5]] == "local" {
        // Headless/subdomain Pod DNS: `<pod-hostname>.<svc>.<ns>.svc.cluster.local`
        let h_pod = qname[parts_s[0]..parts_e[0]];
        let h_svc = qname[parts_s[1]..parts_e[1]];
        let h_ns = qname[parts_s[2]..parts_e[2]];
        let pst, perr = kboot_orm::db_prepare(db, "SELECT name, pod_ip, template_extra FROM k3s_pods WHERE namespace=? AND phase='Running' AND deletion_timestamp_ms=0 AND pod_ip!=''");
        if !kboot_ddd::is_err(perr) {
            let _ = kboot_orm::sqlite_bind_text(pst, 1, h_ns);
            var pnm: u8[>..] = []; var pip: u8[>..] = []; var pex: u8[>..] = [];
            while kboot_orm::sqlite_step(pst) == kboot_orm::SQLITE_ROW {
                pnm.clear(); pip.clear(); pex.clear();
                let _ = kboot_orm::sqlite_col_text(pst, 0, pnm);
                let _ = kboot_orm::sqlite_col_text(pst, 1, pip);
                let _ = kboot_orm::sqlite_col_text(pst, 2, pex);
                var match_h = pnm[..] == h_pod;
                if !match_h && pex.len > 2 && find(pex[..], h_pod) >= 0 {
                    var en: json::Node[>..] = []; var eb: u8[>..] = [];
                    let er, ee = json::parse(pex[..], en, eb);
                    if ee.len == 0 && er {
                        let hn, hok = json::as_string(json::member(er, "hostname"));
                        let sd, sok = json::as_string(json::member(er, "subdomain"));
                        if hok && hn == h_pod && (!sok || sd.len == 0 || sd == h_svc) { match_h = true; }
                    }
                }
                if match_h && tls_pki::parse_ipv4(pip[..], ip_out) {
                    kboot_orm::sqlite_finalize(pst);
                    return 0;
                }
            }
            kboot_orm::sqlite_finalize(pst);
        }
        return 3;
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
    if rc != kboot_orm::SQLITE_ROW { return 2; }
    let slot_v = kboot_orm::sqlite_col_int(stmt, 0);
    // Headless Services (cluster_slot == -1) still serve valid SRV records (_port._proto.<svc>.<ns>.svc.cluster.local).
    if name.len == 0 {
        if !config_ctx::cluster_address(slot_v, ip_out) { return 2; }
        return 0;
    }
    if slot_v != -1 && !config_ctx::cluster_address(slot_v, ip_out) { return 2; }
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

fn dns_encode_dotted(host: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if host.len == 0 || host.len > 253 { return false; }
    var p: i64 = 0;
    while p < host.len {
        var e = p;
        while e < host.len && host[e] != '.' { e += 1; }
        let l = e - p;
        if l > 63 { return false; }
        if l > 0 {
            out.push(l as! u8);
            out.append(host[p..e]);
        }
        p = e + 1;
    }
    out.push(0);
    return out.len > 1;
}

fn dns_lookup_external_name(db: const kboot_orm::Db&, qname: const u8[:], cname_wire: u8[>..]&, cname_str: u8[>..]&) -> bool {
    cname_wire.clear();
    cname_str.clear();
    var parts_s: i64[8] = [0; 8]; var parts_e: i64[8] = [0; 8]; var pc: i64 = 0; var p: i64 = 0;
    while p < qname.len && pc < 8 {
        var e = p;
        while e < qname.len && qname[e] != '.' { e += 1; }
        if e > p { parts_s[pc] = p; parts_e[pc] = e; pc += 1; }
        p = e + 1;
    }
    if pc < 1 { return false; }
    if pc >= 3 {
        if qname[parts_s[2]..parts_e[2]] != "svc" { return false; }
        if pc == 5 && (qname[parts_s[3]..parts_e[3]] != "cluster" || qname[parts_s[4]..parts_e[4]] != "local") { return false; }
        if pc != 3 && pc != 5 { return false; }
    }
    let svc = qname[parts_s[0]..parts_e[0]];
    let ns: const u8[:] = if pc >= 2 { qname[parts_s[1]..parts_e[1]] } else { "default" };
    let st, err = kboot_orm::db_prepare(db, "SELECT external_ips FROM k3s_services WHERE namespace=? AND name=? AND service_type='ExternalName'");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, svc);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return false; }
    let _ = kboot_orm::sqlite_col_text(st, 0, cname_str);
    if cname_str.len == 0 { return false; }
    return dns_encode_dotted(cname_str[..], cname_wire);
}

// Lookup Headless Service (`cluster_ip == "None"`) ready Pod IPv4 addresses (up to 64 A records).
// Returns: 0 = headless service found (cnt_out may be 0 for NOERROR empty answer),
//          1 = not a headless service (caller should fall back to normal ClusterIP lookup).
fn dns_lookup_headless_ips(db: const kboot_orm::Db&, qname: const u8[:], ips_out: u8[>..]&, cnt_out: i64&) -> u8 {
    ips_out.clear();
    cnt_out = 0;
    var parts_s: i64[8] = [0; 8]; var parts_e: i64[8] = [0; 8]; var pc: i64 = 0; var p: i64 = 0;
    while p < qname.len && pc < 8 {
        var e = p;
        while e < qname.len && qname[e] != '.' { e += 1; }
        if e > p { parts_s[pc] = p; parts_e[pc] = e; pc += 1; }
        p = e + 1;
    }
    if pc < 1 || pc == 6 { return 1; }
    if pc >= 3 {
        if qname[parts_s[2]..parts_e[2]] != "svc" { return 1; }
        if pc == 5 && (qname[parts_s[3]..parts_e[3]] != "cluster" || qname[parts_s[4]..parts_e[4]] != "local") { return 1; }
        if pc != 3 && pc != 5 { return 1; }
    }
    let svc = qname[parts_s[0]..parts_e[0]];
    let ns: const u8[:] = if pc >= 2 { qname[parts_s[1]..parts_e[1]] } else { "default" };
    let st, err = kboot_orm::db_prepare(db, "SELECT COALESCE(e.addresses_json,'') FROM k3s_services s LEFT JOIN k3s_endpoints e ON e.namespace=s.namespace AND e.name=s.name WHERE s.namespace=? AND s.name=? AND s.cluster_slot = -1 AND s.service_type != 'ExternalName'");
    if kboot_ddd::is_err(err) { return 1; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, svc);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return 1; }
    var addrs_j: u8[>..] = [];
    let _ = kboot_orm::sqlite_col_text(st, 0, addrs_j);
    var ip4: u8[4] = [0; 4];
    if addrs_j.len >= 4 {
        var jnodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let root, perr = json::parse(addrs_j[..], jnodes, jbuf);
        if perr.len == 0 && root {
            var cur .= root.first;
            while cur && cnt_out < 64 {
                let pip, ok = json::as_string(json::member(cur, "ip"));
                if ok && tls_pki::parse_ipv4(pip, ip4[..]) {
                    ips_out.append(ip4[..]);
                    cnt_out += 1;
                }
                cur .= cur.next;
            }
        }
    }
    if cnt_out == 0 {
        // Fallback to manual Endpoints document in k3s_generic_docs for selectorless Headless Services.
        let est, eerr = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='core/v1/endpoints' AND namespace=? AND name=? LIMIT 1");
        if !kboot_ddd::is_err(eerr) {
            let _ = kboot_orm::sqlite_bind_text(est, 1, ns);
            let _ = kboot_orm::sqlite_bind_text(est, 2, svc);
            var edoc: u8[>..] = [];
            if kboot_orm::sqlite_step(est) == kboot_orm::SQLITE_ROW {
                let _ = kboot_orm::sqlite_col_text(est, 0, edoc);
            }
            kboot_orm::sqlite_finalize(est);
            if edoc.len > 2 {
                var en: json::Node[>..] = []; var eb: u8[>..] = [];
                let er, ee = json::parse(edoc[..], en, eb);
                let subs = if ee.len == 0 && er { json::member(er, "subsets") } else { null };
                if subs {
                    var sub .= subs.first;
                    while sub && cnt_out < 64 {
                        let addrs = json::member(sub, "addresses");
                        if addrs {
                            var a .= addrs.first;
                            while a && cnt_out < 64 {
                                let pip, ok = json::as_string(json::member(a, "ip"));
                                if ok && tls_pki::parse_ipv4(pip, ip4[..]) {
                                    ips_out.append(ip4[..]);
                                    cnt_out += 1;
                                }
                                a .= a.next;
                            }
                        }
                        sub .= sub.next;
                    }
                }
            }
        }
    }
    // RFC 4074 / Kubernetes DNS: an existing Headless Service with 0 ready endpoints returns NOERROR (ANCOUNT=0), not NXDOMAIN.
    return 0;
}

var g_dns_resolv_host: u8[..63] = "";
var g_dns_resolv_port: i32 = 53;
var g_dns_resolv_ok: bool = false;
var g_dns_resolv_ts_ms: i64 = 0;

fn dns_load_upstream(host_out: u8[>..]&, port_out: i32&, explicit_env_out: bool&) -> bool {
    host_out.clear();
    port_out = 53;
    explicit_env_out = false;
    var env_v: u8[>..] = [];
    if env("K3S_UPSTREAM_DNS", env_v) && env_v.len > 0 {
        let s = trim_ws(env_v[..]);
        if s.len > 0 && s != "none" && s != "off" {
            let col = find(s, ":");
            if col > 0 {
                let p, pok = parse_int(s[col + 1..]);
                if pok && p >= 1 && p <= 65535 {
                    host_out.append(s[..col]);
                    port_out = p as! i32;
                    explicit_env_out = true;
                    return true;
                }
            } else {
                host_out.append(s);
                port_out = 53;
                explicit_env_out = true;
                return true;
            }
        }
        return false;
    }
    let now_m = kboot_ddd::now_ms();
    if g_dns_resolv_ts_ms > 0 && now_m - g_dns_resolv_ts_ms < 60000 {
        if g_dns_resolv_ok && g_dns_resolv_host.len > 0 {
            host_out.append(g_dns_resolv_host[..]);
            port_out = g_dns_resolv_port;
            return true;
        }
        return false;
    }
    g_dns_resolv_ts_ms = now_m;
    g_dns_resolv_ok = false;
    g_dns_resolv_host = "";
    var raw: u8[>..] = [];
    if !read_file("/etc/resolv.conf", raw) { return false; }
    var pos: i64 = 0;
    while pos < raw.len {
        var e = pos;
        while e < raw.len && raw[e] != '\n' { e += 1; }
        let line = trim_ws(raw[pos..e]);
        pos = e + 1;
        if starts_with(line, "nameserver ") || starts_with(line, "nameserver\t") {
            let ip = trim_ws(line[11..]);
            var sp = 0;
            while sp < ip.len && ip[sp] != ' ' && ip[sp] != '\t' && ip[sp] != '#' { sp += 1; }
            let cand = ip[..sp];
            if cand.len >= 7 && find(cand, ":") < 0 && !starts_with(cand, "127.") && cand != "0.0.0.0" {
                g_dns_resolv_host = kboot_ddd::clip(cand, 63);
                g_dns_resolv_port = 53;
                g_dns_resolv_ok = true;
                host_out.append(cand);
                port_out = 53;
                return true;
            }
        }
    }
    return false;
}

fn dns_forward_upstream(q: const u8[:], up_host: const u8[:], up_port: i32, resp: u8[>..]&) -> bool {
    let ufd = net::bind_udp("0.0.0.0", 0);
    if ufd <= 0 { return false; }
    defer net::close(ufd);
    if net::sendto_some(ufd, q, up_host, up_port) != q.len { return false; }
    var rpeer: u8[>..] = [];
    var rport: i32 = 0;
    var ans: u8[>..] = [];
    let rn = net::recvfrom(ufd, ans, 4096, rpeer, rport, 1500);
    if rn < 12 || ans[0] != q[0] || ans[1] != q[1] || rpeer[..] != up_host || rport != up_port { return false; }
    resp.clear();
    resp.append(ans[..]);
    return true;
}

fn dns_query_edns_udp_size(q: const u8[:], q_end: i64) -> i64 {
    let arcount = ((q[10] as i64) << 8) | q[11];
    if arcount <= 0 || q_end >= q.len { return 512; }
    var p = q_end;
    for _ in arcount {
        if p >= q.len { break; }
        // Skip NAME (either root 0x00, compression pointer 0xc0xx, or labels).
        if q[p] == 0 { p += 1; }
        else if (q[p] & 0xc0) == 0xc0 { p += 2; }
        else {
            while p < q.len && q[p] != 0 {
                if (q[p] & 0xc0) == 0xc0 { p += 2; break; }
                p += 1 + (q[p] as i64);
            }
            if p < q.len && q[p] == 0 { p += 1; }
        }
        if p + 10 > q.len { break; }
        let rtype = ((q[p] as i64) << 8) | q[p + 1];
        let rclass = ((q[p + 2] as i64) << 8) | q[p + 3];
        let rdlen = ((q[p + 8] as i64) << 8) | q[p + 9];
        if rtype == 41 {
            if rclass < 512 { return 512; }
            return if rclass > 4096 { 4096 } else { rclass };
        }
        p += 10 + rdlen;
    }
    return 512;
}

fn build_dns_response(db: const kboot_orm::Db&, q: const u8[:], resp: u8[>..]&, is_tcp: bool = false) -> bool {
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
    var is_headless_hit = false;
    var headless_ips: u8[>..] = [];
    var headless_cnt: i64 = 0;
    var ptr_wire: u8[>..] = [];
    var cname_wire: u8[>..] = [];
    var cname_str: u8[>..] = [];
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
        if dns_lookup_external_name(db, qname[..], cname_wire, cname_str) {
            rcode = 0;
        } else {
            let hl_rc = dns_lookup_headless_ips(db, qname[..], headless_ips, headless_cnt);
            if hl_rc != 1 {
                is_headless_hit = true;
                rcode = hl_rc;
            } else {
                rcode = dns_lookup_service(db,qname[..],ip4[..],"","",port);
            }
        }
    }
    var ip6: u8[16] = [0; 16];
    let found_cname = rcode == 0 && cname_wire.len > 0 && (qtype == 5 || qtype == 1 || qtype == 28);
    var cname_chain_a = false;
    if found_cname && qtype == 1 {
        var cnorm: u8[>..] = [];
        for ci in cname_str.len {
            let ch = cname_str[ci];
            cnorm.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch });
        }
        while cnorm.len > 0 && cnorm[cnorm.len - 1] == '.' { cnorm.pop(); }
        var cport: i64 = 0;
        if dns_lookup_service(db, cnorm[..], ip4[..], "", "", cport) == 0 {
            cname_chain_a = true;
        }
    }
    let found_headless_a = !found_cname && rcode == 0 && headless_cnt > 0 && qtype == 1;
    let found_a = !found_cname && !is_headless_hit && !found_headless_a && rcode == 0 && port == 0 && ptr_wire.len == 0 && qtype == 1;
    let found_aaaa = !found_cname && rcode == 0 && port == 0 && ptr_wire.len == 0 && qtype == 28 && dns_lookup_ipv6(db, qname[..], ip6[..]);
    let found_srv = rcode == 0 && port > 0 && qtype == 33;
    let found_ptr = rcode == 0 && ptr_wire.len > 0 && qtype == 12;
    let an_cnt: u8 = if found_cname { if cname_chain_a { 2 } else { 1 } }
        else if found_headless_a { headless_cnt as! u8 }
        else if found_a || found_aaaa || found_srv || found_ptr { 1 } else { 0 };

    // Forward external non-cluster.local NXDOMAIN queries to upstream resolver (loop-safe formal gate).
    if rcode == 3 && an_cnt == 0 {
        let is_cluster = ends_with(qname[..], ".cluster.local") || qname[..] == "cluster.local" || ends_with(qname[..], ".svc");
        let is_arpa = ends_with(qname[..], ".in-addr.arpa") || ends_with(qname[..], ".ip6.arpa");
        var up_host: u8[>..] = [];
        var up_port: i32 = 53;
        var explicit_env = false;
        let has_up = dns_load_upstream(up_host, up_port, explicit_env);
        let is_lb = (starts_with(up_host[..], "127.") || up_host[..] == "0.0.0.0" || up_host[..] == "::1") && !(explicit_env && up_port != 53);
        if cluster_ctx::dns_upstream_allowed(is_cluster, is_arpa, is_lb, has_up) {
            if dns_forward_upstream(q, up_host[..], up_port, resp) {
                return true;
            }
        }
    }

    // Header (12 bytes): RFC 4074 — return NOERROR (empty answer) for non-A/AAAA queries on existing names
    resp.push(q[0]); resp.push(q[1]); // ID
    resp.push(0x80 | (q[2] & 1)); // QR, echo RD
    resp.push(0x80 | rcode);
    resp.push(0); resp.push(1);       // QDCOUNT=1
    resp.push(0); resp.push(an_cnt);  // ANCOUNT
    resp.push(0); resp.push(0);       // NSCOUNT=0
    resp.push(0); resp.push(0);       // ARCOUNT=0
    // Question echo
    resp.append(q[12..q_end]);
    if found_cname {
        let clen = cname_wire.len;
        let rr: u8[12] = [0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 30, (clen >> 8) as! u8, (clen & 255) as! u8];
        resp.append(rr[..]);
        resp.append(cname_wire[..]);
        if cname_chain_a {
            resp.append(cname_wire[..]);
            let rra: u8[10] = [0, 1, 0, 1, 0, 0, 0, 30, 0, 4];
            resp.append(rra[..]);
            resp.append(ip4[..]);
        }
    } else if found_headless_a {
        let rr: u8[12] = [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4];
        for hi in headless_cnt {
            resp.append(rr[..]);
            resp.append(headless_ips[hi * 4..hi * 4 + 4]);
        }
    } else if found_a {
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
    // RFC 1035 / EDNS0 UDP truncation: if UDP reply exceeds client payload size (512B default), set TC bit.
    if !is_tcp {
        let udp_lim = dns_query_edns_udp_size(q, q_end);
        if resp.len > udp_lim {
            resp.resize(12 + (q_end - 12), 0);
            resp[2] = resp[2] | 0x02; // TC=1
            resp[6] = 0; resp[7] = 0; // ANCOUNT=0
        }
    }
    return true;
}

// ExecSync can wait on a guest that is itself waiting for a UDP or TCP DNS reply.
struct DnsReady { ok: bool }
struct DnsStop { stop: bool }
struct DnsTcpReady { ok: bool }
struct DnsTcpStop { stop: bool }

struct DnsUdpJob {
    fd: i64 = 0,
    port: i32 = 0,
    peer: u8[..63] = "",
    q: u8[..512] = "",
}

thread_fn dns_udp_worker_thread(ch: channel::ByteChannel, path: u8[]) {
    var db, err = kboot_orm::db_open_sqlite(path[..]);
    if kboot_ddd::is_err(err) { return; }
    defer kboot_orm::db_close(db);
    let _ = schema::configure_connection(db, 256);
    var ans: u8[>..] = [];
    var raw: u8[>..] = [];
    loop {
        raw.clear();
        if !channel::recv_async(ch, raw).join() { return; }
        let jobs, ok = from_bytes<DnsUdpJob[>..]>(raw[..]);
        if !ok || jobs.len != 1 { continue; }
        for job in jobs {
            if build_dns_response(db, job.q[..], ans, false) {
                let _ = net::sendto_some(job.fd, ans[..], job.peer[..], job.port);
            }
        }
    }
}

thread_fn serve_dns_udp(fd: i64, path: u8[]) {
    var db, err = kboot_orm::db_open_sqlite(path[..]);
    qput(DnsReady { ok: !kboot_ddd::is_err(err) });
    if kboot_ddd::is_err(err) { return; }
    defer kboot_orm::db_close(db);
    let _ = schema::configure_connection(db, 256);
    let ch = channel::open_bytes(128, 8192);
    var workers: i64[4] = [-1; 4];
    var wcnt: i64 = 0;
    if ch.id != 0 {
        for wi in 4 {
            var pcopy: u8[>..] = []; pcopy.append(path[..]);
            let wt = thread_spawn(dns_udp_worker_thread, ch, pcopy[..]);
            if cluster_ctx::proxy_thread_started(wt) { workers[wcnt] = wt; wcnt += 1; }
        }
    }
    defer {
        if ch.id != 0 { channel::close(ch); }
        for wi in wcnt { thread_wait(workers[wi]); }
        if ch.id != 0 { channel::release(ch); }
    };
    var q: u8[>..] = []; var peer: u8[>..] = []; var port: i32 = 0;
    var ans: u8[>..] = [];
    var next_trim_ns: i64 = 0;
    loop {
        let _, stop = qpoll<DnsStop>();
        if stop { return; }
        let tnow = clock_ns();
        if tnow >= next_trim_ns {
            schema::shrink_conn_memory(db);
            let _ = trim_memory();
            next_trim_ns = tnow + 60000000000;
        }
        q.clear(); peer.clear();
        let n = net::recvfrom(fd,q,4096,peer,port,200);
        if n == -2 { continue; }
        if n < 0 { sleep_ms(10); continue; }
        if ch.id != 0 && wcnt > 0 && q.len <= 512 && peer.len <= 63 {
            let job = DnsUdpJob { fd: fd, port: port, peer: kboot_ddd::clip(peer[..], 63), q: kboot_ddd::clip(q[..], 512) };
            let raw_job = to_bytes([job]);
            if channel::try_send(ch, raw_job[..]) == 1 { continue; }
        }
        if build_dns_response(db,q[..],ans,false) {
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
    if !build_dns_response(db, q[..], ans, true) { return; }
    var framed: u8[>..] = [];
    framed.push(((ans.len >> 8) & 0xff) as! u8);
    framed.push((ans.len & 0xff) as! u8);
    framed.append(ans[..]);
    let _ = net::write_all(fd, framed[..]);
}

thread_fn dns_tcp_worker_thread(ch: channel::Channel<i64>, path: u8[]) {
    var db, err = kboot_orm::db_open_sqlite(path[..]);
    if kboot_ddd::is_err(err) { return; }
    defer kboot_orm::db_close(db);
    let _ = schema::configure_connection(db, 256);
    loop {
        let cfd, ok = channel::recv_async<i64>(ch).join();
        if !ok { return; }
        if cfd > 0 { handle_dns_tcp_sync(cfd, db); }
    }
}

thread_fn serve_dns_tcp(fd: i64, path: u8[]) {
    var db, err = kboot_orm::db_open_sqlite(path[..]);
    qput(DnsTcpReady { ok: !kboot_ddd::is_err(err) });
    if kboot_ddd::is_err(err) { return; }
    defer kboot_orm::db_close(db);
    let _ = schema::configure_connection(db, 256);
    let ch = channel::open<i64>(64);
    var workers: i64[4] = [-1; 4];
    var wcnt: i64 = 0;
    if ch.id != 0 {
        for wi in 4 {
            var pcopy: u8[>..] = []; pcopy.append(path[..]);
            let wt = thread_spawn(dns_tcp_worker_thread, ch, pcopy[..]);
            if cluster_ctx::proxy_thread_started(wt) { workers[wcnt] = wt; wcnt += 1; }
        }
    }
    defer {
        if ch.id != 0 { channel::close(ch); }
        for wi in wcnt { thread_wait(workers[wi]); }
        if ch.id != 0 { channel::release(ch); }
    };
    var next_trim_ns: i64 = 0;
    loop {
        let _, stop = qpoll<DnsTcpStop>();
        if stop { return; }
        let tnow = clock_ns();
        if tnow >= next_trim_ns {
            schema::shrink_conn_memory(db);
            let _ = trim_memory();
            next_trim_ns = tnow + 60000000000;
        }
        let cfd = net::accept(fd, 200);
        if cfd <= 0 { continue; }
        if ch.id != 0 && wcnt > 0 && channel::try_send<i64>(ch, cfd) == 1 { continue; }
        handle_dns_tcp_sync(cfd, db);
    }
}

thread_fn forward_dns_udp(fd: i64, up_host: u8[], up_port: i32) {
    var q: u8[>..] = []; var peer: u8[>..] = []; var port: i32 = 0;
    var ans: u8[>..] = []; var rpeer: u8[>..] = []; var rport: i32 = 0;
    loop {
        let _, stop = qpoll<DnsStop>();
        if stop { return; }
        q.clear(); peer.clear();
        let n = net::recvfrom(fd, q, 4096, peer, port, 200);
        if n == -2 { continue; }
        if n <= 0 { continue; }
        let ufd = net::bind_udp("0.0.0.0", 0);
        if ufd <= 0 { continue; }
        if net::sendto_some(ufd, q[..], up_host[..], up_port) > 0 {
            ans.clear(); rpeer.clear();
            let rn = net::recvfrom(ufd, ans, 4096, rpeer, rport, 2000);
            if rn >= 12 && rpeer[..] == up_host[..] && rport == up_port && ans[0] == q[0] && ans[1] == q[1] {
                let _ = net::sendto_some(fd, ans[..], peer[..], port);
            }
        }
        net::close(ufd);
    }
}

thread_fn forward_dns_tcp(fd: i64, up_host: u8[], up_port: i32) {
    loop {
        let _, stop = qpoll<DnsTcpStop>();
        if stop { return; }
        let cfd = net::accept(fd, 200);
        if cfd <= 0 { continue; }
        let ufd = net::connect_tcp(up_host[..], up_port, 2000);
        if ufd > 0 {
            node_relay::pump_pair(cfd, ufd);
            net::close(ufd);
        }
        net::close(cfd);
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

fn ingress_rule_path_ok(path_type: const u8[:], rule_path: const u8[:], req_path: const u8[:]) -> bool {
    // Strip query string from request path before matching.
    let qm = find(req_path, "?");
    let clean = if qm >= 0 { req_path[..qm] } else { req_path };
    let is_exact = path_type == "Exact";
    let prefix_eq = clean.len >= rule_path.len && clean[..rule_path.len] == rule_path;
    let rule_is_root = rule_path == "/";
    let rule_ends_slash = rule_path.len > 0 && rule_path[rule_path.len - 1] == '/';
    let next_is_slash = clean.len > rule_path.len && clean[rule_path.len] == '/';
    return enterprise_ctx::ingress_path_matches(is_exact, rule_path.len, clean.len, prefix_eq, rule_is_root, rule_ends_slash, next_is_slash);
}

// Kubernetes Ingress host match rank: 3 = exact, 2 = single-label wildcard (*.example.com), 1 = catch-all (""), 0 = no match.
fn ingress_host_rank(rule_host: const u8[:], req_host: const u8[:]) -> i32 {
    if rule_host.len == 0 { return 1; }
    if ci_eq(rule_host, req_host) { return 3; }
    if starts_with(rule_host, "*.") && rule_host.len > 2 {
        let suffix = rule_host[1..]; // ".example.com"
        if req_host.len > suffix.len {
            let prefix_len = req_host.len - suffix.len;
            if ci_eq(req_host[prefix_len..], suffix) && find(req_host[..prefix_len], ".") < 0 {
                return 2;
            }
        }
    }
    return 0;
}

fn resolve_service_named_port(db: const kboot_orm::Db&, ns: const u8[:], svc_name: const u8[:], pname: const u8[:]) -> i64 {
    if pname.len == 0 { return 0; }
    let st, err = kboot_orm::db_prepare(db, "SELECT port_name, port, ports_json FROM k3s_services WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(err) { return 0; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, svc_name);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return 0; }
    var pn: u8[>..] = []; var pj: u8[>..] = [];
    let _ = kboot_orm::sqlite_col_text(st, 0, pn);
    let p0 = kboot_orm::sqlite_col_int(st, 1);
    let _ = kboot_orm::sqlite_col_text(st, 2, pj);
    if pj.len > 2 {
        var jn: json::Node[>..] = []; var jb: u8[>..] = [];
        let jr, je = json::parse(pj[..], jn, jb);
        if je.len == 0 && jr {
            var cur .= jr.first;
            while cur {
                let nm, ok = json::as_string(json::member(cur, "name"));
                let num, nok = json::as_i64(json::member(cur, "port"));
                if ok && nm == pname && nok && num > 0 && num <= 65535 { return num; }
                cur .= cur.next;
            }
        }
    }
    if pn[..] == pname && p0 > 0 && p0 <= 65535 { return p0; }
    return 0;
}

fn resolve_ingress_backend_port(db: const kboot_orm::Db&, ns: const u8[:], svc_name: const u8[:], bsvc: json::Node?) -> i64 {
    let port_n = json::member(bsvc, "port");
    if !port_n { return 80; }
    let sp, sp_ok = json::as_i64(json::member(port_n, "number"));
    if sp_ok && sp > 0 && sp <= 65535 { return sp; }
    let snm, snm_ok = json::as_string(json::member(port_n, "name"));
    if snm_ok && snm.len > 0 {
        let resolved = resolve_service_named_port(db, ns, svc_name, snm);
        if resolved > 0 { return resolved; }
    }
    return 80;
}

fn match_ingress_spec_docs(db: const kboot_orm::Db&, host: const u8[:], path: const u8[:],
                           ns_out: u8[>..]&, svc_out: u8[>..]&, port_out: i64&) -> bool {
    ns_out.clear(); svc_out.clear(); port_out = 80;
    let stmt, err = kboot_orm::db_prepare(db, "SELECT namespace, body_json FROM k3s_generic_docs WHERE gvk_key='_internal/ingress-spec'");
    if kboot_ddd::is_err(err) { return false; }
    var best_hrank: i32 = -1;
    var best_exact = false;
    var best_len: i64 = -1;
    var best_ns: u8[..63] = "";
    var best_svc: u8[..63] = "";
    var best_port: i64 = 80;
    var def_ns: u8[..63] = "";
    var def_svc: u8[..63] = "";
    var def_port: i64 = 80;
    var row_ns: u8[>..] = [];
    var body: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        row_ns.clear(); body.clear();
        let _ = kboot_orm::sqlite_col_text(stmt, 0, row_ns);
        let _ = kboot_orm::sqlite_col_text(stmt, 1, body);
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, pe = json::parse(body[..], nodes, buf);
        if pe.len > 0 || !root { continue; }
        let spec_n = json::member(root, "spec");
        if def_svc.len == 0 {
            let db_svc = json::member(json::member(spec_n, "defaultBackend"), "service");
            let dsn, dsn_ok = json::as_string(json::member(db_svc, "name"));
            if dsn_ok && dsn.len > 0 {
                def_ns = kboot_ddd::clip(row_ns[..], 63);
                def_svc = kboot_ddd::clip(dsn, 63);
                def_port = resolve_ingress_backend_port(db, row_ns[..], dsn, db_svc);
            }
        }
        let rules = json::member(spec_n, "rules");
        if !rules { continue; }
        var r .= rules.first;
        while r {
            let rh, rh_ok = json::as_string(json::member(r, "host"));
            let hrank = ingress_host_rank(if rh_ok { rh } else { "" }, host);
            if hrank > 0 {
                let paths = json::member(json::member(r, "http"), "paths");
                if paths {
                    var p .= paths.first;
                    while p {
                        let rp_raw, rp_ok = json::as_string(json::member(p, "path"));
                        let rp: const u8[:] = if rp_ok && rp_raw.len > 0 { rp_raw } else { "/" };
                        let pt_raw, pt_ok = json::as_string(json::member(p, "pathType"));
                        let pt: const u8[:] = if pt_ok && pt_raw.len > 0 { pt_raw } else { "Prefix" };
                        if ingress_rule_path_ok(pt, rp, path) {
                            let is_ex = pt == "Exact";
                            let better = (best_len < 0) ||
                                         (hrank > best_hrank) ||
                                         (hrank == best_hrank && is_ex && !best_exact) ||
                                         (hrank == best_hrank && is_ex == best_exact && rp.len > best_len);
                            if better {
                                let bsvc = json::member(json::member(p, "backend"), "service");
                                let sn, sn_ok = json::as_string(json::member(bsvc, "name"));
                                if sn_ok && sn.len > 0 {
                                    best_hrank = hrank;
                                    best_exact = is_ex;
                                    best_len = rp.len;
                                    best_ns = kboot_ddd::clip(row_ns[..], 63);
                                    best_svc = kboot_ddd::clip(sn, 63);
                                    best_port = resolve_ingress_backend_port(db, row_ns[..], sn, bsvc);
                                }
                            }
                        }
                        p .= p.next;
                    }
                }
            }
            r .= r.next;
        }
    }
    kboot_orm::sqlite_finalize(stmt);
    if best_len < 0 {
        if def_svc.len > 0 {
            ns_out.append(def_ns[..]);
            svc_out.append(def_svc[..]);
            port_out = def_port;
            return true;
        }
        return false;
    }
    ns_out.append(best_ns[..]);
    svc_out.append(best_svc[..]);
    port_out = best_port;
    return true;
}

fn connect_ingress(rt: const cri_runtime::RuntimeClient&, db: const kboot_orm::Db&, host: const u8[:], path: const u8[:],
                           ip_out: u8[>..]&, port_out: i32&,
                           local_node: const u8[:] = "", relay_secret: const u8[:] = "") -> i64 {
    ip_out.clear();
    port_out = 80;
    var matched_ns: u8[>..] = [];
    var matched_svc: u8[>..] = [];
    var matched_port: i64 = 80;
    var found = match_ingress_spec_docs(db, host, path, matched_ns, matched_svc, matched_port);
    if !found {
        let stmt, err = kboot_orm::db_prepare(db, "SELECT namespace, name, host, path_prefix, service_name, service_port FROM k3s_ingresses ORDER BY LENGTH(path_prefix) DESC");
        if kboot_ddd::is_err(err) { return -2; }
        var r_ns: u8[>..] = []; var r_nm: u8[>..] = []; var r_h: u8[>..] = []; var r_p: u8[>..] = []; var r_svc: u8[>..] = [];
        var best_hr: i32 = 0; var best_pl: i64 = -1;
        while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
            r_ns.clear(); r_nm.clear(); r_h.clear(); r_p.clear(); r_svc.clear();
            let _ = kboot_orm::sqlite_col_text(stmt, 0, r_ns);
            let _ = kboot_orm::sqlite_col_text(stmt, 1, r_nm);
            let _ = kboot_orm::sqlite_col_text(stmt, 2, r_h);
            let _ = kboot_orm::sqlite_col_text(stmt, 3, r_p);
            let _ = kboot_orm::sqlite_col_text(stmt, 4, r_svc);
            let r_sp = kboot_orm::sqlite_col_int(stmt, 5);
            let hr = ingress_host_rank(r_h[..], host);
            let path_ok = r_p.len == 0 || ingress_rule_path_ok("Prefix", r_p[..], path);
            if hr > 0 && path_ok && (hr > best_hr || (hr == best_hr && r_p.len > best_pl)) {
                var has_spec = false;
                let csp, cerr = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_generic_docs WHERE gvk_key='_internal/ingress-spec' AND namespace=? AND name=? LIMIT 1");
                if !kboot_ddd::is_err(cerr) {
                    let _ = kboot_orm::sqlite_bind_text(csp, 1, r_ns[..]);
                    let _ = kboot_orm::sqlite_bind_text(csp, 2, r_nm[..]);
                    has_spec = kboot_orm::sqlite_step(csp) == kboot_orm::SQLITE_ROW;
                    kboot_orm::sqlite_finalize(csp);
                }
                if !has_spec {
                    best_hr = hr; best_pl = r_p.len;
                    matched_ns.clear(); matched_ns.append(r_ns[..]);
                    matched_svc.clear(); matched_svc.append(r_svc[..]);
                    matched_port = r_sp;
                    found = true;
                }
            }
        }
        kboot_orm::sqlite_finalize(stmt);
    }
    // Never fall back to internal ClusterIP Services from public Ingress ports 80/443.
    if !found && !match_httproute(db, host, path, matched_ns, matched_svc, matched_port) {
        return -2;
    }

    port_out = matched_port as! i32;
    return connect_service(rt,db,matched_ns[..],matched_svc[..],kboot_ddd::now_ms(),ip_out,port_out,"",str(matched_port),local_node,relay_secret);
}

// Finish the identity and both policy checks in one SQLite snapshot.
// Release it before any local CRI or remote relay I/O.
fn authorized_backend(db: const kboot_orm::Db&, uid: const u8[:], ip: const u8[:], port: i32,
                      src_ip: const u8[:], udp: bool, cid: u8[>..]&, node: u8[>..]&,
                      node_uid: u8[>..]&, node_ip: u8[>..]&, kport: i64&) -> bool {
    if uid.len == 0 || ip.len == 0 || port <= 0 || port > 65535 { return false; }
    let stmt,err = kboot_orm::db_prepare(db,"SELECT p.runtime_container_id,p.node_name,p.node_uid,p.namespace,p.labels_json,n.internal_ip,n.kubelet_port FROM k3s_pods p JOIN k3s_nodes n ON n.id=p.node_uid AND n.name=p.node_name WHERE p.id=? AND p.pod_ip=? AND p.phase='Running' AND p.deletion_timestamp_ms=0 AND n.ready=1 AND n.lease_expires_at_ms>=?");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    var pod_ns: u8[>..] = []; var pod_labels: u8[>..] = [];
    if kboot_orm::sqlite_bind_text(stmt,1,uid) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,2,ip) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,3,kboot_ddd::now_ms()) != 0 ||
       kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW ||
       kboot_orm::sqlite_col_text(stmt,0,cid) != 1 || cid.len == 0 ||
       kboot_orm::sqlite_col_text(stmt,1,node) != 1 || node.len == 0 ||
       kboot_orm::sqlite_col_text(stmt,2,node_uid) != 1 || node_uid.len == 0 ||
       kboot_orm::sqlite_col_text(stmt,3,pod_ns) != 1 ||
       kboot_orm::sqlite_col_text(stmt,4,pod_labels) != 1 ||
       kboot_orm::sqlite_col_text(stmt,5,node_ip) != 1 { return false; }
    kport = kboot_orm::sqlite_col_int(stmt,6);
    return network_policy_store::destination_allowed(db,pod_ns[..],pod_labels[..],ip,port,src_ip,udp) &&
        kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
}

fn dial_backend(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                ip: const u8[:], uid: const u8[:], port: i32,
                local_node: const u8[:] = "", relay_secret: const u8[:] = "",
                src_ip: const u8[:] = "127.0.0.1") -> i64 {
    var cid: u8[>..] = []; var node: u8[>..] = []; var node_uid: u8[>..] = [];
    var node_ip: u8[>..] = []; var kport: i64 = 0;
    if !authorized_backend(db,uid,ip,port,src_ip,false,cid,node,node_uid,node_ip,kport) { return -1; }
    if local_node.len > 0 && node[..] != local_node && kport > 0 && relay_secret.len > 0 {
        return node_relay::remote_dial_pod(node_ip[..], kport as! i32, relay_secret, cid[..], uid, node[..], ip, port, node_uid[..], src_ip);
    }
    return cri_runtime::dial_pod_tcp(rt,cid[..],uid,node[..],ip,port,node_uid[..],src_ip);
}

async fn proxy_error(fd: i64, code: i32, msg: const u8[:]) {
    var resp = kboot_http::ResponseSync { .. };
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
    var is_ws = false;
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
        if ci_eq(hk, "upgrade") && ci_eq(trim_ws(ln[col + 1..]), "websocket") {
            is_ws = true;
        }
        if ci_eq(hk,"host") {
            let hv = trim_ws(ln[col+1..]);
            if host.len > 0 || hv.len == 0 {
                await proxy_error(fd,400,"k3s ingress: invalid host\n");
                return;
            }
            if hv[0] == '[' {
                let rb = find(hv, "]");
                if rb <= 1 {
                    await proxy_error(fd,400,"k3s ingress: invalid host\n");
                    return;
                }
                host.append(hv[1..rb]);
            } else {
                let pcol = find(hv,":");
                if pcol == 0 {
                    await proxy_error(fd,400,"k3s ingress: invalid host\n");
                    return;
                }
                host.append(if pcol > 0 { hv[..pcol] } else { hv });
            }
        }
        if !ci_eq(hk,"connection") && !ci_eq(hk,"content-length") && !ci_eq(hk,"transfer-encoding") &&
           !ci_eq(hk,"trailer") && !ci_eq(hk,"expect") &&
           !ci_eq(hk,"x-forwarded-for") && !ci_eq(hk,"x-forwarded-proto") && !ci_eq(hk,"x-forwarded-host") {
            fwd_hdrs.append(ln);
            fwd_hdrs.append("\r\n");
        }
        hp = le + 2;
    }
    fwd_hdrs.append("X-Forwarded-Proto: http\r\n");
    if host.len > 0 { format(fwd_hdrs, "X-Forwarded-Host: ", host[..], "\r\n"); }
    if is_ws {
        fwd_hdrs.append("Connection: Upgrade\r\n\r\n");
    } else {
        format(fwd_hdrs,"Content-Length: ",body.len,"\r\nConnection: close\r\n\r\n");
    }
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
    if is_ws {
        // Bidirectional WebSocket frame tunnel through Ingress.
        var upload = RelayBuffer { .. };
        var download = RelayBuffer { .. };
        var idle = clock_ns();
        var burst: i32 = 0;
        while !is_cancelled() {
            let sent = relay_step(fd, ufd, upload);
            if sent < 0 { break; }
            let received = relay_step(ufd, fd, download);
            if received < 0 || (upload.eof && download.eof) { break; }
            if sent + received == 0 {
                if clock_ns() - idle >= 60000000000 { break; }
                let _ = await delay_ms(2);
                burst = 0;
            } else {
                idle = clock_ns();
                burst += 1;
                if burst >= 16 { let _ = await delay_ms(1); burst = 0; }
            }
        }
        return;
    }
    var chunk: u8[>..] = [];
    while !is_cancelled() {
        chunk.clear();
        let n = await net::read_async(ufd, chunk, 16384, 5000);
        if n <= 0 { break; }
        if await net::write_async(fd, chunk[..], 5000) != chunk.len { break; }
    }
}

async fn handle_ingress_tls_client(fd: i64, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient,
                                   srv_der: const u8[:], srv_key: const u8[:],
                                   local_node: const u8[:] = "", relay_secret: const u8[:] = "") {
    defer net::close(fd);
    var ch = crypto_tls::Channel { .. };
    var cli_cn: u8[>..] = [];
    var cli_org: u8[>..] = [];
    var empty_ca: u8[>..] = [];
    if !(await crypto_tls::tls13_server_handshake_async(fd, srv_der, srv_key, empty_ca[..], ch, cli_cn, cli_org, 5000)) {
        return;
    }
    var req_raw: u8[>..] = [];
    var hend: i64 = -1;
    var nl: i64 = -1;
    var body: u8[>..] = [];
    var close = false;
    while !is_cancelled() {
        if !(await crypto_tls::receive_app_async(fd, ch, req_raw, 3000)) { break; }
        if req_raw.len > 17 * 1024 * 1024 { break; }
        if hend < 0 {
            hend = find_crlfcrlf(req_raw[..]);
            if hend > 65536 { break; }
            if hend < 0 {
                if req_raw.len > 65536 { break; }
                continue;
            }
            nl = find(req_raw[..hend], "\r\n");
            if nl <= 0 { break; }
        }
        let consumed = request_frame(req_raw[..], hend, nl, body, close);
        if consumed < 0 { break; }
        if consumed == 0 { continue; }
        let headers = req_raw[..hend];
        let rline = headers[..nl];
        let sp1 = find(rline, " ");
        let sp2 = find(rline[sp1 + 1..], " ");
        if sp1 <= 0 || sp2 <= 0 || find(rline, "\n") >= 0 || find(rline, "\r") >= 0 { break; }
        let path = rline[sp1 + 1..sp1 + 1 + sp2];
        var host: u8[>..] = [];
        var is_ws = false;
        var fwd_hdrs: u8[>..] = [];
        fwd_hdrs.append(rline);
        fwd_hdrs.append("\r\n");
        var hp = nl + 2;
        var bad_host = false;
        while hp < headers.len {
            var le = hp;
            while le < headers.len && headers[le] != '\r' { le += 1; }
            let ln = headers[hp..le];
            let col = find(ln, ":");
            if col > 0 {
                let hk = ln[..col];
                if ci_eq(hk, "upgrade") && ci_eq(trim_ws(ln[col + 1..]), "websocket") {
                    is_ws = true;
                }
                if ci_eq(hk, "host") {
                    let hv = trim_ws(ln[col + 1..]);
                    if host.len > 0 || hv.len == 0 { bad_host = true; break; }
                    if hv[0] == '[' {
                        let rb = find(hv, "]");
                        if rb <= 1 { bad_host = true; break; }
                        host.append(hv[1..rb]);
                    } else {
                        let pcol = find(hv, ":");
                        if pcol == 0 { bad_host = true; break; }
                        host.append(if pcol > 0 { hv[..pcol] } else { hv });
                    }
                }
                if !ci_eq(hk, "connection") && !ci_eq(hk, "content-length") && !ci_eq(hk, "transfer-encoding") &&
                   !ci_eq(hk, "trailer") && !ci_eq(hk, "expect") &&
                   !ci_eq(hk, "x-forwarded-for") && !ci_eq(hk, "x-forwarded-proto") && !ci_eq(hk, "x-forwarded-host") {
                    fwd_hdrs.append(ln);
                    fwd_hdrs.append("\r\n");
                }
            }
            hp = le + 2;
        }
        if bad_host {
            let bad_wire = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 26\r\nConnection: close\r\n\r\nk3s ingress: invalid host\n";
            let _ = await crypto_tls::send_async(fd, ch, bad_wire, 3000);
            let _ = crypto_tls::shutdown(fd, ch);
            return;
        }
        fwd_hdrs.append("X-Forwarded-Proto: https\r\n");
        if host.len > 0 { format(fwd_hdrs, "X-Forwarded-Host: ", host[..], "\r\n"); }
        if is_ws {
            fwd_hdrs.append("Connection: Upgrade\r\n\r\n");
        } else {
            format(fwd_hdrs, "Content-Length: ", body.len, "\r\nConnection: close\r\n\r\n");
        }
        var pod_ip: u8[>..] = [];
        var pod_port: i32 = 80;
        let ufd = connect_ingress(rt, db, host[..], path, pod_ip, pod_port, local_node, relay_secret);
        if ufd <= 0 {
            let err_wire: const u8[:] = if ufd == -2 {
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 26\r\nConnection: close\r\n\r\nk3s ingress: no route/pod\n"
            } else {
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 28\r\nConnection: close\r\n\r\nk3s ingress: upstream error\n"
            };
            let _ = await crypto_tls::send_async(fd, ch, err_wire, 3000);
            let _ = crypto_tls::shutdown(fd, ch);
            return;
        }
        defer net::close(ufd);
        if await net::write_async(ufd, fwd_hdrs[..], 5000) != fwd_hdrs.len { return; }
        if body.len > 0 && await net::write_async(ufd, body[..], 5000) != body.len { return; }
        var chunk: u8[>..] = [];
        while !is_cancelled() {
            chunk.clear();
            let n = await net::read_async(ufd, chunk, 16384, 5000);
            if n <= 0 { break; }
            if !(await crypto_tls::send_async(fd, ch, chunk[..], 5000)) { break; }
        }
        let _ = crypto_tls::shutdown(fd, ch);
        return;
    }
}

// ---------------------------------------------------------------------------
// 4. Pure-K L4 Service TCP Proxy (`NodePort` & `LoadBalancer` -> Ready Pods)
// ---------------------------------------------------------------------------

struct ServiceProxyConn {
    client_fd: i64 = 0,
    service_uid: u8[..63] = "",
    rr_seq: i64 = 0,
    is_external: bool = true,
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

fn svc_session_affinity_client_ip(db: const kboot_orm::Db&, ns: const u8[:], svc_name: const u8[:]) -> bool {
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='_internal/svc-meta' AND namespace=? AND name=? LIMIT 1");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, svc_name);
    var doc: u8[>..] = [];
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let _ = kboot_orm::sqlite_col_text(st, 0, doc);
    }
    return find(doc[..], "\"ClientIP\"") >= 0;
}

fn collect_manual_endpoint_slices(db: const kboot_orm::Db&, ns: const u8[:], svc_name: const u8[:],
                                  addrs_out: u8[>..]&, port_override: i64&, want_port_name: const u8[:] = "") {
    addrs_out.clear();
    port_override = 0;
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='discovery.k8s.io/v1/endpointslices' AND namespace=?");
    if kboot_ddd::is_err(err) { return; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    var doc: u8[>..] = [];
    var ac: i64 = 0;
    addrs_out.push('[');
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        doc.clear();
        let _ = kboot_orm::sqlite_col_text(st, 0, doc);
        var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
        let dr, de = json::parse(doc[..], dn, dbuf);
        if de.len > 0 || !dr { continue; }
        let lbls = json::member(json::member(dr, "metadata"), "labels");
        let sn, sok = json::as_string(json::member(lbls, "kubernetes.io/service-name"));
        if !sok || sn != svc_name { continue; }
        let ports_n = json::member(dr, "ports");
        var matched_port: i64 = 0;
        var port_ok = want_port_name.len == 0;
        if ports_n && ports_n.first {
            var pcur .= ports_n.first;
            while pcur {
                let pnm, _ = json::as_string(json::member(pcur, "name"));
                let pv, pok = json::as_i64(json::member(pcur, "port"));
                if want_port_name.len > 0 {
                    if pnm == want_port_name && pok && pv > 0 && pv <= 65535 {
                        matched_port = pv;
                        port_ok = true;
                        break;
                    }
                } else if matched_port == 0 && pok && pv > 0 && pv <= 65535 {
                    matched_port = pv;
                }
                pcur .= pcur.next;
            }
        }
        if !port_ok { continue; }
        if port_override == 0 && matched_port > 0 { port_override = matched_port; }
        let eps = json::member(dr, "endpoints");
        if !eps { continue; }
        var ep .= eps.first;
        while ep {
            let conds = json::member(ep, "conditions");
            let rdy_n = json::member(conds, "ready");
            var is_rdy = true;
            if rdy_n { let rv, rok = json::as_bool(rdy_n); if rok && !rv { is_rdy = false; } }
            if is_rdy {
                let addrs = json::member(ep, "addresses");
                if addrs {
                    var ai .= addrs.first;
                    while ai {
                        let ip_s, iok = json::as_string(ai);
                        if iok && ip_s.len > 0 {
                            if ac > 0 { addrs_out.push(','); }
                            addrs_out.append("{\"ip\":"); json::format_string(addrs_out, ip_s); addrs_out.push('}');
                            ac += 1;
                        }
                        ai .= ai.next;
                    }
                }
            }
            ep .= ep.next;
        }
    }
    addrs_out.push(']');
    if ac == 0 { addrs_out.clear(); }
}

fn lookup_pod_uid_by_ip(db: const kboot_orm::Db&, ip: const u8[:], uid_out: u8[>..]&) -> bool {
    uid_out.clear();
    let st, err = kboot_orm::db_prepare(db, "SELECT id FROM k3s_pods WHERE pod_ip=? AND phase='Running' AND deletion_timestamp_ms=0 LIMIT 1");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, ip);
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let _ = kboot_orm::sqlite_col_text(st, 0, uid_out);
        return uid_out.len > 0;
    }
    return false;
}

fn hash_src_ip_pick(ip: const u8[:], n: i64) -> i64 {
    if n <= 1 { return 0; }
    var h: u64 = 14695981039346656037;
    for i in ip.len {
        h ^= ip[i];
        h = h * 1099511628211;
    }
    return (h % (n as u64)) as i64;
}

fn resolve_pod_named_port_db(db: const kboot_orm::Db&, pod_uid: const u8[:], pname: const u8[:]) -> i32 {
    if pod_uid.len == 0 || pname.len == 0 { return 0; }
    let st, err = kboot_orm::db_prepare(db, "SELECT template_extra FROM k3s_pods WHERE id=?");
    if kboot_ddd::is_err(err) { return 0; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, pod_uid);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return 0; }
    var ex: u8[>..] = [];
    let _ = kboot_orm::sqlite_col_text(st, 0, ex);
    if ex.len < 2 { return 0; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let er, ee = json::parse(ex[..], en, eb);
    if ee.len != 0 || !er { return 0; }
    let ports = json::member(er, "ports");
    if ports {
        var cur .= ports.first;
        while cur {
            let nm, nok = json::as_string(json::member(cur, "name"));
            if nok && nm == pname {
                let cp, cok = json::as_i64(json::member(cur, "containerPort"));
                if cok && cp >= 1 && cp <= 65535 { return cp as! i32; }
            }
            cur .= cur.next;
        }
    }
    let cs = json::member(er, "containers");
    if cs {
        var ci .= cs.first;
        while ci {
            let cports = json::member(ci, "ports");
            if cports {
                var pi .= cports.first;
                while pi {
                    let nm, nok = json::as_string(json::member(pi, "name"));
                    if nok && nm == pname {
                        let cp, cok = json::as_i64(json::member(pi, "containerPort"));
                        if cok && cp >= 1 && cp <= 65535 { return cp as! i32; }
                    }
                    pi .= pi.next;
                }
            }
            ci .= ci.next;
        }
    }
    return 0;
}

fn connect_service(rt: const cri_runtime::RuntimeClient&, db: const kboot_orm::Db&, ns: const u8[:], svc_name: const u8[:],
                    rr_seq: i64, ip_out: u8[>..]&, port_out: i32&, service_uid: const u8[:] = "", requested: const u8[:] = "",
                    local_node: const u8[:] = "", relay_secret: const u8[:] = "", src_ip: const u8[:] = "",
                    aff_ip: const u8[:] = "", is_external: bool = false) -> i64 {
    ip_out.clear();
    // Accepted sockets stay bound to the Service lifetime observed on accept.
    // HTTP Ingress and API proxy requests resolve the current name instead.
    let sql = if service_uid.len > 0 {
        "SELECT COALESCE(e.addresses_json,''),COALESCE(e.port,s.target_port),s.ports_json,s.external_traffic_policy,s.internal_traffic_policy,s.namespace,s.name FROM k3s_services s LEFT JOIN k3s_endpoints e ON e.namespace=s.namespace AND e.name=s.name WHERE s.id=?"
    } else {
        "SELECT COALESCE(e.addresses_json,''),COALESCE(e.port,s.target_port),s.ports_json,s.external_traffic_policy,s.internal_traffic_policy,s.namespace,s.name FROM k3s_services s LEFT JOIN k3s_endpoints e ON e.namespace=s.namespace AND e.name=s.name WHERE s.namespace=? AND s.name=?"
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
    var eff_ns: u8[>..] = [];
    var eff_nm: u8[>..] = [];
    var ep_port: i64 = 0;
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let _ = kboot_orm::sqlite_col_text(st, 0, addrs_j);
        ep_port = kboot_orm::sqlite_col_int(st, 1);
        let _ = kboot_orm::sqlite_col_text(st,2,extended);
        let _ = kboot_orm::sqlite_col_text(st,3,etp);
        let _ = kboot_orm::sqlite_col_text(st,4,itp);
        let _ = kboot_orm::sqlite_col_text(st,5,eff_ns);
        let _ = kboot_orm::sqlite_col_text(st,6,eff_nm);
    }
    kboot_orm::sqlite_finalize(st);
    let require_local = local_node.len > 0 && ((is_external && etp[..] == "Local") || (!is_external && itp[..] == "Local"));
    var es_port_override: i64 = 0;
    if addrs_j.len < 4 && eff_ns.len > 0 && eff_nm.len > 0 {
        var want_pname: u8[>..] = [];
        if extended.len > 0 {
            var entries0: json::Node[>..] = []; var scratch0: u8[>..] = [];
            let ports0, err_p0 = json::parse(extended[..], entries0, scratch0);
            if err_p0.len == 0 && ports0 {
                var e0 = ports0.first;
                while e0 {
                    let pr0, _ = json::as_string(json::member(e0, "protocol"));
                    let nm0, _ = json::as_string(json::member(e0, "name"));
                    let num0, _ = json::as_i64(json::member(e0, "port"));
                    if (pr0.len == 0 || pr0 == "TCP") && (requested.len == 0 || requested == nm0 || requested == str(num0)) {
                        want_pname.append(nm0);
                        break;
                    }
                    e0 .= e0.next;
                }
            }
        }
        collect_manual_endpoint_slices(db, eff_ns[..], eff_nm[..], addrs_j, es_port_override, want_pname[..]);
        if es_port_override > 0 && extended.len == 0 { ep_port = es_port_override; }
    }
    if addrs_j.len < 4 { return -2; }
    var named_tp: u8[..63] = "";
    if extended.len > 0 {
        // HTTP callers must never dial a datagram target as TCP.
        let fallback_ep_port = ep_port;
        var entries: json::Node[>..] = []; var scratch: u8[>..] = [];
        let ports, err_ports = json::parse(extended[..],entries,scratch);
        if err_ports.len > 0 || !ports { return -2; }
        var entry = ports.first;
        ep_port = 0;
        while entry {
            let protocol, _ = json::as_string(json::member(entry,"protocol"));
            let name, _ = json::as_string(json::member(entry,"name"));
            let number, _ = json::as_i64(json::member(entry,"port"));
            if (protocol.len == 0 || protocol == "TCP") && (requested.len == 0 || requested == name || requested == str(number)) {
                let target, valid = json::as_i64(json::member(entry,"targetPort"));
                let target_s, valid_s = json::as_string(json::member(entry,"targetPort"));
                if valid_s && target_s.len > 0 { named_tp = kboot_ddd::clip(target_s, 63); }
                if es_port_override > 0 {
                    ep_port = es_port_override;
                } else if valid && target > 0 && target <= 65535 {
                    ep_port = target;
                } else if fallback_ep_port > 0 && fallback_ep_port <= 65535 {
                    ep_port = fallback_ep_port;
                } else if number > 0 && number <= 65535 {
                    ep_port = number;
                } else {
                    return -2;
                }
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
    let eff_aff_ip: const u8[:] = if aff_ip.len > 0 { aff_ip } else { src_ip };
    let use_aff = eff_ns.len > 0 && eff_nm.len > 0 && eff_aff_ip.len > 0 && svc_session_affinity_client_ip(db, eff_ns[..], eff_nm[..]);
    let pick = if use_aff { hash_src_ip_pick(eff_aff_ip, count) } else { (rr_seq % count + count) % count };
    // Try each eligible backend once. Never replay a request after sending any bytes.
    cur .= root.first;
    for _ in pick { if !cur { return -2; } cur .= cur.next; }
    var eligible: i64 = 0;
    for _ in count {
        if !cur { cur .= root.first; }
        if !cur { return -2; }
        let pip,ok = json::as_string(json::member(cur,"ip"));
        let uid,owned = json::as_string(json::member(cur,"uid"));
        var res_uid: u8[>..] = [];
        if owned && uid.len > 0 { res_uid.append(uid); }
        else if ok && pip.len > 0 { let _ = lookup_pod_uid_by_ip(db, pip, res_uid); }
        if ok && pip.len > 0 && res_uid.len > 0 {
            if require_local && !pod_on_node(db, res_uid[..], local_node) {
                cur .= cur.next;
                continue;
            }
            eligible += 1;
            var dial_p = port_out;
            if named_tp.len > 0 {
                let rp = resolve_pod_named_port_db(db, res_uid[..], named_tp[..]);
                if rp > 0 { dial_p = rp; port_out = rp; }
                else { cur .= cur.next; continue; }
            }
            let eff_src: const u8[:] = if src_ip.len > 0 { src_ip } else { "127.0.0.1" };
            let fd = dial_backend(db,rt,pip,res_uid[..],dial_p,local_node,relay_secret,eff_src);
            if fd > 0 { ip_out.append(pip); return fd; }
        }
        cur .= cur.next;
    }
    if eligible == 0 { return -2; }
    return -1;
}

fn client_sent_http_verb(fd: i64) -> bool {
    if net::poll_read(fd, 40) <= 0 { return false; }
    var probe: u8[>..] = [];
    let pn = net::read_some(fd, probe, 8);
    if pn < 4 { return false; }
    return starts_with(probe[..], "GET ") || starts_with(probe[..], "POST") ||
           starts_with(probe[..], "PUT ") || starts_with(probe[..], "HEAD") ||
           starts_with(probe[..], "DELE") || starts_with(probe[..], "PATC") ||
           starts_with(probe[..], "OPTI");
}

async fn handle_service_proxy_conn(job: ServiceProxyConn, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient, local_node: const u8[:], relay_secret: const u8[:] = "") {
    let fd = job.client_fd;
    defer net::close(fd);
    // Enforce `spec.loadBalancerSourceRanges` CIDR firewall and externalTrafficPolicy source IP semantics.
    var peer_ip: u8[>..] = []; var peer_port: i32 = 0;
    let got_peer = net::peer_addr(fd, peer_ip, peer_port);
    var etp: u8[>..] = [];
    let fstmt, ferr = kboot_orm::db_prepare(db, "SELECT lb_source_ranges_json, external_traffic_policy FROM k3s_services WHERE id=?");
    if !kboot_ddd::is_err(ferr) {
        let _ = kboot_orm::sqlite_bind_text(fstmt, 1, job.service_uid[..]);
        var ranges: u8[>..] = [];
        if kboot_orm::sqlite_step(fstmt) == kboot_orm::SQLITE_ROW {
            let _ = kboot_orm::sqlite_col_text(fstmt, 0, ranges);
            let _ = kboot_orm::sqlite_col_text(fstmt, 1, etp);
        }
        kboot_orm::sqlite_finalize(fstmt);
        if job.is_external && ranges.len >= 4 && ranges[..] != "[]" {
            if !got_peer || !lb_source_allowed(ranges[..], peer_ip[..]) {
                if client_sent_http_verb(fd) {
                    await proxy_error(fd, 403, "k3s proxy: blocked by loadBalancerSourceRanges\n");
                }
                return;
            }
        }
    }
    let eff_src_ip: const u8[:] = if etp[..] == "Local" || !job.is_external {
        if got_peer && peer_ip.len > 0 { peer_ip[..] } else { "127.0.0.1" }
    } else {
        "10.42.0.1"
    };
    let client_aff_ip: const u8[:] = if got_peer && peer_ip.len > 0 { peer_ip[..] } else { "127.0.0.1" };
    var pod_ip: u8[>..] = [];
    var pod_port: i32 = 0;
    let ufd = connect_service(rt,db,"","",job.rr_seq,pod_ip,pod_port,job.service_uid[..],"",local_node,relay_secret,eff_src_ip,client_aff_ip,job.is_external);
    if ufd == -2 || ufd <= 0 {
        // Binary L4 safety: ONLY write HTTP 502/503 when client actually sent an HTTP verb.
        // Never inject HTTP bytes into non-HTTP or server-first binary L4 protocols (Postgres/MySQL/Redis/TLS/SSH).
        if client_sent_http_verb(fd) {
            if ufd == -2 { await proxy_error(fd, 503, "k3s proxy: no endpoints\n"); }
            else { await proxy_error(fd, 502, "k3s proxy: backend error\n"); }
        }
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
    fd6: i64 = 0,
}

struct HostVipListener {
    ip: u8[..63] = "",
    port: i32 = 0,
    uid: u8[..63] = "",
    fd: i64 = 0,
}

fn ensure_lo_vip(ip_addr: const u8[:]) {
    if ip_addr.len == 0 || !file_exists("/proc/net/route") { return; }
    let is_v6 = contains(ip_addr, ':');
    let cidr = str(ip_addr, if is_v6 { "/128" } else { "/32" });
    var argv: u8[>..] = [];
    let bin: const u8[:] = if file_exists("/sbin/ip") { "/sbin/ip" } else if file_exists("/usr/sbin/ip") { "/usr/sbin/ip" } else { "/bin/ip" };
    if !file_exists(bin) { return; }
    argv.append(bin); argv.push(0);
    if is_v6 { argv.append("-6\0"); }
    argv.append("addr\0replace\0");
    argv.append(cidr[..]); argv.push(0);
    argv.append("dev\0lo\0");
    let p = proc_spawn_ex(argv[..], "", "", false, "", false, false);
    if p > 0 {
        let dl = clock_ns() + 2000000000;
        while clock_ns() < dl {
            let st = proc_poll(p, 20);
            if st < 0 || (st & 4) != 0 { break; }
        }
        let _ = proc_wait(p);
        proc_close(p);
    }
}

fn remove_lo_vip(ip_addr: const u8[:]) {
    if ip_addr.len == 0 || !file_exists("/proc/net/route") { return; }
    let is_v6 = contains(ip_addr, ':');
    let cidr = str(ip_addr, if is_v6 { "/128" } else { "/32" });
    var argv: u8[>..] = [];
    let bin: const u8[:] = if file_exists("/sbin/ip") { "/sbin/ip" } else if file_exists("/usr/sbin/ip") { "/usr/sbin/ip" } else { "/bin/ip" };
    if !file_exists(bin) { return; }
    argv.append(bin); argv.push(0);
    if is_v6 { argv.append("-6\0"); }
    argv.append("addr\0del\0");
    argv.append(cidr[..]); argv.push(0);
    argv.append("dev\0lo\0");
    let p = proc_spawn_ex(argv[..], "", "", false, "", false, false);
    if p > 0 {
        let dl = clock_ns() + 2000000000;
        while clock_ns() < dl {
            let st = proc_poll(p, 20);
            if st < 0 || (st & 4) != 0 { break; }
        }
        let _ = proc_wait(p);
        proc_close(p);
    }
}

fn sync_host_vips(db: const kboot_orm::Db&, active: HostVipListener[>..]&) {
    var wanted: HostVipListener[>..] = [];
    let st, err = kboot_orm::db_prepare(db, "SELECT id, cluster_slot, cluster_ip6, port FROM k3s_services WHERE service_type != 'ExternalName' AND namespace != 'kube-system' AND cluster_slot > 0 AND port > 0 ORDER BY cluster_slot");
    if kboot_ddd::is_err(err) { return; }
    var uid: u8[>..] = []; var ip6: u8[>..] = []; var cip4: u8[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        uid.clear(); ip6.clear(); cip4.clear();
        let _ = kboot_orm::sqlite_col_text(st, 0, uid);
        let slot = kboot_orm::sqlite_col_int(st, 1);
        let _ = kboot_orm::sqlite_col_text(st, 2, ip6);
        let port = kboot_orm::sqlite_col_int(st, 3);
        if uid.len == 0 || port <= 0 || port > 65535 { continue; }
        config_ctx::cluster_ip_for_slot(slot, cip4);
        if cip4.len > 0 {
            wanted.push(HostVipListener { ip: kboot_ddd::clip(cip4[..], 63), port: port as! i32, uid: kboot_ddd::clip(uid[..], 63), .. });
        }
        if ip6.len > 0 {
            wanted.push(HostVipListener { ip: kboot_ddd::clip(ip6[..], 63), port: port as! i32, uid: kboot_ddd::clip(uid[..], 63), .. });
        }
    }
    kboot_orm::sqlite_finalize(st);
    for i in active.len {
        var keep = false;
        var ip_still_used = false;
        for w in wanted.len {
            if wanted[w].ip[..] == active[i].ip[..] {
                ip_still_used = true;
                if wanted[w].port == active[i].port && wanted[w].uid[..] == active[i].uid[..] {
                    wanted[w].fd = active[i].fd;
                    keep = true;
                    break;
                }
            }
        }
        if !keep {
            if active[i].fd > 0 { net::close(active[i].fd); }
            if !ip_still_used { remove_lo_vip(active[i].ip[..]); }
        }
    }
    active.clear();
    for w in wanted.len {
        if wanted[w].fd <= 0 {
            ensure_lo_vip(wanted[w].ip[..]);
            wanted[w].fd = net::listen_tcp(wanted[w].ip[..], wanted[w].port);
        }
        if wanted[w].fd > 0 { active.push(wanted[w]); }
    }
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
fn sync_listeners(db: const kboot_orm::Db&, bind_addr: const u8[:], active: ServiceListener[>..]&, node_ip6: const u8[:] = "") {
    var wanted: ServiceListener[>..] = [];
    if !read_listeners(db,wanted) { return; }
    var i: i64 = 0;
    for w in wanted.len {
        while i < active.len && active[i].port < wanted[w].port {
            if active[i].fd > 0 { net::close(active[i].fd); }
            if active[i].fd6 > 0 { net::close(active[i].fd6); }
            i += 1;
        }
        if i < active.len && active[i].port == wanted[w].port {
            if active[i].uid[..] == wanted[w].uid[..] {
                wanted[w].fd = active[i].fd;
                wanted[w].fd6 = active[i].fd6;
            } else {
                if active[i].fd > 0 { net::close(active[i].fd); }
                if active[i].fd6 > 0 { net::close(active[i].fd6); }
            }
            i += 1;
        }
    }
    while i < active.len {
        if active[i].fd > 0 { net::close(active[i].fd); }
        if active[i].fd6 > 0 { net::close(active[i].fd6); }
        i += 1;
    }
    active.clear();
    for w in wanted.len {
        if wanted[w].fd <= 0 { wanted[w].fd = net::listen_tcp(bind_addr,wanted[w].port); }
        if wanted[w].fd6 <= 0 && node_ip6.len > 0 { wanted[w].fd6 = net::listen_tcp(node_ip6, wanted[w].port); }
        if wanted[w].fd > 0 || wanted[w].fd6 > 0 { active.push(wanted[w]); }
    }
}

async fn service_proxy_sync_task(db: kboot_orm::Db, bind_addr: const u8[:], ch: channel::Channel<ServiceProxyConn>,
                                 node_ip6: const u8[:] = "", host_vips: bool = false) {
    var bind_owned: u8[..127] = [];
    for bi in bind_addr.len { if bind_owned.len < 127 { bind_owned.push(bind_addr[bi]); } }
    var ip6_owned: u8[..127] = [];
    for bi in node_ip6.len { if ip6_owned.len < 127 { ip6_owned.push(node_ip6[bi]); } }
    var active: ServiceListener[>..] = [];
    var vips: HostVipListener[>..] = [];
    var rr_seq: i64 = 0;
    var next_sync: i64 = 0;
    while !is_cancelled() {
        let now = clock_ns();
        if now >= next_sync {
            sync_listeners(db,bind_owned[..],active,ip6_owned[..]);
            if host_vips { sync_host_vips(db, vips); }
            next_sync = now + 250000000;
        }
        for i in active.len {
            if active[i].fd > 0 {
                let cfd = net::accept(active[i].fd,0);
                if cfd > 0 {
                    rr_seq += 1;
                    let job = ServiceProxyConn { client_fd: cfd, service_uid: active[i].uid, rr_seq: rr_seq };
                    if !(await channel::send_async(ch,job)) { net::close(cfd); }
                }
            }
            if active[i].fd6 > 0 {
                let cfd6 = net::accept(active[i].fd6,0);
                if cfd6 > 0 {
                    rr_seq += 1;
                    let job = ServiceProxyConn { client_fd: cfd6, service_uid: active[i].uid, rr_seq: rr_seq };
                    if !(await channel::send_async(ch,job)) { net::close(cfd6); }
                }
            }
        }
        for i in vips.len {
            let vfd = net::accept(vips[i].fd, 0);
            if vfd > 0 {
                rr_seq += 1;
                let job = ServiceProxyConn { client_fd: vfd, service_uid: vips[i].uid, rr_seq: rr_seq, is_external: false };
                if !(await channel::send_async(ch, job)) { net::close(vfd); }
            }
        }
        let _ = await delay_ms(if active.len > 0 || vips.len > 0 { 15 } else { 50 });
    }
    for i in active.len {
        if active[i].fd > 0 { net::close(active[i].fd); }
        if active[i].fd6 > 0 { net::close(active[i].fd6); }
    }
    for i in vips.len { if vips[i].fd > 0 { net::close(vips[i].fd); } }
    channel::close(ch);
}

// ---------------------------------------------------------------------------
// 5. Pure-K Cross-Node Flat Pod & ClusterIP Overlay Mesh (`overlay-routes.txt`)
// ---------------------------------------------------------------------------

struct OverlayRoute {
    vip: u8[..31] = "",
    vport: i32 = 0,
    svc_port: i32 = 0,
    kind: i32 = 0, // 1 = remote Pod, 2 = ClusterIP/NodePort Service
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
    svc_port: i32 = 0,
    pod_uid: u8[..63] = "",
    svc_ns: u8[..63] = "",
    svc_name: u8[..63] = "",
    rr_seq: i64 = 0,
}

fn dial_udp_backend(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                    ip: const u8[:], uid: const u8[:], port: i32, payload: const u8[:],
                    reply_out: u8[>..]&, local_node: const u8[:] = "", relay_secret: const u8[:] = "", src_ip: const u8[:] = "") -> bool {
    reply_out.clear();
    var cid: u8[>..] = []; var node: u8[>..] = []; var node_uid: u8[>..] = [];
    var node_ip: u8[>..] = []; var kport: i64 = 0;
    if !authorized_backend(db,uid,ip,port,src_ip,true,cid,node,node_uid,node_ip,kport) { return false; }
    if local_node.len > 0 && node[..] != local_node && kport > 0 && relay_secret.len > 0 {
        return node_relay::remote_udp_pod_roundtrip(node_ip[..], kport as! i32, relay_secret, cid[..], uid, node[..], ip, port, node_uid[..], payload, reply_out);
    }
    return cri_runtime::udp_pod_roundtrip(rt, cid[..], uid, node[..], ip, port, payload, reply_out, node_uid[..]);
}

fn udp_service_roundtrip(rt: const cri_runtime::RuntimeClient&, db: const kboot_orm::Db&,
                         ns: const u8[:], svc_name: const u8[:], rr_seq: i64, svc_port: i32,
                         payload: const u8[:], reply_out: u8[>..]&,
                         local_node: const u8[:], relay_secret: const u8[:], src_ip: const u8[:]) -> bool {
    reply_out.clear();
    let st, err = kboot_orm::db_prepare(db, "SELECT COALESCE(e.addresses_json,''),COALESCE(e.port,s.target_port),s.ports_json FROM k3s_services s LEFT JOIN k3s_endpoints e ON e.namespace=s.namespace AND e.name=s.name WHERE s.namespace=? AND s.name=?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, svc_name);
    var addrs_j: u8[>..] = []; var extended: u8[>..] = [];
    var ep_port: i64 = 0;
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let _ = kboot_orm::sqlite_col_text(st, 0, addrs_j);
        ep_port = kboot_orm::sqlite_col_int(st, 1);
        let _ = kboot_orm::sqlite_col_text(st, 2, extended);
    }
    kboot_orm::sqlite_finalize(st);
    if addrs_j.len < 4 {
        var es_p: i64 = 0;
        collect_manual_endpoint_slices(db, ns, svc_name, addrs_j, es_p);
        if es_p > 0 { ep_port = es_p; }
    }
    if addrs_j.len < 4 { return false; }
    var target_p: i64 = if ep_port > 0 { ep_port } else { svc_port };
    if extended.len > 2 {
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let pr, pe = json::parse(extended[..], pn, pb);
        if pe.len == 0 && pr {
            var pi .= pr.first;
            while pi {
                let proto, _ = json::as_string(json::member(pi, "protocol"));
                let pv, pok = json::as_i64(json::member(pi, "port"));
                if proto == "UDP" && pok && pv == svc_port {
                    let tv, tok = json::as_i64(json::member(pi, "targetPort"));
                    if tok && tv > 0 && tv <= 65535 { target_p = tv; }
                    else { target_p = svc_port; }
                    break;
                }
                pi .= pi.next;
            }
        }
    }
    var jnodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let root, perr = json::parse(addrs_j[..], jnodes, jbuf);
    if perr.len > 0 || !root { return false; }
    var ips: u8[..31][>..] = []; var uids: u8[..63][>..] = [];
    var cur .= root.first;
    while cur {
        let eip, ok1 = json::as_string(json::member(cur, "ip"));
        let euid, ok2 = json::as_string(json::member(cur, "uid"));
        var ruid: u8[>..] = [];
        if ok2 && euid.len > 0 { ruid.append(euid); }
        else if ok1 && eip.len > 0 { let _ = lookup_pod_uid_by_ip(db, eip, ruid); }
        if ok1 && eip.len > 0 && ruid.len > 0 {
            ips.push(kboot_ddd::clip(eip, 31));
            uids.push(kboot_ddd::clip(ruid[..], 63));
        }
        cur .= cur.next;
    }
    if ips.len == 0 { return false; }
    let start = ((rr_seq % ips.len) + ips.len) % ips.len;
    for step in ips.len {
        let idx = (start + step) % ips.len;
        if dial_udp_backend(db, rt, ips[idx][..], uids[idx][..], target_p as! i32, payload, reply_out, local_node, relay_secret, src_ip) {
            return true;
        }
    }
    return false;
}

fn push_overlay_unique(list: OverlayRoute[>..]&, item: OverlayRoute) {
    if list.len >= 2048 || item.vip.len == 0 || item.vport <= 0 || item.vport > 65535 { return; }
    let b_udp = item.kind == 3 || item.kind == 4;
    for i in list.len {
        let a_udp = list[i].kind == 3 || list[i].kind == 4;
        if list[i].vip[..] == item.vip[..] && list[i].vport == item.vport && a_udp == b_udp { return; }
    }
    list.push(item);
}

fn read_overlay_routes(db: const kboot_orm::Db&, local_node: const u8[:], wanted: OverlayRoute[>..]&) -> bool {
    wanted.clear();
    if local_node.len == 0 { return true; }
    let now = kboot_ddd::now_ms();
    // 1. Remote Running Pods on other Ready nodes (all declared TCP & UDP ports)
    let st, err = kboot_orm::db_prepare(db, "SELECT p.id,p.pod_ip,p.container_port,p.template_extra FROM k3s_pods p JOIN k3s_nodes n ON n.id=p.node_uid AND n.name=p.node_name WHERE p.phase='Running' AND p.deletion_timestamp_ms=0 AND p.pod_ip!='' AND p.node_name!=? AND n.ready=1 AND n.lease_expires_at_ms>=? ORDER BY p.pod_ip");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, local_node);
    let _ = kboot_orm::sqlite_bind_int(st, 2, now);
    var uid: u8[>..] = []; var pip: u8[>..] = []; var pex: u8[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        uid.clear(); pip.clear(); pex.clear();
        let _ = kboot_orm::sqlite_col_text(st, 0, uid);
        let _ = kboot_orm::sqlite_col_text(st, 1, pip);
        let cport = kboot_orm::sqlite_col_int(st, 2);
        let _ = kboot_orm::sqlite_col_text(st, 3, pex);
        let eff_p = if cport > 0 && cport <= 65535 { cport as! i32 } else { 80 };
        push_overlay_unique(wanted, OverlayRoute { vip: kboot_ddd::clip(pip[..], 31), vport: eff_p, kind: 1, pod_uid: kboot_ddd::clip(uid[..], 63), .. });
        if cport <= 0 {
            push_overlay_unique(wanted, OverlayRoute { vip: kboot_ddd::clip(pip[..], 31), vport: 8080, kind: 1, pod_uid: kboot_ddd::clip(uid[..], 63), .. });
            push_overlay_unique(wanted, OverlayRoute { vip: kboot_ddd::clip(pip[..], 31), vport: 8081, kind: 4, pod_uid: kboot_ddd::clip(uid[..], 63), .. });
        }
        if pex.len > 2 && find(pex[..], "\"ports\"") >= 0 {
            var en: json::Node[>..] = []; var eb: u8[>..] = [];
            let er, ee = json::parse(pex[..], en, eb);
            if ee.len == 0 && er {
                let pl0 = json::member(er, "ports");
                if pl0 {
                    var pi0 .= pl0.first;
                    while pi0 {
                        let pv, pok = json::as_i64(json::member(pi0, "containerPort"));
                        let pr, _ = json::as_string(json::member(pi0, "protocol"));
                        if pok && pv > 0 && pv <= 65535 {
                            let rk: i32 = if pr == "UDP" { 4 } else { 1 };
                            push_overlay_unique(wanted, OverlayRoute { vip: kboot_ddd::clip(pip[..], 31), vport: pv as! i32, kind: rk, pod_uid: kboot_ddd::clip(uid[..], 63), .. });
                        }
                        pi0 .= pi0.next;
                    }
                }
                let sc0 = json::member(er, "sidecars");
                if sc0 {
                    var sci .= sc0.first;
                    while sci {
                        let pls = json::member(sci, "ports");
                        if pls {
                            var pis .= pls.first;
                            while pis {
                                let pv, pok = json::as_i64(json::member(pis, "containerPort"));
                                let pr, _ = json::as_string(json::member(pis, "protocol"));
                                if pok && pv > 0 && pv <= 65535 {
                                    let rk: i32 = if pr == "UDP" { 4 } else { 1 };
                                    push_overlay_unique(wanted, OverlayRoute { vip: kboot_ddd::clip(pip[..], 31), vport: pv as! i32, kind: rk, pod_uid: kboot_ddd::clip(uid[..], 63), .. });
                                }
                                pis .= pis.next;
                            }
                        }
                        sci .= sci.next;
                    }
                }
            }
        }
    }
    kboot_orm::sqlite_finalize(st);

    // Collect ready node IPs for NodePort overlay routes (unbounded dynamic array, no 8-node cap).
    var node_ips: u8[..31][>..] = [];
    var node_ip_cnt: i64 = 0;
    {
        let nst, nerr = kboot_orm::db_prepare(db, "SELECT internal_ip FROM k3s_nodes WHERE ready=1 AND internal_ip!='' AND internal_ip!='127.0.0.1' ORDER BY name ASC");
        if !kboot_ddd::is_err(nerr) {
            var nip: u8[>..] = [];
            while kboot_orm::sqlite_step(nst) == kboot_orm::SQLITE_ROW {
                nip.clear();
                let _ = kboot_orm::sqlite_col_text(nst, 0, nip);
                if nip.len > 0 { node_ips.push(kboot_ddd::clip(nip[..], 31)); node_ip_cnt += 1; }
            }
            kboot_orm::sqlite_finalize(nst);
        }
    }

    // 2. ClusterIP & NodePort Services (both local and remote endpoints, including manual EndpointSlices & multi-port)
    let sst, serr = kboot_orm::db_prepare(db, "SELECT s.namespace,s.name,s.cluster_slot,s.port,COALESCE(e.port,s.target_port),COALESCE(e.addresses_json,''),s.ports_json,s.node_port FROM k3s_services s LEFT JOIN k3s_endpoints e ON e.namespace=s.namespace AND e.name=s.name WHERE s.service_type!='ExternalName' AND s.cluster_slot>0 ORDER BY s.cluster_slot");
    if kboot_ddd::is_err(serr) { return true; }
    var sns: u8[>..] = []; var snm: u8[>..] = []; var cip: u8[>..] = []; var addrs: u8[>..] = []; var pjson: u8[>..] = [];
    while kboot_orm::sqlite_step(sst) == kboot_orm::SQLITE_ROW {
        sns.clear(); snm.clear(); cip.clear(); addrs.clear(); pjson.clear();
        let _ = kboot_orm::sqlite_col_text(sst, 0, sns);
        let _ = kboot_orm::sqlite_col_text(sst, 1, snm);
        let cslot = kboot_orm::sqlite_col_int(sst, 2);
        let sport = kboot_orm::sqlite_col_int(sst, 3);
        var tport = kboot_orm::sqlite_col_int(sst, 4);
        let _ = kboot_orm::sqlite_col_text(sst, 5, addrs);
        let _ = kboot_orm::sqlite_col_text(sst, 6, pjson);
        let nport = kboot_orm::sqlite_col_int(sst, 7);
        if (sns[..] == "kube-system" && snm[..] == "kube-dns") || !config_ctx::cluster_ip_for_slot(cslot, cip) { continue; }
        if addrs.len < 4 {
            var es_p: i64 = 0;
            collect_manual_endpoint_slices(db, sns[..], snm[..], addrs, es_p);
            if es_p > 0 { tport = es_p; }
        }
        if addrs.len < 4 { continue; }
        var jnodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
        let root, perr = json::parse(addrs[..], jnodes, jbuf);
        if perr.len > 0 || !root { continue; }
        var has_any = false;
        var cur .= root.first;
        while cur {
            let eip, ok1 = json::as_string(json::member(cur, "ip"));
            let euid, ok2 = json::as_string(json::member(cur, "uid"));
            var ruid: u8[>..] = [];
            if ok2 && euid.len > 0 { ruid.append(euid); }
            else if ok1 && eip.len > 0 { let _ = lookup_pod_uid_by_ip(db, eip, ruid); }
            if ok1 && eip.len > 0 && ruid.len > 0 {
                has_any = true;
                if !pod_on_node(db, ruid[..], local_node) && tport > 0 && tport <= 65535 {
                    push_overlay_unique(wanted, OverlayRoute { vip: kboot_ddd::clip(eip, 31), vport: tport as! i32, kind: 1, pod_uid: kboot_ddd::clip(ruid[..], 63), .. });
                }
            }
            cur .= cur.next;
        }
        if has_any {
            if pjson.len > 2 {
                var pn: json::Node[>..] = []; var pb: u8[>..] = [];
                let pr, pe = json::parse(pjson[..], pn, pb);
                if pe.len == 0 && pr {
                    var pi .= pr.first;
                    while pi {
                        let proto, _ = json::as_string(json::member(pi, "protocol"));
                        let pv, pok = json::as_i64(json::member(pi, "port"));
                        let npv, npok = json::as_i64(json::member(pi, "nodePort"));
                        if (proto.len == 0 || proto == "TCP" || proto == "UDP") && pok && pv > 0 && pv <= 65535 {
                            let rkind: i32 = if proto == "UDP" { 3 } else { 2 };
                            push_overlay_unique(wanted, OverlayRoute {
                                vip: kboot_ddd::clip(cip[..], 31), vport: pv as! i32, svc_port: pv as! i32, kind: rkind,
                                svc_ns: kboot_ddd::clip(sns[..], 63), svc_name: kboot_ddd::clip(snm[..], 63), ..
                            });
                            let eff_np = if npok && npv >= 30000 && npv <= 32767 { npv } else if nport >= 30000 && nport <= 32767 { nport } else { 0 };
                            if eff_np >= 30000 {
                                for ni in node_ip_cnt {
                                    push_overlay_unique(wanted, OverlayRoute {
                                        vip: node_ips[ni], vport: eff_np as! i32, svc_port: pv as! i32, kind: rkind,
                                        svc_ns: kboot_ddd::clip(sns[..], 63), svc_name: kboot_ddd::clip(snm[..], 63), ..
                                    });
                                }
                            }
                        }
                        pi .= pi.next;
                    }
                }
            } else if sport > 0 && sport <= 65535 {
                push_overlay_unique(wanted, OverlayRoute {
                    vip: kboot_ddd::clip(cip[..], 31), vport: sport as! i32, svc_port: sport as! i32, kind: 2,
                    svc_ns: kboot_ddd::clip(sns[..], 63), svc_name: kboot_ddd::clip(snm[..], 63), ..
                });
                if nport >= 30000 && nport <= 32767 {
                    for ni in node_ip_cnt {
                        push_overlay_unique(wanted, OverlayRoute {
                            vip: node_ips[ni], vport: nport as! i32, svc_port: sport as! i32, kind: 2,
                            svc_ns: kboot_ddd::clip(sns[..], 63), svc_name: kboot_ddd::clip(snm[..], 63), ..
                        });
                    }
                }
            }
        }
    }
    kboot_orm::sqlite_finalize(sst);
    return true;
}

fn sync_overlay_routes_local(db: const kboot_orm::Db&, local_node: const u8[:], routes_file: const u8[:],
                             active: OverlayRoute[>..]&, last_manifest: u8[>..]&, https_port: i32 = 0) {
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
            let lfd = if wanted[w].kind == 3 || wanted[w].kind == 4 { net::bind_udp("127.0.0.1", 0) } else { net::listen_tcp("127.0.0.1", 0) };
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
        if active[i].kind == 3 || active[i].kind == 4 {
            format(manifest, active[i].vip[..], " ", active[i].vport, " 127.0.0.1 ", active[i].listen_port, " udp\n");
        } else if active[i].kind == 1 || active[i].kind == 2 {
            format(manifest, active[i].vip[..], " ", active[i].vport, " 127.0.0.1 ", active[i].listen_port, " src\n");
        } else {
            format(manifest, active[i].vip[..], " ", active[i].vport, " 127.0.0.1 ", active[i].listen_port, "\n");
        }
    }
    if https_port > 0 {
        let nst, nerr = kboot_orm::db_prepare(db, "SELECT internal_ip,kubelet_port FROM k3s_nodes WHERE ready=1 AND internal_ip!='' AND internal_ip!='127.0.0.1' AND kubelet_port>0 ORDER BY name ASC");
        if !kboot_ddd::is_err(nerr) {
            var nip: u8[>..] = [];
            while kboot_orm::sqlite_step(nst) == kboot_orm::SQLITE_ROW {
                nip.clear();
                let _ = kboot_orm::sqlite_col_text(nst, 0, nip);
                let kp = kboot_orm::sqlite_col_int(nst, 1);
                if nip.len > 0 && kp > 0 && kp <= 65535 {
                    format(manifest, nip[..], " ", kp, " 127.0.0.1 ", https_port, "\n");
                }
            }
            kboot_orm::sqlite_finalize(nst);
        }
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

struct OverlayReady { ok: bool }

struct OverlayDial {
    job: OverlayProxyConn,
    source_ip: u8[..64] = "",
    reply: channel::Channel<i64>,
}

struct OverlayPool {
    ch: channel::Channel<OverlayProxyConn> = channel::Channel<OverlayProxyConn> { .. },
    routes: channel::Channel<OverlayDial> = channel::Channel<OverlayDial> { .. },
    sync_tid: i64 = -1,
    workers: i64[2] = [-1; 2],
    dialers: i64[8] = [-1; 8],
    active: bool = false,
}

// Each forwarder owns one private reply channel with at most one request
// outstanding. No database handle or statement crosses a thread boundary.
thread_fn overlay_worker_thread(ch: channel::Channel<OverlayProxyConn>, routes: channel::Channel<OverlayDial>) {
    let reply = channel::open<i64>(1);
    qput(OverlayReady { ok: reply.id != 0 });
    if reply.id == 0 { return; }
    task_scope(overlay_receive(ch, routes, reply)) { sc => sc.join(); }
    channel::close(reply);
    channel::release(reply);
}

async fn overlay_receive(ch: channel::Channel<OverlayProxyConn>, routes: channel::Channel<OverlayDial>,
                         reply: channel::Channel<i64>) {
    loop {
        let job, received = await channel::recv_async<OverlayProxyConn>(ch);
        if !received { return; }
        let fd = job.client_fd;
        if fd <= 0 { continue; }
        var request = OverlayDial { job: job, reply: reply };
        if job.kind == 1 || job.kind == 2 {
            var src_line: u8[>..] = [];
            let _ = net::set_timeout(fd, 5000, 5000);
            if node_relay::read_line(fd, src_line, 64) && starts_with(src_line[..], "SRC ") && src_line.len > 4 {
                request.source_ip.append(src_line[4..]);
            }
        }
        if channel::try_send<OverlayDial>(routes, request) != 1 { net::close(fd); continue; }
        let ufd, ok = await channel::recv_async<i64>(reply);
        if ok && ufd > 0 {
            node_relay::pump_pair(fd, ufd);
            net::close(ufd);
        }
        net::close(fd);
    }
}

thread_fn overlay_dial_thread(routes: channel::Channel<OverlayDial>, db_path: u8[],
                              rt: cri_runtime::RuntimeClient, local_node: u8[], relay_secret: u8[]) {
    var wdb, oerr = kboot_orm::db_open_sqlite(db_path[..]);
    qput(OverlayReady { ok: !kboot_ddd::is_err(oerr) });
    if kboot_ddd::is_err(oerr) { return; }
    defer kboot_orm::db_close(wdb);
    let _ = schema::configure_connection(wdb, 256);
    task_scope(overlay_dial_loop(routes,wdb,rt,local_node[..],relay_secret[..])) { sc => sc.join(); }
}

async fn overlay_dial_loop(routes: channel::Channel<OverlayDial>, wdb: kboot_orm::Db,
                           rt: cri_runtime::RuntimeClient, local_node: const u8[:], relay_secret: const u8[:]) {
    var next_trim_ns: i64 = 0;
    loop {
        let request, received = await channel::recv_async<OverlayDial>(routes);
        if !received { return; }
        let job = request.job;
        var ufd: i64 = -1;
        if job.kind == 1 {
            ufd = dial_backend(wdb, rt, job.vip[..], job.pod_uid[..], job.vport, local_node[..], relay_secret[..], request.source_ip[..]);
        } else if job.kind == 2 {
            var pip: u8[>..] = []; var pport: i32 = 0;
            let eff_sp = if job.svc_port > 0 { job.svc_port } else { job.vport };
            ufd = connect_service(rt, wdb, job.svc_ns[..], job.svc_name[..], job.rr_seq, pip, pport, "", str(eff_sp), local_node[..], relay_secret[..], request.source_ip[..]);
        }
        if channel::try_send<i64>(request.reply, ufd) != 1 {
            if ufd > 0 { net::close(ufd); }
            channel::close(request.reply);
        }
        let tnow = clock_ns();
        if tnow >= next_trim_ns {
            schema::shrink_conn_memory(wdb);
            let _ = trim_memory();
            next_trim_ns = tnow + 60000000000;
        }
    }
}

struct OverlayUdpJob {
    fd: i64 = 0,
    kind: i32 = 0,
    vport: i32 = 0,
    svc_port: i32 = 0,
    uport: i32 = 0,
    rr_seq: i64 = 0,
    vip: u8[..31] = "",
    pod_uid: u8[..63] = "",
    svc_ns: u8[..63] = "",
    svc_name: u8[..63] = "",
    upeer: u8[..63] = "",
    payload: u8[..4096] = "",
}

thread_fn overlay_udp_worker_thread(uch: channel::ByteChannel, db_path: u8[],
                                    rt: cri_runtime::RuntimeClient, local_node: u8[], relay_secret: u8[]) {
    var udb, oerr = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(oerr) { return; }
    defer kboot_orm::db_close(udb);
    let _ = schema::configure_connection(udb, 256);
    var ureply: u8[>..] = [];
    var raw: u8[>..] = [];
    loop {
        raw.clear();
        if !channel::recv_async(uch, raw).join() { return; }
        let jobs, ok = from_bytes<OverlayUdpJob[>..]>(raw[..]);
        if !ok || jobs.len != 1 { continue; }
        for job in jobs {
            ureply.clear();
            var ok_u = false;
            if job.kind == 3 {
                let eff_sp = if job.svc_port > 0 { job.svc_port } else { job.vport };
                ok_u = udp_service_roundtrip(rt, udb, job.svc_ns[..], job.svc_name[..], job.rr_seq, eff_sp, job.payload[..], ureply, local_node[..], relay_secret[..], job.upeer[..]);
            } else {
                ok_u = dial_udp_backend(udb, rt, job.vip[..], job.pod_uid[..], job.vport, job.payload[..], ureply, local_node[..], relay_secret[..], job.upeer[..]);
            }
            if ok_u {
                let _ = net::sendto_some(job.fd, ureply[..], job.upeer[..], job.uport);
            }
        }
    }
}

thread_fn overlay_sync_thread(db_path: u8[], local_node: u8[], routes_file: u8[],
                              ch: channel::Channel<OverlayProxyConn>, routes: channel::Channel<OverlayDial>, https_port: i32,
                              rt: cri_runtime::RuntimeClient, relay_secret: u8[]) {
    var odb, oerr = kboot_orm::db_open_sqlite(db_path[..]);
    qput(OverlayReady { ok: !kboot_ddd::is_err(oerr) });
    if kboot_ddd::is_err(oerr) { channel::close(ch); return; }
    defer kboot_orm::db_close(odb);
    let _ = schema::configure_connection(odb, 256);
    let uch = channel::open_bytes(64, 16384);
    var udp_workers: i64[2] = [-1; 2];
    var uw_cnt: i64 = 0;
    if uch.id != 0 {
        for ui in 2 {
            var db_u: u8[>..] = []; db_u.append(db_path[..]);
            var ln_u: u8[>..] = []; ln_u.append(local_node[..]);
            var rs_u: u8[>..] = []; rs_u.append(relay_secret[..]);
            let ut = thread_spawn(overlay_udp_worker_thread, uch, db_u[..], rt, ln_u[..], rs_u[..]);
            if cluster_ctx::proxy_thread_started(ut) { udp_workers[uw_cnt] = ut; uw_cnt += 1; }
        }
    }
    var extra_workers: i64[30] = [-1; 30];
    var extra: i64 = 0;
    var active: OverlayRoute[>..] = [];
    var last_manifest: u8[>..] = [];
    var rr_seq: i64 = 0;
    var next_sync: i64 = 0;
    var next_trim_ns: i64 = 0;
    loop {
        let _, stopped = qpoll<OverlayStop>();
        if stopped { break; }
        let now = clock_ns();
        if now >= next_trim_ns {
            schema::shrink_conn_memory(odb);
            let _ = trim_memory();
            next_trim_ns = now + 60000000000;
        }
        if now >= next_sync {
            if routes_file.len > 0 {
                sync_overlay_routes_local(odb, local_node[..], routes_file[..], active, last_manifest, https_port);
            }
            next_sync = now + 350000000;
        }
        for i in active.len {
            if active[i].kind == 3 || active[i].kind == 4 {
                var upkt: u8[>..] = []; var upeer: u8[>..] = []; var uport: i32 = 0;
                if net::recvfrom(active[i].fd, upkt, 4096, upeer, uport, 0) > 0 {
                    rr_seq += 1;
                    if uch.id != 0 && uw_cnt > 0 {
                        let ujob = OverlayUdpJob {
                            fd: active[i].fd, kind: active[i].kind, vport: active[i].vport,
                            svc_port: active[i].svc_port, uport: uport, rr_seq: rr_seq,
                            vip: active[i].vip, pod_uid: active[i].pod_uid,
                            svc_ns: active[i].svc_ns, svc_name: active[i].svc_name,
                            upeer: kboot_ddd::clip(upeer[..], 63),
                            payload: kboot_ddd::clip(upkt[..], 4096),
                        };
                        let raw_ujob = to_bytes([ujob]);
                        let _ = channel::try_send(uch, raw_ujob[..]);
                    }
                }
                continue;
            }
            let cfd = net::accept(active[i].fd, 0);
            if cfd > 0 {
                rr_seq += 1;
                let job = OverlayProxyConn {
                    client_fd: cfd,
                    kind: active[i].kind,
                    vip: active[i].vip,
                    vport: active[i].vport,
                    svc_port: active[i].svc_port,
                    pod_uid: active[i].pod_uid,
                    svc_ns: active[i].svc_ns,
                    svc_name: active[i].svc_name,
                    rr_seq: rr_seq,
                };
                if channel::try_send<OverlayProxyConn>(ch, job) != 1 { net::close(cfd); }
            }
        }
        // Grow only when work remains queued. A dial in progress or a long
        // stream must not hold up unrelated clients. Keep the dial pool live
        // through the last forwarder join, including on a partial spawn.
        while cluster_ctx::overlay_growth_slot(extra, channel::len(ch)) {
            let tid = thread_spawn(overlay_worker_thread, ch, routes);
            if !cluster_ctx::proxy_thread_started(tid) { break; }
            let ready = qget<OverlayReady>();
            if !ready.ok { thread_wait(tid); break; }
            extra_workers[extra] = tid;
            extra += 1;
        }
        sleep_ms(if active.len > 0 { 5 } else { 50 });
    }
    if uch.id != 0 { channel::close(uch); }
    for ui in uw_cnt { thread_wait(udp_workers[ui]); }
    if uch.id != 0 { channel::release(uch); }
    for i in active.len { net::close(active[i].fd); }
    channel::close(ch);
    for i in extra { thread_wait(extra_workers[i]); }
}

fn start_overlay_pool(db_path: const u8[:], rt: const cri_runtime::RuntimeClient&,
                      local_node: const u8[:], relay_secret: const u8[:],
                      routes_file: const u8[:], pool: OverlayPool&, https_port: i32 = 0) {
    if routes_file.len == 0 { return; }
    pool.ch = channel::open<OverlayProxyConn>(256);
    if pool.ch.id == 0 { return; }
    pool.routes = channel::open<OverlayDial>(32);
    if pool.routes.id == 0 { channel::close(pool.ch); channel::release(pool.ch); return; }
    defer if !pool.active { drain_overlay_pool(pool); };
    for i in 8 {
        var dbw: u8[>..] = []; dbw.append(db_path);
        var lnw: u8[>..] = []; lnw.append(local_node);
        var rsw: u8[>..] = []; rsw.append(relay_secret);
        pool.dialers[i] = thread_spawn(overlay_dial_thread, pool.routes, dbw[..], rt, lnw[..], rsw[..]);
        if !cluster_ctx::proxy_thread_started(pool.dialers[i]) { return; }
        let ready = qget<OverlayReady>();
        if !ready.ok { return; }
    }
    for i in 2 {
        pool.workers[i] = thread_spawn(overlay_worker_thread, pool.ch, pool.routes);
        if !cluster_ctx::proxy_thread_started(pool.workers[i]) { return; }
        let ready = qget<OverlayReady>();
        if !ready.ok { return; }
    }
    var db1: u8[>..] = []; db1.append(db_path);
    var ln1: u8[>..] = []; ln1.append(local_node);
    var rf1: u8[>..] = []; rf1.append(routes_file);
    var rs1: u8[>..] = []; rs1.append(relay_secret);
    pool.sync_tid = thread_spawn(overlay_sync_thread, db1[..], ln1[..], rf1[..], pool.ch, pool.routes, https_port, rt, rs1[..]);
    if !cluster_ctx::proxy_thread_started(pool.sync_tid) { return; }
    let sync_ready = qget<OverlayReady>();
    pool.active = sync_ready.ok;
}

fn drain_overlay_pool(pool: OverlayPool&) {
    if cluster_ctx::proxy_thread_started(pool.sync_tid) { thread_wait(pool.sync_tid); }
    channel::close(pool.ch);
    // Forwarders can still be awaiting replies while the input queue drains.
    for i in 2 {
        if cluster_ctx::proxy_thread_started(pool.workers[i]) { thread_wait(pool.workers[i]); }
    }
    channel::close(pool.routes);
    for i in 8 {
        if cluster_ctx::proxy_thread_started(pool.dialers[i]) { thread_wait(pool.dialers[i]); }
    }
    channel::release(pool.routes);
    channel::release(pool.ch);
    pool.active = false;
}

fn stop_overlay_pool(pool: OverlayPool&) {
    if !pool.active { return; }
    qput(OverlayStop { stop: true });
    drain_overlay_pool(pool);
}
