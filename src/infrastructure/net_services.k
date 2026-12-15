// Infrastructure Layer: 100% Pure-K Network Services
// - RFC 1035 DNS-over-TCP Server (`<svc>.<ns>.svc.cluster.local` -> ClusterIP)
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

fn dns_lookup_service_ip(db: const kboot_orm::Db&, qname: const u8[:], ip_out: u8[:]) -> bool {
    if ip_out.len != 4 { return false; }
    // Parse `<svc>.<ns>.svc.cluster.local` or `<svc>.<ns>`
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
    if pc < 1 { return false; }
    if pc >= 3 {
        let p2 = qname[parts_s[2]..parts_e[2]];
        if p2 != "svc" { return false; }
        if pc == 5 {
            if qname[parts_s[3]..parts_e[3]] != "cluster" || qname[parts_s[4]..parts_e[4]] != "local" { return false; }
        } else if pc != 3 {
            return false;
        }
    }
    let svc = qname[parts_s[0]..parts_e[0]];
    let ns: const u8[:] = if pc >= 2 { qname[parts_s[1]..parts_e[1]] } else { "default" };

    let stmt, err = kboot_orm::db_prepare(db, "SELECT cluster_slot FROM k3s_services WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, svc);
    defer kboot_orm::sqlite_finalize(stmt);
    return kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW &&
           config_ctx::cluster_address(kboot_orm::sqlite_col_int(stmt,0),ip_out);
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
        if l > 63 || pos + l > q.len { return false; }
        if qname.len > 0 { qname.push('.'); }
        for j in l {
            var c = q[pos + j];
            if c >= 'A' && c <= 'Z' { c += 32; }
            qname.push(c);
        }
        pos += l;
    }
    if pos > 267 || pos + 4 > q.len || q[pos+2] != 0 || q[pos+3] != 1 { return false; }
    let q_end = pos + 4;
    let qtype = ((q[pos] as i64) << 8) | q[pos + 1];

    var ip4: u8[4] = [0; 4];
    let exists = dns_lookup_service_ip(db, qname[..], ip4[..]);
    let found_a = exists && (qtype == 1);

    // Header (12 bytes): RFC 4074 — return NOERROR (empty answer) for non-A (e.g. AAAA) queries on existing names
    resp.push(q[0]); resp.push(q[1]); // ID
    resp.push(0x81);                  // QR=1, AA=0, RD=1
    resp.push(if exists { 0x80 } else { 0x83 }); // RA=1, NOERROR(0) or NXDOMAIN(3)
    resp.push(0); resp.push(1);       // QDCOUNT=1
    resp.push(0); resp.push(if found_a { 1 } else { 0 }); // ANCOUNT
    resp.push(0); resp.push(0);       // NSCOUNT=0
    resp.push(0); resp.push(0);       // ARCOUNT=0
    // Question echo
    resp.append(q[12..q_end]);
    if found_a {
        // Answer RR: pointer 0xC00C, Type A(1), Class IN(1), TTL 30s, RDLENGTH 4, IPv4
        let rr: u8[12] = [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4];
        resp.append(rr[..]);
        resp.append(ip4[..]);
    }
    return true;
}

// ExecSync can wait on a guest that is itself waiting for a DNS reply.
struct DnsReady { ok: bool }
struct DnsStop { stop: bool }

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

async fn handle_dns_tcp_client(fd: i64, db: kboot_orm::Db) {
    defer net::close(fd);
    var hdr: u8[>..] = [];
    while hdr.len < 2 {
        let n = await net::read_async(fd, hdr, 2 - hdr.len, 3000);
        if n <= 0 { return; }
    }
    let mlen = ((hdr[0] as i64) << 8) | hdr[1];
    if mlen < 12 || mlen > 4096 { return; }
    var q: u8[>..] = [];
    while q.len < mlen {
        let n = await net::read_async(fd, q, mlen - q.len, 3000);
        if n <= 0 { return; }
    }
    var ans: u8[>..] = [];
    if !build_dns_response(db, q[..], ans) { return; }
    var framed: u8[>..] = [];
    framed.push(((ans.len >> 8) & 0xff) as! u8);
    framed.push((ans.len & 0xff) as! u8);
    framed.append(ans[..]);
    let _ = await net::write_async(fd, framed[..], 3000);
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

fn connect_ingress(rt: const cri_runtime::RuntimeClient&, db: const kboot_orm::Db&, host: const u8[:], path: const u8[:],
                           ip_out: u8[>..]&, port_out: i32&) -> i64 {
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
    if !found { return -2; }

    port_out = matched_port as! i32;
    return connect_service(rt,db,matched_ns[..],matched_svc[..],kboot_ddd::now_ms(),ip_out,port_out);
}

fn dial_backend(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                ip: const u8[:], uid: const u8[:], port: i32) -> i64 {
    if uid.len == 0 || ip.len == 0 { return -1; }
    let stmt,err = kboot_orm::db_prepare(db,"SELECT runtime_container_id,node_name,node_uid FROM k3s_pods WHERE id=? AND pod_ip=? AND phase='Running' AND deletion_timestamp_ms=0 AND EXISTS (SELECT 1 FROM k3s_nodes n WHERE n.id=k3s_pods.node_uid AND n.name=k3s_pods.node_name AND n.ready=1 AND n.lease_expires_at_ms>=?)");
    if kboot_ddd::is_err(err) { return -1; }
    let _ = kboot_orm::sqlite_bind_text(stmt,1,uid);
    let _ = kboot_orm::sqlite_bind_text(stmt,2,ip);
    let _ = kboot_orm::sqlite_bind_int(stmt,3,kboot_ddd::now_ms());
    var cid: u8[>..] = []; var node: u8[>..] = []; var node_uid: u8[>..] = [];
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        let _ = kboot_orm::sqlite_col_text(stmt,0,cid);
        let _ = kboot_orm::sqlite_col_text(stmt,1,node);
        let _ = kboot_orm::sqlite_col_text(stmt,2,node_uid);
    }
    kboot_orm::sqlite_finalize(stmt);
    if cid.len == 0 || node_uid.len == 0 { return -1; }
    return cri_runtime::dial_pod_tcp(rt,cid[..],uid,node[..],ip,port,node_uid[..]);
}

async fn proxy_error(fd: i64, code: i32, msg: const u8[:]) {
    var resp = kboot_http::Response { .. };
    var wire: u8[>..] = [];
    kboot_http::resp_bytes(resp,code,"text/plain",msg);
    format_http_response(resp,false,wire);
    let _ = await net::write_async(fd,wire[..],3000);
}

async fn handle_ingress_client(fd: i64, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient) {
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
        await forward_ingress(fd,db,rt,req_raw[..hend],nl,body[..]);
        return;
    }
    await proxy_error(fd,400,"k3s ingress: invalid request\n");
}

async fn forward_ingress(fd: i64, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient,
                         headers: const u8[:], nl: i64, body: const u8[:]) {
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
    let ufd = connect_ingress(rt,db, host[..], path, pod_ip, pod_port);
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

fn connect_service(rt: const cri_runtime::RuntimeClient&, db: const kboot_orm::Db&, ns: const u8[:], svc_name: const u8[:],
                    rr_seq: i64, ip_out: u8[>..]&, port_out: i32&, service_uid: const u8[:] = "") -> i64 {
    ip_out.clear();
    // Accepted sockets stay bound to the Service lifetime observed on accept.
    // HTTP Ingress and API proxy requests resolve the current name instead.
    let sql = if service_uid.len > 0 {
        "SELECT e.addresses_json,e.port FROM k3s_services s JOIN k3s_endpoints e ON e.namespace=s.namespace AND e.name=s.name WHERE s.id=?"
    } else {
        "SELECT addresses_json,port FROM k3s_endpoints WHERE namespace=? AND name=?"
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
    var ep_port: i64 = 0;
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let _ = kboot_orm::sqlite_col_text(st, 0, addrs_j);
        ep_port = kboot_orm::sqlite_col_int(st, 1);
    }
    kboot_orm::sqlite_finalize(st);
    if addrs_j.len < 4 { return -2; }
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
    for _ in count {
        if !cur { cur .= root.first; }
        if !cur { return -2; }
        let pip,ok = json::as_string(json::member(cur,"ip"));
        let uid,owned = json::as_string(json::member(cur,"uid"));
        if ok && owned && pip.len > 0 && uid.len > 0 {
            let fd = dial_backend(db,rt,pip,uid,port_out);
            if fd > 0 { ip_out.append(pip); return fd; }
        }
        cur .= cur.next;
    }
    return -1;
}

async fn handle_service_proxy_conn(job: ServiceProxyConn, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient) {
    let fd = job.client_fd;
    defer net::close(fd);
    var pod_ip: u8[>..] = [];
    var pod_port: i32 = 0;
    let ufd = connect_service(rt,db,"","",job.rr_seq,pod_ip,pod_port,job.service_uid[..]);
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

async fn service_proxy_worker_task(ch: channel::Channel<ServiceProxyConn>, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient) {
    while true {
        let job, ok = await channel::recv_async<ServiceProxyConn>(ch);
        if !ok { break; }
        await handle_service_proxy_conn(job, db, rt);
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
