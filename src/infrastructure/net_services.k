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

    // Scan headers for Content-Length, Transfer-Encoding, Connection
    var clen: i64 = 0;
    var is_chunked = false;
    want_close = false;
    var hpos: i64 = if first_nl >= 0 { first_nl + 2 } else { hdr_end };
    while hpos < hdr_end {
        var lend = hpos;
        while lend < hdr_end && hdr_block[lend] != '\r' { lend += 1; }
        let line = hdr_block[hpos..lend];
        let col = find(line, ":");
        if col > 0 {
            let k = trim_ws(line[..col]);
            let v = trim_ws(line[col + 1..]);
            if ci_eq(k, "content-length") {
                let n, ok = parse_int(v);
                if ok && n >= 0 { clen = n; }
            } else if ci_eq(k, "transfer-encoding") && find(v, "chunked") >= 0 {
                is_chunked = true;
            } else if ci_eq(k, "connection") && ci_eq(v, "close") {
                want_close = true;
            }
        }
        hpos = lend + 2;
    }

    let body_start = hdr_end + 4;
    var consumed: i64 = 0;
    var body_bytes: u8[>..] = [];

    let MAX_HTTP_BODY: i64 = 16 * 1024 * 1024;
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
            if sz < 0 || sz > MAX_HTTP_BODY || body_bytes.len + sz > MAX_HTTP_BODY { return -1; }
            cp += nl + 2;
            if sz == 0 {
                if cp + 2 > buf.len { return 0; }
                consumed = cp + 2;
                done_chunks = true;
                break;
            }
            if buf.len - cp < sz + 2 { return 0; }
            body_bytes.append(buf[cp..cp + sz]);
            cp += sz + 2;
        }
        if !done_chunks { return 0; }
    } else {
        if clen < 0 || clen > MAX_HTTP_BODY { return -1; }
        if buf.len - body_start < clen { return 0; }
        body_bytes.append(buf[body_start..body_start + clen]);
        consumed = body_start + clen;
    }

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

    hpos = if first_nl >= 0 { first_nl + 2 } else { hdr_end };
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
        else if code == 409 { "Conflict" }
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

    let stmt, err = kboot_orm::db_prepare(db, "SELECT cluster_ip FROM k3s_services WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, svc);
    var ip_txt: u8[>..] = [];
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        let _ = kboot_orm::sqlite_col_text(stmt, 0, ip_txt);
    }
    kboot_orm::sqlite_finalize(stmt);
    if ip_txt.len == 0 { return false; }

    var oct: i64 = 0; var val: i64 = 0; var dig: i64 = 0;
    for i in ip_txt.len {
        let c = ip_txt[i];
        if c == '.' {
            if dig == 0 || val > 255 || oct >= 3 { return false; }
            ip_out[oct] = val as! u8; oct += 1; val = 0; dig = 0;
        } else if c >= '0' && c <= '9' {
            val = val * 10 + (c - '0'); dig += 1;
        } else { return false; }
    }
    if dig == 0 || val > 255 || oct != 3 { return false; }
    ip_out[3] = val as! u8;
    return true;
}

fn build_dns_response(db: const kboot_orm::Db&, q: const u8[:], resp: u8[>..]&) -> bool {
    resp.clear();
    if q.len < 17 { return false; }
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
    if pos + 4 > q.len { return false; }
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

fn ws_append_channel_frame(channel_id: u8, payload: const u8[:], out: u8[>..]&) {
    let total = payload.len + 1;
    out.push(0x82); // FIN=1, opcode=2 (binary)
    if total < 126 {
        out.push(total as! u8);
    } else if total <= 65535 {
        out.push(126);
        out.push(((total >> 8) & 0xff) as! u8);
        out.push((total & 0xff) as! u8);
    } else {
        out.push(127);
        for bi in 8 {
            let shift = (56 - bi * 8) as! u32;
            out.push((((total as! u64) >> shift) & 0xff) as! u8);
        }
    }
    out.push(channel_id);
    if payload.len > 0 { out.append(payload); }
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
                if raw[i] == '%' && i + 2 < raw.len {
                    let hi = hex_nib(raw[i + 1]);
                    let lo = hex_nib(raw[i + 2]);
                    if hi >= 0 && lo >= 0 {
                        dec.push(((hi << 4) | lo) as! u8);
                        i += 3;
                        continue;
                    }
                }
                if raw[i] == '+' { dec.push(' '); }
                else { dec.push(raw[i]); }
                i += 1;
            }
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

fn resolve_ingress_backend(db: const kboot_orm::Db&, host: const u8[:], path: const u8[:],
                           ip_out: u8[>..]&, port_out: i32&) -> bool {
    ip_out.clear();
    port_out = 80;
    let stmt, err = kboot_orm::db_prepare(db, "SELECT namespace, host, path_prefix, service_name, service_port FROM k3s_ingresses ORDER BY LENGTH(path_prefix) DESC");
    if kboot_ddd::is_err(err) { return false; }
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
    if !found { return false; }

    let st2, e2 = kboot_orm::db_prepare(db, "SELECT addresses_json, port FROM k3s_endpoints WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(e2) { return false; }
    let _ = kboot_orm::sqlite_bind_text(st2, 1, matched_ns[..]);
    let _ = kboot_orm::sqlite_bind_text(st2, 2, matched_svc[..]);
    var addrs_j: u8[>..] = [];
    var ep_port: i64 = matched_port;
    if kboot_orm::sqlite_step(st2) == kboot_orm::SQLITE_ROW {
        let _ = kboot_orm::sqlite_col_text(st2, 0, addrs_j);
        let ep_p = kboot_orm::sqlite_col_int(st2, 1);
        if ep_p > 0 { ep_port = ep_p; }
    }
    kboot_orm::sqlite_finalize(st2);
    if addrs_j.len < 4 { return false; }

    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let root, perr = json::parse(addrs_j[..], nodes, jbuf);
    if perr.len > 0 || !root { return false; }
    var first .= root.first;
    if !first { return false; }
    let pip, ok = json::as_string(json::member(first, "ip"));
    if !ok || pip.len == 0 { return false; }
    ip_out.append(pip);
    port_out = ep_port as! i32;
    return true;
}

async fn handle_ingress_client(fd: i64, db: kboot_orm::Db) {
    defer net::close(fd);
    var req_raw: u8[>..] = [];
    for _ in 16 {
        let n = await net::read_async(fd, req_raw, 8192, 3000);
        if n <= 0 { break; }
        if find_crlfcrlf(req_raw[..]) >= 0 { break; }
    }
    let hend = find_crlfcrlf(req_raw[..]);
    if hend < 0 { return; }

    let nl = find(req_raw[..hend], "\r\n");
    let rline = if nl >= 0 { req_raw[..nl] } else { req_raw[..hend] };
    let sp1 = find(rline, " ");
    if sp1 <= 0 { return; }
    let r2 = rline[sp1 + 1..];
    let sp2 = find(r2, " ");
    var req_path_buf: u8[>..] = [];
    req_path_buf.append(if sp2 > 0 { r2[..sp2] } else { "/" });

    var host: u8[>..] = [];
    var clen: i64 = 0;
    var fwd_hdrs: u8[>..] = [];
    fwd_hdrs.append(rline);
    fwd_hdrs.append("\r\n");
    var hp: i64 = if nl >= 0 { nl + 2 } else { hend };
    while hp < hend {
        var le = hp;
        while le < hend && req_raw[le] != '\r' { le += 1; }
        let ln = req_raw[hp..le];
        let col = find(ln, ":");
        if col > 0 {
            let hk = trim_ws(ln[..col]);
            let hv = trim_ws(ln[col + 1..]);
            if ci_eq(hk, "host") && host.len == 0 {
                let pcol = find(hv, ":");
                host.append(if pcol > 0 { hv[..pcol] } else { hv });
            } else if ci_eq(hk, "content-length") {
                let pv, ok = parse_int(hv);
                if ok && pv > 0 && pv <= 16 * 1024 * 1024 { clen = pv; }
            }
            if !ci_eq(hk, "connection") {
                fwd_hdrs.append(ln);
                fwd_hdrs.append("\r\n");
            }
        }
        hp = le + 2;
    }
    fwd_hdrs.append("Connection: close\r\n\r\n");

    let body_start = hend + 4;
    while clen > 0 && req_raw.len - body_start < clen {
        let rem = clen - (req_raw.len - body_start);
        let take = if rem > 16384 { 16384 } else { rem };
        let n = await net::read_async(fd, req_raw, take, 3000);
        if n <= 0 { break; }
    }

    var pod_ip: u8[>..] = [];
    var pod_port: i32 = 80;
    if !resolve_ingress_backend(db, host[..], req_path_buf[..], pod_ip, pod_port) {
        let _ = await net::write_async(fd, "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 27\r\nConnection: close\r\n\r\nk3s ingress: no route/pod\n", 3000);
        return;
    }

    let ufd = await net::connect_tcp_async(pod_ip[..], pod_port, 5000);
    if ufd <= 0 {
        let _ = await net::write_async(fd, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 28\r\nConnection: close\r\n\r\nk3s ingress: upstream error\n", 3000);
        return;
    }
    defer net::close(ufd);

    let _ = await net::write_async(ufd, fwd_hdrs[..], 5000);
    if req_raw.len > body_start {
        let _ = await net::write_async(ufd, req_raw[body_start..], 5000);
    }
    var chunk: u8[>..] = [];
    for _ in 256 {
        chunk.clear();
        let n = await net::read_async(ufd, chunk, 16384, 5000);
        if n <= 0 { break; }
        if await net::write_async(fd, chunk[..], 5000) <= 0 { break; }
    }
}

// ---------------------------------------------------------------------------
// 4. Pure-K L4 Service TCP Proxy (`NodePort` & `LoadBalancer` -> Ready Pods)
// ---------------------------------------------------------------------------

struct ServiceProxyConn {
    client_fd: i64 = 0,
    ns: u8[..63] = "",
    svc_name: u8[..63] = "",
    target_port: i32 = 80,
    rr_seq: i64 = 0,
}

fn resolve_service_endpoint_rr(db: const kboot_orm::Db&, ns: const u8[:], svc_name: const u8[:],
                               rr_seq: i64, ip_out: u8[>..]&, port_out: i32&) -> bool {
    ip_out.clear();
    let st, err = kboot_orm::db_prepare(db, "SELECT addresses_json, port FROM k3s_endpoints WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, svc_name);
    var addrs_j: u8[>..] = [];
    var ep_port: i64 = 0;
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let _ = kboot_orm::sqlite_col_text(st, 0, addrs_j);
        ep_port = kboot_orm::sqlite_col_int(st, 1);
    }
    kboot_orm::sqlite_finalize(st);
    if addrs_j.len < 4 { return false; }
    if ep_port > 0 { port_out = ep_port as! i32; }

    var nodes: json::Node[>..] = []; var jbuf: u8[>..] = [];
    let root, perr = json::parse(addrs_j[..], nodes, jbuf);
    if perr.len > 0 || !root { return false; }
    var ips: u8[..63][>..] = [];
    var cur .= root.first;
    while cur {
        let pip, ok = json::as_string(json::member(cur, "ip"));
        if ok && pip.len > 0 { ips.push(kboot_ddd::clip(pip, 63)); }
        cur .= cur.next;
    }
    if ips.len == 0 { return false; }
    let pick = (rr_seq % ips.len + ips.len) % ips.len;
    ip_out.append(ips[pick][..]);
    return true;
}

async fn handle_service_proxy_conn(job: ServiceProxyConn, db: kboot_orm::Db) {
    let fd = job.client_fd;
    defer net::close(fd);
    var pod_ip: u8[>..] = [];
    var pod_port: i32 = job.target_port;
    if !resolve_service_endpoint_rr(db, job.ns[..], job.svc_name[..], job.rr_seq, pod_ip, pod_port) {
        let _ = await net::write_async(fd, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 23\r\nConnection: close\r\n\r\nk3s proxy: no endpoints\n", 2000);
        return;
    }
    let ufd = await net::connect_tcp_async(pod_ip[..], pod_port, 3000);
    if ufd <= 0 {
        let _ = await net::write_async(fd, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 24\r\nConnection: close\r\n\r\nk3s proxy: backend error\n", 2000);
        return;
    }
    defer net::close(ufd);

    var req_buf: u8[>..] = [];
    let n0 = await net::read_async(fd, req_buf, 16384, 3000);
    if n0 <= 0 { return; }
    if await net::write_async(ufd, req_buf[..], 3000) <= 0 { return; }
    var resp_buf: u8[>..] = [];
    for _ in 128 {
        resp_buf.clear();
        let nr = await net::read_async(ufd, resp_buf, 16384, 3000);
        if nr <= 0 { break; }
        if await net::write_async(fd, resp_buf[..], 3000) <= 0 { break; }
    }
}

async fn service_proxy_worker_task(ch: channel::Channel<ServiceProxyConn>, db: kboot_orm::Db) {
    while true {
        let job, ok = await channel::recv_async<ServiceProxyConn>(ch);
        if !ok { break; }
        await handle_service_proxy_conn(job, db);
    }
}

async fn service_proxy_sync_task(db: kboot_orm::Db, bind_addr: const u8[:], ch: channel::Channel<ServiceProxyConn>) {
    var lfds: i64[16] = [0; 16];
    var lports: i32[16] = [0; 16];
    var lns: u8[..63][16] = [""; 16];
    var lsvc: u8[..63][16] = [""; 16];
    var ltport: i32[16] = [80; 16];
    var rr_seq: i64 = 0;
    var sync_tick: i64 = 0;

    while !is_cancelled() {
        // Reconcile active NodePort / LoadBalancer listeners every ~500ms
        if (sync_tick % 10) == 0 {
            var want_ports: i32[16] = [0; 16];
            var want_ns: u8[..63][16] = [""; 16];
            var want_svc: u8[..63][16] = [""; 16];
            var want_tp: i32[16] = [80; 16];
            var wcnt: i64 = 0;

            let st, err = kboot_orm::db_prepare(db, "SELECT namespace, name, service_type, port, target_port, node_port FROM k3s_services WHERE node_port > 0 OR service_type = 'LoadBalancer'");
            if !kboot_ddd::is_err(err) {
                var r_ns: u8[>..] = []; var r_nm: u8[>..] = []; var r_st: u8[>..] = [];
                while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW && wcnt < 16 {
                    r_ns.clear(); r_nm.clear(); r_st.clear();
                    let _ = kboot_orm::sqlite_col_text(st, 0, r_ns);
                    let _ = kboot_orm::sqlite_col_text(st, 1, r_nm);
                    let _ = kboot_orm::sqlite_col_text(st, 2, r_st);
                    let sp = kboot_orm::sqlite_col_int(st, 3) as! i32;
                    let tp = kboot_orm::sqlite_col_int(st, 4) as! i32;
                    let np = kboot_orm::sqlite_col_int(st, 5) as! i32;
                    if np >= 30000 && np <= 32767 && wcnt < 16 {
                        want_ports[wcnt] = np;
                        want_ns[wcnt] = kboot_ddd::clip(r_ns[..], 63);
                        want_svc[wcnt] = kboot_ddd::clip(r_nm[..], 63);
                        want_tp[wcnt] = if tp > 0 { tp } else { sp };
                        wcnt += 1;
                    }
                    if r_st[..] == "LoadBalancer" && sp > 0 && sp != np && wcnt < 16 {
                        want_ports[wcnt] = sp;
                        want_ns[wcnt] = kboot_ddd::clip(r_ns[..], 63);
                        want_svc[wcnt] = kboot_ddd::clip(r_nm[..], 63);
                        want_tp[wcnt] = if tp > 0 { tp } else { sp };
                        wcnt += 1;
                    }
                }
                kboot_orm::sqlite_finalize(st);
            }

            // Close listeners for removed services
            for i in 16 {
                if lfds[i] <= 0 { continue; }
                var still = false;
                for w in wcnt {
                    if want_ports[w] == lports[i] { still = true; break; }
                }
                if !still {
                    net::close(lfds[i]);
                    lfds[i] = 0; lports[i] = 0;
                }
            }
            // Open new listeners
            for w in wcnt {
                var have = false;
                for i in 16 {
                    if lfds[i] > 0 && lports[i] == want_ports[w] {
                        lns[i] = want_ns[w]; lsvc[i] = want_svc[w]; ltport[i] = want_tp[w];
                        have = true; break;
                    }
                }
                if !have {
                    for i in 16 {
                        if lfds[i] <= 0 {
                            let lfd = net::listen_tcp(bind_addr, want_ports[w]);
                            if lfd > 0 {
                                lfds[i] = lfd; lports[i] = want_ports[w];
                                lns[i] = want_ns[w]; lsvc[i] = want_svc[w]; ltport[i] = want_tp[w];
                            }
                            break;
                        }
                    }
                }
            }
        }
        sync_tick += 1;

        var any_active = false;
        for i in 16 {
            if lfds[i] <= 0 { continue; }
            any_active = true;
            let cfd = net::accept(lfds[i], 0);
            if cfd > 0 {
                rr_seq += 1;
                let job = ServiceProxyConn {
                    client_fd: cfd, ns: lns[i], svc_name: lsvc[i],
                    target_port: ltport[i], rr_seq: rr_seq,
                };
                if !(await channel::send_async(ch, job)) { net::close(cfd); }
            }
        }
        let _ = await delay_ms(if any_active { 15 } else { 50 });
    }
    for i in 16 {
        if lfds[i] > 0 { net::close(lfds[i]); }
    }
    channel::close(ch);
}
