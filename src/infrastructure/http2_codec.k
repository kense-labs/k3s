// Infrastructure: Pure-K RFC 9113 HTTP/2 Framing & RFC 7541 HPACK Codec

namespace http2_codec;

import std;
import kboot_ddd;
import kboot_http;

let H2_PREFACE: const u8[:] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

let H2_FRAME_DATA: u8 = 0x0;
let H2_FRAME_HEADERS: u8 = 0x1;
let H2_FRAME_PRIORITY: u8 = 0x2;
let H2_FRAME_RST_STREAM: u8 = 0x3;
let H2_FRAME_SETTINGS: u8 = 0x4;
let H2_FRAME_PUSH_PROMISE: u8 = 0x5;
let H2_FRAME_PING: u8 = 0x6;
let H2_FRAME_GOAWAY: u8 = 0x7;
let H2_FRAME_WINDOW_UPDATE: u8 = 0x8;
let H2_FRAME_CONTINUATION: u8 = 0x9;

let H2_FLAG_END_STREAM: u8 = 0x1;
let H2_FLAG_ACK: u8 = 0x1;
let H2_FLAG_END_HEADERS: u8 = 0x4;
let H2_FLAG_PADDED: u8 = 0x8;
let H2_FLAG_PRIORITY: u8 = 0x20;

let H2_DEFAULT_MAX_FRAME_SIZE: i64 = 16384;
let H2_ERR_NO_ERROR: u32 = 0x0;
let H2_ERR_PROTOCOL_ERROR: u32 = 0x1;
let H2_ERR_INTERNAL_ERROR: u32 = 0x2;
let H2_ERR_FLOW_CONTROL_ERROR: u32 = 0x3;
let H2_ERR_FRAME_SIZE_ERROR: u32 = 0x6;
let H2_ERR_REFUSED_STREAM: u32 = 0x7;
let H2_ERR_COMPRESSION_ERROR: u32 = 0x9;
let H2_ERR_ENHANCE_YOUR_CALM: u32 = 0xb;

struct Span {
    off: i64 = 0,
    len: i64 = 0,
}

struct HuffNode {
    left: i32 = -1,
    right: i32 = -1,
    sym: i32 = -1,
}

root struct HpackTable {
    arena: u8[>..<] = [],
    n_spans: Span[>..] = [],
    v_spans: Span[>..] = [],
    head: i64 = 0,
    byte_size: i64 = 0,
    max_size: i64 = 4096,
    max_allowed_size: i64 = 4096,
    huff_tree: HuffNode[>..] = [],
}

fn ci_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        var ca = a[i]; var cb = b[i];
        if ca >= 'A' && ca <= 'Z' { ca += 32; }
        if cb >= 'A' && cb <= 'Z' { cb += 32; }
        if ca != cb { return false; }
    }
    return true;
}

fn ci_starts_with(s: const u8[:], pfx: const u8[:]) -> bool {
    if s.len < pfx.len { return false; }
    return ci_eq(s[..pfx.len], pfx);
}

fn append_lower(dst: u8[>..]&, s: const u8[:]) {
    for c in s {
        if c >= 'A' && c <= 'Z' { dst.push(c + 32); }
        else { dst.push(c); }
    }
}

fn huff_tree_init(tree: HuffNode[>..]&) {
    tree.clear();
    tree.push(HuffNode { .. });
    let codes: u32[256] = [
        0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
        0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
        0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
        0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
        0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa,
        0x16, 0x17, 0x18, 0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb,
        0x7ffc, 0x20, 0xffb, 0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64,
        0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc,
        0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5,
        0x25, 0x26, 0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9,
        0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6,
        0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda,
        0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7,
        0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3, 0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5,
        0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc,
        0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf,
        0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee,
        0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
        0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
        0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
        0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
        0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
        0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3, 0x3fffea,
        0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
        0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
        0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
    ];
    let lens: u8[256] = [
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
        28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
        6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
        5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
        13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
        15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
        6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
        20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
        24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
        22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
        21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
        26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
        19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
        20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
        26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    ];
    for sym in 256 {
        let code = codes[sym];
        let clen = lens[sym] as i32;
        var cur: i32 = 0;
        var b = clen - 1;
        while b >= 0 {
            let bit = ((code >> b) & 1) as i32;
            if bit == 0 {
                if tree[cur].left < 0 {
                    let ni = tree.len as! i32;
                    tree[cur].left = ni;
                    tree.push(HuffNode { .. });
                }
                cur = tree[cur].left;
            } else {
                if tree[cur].right < 0 {
                    let ni = tree.len as! i32;
                    tree[cur].right = ni;
                    tree.push(HuffNode { .. });
                }
                cur = tree[cur].right;
            }
            b -= 1;
        }
        tree[cur].sym = sym as! i32;
    }
}

fn huffman_decode(tree: const HuffNode[:], src: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if tree.len == 0 { return false; }
    var cur: i32 = 0;
    var depth: i32 = 0;
    var all_ones = true;
    for i in src.len {
        let byte = src[i];
        var b: i32 = 7;
        while b >= 0 {
            let bit = ((byte >> b) & 1) as i32;
            if bit == 0 {
                all_ones = false;
                cur = tree[cur].left;
            } else {
                cur = tree[cur].right;
            }
            if cur < 0 { return false; }
            depth += 1;
            let sym = tree[cur].sym;
            if sym >= 0 {
                out.push(sym as! u8);
                cur = 0;
                depth = 0;
                all_ones = true;
            }
            b -= 1;
        }
    }
    if cur != 0 {
        if !all_ones || depth > 7 { return false; }
    }
    return true;
}

fn hpack_static_entry(idx: i64, out_name: u8[>..]&, out_val: u8[>..]&) -> bool {
    out_name.clear();
    out_val.clear();
    if idx < 1 || idx > 61 { return false; }
    let names: (const u8[:])[61] = [
        ":authority", ":method", ":method", ":path", ":path",
        ":scheme", ":scheme", ":status", ":status", ":status",
        ":status", ":status", ":status", ":status", "accept-charset",
        "accept-encoding", "accept-language", "accept-ranges", "accept", "access-control-allow-origin",
        "age", "allow", "authorization", "cache-control", "content-disposition",
        "content-encoding", "content-language", "content-length", "content-location", "content-range",
        "content-type", "cookie", "date", "etag", "expect",
        "expires", "from", "host", "if-match", "if-modified-since",
        "if-none-match", "if-range", "if-unmodified-since", "last-modified", "link",
        "location", "max-forwards", "proxy-authenticate", "proxy-authorization", "range",
        "referer", "refresh", "retry-after", "server", "set-cookie",
        "strict-transport-security", "transfer-encoding", "user-agent", "vary", "via",
        "www-authenticate",
    ];
    let vals: (const u8[:])[16] = [
        "", "GET", "POST", "/", "/index.html",
        "http", "https", "200", "204", "206",
        "304", "400", "404", "500", "", "gzip, deflate",
    ];
    out_name.append(names[idx - 1]);
    if idx <= 16 { out_val.append(vals[idx - 1]); }
    return true;
}

fn hpack_init(dt: HpackTable&) {
    dt.arena.clear();
    dt.n_spans.clear();
    dt.v_spans.clear();
    dt.head = 0;
    dt.byte_size = 0;
    dt.max_size = 4096;
    dt.max_allowed_size = 4096;
}

fn hpack_evict(dt: HpackTable&, incoming: i64) {
    while dt.head < dt.n_spans.len && dt.byte_size + incoming > dt.max_size {
        let ns = dt.n_spans[dt.head];
        let vs = dt.v_spans[dt.head];
        dt.byte_size -= (ns.len + vs.len + 32);
        dt.head += 1;
    }
    if dt.head == dt.n_spans.len {
        dt.arena.clear();
        dt.n_spans.clear();
        dt.v_spans.clear();
        dt.head = 0;
        dt.byte_size = 0;
    }
}

fn hpack_dyn_add(dt: HpackTable&, name: const u8[:], val: const u8[:]) {
    let entry_sz = name.len + val.len + 32;
    if entry_sz > dt.max_size {
        dt.arena.clear();
        dt.n_spans.clear();
        dt.v_spans.clear();
        dt.head = 0;
        dt.byte_size = 0;
        return;
    }
    hpack_evict(dt, entry_sz);
    let noff = dt.arena.len;
    dt.arena.append(name);
    let voff = dt.arena.len;
    dt.arena.append(val);
    dt.n_spans.push(Span { off: noff, len: name.len });
    dt.v_spans.push(Span { off: voff, len: val.len });
    dt.byte_size += entry_sz;
    if dt.head > 64 {
        var na: u8[>..] = [];
        var nn: Span[>..] = [];
        var nv: Span[>..] = [];
        var i = dt.head;
        while i < dt.n_spans.len {
            let ns = dt.n_spans[i];
            let vs = dt.v_spans[i];
            let o1 = na.len; na.append(dt.arena[ns.off..ns.off + ns.len]);
            let o2 = na.len; na.append(dt.arena[vs.off..vs.off + vs.len]);
            nn.push(Span { off: o1, len: ns.len });
            nv.push(Span { off: o2, len: vs.len });
            i += 1;
        }
        dt.arena.clear(); dt.arena.append(na[..]);
        dt.n_spans.clear(); for sp in nn { dt.n_spans.push(sp); }
        dt.v_spans.clear(); for sp in nv { dt.v_spans.push(sp); }
        dt.head = 0;
    }
}

fn hpack_lookup(dt: HpackTable&, idx: i64, out_name: u8[>..]&, out_val: u8[>..]&) -> bool {
    if idx <= 0 { return false; }
    if idx <= 61 { return hpack_static_entry(idx, out_name, out_val); }
    let rev_i = idx - 62;
    let live = dt.n_spans.len - dt.head;
    if rev_i < 0 || rev_i >= live { return false; }
    let slot_i = dt.n_spans.len - 1 - rev_i;
    let ns = dt.n_spans[slot_i];
    let vs = dt.v_spans[slot_i];
    out_name.clear(); out_name.append(dt.arena[ns.off..ns.off + ns.len]);
    out_val.clear(); out_val.append(dt.arena[vs.off..vs.off + vs.len]);
    return true;
}

fn hpack_decode_int(src: const u8[:], pos: i64&, prefix_bits: u8) -> i64, bool {
    if pos >= src.len || prefix_bits == 0 || prefix_bits > 8 { return 0, false; }
    let mask = ((1 as i64) << prefix_bits) - 1;
    var val: i64 = (src[pos] as i64) & mask;
    pos += 1;
    if val < mask { return val, true; }
    var shift: i64 = 0;
    loop {
        if pos >= src.len || shift > 56 { return 0, false; }
        let b = src[pos] as i64;
        pos += 1;
        val += (b & 0x7f) << shift;
        if (b & 0x80) == 0 { break; }
        shift += 7;
    }
    return val, true;
}

fn hpack_decode_str(dt: HpackTable&, src: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    if pos >= src.len { return false; }
    let huff = (src[pos] & 0x80) != 0;
    let slen, ok = hpack_decode_int(src, pos, 7);
    if !ok || slen < 0 || pos + slen > src.len { return false; }
    let raw = src[pos..pos + slen];
    pos += slen;
    if huff {
        if dt.huff_tree.len == 0 { huff_tree_init(dt.huff_tree); }
        return huffman_decode(dt.huff_tree[..], raw, out);
    }
    out.append(raw);
    return true;
}

fn hpack_encode_int(dst: u8[>..]&, prefix_bits: u8, first_mask: u8, value: i64) {
    let max_prefix = ((1 as i64) << prefix_bits) - 1;
    if value < max_prefix {
        dst.push(first_mask | (value as! u8));
        return;
    }
    dst.push(first_mask | (max_prefix as! u8));
    var rem = value - max_prefix;
    while rem >= 128 {
        dst.push(((rem & 0x7f) | 0x80) as! u8);
        rem = rem >> 7;
    }
    dst.push(rem as! u8);
}

fn hpack_encode_raw_str(dst: u8[>..]&, s: const u8[:]) {
    hpack_encode_int(dst, 7, 0x00, s.len);
    dst.append(s);
}

fn is_hop_by_hop(name: const u8[:]) -> bool {
    return ci_eq(name, "connection") || ci_eq(name, "keep-alive") ||
           ci_eq(name, "transfer-encoding") || ci_eq(name, "upgrade") ||
           ci_eq(name, "proxy-connection") || ci_eq(name, "te");
}

// Decode an HPACK header block into pseudo-headers and HTTP/1.1-style raw_hdrs lines.
// Strips any client-supplied X-K3s-* headers at the protocol boundary.
fn decode_request_headers(dt: HpackTable&, hblock: const u8[:], max_header_list_size: i64,
                          method_out: u8[>..]&, target_out: u8[>..]&,
                          authority_out: u8[>..]&, hdrs_out: u8[>..]&,
                          has_auth_out: bool&) -> bool {
    if max_header_list_size < 0 { return false; }
    method_out.clear(); target_out.clear(); authority_out.clear(); hdrs_out.clear();
    has_auth_out = false;
    var pos: i64 = 0;
    var header_list_size: i64 = 0;
    var name_buf: u8[>..] = [];
    var val_buf: u8[>..] = [];
    var unused: u8[>..] = [];
    var seen_regular = false;
    while pos < hblock.len {
        let b = hblock[pos];
        var emit = true;
        if (b & 0x80) != 0 {
            let idx, ok = hpack_decode_int(hblock, pos, 7);
            if !ok || !hpack_lookup(dt, idx, name_buf, val_buf) { return false; }
        } else if (b & 0xc0) == 0x40 {
            let idx, ok = hpack_decode_int(hblock, pos, 6);
            if !ok { return false; }
            if idx == 0 {
                if !hpack_decode_str(dt, hblock, pos, name_buf) { return false; }
            } else {
                if !hpack_lookup(dt, idx, name_buf, unused) { return false; }
            }
            if !hpack_decode_str(dt, hblock, pos, val_buf) { return false; }
            hpack_dyn_add(dt, name_buf[..], val_buf[..]);
        } else if (b & 0xe0) == 0x20 {
            let new_sz, ok = hpack_decode_int(hblock, pos, 5);
            if !ok || new_sz < 0 || new_sz > dt.max_allowed_size { return false; }
            dt.max_size = new_sz;
            hpack_evict(dt, 0);
            emit = false;
        } else {
            let idx, ok = hpack_decode_int(hblock, pos, 4);
            if !ok { return false; }
            if idx == 0 {
                if !hpack_decode_str(dt, hblock, pos, name_buf) { return false; }
            } else {
                if !hpack_lookup(dt, idx, name_buf, unused) { return false; }
            }
            if !hpack_decode_str(dt, hblock, pos, val_buf) { return false; }
        }
        if !emit { continue; }
        if name_buf.len == 0 { return false; }
        let header_cost = name_buf.len + val_buf.len + 32;
        if header_cost < 0 || header_list_size > max_header_list_size - header_cost { return false; }
        header_list_size += header_cost;
        if name_buf[0] == ':' {
            if seen_regular { return false; }
            if name_buf[..] == ":method" {
                if method_out.len > 0 { return false; }
                method_out.append(val_buf[..]);
            } else if name_buf[..] == ":path" {
                if target_out.len > 0 { return false; }
                target_out.append(val_buf[..]);
            } else if name_buf[..] == ":authority" {
                authority_out.clear();
                authority_out.append(val_buf[..]);
            } else if name_buf[..] != ":scheme" {
                return false;
            }
        } else {
            seen_regular = true;
            if ci_eq(name_buf[..], "authorization") && val_buf.len > 0 { has_auth_out = true; }
            if !ci_starts_with(name_buf[..], "x-k3s-") {
                hdrs_out.append(name_buf[..]);
                hdrs_out.append(": ");
                hdrs_out.append(val_buf[..]);
                hdrs_out.append("\r\n");
            }
        }
    }
    if method_out.len == 0 || target_out.len == 0 { return false; }
    if authority_out.len > 0 {
        hdrs_out.append("host: ");
        hdrs_out.append(authority_out[..]);
        hdrs_out.append("\r\n");
    }
    return true;
}

fn build_request_sync(method: const u8[:], raw_target: const u8[:], raw_hdrs: const u8[:],
                      body: const u8[:], cli_cn: const u8[:], cli_org: const u8[:],
                      tls_secret: const u8[:], req: kboot_http::RequestSync&) {
    kboot_http::req_reset(req);
    req.method = kboot_ddd::clip(method, 15);
    req.raw_target = kboot_ddd::clip(raw_target, 1023);
    let qm = find(raw_target, "?");
    if qm >= 0 {
        req.path = kboot_ddd::clip(raw_target[..qm], 511);
        let qraw = raw_target[qm + 1..];
        req.query = kboot_ddd::clip(qraw, 511);
        if qraw.len > 511 { req.long_query.append(qraw); }
    } else {
        req.path = kboot_ddd::clip(raw_target, 511);
    }
    req.raw_hdrs.append(raw_hdrs);
    if tls_secret.len > 0 && cli_cn.len > 0 {
        req.headers.push(kboot_http::HeaderKV { name: "X-K3s-TLS-Secret", value: kboot_ddd::clip(tls_secret, 511) });
        req.headers.push(kboot_http::HeaderKV { name: "X-K3s-Client-CN", value: kboot_ddd::clip(cli_cn, 511) });
        req.headers.push(kboot_http::HeaderKV { name: "X-K3s-Client-Org", value: kboot_ddd::clip(cli_org, 511) });
    }
    if body.len > 0 { req.body.append(body); }
}

fn encode_response_headers(resp: const kboot_http::ResponseSync&, out_block: u8[>..]&) {
    out_block.clear();
    let code = if resp.status > 0 { resp.status } else { 200 };
    if code == 200 { out_block.push(0x88); }
    else if code == 204 { out_block.push(0x89); }
    else if code == 206 { out_block.push(0x8a); }
    else if code == 304 { out_block.push(0x8b); }
    else if code == 400 { out_block.push(0x8c); }
    else if code == 404 { out_block.push(0x8d); }
    else if code == 500 { out_block.push(0x8e); }
    else {
        out_block.push(0x08); // literal without indexing, static name index 8 (:status)
        let sb = str(code);
        hpack_encode_raw_str(out_block, sb[..]);
    }
    var has_ct = false;
    var lk: u8[>..] = [];
    for i in resp.headers.len {
        let k = resp.headers[i].name[..];
        let v = resp.headers[i].value[..];
        if is_hop_by_hop(k) || ci_eq(k, "content-length") { continue; }
        if ci_eq(k, "content-type") { has_ct = true; }
        lk.clear();
        append_lower(lk, k);
        out_block.push(0x00);
        hpack_encode_raw_str(out_block, lk[..]);
        hpack_encode_raw_str(out_block, v);
    }
    if !has_ct {
        let ct: const u8[:] = if resp.content_type.len > 0 { resp.content_type[..] } else { "application/json; charset=utf-8" };
        out_block.push(0x0f); out_block.push(0x10); // static index 31 (content-type)
        hpack_encode_raw_str(out_block, ct);
    }
    if code != 204 && code != 304 {
        out_block.push(0x0f); out_block.push(0x0d); // static index 28 (content-length)
        let cl = str(resp.body.len);
        hpack_encode_raw_str(out_block, cl[..]);
    }
}

fn append_frame(out: u8[>..]&, ftype: u8, flags: u8, stream_id: u32, payload: const u8[:]) {
    let plen = payload.len;
    out.push(((plen >> 16) & 0xff) as! u8);
    out.push(((plen >> 8) & 0xff) as! u8);
    out.push((plen & 0xff) as! u8);
    out.push(ftype);
    out.push(flags);
    let sid = stream_id & 0x7fffffff;
    out.push(((sid >> 24) & 0xff) as! u8);
    out.push(((sid >> 16) & 0xff) as! u8);
    out.push(((sid >> 8) & 0xff) as! u8);
    out.push((sid & 0xff) as! u8);
    if plen > 0 { out.append(payload); }
}

fn append_server_settings(out: u8[>..]&) {
    // MAX_CONCURRENT_STREAMS(3)=64, INITIAL_WINDOW_SIZE(4)=65535, MAX_FRAME_SIZE(5)=16384
    let pl: u8[18] = [
        0x00, 0x03, 0x00, 0x00, 0x00, 0x40,
        0x00, 0x04, 0x00, 0x00, 0xff, 0xff,
        0x00, 0x05, 0x00, 0x00, 0x40, 0x00,
    ];
    append_frame(out, H2_FRAME_SETTINGS, 0, 0, pl[..]);
}

fn append_settings_ack(out: u8[>..]&) {
    append_frame(out, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, "");
}

fn append_ping_ack(out: u8[>..]&, opaque8: const u8[:]) {
    if opaque8.len == 8 {
        append_frame(out, H2_FRAME_PING, H2_FLAG_ACK, 0, opaque8);
    }
}

fn append_window_update(out: u8[>..]&, stream_id: u32, inc: u32) {
    let v = inc & 0x7fffffff;
    if v == 0 { return; }
    let pl: u8[4] = [((v >> 24) & 0xff) as! u8, ((v >> 16) & 0xff) as! u8, ((v >> 8) & 0xff) as! u8, (v & 0xff) as! u8];
    append_frame(out, H2_FRAME_WINDOW_UPDATE, 0, stream_id, pl[..]);
}

fn append_rst_stream(out: u8[>..]&, stream_id: u32, err_code: u32) {
    let pl: u8[4] = [((err_code >> 24) & 0xff) as! u8, ((err_code >> 16) & 0xff) as! u8, ((err_code >> 8) & 0xff) as! u8, (err_code & 0xff) as! u8];
    append_frame(out, H2_FRAME_RST_STREAM, 0, stream_id, pl[..]);
}

fn append_goaway(out: u8[>..]&, last_stream_id: u32, err_code: u32) {
    let ls = last_stream_id & 0x7fffffff;
    let pl: u8[8] = [
        ((ls >> 24) & 0xff) as! u8, ((ls >> 16) & 0xff) as! u8, ((ls >> 8) & 0xff) as! u8, (ls & 0xff) as! u8,
        ((err_code >> 24) & 0xff) as! u8, ((err_code >> 16) & 0xff) as! u8, ((err_code >> 8) & 0xff) as! u8, (err_code & 0xff) as! u8,
    ];
    append_frame(out, H2_FRAME_GOAWAY, 0, 0, pl[..]);
}

fn h2_frame_cap(max_frame_size: i64) -> i64 {
    if max_frame_size >= H2_DEFAULT_MAX_FRAME_SIZE && max_frame_size <= 16777215 {
        return max_frame_size;
    }
    return H2_DEFAULT_MAX_FRAME_SIZE;
}

fn append_headers_block(out: u8[>..]&, stream_id: u32, hblock: const u8[:], end_stream: bool, max_frame_size: i64) {
    let frame_cap = h2_frame_cap(max_frame_size);
    if hblock.len <= frame_cap {
        let flags = H2_FLAG_END_HEADERS | (if end_stream { H2_FLAG_END_STREAM } else { 0 });
        append_frame(out, H2_FRAME_HEADERS, flags, stream_id, hblock);
        return;
    }
    var off: i64 = 0;
    var first = true;
    while off < hblock.len {
        var chunk_len = hblock.len - off;
        if chunk_len > frame_cap { chunk_len = frame_cap; }
        let is_last = off + chunk_len >= hblock.len;
        if first {
            let flags = if end_stream { H2_FLAG_END_STREAM } else { 0 };
            append_frame(out, H2_FRAME_HEADERS, flags, stream_id, hblock[off..off + chunk_len]);
            first = false;
        } else {
            let flags = if is_last { H2_FLAG_END_HEADERS } else { 0 };
            append_frame(out, H2_FRAME_CONTINUATION, flags, stream_id, hblock[off..off + chunk_len]);
        }
        off += chunk_len;
    }
}

fn append_data_frames(out: u8[>..]&, stream_id: u32, body: const u8[:], end_stream: bool, max_frame_size: i64) {
    if body.len == 0 { return; }
    let frame_cap = h2_frame_cap(max_frame_size);
    var off: i64 = 0;
    while off < body.len {
        var chunk_len = body.len - off;
        if chunk_len > frame_cap { chunk_len = frame_cap; }
        let is_last = off + chunk_len >= body.len;
        let flags = if end_stream && is_last { H2_FLAG_END_STREAM } else { 0 };
        append_frame(out, H2_FRAME_DATA, flags, stream_id, body[off..off + chunk_len]);
        off += chunk_len;
    }
}

fn append_response_frames(stream_id: u32, resp: const kboot_http::ResponseSync&, suppress_body: bool,
                          max_frame_size: i64, out: u8[>..]&) {
    var hblock: u8[>..] = [];
    encode_response_headers(resp, hblock);
    let no_body = suppress_body || resp.body.len == 0 || resp.status == 204 || resp.status == 304;
    append_headers_block(out, stream_id, hblock[..], no_body, max_frame_size);
    if no_body { return; }
    append_data_frames(out, stream_id, resp.body[..], true, max_frame_size);
}

fn read_u24_be(b: const u8[:], off: i64) -> i64 {
    return ((b[off] as i64) << 16) | ((b[off + 1] as i64) << 8) | (b[off + 2] as i64);
}

fn read_u32_be(b: const u8[:], off: i64) -> u32 {
    return ((b[off] as u32) << 24) | ((b[off + 1] as u32) << 16) | ((b[off + 2] as u32) << 8) | (b[off + 3] as u32);
}
