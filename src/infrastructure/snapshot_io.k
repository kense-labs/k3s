// Infrastructure: Pure-K Snapshot Compression (RFC 1952 Gzip + RFC 1951 DEFLATE)
// & Pure-K S3 Snapshot Storage (AWS Signature Version 4 / ListObjectsV2 / PUT / GET / DELETE).

namespace snapshot_io;

import std;
import src.infrastructure.ieee_crc;
import os;
import net;
import crypto_tls;
import kboot_auth;
import kboot_ddd;
import src.infrastructure.tls_pki;

// ---------------------------------------------------------------------------
// 1. IEEE 802.3 CRC-32 & RFC 1952 Gzip Compress / Decompress (Pure K)
// ---------------------------------------------------------------------------

fn crc32(data: const u8[:]) -> u32 {
    // Reuse the eight reflected shifts for every matching low byte.
    // A private 1 KiB table needs no shared initialization or lock.
    var table: u32[256] = [0; 256];
    for i in 256 {
        var v: u32 = i as u32;
        for _ in 8 {
            let mask: u32 = if (v & 1) != 0 { 0xedb88320 } else { 0 };
            v = (v >> 1) ^ mask;
        }
        table[i] = v;
    }
    var c: u32 = 0xffffffff;
    // Raft validates both complete images even for a one-page delta.
    // Slicing-by-8 shortens the dependency chain without unaligned loads.
    var pos: i64 = 0;
    if data.len >= 16384 {
        var slices: u32[1792] = [0; 1792];
        for i in 256 {
            var v = table[i];
            for n in 7 {
                v = (v >> 8) ^ table[v & 255];
                slices[n * 256 + i] = v;
            }
        }
        let end = data.len - data.len % 8;
        while pos < end {
            c = slices[1536 + ((c ^ data[pos]) & 255)] ^
                slices[1280 + (((c >> 8) ^ data[pos+1]) & 255)] ^
                slices[1024 + (((c >> 16) ^ data[pos+2]) & 255)] ^
                slices[768 + ((c >> 24) ^ data[pos+3])] ^
                slices[512 + (data[pos+4] as i64)] ^ slices[256 + (data[pos+5] as i64)] ^
                slices[data[pos+6]] ^ table[data[pos+7]];
            pos += 8;
        }
    }
    for b in data[pos..] {
        c = (c >> 8) ^ table[ieee_crc::table_index(c,b)];
    }
    return c ^ 0xffffffff;
}

fn is_gzip(raw: const u8[:]) -> bool {
    return raw.len >= 18 && raw[0] == 0x1f && raw[1] == 0x8b && raw[2] == 8;
}

fn push_le32(out: u8[>..]&, v: u32) {
    out.push((v & 0xff) as u8);
    out.push(((v >> 8) & 0xff) as u8);
    out.push(((v >> 16) & 0xff) as u8);
    out.push(((v >> 24) & 0xff) as u8);
}

struct BitWriter {
    buf: u64 = 0,
    cnt: i32 = 0,
}

fn bw_put_lsb(bw: BitWriter&, out: u8[>..]&, bits: u32, n: i32) {
    bw.buf |= (bits as u64) << (bw.cnt as u64);
    bw.cnt += n;
    while bw.cnt >= 8 {
        out.push((bw.buf & 0xff) as u8);
        bw.buf >>= 8;
        bw.cnt -= 8;
    }
}

fn bw_put_msb(bw: BitWriter&, out: u8[>..]&, code: u32, n: i32) {
    var rev: u32 = 0;
    for i in n {
        if ((code >> ((n - 1 - i) as u32)) & 1) != 0 {
            rev |= 1 as u32 << (i as u32);
        }
    }
    bw_put_lsb(bw, out, rev, n);
}

fn bw_emit_lit(bw: BitWriter&, out: u8[>..]&, sym: i32) {
    if sym <= 143 { bw_put_msb(bw, out, (0x30 + sym) as u32, 8); }
    else if sym <= 255 { bw_put_msb(bw, out, (0x190 + (sym - 144)) as u32, 9); }
    else if sym <= 279 { bw_put_msb(bw, out, (sym - 256) as u32, 7); }
    else { bw_put_msb(bw, out, (0xc0 + (sym - 280)) as u32, 8); }
}

fn bw_emit_rle(bw: BitWriter&, out: u8[>..]&, length: i32) {
    let len_base: i32[29] = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
    let len_ext: i32[29] = [0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
    var idx: i32 = 28;
    if length < 258 {
        for k in 28 {
            if length >= len_base[k] && length < len_base[k + 1] { idx = k as i32; break; }
        }
    }
    bw_emit_lit(bw, out, 257 + idx);
    if len_ext[idx] > 0 {
        bw_put_lsb(bw, out, (length - len_base[idx]) as u32, len_ext[idx]);
    }
    // Distance 1 -> code 0 (5 bits of 0 in fixed Huffman)
    bw_put_msb(bw, out, 0, 5);
}

// Pure-K RFC 1952 gzip encoder using RFC 1951 fixed Huffman + dist=1 RLE.
// Compresses SQLite snapshots significantly while staying 100% compatible with GNU/Go gzip.
fn gzip_compress(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    let hdr: u8[10] = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff];
    out.append(hdr[..]);
    var bw = BitWriter {};
    bw_put_lsb(bw, out, 1, 1); // BFINAL = 1
    bw_put_lsb(bw, out, 1, 2); // BTYPE = 01 (Fixed Huffman)
    var i: i64 = 0;
    while i < raw.len {
        let b = raw[i];
        bw_emit_lit(bw, out, b);
        i += 1;
        var run: i64 = 0;
        while i + run < raw.len && raw[i + run] == b && run < 258 { run += 1; }
        while run >= 3 {
            let take: i32 = if run > 258 { 258 } else { run as i32 };
            bw_emit_rle(bw, out, take);
            i += take;
            run = 0;
            while i + run < raw.len && raw[i + run] == b && run < 258 { run += 1; }
        }
    }
    bw_emit_lit(bw, out, 256); // End of block
    if bw.cnt > 0 {
        out.push((bw.buf & 0xff) as u8);
    }
    push_le32(out, crc32(raw));
    push_le32(out, (raw.len & 0xffffffff) as u32);
}

struct HuffTable {
    counts: i32[16] = [0; 16],
    symbols: u16[320] = [0; 320],
}

fn huff_build(tbl: HuffTable&, lengths: const i32[:], num_syms: i64) -> bool {
    for i in 16 { tbl.counts[i] = 0; }
    for i in num_syms {
        let l = lengths[i];
        if l < 0 || l > 15 { return false; }
        tbl.counts[l] += 1;
    }
    if tbl.counts[0] == num_syms { return true; }
    var left: i32 = 1;
    for b in 1..16 {
        left = (left << 1) - tbl.counts[b];
        if left < 0 { return false; }
    }
    var offs: i32[16] = [0; 16];
    offs[1] = 0;
    for b in 1..15 { offs[b + 1] = offs[b] + tbl.counts[b]; }
    for sym in num_syms {
        let l = lengths[sym];
        if l != 0 {
            let pos = offs[l];
            if pos < 0 || pos >= 320 { return false; }
            tbl.symbols[pos] = sym as u16;
            offs[l] = pos + 1;
        }
    }
    return true;
}

root struct InflateState {
    pos: i64 = 0,
    bitbuf: u64 = 0,
    bitcnt: i32 = 0,
    max_bytes: i64 = 268435456, // 256 MiB ceiling
    err: bool = false,
}

fn inf_bits(st: InflateState&, src: const u8[:], n: i32) -> u32 {
    if n == 0 { return 0; }
    while st.bitcnt < n {
        if st.pos >= src.len { st.err = true; return 0; }
        st.bitbuf |= (src[st.pos] as u64) << (st.bitcnt as u64);
        st.pos += 1;
        st.bitcnt += 8;
    }
    let v = (st.bitbuf & ((1 as u64 << (n as u64)) - 1)) as u32;
    st.bitbuf >>= (n as u64);
    st.bitcnt -= n;
    return v;
}

fn inf_huff(st: InflateState&, src: const u8[:], tbl: const HuffTable&) -> i32 {
    var code: i32 = 0; var first: i32 = 0; var index: i32 = 0;
    for b in 1..16 {
        code |= inf_bits(st, src, 1) as i32;
        if st.err { return -1; }
        let cnt = tbl.counts[b];
        if code - cnt < first {
            let sym_idx = index + (code - first);
            if sym_idx < 0 || sym_idx >= 320 { st.err = true; return -1; }
            return tbl.symbols[sym_idx] as i32;
        }
        index += cnt;
        first = (first + cnt) << 1;
        code <<= 1;
    }
    st.err = true;
    return -1;
}

fn inf_codes(st: InflateState&, src: const u8[:], lit_t: const HuffTable&, dist_t: const HuffTable&, out: u8[>..]&) -> bool {
    let len_base: i32[29] = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
    let len_ext: i32[29] = [0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
    let dist_base: i32[30] = [1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
    let dist_ext: i32[30] = [0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];
    while true {
        let sym = inf_huff(st, src, lit_t);
        if st.err || sym < 0 { return false; }
        if sym < 256 {
            if out.len >= st.max_bytes { st.err = true; return false; }
            out.push(sym as u8);
        } else if sym == 256 {
            return true;
        } else {
            let lidx = sym - 257;
            if lidx < 0 || lidx >= 29 { st.err = true; return false; }
            let length = len_base[lidx] + (inf_bits(st, src, len_ext[lidx]) as i32);
            if st.err { return false; }
            let dsym = inf_huff(st, src, dist_t);
            if st.err || dsym < 0 || dsym >= 30 { st.err = true; return false; }
            let dist = (dist_base[dsym] + (inf_bits(st, src, dist_ext[dsym]) as i32)) as i64;
            if st.err || dist <= 0 || dist > out.len || out.len + length > st.max_bytes {
                st.err = true; return false;
            }
            for _ in length {
                let b = out[out.len - dist];
                out.push(b);
            }
        }
    }
    return false;
}

// Pure-K RFC 1952 gzip decompressor supporting stored, fixed, and dynamic DEFLATE
// with strict CRC-32 and ISIZE trailer verification.
fn gzip_decompress(src: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if !is_gzip(src) { return false; }
    var st = InflateState {};
    let flg = src[3];
    st.pos = 10;
    if (flg & 4) != 0 {
        if st.pos + 2 > src.len { return false; }
        let xlen: i64 = src[st.pos] | ((src[st.pos + 1] as i64) << 8);
        st.pos += 2 + xlen;
    }
    if (flg & 8) != 0 {
        while st.pos < src.len && src[st.pos] != 0 { st.pos += 1; }
        st.pos += 1;
    }
    if (flg & 16) != 0 {
        while st.pos < src.len && src[st.pos] != 0 { st.pos += 1; }
        st.pos += 1;
    }
    if (flg & 2) != 0 { st.pos += 2; }
    if st.pos >= src.len - 8 { return false; }

    var bfinal: u32 = 0;
    while bfinal == 0 {
        bfinal = inf_bits(st, src, 1);
        let btype = inf_bits(st, src, 2);
        if st.err { return false; }
        if btype == 0 {
            let whole = (st.bitcnt / 8) as i64;
            if whole > 0 && st.pos >= whole { st.pos -= whole; }
            st.bitbuf = 0; st.bitcnt = 0;
            if st.pos + 4 > src.len { return false; }
            let blen: i64 = src[st.pos] | ((src[st.pos + 1] as i64) << 8);
            let nlen: i64 = src[st.pos + 2] | ((src[st.pos + 3] as i64) << 8);
            if ((blen ^ 0xffff) & 0xffff) != nlen { return false; }
            st.pos += 4;
            if st.pos + blen > src.len || out.len + blen > st.max_bytes { return false; }
            out.append(src[st.pos..st.pos + blen]);
            st.pos += blen;
        } else if btype == 1 {
            var llit: i32[288] = [0; 288];
            for i in 0..144 { llit[i] = 8; }
            for i in 144..256 { llit[i] = 9; }
            for i in 256..280 { llit[i] = 7; }
            for i in 280..288 { llit[i] = 8; }
            var ldist: i32[30] = [5; 30];
            var lt = HuffTable {}; var dt = HuffTable {};
            if !huff_build(lt, llit[..], 288) || !huff_build(dt, ldist[..], 30) { return false; }
            if !inf_codes(st, src, lt, dt, out) { return false; }
        } else if btype == 2 {
            let hlit = (inf_bits(st, src, 5) as i64) + 257;
            let hdist = (inf_bits(st, src, 5) as i64) + 1;
            let hclen = (inf_bits(st, src, 4) as i64) + 4;
            if st.err || hlit > 286 || hdist > 30 { return false; }
            let order: i64[19] = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];
            var clens: i32[19] = [0; 19];
            for i in hclen { clens[order[i]] = inf_bits(st, src, 3) as i32; }
            var ct = HuffTable {};
            if !huff_build(ct, clens[..], 19) { return false; }
            var all_l: i32[320] = [0; 320];
            var idx: i64 = 0;
            let total = hlit + hdist;
            while idx < total {
                let sym = inf_huff(st, src, ct);
                if st.err || sym < 0 { return false; }
                if sym < 16 {
                    all_l[idx] = sym; idx += 1;
                } else if sym == 16 {
                    if idx == 0 { return false; }
                    let rep = (inf_bits(st, src, 2) as i64) + 3;
                    let prev = all_l[idx - 1];
                    for _ in rep { if idx >= total { return false; } all_l[idx] = prev; idx += 1; }
                } else if sym == 17 {
                    let rep = (inf_bits(st, src, 3) as i64) + 3;
                    for _ in rep { if idx >= total { return false; } all_l[idx] = 0; idx += 1; }
                } else {
                    let rep = (inf_bits(st, src, 7) as i64) + 11;
                    for _ in rep { if idx >= total { return false; } all_l[idx] = 0; idx += 1; }
                }
            }
            var lt = HuffTable {}; var dt = HuffTable {};
            if !huff_build(lt, all_l[..hlit], hlit) || !huff_build(dt, all_l[hlit..total], hdist) { return false; }
            if !inf_codes(st, src, lt, dt, out) { return false; }
        } else {
            return false;
        }
    }
    let whole = (st.bitcnt / 8) as i64;
    if whole > 0 && st.pos >= whole { st.pos -= whole; }
    if st.pos + 8 > src.len { return false; }
    let t = st.pos;
    let expect_crc: u32 = src[t] | ((src[t+1] as u32) << 8) | ((src[t+2] as u32) << 16) | ((src[t+3] as u32) << 24);
    let expect_sz: u32 = src[t+4] | ((src[t+5] as u32) << 8) | ((src[t+6] as u32) << 16) | ((src[t+7] as u32) << 24);
    return crc32(out[..]) == expect_crc && ((out.len & 0xffffffff) as u32) == expect_sz;
}

fn spdy_push_dict_entry(out: u8[>..]&, s: const u8[:]) {
    let n = s.len as u32;
    out.push(((n >> 24) & 0xff) as u8);
    out.push(((n >> 16) & 0xff) as u8);
    out.push(((n >> 8) & 0xff) as u8);
    out.push((n & 0xff) as u8);
    out.append(s);
}

// Official SPDY/3.1 preset header dictionary (1423 bytes, Adler-32 0xe3c6a7c2).
fn spdy_seed_dict(out: u8[>..]&) {
    out.clear();
    let entries: const u8[:][64] = [
        "options","head","post","put","delete","trace","accept","accept-charset",
        "accept-encoding","accept-language","accept-ranges","age","allow","authorization",
        "cache-control","connection","content-base","content-encoding","content-language",
        "content-length","content-location","content-md5","content-range","content-type",
        "date","etag","expect","expires","from","host","if-match","if-modified-since",
        "if-none-match","if-range","if-unmodified-since","last-modified","location",
        "max-forwards","pragma","proxy-authenticate","proxy-authorization","range",
        "referer","retry-after","server","te","trailer","transfer-encoding","upgrade",
        "user-agent","vary","via","warning","www-authenticate","method","get","status",
        "200 OK","version","HTTP/1.1","url","public","set-cookie","keep-alive",
    ];
    for e in entries { spdy_push_dict_entry(out, e); }
    spdy_push_dict_entry(out, "origin");
    out.append("100101201202205206300302303304305306307402405406407408409410411412413414415416417502504505");
    out.append("203 Non-Authoritative Information204 No Content301 Moved Permanently400 Bad Request401 Unauthorized403 Forbidden404 Not Found500 Internal Server Error501 Not Implemented503 Service Unavailable");
    out.append("Jan Feb Mar Apr May Jun Jul Aug Sept Oct Nov Dec 00:00:00 Mon, Tue, Wed, Thu, Fri, Sat, Sun, GMT");
    out.append("chunked,text/html,image/png,image/jpg,image/gif,application/xml,application/xhtml+xml,text/plain,text/javascript,publicprivatemax-age=gzip,deflate,sdchcharset=utf-8charset=iso-8859-1,utf-,*,enq=0.");
}

// Inflate one SPDY/3.1 zlib-compressed (SYNC_FLUSH) header block, maintaining sliding window across frames.
fn spdy_inflate_headers(src: const u8[:], is_first: bool, window: u8[>..]&, out: u8[>..]&) -> bool {
    out.clear();
    if src.len == 0 { return false; }
    var st = InflateState { max_bytes: 131072, .. };
    if is_first {
        if src.len >= 2 && (src[0] & 0x0f) == 8 && (((src[0] as i32) * 256 + (src[1] as i32)) % 31) == 0 {
            if (src[1] & 0x20) != 0 {
                if src.len < 6 { return false; }
                spdy_seed_dict(window);
                st.pos = 6;
            } else {
                window.clear();
                st.pos = 2;
            }
        } else {
            // Allow uncompressed SPDY/3.1 header block fallback (synthetic clients/tests).
            out.append(src);
            return true;
        }
    }
    let start_off = window.len;
    while st.pos < src.len || st.bitcnt >= 3 {
        let bfinal = inf_bits(st, src, 1);
        let btype = inf_bits(st, src, 2);
        if st.err { return false; }
        if btype == 0 {
            let whole = (st.bitcnt / 8) as i64;
            if whole > 0 && st.pos >= whole { st.pos -= whole; }
            st.bitbuf = 0; st.bitcnt = 0;
            if st.pos + 4 > src.len { return false; }
            let blen: i64 = src[st.pos] | ((src[st.pos + 1] as i64) << 8);
            let nlen: i64 = src[st.pos + 2] | ((src[st.pos + 3] as i64) << 8);
            if ((blen ^ 0xffff) & 0xffff) != nlen { return false; }
            st.pos += 4;
            if st.pos + blen > src.len || window.len + blen > st.max_bytes { return false; }
            if blen > 0 {
                window.append(src[st.pos..st.pos + blen]);
                st.pos += blen;
            }
            // Empty stored block (00 00 ff ff) marks zlib Z_SYNC_FLUSH boundary.
            if blen == 0 && st.pos >= src.len { break; }
        } else if btype == 1 {
            var llit: i32[288] = [0; 288];
            for i in 0..144 { llit[i] = 8; }
            for i in 144..256 { llit[i] = 9; }
            for i in 256..280 { llit[i] = 7; }
            for i in 280..288 { llit[i] = 8; }
            var ldist: i32[30] = [5; 30];
            var lt = HuffTable {}; var dt = HuffTable {};
            if !huff_build(lt, llit[..], 288) || !huff_build(dt, ldist[..], 30) { return false; }
            if !inf_codes(st, src, lt, dt, window) { return false; }
        } else if btype == 2 {
            let hlit = (inf_bits(st, src, 5) as i64) + 257;
            let hdist = (inf_bits(st, src, 5) as i64) + 1;
            let hclen = (inf_bits(st, src, 4) as i64) + 4;
            if st.err || hlit > 286 || hdist > 30 { return false; }
            let order: i64[19] = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];
            var clens: i32[19] = [0; 19];
            for i in hclen { clens[order[i]] = inf_bits(st, src, 3) as i32; }
            var ct = HuffTable {};
            if !huff_build(ct, clens[..], 19) { return false; }
            var all_l: i32[320] = [0; 320];
            var idx: i64 = 0;
            let total = hlit + hdist;
            while idx < total {
                let sym = inf_huff(st, src, ct);
                if st.err || sym < 0 { return false; }
                if sym < 16 { all_l[idx] = sym; idx += 1; }
                else if sym == 16 {
                    if idx == 0 { return false; }
                    let rep = (inf_bits(st, src, 2) as i64) + 3;
                    let prev = all_l[idx - 1];
                    for _ in rep { if idx >= total { return false; } all_l[idx] = prev; idx += 1; }
                } else if sym == 17 {
                    let rep = (inf_bits(st, src, 3) as i64) + 3;
                    for _ in rep { if idx >= total { return false; } all_l[idx] = 0; idx += 1; }
                } else {
                    let rep = (inf_bits(st, src, 7) as i64) + 11;
                    for _ in rep { if idx >= total { return false; } all_l[idx] = 0; idx += 1; }
                }
            }
            var lt = HuffTable {}; var dt = HuffTable {};
            if !huff_build(lt, all_l[..hlit], hlit) || !huff_build(dt, all_l[hlit..total], hdist) { return false; }
            if !inf_codes(st, src, lt, dt, window) { return false; }
        } else {
            return false;
        }
        if bfinal != 0 { break; }
    }
    if window.len > start_off {
        out.append(window[start_off..]);
    }
    if window.len > 32768 {
        let drop = window.len - 32768;
        for i in 32768 { window[i] = window[drop + i]; }
        window.resize(32768, 0);
    }
    return true;
}

// Parse SPDY/3.1 uncompressed Name/Value Header Block (u32 count, repeated u32 klen, k, u32 vlen, v).
fn spdy_find_header(blk: const u8[:], key_lower: const u8[:], val_out: u8[>..]&) -> bool {
    val_out.clear();
    if blk.len < 4 { return false; }
    let cnt: i64 = (((blk[0] as u32) << 24) | ((blk[1] as u32) << 16) | ((blk[2] as u32) << 8) | blk[3]) as i64;
    if cnt <= 0 || cnt > 64 { return false; }
    var p: i64 = 4;
    for _ in cnt {
        if p + 4 > blk.len { return false; }
        let klen: i64 = (((blk[p] as u32) << 24) | ((blk[p+1] as u32) << 16) | ((blk[p+2] as u32) << 8) | blk[p+3]) as i64;
        p += 4;
        if klen < 0 || p + klen + 4 > blk.len { return false; }
        let k = blk[p..p + klen];
        p += klen;
        let vlen: i64 = (((blk[p] as u32) << 24) | ((blk[p+1] as u32) << 16) | ((blk[p+2] as u32) << 8) | blk[p+3]) as i64;
        p += 4;
        if vlen < 0 || p + vlen > blk.len { return false; }
        let v = blk[p..p + vlen];
        p += vlen;
        if k.len == key_lower.len {
            var eq = true;
            for i in k.len {
                var c = k[i];
                if c >= 'A' && c <= 'Z' { c = c + 32; }
                if c != key_lower[i] { eq = false; break; }
            }
            if eq {
                val_out.append(v);
                return true;
            }
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// 2. Pure-K S3 Client with AWS Signature Version 4 (AWS4-HMAC-SHA256)
// ---------------------------------------------------------------------------

struct S3Config {
    enabled: bool = false,
    endpoint: u8[..255] = "",
    bucket: u8[..127] = "",
    region: u8[..63] = "us-east-1",
    access_key: u8[..127] = "",
    secret_key: u8[..127] = "",
    folder: u8[..127] = "",
    insecure: bool = false,
    ca_cert_path: u8[..255] = "",
}

fn push_2d(out: u8[>..]&, v: i64) {
    out.push(('0' + ((v / 10) % 10)) as u8);
    out.push(('0' + (v % 10)) as u8);
}

fn format_amz_date(sec: i64, date8: u8[>..]&, full16: u8[>..]&) {
    let days = sec / 86400;
    let rem = sec % 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    // Civil date from Unix days (Howard Hinnant algorithm)
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + (if mp < 10 { 3 } else { -9 });
    let yr = y + (if m <= 2 { 1 } else { 0 });
    date8.clear();
    format(date8, yr);
    push_2d(date8, m);
    push_2d(date8, d);
    full16.clear();
    full16.append(date8[..]);
    full16.push('T');
    push_2d(full16, hh);
    push_2d(full16, mm);
    push_2d(full16, ss);
    full16.push('Z');
}

fn parse_s3_endpoint(ep: const u8[:], insecure_flag: bool, host_out: u8[>..]&, port_out: i32&, use_tls_out: bool&) -> bool {
    host_out.clear();
    var s = ep;
    use_tls_out = !insecure_flag;
    if starts_with(s, "http://") { s = s[7..]; use_tls_out = false; }
    else if starts_with(s, "https://") { s = s[8..]; use_tls_out = true; }
    let sl = find(s, "/");
    if sl >= 0 { s = s[..sl]; }
    if s.len == 0 { return false; }
    let col = find(s, ":");
    if col > 0 {
        host_out.append(s[..col]);
        let pv, ok = parse_int(s[col + 1..]);
        if !ok || pv <= 0 || pv > 65535 { return false; }
        port_out = pv as! i32;
    } else {
        host_out.append(s);
        port_out = if use_tls_out { 443 } else { 80 };
    }
    return host_out.len > 0;
}

fn s3_uri_escape(s: const u8[:], keep_slash: bool, out: u8[>..]&) {
    let hex = "0123456789ABCDEF";
    for c in s {
        let ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                 c == '-' || c == '_' || c == '.' || c == '~' || (keep_slash && c == '/');
        if ok { out.push(c); }
        else { out.push('%'); out.push(hex[(c >> 4) & 15]); out.push(hex[c & 15]); }
    }
}

fn s3_sigv4_auth(cfg: const S3Config&, method: const u8[:], canon_uri: const u8[:],
                 canon_query: const u8[:], host_hdr: const u8[:],
                 payload_hash: const u8[:], date8: const u8[:], amz_date: const u8[:],
                 auth_out: u8[>..]&) {
    let region: const u8[:] = if cfg.region.len > 0 { cfg.region[..] } else { "us-east-1" };
    var canon_req: u8[>..] = [];
    format(canon_req, method, "\n", canon_uri, "\n", canon_query, "\n",
           "host:", host_hdr, "\n",
           "x-amz-content-sha256:", payload_hash, "\n",
           "x-amz-date:", amz_date, "\n\n",
           "host;x-amz-content-sha256;x-amz-date\n",
           payload_hash);
    let creq_dig = kboot_auth::sha256(canon_req[..]);
    var creq_hex: u8[>..] = [];
    kboot_auth::hex_encode(creq_dig[..], creq_hex);

    var scope: u8[>..] = [];
    format(scope, date8, "/", region, "/s3/aws4_request");
    var sts: u8[>..] = [];
    format(sts, "AWS4-HMAC-SHA256\n", amz_date, "\n", scope[..], "\n", creq_hex[..]);

    let k_secret = str("AWS4", cfg.secret_key[..]);
    let k_date = kboot_auth::hmac_sha256(k_secret[..], date8);
    let k_region = kboot_auth::hmac_sha256(k_date[..], region);
    let k_service = kboot_auth::hmac_sha256(k_region[..], "s3");
    let k_signing = kboot_auth::hmac_sha256(k_service[..], "aws4_request");
    var sig: u8[>..] = [];
    kboot_auth::hmac_sha256_hex(k_signing[..], sts[..], sig);

    auth_out.clear();
    format(auth_out, "AWS4-HMAC-SHA256 Credential=", cfg.access_key[..], "/", scope[..],
           ", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=", sig[..]);
}

fn s3_request(cfg: const S3Config&, method: const u8[:], obj_key: const u8[:],
              canon_query: const u8[:], body: const u8[:],
              status_out: i32&, resp_out: u8[>..]&) -> kboot_ddd::DomainError {
    resp_out.clear(); status_out = 0;
    if cfg.endpoint.len == 0 || cfg.bucket.len == 0 {
        return kboot_ddd::err_validation("s3", "--s3-endpoint and --s3-bucket are required");
    }
    var host: u8[>..] = []; var port: i32 = 80; var use_tls = false;
    if !parse_s3_endpoint(cfg.endpoint[..], cfg.insecure, host, port, use_tls) {
        return kboot_ddd::err_validation("s3", "invalid --s3-endpoint");
    }
    var uri: u8[>..] = [];
    uri.push('/');
    s3_uri_escape(cfg.bucket[..], false, uri);
    if obj_key.len > 0 {
        if obj_key[0] != '/' { uri.push('/'); }
        s3_uri_escape(obj_key, true, uri);
    }
    var host_hdr: u8[>..] = [];
    if (use_tls && port == 443) || (!use_tls && port == 80) { host_hdr.append(host[..]); }
    else { format(host_hdr, host[..], ":", port); }

    let pdig = kboot_auth::sha256(body);
    var phex: u8[>..] = [];
    kboot_auth::hex_encode(pdig[..], phex);
    var date8: u8[>..] = []; var amz_date: u8[>..] = [];
    format_amz_date(kboot_ddd::now_sec(), date8, amz_date);
    var auth_hdr: u8[>..] = [];
    if cfg.access_key.len > 0 && cfg.secret_key.len > 0 {
        s3_sigv4_auth(cfg, method, uri[..], canon_query, host_hdr[..], phex[..], date8[..], amz_date[..], auth_hdr);
    }

    var req: u8[>..] = [];
    format(req, method, " ", uri[..]);
    if canon_query.len > 0 { format(req, "?", canon_query); }
    format(req, " HTTP/1.1\r\nHost: ", host_hdr[..],
           "\r\nx-amz-content-sha256: ", phex[..],
           "\r\nx-amz-date: ", amz_date[..], "\r\n");
    if auth_hdr.len > 0 { format(req, "Authorization: ", auth_hdr[..], "\r\n"); }
    format(req, "Content-Length: ", body.len, "\r\nConnection: close\r\n\r\n");
    if body.len > 0 { req.append(body); }

    let fd = net::connect_tcp(host[..], port, 15000);
    if fd <= 0 { return kboot_ddd::err_infra("s3_connect", "failed connecting to S3 endpoint"); }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 15000, 15000);

    var raw: u8[>..] = [];
    if use_tls {
        var ch = crypto_tls::Channel { .. };
        var ca_der: u8[>..] = [];
        if cfg.ca_cert_path.len > 0 {
            var ca_pem: u8[>..] = [];
            if !read_file(cfg.ca_cert_path[..], ca_pem) || !tls_pki::pem_decode(ca_pem[..], ca_der) {
                return kboot_ddd::err_infra("s3_ca", "failed loading S3 CA certificate");
            }
        }
        if !crypto_tls::tls13_client_handshake(fd, host[..], ca_der[..], ch) {
            return kboot_ddd::err_infra("s3_tls", "S3 TLS 1.3 handshake failed");
        }
        var off: i64 = 0;
        while off < req.len {
            let take = if req.len - off > 16384 { 16384 } else { req.len - off };
            if !crypto_tls::send(fd, ch, req[off..off + take]) {
                return kboot_ddd::err_infra("s3_send", "S3 TLS send failed");
            }
            off += take;
        }
        for _ in 65536 {
            if !crypto_tls::receive(fd, ch, raw) { break; }
            if raw.len > 268435456 {
                let _ = crypto_tls::shutdown(fd, ch);
                return kboot_ddd::err_infra("s3_resp", "S3 response exceeds 256 MiB limit");
            }
        }
        let _ = crypto_tls::shutdown(fd, ch);
    } else {
        var off: i64 = 0;
        while off < req.len {
            let w = net::write(fd, req[off..]);
            if w <= 0 { return kboot_ddd::err_infra("s3_send", "S3 HTTP send failed"); }
            off += w;
        }
        var chunk: u8[>..] = [];
        for _ in 65536 {
            chunk.clear();
            let r = net::read(fd, chunk, 16384);
            if r <= 0 { break; }
            if raw.len + chunk.len > 268435456 {
                return kboot_ddd::err_infra("s3_resp", "S3 response exceeds 256 MiB limit");
            }
            raw.append(chunk[..]);
        }
    }
    let hend = tls_pki::find_header_end(raw[..]);
    if hend < 0 { return kboot_ddd::err_infra("s3_resp", "incomplete S3 HTTP response"); }
    let sp = find(raw[..hend], " ");
    if sp > 0 && sp + 4 <= hend {
        let sc, ok = parse_int(raw[sp + 1..sp + 4]);
        if ok { status_out = sc as! i32; }
    }
    let body_raw = raw[hend + 4..];
    let clen = tls_pki::parse_content_length(raw[..hend]);
    if find(raw[..hend], "chunked") >= 0 || find(raw[..hend], "Chunked") >= 0 {
        if !tls_pki::decode_chunked_body_checked(body_raw, resp_out) {
            return kboot_ddd::err_infra("s3_resp", "truncated or malformed chunked S3 response");
        }
    } else if clen >= 0 {
        if body_raw.len < clen {
            return kboot_ddd::err_infra("s3_resp", "truncated S3 HTTP response body");
        }
        resp_out.append(body_raw[..clen]);
    } else {
        resp_out.append(body_raw);
    }
    return kboot_ddd::ok_err();
}

fn s3_join_key(folder: const u8[:], name: const u8[:], out: u8[>..]&) {
    out.clear();
    var f = folder;
    while f.len > 0 && f[0] == '/' { f = f[1..]; }
    while f.len > 0 && f[f.len - 1] == '/' { f = f[..f.len - 1]; }
    if f.len > 0 { out.append(f); out.push('/'); }
    var n = name;
    while n.len > 0 && n[0] == '/' { n = n[1..]; }
    out.append(n);
}

fn s3_put_bytes(cfg: const S3Config&, name: const u8[:], data: const u8[:]) -> kboot_ddd::DomainError {
    var key: u8[>..] = [];
    s3_join_key(cfg.folder[..], name, key);
    var status: i32 = 0; var resp: u8[>..] = [];
    let err = s3_request(cfg, "PUT", key[..], "", data, status, resp);
    if kboot_ddd::is_err(err) { return err; }
    if status < 200 || status >= 300 {
        return kboot_ddd::err_infra("s3_put", str("S3 PUT failed with HTTP ", status)[..]);
    }
    return kboot_ddd::ok_err();
}

fn s3_get_file(cfg: const S3Config&, name: const u8[:], local_path: const u8[:]) -> kboot_ddd::DomainError {
    var key: u8[>..] = [];
    s3_join_key(cfg.folder[..], name, key);
    var status: i32 = 0; var resp: u8[>..] = [];
    let err = s3_request(cfg, "GET", key[..], "", "", status, resp);
    if kboot_ddd::is_err(err) { return err; }
    if status < 200 || status >= 300 {
        return kboot_ddd::err_not_found("s3_snapshot", str("S3 GET failed with HTTP ", status)[..]);
    }
    if !write_file_atomic(local_path, resp[..]) {
        return kboot_ddd::err_infra("s3_write", "cannot write downloaded S3 snapshot");
    }
    return kboot_ddd::ok_err();
}

fn s3_delete(cfg: const S3Config&, name: const u8[:]) -> kboot_ddd::DomainError {
    var key: u8[>..] = [];
    s3_join_key(cfg.folder[..], name, key);
    var status: i32 = 0; var resp: u8[>..] = [];
    let err = s3_request(cfg, "DELETE", key[..], "", "", status, resp);
    if kboot_ddd::is_err(err) { return err; }
    if status < 200 || status >= 300 {
        return kboot_ddd::err_infra("s3_delete", str("S3 DELETE failed with HTTP ", status)[..]);
    }
    return kboot_ddd::ok_err();
}

fn s3_list(cfg: const S3Config&, prefix_filter: const u8[:], keys_out: u8[..255][>..]&, sizes_out: i64[>..]&) -> kboot_ddd::DomainError {
    keys_out.clear(); sizes_out.clear();
    var pfx: u8[>..] = [];
    s3_join_key(cfg.folder[..], prefix_filter, pfx);
    var esc_pfx: u8[>..] = [];
    s3_uri_escape(pfx[..], false, esc_pfx);
    var cont_tok: u8[>..] = [];
    for _ in 16 {
        var q: u8[>..] = [];
        if cont_tok.len > 0 {
            var esc_ct: u8[>..] = [];
            s3_uri_escape(cont_tok[..], false, esc_ct);
            if esc_pfx.len > 0 {
                format(q, "continuation-token=", esc_ct[..], "&list-type=2&prefix=", esc_pfx[..]);
            } else {
                format(q, "continuation-token=", esc_ct[..], "&list-type=2");
            }
        } else if esc_pfx.len > 0 {
            format(q, "list-type=2&prefix=", esc_pfx[..]);
        } else {
            q.append("list-type=2");
        }
        var status: i32 = 0; var xml: u8[>..] = [];
        let err = s3_request(cfg, "GET", "", q[..], "", status, xml);
        if kboot_ddd::is_err(err) { return err; }
        if status < 200 || status >= 300 {
            return kboot_ddd::err_infra("s3_list", str("S3 ListObjectsV2 failed with HTTP ", status)[..]);
        }
        let body = xml[..];
        var pos: i64 = 0;
        while pos < body.len {
            let ks = find(body[pos..], "<Key>");
            if ks < 0 { break; }
            let k_start = pos + ks + 5;
            let ke = find(body[k_start..], "</Key>");
            if ke < 0 { break; }
            let key_s = body[k_start..k_start + ke];
            pos = k_start + ke + 6;
            var sz: i64 = 0;
            let ss = find(body[pos..], "<Size>");
            let next_k = find(body[pos..], "<Key>");
            if ss >= 0 && (next_k < 0 || ss < next_k) {
                let s_start = pos + ss + 6;
                let se = find(body[s_start..], "</Size>");
                if se >= 0 {
                    let sv, ok = parse_int(body[s_start..s_start + se]);
                    if ok { sz = sv; }
                    pos = s_start + se + 7;
                }
            }
            if key_s.len > 0 {
                keys_out.push(kboot_ddd::clip(key_s, 255));
                sizes_out.push(sz);
            }
        }
        cont_tok.clear();
        if find(body, "<IsTruncated>true</IsTruncated>") >= 0 {
            let ts = find(body, "<NextContinuationToken>");
            if ts >= 0 {
                let t_start = ts + 23;
                let te = find(body[t_start..], "</NextContinuationToken>");
                if te > 0 { cont_tok.append(body[t_start..t_start + te]); }
            }
        }
        if cont_tok.len == 0 { break; }
    }
    return kboot_ddd::ok_err();
}
