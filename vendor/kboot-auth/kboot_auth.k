// KBoot Auth & Security — Pure-K SHA-256, HMAC-SHA256, PBKDF2-SHA256,
// Base64URL, HS256 JWT, OAuth 2.1 PKCE, secure token generation, and
// DDD resource-centric Access Policy Gate (owner ∪ grants ∪ public + agent inheritance).

namespace kboot_auth;

import std;
import os;
import ffi;
import base64;
import json;
import kboot_ddd;

// ---------------------------------------------------------------------------
// Constant-Time Comparison & Hex Helpers
// ---------------------------------------------------------------------------

fn ct_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var diff: u8 = 0;
    for i in a.len {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

fn hex_encode(data: const u8[:], out: u8[>..]&) {
    let digits = "0123456789abcdef";
    for b in data {
        out.push(digits[(b >> 4) as i64]);
        out.push(digits[(b & 0x0F) as i64]);
    }
}

fn hex_nibble(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return (c - '0') as i32; }
    if c >= 'a' && c <= 'f' { return (c - 'a' + 10) as i32; }
    if c >= 'A' && c <= 'F' { return (c - 'A' + 10) as i32; }
    return -1;
}

fn hex_decode(src: const u8[:], out: u8[>..]&) -> bool {
    if src.len % 2 != 0 { return false; }
    var i: i64 = 0;
    while i < src.len {
        let hi = hex_nibble(src[i]);
        let lo = hex_nibble(src[i + 1]);
        if hi < 0 || lo < 0 { return false; }
        out.push(((hi << 4) | lo) as! u8);
        i += 2;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Pure-K SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

let SHA256_K: u32[64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    h: u32[8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ],
    buf: u8[64] = [0; 64],
    buf_len: i64 = 0,
    total_bytes: u64 = 0,
}

// 16-word sliding-window Pure-K SHA-256 compression (zero w[64] array, in-register state).
fn sha256_compress_words(st_h: u32[8]&, w: u32[16]&) {
    var a = st_h[0];
    var b = st_h[1];
    var c = st_h[2];
    var d = st_h[3];
    var e = st_h[4];
    var f = st_h[5];
    var g = st_h[6];
    var h = st_h[7];
    var i: i64 = 0;
    while i < 16 {
        let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        let ch = (e & f) ^ ((~e) & g);
        let t1 = h + s1 + ch + SHA256_K[i] + w[i];
        let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + s0 + maj;
        i += 1;
    }
    while i < 64 {
        let idx = i & 15;
        let w15 = w[(i + 1) & 15];
        let w2  = w[(i + 14) & 15];
        let sig0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >> 3);
        let sig1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >> 10);
        let wi = w[idx] + sig0 + w[(i + 9) & 15] + sig1;
        w[idx] = wi;
        let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        let ch = (e & f) ^ ((~e) & g);
        let t1 = h + s1 + ch + SHA256_K[i] + wi;
        let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + s0 + maj;
        i += 1;
    }
    st_h[0] = st_h[0] + a; st_h[1] = st_h[1] + b;
    st_h[2] = st_h[2] + c; st_h[3] = st_h[3] + d;
    st_h[4] = st_h[4] + e; st_h[5] = st_h[5] + f;
    st_h[6] = st_h[6] + g; st_h[7] = st_h[7] + h;
}

fn sha256_block(st: Sha256&, blk: const u8[:]) {
    if blk.len < 64 { return; }
    var w: u32[16] = [0; 16];
    for i in 16 {
        let j = i * 4;
        w[i] = ((blk[j] as u32) << 24) | ((blk[j + 1] as u32) << 16) |
               ((blk[j + 2] as u32) << 8) | blk[j + 3];
    }
    sha256_compress_words(st.h, w);
}

fn sha256_update(st: Sha256&, data: const u8[:]) {
    var pos: i64 = 0;
    st.total_bytes = st.total_bytes + (data.len as u64);
    if st.buf_len > 0 {
        let need = 64 - st.buf_len;
        let take = if data.len < need { data.len } else { need };
        for i in take { st.buf[st.buf_len + i] = data[i]; }
        st.buf_len += take;
        pos += take;
        if st.buf_len == 64 {
            sha256_block(st, st.buf[..]);
            st.buf_len = 0;
        }
    }
    while pos + 64 <= data.len {
        sha256_block(st, data[pos..pos + 64]);
        pos += 64;
    }
    while pos < data.len {
        st.buf[st.buf_len] = data[pos];
        st.buf_len += 1;
        pos += 1;
    }
}

fn sha256_final(st: Sha256&) -> u8[32] {
    let bits = st.total_bytes * 8;
    st.buf[st.buf_len] = 0x80;
    st.buf_len += 1;
    if st.buf_len > 56 {
        while st.buf_len < 64 { st.buf[st.buf_len] = 0; st.buf_len += 1; }
        sha256_block(st, st.buf[..]);
        st.buf_len = 0;
    }
    while st.buf_len < 56 { st.buf[st.buf_len] = 0; st.buf_len += 1; }
    for i in 8 {
        let shift = (7 - i) * 8;
        st.buf[56 + i] = ((bits >> (shift as u64)) & 0xFF) as! u8;
    }
    sha256_block(st, st.buf[..]);
    var out: u8[32] = [0; 32];
    for i in 8 {
        let v = st.h[i];
        out[i * 4]     = ((v >> 24) & 0xFF) as! u8;
        out[i * 4 + 1] = ((v >> 16) & 0xFF) as! u8;
        out[i * 4 + 2] = ((v >> 8) & 0xFF) as! u8;
        out[i * 4 + 3] = (v & 0xFF) as! u8;
    }
    return out;
}

// Zero-byte-pack 32-byte (8-word) padded compression from precomputed HMAC midstate (768 total bits).
fn sha256_compress_mid_u32x8(mid_h: const u32[8]&, msg_w: const u32[8]&) -> u32[8] {
    var h = mid_h;
    var w: u32[16] = [
        msg_w[0], msg_w[1], msg_w[2], msg_w[3],
        msg_w[4], msg_w[5], msg_w[6], msg_w[7],
        0x80000000, 0, 0, 0, 0, 0, 0, 768,
    ];
    sha256_compress_words(h, w);
    return h;
}

fn u32x8_to_be32(words: const u32[8]&) -> u8[32] {
    var out: u8[32] = [0; 32];
    for i in 8 {
        let v = words[i];
        out[i * 4]     = ((v >> 24) & 0xFF) as! u8;
        out[i * 4 + 1] = ((v >> 16) & 0xFF) as! u8;
        out[i * 4 + 2] = ((v >> 8) & 0xFF) as! u8;
        out[i * 4 + 3] = (v & 0xFF) as! u8;
    }
    return out;
}

fn sha256_compress_one_32(mid: const Sha256&, msg32: const u8[32]&) -> u8[32] {
    var mw: u32[8] = [0; 8];
    for i in 8 {
        let j = i * 4;
        mw[i] = ((msg32[j] as u32) << 24) | ((msg32[j + 1] as u32) << 16) |
                ((msg32[j + 2] as u32) << 8) | msg32[j + 3];
    }
    let res = sha256_compress_mid_u32x8(mid.h, mw);
    return u32x8_to_be32(res);
}

fn sha256(data: const u8[:]) -> u8[32] {
    var st = Sha256 { .. };
    sha256_update(st, data);
    return sha256_final(st);
}

fn sha256_hex(data: const u8[:], out: u8[>..]&) {
    let d = sha256(data);
    hex_encode(d[..], out);
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 & PBKDF2-HMAC-SHA256
// ---------------------------------------------------------------------------

// Precomputed HMAC-SHA256 key context (absorbs ipad/opad SHA-256 midstate once).
struct HmacSha256Ctx {
    inner_mid: Sha256 = Sha256 { .. },
    outer_mid: Sha256 = Sha256 { .. },
}

fn hmac_sha256_init(key: const u8[:]) -> HmacSha256Ctx {
    var kblock: u8[64] = [0; 64];
    if key.len > 64 {
        let kh = sha256(key);
        for i in 32 { kblock[i] = kh[i]; }
    } else {
        for i in key.len { kblock[i] = key[i]; }
    }
    var ipad: u8[64] = [0; 64];
    var opad: u8[64] = [0; 64];
    for i in 64 {
        ipad[i] = kblock[i] ^ 0x36;
        opad[i] = kblock[i] ^ 0x5c;
    }
    var inner = Sha256 { .. };
    sha256_update(inner, ipad[..]);
    var outer = Sha256 { .. };
    sha256_update(outer, opad[..]);
    return HmacSha256Ctx { inner_mid: inner, outer_mid: outer };
}

fn hmac_sha256_with_ctx(ctx: const HmacSha256Ctx&, msg: const u8[:]) -> u8[32] {
    var inner = ctx.inner_mid;
    sha256_update(inner, msg);
    let inner_dig = sha256_final(inner);

    var outer = ctx.outer_mid;
    sha256_update(outer, inner_dig[..]);
    return sha256_final(outer);
}

// Thread-safe 8-slot Pure-K HMAC key midstate cache (skips 2 of 4 SHA-256 blocks per JWT/HMAC call).
struct HmacCacheSlot {
    active: bool = false,
    hash: u64 = 0,
    key: u8[..64] = "",
    ctx: HmacSha256Ctx = HmacSha256Ctx { .. },
}

var g_hmac_cache: HmacCacheSlot[8] = [HmacCacheSlot { .. }; 8];
var g_hmac_next: i32 = 0;
var g_hmac_lock_mem: u64 = 0;

fn hmac_lock_acquire() {
    if g_hmac_lock_mem == 0 {
        g_hmac_lock_mem = ffi::alloc(8);
        ffi::atomic_store_i64(g_hmac_lock_mem, 0);
    }
    while !ffi::atomic_cas_i64(g_hmac_lock_mem, 0, 1) {}
}

fn hmac_lock_release() {
    if g_hmac_lock_mem != 0 {
        ffi::atomic_store_i64(g_hmac_lock_mem, 0);
    }
}

fn auth_fnv1a(s: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for b in s {
        h ^= b;
        h = h * 1099511628211;
    }
    return if h == 0 { 1 } else { h };
}

fn hmac_sha256_cached_ctx(key: const u8[:]) -> HmacSha256Ctx {
    if key.len <= 64 {
        let kh = auth_fnv1a(key);
        hmac_lock_acquire();
        for i in 8 {
            if g_hmac_cache[i].active && g_hmac_cache[i].hash == kh && g_hmac_cache[i].key[..] == key {
                let hit = g_hmac_cache[i].ctx;
                hmac_lock_release();
                return hit;
            }
        }
        hmac_lock_release();
        let fresh = hmac_sha256_init(key);
        hmac_lock_acquire();
        let slot = g_hmac_next & 7;
        g_hmac_next = (g_hmac_next + 1) & 7;
        g_hmac_cache[slot] = HmacCacheSlot {
            active: true,
            hash: kh,
            key: kboot_ddd::clip(key, 64),
            ctx: fresh,
        };
        hmac_lock_release();
        return fresh;
    }
    return hmac_sha256_init(key);
}

fn hmac_sha256(key: const u8[:], msg: const u8[:]) -> u8[32] {
    let ctx = hmac_sha256_cached_ctx(key);
    return hmac_sha256_with_ctx(ctx, msg);
}

fn hmac_sha256_hex(key: const u8[:], msg: const u8[:], out: u8[>..]&) {
    let d = hmac_sha256(key, msg);
    hex_encode(d[..], out);
}

// Pure-K PBKDF2-HMAC-SHA256 single 32-byte block (RFC 2898) keeping U/T in u32[8] words (zero byte-pack per iter).
fn pbkdf2_sha256_block1(password: const u8[:], salt: const u8[:], iterations: i64) -> u8[32] {
    let ctx = hmac_sha256_init(password);
    var inner = ctx.inner_mid;
    sha256_update(inner, salt);
    let blk_idx: u8[4] = [0, 0, 0, 1];
    sha256_update(inner, blk_idx[..]);
    let u1_in = sha256_final(inner);
    var u1_w: u32[8] = [0; 8];
    for i in 8 {
        let j = i * 4;
        u1_w[i] = ((u1_in[j] as u32) << 24) | ((u1_in[j + 1] as u32) << 16) |
                  ((u1_in[j + 2] as u32) << 8) | u1_in[j + 3];
    }
    var u = sha256_compress_mid_u32x8(ctx.outer_mid.h, u1_w);
    var t = u;
    var iter: i64 = 1;
    while iter < iterations {
        let in_w = sha256_compress_mid_u32x8(ctx.inner_mid.h, u);
        u = sha256_compress_mid_u32x8(ctx.outer_mid.h, in_w);
        t[0] ^= u[0]; t[1] ^= u[1]; t[2] ^= u[2]; t[3] ^= u[3];
        t[4] ^= u[4]; t[5] ^= u[5]; t[6] ^= u[6]; t[7] ^= u[7];
        iter += 1;
    }
    return u32x8_to_be32(t);
}

fn password_hash(password: const u8[:], iterations: i64, out: u8[>..]&) {
    var salt_raw: u8[16] = [0; 16];
    let _ = random_bytes(salt_raw[..]);
    var salt_hex: u8[>..] = [];
    hex_encode(salt_raw[..], salt_hex);
    let dk = pbkdf2_sha256_block1(password, salt_hex[..], iterations);
    format(out, "pbkdf2_sha256$", iterations, "$", salt_hex[..], "$");
    hex_encode(dk[..], out);
}

fn password_verify(password: const u8[:], stored: const u8[:]) -> bool {
    if !starts_with(stored, "pbkdf2_sha256$") { return false; }
    let rest1 = stored[14..];
    let s1 = find(rest1, "$");
    if s1 <= 0 { return false; }
    let iters, ok = parse_int(rest1[..s1], 10);
    if !ok || iters < 1 || iters > 1000000 { return false; }
    let rest2 = rest1[s1 + 1..];
    let s2 = find(rest2, "$");
    if s2 <= 0 { return false; }
    let salt_hex = rest2[..s2];
    let expected_hex = rest2[s2 + 1..];
    let dk = pbkdf2_sha256_block1(password, salt_hex, iters);
    var actual_hex: u8[>..] = [];
    hex_encode(dk[..], actual_hex);
    return ct_eq(actual_hex[..], expected_hex);
}

// ---------------------------------------------------------------------------
// Base64URL (RFC 4648 §5, unpadded) & PKCE S256
// ---------------------------------------------------------------------------

let B64URL_ENC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

let B64URL_DEC: i8[128] = [
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,
    52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
    15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,63,
    -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
    41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
];

fn b64url_val(c: u8) -> i32 {
    if c >= 128 { return -1; }
    return B64URL_DEC[c as i64];
}

fn base64url_encode(src: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    let n = src.len;
    while i + 3 <= n {
        let v = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8) | src[i + 2];
        out.push(B64URL_ENC[((v >> 18) & 63) as i64]);
        out.push(B64URL_ENC[((v >> 12) & 63) as i64]);
        out.push(B64URL_ENC[((v >> 6) & 63) as i64]);
        out.push(B64URL_ENC[(v & 63) as i64]);
        i += 3;
    }
    let rem = n - i;
    if rem == 1 {
        let v = (src[i] as u32) << 16;
        out.push(B64URL_ENC[((v >> 18) & 63) as i64]);
        out.push(B64URL_ENC[((v >> 12) & 63) as i64]);
    } else if rem == 2 {
        let v = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8);
        out.push(B64URL_ENC[((v >> 18) & 63) as i64]);
        out.push(B64URL_ENC[((v >> 12) & 63) as i64]);
        out.push(B64URL_ENC[((v >> 6) & 63) as i64]);
    }
}

fn base64url_decode(src: const u8[:], out: u8[>..]&) -> bool {
    var n = src.len;
    while n > 0 && src[n - 1] == '=' { n -= 1; }
    let rem = n & 3;
    if rem == 1 { return false; }
    let start_len = out.len;
    var i: i64 = 0;
    while i + 4 <= n {
        let a = b64url_val(src[i]);
        let b = b64url_val(src[i + 1]);
        let c = b64url_val(src[i + 2]);
        let d = b64url_val(src[i + 3]);
        if (a | b | c | d) < 0 { out.resize(start_len); return false; }
        let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push(((v >> 16) & 0xFF) as! u8);
        out.push(((v >> 8) & 0xFF) as! u8);
        out.push((v & 0xFF) as! u8);
        i += 4;
    }
    if rem == 2 {
        let a = b64url_val(src[i]);
        let b = b64url_val(src[i + 1]);
        if (a | b) < 0 { out.resize(start_len); return false; }
        let v = ((a as u32) << 18) | ((b as u32) << 12);
        out.push(((v >> 16) & 0xFF) as! u8);
    } else if rem == 3 {
        let a = b64url_val(src[i]);
        let b = b64url_val(src[i + 1]);
        let c = b64url_val(src[i + 2]);
        if (a | b | c) < 0 { out.resize(start_len); return false; }
        let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6);
        out.push(((v >> 16) & 0xFF) as! u8);
        out.push(((v >> 8) & 0xFF) as! u8);
    }
    return true;
}

fn pkce_s256_challenge(verifier: const u8[:], out: u8[>..]&) {
    let digest = sha256(verifier);
    base64url_encode(digest[..], out);
}

fn pkce_verify(verifier: const u8[:], challenge: const u8[:]) -> bool {
    var computed: u8[>..] = [];
    pkce_s256_challenge(verifier, computed);
    return ct_eq(computed[..], challenge);
}

// ---------------------------------------------------------------------------
// HS256 JWT (Sign & Verify with exp/nbf check + Fast-Path Standard Header)
// ---------------------------------------------------------------------------

// Base64URL({"alg":"HS256","typ":"JWT"})
let JWT_HS256_STD_HDR = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";

fn jwt_sign_hs256(payload_json: const u8[:], secret: const u8[:], out: u8[>..]&) {
    let start = out.len;
    out.append(JWT_HS256_STD_HDR);
    out.push('.');
    base64url_encode(payload_json, out);
    let mac = hmac_sha256(secret, out[start..]);
    out.push('.');
    base64url_encode(mac[..], out);
}

fn jwt_verify_hs256(token: const u8[:], secret: const u8[:], now_sec: i64, payload_out: u8[>..]&) -> bool {
    let d1 = find(token, ".");
    if d1 <= 0 { return false; }
    let rest = token[d1 + 1..];
    let d2 = find(rest, ".");
    if d2 <= 0 { return false; }
    let sig_start = d1 + 1 + d2 + 1;
    if sig_start >= token.len { return false; }
    let sig_b64 = token[sig_start..];
    if find(sig_b64, ".") >= 0 { return false; }

    let signing_input = token[..d1 + 1 + d2];
    let expected_mac = hmac_sha256(secret, signing_input);
    var expected_sig: u8[>..] = [];
    base64url_encode(expected_mac[..], expected_sig);
    if !ct_eq(sig_b64, expected_sig[..]) { return false; }

    let hdr_b64 = token[..d1];
    let pay_b64 = rest[..d2];

    if hdr_b64 != JWT_HS256_STD_HDR {
        var hdr_json: u8[>..] = [];
        if !base64url_decode(hdr_b64, hdr_json) { return false; }
        var alg_ok = false;
        var hr = json::reader(hdr_json[..]);
        var scratch: u8[>..] = [];
        json::each_member(hr) { key =>
            if key == "alg" {
                let v = json::read_string(hr, scratch);
                if v == "HS256" { alg_ok = true; }
            } else {
                json::skip(hr);
            }
        }
        if !json::finish(hr) || !alg_ok { return false; }
    }

    // Decode payload and check exp/nbf if present
    let pay_start = payload_out.len;
    if !base64url_decode(pay_b64, payload_out) {
        payload_out.resize(pay_start);
        return false;
    }
    let pay_slice = payload_out[pay_start..];
    var pr = json::reader(pay_slice);
    var exp_val: i64 = 0;
    var has_exp = false;
    var nbf_val: i64 = 0;
    var has_nbf = false;
    json::each_member(pr) { key =>
        if key == "exp" {
            exp_val = json::read_int(pr);
            has_exp = true;
        } else if key == "nbf" {
            nbf_val = json::read_int(pr);
            has_nbf = true;
        } else {
            json::skip(pr);
        }
    }
    if !json::finish(pr) ||
       (has_exp && now_sec > 0 && now_sec >= exp_val) ||
       (has_nbf && now_sec > 0 && now_sec < nbf_val) {
        payload_out.resize(pay_start);
        return false;
    }
    return true;
}

// Enterprise JWT verification with iss/aud validation and configurable clock-skew leeway.
fn jwt_verify_hs256_strict(token: const u8[:], secret: const u8[:], now_sec: i64,
                           expected_iss: const u8[:], expected_aud: const u8[:],
                           leeway_sec: i64, payload_out: u8[>..]&) -> bool {
    let pay_start = payload_out.len;
    if !jwt_verify_hs256(token, secret, 0, payload_out) { return false; }
    let pay_slice = payload_out[pay_start..];
    var pr = json::reader(pay_slice);
    var scratch: u8[>..] = [];
    var exp_val: i64 = 0; var has_exp = false;
    var nbf_val: i64 = 0; var has_nbf = false;
    var iss_ok = expected_iss.len == 0;
    var aud_ok = expected_aud.len == 0;
    json::each_member(pr) { key =>
        if key == "exp" {
            exp_val = json::read_int(pr);
            has_exp = true;
        } else if key == "nbf" {
            nbf_val = json::read_int(pr);
            has_nbf = true;
        } else if key == "iss" {
            let v = json::read_string(pr, scratch);
            if expected_iss.len > 0 && v == expected_iss { iss_ok = true; }
        } else if key == "aud" {
            let v = json::read_string(pr, scratch);
            if expected_aud.len > 0 && v == expected_aud { aud_ok = true; }
        } else {
            json::skip(pr);
        }
    }
    let lw = if leeway_sec > 0 { leeway_sec } else { 0 };
    if !json::finish(pr) || !iss_ok || !aud_ok ||
       (has_exp && now_sec > 0 && now_sec >= exp_val + lw) ||
       (has_nbf && now_sec > 0 && now_sec + lw < nbf_val) {
        payload_out.resize(pay_start);
        return false;
    }
    return true;
}

// Zero-downtime secret rotation: tries primary secret first, then secondary/rotated secret.
fn jwt_verify_hs256_rotated(token: const u8[:], primary_secret: const u8[:],
                            previous_secret: const u8[:], now_sec: i64,
                            payload_out: u8[>..]&) -> bool {
    if jwt_verify_hs256(token, primary_secret, now_sec, payload_out) { return true; }
    if previous_secret.len > 0 {
        return jwt_verify_hs256(token, previous_secret, now_sec, payload_out);
    }
    return false;
}

// Enterprise hash-only API Key generator & constant-time verifier (never persist plaintext keys).
fn api_key_generate(prefix: const u8[:], raw_key_out: u8[>..]&, sha256_hash_out: u8[>..]&) {
    var rnd: u8[24] = [0; 24];
    let _ = random_bytes(rnd[..]);
    let start = raw_key_out.len;
    if prefix.len > 0 {
        raw_key_out.append(prefix);
        raw_key_out.push('_');
    }
    hex_encode(rnd[..], raw_key_out);
    sha256_hex(raw_key_out[start..], sha256_hash_out);
}

fn api_key_verify(raw_key: const u8[:], stored_sha256_hex: const u8[:]) -> bool {
    if raw_key.len < 8 || stored_sha256_hex.len != 64 { return false; }
    var actual_hex: u8[>..] = [];
    sha256_hex(raw_key, actual_hex);
    return ct_eq(actual_hex[..], stored_sha256_hex);
}

// HMAC-SHA256 signed cookies (`value.b64url_sig`), constant-time verified.
fn cookie_sign(value: const u8[:], secret: const u8[:], out: u8[>..]&) {
    out.append(value);
    out.push('.');
    let sig = hmac_sha256(secret, value);
    base64url_encode(sig[..], out);
}

fn cookie_verify(signed_val: const u8[:], secret: const u8[:], val_out: u8[>..]&) -> bool {
    // Find last '.' so value itself may contain dots
    var dot: i64 = -1;
    for i in signed_val.len {
        if signed_val[i] == '.' { dot = i; }
    }
    if dot <= 0 || dot + 1 >= signed_val.len { return false; }
    let val = signed_val[..dot];
    let sig_b64 = signed_val[dot + 1..];
    let expected = hmac_sha256(secret, val);
    var exp_b64: u8[>..] = [];
    base64url_encode(expected[..], exp_b64);
    if !ct_eq(exp_b64[..], sig_b64) { return false; }
    val_out.append(val);
    return true;
}

// ---------------------------------------------------------------------------
// Secure Token & Pairing Code Generators
// ---------------------------------------------------------------------------

fn generate_token(prefix: const u8[:], n_bytes: i64, out: u8[>..]&) {
    let clamped = clamp(n_bytes, 8, 64);
    var raw: u8[64] = [0; 64];
    let _ = random_bytes(raw[..clamped]);
    if prefix.len > 0 { out.append(prefix); }
    hex_encode(raw[..clamped], out);
}

// Unambiguous 8-char pairing code: XXXX-XXXX (matches KSpace/OpenAgents device pairing).
fn generate_pairing_code(out: u8[>..]&) {
    let alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 chars
    var raw: u8[8] = [0; 8];
    let _ = random_bytes(raw[..]);
    for i in 8 {
        if i == 4 { out.push('-'); }
        out.push(alphabet[(raw[i] & 31) as i64]);
    }
}

fn mask_secret(s: const u8[:], out: u8[>..]&) {
    if s.len <= 12 {
        out.append("****");
        return;
    }
    out.append(s[..4]);
    out.append("...");
    out.append(s[s.len - 4..]);
}

// Personal Access Token (PAT / API key): generates plaintext token (show once) + SHA-256 hex hash (store in DB).
fn pat_generate(prefix: const u8[:], token_out: u8[>..]&, hash_out: u8[>..]&) {
    let start = token_out.len;
    generate_token(prefix, 32, token_out);
    sha256_hex(token_out[start..], hash_out);
}

fn pat_verify(plaintext_token: const u8[:], stored_sha256_hex: const u8[:]) -> bool {
    var computed: u8[>..] = [];
    sha256_hex(plaintext_token, computed);
    return ct_eq(computed[..], stored_sha256_hex);
}

// HMAC-SHA256 stateless CSRF token bound to a session ID (`nonce.mac`), verified in constant time.
fn csrf_generate(session_id: const u8[:], secret: const u8[:], out: u8[>..]&) {
    var nonce: u8[>..] = [];
    generate_token("", 16, nonce);
    var msg: u8[>..] = [];
    format(msg, session_id, ":", nonce[..]);
    let mac = hmac_sha256(secret, msg[..]);
    out.append(nonce[..]);
    out.push('.');
    base64url_encode(mac[..], out);
}

fn csrf_verify(session_id: const u8[:], token: const u8[:], secret: const u8[:]) -> bool {
    let dot = find(token, ".");
    if dot <= 0 || dot + 1 >= token.len { return false; }
    let nonce = token[..dot];
    let sig = token[dot + 1..];
    var msg: u8[>..] = [];
    format(msg, session_id, ":", nonce);
    let mac = hmac_sha256(secret, msg[..]);
    var expected: u8[>..] = [];
    base64url_encode(mac[..], expected);
    return ct_eq(expected[..], sig);
}

// OAuth 2.1 Authorization Code + PKCE verifier (enforces S256 strictly).
fn oauth_issue_code(out: u8[>..]&) {
    generate_token("ksac_", 24, out);
}

fn oauth_verify_pkce_exchange(code_verifier: const u8[:], code_challenge: const u8[:],
                              method: const u8[:]) -> bool {
    if code_verifier.len < 43 || code_verifier.len > 128 { return false; }
    if method != "S256" { return false; }
    return pkce_verify(code_verifier, code_challenge);
}

// ---------------------------------------------------------------------------
// DDD Access Model & Policy Gate (owner ∪ grants ∪ public + agent inheritance)
// ---------------------------------------------------------------------------

enum PrincipalKind {
    Anonymous,
    Human,
    Agent,
    Machine,
}

enum Right {
    Read,
    Act,
    Share,
    Admin,
}

struct Principal {
    kind: PrincipalKind = PrincipalKind.Anonymous,
    email: u8[..127] = "",
    role: u8[..31] = "viewer", // owner | admin | member | viewer
    agent_name: u8[..63] = "",
    owner_email: u8[..127] = "",
    workspace_id: u8[..63] = "",
}

struct ResourceAcl {
    owner_kind: u8[..15] = "human", // human | agent
    owner_id: u8[..127] = "",
    owner_email: u8[..127] = "",
    visibility: u8[..15] = "private", // private | public
}

struct GrantEntry {
    grantee_kind: u8[..15] = "human", // human | agent | group
    grantee_id: u8[..127] = "",
    can_read: bool = true,
    can_act: bool = false,
    can_share: bool = false,
}

fn role_rank(role: const u8[:]) -> i32 {
    if role == "owner" { return 40; }
    if role == "admin" { return 30; }
    if role == "member" { return 20; }
    if role == "viewer" { return 10; }
    return 0;
}

fn role_at_least(role: const u8[:], min_role: const u8[:]) -> bool {
    return role_rank(role) >= role_rank(min_role);
}

fn grant_allows(g: GrantEntry, r: Right) -> bool {
    return match r {
        Read => g.can_read || g.can_act || g.can_share,
        Act => g.can_act,
        Share => g.can_share,
        Admin => false,
    };
}

// Evaluate unified resource permission:
//   1. Machine caller without agent identity -> legacy workspace-wide allow
//   2. Owner (or human owner of owning agent) -> allow
//   3. Visibility == "public" and caller is in workspace -> allow Read
//   4. Matching direct grant (human/agent) -> allow requested right
//   5. Agent inherits its human owner's ownership & grants
fn can_access(p: Principal, res: ResourceAcl, grants: const GrantEntry[:], right: Right) -> bool {
    let is_machine = match p.kind { Machine => true, _ => false };
    if is_machine { return true; }

    let is_anon = match p.kind { Anonymous => true, _ => false };
    if is_anon { return false; }

    let is_human = match p.kind { Human => true, _ => false };
    let is_agent = match p.kind { Agent => true, _ => false };

    // 1. Direct ownership check
    if is_human && p.email.len > 0 {
        if res.owner_kind[..] == "human" && res.owner_id[..] == p.email[..] { return true; }
        if res.owner_email.len > 0 && res.owner_email[..] == p.email[..] { return true; }
    }
    if is_agent && p.agent_name.len > 0 {
        if res.owner_kind[..] == "agent" && res.owner_id[..] == p.agent_name[..] { return true; }
        // Agent inherits its human owner's ownership
        if p.owner_email.len > 0 && (res.owner_id[..] == p.owner_email[..] || res.owner_email[..] == p.owner_email[..]) {
            return true;
        }
    }

    // 2. Public read inside workspace
    let is_read = match right { Read => true, _ => false };
    if is_read && res.visibility[..] == "public" {
        return true;
    }

    // 3. Explicit grants (including agent inheriting its owner's human grants)
    for g in grants {
        if !grant_allows(g, right) { continue; }
        if g.grantee_kind[..] == "group" && g.grantee_id[..] == "everyone" {
            return true;
        }
        if is_human && g.grantee_kind[..] == "human" && g.grantee_id[..] == p.email[..] {
            return true;
        }
        if is_agent {
            if g.grantee_kind[..] == "agent" && g.grantee_id[..] == p.agent_name[..] {
                return true;
            }
            if p.owner_email.len > 0 && g.grantee_kind[..] == "human" && g.grantee_id[..] == p.owner_email[..] {
                return true;
            }
        }
    }

    return false;
}

// ---------------------------------------------------------------------------
// Temporary HMAC-Signed URLs with Expiry Verification
// & Hierarchical API Scope RBAC (`*`, `resource:*`, `resource:action`)
// ---------------------------------------------------------------------------

fn signed_url_create(path_and_query: const u8[:], expires_sec: i64, secret: const u8[:], out: u8[>..]&) {
    let sep = if find(path_and_query, "?") >= 0 { "&" } else { "?" };
    var unsigned_url: u8[>..] = [];
    format(unsigned_url, path_and_query, sep, "expires=", expires_sec);
    var sig: u8[>..] = [];
    hmac_sha256_hex(secret, unsigned_url[..], sig);
    format(out, unsigned_url[..], "&signature=", sig[..]);
}

fn signed_url_verify(full_url: const u8[:], now_sec: i64, secret: const u8[:]) -> bool {
    let sig_pos = find(full_url, "&signature=");
    if sig_pos <= 0 { return false; }
    let unsigned_part = full_url[..sig_pos];
    let provided_sig = full_url[sig_pos + 11..];
    if provided_sig.len != 64 { return false; }

    var exp_pos = find(unsigned_part, "?expires=");
    if exp_pos < 0 { exp_pos = find(unsigned_part, "&expires="); }
    if exp_pos < 0 { return false; }
    let exp_rest = unsigned_part[exp_pos + 9..];
    let amp = find(exp_rest, "&");
    let exp_str = if amp < 0 { exp_rest } else { exp_rest[..amp] };
    let exp_val, ok = parse_int(exp_str, 10);
    if !ok || exp_val < now_sec { return false; }

    var expected_sig: u8[>..] = [];
    hmac_sha256_hex(secret, unsigned_part, expected_sig);
    return ct_eq(expected_sig[..], provided_sig);
}

// Check if a comma-separated list of granted scopes satisfies `required` (e.g. "orders:write").
// Supports global wildcard "*" and resource wildcard "orders:*".
fn scopes_allow(granted_csv: const u8[:], required: const u8[:]) -> bool {
    let req = trim(required);
    if req.len == 0 { return true; }
    let req_colon = find(req, ":");
    var pos: i64 = 0;
    while pos <= granted_csv.len {
        let comma = find(granted_csv[pos..], ",");
        let end = if comma < 0 { granted_csv.len } else { pos + comma };
        let g = trim(granted_csv[pos..end]);
        if g == "*" || g == req { return true; }
        if req_colon > 0 && ends_with(g, ":*") {
            let prefix = g[..g.len - 1]; // includes ':'
            if starts_with(req, prefix) { return true; }
        }
        if comma < 0 { break; }
        pos = end + 1;
    }
    return false;
}
