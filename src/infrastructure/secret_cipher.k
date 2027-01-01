// Infrastructure: Authenticated Secret Encryption-at-Rest (Pure K)
// Format: k3s:enc:v1:<key_id>:<32-hex-nonce>:<hex-ciphertext>:<64-hex-hmac>
// Uses SHA-256 CTR keystream + Encrypt-then-MAC HMAC-SHA256 with constant-time verify.

namespace secret_cipher;

import std;
import os;
import kboot_ddd;
import kboot_auth;
import crypto_tls;

let MAX_SECRET_BYTES: i64 = 1048576;
let ENVELOPE_PREFIX: const u8[:] = "k3s:enc:v1:";
let ENVELOPE_V2_PREFIX: const u8[:] = "k3s:enc:v2:";
let PLAIN_PREFIX: const u8[:] = "k3s:plain:v1:";

// Default to ChaCha20-Poly1305 AEAD+AAD (k3s:enc:v2); opt back into v1 only if explicitly requested.
fn use_aead_v2() -> bool {
    var mode: u8[>..] = [];
    if env("K3S_SECRET_CIPHER", mode) && (mode[..] == "v1" || mode[..] == "legacy-v1") {
        return false;
    }
    return true;
}

var g_reject_v1: bool = false;

fn set_reject_v1(reject: bool) {
    g_reject_v1 = reject;
}

fn reject_v1_enabled() -> bool {
    if g_reject_v1 { return true; }
    var v: u8[>..] = [];
    return env("K3S_SECRETS_ENCRYPTION_REJECT_V1", v) && (v[..] == "1" || v[..] == "true");
}

fn build_secret_aad(ns: const u8[:], name: const u8[:], secret_type: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, "k3s:secret:v2|", ns, "|", name, "|", secret_type);
}

fn ct_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var diff: u8 = 0;
    for i in a.len {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

fn derive_subkey(domain: const u8[:], master_key: const u8[:]) -> u8[32] {
    var msg: u8[>..] = [];
    msg.append(domain);
    msg.append(master_key);
    return kboot_auth::sha256(msg[..]);
}

fn keystream_xor(enc_key: const u8[32]&, nonce: const u8[:], input: const u8[:], out: u8[>..]&) {
    var block_idx: u64 = 0;
    var pos: i64 = 0;
    while pos < input.len {
        var ctr_in: u8[52] = [0; 52];
        for i in 32 { ctr_in[i] = enc_key[i]; }
        for i in 16 { ctr_in[32 + i] = nonce[i]; }
        ctr_in[48] = ((block_idx >> 24) & 0xFF) as! u8;
        ctr_in[49] = ((block_idx >> 16) & 0xFF) as! u8;
        ctr_in[50] = ((block_idx >> 8) & 0xFF) as! u8;
        ctr_in[51] = (block_idx & 0xFF) as! u8;
        let ks = kboot_auth::sha256(ctr_in[..]);
        var n = input.len - pos;
        if n > 32 { n = 32; }
        for i in n {
            out.push(input[pos + i] ^ ks[i]);
        }
        pos += n;
        block_idx += 1;
    }
}

fn compute_envelope_mac(mac_key: const u8[32]&, signed_part: const u8[:], mac_hex_out: u8[>..]&) {
    let tag = kboot_auth::hmac_sha256(mac_key[..], signed_part);
    kboot_auth::hex_encode(tag[..], mac_hex_out);
}

fn valid_key_id(kid: const u8[:]) -> bool {
    if kid.len == 0 || kid.len > 31 { return false; }
    for c in kid {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if !ok { return false; }
    }
    return true;
}

fn encrypt_secret(master_key: const u8[:], key_id: const u8[:],
                  plaintext: const u8[:], out: u8[>..]&, max_bytes: i64 = 1800) -> kboot_ddd::DomainError {
    if master_key.len < 16 {
        return kboot_ddd::err_invariant("weak_master_key", "encryption master key must be >= 16 bytes");
    }
    if !valid_key_id(key_id) {
        return kboot_ddd::err_validation("key_id", "invalid encryption key_id");
    }
    if plaintext.len > max_bytes {
        return kboot_ddd::err_validation("secret", str("secret payload exceeds ",max_bytes," byte limit")[..]);
    }
    var nonce: u8[16] = [0; 16];
    if !random_bytes(nonce[..]) {
        return kboot_ddd::err_infra("csprng_failed", "system CSPRNG unavailable for secret nonce");
    }
    let enc_key = derive_subkey("k3s-enc-v1:", master_key);
    let mac_key = derive_subkey("k3s-mac-v1:", master_key);

    var ct: u8[>..] = [];
    keystream_xor(enc_key, nonce[..], plaintext, ct);

    var tmp: u8[>..] = [];
    tmp.append(ENVELOPE_PREFIX);
    tmp.append(key_id);
    tmp.push(':');
    kboot_auth::hex_encode(nonce[..], tmp);
    tmp.push(':');
    kboot_auth::hex_encode(ct[..], tmp);

    var mac_hex: u8[>..] = [];
    compute_envelope_mac(mac_key, tmp[..], mac_hex);
    tmp.push(':');
    tmp.append(mac_hex[..]);

    out.clear();
    out.append(tmp[..]);
    return kboot_ddd::ok_err();
}

fn decrypt_secret(master_key: const u8[:], expected_key_id: const u8[:],
                  envelope: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    if master_key.len < 16 || !starts_with(envelope, ENVELOPE_PREFIX) {
        return kboot_ddd::err_invariant("invalid_envelope", "missing k3s:enc:v1 envelope prefix");
    }
    // Split last ':' for MAC
    var last_colon: i64 = -1;
    for i in envelope.len {
        if envelope[i] == ':' { last_colon = i; }
    }
    if last_colon <= ENVELOPE_PREFIX.len {
        return kboot_ddd::err_invariant("invalid_envelope", "malformed secret envelope");
    }
    let signed_part = envelope[..last_colon];
    let got_mac = envelope[last_colon + 1..];
    if got_mac.len != 64 {
        return kboot_ddd::err_invariant("invalid_mac", "secret MAC length invalid");
    }

    // Encrypt-then-MAC: verify MAC BEFORE touching ciphertext!
    let mac_key = derive_subkey("k3s-mac-v1:", master_key);
    var want_mac: u8[>..] = [];
    compute_envelope_mac(mac_key, signed_part, want_mac);
    if !ct_eq(got_mac, want_mac[..]) {
        return kboot_ddd::err_unauthorized("secret MAC authentication failed (tampered or wrong key)");
    }

    // Parse key_id : nonce_hex : ct_hex
    let rest = signed_part[ENVELOPE_PREFIX.len..];
    let kid, r1, ok1 = split_once(rest, ':');
    if !ok1 || !valid_key_id(kid) {
        return kboot_ddd::err_invariant("invalid_envelope", "invalid key_id in envelope");
    }
    if expected_key_id.len > 0 && kid != expected_key_id {
        return kboot_ddd::err_unauthorized("secret key_id mismatch");
    }
    let nonce_hex, ct_hex, ok2 = split_once(r1, ':');
    if !ok2 || nonce_hex.len != 32 || (ct_hex.len % 2) != 0 {
        return kboot_ddd::err_invariant("invalid_envelope", "invalid nonce or ciphertext hex");
    }
    var nonce: u8[>..] = [];
    if !kboot_auth::hex_decode(nonce_hex, nonce) || nonce.len != 16 {
        return kboot_ddd::err_invariant("invalid_envelope", "invalid nonce hex");
    }
    var ct: u8[>..] = [];
    if ct_hex.len > 0 && !kboot_auth::hex_decode(ct_hex, ct) {
        return kboot_ddd::err_invariant("invalid_envelope", "invalid ciphertext hex");
    }

    let enc_key = derive_subkey("k3s-enc-v1:", master_key);
    var pt: u8[>..] = [];
    keystream_xor(enc_key, nonce[..], ct[..], pt);
    out.clear();
    out.append(pt[..]);
    return kboot_ddd::ok_err();
}

// RFC 8439 ChaCha20-Poly1305 AEAD with Associated Data (namespace|name|type) binding.
// Format: k3s:enc:v2:<key_id>:<24-hex-nonce>:<hex-ciphertext-plus-16B-tag>
fn encrypt_secret_v2(master_key: const u8[:], key_id: const u8[:],
                     plaintext: const u8[:], aad: const u8[:],
                     out: u8[>..]&, max_bytes: i64 = 1800) -> kboot_ddd::DomainError {
    if master_key.len < 16 {
        return kboot_ddd::err_invariant("weak_master_key", "encryption master key must be >= 16 bytes");
    }
    if !valid_key_id(key_id) {
        return kboot_ddd::err_validation("key_id", "invalid encryption key_id");
    }
    if plaintext.len > max_bytes {
        return kboot_ddd::err_validation("secret", str("secret payload exceeds ", max_bytes, " byte limit")[..]);
    }
    var nonce: u8[12] = [0; 12];
    if !random_bytes(nonce[..]) {
        return kboot_ddd::err_infra("csprng_failed", "system CSPRNG unavailable for AEAD nonce");
    }
    let aead_key = derive_subkey("k3s-aead-v2:", master_key);
    var sealed: u8[>..] = [];
    if !crypto_tls::seal_message(aead_key[..], nonce[..], aad, plaintext, sealed) {
        return kboot_ddd::err_infra("aead_seal_failed", "ChaCha20-Poly1305 seal failed");
    }
    var tmp: u8[>..] = [];
    tmp.append(ENVELOPE_V2_PREFIX);
    tmp.append(key_id);
    tmp.push(':');
    kboot_auth::hex_encode(nonce[..], tmp);
    tmp.push(':');
    kboot_auth::hex_encode(sealed[..], tmp);
    out.clear();
    out.append(tmp[..]);
    return kboot_ddd::ok_err();
}

fn decrypt_secret_v2(master_key: const u8[:], expected_key_id: const u8[:],
                     envelope: const u8[:], aad: const u8[:],
                     out: u8[>..]&) -> kboot_ddd::DomainError {
    if master_key.len < 16 || !starts_with(envelope, ENVELOPE_V2_PREFIX) {
        return kboot_ddd::err_invariant("invalid_envelope", "missing k3s:enc:v2 envelope prefix");
    }
    let rest = envelope[ENVELOPE_V2_PREFIX.len..];
    let kid, r1, ok1 = split_once(rest, ':');
    if !ok1 || !valid_key_id(kid) {
        return kboot_ddd::err_invariant("invalid_envelope", "invalid key_id in v2 envelope");
    }
    if expected_key_id.len > 0 && kid != expected_key_id {
        return kboot_ddd::err_unauthorized("secret key_id mismatch");
    }
    let nonce_hex, sealed_hex, ok2 = split_once(r1, ':');
    if !ok2 || nonce_hex.len != 24 || sealed_hex.len < 32 || (sealed_hex.len % 2) != 0 {
        return kboot_ddd::err_invariant("invalid_envelope", "invalid v2 nonce or AEAD payload hex");
    }
    var nonce: u8[>..] = [];
    if !kboot_auth::hex_decode(nonce_hex, nonce) || nonce.len != 12 {
        return kboot_ddd::err_invariant("invalid_envelope", "invalid v2 nonce hex");
    }
    var sealed: u8[>..] = [];
    if !kboot_auth::hex_decode(sealed_hex, sealed) || sealed.len < 16 {
        return kboot_ddd::err_invariant("invalid_envelope", "invalid v2 AEAD ciphertext hex");
    }
    let aead_key = derive_subkey("k3s-aead-v2:", master_key);
    var pt: u8[>..] = [];
    if !crypto_tls::open_message(aead_key[..], nonce[..], aad, sealed[..], pt) {
        return kboot_ddd::err_unauthorized("secret AEAD+AAD authentication failed (tampered, wrong key, or namespace/name mismatch)");
    }
    out.clear();
    out.append(pt[..]);
    return kboot_ddd::ok_err();
}

// Multi-key decrypt for zero-downtime key rotation: tries primary key, then optional previous key.
// Transparently supports k3s:enc:v2: (ChaCha20-Poly1305 AEAD+AAD), legacy k3s:enc:v1:, and k3s:plain:v1:.
fn decrypt_secret_with_fallback(primary_key: const u8[:], primary_kid: const u8[:],
                                prev_key: const u8[:], prev_kid: const u8[:],
                                envelope: const u8[:], out: u8[>..]&,
                                aad: const u8[:] = "") -> kboot_ddd::DomainError {
    if starts_with(envelope, PLAIN_PREFIX) {
        out.clear();
        out.append(envelope[PLAIN_PREFIX.len..]);
        return kboot_ddd::ok_err();
    }
    if starts_with(envelope, ENVELOPE_V2_PREFIX) {
        let e1 = decrypt_secret_v2(primary_key, primary_kid, envelope, aad, out);
        if !kboot_ddd::is_err(e1) { return e1; }
        if prev_key.len >= 16 {
            return decrypt_secret_v2(prev_key, prev_kid, envelope, aad, out);
        }
        return e1;
    }
    if reject_v1_enabled() {
        return kboot_ddd::err_unauthorized("legacy k3s:enc:v1 secret envelopes are rejected (--secrets-encryption-reject-v1)");
    }
    let e1 = decrypt_secret(primary_key, primary_kid, envelope, out);
    if !kboot_ddd::is_err(e1) { return e1; }
    if prev_key.len >= 16 {
        return decrypt_secret(prev_key, prev_kid, envelope, out);
    }
    return e1;
}

// One invocation owns one store. Publish the immutable wrapping context
// before worker startup. All subsequent access is read-only.
// Never put a key path or a KEK in SQLite.
struct KeyContext {
    wrapping: u8[..32] = "",
    prev_wrapping: u8[..32] = "",
    kek_id: u8[..16] = "",
    configured: bool = false,
}
var g_key_context = KeyContext { .. };
let WRAPPED_PREFIX: const u8[:] = "k3s:dek:v1:";

fn load_kek_file(path: const u8[:], wrapping_out: u8[..32]&) -> bool {
    let mode = stat_mode(path,false);
    let size = stat_size(path,false);
    if stat_kind(path,false) != 1 || (mode != 384 && mode != 256) || (size != 64 && size != 65) { return false; }
    var raw: u8[>..] = []; var key: u8[>..] = [];
    if !read_file(path,raw) || raw.len != size || (size == 65 && raw[64] != 10) ||
       !kboot_auth::hex_decode(raw[..64],key) || key.len != 32 { return false; }
    let derived = kboot_auth::hmac_sha256(key[..],"k3s:dek-wrap:v1");
    wrapping_out = kboot_ddd::clip(derived[..],32);
    return wrapping_out.len == 32;
}

fn configure_keys_with_prev(path: const u8[:], prev_path: const u8[:]) -> bool {
    if g_key_context.configured { return false; }
    var ctx = KeyContext { configured: true, .. };
    if path.len > 0 {
        if !load_kek_file(path, ctx.wrapping) { return false; }
        let id_raw = kboot_auth::hmac_sha256(ctx.wrapping[..], "k3s:kek-id:v1");
        var id_hex: u8[>..] = [];
        kboot_auth::hex_encode(id_raw[..8], id_hex);
        ctx.kek_id = kboot_ddd::clip(id_hex[..], 16);
        if prev_path.len > 0 {
            if !load_kek_file(prev_path, ctx.prev_wrapping) { return false; }
        }
    }
    g_key_context = ctx;
    return true;
}

fn configure_keys(path: const u8[:]) -> bool {
    var prev_path: u8[>..] = [];
    let _ = env("K3S_SECRETS_PREV_KEY_FILE", prev_path);
    return configure_keys_with_prev(path, prev_path[..]);
}

fn kek_fingerprint(out: u8[>..]&) {
    out.clear();
    let ctx = g_key_context;
    if ctx.kek_id.len > 0 { out.append(ctx.kek_id[..]); }
}

fn external_keys() -> bool {
    let ctx = g_key_context;
    return ctx.wrapping.len != 0;
}

fn store_key(kid: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let ctx = g_key_context;
    if ctx.wrapping.len == 0 { out.append(key); return true; }
    if key.len == 0 { return kid.len == 0; }
    if key.len != 64 || !valid_key_id(kid) { return false; }
    var wrapped: u8[>..] = [];
    let err = encrypt_secret(ctx.wrapping[..],kid,key,wrapped,64);
    if kboot_ddd::is_err(err) { return false; }
    out.append(WRAPPED_PREFIX);
    out.append(wrapped[..]);
    return true;
}

fn open_key(kid: const u8[:], stored: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let ctx = g_key_context;
    if ctx.wrapping.len == 0 {
        if stored.len > 127 || starts_with(stored,WRAPPED_PREFIX) { return false; }
        out.append(stored);
        return true;
    }
    if stored.len == 0 { return kid.len == 0; }
    if !valid_key_id(kid) || !starts_with(stored,WRAPPED_PREFIX) || stored.len > 320 { return false; }
    let err = decrypt_secret(ctx.wrapping[..],kid,stored[WRAPPED_PREFIX.len..],out);
    if !kboot_ddd::is_err(err) && out.len == 64 { return true; }
    if ctx.prev_wrapping.len == 32 {
        out.clear();
        let err2 = decrypt_secret(ctx.prev_wrapping[..],kid,stored[WRAPPED_PREFIX.len..],out);
        return !kboot_ddd::is_err(err2) && out.len == 64;
    }
    return false;
}
