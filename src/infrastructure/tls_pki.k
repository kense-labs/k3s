// Infrastructure Layer: 100% Pure-K ECDSA P-256 X.509v3 PKI, TLS 1.3 Client,
// SQLite WAL Online Snapshots (`VACUUM INTO`), POSIX Filesystem & Signals.
// Zero C files, zero OpenSSL dependency.

namespace tls_pki;

import std;
import os;
import net;
import base64;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import crypto_tls;
import src.infrastructure.secret_cipher;

// ---------------------------------------------------------------------------
// 1. OS Signals & Filesystem Helpers (Pure K via stdlib/os.k)
// ---------------------------------------------------------------------------

fn install_signals() {
    install_cancel_handlers();
}

fn shutdown_requested() -> bool {
    return is_cancelled();
}

fn mkdir_p(path: const u8[:]) -> bool {
    if path.len == 0 { return false; }
    var cur: u8[>..] = [];
    for i in path.len {
        let ch = path[i];
        cur.push(ch);
        if ch == '/' && i > 0 {
            let _ = make_dir(cur[..]);
        }
    }
    return make_dir(cur[..]);
}

fn read_file_text(path: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    return read_file(path, out);
}

fn read_file_b64(path: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var raw: u8[>..] = [];
    if !read_file(path, raw) { return false; }
    base64::encode(out, raw[..]);
    return true;
}

fn write_file_text(path: const u8[:], data: const u8[:]) -> bool {
    return write_file(path, data);
}

// Atomically publish a secret file with 0600 permissions BEFORE any secret bytes are written,
// and fsync(fd) + rename + fsync(dir) for power-loss durability (Raft term/vote & private keys).
fn write_secret_file_atomic(path: const u8[:], data: const u8[:]) -> bool {
    var rnd: u8[8] = [0; 8];
    var hex: u8[>..] = [];
    if !random_bytes(rnd[..]) { return false; }
    kboot_auth::hex_encode(rnd[..], hex);
    let tmp = str(path, ".sec.", hex[..]);
    if !write_file(tmp[..], "") { return false; }
    if !chmod(tmp[..], 384) {
        let _ = delete_file(tmp[..]);
        return false;
    }
    // tmp already exists with mode 0600, so write_file_atomic fchmod's its new fd to 0600 BEFORE writing bytes and calls fsync(fd)+fsync(dir).
    if !write_file_atomic(tmp[..], data) || !rename_file(tmp[..], path) {
        let _ = delete_file(tmp[..]);
        return false;
    }
    return true;
}

fn append_file_text(path: const u8[:], data: const u8[:]) -> bool {
    return append_file(path, data);
}

// ---------------------------------------------------------------------------
// 2. Crash-Consistent SQLite Online Snapshot (`VACUUM INTO`, Pure SQL / Zero C)
// ---------------------------------------------------------------------------

// Only for private VACUUM output or the offline restore target. Never
// ignore a WAL on the live source. immutable=1 avoids creating new sidecars
// during validation, including when the platform defaults to persistent WAL.
fn snapshot_keys_match(path: const u8[:]) -> bool {
    for suffix in ["-wal","-shm","-journal"] {
        if stat_kind(str(path,suffix)[..],false) != 0 { return false; }
    }
    var absolute: u8[>..] = [];
    if !realpath(path,absolute) { return false; }
    var uri: u8[>..] = []; uri.append("file:");
    let hex = "0123456789ABCDEF";
    for c in absolute {
        if c == '%' || c == '?' || c == '#' {
            uri.push('%'); uri.push(hex[c >> 4]); uri.push(hex[c & 15]);
        } else { uri.push(c); }
    }
    uri.append("?immutable=1"); uri.push(0);
    let readonly_uri: i32 = 65;
    var reader: u64 = 0;
    defer { if reader != 0 { let _ = kboot_orm::raw_sqlite3_close_v2(reader); } }
    if kboot_orm::raw_sqlite3_open_v2(uri[0],reader,readonly_uri,0) != kboot_orm::SQLITE_OK { return false; }
    let schema = "SELECT COUNT(*) FROM sqlite_master WHERE name='k3s_enc_state'";
    var check: u64 = 0;
    if kboot_orm::raw_sqlite3_prepare_v2(reader,schema[0],schema.len as! i32,check,0) != kboot_orm::SQLITE_OK { return false; }
    defer { let _ = kboot_orm::raw_sqlite3_finalize(check); }
    if kboot_orm::sqlite_step(check) != kboot_orm::SQLITE_ROW { return false; }
    if kboot_orm::sqlite_col_int(check,0) == 0 { return !secret_cipher::external_keys(); }
    let query = "SELECT enabled,primary_key_id,primary_key,prev_key_id,prev_key FROM k3s_enc_state WHERE id=1";
    var st: u64 = 0;
    if kboot_orm::raw_sqlite3_prepare_v2(reader,query[0],query.len as! i32,st,0) != kboot_orm::SQLITE_OK { return false; }
    defer { let _ = kboot_orm::raw_sqlite3_finalize(st); }
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return false; }
    var kid: u8[>..] = []; var key: u8[>..] = []; var prev_id: u8[>..] = []; var prev: u8[>..] = [];
    kboot_orm::stmt_text(st,1,kid); kboot_orm::stmt_text(st,2,key);
    kboot_orm::stmt_text(st,3,prev_id); kboot_orm::stmt_text(st,4,prev);
    var plain: u8[>..] = [];
    return (!secret_cipher::external_keys() || kboot_orm::sqlite_col_int(st,0) == 1) &&
           secret_cipher::open_key(kid[..],key[..],plain) && plain.len >= 16 &&
           secret_cipher::open_key(prev_id[..],prev[..],plain);
}

fn sqlite_snapshot(src_db: const u8[:], dst_file: const u8[:], saving: bool = false) -> kboot_ddd::DomainError {
    if src_db.len == 0 || dst_file.len == 0 || !file_exists(src_db) {
        return kboot_ddd::err_infra("snapshot_failed", "source database does not exist");
    }
    var src: u8[>..] = []; var dst: u8[>..] = [];
    if stat_size(src_db,true) <= 0 || !realpath(src_db,src) {
        return kboot_ddd::err_validation("snapshot","source database is empty or inaccessible");
    }
    if (realpath(dst_file,dst) && src[..] == dst[..]) || file_exists(str(dst_file,"-wal")[..]) ||
       file_exists(str(dst_file,"-shm")[..]) || file_exists(str(dst_file,"-journal")[..]) {
        return kboot_ddd::err_validation("snapshot","target must be separate and have no SQLite sidecars");
    }
    var db, oerr = kboot_orm::db_open_sqlite(src_db,true);
    if kboot_ddd::is_err(oerr) {
        return kboot_ddd::err_infra("snapshot_failed", "failed to open source sqlite database");
    }
    // Some SQLite builds cannot reopen a quiescent WAL database read-only
    // after the last connection has removed its sidecars. Only on save, let
    // SQLite establish those files through an existing-file, query-only
    // connection. VACUUM still uses the read-only handle and observes the WAL.
    var wal_reader: u64 = 0;
    defer { if wal_reader != 0 { let _ = kboot_orm::raw_sqlite3_close_v2(wal_reader); } }
    // Close the read-only connection first so SQLite can retire idle WAL files.
    defer kboot_orm::db_close(db);
    var detail: u8[>..] = [];
    let cant_open: i32 = 14;
    if saving && kboot_orm::sqlite_exec_raw(db.handle,"SELECT count(*) FROM sqlite_master",detail) == cant_open {
        let read_write_existing: i32 = 2;
        src.push(0);
        let query = "PRAGMA query_only=ON; SELECT count(*) FROM sqlite_master;\0";
        if kboot_orm::raw_sqlite3_open_v2(src[0],wal_reader,read_write_existing,0) != kboot_orm::SQLITE_OK ||
           kboot_orm::raw_sqlite3_exec(wal_reader,query[0],0,0,0) != kboot_orm::SQLITE_OK {
            return kboot_ddd::err_infra("snapshot_failed","failed opening SQLite WAL sidecars");
        }
    }

    return publish_snapshot(db,dst_file,saving);
}

fn publish_snapshot(db: const kboot_orm::Db&, dst_file: const u8[:], saving: bool = false,
                    migrating: bool = false) -> kboot_ddd::DomainError {
    var nonce: u8[16] = [0;16];
    if !random_bytes(nonce[..]) { return kboot_ddd::err_infra("snapshot_failed","cannot allocate snapshot name"); }
    var tag: u8[>..] = [];
    kboot_auth::hex_encode(nonce[..],tag);
    let tmp_dst = str(dst_file, ".",tag[..],".tmp");

    var sql: u8[>..] = [];
    sql.append("VACUUM INTO '");
    for i in tmp_dst.len {
        let c = tmp_dst[i];
        if c == '\'' { sql.push('\''); }
        sql.push(c);
    }
    sql.push('\'');

    let eerr = kboot_orm::db_exec(db, sql[..]);
    if kboot_ddd::is_err(eerr) {
        let _ = delete_file(tmp_dst[..]);
        return kboot_ddd::err_infra("snapshot_failed", "SQLite online VACUUM INTO snapshot failed");
    }
    if (migrating && stat_kind(dst_file,false) != 0) || !snapshot_keys_match(tmp_dst[..]) || (saving && file_exists(dst_file) &&
       stat_size(dst_file,true) > 0 && !snapshot_keys_match(dst_file)) {
        let _ = delete_file(tmp_dst[..]);
        return kboot_ddd::err_infra("snapshot_failed","snapshot Secret key verification failed");
    }
    for suffix in ["-wal","-shm","-journal"] {
        if stat_kind(str(dst_file,suffix)[..],false) != 0 {
            let _ = delete_file(tmp_dst[..]);
            return kboot_ddd::err_validation("snapshot","target must have no SQLite sidecars");
        }
    }
    if !chmod(tmp_dst[..],384) || !rename_file(tmp_dst[..], dst_file) {
        let _ = delete_file(tmp_dst[..]);
        return kboot_ddd::err_infra("snapshot_failed", "failed atomically replacing target sqlite database");
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 3. PEM / DER Helpers & Pure-K X.509v3 ECDSA P-256 Certificate Generator
// ---------------------------------------------------------------------------

fn pem_encode(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    var b64: u8[>..] = [];
    base64::encode(b64, der);
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var pos: i64 = 0;
    while pos < b64.len {
        let take = if b64.len - pos > 64 { 64 } else { b64.len - pos };
        out.append(b64[pos..pos + take]);
        out.push('\n');
        pos += take;
    }
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
}

fn pem_decode_tagged(pem: const u8[:], begin_tag: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let start = find(pem, begin_tag);
    if start < 0 { return false; }
    let hdr_end = find(pem[start..], "\n");
    if hdr_end < 0 { return false; }
    let body_start = start + hdr_end + 1;
    let footer = find(pem[body_start..], "-----END ");
    if footer < 0 { return false; }
    var clean: u8[>..] = [];
    for i in footer {
        let c = pem[body_start + i];
        if c != '\r' && c != '\n' && c != ' ' && c != '\t' {
            clean.push(c);
        }
    }
    let ok = base64::decode(out, clean[..]);
    return ok && out.len > 0;
}

fn pem_decode(pem: const u8[:], out: u8[>..]&) -> bool {
    if pem_decode_tagged(pem, "-----BEGIN CERTIFICATE-----", out) { return true; }
    if pem_decode_tagged(pem, "-----BEGIN EC PRIVATE KEY-----", out) { return true; }
    return pem_decode_tagged(pem, "-----BEGIN ", out);
}

// Decode a Kubernetes base64-encoded caBundle (PEM certificate or raw DER) into DER bytes.
fn decode_ca_bundle_b64(b64: const u8[:], der_out: u8[>..]&) -> bool {
    der_out.clear();
    if b64.len < 8 { return false; }
    var raw: u8[>..] = [];
    if !base64::decode(raw, b64) || raw.len == 0 { return false; }
    if pem_decode_tagged(raw[..], "-----BEGIN CERTIFICATE-----", der_out) {
        return der_out.len > 64;
    }
    if raw[0] == 0x30 && raw.len > 64 {
        der_out.append(raw[..]);
        return true;
    }
    return false;
}

// Format Unix epoch seconds into X.509 UTCTime (`YYMMDDHHMMSSZ`, valid for 1950..2049).
fn format_utctime(epoch_sec: i64, out: u8[>..]&) {
    out.clear();
    let clamped = if epoch_sec < 1704067200 { 1704067200 } else if epoch_sec > 2524607999 { 2524607999 } else { epoch_sec };
    let days = clamped / 86400;
    let rem = clamped % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Civil date from Unix days (Howard Hinnant algorithm)
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    var y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + (if mp < 10 { 3 } else { -9 });
    if m <= 2 { y += 1; }
    let yy = y % 100;
    let vals: i64[6] = [yy, m, d, hour, min, sec];
    for v in vals {
        out.push(('0' + (v / 10) % 10) as! u8);
        out.push(('0' + (v % 10)) as! u8);
    }
    out.push('Z');
}

fn der_len(out: u8[>..]&, n: i64) {
    if n < 128 {
        out.push(n as! u8);
    } else if n < 256 {
        out.push(0x81);
        out.push(n as! u8);
    } else {
        out.push(0x82);
        out.push(((n >> 8) & 0xff) as! u8);
        out.push((n & 0xff) as! u8);
    }
}

fn der_wrap(tag: u8, body: const u8[:], out: u8[>..]&) {
    out.push(tag);
    der_len(out, body.len);
    out.append(body);
}

fn der_oid(bytes: const u8[:], out: u8[>..]&) {
    der_wrap(0x06, bytes, out);
}

fn der_rdn(oid_bytes: const u8[:], val: const u8[:], out: u8[>..]&) {
    var atv_body: u8[>..] = [];
    der_oid(oid_bytes, atv_body);
    der_wrap(0x0c, val, atv_body); // UTF8String
    var atv: u8[>..] = [];
    der_wrap(0x30, atv_body[..], atv);
    der_wrap(0x31, atv[..], out);
}

fn der_name(cn: const u8[:], org: const u8[:], out: u8[>..]&) {
    var body: u8[>..] = [];
    let oid_o: u8[3] = [0x55, 0x04, 0x0a];
    let oid_cn: u8[3] = [0x55, 0x04, 0x03];
    if org.len > 0 { der_rdn(oid_o[..], org, body); }
    der_rdn(oid_cn[..], cn, body);
    der_wrap(0x30, body[..], out);
}

fn der_ext(oid_bytes: const u8[:], critical: bool, val_bytes: const u8[:], out: u8[>..]&) {
    var body: u8[>..] = [];
    der_oid(oid_bytes, body);
    if critical {
        let ctrue: u8[3] = [0x01, 0x01, 0xff];
        body.append(ctrue[..]);
    }
    der_wrap(0x04, val_bytes, body); // OCTET STRING
    der_wrap(0x30, body[..], out);
}

fn parse_ipv4(s: const u8[:], out: u8[:]) -> bool {
    if out.len != 4 || s.len < 7 || s.len > 15 { return false; }
    var oct: i64 = 0;
    var val: i64 = 0;
    var digits: i64 = 0;
    for i in s.len {
        let c = s[i];
        if c == '.' {
            if digits == 0 || val > 255 || oct >= 3 { return false; }
            out[oct] = val as! u8;
            oct += 1;
            val = 0;
            digits = 0;
        } else if c >= '0' && c <= '9' {
            val = val * 10 + (c - '0');
            digits += 1;
            if digits > 3 { return false; }
        } else {
            return false;
        }
    }
    if digits == 0 || val > 255 || oct != 3 { return false; }
    out[3] = val as! u8;
    return true;
}

fn extract_ca_ski(ca_exts: const u8[:], ski_out: u8[>..]&) -> bool {
    ski_out.clear();
    if ca_exts.len < 11 { return false; }
    for i in ca_exts.len - 10 {
        if ca_exts[i] == 0x06 && ca_exts[i+1] == 0x03 && ca_exts[i+2] == 0x55 &&
           ca_exts[i+3] == 0x1d && ca_exts[i+4] == 0x0e {
            var p = i + 5;
            if p + 3 < ca_exts.len && ca_exts[p] == 0x01 && ca_exts[p+1] == 0x01 { p += 3; }
            if p + 4 >= ca_exts.len || ca_exts[p] != 0x04 { continue; }
            let outer_len = ca_exts[p+1] as i64;
            if outer_len < 3 || outer_len > 70 || p + 2 + outer_len > ca_exts.len { continue; }
            if ca_exts[p+2] != 0x04 { continue; }
            let inner_len = ca_exts[p+3] as i64;
            if inner_len < 1 || inner_len > 64 || inner_len + 2 != outer_len { continue; }
            ski_out.append(ca_exts[p+4..p+4+inner_len]);
            return true;
        }
    }
    return false;
}

// Build & sign a real X.509v3 ECDSA P-256 certificate in DER format.
// kind: 0 = Root CA, 1 = API Server Leaf, 2 = mTLS Client Leaf.
fn build_x509_p256(subj_cn: const u8[:], subj_org: const u8[:],
                   issuer_cn: const u8[:], issuer_org: const u8[:],
                   subj_pub65: const u8[:],
                   signer_sec1: const u8[:],
                   kind: i32, extra_san: const u8[:],
                   out_der: u8[>..]&,
                   issuer_der: const u8[:] = "",
                   issuer_ski: const u8[:] = "") -> bool {
    out_der.clear();
    if subj_pub65.len != 65 || signer_sec1.len != 121 { return false; }

    var tbs_body: u8[>..] = [];
    // [0] EXPLICIT Version = v3 (2)
    let v3: u8[5] = [0xa0, 0x03, 0x02, 0x01, 0x02];
    tbs_body.append(v3[..]);

    // SerialNumber: positive 8-byte random integer
    var ser_raw: u8[8] = [0; 8];
    if !random_bytes(ser_raw[..]) { return false; }
    ser_raw[0] = (ser_raw[0] & 0x7f) | 0x01; // positive, non-zero MSB
    der_wrap(0x02, ser_raw[..], tbs_body);

    // SignatureAlgorithm: ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    let sig_alg: u8[12] = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    tbs_body.append(sig_alg[..]);

    // Issuer (preserve exact CA Subject DN DER bytes when signing with an existing/custom CA)
    if issuer_der.len > 0 {
        der_wrap(0x30, issuer_der, tbs_body);
    } else {
        der_name(issuer_cn, issuer_org, tbs_body);
    }

    // Validity: dynamic UTCTime from wall clock (CA: -1d..+10y, Leaf: -5m..+1y)
    let now_s = kboot_ddd::now_sec();
    let nb_s = if kind == 0 { now_s - 86400 } else { now_s - 300 };
    let na_s = if kind == 0 { now_s + 315360000 } else { now_s + 31536000 };
    var nb_str: u8[>..] = [];
    var na_str: u8[>..] = [];
    format_utctime(nb_s, nb_str);
    format_utctime(na_s, na_str);
    var val_body: u8[>..] = [];
    der_wrap(0x17, nb_str[..], val_body);
    der_wrap(0x17, na_str[..], val_body);
    der_wrap(0x30, val_body[..], tbs_body);

    // Subject
    der_name(subj_cn, subj_org, tbs_body);

    // SubjectPublicKeyInfo (EC prime256v1)
    let spki_hdr: u8[26] = [
        0x30, 0x59,
        0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00,
    ];
    tbs_body.append(spki_hdr[..]);
    tbs_body.append(subj_pub65);

    // Extensions [3] EXPLICIT SEQUENCE
    var exts_body: u8[>..] = [];
    let oid_bc: u8[3] = [0x55, 0x1d, 0x13];  // BasicConstraints
    let oid_ku: u8[3] = [0x55, 0x1d, 0x0f];  // KeyUsage
    let oid_eku: u8[3] = [0x55, 0x1d, 0x25]; // ExtKeyUsage
    let oid_san: u8[3] = [0x55, 0x1d, 0x11]; // SubjectAltName

    // Match issuer and subject by the same SHA-256 public key identifier.
    let oid_ski: u8[3] = [0x55, 0x1d, 0x0e];
    let oid_aki: u8[3] = [0x55, 0x1d, 0x23];
    let subject = kboot_auth::sha256(subj_pub65);
    var ski: u8[>..] = [];
    der_wrap(0x04, subject[..], ski);
    der_ext(oid_ski[..], false, ski[..], exts_body);
    if kind != 0 {
        var key_id: u8[>..] = []; var aki: u8[>..] = [];
        if issuer_ski.len > 0 {
            der_wrap(0x80, issuer_ski, key_id);
        } else {
            let issuer = kboot_auth::sha256(signer_sec1[56..121]);
            der_wrap(0x80, issuer[..], key_id);
        }
        der_wrap(0x30, key_id[..], aki);
        der_ext(oid_aki[..], false, aki[..], exts_body);
    }

    if kind == 0 {
        // CA:TRUE
        let bc_ca: u8[5] = [0x30, 0x03, 0x01, 0x01, 0xff];
        der_ext(oid_bc[..], true, bc_ca[..], exts_body);
        // KeyUsage: keyCertSign(5) | cRLSign(6) -> bit string 03 02 01 06
        let ku_ca: u8[4] = [0x03, 0x02, 0x01, 0x06];
        der_ext(oid_ku[..], true, ku_ca[..], exts_body);
    } else if kind == 1 {
        // Server leaf
        let bc_leaf: u8[2] = [0x30, 0x00];
        der_ext(oid_bc[..], true, bc_leaf[..], exts_body);
        // KeyUsage: digitalSignature(0) -> 03 02 07 80
        let ku_leaf: u8[4] = [0x03, 0x02, 0x07, 0x80];
        der_ext(oid_ku[..], true, ku_leaf[..], exts_body);
        // EKU: serverAuth (1.3.6.1.5.5.7.3.1)
        let eku_srv: u8[12] = [0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
        der_ext(oid_eku[..], false, eku_srv[..], exts_body);

        // SAN: DNS:localhost, DNS:kubernetes, DNS:kubernetes.default, DNS:kubernetes.default.svc, DNS:kubernetes.default.svc.cluster.local, IP:127.0.0.1, IP:10.43.0.1 + extra_san
        var san_list: u8[>..] = [];
        der_wrap(0x82, "localhost", san_list);
        der_wrap(0x82, "kubernetes", san_list);
        der_wrap(0x82, "kubernetes.default", san_list);
        der_wrap(0x82, "kubernetes.default.svc", san_list);
        der_wrap(0x82, "kubernetes.default.svc.cluster.local", san_list);
        let ip127: u8[4] = [127, 0, 0, 1];
        der_wrap(0x87, ip127[..], san_list);
        let ip_k8s: u8[4] = [10, 43, 0, 1];
        der_wrap(0x87, ip_k8s[..], san_list);
        if extra_san.len > 0 {
            var pos: i64 = 0;
            while pos < extra_san.len {
                var end = pos;
                while end < extra_san.len && extra_san[end] != ',' { end += 1; }
                let item = extra_san[pos..end];
                if starts_with(item, "DNS:") && item.len > 4 {
                    der_wrap(0x82, item[4..], san_list);
                } else if starts_with(item, "IP:") && item.len > 3 {
                    var ipb: u8[4] = [0; 4];
                    if parse_ipv4(item[3..], ipb[..]) {
                        der_wrap(0x87, ipb[..], san_list);
                    }
                }
                pos = end + 1;
            }
        }
        var san_seq: u8[>..] = [];
        der_wrap(0x30, san_list[..], san_seq);
        der_ext(oid_san[..], false, san_seq[..], exts_body);
    } else {
        // mTLS Client leaf
        let bc_leaf: u8[2] = [0x30, 0x00];
        der_ext(oid_bc[..], true, bc_leaf[..], exts_body);
        let ku_leaf: u8[4] = [0x03, 0x02, 0x07, 0x80];
        der_ext(oid_ku[..], true, ku_leaf[..], exts_body);
        // EKU: clientAuth (1.3.6.1.5.5.7.3.2)
        let eku_cli: u8[12] = [0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
        der_ext(oid_eku[..], false, eku_cli[..], exts_body);
    }

    var exts_seq: u8[>..] = [];
    der_wrap(0x30, exts_body[..], exts_seq);
    der_wrap(0xa3, exts_seq[..], tbs_body);

    var tbs_der: u8[>..] = [];
    der_wrap(0x30, tbs_body[..], tbs_der);

    var sig_der: u8[>..] = [];
    if !crypto_tls::ecdsa_sign_p256(signer_sec1[7..39], signer_sec1[56..121], tbs_der[..], sig_der) { return false; }

    var cert_body: u8[>..] = [];
    cert_body.append(tbs_der[..]);
    cert_body.append(sig_alg[..]);
    var sig_bits: u8[>..] = [];
    sig_bits.push(0);
    sig_bits.append(sig_der[..]);
    der_wrap(0x03, sig_bits[..], cert_body);

    der_wrap(0x30, cert_body[..], out_der);
    return true;
}

fn b64url_encode(data: const u8[:], out: u8[>..]&) {
    out.clear();
    var raw: u8[>..] = [];
    base64::encode(raw, data);
    for i in raw.len {
        let c = raw[i];
        if c == '=' { break; }
        else if c == '+' { out.push('-'); }
        else if c == '/' { out.push('_'); }
        else { out.push(c); }
    }
}

// Build an RFC 2986 PKCS#10 P-256 Certificate Signing Request + matching EC PRIVATE KEY PEM.
fn build_pkcs10_p256_csr(csr_der_out: u8[>..]&, key_pem_out: u8[>..]&) -> bool {
    csr_der_out.clear();
    key_pem_out.clear();
    var sec1: u8[121] = [0; 121];
    if !crypto_tls::ecdsa_generate_sec1(sec1[..]) { return false; }
    var cri_body: u8[>..] = [];
    let v0: u8[3] = [0x02, 0x01, 0x00];
    cri_body.append(v0[..]);
    let empty_seq: u8[2] = [0x30, 0x00];
    cri_body.append(empty_seq[..]);
    let spki_hdr: u8[26] = [
        0x30, 0x59, 0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00,
    ];
    cri_body.append(spki_hdr[..]);
    cri_body.append(sec1[56..121]);
    let empty_attr: u8[2] = [0xa0, 0x00];
    cri_body.append(empty_attr[..]);
    var cri_der: u8[>..] = [];
    der_wrap(0x30, cri_body[..], cri_der);
    var sig_der: u8[>..] = [];
    if !crypto_tls::ecdsa_sign_p256(sec1[7..39], sec1[56..121], cri_der[..], sig_der) { return false; }
    let sig_alg: u8[12] = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    var csr_body: u8[>..] = [];
    csr_body.append(cri_der[..]);
    csr_body.append(sig_alg[..]);
    var sig_bits: u8[>..] = [];
    sig_bits.push(0);
    sig_bits.append(sig_der[..]);
    der_wrap(0x03, sig_bits[..], csr_body);
    der_wrap(0x30, csr_body[..], csr_der_out);
    pem_encode("EC PRIVATE KEY", sec1[..], key_pem_out);
    return true;
}

// Generate a P-256 keypair + PKIX SubjectPublicKeyInfo DER + RFC 2986 PKCS#10 DER proofOfPossession CSR + EC PRIVATE KEY PEM.
fn build_p256_pod_cert_req(pod_uid: const u8[:], spki_der_out: u8[>..]&, pop_sig_out: u8[>..]&, key_pem_out: u8[>..]&) -> bool {
    let _ = pod_uid;
    spki_der_out.clear();
    pop_sig_out.clear();
    key_pem_out.clear();
    var sec1: u8[121] = [0; 121];
    if !crypto_tls::ecdsa_generate_sec1(sec1[..]) { return false; }
    let spki_hdr: u8[26] = [
        0x30, 0x59, 0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00,
    ];
    spki_der_out.append(spki_hdr[..]);
    spki_der_out.append(sec1[56..121]);
    // Build PKCS#10 CertificationRequestInfo: SEQUENCE(98) { INTEGER 0, SEQUENCE {}, SPKI(91), [0] {} }
    var cri: u8[>..] = [];
    let cri_pre: u8[7] = [0x30, 0x62, 0x02, 0x01, 0x00, 0x30, 0x00];
    cri.append(cri_pre[..]);
    cri.append(spki_der_out[..]);
    cri.push(0xa0); cri.push(0x00);
    var sig_der: u8[>..] = [];
    if !crypto_tls::ecdsa_sign_p256(sec1[7..39], sec1[56..121], cri[..], sig_der) { return false; }
    // SignatureAlgorithm: SEQUENCE { OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256) }
    let sig_alg: u8[12] = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let bs_len = 1 + sig_der.len;
    let total = cri.len + sig_alg.len + 2 + bs_len;
    pop_sig_out.push(0x30);
    if total < 128 {
        pop_sig_out.push(total as! u8);
    } else {
        pop_sig_out.push(0x81);
        pop_sig_out.push(total as! u8);
    }
    pop_sig_out.append(cri[..]);
    pop_sig_out.append(sig_alg[..]);
    pop_sig_out.push(0x03);
    pop_sig_out.push(bs_len as! u8);
    pop_sig_out.push(0x00);
    pop_sig_out.append(sig_der[..]);
    // Wrap 121-byte SEC1 P-256 key in RFC 5958 PKCS#8 PrivateKeyInfo (`-----BEGIN PRIVATE KEY-----`)
    // as required by Kubernetes PodCertificate projected volumes (KEP-4317).
    var pkcs8: u8[>..] = [];
    let p8_hdr: u8[29] = [
        0x30, 0x81, 0x93,
        0x02, 0x01, 0x00,
        0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        0x04, 0x79,
    ];
    pkcs8.append(p8_hdr[..]);
    pkcs8.append(sec1[..]);
    pem_encode("PRIVATE KEY", pkcs8[..], key_pem_out);
    return true;
}

// Sign a compact JWS ES256 token using a 121-byte P-256 SEC1 private key.
fn jwt_sign_es256(sec1_key: const u8[:], kid: const u8[:], payload_json: const u8[:], token_out: u8[>..]&) -> bool {
    token_out.clear();
    if sec1_key.len != 121 { return false; }
    var hdr_json: u8[>..] = [];
    format(hdr_json, "{\"alg\":\"ES256\",\"kid\":\"", kid, "\",\"typ\":\"JWT\"}");
    var h64: u8[>..] = []; var p64: u8[>..] = [];
    b64url_encode(hdr_json[..], h64);
    b64url_encode(payload_json, p64);
    var signing_in: u8[>..] = [];
    signing_in.append(h64[..]); signing_in.push('.'); signing_in.append(p64[..]);
    var sig_der: u8[>..] = [];
    if !crypto_tls::ecdsa_sign_p256(sec1_key[7..39], sec1_key[56..121], signing_in[..], sig_der) { return false; }
    // Parse ASN.1 DER SEQUENCE { INTEGER r, INTEGER s } into fixed 64-byte IEEE P1363 r||s
    if sig_der.len < 8 || sig_der[0] != 0x30 { return false; }
    var pos: i64 = 2;
    if (sig_der[1] & 0x80) != 0 { pos = 2 + ((sig_der[1] & 0x7f) as i64); }
    var rs: u8[64] = [0; 64];
    for comp in 2 {
        if pos + 2 > sig_der.len || sig_der[pos] != 0x02 { return false; }
        let ilen = sig_der[pos + 1] as i64;
        pos += 2;
        if pos + ilen > sig_der.len { return false; }
        var src_p = pos;
        var src_l = ilen;
        while src_l > 32 && sig_der[src_p] == 0 { src_p += 1; src_l -= 1; }
        if src_l > 32 { return false; }
        let dst_off = comp * 32 + (32 - src_l);
        for k in src_l { rs[dst_off + k] = sig_der[src_p + k]; }
        pos += ilen;
    }
    var s64: u8[>..] = [];
    b64url_encode(rs[..], s64);
    token_out.append(signing_in[..]); token_out.push('.'); token_out.append(s64[..]);
    return true;
}

fn b64url_decode(src: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var std_b64: u8[>..] = [];
    for i in src.len {
        let c = src[i];
        if c == '-' { std_b64.push('+'); }
        else if c == '_' { std_b64.push('/'); }
        else if c == '\r' || c == '\n' || c == ' ' { return false; }
        else { std_b64.push(c); }
    }
    while (std_b64.len % 4) != 0 { std_b64.push('='); }
    return base64::decode(out, std_b64[..]);
}

fn append_der_int_32(val: const u8[:], out: u8[>..]&) {
    var p: i64 = 0;
    while p < 31 && val[p] == 0 { p += 1; }
    let need_zero = (val[p] & 0x80) != 0;
    let ilen = (32 - p) + (if need_zero { 1 } else { 0 });
    out.push(0x02);
    out.push(ilen as! u8);
    if need_zero { out.push(0x00); }
    out.append(val[p..32]);
}

// Verify an ES256 compact JWS using a 121-byte P-256 SEC1 key (uses its embedded 65-byte uncompressed public key).
fn jwt_verify_es256(sec1_key: const u8[:], tok: const u8[:], now_sec: i64, claims_out: u8[>..]&) -> bool {
    claims_out.clear();
    if sec1_key.len != 121 || tok.len < 20 || tok.len > 8192 { return false; }
    let d1 = find(tok, ".");
    if d1 <= 0 || d1 + 1 >= tok.len { return false; }
    let d2_rel = find(tok[d1 + 1..], ".");
    if d2_rel <= 0 { return false; }
    let d2 = d1 + 1 + d2_rel;
    if d2 + 1 >= tok.len || find(tok[d2 + 1..], ".") >= 0 { return false; }
    var hdr_b: u8[>..] = [];
    if !b64url_decode(tok[..d1], hdr_b) || find(hdr_b[..], "\"ES256\"") < 0 { return false; }
    var sig_rs: u8[>..] = [];
    if !b64url_decode(tok[d2 + 1..], sig_rs) || sig_rs.len != 64 { return false; }
    var ints: u8[>..] = [];
    append_der_int_32(sig_rs[0..32], ints);
    append_der_int_32(sig_rs[32..64], ints);
    var der_sig: u8[>..] = [];
    der_sig.push(0x30);
    der_sig.push(ints.len as! u8);
    der_sig.append(ints[..]);
    if !crypto_tls::ecdsa_verify_p256(sec1_key[56..121], tok[..d2], der_sig[..]) { return false; }
    if !b64url_decode(tok[d1 + 1..d2], claims_out) || claims_out.len < 2 { claims_out.clear(); return false; }
    var cn: json::Node[>..] = []; var cb: u8[>..] = [];
    let root, err = json::parse(claims_out[..], cn, cb);
    if err.len != 0 || !root { claims_out.clear(); return false; }
    let exp_v, has_exp = json::as_i64(json::member(root, "exp"));
    if !has_exp || exp_v <= now_sec { claims_out.clear(); return false; }
    let nbf_v, has_nbf = json::as_i64(json::member(root, "nbf"));
    if has_nbf && nbf_v > now_sec + 60 { claims_out.clear(); return false; }
    return true;
}

fn http_path_safe(p: const u8[:]) -> bool {
    if p.len == 0 || p.len > 4096 || p[0] != '/' { return false; }
    for i in p.len {
        let c = p[i];
        if c <= 32 || c == 127 { return false; }
    }
    return true;
}

// Emit an RFC 7517 JWKS JSON document for a 65-byte uncompressed P-256 public key.
fn p256_jwk_json(pub65: const u8[:], kid: const u8[:], out: u8[>..]&) {
    out.clear();
    if pub65.len != 65 || pub65[0] != 0x04 { out.append("{\"keys\":[]}"); return; }
    var x64: u8[>..] = []; var y64: u8[>..] = [];
    b64url_encode(pub65[1..33], x64);
    b64url_encode(pub65[33..65], y64);
    format(out, "{\"keys\":[{\"use\":\"sig\",\"kty\":\"EC\",\"kid\":\"", kid,
           "\",\"crv\":\"P-256\",\"alg\":\"ES256\",\"x\":\"", x64[..], "\",\"y\":\"", y64[..], "\"}]}");
}

// Extract P-256 public key from a PEM certificate and emit an RFC 7517 JWKS JSON document.
fn export_cert_jwks_json(cert_pem_path: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if cert_pem_path.len == 0 { out.append("{\"keys\":[]}"); return false; }
    var pem: u8[>..] = []; var der: u8[>..] = [];
    if !read_file(cert_pem_path, pem) || !pem_decode(pem[..], der) {
        out.append("{\"keys\":[]}"); return false;
    }
    var t0: i64 = 0; var t1: i64 = 0;
    var sig: u8[>..] = []; var pub: u8[>..] = []; var ser: u8[>..] = []; var cn: u8[>..] = []; var org: u8[>..] = [];
    if !crypto_tls::x509_parse_p256(der[..], t0, t1, sig, pub, ser, cn, org) || pub.len != 65 {
        out.append("{\"keys\":[]}"); return false;
    }
    var kid_hex: u8[>..] = [];
    kboot_auth::sha256_hex(pub[..], kid_hex);
    let kid: const u8[:] = if kid_hex.len >= 16 { kid_hex[..16] } else { kid_hex[..] };
    p256_jwk_json(pub[..], kid, out);
    return true;
}

fn write_pem_pair(crt_path: const u8[:], key_path: const u8[:],
                  cert_der: const u8[:], key_sec1: const u8[:]) -> bool {
    var crt_pem: u8[>..] = [];
    var key_pem: u8[>..] = [];
    pem_encode("CERTIFICATE", cert_der, crt_pem);
    pem_encode("EC PRIVATE KEY", key_sec1, key_pem);
    return write_secret_file_atomic(key_path, key_pem[..]) &&
           write_file_atomic(crt_path, crt_pem[..]);
}

fn read_pair(dir: const u8[:], name: const u8[:], cert: u8[>..]&, key: u8[>..]&) -> bool {
    var cp: u8[>..] = []; var kp: u8[>..] = [];
    return read_file(str(dir,"/",name,".crt")[..],cp) && read_file(str(dir,"/",name,".key")[..],kp) &&
           pem_decode(cp[..],cert) && pem_decode(kp[..],key);
}

// Strict ASN.1 DER TLV check for BasicConstraints cA == TRUE.
// Skips optional Extension.critical BOOLEAN (01 01 ff) so CA:FALSE critical leaves never match.
fn has_basic_constraints_ca(exts: const u8[:]) -> bool {
    if exts.len < 11 { return false; }
    for i in exts.len - 10 {
        if exts[i] == 0x06 && exts[i + 1] == 0x03 && exts[i + 2] == 0x55 &&
           exts[i + 3] == 0x1d && exts[i + 4] == 0x13 {
            var p = i + 5;
            // Optional critical BOOLEAN: 01 01 <val>
            if p + 3 <= exts.len && exts[p] == 0x01 && exts[p + 1] == 0x01 { p += 3; }
            // extnValue OCTET STRING (0x04)
            if p + 2 >= exts.len || exts[p] != 0x04 { continue; }
            let oct_len = exts[p + 1] as i64;
            if oct_len < 2 || oct_len > 64 || p + 2 + oct_len > exts.len { continue; }
            let seq_p = p + 2;
            // BasicConstraints SEQUENCE (0x30)
            if exts[seq_p] != 0x30 { continue; }
            let seq_len = exts[seq_p + 1] as i64;
            if seq_len < 3 || seq_len + 2 != oct_len { return false; }
            // First element must be BOOLEAN cA = TRUE (01 01 ff)
            return exts[seq_p + 2] == 0x01 && exts[seq_p + 3] == 0x01 && exts[seq_p + 4] == 0xff;
        }
    }
    return false;
}

fn count_pem_certs(pem: const u8[:]) -> i64 {
    var count: i64 = 0;
    var pos: i64 = 0;
    let tag = "-----BEGIN CERTIFICATE-----";
    while pos < pem.len {
        let hit = find(pem[pos..], tag);
        if hit < 0 { break; }
        count += 1;
        pos += hit + tag.len;
    }
    return count;
}

fn decode_second_pem_cert(pem: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let tag = "-----BEGIN CERTIFICATE-----";
    let first = find(pem, tag);
    if first < 0 { return false; }
    let after_first = first + tag.len;
    if after_first >= pem.len { return false; }
    return pem_decode_tagged(pem[after_first..], tag, out);
}

fn read_root(dir: const u8[:], cert: u8[>..]&, key: u8[>..]&) -> bool {
    var cp: u8[>..] = []; var kp: u8[>..] = [];
    if !read_file(str(dir,"/server-ca.crt")[..],cp) || !read_file(str(dir,"/server-ca.key")[..],kp) ||
       !pem_decode_tagged(cp[..], "-----BEGIN CERTIFICATE-----", cert) ||
       !pem_decode_tagged(kp[..], "-----BEGIN EC PRIVATE KEY-----", key) { return false; }
    var t0: i64 = 0; var t1: i64 = 0;
    var sig: u8[>..] = []; var pub: u8[>..] = []; var ser: u8[>..] = [];
    var cn: u8[>..] = []; var org: u8[>..] = [];
    if !crypto_tls::x509_parse_p256(cert[..],t0,t1,sig,pub,ser,cn,org) ||
       !crypto_tls::ecdsa_matches_sec1(key[..],pub[..]) { return false; }
    var iss_der: u8[>..] = []; var sub_der: u8[>..] = [];
    var exts: u8[>..] = []; var nb: u8[>..] = []; var na: u8[>..] = [];
    let has_dn = crypto_tls::x509_extract_issuer_subject(cert[..], iss_der, sub_der, exts, nb, na);
    if !has_dn { return false; }
    if iss_der[..] != sub_der[..] {
        // Chained custom intermediate CA: must be CA:TRUE and cryptographically signed by a CA parent cert.
        if !has_basic_constraints_ca(exts[..]) { return false; }
        var parent_der: u8[>..] = [];
        if !decode_second_pem_cert(cp[..], parent_der) { return false; }
        var pt0: i64 = 0; var pt1: i64 = 0;
        var psig: u8[>..] = []; var ppub: u8[>..] = []; var pser: u8[>..] = [];
        var pcn: u8[>..] = []; var porg: u8[>..] = [];
        if !crypto_tls::x509_parse_p256(parent_der[..], pt0, pt1, psig, ppub, pser, pcn, porg) { return false; }
        var piss: u8[>..] = []; var psub: u8[>..] = []; var pexts: u8[>..] = []; var pnb: u8[>..] = []; var pna: u8[>..] = [];
        if !crypto_tls::x509_extract_issuer_subject(parent_der[..], piss, psub, pexts, pnb, pna) { return false; }
        if !has_basic_constraints_ca(pexts[..]) || psub[..] != iss_der[..] { return false; }
        return crypto_tls::ecdsa_verify_p256(ppub[..], cert[t0..t1], sig[..]);
    }
    return crypto_tls::ecdsa_verify_p256(pub[..],cert[t0..t1],sig[..]);
}

fn valid_leaf(ca: const u8[:], cert: const u8[:], key: const u8[:], client: bool) -> bool {
    var pub: u8[>..] = []; var cn: u8[>..] = []; var org: u8[>..] = [];
    return crypto_tls::x509_verify_signed_by_ca(cert,ca,client,"",pub,cn,org) &&
           crypto_tls::ecdsa_matches_sec1(key,pub[..]) &&
           (if client { cn[..] == "system:admin" && org[..] == "system:masters" }
            else { cn[..] == "k3s-apiserver" });
}

// Build both leaves before replacing any files. Only explicit CA rotation or
// bootstrap may replace the trust root. Leaf renewal always requires a valid CA.
fn issue_pki(dir: const u8[:], san: const u8[:], replace_root: bool, source: const u8[:],
             ca: u8[>..]&, srv: u8[>..]&, srv_key: u8[>..]&) -> kboot_ddd::DomainError {
    if !mkdir_p(dir) || !chmod(dir,448) {
        return kboot_ddd::err_infra("pki_failed","cannot prepare TLS directory");
    }
    ca.clear(); srv.clear(); srv_key.clear();
    var key: u8[>..] = [];
    if replace_root && source.len == 0 {
        var fresh: u8[121] = [0; 121];
        if !crypto_tls::ecdsa_generate_sec1(fresh[..]) ||
           !build_x509_p256("k3s-ca","","k3s-ca","",fresh[56..121],fresh[..],0,"",ca) {
            return kboot_ddd::err_infra("pki_failed","cannot generate cluster CA");
        }
        key.append(fresh[..]);
    } else if !read_root(source,ca,key) {
        return kboot_ddd::err_validation("ca","invalid or incomplete server-ca.crt and server-ca.key");
    }
    var ca_iss_der: u8[>..] = []; var ca_sub_der: u8[>..] = [];
    var ca_exts: u8[>..] = []; var ca_nb: u8[>..] = []; var ca_na: u8[>..] = [];
    let _ = crypto_tls::x509_extract_issuer_subject(ca[..], ca_iss_der, ca_sub_der, ca_exts, ca_nb, ca_na);
    if !has_basic_constraints_ca(ca_exts[..]) {
        return kboot_ddd::err_validation("ca","CA cannot issue k3s server and admin certificates");
    }
    var ca_ski: u8[>..] = [];
    let _ = extract_ca_ski(ca_exts[..], ca_ski);
    var server: u8[121] = [0; 121]; var admin: u8[121] = [0; 121];
    var cli: u8[>..] = [];
    if !crypto_tls::ecdsa_generate_sec1(server[..]) || !crypto_tls::ecdsa_generate_sec1(admin[..]) ||
       !build_x509_p256("k3s-apiserver","","k3s-ca","",server[56..121],key[..],1,san,srv,ca_sub_der[..],ca_ski[..]) ||
       !build_x509_p256("system:admin","system:masters","k3s-ca","",admin[56..121],key[..],2,"",cli,ca_sub_der[..],ca_ski[..]) {
        return kboot_ddd::err_infra("pki_failed","cannot issue server and admin certificates");
    }
    if source.len > 0 && (!valid_leaf(ca[..],srv[..],server[..],false) ||
                          !valid_leaf(ca[..],cli[..],admin[..],true)) {
        return kboot_ddd::err_validation("ca","CA cannot issue k3s server and admin certificates");
    }
    if replace_root {
        var src_chain: u8[>..] = [];
        let keep_chain = source.len > 0 && read_file(str(source, "/server-ca.crt")[..], src_chain) && count_pem_certs(src_chain[..]) >= 2;
        if keep_chain {
            var key_pem: u8[>..] = [];
            pem_encode("EC PRIVATE KEY", key[..], key_pem);
            if !write_file_atomic(str(dir, "/server-ca.key")[..], key_pem[..]) ||
               !chmod(str(dir, "/server-ca.key")[..], 384) ||
               !write_file_atomic(str(dir, "/server-ca.crt")[..], src_chain[..]) {
                return kboot_ddd::err_infra("pki_failed","cannot persist chained CA certificate and key files");
            }
        } else if !write_pem_pair(str(dir,"/server-ca.crt")[..],str(dir,"/server-ca.key")[..],ca[..],key[..]) {
            return kboot_ddd::err_infra("pki_failed","cannot persist certificate and key files");
        }
    }
    if !write_pem_pair(str(dir,"/serving.crt")[..],str(dir,"/serving.key")[..],srv[..],server[..]) ||
       !write_pem_pair(str(dir,"/client-admin.crt")[..],str(dir,"/client-admin.key")[..],cli[..],admin[..]) {
        return kboot_ddd::err_infra("pki_failed","cannot persist certificate and key files");
    }
    srv_key.append(server[..]);
    return kboot_ddd::ok_err();
}

fn cert_info(cert_path: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    var pem: u8[>..] = [];
    if !read_file(cert_path, pem) {
        return kboot_ddd::err_not_found("certificate", cert_path);
    }
    var der: u8[>..] = [];
    if !pem_decode(pem[..], der) {
        return kboot_ddd::err_infra("cert_parse", "invalid PEM certificate");
    }
    var t0: i64 = 0; var t1: i64 = 0;
    var sig: u8[>..] = []; var pub: u8[>..] = []; var ser: u8[>..] = [];
    var cn: u8[>..] = []; var org: u8[>..] = [];
    if !crypto_tls::x509_parse_p256(der[..], t0, t1, sig, pub, ser, cn, org) {
        return kboot_ddd::err_infra("cert_parse", "invalid X.509v3 P-256 DER certificate");
    }
    var iss_der: u8[>..] = []; var subj_der: u8[>..] = []; var exts_der: u8[>..] = [];
    var nb: u8[>..] = []; var na: u8[>..] = [];
    var iss_cn: u8[>..] = []; var iss_org: u8[>..] = [];
    if crypto_tls::x509_extract_issuer_subject(der[..], iss_der, subj_der, exts_der, nb, na) {
        crypto_tls::x509_dn_extract_cn_o(iss_der[..], iss_cn, iss_org);
    }
    format(out, "subject=CN=", cn[..]);
    if org.len > 0 { format(out, ",O=", org[..]); }
    format(out, "\nissuer=CN=", if iss_cn.len > 0 { iss_cn[..] } else { "unknown" });
    if iss_org.len > 0 { format(out, ",O=", iss_org[..]); }
    format(out, "\nserial=", ser[..], "\nalgorithm=ECDSA-P256-SHA256\nnotBefore=", if nb.len > 0 { nb[..] } else { "unknown" }, "\nnotAfter=", if na.len > 0 { na[..] } else { "unknown" }, "\n");
    return kboot_ddd::ok_err();
}

fn cert_check(tls_dir: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    var ca: u8[>..] = []; var srv: u8[>..] = []; var key: u8[>..] = [];
    if !load_pki_der(tls_dir,ca,srv,key) {
        return kboot_ddd::err_infra("pki_failed","invalid or incomplete cluster PKI");
    }
    for name in ["server-ca","serving","client-admin"] {
        format(out,"certificate ",tls_dir,"/",name,".crt is ok\n");
    }
    return kboot_ddd::ok_err();
}

fn load_pki_der(dir: const u8[:], ca: u8[>..]&, srv: u8[>..]&, key: u8[>..]&) -> bool {
    var root: u8[>..] = []; var cli: u8[>..] = []; var admin: u8[>..] = [];
    return read_root(dir,ca,root) &&
           read_pair(dir,"serving",srv,key) && valid_leaf(ca[..],srv[..],key[..],false) &&
           read_pair(dir,"client-admin",cli,admin) && valid_leaf(ca[..],cli[..],admin[..],true);
}

// ---------------------------------------------------------------------------
// 4. Pure-K Verified TLS 1.3 HTTPS Client (for Multi-Node `k3s agent`)
// ---------------------------------------------------------------------------

fn find_header_end(buf: const u8[:]) -> i64 {
    if buf.len < 4 { return -1; }
    for i in buf.len - 3 {
        if buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n' {
            return i;
        }
    }
    return -1;
}

fn parse_content_length(hdrs: const u8[:]) -> i64 {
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
                var k: i64 = 15;
                while k < line.len && (line[k] == ' ' || line[k] == '\t') { k += 1; }
                var n: i64 = 0;
                var ok = false;
                while k < line.len && line[k] >= '0' && line[k] <= '9' {
                    n = n * 10 + (line[k] - '0');
                    ok = true;
                    k += 1;
                }
                if ok { return n; }
            }
        }
        pos = end + 1;
    }
    return -1;
}

fn parse_https_url(url: const u8[:], host_out: u8[>..]&, port_out: i32&) -> bool {
    host_out.clear();
    port_out = 6443;
    var rest = url;
    if starts_with(rest, "https://") { rest = rest[8..]; }
    else if starts_with(rest, "http://") { rest = rest[7..]; port_out = 80; }
    let slash = find(rest, "/");
    if slash >= 0 { rest = rest[..slash]; }
    if rest.len == 0 { return false; }
    let col = find(rest, ":");
    if col > 0 {
        host_out.append(rest[..col]);
        let p, ok = parse_int(rest[col + 1..]);
        if !ok || p <= 0 || p > 65535 { return false; }
        port_out = p as! i32;
    } else {
        host_out.append(rest);
    }
    return host_out.len > 0;
}

fn parse_content_type(hdr: const u8[:], ct_out: u8[>..]&) {
    ct_out.clear();
    var pos: i64 = 0;
    while pos < hdr.len {
        var end = pos;
        while end < hdr.len && hdr[end] != '\n' { end += 1; }
        let line = hdr[pos..end];
        if line.len >= 13 {
            var is_ct = true;
            let pfx = "content-type:";
            for j in 13 {
                var c = line[j];
                if c >= 'A' && c <= 'Z' { c += 32; }
                if c != pfx[j] { is_ct = false; break; }
            }
            if is_ct {
                let v = trim(line[13..]);
                if v.len > 0 && v.len <= 128 { ct_out.append(v); }
                return;
            }
        }
        pos = end + 1;
    }
}

fn https_request(host: const u8[:], port: i32, ca_cert_path: const u8[:],
                 method: const u8[:], path: const u8[:], bearer: const u8[:],
                 body: const u8[:], status_out: i32&, resp_out: u8[>..]&,
                 extra_headers: const u8[:] = "", timeout_ms: i32 = 10000) -> kboot_ddd::DomainError {
    var ct_ign: u8[>..] = [];
    return https_request_with_ct(host, port, ca_cert_path, method, path, bearer, body, status_out, resp_out, ct_ign, extra_headers, timeout_ms);
}

fn https_request_with_ct(host: const u8[:], port: i32, ca_cert_path: const u8[:],
                         method: const u8[:], path: const u8[:], bearer: const u8[:],
                         body: const u8[:], status_out: i32&, resp_out: u8[>..]&,
                         ct_out: u8[>..]&,
                         extra_headers: const u8[:] = "", timeout_ms: i32 = 10000) -> kboot_ddd::DomainError {
    resp_out.clear();
    ct_out.clear();
    status_out = 0;
    if !http_path_safe(path) {
        return kboot_ddd::err_validation("path", "invalid HTTP request path");
    }
    var ca_der: u8[>..] = [];
    var alt_ca_der: u8[>..] = [];
    if ca_cert_path.len > 0 {
        var ca_pem: u8[>..] = [];
        if !read_file(ca_cert_path, ca_pem) || !pem_decode(ca_pem[..], ca_der) {
            return kboot_ddd::err_infra("https_ca", "failed loading CA certificate");
        }
        var last_sl: i64 = -1;
        for i in ca_cert_path.len { if ca_cert_path[i] == '/' { last_sl = i; } }
        if last_sl > 0 {
            let prev_p = str(ca_cert_path[..last_sl], "/prev-server-ca.crt");
            var prev_pem: u8[>..] = [];
            if file_exists(prev_p[..]) && read_file(prev_p[..], prev_pem) {
                let _ = pem_decode(prev_pem[..], alt_ca_der);
            }
        }
    }
    let eff_host: const u8[:] = if host.len > 0 { host } else { "127.0.0.1" };
    let fd = net::connect_tcp(eff_host, port, timeout_ms);
    if fd <= 0 {
        return kboot_ddd::err_infra("https_connect", "failed TCP connect to API server");
    }
    defer net::close(fd);
    let _ = net::set_timeout(fd, timeout_ms, timeout_ms);

    var ch = crypto_tls::Channel { .. };
    if !crypto_tls::tls13_client_handshake(fd, eff_host, ca_der[..], ch, alt_ca_der[..]) {
        return kboot_ddd::err_infra("https_tls", "pure-K TLS 1.3 handshake failed");
    }

    var req: u8[>..] = [];
    format(req, method, " ", path, " HTTP/1.1\r\nHost: ", eff_host, ":", port, "\r\nAccept: application/json\r\nConnection: close\r\n");
    if bearer.len > 0 {
        format(req, "Authorization: Bearer ", bearer, "\r\n");
    }
    if extra_headers.len > 0 {
        req.append(extra_headers);
    }
    if body.len > 0 {
        if find(extra_headers, "Content-Type:") < 0 {
            req.append("Content-Type: application/json\r\n");
        }
        format(req, "Content-Length: ", body.len, "\r\n");
    }
    req.append("\r\n");
    if body.len > 0 { req.append(body); }

    var off: i64 = 0;
    while off < req.len {
        let take = if req.len - off > 16384 { 16384 } else { req.len - off };
        if !crypto_tls::send(fd, ch, req[off..off + take]) {
            return kboot_ddd::err_infra("https_send", "TLS send failed");
        }
        off += take;
    }

    var raw: u8[>..] = [];
    var hdr_end: i64 = -1;
    var clen: i64 = -1;
    for _ in 65536 {
        if !crypto_tls::receive(fd, ch, raw) { break; }
        if hdr_end < 0 {
            hdr_end = find_header_end(raw[..]);
            if hdr_end >= 0 {
                clen = parse_content_length(raw[..hdr_end]);
            }
        }
        if hdr_end >= 0 && clen >= 0 && raw.len >= hdr_end + 4 + clen { break; }
    }
    if hdr_end < 0 || clen < 0 || raw.len - hdr_end - 4 != clen {
        return kboot_ddd::err_infra("https_resp", "incomplete HTTPS response");
    }
    // Parse HTTP/1.1 <status>
    let sp = find(raw[..hdr_end], " ");
    if sp > 0 && sp + 4 <= hdr_end {
        let sc, ok = parse_int(raw[sp + 1..sp + 4]);
        if ok { status_out = sc as! i32; }
    }
    parse_content_type(raw[..hdr_end], ct_out);
    resp_out.append(raw[hdr_end + 4..]);
    let _ = crypto_tls::shutdown(fd, ch);
    return kboot_ddd::ok_err();
}

// Persistent Keep-Alive TLS 1.3 HTTP/1.1 exchange for Follower->Leader forwarding workers.
// Reuses (fd, ch) across requests to the same (host, port), transparently reconnecting once on EOF/reset.
fn https_request_keepalive(fd: i64&, ch: crypto_tls::Channel&, active: bool&,
                           cur_host: u8[>..]&, cur_port: i32&, last_used_ms: i64&,
                           host: const u8[:], port: i32, ca_cert_path: const u8[:],
                           method: const u8[:], path: const u8[:], bearer: const u8[:],
                           body: const u8[:], status_out: i32&, resp_out: u8[>..]&,
                           ct_out: u8[>..]&, extra_headers: const u8[:] = "",
                           timeout_ms: i32 = 10000) -> kboot_ddd::DomainError {
    resp_out.clear();
    ct_out.clear();
    status_out = 0;
    if !http_path_safe(path) {
        return kboot_ddd::err_validation("path", "invalid HTTP request path");
    }
    let eff_host: const u8[:] = if host.len > 0 { host } else { "127.0.0.1" };
    let now_ms = kboot_ddd::now_ms();
    if active && (fd <= 0 || cur_host[..] != eff_host || cur_port != port || now_ms - last_used_ms >= 25000) {
        if fd > 0 { let _ = crypto_tls::shutdown(fd, ch); net::close(fd); }
        fd = -1;
        active = false;
    }
    var req: u8[>..] = [];
    format(req, method, " ", path, " HTTP/1.1\r\nHost: ", eff_host, ":", port, "\r\nAccept: application/json\r\nConnection: keep-alive\r\n");
    if bearer.len > 0 { format(req, "Authorization: Bearer ", bearer, "\r\n"); }
    if extra_headers.len > 0 { req.append(extra_headers); }
    if body.len > 0 {
        if find(extra_headers, "Content-Type:") < 0 { req.append("Content-Type: application/json\r\n"); }
        format(req, "Content-Length: ", body.len, "\r\n");
    }
    req.append("\r\n");
    if body.len > 0 { req.append(body); }

    for attempt in 2 {
        let reused = active && fd > 0;
        if !reused {
            var ca_der: u8[>..] = []; var alt_ca_der: u8[>..] = [];
            if ca_cert_path.len > 0 {
                var ca_pem: u8[>..] = [];
                if !read_file(ca_cert_path, ca_pem) || !pem_decode(ca_pem[..], ca_der) {
                    return kboot_ddd::err_infra("https_ca", "failed loading CA certificate");
                }
                var last_sl: i64 = -1;
                for i in ca_cert_path.len { if ca_cert_path[i] == '/' { last_sl = i; } }
                if last_sl > 0 {
                    let prev_p = str(ca_cert_path[..last_sl], "/prev-server-ca.crt");
                    var prev_pem: u8[>..] = [];
                    if file_exists(prev_p[..]) && read_file(prev_p[..], prev_pem) {
                        let _ = pem_decode(prev_pem[..], alt_ca_der);
                    }
                }
            }
            fd = net::connect_tcp(eff_host, port, timeout_ms);
            if fd <= 0 { return kboot_ddd::err_infra("https_connect", "failed TCP connect to API server"); }
            let _ = net::set_timeout(fd, timeout_ms, timeout_ms);
            ch = crypto_tls::Channel { .. };
            if !crypto_tls::tls13_client_handshake(fd, eff_host, ca_der[..], ch, alt_ca_der[..]) {
                net::close(fd); fd = -1;
                return kboot_ddd::err_infra("https_tls", "pure-K TLS 1.3 handshake failed");
            }
            cur_host.clear(); cur_host.append(eff_host);
            cur_port = port;
            active = true;
        }
        var send_ok = true;
        var off: i64 = 0;
        while off < req.len {
            let take = if req.len - off > 16384 { 16384 } else { req.len - off };
            if !crypto_tls::send(fd, ch, req[off..off + take]) { send_ok = false; break; }
            off += take;
        }
        var raw: u8[>..] = [];
        var hdr_end: i64 = -1;
        var clen: i64 = -1;
        if send_ok {
            for _ in 65536 {
                if !crypto_tls::receive(fd, ch, raw) { break; }
                if hdr_end < 0 {
                    hdr_end = find_header_end(raw[..]);
                    if hdr_end >= 0 { clen = parse_content_length(raw[..hdr_end]); }
                }
                if hdr_end >= 0 && clen >= 0 && raw.len >= hdr_end + 4 + clen { break; }
            }
        }
        if send_ok && hdr_end >= 0 && clen >= 0 && raw.len - hdr_end - 4 == clen {
            let sp = find(raw[..hdr_end], " ");
            if sp > 0 && sp + 4 <= hdr_end {
                let sc, ok = parse_int(raw[sp + 1..sp + 4]);
                if ok { status_out = sc as! i32; }
            }
            parse_content_type(raw[..hdr_end], ct_out);
            resp_out.append(raw[hdr_end + 4..]);
            last_used_ms = kboot_ddd::now_ms();
            if find(raw[..hdr_end], "Connection: close") >= 0 || find(raw[..hdr_end], "connection: close") >= 0 {
                let _ = crypto_tls::shutdown(fd, ch); net::close(fd); fd = -1; active = false;
            }
            return kboot_ddd::ok_err();
        }
        if fd > 0 { net::close(fd); fd = -1; }
        active = false;
        if !reused || attempt > 0 {
            return kboot_ddd::err_infra("https_resp", "incomplete HTTPS keepalive response");
        }
    }
    return kboot_ddd::err_infra("https_resp", "keepalive retry exhausted");
}

// Perform an HTTPS request over an already-connected TCP socket with optional DER CA and chunked support.
fn decode_chunked_body_checked(raw: const u8[:], out: u8[>..]&) -> bool {
    var pos: i64 = 0;
    while pos < raw.len {
        let crlf = find(raw[pos..], "\r\n");
        if crlf <= 0 { return false; }
        let hex_line = trim(raw[pos..pos + crlf]);
        let semi = find(hex_line, ";");
        let hex_s = if semi >= 0 { hex_line[..semi] } else { hex_line };
        if hex_s.len == 0 { return false; }
        var sz: i64 = 0;
        for ch in hex_s {
            let v: i64 = if ch >= '0' && ch <= '9' { ch - '0' }
                         else if ch >= 'a' && ch <= 'f' { ch - 'a' + 10 }
                         else if ch >= 'A' && ch <= 'F' { ch - 'A' + 10 }
                         else { -1 };
            if v < 0 || sz > 268435456 { return false; }
            sz = sz * 16 + v;
        }
        pos += crlf + 2;
        if sz == 0 {
            return pos + 2 <= raw.len && raw[pos] == '\r' && raw[pos + 1] == '\n';
        }
        if pos + sz + 2 > raw.len { return false; }
        out.append(raw[pos..pos + sz]);
        if raw[pos + sz] != '\r' || raw[pos + sz + 1] != '\n' { return false; }
        pos += sz + 2;
    }
    return false;
}

fn decode_chunked_body(raw: const u8[:], out: u8[>..]&) {
    let _ = decode_chunked_body_checked(raw, out);
}

fn https_request_on_fd(fd: i64, sni_host: const u8[:], port: i32, ca_der: const u8[:],
                       method: const u8[:], path: const u8[:], body: const u8[:],
                       status_out: i32&, resp_out: u8[>..]&, timeout_ms: i32 = 10000,
                       extra_headers: const u8[:] = "") -> kboot_ddd::DomainError {
    resp_out.clear();
    status_out = 0;
    if !http_path_safe(path) {
        return kboot_ddd::err_validation("path", "invalid HTTP request path");
    }
    let _ = net::set_timeout(fd, timeout_ms, timeout_ms);
    let eff_host: const u8[:] = if sni_host.len > 0 { sni_host } else { "localhost" };
    var ch = crypto_tls::Channel { .. };
    var alt_ca: u8[>..] = [];
    // shortcut: k-crypto-tls lacks RSA-PSS X.509 verify; when ca_der is a valid RSA CA
    // (OID 1.2.840.113549.1.1.1), enable allow_rsa in TLS 1.3 handshake until k-crypto-tls adds RSA-PSS verification.
    let rsa_oid: u8[11] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    let is_rsa_ca = ca_der.len > 64 && find(ca_der, rsa_oid[..]) >= 0;
    if !crypto_tls::tls13_client_handshake(fd, eff_host, ca_der, ch, alt_ca[..], ca_der.len == 0 || is_rsa_ca) {
        return kboot_ddd::err_infra("https_tls", "pure-K TLS 1.3 handshake failed");
    }
    var req: u8[>..] = [];
    format(req, method, " ", path, " HTTP/1.1\r\nHost: ", eff_host, ":", port,
           "\r\nAccept: application/json\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: ",
           body.len, "\r\n", extra_headers, "\r\n");
    if body.len > 0 { req.append(body); }
    var off: i64 = 0;
    while off < req.len {
        let take = if req.len - off > 16384 { 16384 } else { req.len - off };
        if !crypto_tls::send(fd, ch, req[off..off + take]) {
            return kboot_ddd::err_infra("https_send", "TLS send failed");
        }
        off += take;
    }
    var raw: u8[>..] = [];
    var hdr_end: i64 = -1;
    var clen: i64 = -1;
    for _ in 65536 {
        if !crypto_tls::receive(fd, ch, raw) { break; }
        if hdr_end < 0 {
            hdr_end = find_header_end(raw[..]);
            if hdr_end >= 0 { clen = parse_content_length(raw[..hdr_end]); }
        }
        if hdr_end >= 0 && clen >= 0 && raw.len >= hdr_end + 4 + clen { break; }
    }
    let _ = crypto_tls::shutdown(fd, ch);
    if hdr_end < 0 { return kboot_ddd::err_infra("https_resp", "incomplete HTTPS response"); }
    let sp = find(raw[..hdr_end], " ");
    if sp > 0 && sp + 4 <= hdr_end {
        let sc, ok = parse_int(raw[sp + 1..sp + 4]);
        if ok { status_out = sc as! i32; }
    }
    let bslice = raw[hdr_end + 4..];
    if find(raw[..hdr_end], "chunked") >= 0 || find(raw[..hdr_end], "Chunked") >= 0 {
        decode_chunked_body(bslice, resp_out);
    } else if clen >= 0 {
        if bslice.len < clen {
            return kboot_ddd::err_infra("https_resp", "truncated HTTPS response body");
        }
        resp_out.append(bslice[..clen]);
    } else {
        resp_out.append(bslice);
    }
    return kboot_ddd::ok_err();
}

// Perform a kubelet HTTPS readiness/liveness GET probe over an already-connected pod socket.
fn https_probe_fd(fd: i64, path: const u8[:]) -> bool {
    if path.len == 0 || path.len > 1024 || path[0] != '/' { return false; }
    for i in path.len {
        let c = path[i];
        if c == '\r' || c == '\n' || c == 0 || c == ' ' || c == '\t' { return false; }
    }
    var ch = crypto_tls::Channel { .. };
    var empty_ca: u8[>..] = [];
    if !crypto_tls::tls13_client_handshake(fd, "localhost", empty_ca[..], ch, empty_ca[..], true) { return false; }
    var req: u8[>..] = [];
    format(req, "GET ", path, " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    if !crypto_tls::send(fd, ch, req[..]) { return false; }
    var raw: u8[>..] = [];
    for _ in 16 {
        if !crypto_tls::receive(fd, ch, raw) { break; }
        if raw.len >= 12 { break; }
    }
    let _ = crypto_tls::shutdown(fd, ch);
    if raw.len < 12 || !starts_with(raw[..], "HTTP/") { return false; }
    let sp = find(raw[..], " ");
    if sp < 0 || sp + 4 > raw.len { return false; }
    let code, cok = parse_int(raw[sp + 1..sp + 4]);
    return cok && code >= 200 && code < 400;
}

// Accept only the empty-subject, empty-attributes P-256 request produced by
// build_p256_pod_cert_req. Verify possession before persisting a request.
fn verify_pod_request(encoded: const u8[:], spki: u8[>..]&) -> bool {
    var der: u8[>..] = [];
    if encoded.len > 256 || !base64::decode(der,encoded) || der.len < 126 || der.len > 190 { return false; }
    let start: i64 = if der.len < 130 { 2 } else { 3 };
    if der[0] != 48 || (start == 3 && der[1] != 129) || der[start-1] != der.len-start { return false; }
    let body = der[start..];
    if body[..7] != "\x30\x62\x02\x01\x00\x30\x00" ||
       body[7..33] != "\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00" ||
       body[98..113] != "\xa0\x00\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03" ||
       body[113] != body.len-114 || body[114] != 0 ||
       !crypto_tls::ecdsa_verify_p256(body[33..98],body[..100],body[115..]) { return false; }
    spki.clear();
    spki.append(body[7..98]);
    return true;
}

fn pod_certificate_matches(chain: const u8[:], spki: const u8[:]) -> bool {
    var der: u8[>..] = []; var sig: u8[>..] = []; var pub: u8[>..] = [];
    var serial: u8[>..] = []; var cn: u8[>..] = []; var org: u8[>..] = [];
    var first: i64 = 0; var last: i64 = 0;
    return spki.len == 91 && pem_decode_tagged(chain,"-----BEGIN CERTIFICATE-----",der) &&
           crypto_tls::x509_parse_p256(der[..],first,last,sig,pub,serial,cn,org) && pub[..] == spki[26..];
}
