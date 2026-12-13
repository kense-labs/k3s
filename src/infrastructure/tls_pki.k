// Infrastructure Layer: 100% Pure-K ECDSA P-256 X.509v3 PKI, TLS 1.3 Client,
// SQLite WAL Online Snapshots (`VACUUM INTO`), POSIX Filesystem & Signals.
// Zero C files, zero OpenSSL dependency.

namespace tls_pki;

import std;
import os;
import net;
import base64;
import kboot_ddd;
import kboot_orm;
import crypto_tls;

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

fn append_file_text(path: const u8[:], data: const u8[:]) -> bool {
    return append_file(path, data);
}

// ---------------------------------------------------------------------------
// 2. Crash-Consistent SQLite Online Snapshot (`VACUUM INTO`, Pure SQL / Zero C)
// ---------------------------------------------------------------------------

fn sqlite_snapshot(src_db: const u8[:], dst_file: const u8[:]) -> kboot_ddd::DomainError {
    if src_db.len == 0 || dst_file.len == 0 {
        return kboot_ddd::err_validation("snapshot", "source and destination paths required");
    }
    if !file_exists(src_db) {
        return kboot_ddd::err_infra("snapshot_failed", "source database does not exist");
    }
    var db, oerr = kboot_orm::db_open_sqlite(src_db);
    if kboot_ddd::is_err(oerr) {
        return kboot_ddd::err_infra("snapshot_failed", "failed to open source sqlite database");
    }
    defer kboot_orm::db_close(db);

    let tmp_dst = str(dst_file, ".snapshot.tmp");
    let _ = delete_file(tmp_dst[..]);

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
    // Remove stale WAL/SHM sidecars before atomically swapping the destination DB file
    let _ = delete_file(str(dst_file, "-wal")[..]);
    let _ = delete_file(str(dst_file, "-shm")[..]);
    if !rename_file(tmp_dst[..], dst_file) {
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

fn pem_decode(pem: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let start = find(pem, "-----BEGIN ");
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

// Build & sign a real X.509v3 ECDSA P-256 certificate in DER format.
// kind: 0 = Root CA, 1 = API Server Leaf, 2 = mTLS Client Leaf.
fn build_x509_p256(subj_cn: const u8[:], subj_org: const u8[:],
                   issuer_cn: const u8[:], issuer_org: const u8[:],
                   subj_pub65: const u8[:],
                   signer_sec1: const u8[:],
                   kind: i32, extra_san: const u8[:],
                   out_der: u8[>..]&) -> bool {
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

    // Issuer
    der_name(issuer_cn, issuer_org, tbs_body);

    // Validity: UTCTime 250101000000Z .. 361231235959Z
    var val_body: u8[>..] = [];
    der_wrap(0x17, "250101000000Z", val_body);
    der_wrap(0x17, "361231235959Z", val_body);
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

        // SAN: DNS:localhost, DNS:kubernetes, DNS:kubernetes.default, IP:127.0.0.1 + extra_san
        var san_list: u8[>..] = [];
        der_wrap(0x82, "localhost", san_list);
        der_wrap(0x82, "kubernetes", san_list);
        der_wrap(0x82, "kubernetes.default", san_list);
        let ip127: u8[4] = [127, 0, 0, 1];
        der_wrap(0x87, ip127[..], san_list);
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
    if !crypto_tls::ecdsa_sign_p256(signer_sec1[7..39], signer_sec1[56..121], tbs_der[..], sig_der) {
        return false;
    }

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

fn write_pem_pair(crt_path: const u8[:], key_path: const u8[:],
                  cert_der: const u8[:], key_sec1: const u8[:]) -> bool {
    var crt_pem: u8[>..] = [];
    var key_pem: u8[>..] = [];
    pem_encode("CERTIFICATE", cert_der, crt_pem);
    pem_encode("EC PRIVATE KEY", key_sec1, key_pem);
    if !write_file(crt_path, crt_pem[..]) { return false; }
    if !write_file(key_path, key_pem[..]) { return false; }
    let _ = chmod(key_path, 384); // 0600
    return true;
}

fn ensure_pki(tls_dir: const u8[:], extra_san: const u8[:], force_rotate: bool) -> kboot_ddd::DomainError {
    if tls_dir.len == 0 {
        return kboot_ddd::err_validation("tls_dir", "tls directory required");
    }
    let _ = mkdir_p(tls_dir);

    let ca_crt_p = str(tls_dir, "/server-ca.crt");
    let ca_key_p = str(tls_dir, "/server-ca.key");
    let srv_crt_p = str(tls_dir, "/serving.crt");
    let srv_key_p = str(tls_dir, "/serving.key");
    let cli_crt_p = str(tls_dir, "/client-admin.crt");
    let cli_key_p = str(tls_dir, "/client-admin.key");

    // Load or generate Cluster Root CA (ECDSA P-256)
    var ca_key_der: u8[>..] = [];
    var ca_crt_der: u8[>..] = [];
    var have_ca = false;
    if file_exists(ca_crt_p[..]) && file_exists(ca_key_p[..]) {
        var kp: u8[>..] = []; var cp: u8[>..] = [];
        if read_file(ca_key_p[..], kp) && read_file(ca_crt_p[..], cp) && pem_decode(kp[..], ca_key_der) && pem_decode(cp[..], ca_crt_der) && ca_key_der.len == 121 {
            have_ca = true;
        }
    }
    if !have_ca {
        var ca_sec1: u8[121] = [0; 121];
        if !crypto_tls::ecdsa_generate_sec1(ca_sec1[..]) {
            return kboot_ddd::err_infra("pki_failed", "failed generating ECDSA P-256 CA key");
        }
        if !build_x509_p256("k3s-ca", "", "k3s-ca", "", ca_sec1[56..121], ca_sec1[..], 0, "", ca_crt_der) {
            return kboot_ddd::err_infra("pki_failed", "failed signing ECDSA P-256 CA cert");
        }
        ca_key_der.clear();
        ca_key_der.append(ca_sec1[..]);
        if !write_pem_pair(ca_crt_p[..], ca_key_p[..], ca_crt_der[..], ca_key_der[..]) {
            return kboot_ddd::err_infra("pki_failed", "failed writing Cluster CA PEM files");
        }
    }

    // Generate or rotate API Server Leaf + Admin mTLS Client Leaf
    if force_rotate || !file_exists(srv_crt_p[..]) || !file_exists(srv_key_p[..]) {
        var srv_sec1: u8[121] = [0; 121];
        if !crypto_tls::ecdsa_generate_sec1(srv_sec1[..]) {
            return kboot_ddd::err_infra("pki_failed", "failed generating server ECDSA P-256 key");
        }
        var srv_der: u8[>..] = [];
        if !build_x509_p256("k3s-apiserver", "", "k3s-ca", "", srv_sec1[56..121], ca_key_der[..], 1, extra_san, srv_der) {
            return kboot_ddd::err_infra("pki_failed", "failed signing API server leaf cert");
        }
        if !write_pem_pair(srv_crt_p[..], srv_key_p[..], srv_der[..], srv_sec1[..]) {
            return kboot_ddd::err_infra("pki_failed", "failed writing API server PEM files");
        }
    }

    if force_rotate || !file_exists(cli_crt_p[..]) || !file_exists(cli_key_p[..]) {
        var cli_sec1: u8[121] = [0; 121];
        if !crypto_tls::ecdsa_generate_sec1(cli_sec1[..]) {
            return kboot_ddd::err_infra("pki_failed", "failed generating admin client ECDSA P-256 key");
        }
        var cli_der: u8[>..] = [];
        if !build_x509_p256("system:admin", "system:masters", "k3s-ca", "", cli_sec1[56..121], ca_key_der[..], 2, "", cli_der) {
            return kboot_ddd::err_infra("pki_failed", "failed signing admin mTLS client cert");
        }
        if !write_pem_pair(cli_crt_p[..], cli_key_p[..], cli_der[..], cli_sec1[..]) {
            return kboot_ddd::err_infra("pki_failed", "failed writing admin client PEM files");
        }
    }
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
    let files: const u8[:][3] = [
        "/server-ca.crt",
        "/serving.crt",
        "/client-admin.crt",
    ];
    for i in 3 {
        let p = str(tls_dir, files[i]);
        var info: u8[>..] = [];
        let err = cert_info(p[..], info);
        if kboot_ddd::is_err(err) { return err; }
        format(out, "certificate ", p[..], " is ok\n");
    }
    return kboot_ddd::ok_err();
}

fn rotate_ca(tls_dir: const u8[:], custom_ca_dir: const u8[:], extra_san: const u8[:]) -> kboot_ddd::DomainError {
    if tls_dir.len == 0 {
        return kboot_ddd::err_validation("tls_dir", "tls directory required");
    }
    let _ = mkdir_p(tls_dir);
    let ca_crt_p = str(tls_dir, "/server-ca.crt");
    let ca_key_p = str(tls_dir, "/server-ca.key");

    if custom_ca_dir.len > 0 {
        var src_crt = str(custom_ca_dir, "/server-ca.crt");
        var src_key = str(custom_ca_dir, "/server-ca.key");
        if !file_exists(src_crt[..]) {
            src_crt = str(custom_ca_dir, "/root-ca.pem");
            src_key = str(custom_ca_dir, "/root-ca.key");
        }
        var crt_raw: u8[>..] = [];
        var key_raw: u8[>..] = [];
        if !read_file(src_crt[..], crt_raw) || !read_file(src_key[..], key_raw) {
            return kboot_ddd::err_not_found("custom_ca", custom_ca_dir);
        }
        var kder: u8[>..] = [];
        var cder: u8[>..] = [];
        if !pem_decode(key_raw[..], kder) || !pem_decode(crt_raw[..], cder) || kder.len != 121 {
            return kboot_ddd::err_validation("custom_ca", "custom CA must be ECDSA P-256 PEM (server-ca.crt + server-ca.key)");
        }
        if !write_file(ca_crt_p[..], crt_raw[..]) || !write_file(ca_key_p[..], key_raw[..]) {
            return kboot_ddd::err_infra("rotate_ca", "failed installing custom CA files");
        }
        let _ = chmod(ca_key_p[..], 384);
        return ensure_pki(tls_dir, extra_san, true);
    }

    // Generate brand-new Root CA + re-sign all leaf certificates
    let _ = delete_file(ca_crt_p[..]);
    let _ = delete_file(ca_key_p[..]);
    return ensure_pki(tls_dir, extra_san, true);
}

fn load_pki_der(tls_dir: const u8[:], ca_der: u8[>..]&, srv_der: u8[>..]&, srv_key_sec1: u8[>..]&) -> bool {
    var ca_p: u8[>..] = []; var sc_p: u8[>..] = []; var sk_p: u8[>..] = [];
    if !read_file(str(tls_dir, "/server-ca.crt")[..], ca_p) { return false; }
    if !read_file(str(tls_dir, "/serving.crt")[..], sc_p) { return false; }
    if !read_file(str(tls_dir, "/serving.key")[..], sk_p) { return false; }
    if !pem_decode(ca_p[..], ca_der) { return false; }
    if !pem_decode(sc_p[..], srv_der) { return false; }
    if !pem_decode(sk_p[..], srv_key_sec1) || srv_key_sec1.len != 121 { return false; }
    return true;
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

fn https_request(host: const u8[:], port: i32, ca_cert_path: const u8[:],
                 method: const u8[:], path: const u8[:], bearer: const u8[:],
                 body: const u8[:], status_out: i32&, resp_out: u8[>..]&) -> kboot_ddd::DomainError {
    resp_out.clear();
    status_out = 0;
    var ca_der: u8[>..] = [];
    if ca_cert_path.len > 0 {
        var ca_pem: u8[>..] = [];
        if !read_file(ca_cert_path, ca_pem) || !pem_decode(ca_pem[..], ca_der) {
            return kboot_ddd::err_infra("https_ca", "failed loading CA certificate");
        }
    }
    let eff_host: const u8[:] = if host.len > 0 { host } else { "127.0.0.1" };
    let fd = net::connect_tcp(eff_host, port, 10000);
    if fd <= 0 {
        return kboot_ddd::err_infra("https_connect", "failed TCP connect to API server");
    }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 10000, 10000);

    var ch = crypto_tls::Channel { .. };
    if !crypto_tls::tls13_client_handshake(fd, eff_host, ca_der[..], ch) {
        return kboot_ddd::err_infra("https_tls", "pure-K TLS 1.3 handshake failed");
    }

    var req: u8[>..] = [];
    format(req, method, " ", path, " HTTP/1.1\r\nHost: ", eff_host, ":", port, "\r\nAccept: application/json\r\nConnection: close\r\n");
    if bearer.len > 0 {
        format(req, "Authorization: Bearer ", bearer, "\r\n");
    }
    if body.len > 0 {
        format(req, "Content-Type: application/json\r\nContent-Length: ", body.len, "\r\n");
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
    for _ in 512 {
        if !crypto_tls::receive(fd, ch, raw) { break; }
        if hdr_end < 0 {
            hdr_end = find_header_end(raw[..]);
            if hdr_end >= 0 {
                clen = parse_content_length(raw[..hdr_end]);
            }
        }
        if hdr_end >= 0 && clen >= 0 && raw.len >= hdr_end + 4 + clen { break; }
    }
    if hdr_end < 0 {
        return kboot_ddd::err_infra("https_resp", "incomplete HTTPS response");
    }
    // Parse HTTP/1.1 <status>
    let sp = find(raw[..hdr_end], " ");
    if sp > 0 && sp + 4 <= hdr_end {
        let sc, ok = parse_int(raw[sp + 1..sp + 4]);
        if ok { status_out = sc as! i32; }
    }
    if clen >= 0 && hdr_end + 4 + clen <= raw.len {
        resp_out.append(raw[hdr_end + 4..hdr_end + 4 + clen]);
    } else {
        resp_out.append(raw[hdr_end + 4..]);
    }
    let _ = crypto_tls::shutdown(fd, ch);
    return kboot_ddd::ok_err();
}
