// Infrastructure Layer: Native TLS 1.3 + mTLS, X.509 PKI, DNS, Ingress & Snapshot Adapter

namespace tls_pki;

import std;
import base64;
import kboot_ddd;
import k3s_native;

fn install_signals() { k3s_native::install_signals(); }
fn shutdown_requested() -> bool { return k3s_native::shutdown_requested() != 0; }
fn mkdir_p(path: const u8[:]) -> bool { return k3s_native::mkdir_p(path) == 0; }
fn read_file(path: const u8[:], out: u8[>..]&) -> bool { out.clear(); return k3s_native::read_file(path, out) == 0; }
fn append_file(path: const u8[:], data: const u8[:]) -> bool { return k3s_native::append_file(path, data) == 0; }

fn ensure_pki(tls_dir: const u8[:], extra_san: const u8[:], force_rotate: bool) -> kboot_ddd::DomainError {
    let rc = k3s_native::pki_ensure(tls_dir, extra_san, if force_rotate { 1 } else { 0 });
    if rc != 0 {
        return kboot_ddd::err_infra("pki_bootstrap_failed", str("failed to initialize X.509 PKI (rc=", rc, ")")[..]);
    }
    return kboot_ddd::ok_err();
}

fn cert_info(cert_path: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    if k3s_native::pki_cert_info(cert_path, out) != 0 {
        return kboot_ddd::err_infra("cert_read_failed", "unable to inspect X.509 certificate");
    }
    return kboot_ddd::ok_err();
}

fn read_file_b64(path: const u8[:], out: u8[>..]&) -> bool {
    var raw: u8[>..] = [];
    if !read_file(path, raw) { return false; }
    out.clear();
    base64::encode(out, raw[..]);
    return true;
}

fn start_tls_server(tls_port: i32, backend_port: i32, tls_dir: const u8[:],
                    internal_secret: const u8[:]) -> kboot_ddd::DomainError {
    let ca = str(tls_dir, "/server-ca.crt");
    let crt = str(tls_dir, "/serving-kube-apiserver.crt");
    let key = str(tls_dir, "/serving-kube-apiserver.key");
    let rc = k3s_native::tls_server_start(tls_port, backend_port, ca[..], crt[..], key[..], internal_secret);
    if rc != 0 {
        return kboot_ddd::err_infra("tls_listen_failed", str("failed starting native OpenSSL 3 TLS listener (rc=", rc, ")")[..]);
    }
    return kboot_ddd::ok_err();
}

fn https_request(host: const u8[:], port: i32, ca_crt: const u8[:],
                 method: const u8[:], path: const u8[:], bearer: const u8[:],
                 body: const u8[:], status_out: i32&, resp_out: u8[>..]&) -> kboot_ddd::DomainError {
    resp_out.clear();
    let st = k3s_native::https_request(host, port, ca_crt, method, path, bearer, body, resp_out);
    status_out = st;
    if st < 0 {
        return kboot_ddd::err_infra("https_request_failed", str("HTTPS call failed to ", host, ":", port, path)[..]);
    }
    return kboot_ddd::ok_err();
}

fn start_dns_server(udp_port: i32, db_path: const u8[:]) -> kboot_ddd::DomainError {
    if k3s_native::dns_server_start(udp_port, db_path) != 0 {
        return kboot_ddd::err_infra("dns_start_failed", "failed binding built-in UDP DNS server");
    }
    return kboot_ddd::ok_err();
}

fn start_ingress_server(http_port: i32, db_path: const u8[:]) -> kboot_ddd::DomainError {
    if k3s_native::ingress_server_start(http_port, db_path) != 0 {
        return kboot_ddd::err_infra("ingress_start_failed", "failed binding built-in L7 Ingress proxy");
    }
    return kboot_ddd::ok_err();
}

fn sqlite_snapshot(src_db: const u8[:], dst_file: const u8[:]) -> kboot_ddd::DomainError {
    if k3s_native::sqlite_snapshot(src_db, dst_file) != 0 {
        return kboot_ddd::err_infra("snapshot_failed", "SQLite online backup failed");
    }
    return kboot_ddd::ok_err();
}
