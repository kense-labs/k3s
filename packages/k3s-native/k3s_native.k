// Native C11 runtime bindings for K3s (TLS 1.3/mTLS, X.509 PKI, DNS, Ingress, Snapshots, Signals)

namespace k3s_native;

import std;

extern fn install_signals() = "k3s_install_signals";
extern fn shutdown_requested() -> i32 = "k3s_shutdown_requested";
extern fn mkdir_p(path: const u8[:]) -> i32 = "k3s_mkdir_p";
extern fn read_file(path: const u8[:], out: u8[>..]&) -> i32 = "k3s_read_file";
extern fn append_file(path: const u8[:], data: const u8[:]) -> i32 = "k3s_append_file";
extern fn pki_ensure(tls_dir: const u8[:], extra_san: const u8[:], force_rotate: i32) -> i32 = "k3s_pki_ensure";
extern fn pki_cert_info(cert_path: const u8[:], out: u8[>..]&) -> i32 = "k3s_pki_cert_info";
extern fn tls_server_start(tls_port: i32, backend_port: i32,
                           ca_crt: const u8[:], srv_crt: const u8[:], srv_key: const u8[:],
                           internal_secret: const u8[:]) -> i32 = "k3s_tls_server_start";
extern fn https_request(host: const u8[:], port: i32, ca_crt: const u8[:],
                        method: const u8[:], path: const u8[:], bearer: const u8[:],
                        body: const u8[:], resp_out: u8[>..]&) -> i32 = "k3s_https_request";
extern fn dns_server_start(udp_port: i32, db_path: const u8[:]) -> i32 = "k3s_dns_server_start";
extern fn ingress_server_start(http_port: i32, db_path: const u8[:]) -> i32 = "k3s_ingress_server_start";
extern fn sqlite_snapshot(src_db: const u8[:], dst_file: const u8[:]) -> i32 = "k3s_sqlite_snapshot";
