// Infrastructure: Kubernetes KMS v2 Unix-Domain Socket Envelope Client
namespace kms_v2_client;

import std;
import json;
import net;
import src.domain.enterprise_ctx;

struct KmsV2Config {
    socket_path: u8[..255] = "",
    key_id: u8[..255] = "",
    timeout_ms: i64 = 3000,
    enabled: bool = false,
}

fn validate_request(cfg: const KmsV2Config&, payload_len: i64) -> bool {
    if !cfg.enabled || cfg.socket_path.len == 0 { return false; }
    return enterprise_ctx::kms_envelope_valid(cfg.key_id.len, payload_len, cfg.timeout_ms);
}

fn format_encrypt_envelope(uid: const u8[:], key_id: const u8[:], ciphertext_b64: const u8[:], out: u8[>..]&) -> bool {
    if !enterprise_ctx::kms_envelope_valid(key_id.len, ciphertext_b64.len, 3000) { return false; }
    out.clear();
    out.append("{\"apiVersion\":\"kms.k8s.io/v2\",\"kind\":\"EncryptResponse\",\"uid\":");
    json::format_string(out, uid);
    out.append(",\"keyId\":");
    json::format_string(out, key_id);
    out.append(",\"ciphertext\":");
    json::format_string(out, ciphertext_b64);
    out.push('}');
    return true;
}

// Perform a live Unix Domain Socket KMS v2 Encrypt/Decrypt exchange (newline-framed JSON).
fn exchange_unix(cfg: const KmsV2Config&, uid: const u8[:], payload_b64: const u8[:],
                 is_encrypt: bool, resp_out: u8[>..]&) -> bool {
    resp_out.clear();
    if !validate_request(cfg, payload_b64.len) || uid.len == 0 { return false; }
    let fd = net::connect_unix(cfg.socket_path[..]);
    if fd <= 0 { return false; }
    defer net::close(fd);
    let _ = net::set_timeout(fd, cfg.timeout_ms as! i32, cfg.timeout_ms as! i32);
    var req: u8[>..] = [];
    req.append("{\"apiVersion\":\"kms.k8s.io/v2\",\"kind\":");
    json::format_string(req, if is_encrypt { "EncryptRequest" } else { "DecryptRequest" });
    req.append(",\"uid\":"); json::format_string(req, uid);
    req.append(",\"keyId\":"); json::format_string(req, cfg.key_id[..]);
    req.append(if is_encrypt { ",\"plaintext\":" } else { ",\"ciphertext\":" });
    json::format_string(req, payload_b64);
    req.append("}\n");
    if net::write(fd, req[..]) != req.len { return false; }
    let n = net::read(fd, resp_out, 4096);
    if n <= 0 { return false; }
    return find(resp_out[..], "\"ok\":true") >= 0 || find(resp_out[..], "\"ok\": true") >= 0;
}
