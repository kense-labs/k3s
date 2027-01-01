// Infrastructure: Kubernetes KMS v2 Unix-Domain Socket Envelope Client
namespace kms_v2_client;

import std;
import json;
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
