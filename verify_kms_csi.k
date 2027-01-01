import std;
import os;
import src.infrastructure.kms_v2_client;
import src.infrastructure.csi_client;

fn main() {
    var kms_sock: u8[>..] = [];
    var csi_sock: u8[>..] = [];
    if !env("KMS_SOCK", kms_sock) || !env("CSI_SOCK", csi_sock) {
        write_stderr("missing KMS_SOCK or CSI_SOCK\n");
        exit(2);
    }
    var cfg = kms_v2_client::KmsV2Config {
        socket_path: kms_sock[..],
        key_id: "kek-v1",
        timeout_ms: 3000,
        enabled: true,
    };
    var enc_resp: u8[>..] = [];
    if !kms_v2_client::exchange_unix(cfg, "req-1", "c2VjcmV0LWRlaw==", true, enc_resp) {
        write_stderr("kms encrypt failed\n");
        exit(3);
    }
    var dec_resp: u8[>..] = [];
    if !kms_v2_client::exchange_unix(cfg, "req-2", "ZW5jOmtlay12MTpjMlZqY21WMExXUmxhdz09", false, dec_resp) {
        write_stderr("kms decrypt failed\n");
        exit(4);
    }
    var bad_csi = csi_client::CsiMountSpec {
        driver_name: "csi.kense.io",
        volume_id: "vol-1",
        target_path: "/var/lib/kubelet/../../etc/shadow",
        read_only: false,
        staged: true,
    };
    var bad_resp: u8[>..] = [];
    if csi_client::node_publish_unix(csi_sock[..], bad_csi, bad_resp) {
        write_stderr("csi traversal was not blocked\n");
        exit(5);
    }
    var good_csi = csi_client::CsiMountSpec {
        driver_name: "csi.kense.io",
        volume_id: "vol-1",
        target_path: "/var/lib/kubelet/pods/p1/volumes/vol-1",
        read_only: true,
        staged: true,
    };
    var good_resp: u8[>..] = [];
    if !csi_client::node_publish_unix(csi_sock[..], good_csi, good_resp) {
        write_stderr("csi publish failed\n");
        exit(6);
    }
    print("KMS_CSI_LIVE_E2E_PASS");
}
