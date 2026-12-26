// Runtime-neutral workload state and expansion.
namespace runtime_ctx;

import std;
import kboot_ddd;
import src.domain.workload_ctx;

@kboot_ddd::BoundedContext("runtime", "1.0")
struct RuntimeContext {}

let MANAGED_BY_KEY: const u8[:] = "k3s.io/managed-by";
let MANAGED_BY_VAL: const u8[:] = "k3s";

fn expand_k8s_var_refs(s: const u8[:], pod: const workload_ctx::PodAggregate&, node_ip: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    while i < s.len {
        if i + 2 < s.len && s[i] == '$' && s[i + 1] == '(' {
            var e = i + 2;
            while e < s.len && s[e] != ')' { e += 1; }
            if e < s.len {
                let vn = s[i + 2..e];
                if vn == "NODE_IP" || vn == "HOST_IP" { out.append(node_ip); i = e + 1; continue; }
                if vn == "POD_NAMESPACE" { out.append(pod.ns[..]); i = e + 1; continue; }
                if vn == "POD_NAME" { out.append(pod.name[..]); i = e + 1; continue; }
                if vn == "POD_IP" { out.append(pod.pod_ip[..]); i = e + 1; continue; }
                if vn == "NODE_NAME" { out.append(pod.node_name[..]); i = e + 1; continue; }
            }
        }
        out.push(s[i]);
        i += 1;
    }
}

struct ContainerState {
    image_ref: u8[..255] = "",
    image_id: u8[..255] = "",
    image_rejected: bool = false,
    id: u8[..127] = "",
    uid: u8[..127] = "",
    sandbox_id: u8[..127] = "",
    log_path: u8[..1023] = "",
    status: u8[..31] = "",
    reason: u8[..63] = "",
    running: bool = false,
    exit_code: i64 = 0,
    ip_address: u8[..63] = "",
}

// KRun's digest-only, read-only workload policy.
fn pinned_image(st: const ContainerState&, expected: const u8[:]) -> bool {
    return st.image_ref[..] == expected && st.image_id[..] == expected && valid_digest(expected);
}

fn valid_digest(expected:const u8[:]) -> bool {
    if expected.len != 71 || !starts_with(expected,"sha256:") { return false; }
    for ch in expected[7..] {
        if !(ch >= 48 && ch <= 57 || ch >= 97 && ch <= 102) { return false; }
    }
    return true;
}

// Only a confirmed CRI NotFound implies loss. A failed RPC has no observation.
fn observation(exists: bool, st: const ContainerState&, known_ip: const u8[:], initial: bool = false) -> const u8[:], i64, const u8[:] {
    if !exists { return "Failed",137,"container vanished in krun"; }
    if st.status[..] == "exited" {
        if st.exit_code == 0 { return "Succeeded",0,"completed (exit 0)"; }
        if st.reason[..] == "OOMKilled" { return "Failed",st.exit_code,"OOMKilled"; }
        return "Failed",st.exit_code,"exited non-zero";
    }
    if st.running && (initial || (known_ip.len == 0 && st.ip_address.len > 0)) { return "Running",0,""; }
    return "",0,"";
}

// Only a local, live CRI observation can supply runtime identity. Never
// reconstruct this record from the persisted Pod status after a restart.
struct RuntimeIdentity {
    ns:u8[..63]="",
    uid:u8[..63]="",
    node:u8[..63]="",
    ip:u8[..63]="",
    container:u8[..127]="",
    digest:u8[..71]="",
}

fn live_identity(pod:const workload_ctx::PodAggregate&,st:const ContainerState&,
                 out:RuntimeIdentity&) -> bool {
    if pod.phase[..]!="Running" || pod.deletion_timestamp_ms!=0 || !st.running ||
       pod.ns.len==0 || pod.node_uid.len==0 || pod.meta.id.len==0 ||
       pod.runtime_container_id.len==0 || pod.pod_ip.len==0 ||
       pod.meta.id[..]!=st.uid[..] || pod.runtime_container_id[..]!=st.id[..] ||
       pod.pod_ip[..]!=st.ip_address[..] || pod.image[..]!=st.image_ref[..] ||
       !valid_digest(st.image_id[..]) {return false;}
    out=RuntimeIdentity {ns:pod.ns[..],uid:pod.meta.id[..],node:pod.node_uid[..],
        ip:pod.pod_ip[..],container:st.id[..],digest:st.image_id[..]};
    return true;
}
