namespace pod_identity;

import std;
import json;
import base64;
import src.application.generic_store;
import kboot_orm;
import kboot_auth;
import kboot_ddd;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;
import src.domain.enterprise_ctx;
import src.application.apiserver_service;
import src.application.enterprise_service;
import src.infrastructure.tls_pki;

struct Projection {
    account_name: u8[..63] = "",
    volume: u8[..63] = "",
    path: u8[..4095] = "",
    audience: u8[..1023] = "",
    ttl: i64 = 3600,
    explicit: bool = false,
    certificate: bool = false,
    signer: u8[..571] = "",
    annotations: u8[>..] = [],
}

fn resolve_projection(spec: json::Node?, projection: Projection&) -> bool {
    let volume = projection.volume[..];
    if volume == "kube-api-access-k3s" ||
        !(apiserver_service::mounts_volume(spec,volume) ||
          apiserver_service::group_mounts_volume(json::member(spec,"sidecars"),volume) ||
          apiserver_service::group_mounts_volume(json::member(spec,"initContainers"),volume)) { return false; }
    let volumes = json::member(spec,"volumes");
    if !volumes { return false; }
    var v .= volumes.first;
    while v {
        if field(v,"name") == volume {
            let sources = json::member(json::member(v,"projected"),"sources");
            if !sources { return false; }
            var entry .= sources.first;
            while entry {
                if projection.certificate {
                    let cert = json::member(entry,"podCertificate");
                    if cert && (field(cert,"credentialBundlePath") == projection.path[..] ||
                        field(cert,"certificateChainPath") == projection.path[..]) {
                        let signer = field(cert,"signerName");
                        if signer.len == 0 || signer.len > 571 || field(cert,"keyType") != "ECDSAP256" { return false; }
                        let limit = json::member(cert,"maxExpirationSeconds");
                        let value, ok = json::as_i64(limit);
                        if limit && !ok { return false; }
                        projection.ttl = workload_ctx::certificate_lifetime(if limit { true } else { false },value);
                        projection.signer = kboot_ddd::clip(signer,571);
                        let ann = json::member(cert,"userAnnotations");
                        if ann && ann.first { generic_store::write_json(ann,projection.annotations,0); }
                        return projection.ttl > 0;
                    }
                    entry .= entry.next;
                    continue;
                }
                let source = json::member(entry,"serviceAccountToken");
                if source && field(source,"path") == projection.path[..] {
                    let aud = json::member(source,"audience");
                    if aud {
                        let value, ok = json::as_string(aud);
                        if !ok || value.len > 1023 { return false; }
                        projection.audience = kboot_ddd::clip(value,1023);
                    }
                    let seconds = json::member(source,"expirationSeconds");
                    if seconds {
                        let ttl, ok = json::as_i64(seconds);
                        if !ok { return false; }
                        projection.ttl = workload_ctx::projection_lifetime(ttl);
                    }
                    return projection.ttl > 0;
                }
                entry .= entry.next;
            }
            return false;
        }
        v .= v.next;
    }
    return false;
}

fn field(root: json::Node?, name: const u8[:]) -> const u8[:] {
    let s, ok = json::as_string(json::member(root,name));
    return if ok { s } else { "" };
}

// Resolve names and immutable IDs from one snapshot of the authoritative store.
// Never take the service account or lifetime from a worker request.
fn resolve(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:], uid: const u8[:],
           node: const u8[:], node_uid: const u8[:], version: i64, issuing: bool,
           subject: u8[>..]&, account_id: u8[>..]&, disabled: bool&, projection: Projection&) -> bool {
    disabled = false;
    if ns.len == 0 || name.len == 0 || uid.len == 0 || node.len == 0 || node_uid.len == 0 { return false; }
    if kboot_ddd::is_err(kboot_orm::db_exec(db,"BEGIN;")) { return false; }
    defer { let _ = kboot_orm::db_rollback(db); }
    return resolve_snapshot(db,ns,name,uid,node,node_uid,version,issuing,subject,account_id,disabled,projection);
}

fn resolve_snapshot(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:], uid: const u8[:],
           node: const u8[:], node_uid: const u8[:], version: i64, issuing: bool,
           subject: u8[>..]&, account_id: u8[>..]&, disabled: bool&, projection: Projection&) -> bool {
    disabled = false;
    if ns.len == 0 || name.len == 0 || uid.len == 0 || node.len == 0 || node_uid.len == 0 { return false; }
    var pod = workload_ctx::PodAggregate { .. };
    let found, err = apiserver_service::qry_get_pod(db,ns,name,pod);
    if !found || kboot_ddd::is_err(err) { return false; }
    var space = cluster_ctx::NamespaceAggregate { .. };
    let active, nerr = apiserver_service::qry_get_namespace(db,ns,space);
    if kboot_ddd::is_err(nerr) { return false; }
    var worker = cluster_ctx::NodeAggregate { .. };
    let registered, werr = apiserver_service::qry_get_node(db,node,worker);
    if kboot_ddd::is_err(werr) { return false; }
    let current = if issuing { version } else { pod.meta.loaded_version };
    let assigned = apiserver_service::matches_pod_assignment(pod,uid,node,current,node_uid);
    let live = registered && worker.meta.id[..] == node_uid && worker.ready && worker.lease_expires_at_ms > kboot_ddd::now_ms();
    let valid = active && space.phase[..] == "Active";
    let scheduled = pod.phase[..] == "Scheduled";
    let running = pod.phase[..] == "Running";
    let deleting = pod.deletion_timestamp_ms != 0;
    if !workload_ctx::allow_pod_identity(assigned,valid,live,scheduled,running,deleting,true) { return false; }
    var account: u8[>..] = [];
    var enabled = true;
    if pod.extra.len > 2 {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let spec, perr = json::parse(pod.extra[..],nodes,buf);
        if perr.len != 0 || !spec { return false; }
        let key = json::member(spec,"serviceAccountName");
        if key {
            let sa, ok = json::as_string(key);
            if !ok { return false; }
            account.append(sa);
        }
        let am = json::member(spec,"automountServiceAccountToken");
        if am {
            let flag, ok = json::as_bool(am);
            if !ok { return false; }
            enabled = flag;
        }
        let denied = json::member(spec,"_noSaMount");
        if denied {
            let flag, ok = json::as_bool(denied);
            if !ok { return false; }
            if flag { enabled = false; }
        }
    }
    if projection.explicit && issuing {
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let root, err2 = json::parse(pod.extra[..],pn,pb);
        if err2.len != 0 || !root || !resolve_projection(root,projection) { return false; }
    }
    if !enabled && !projection.explicit { disabled = true; return false; }
    if account.len == 0 { account.append("default"); }
    if account.len > 63 { return false; }
    projection.account_name = kboot_ddd::clip(account[..],63);
    enterprise_ctx::sa_subject(ns,account[..],subject);
    if subject.len > 127 { return false; }
    let stmt, serr = kboot_orm::db_prepare(db,"SELECT id,automount_token FROM k3s_service_accounts WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(serr) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt,1,ns);
    let _ = kboot_orm::sqlite_bind_text(stmt,2,account[..]);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false; }
    kboot_orm::stmt_text(stmt,0,account_id);
    let mount = projection.explicit || kboot_orm::sqlite_col_int(stmt,1) == 1;
    if !mount { disabled = true; }
    return account_id.len > 0 && workload_ctx::allow_pod_identity(assigned,valid,live,scheduled,running,deleting,mount);
}

fn valid_token(db: const kboot_orm::Db&, root: json::Node?) -> bool {
    var subject: u8[>..] = []; var account: u8[>..] = []; var disabled = false;
    let uid = field(root,"pu");
    if field(root,"role") != "serviceaccount" || uid.len == 0 { return false; }
    // Keep the bearer header bounded even for long Pod names. These names
    // are lookup hints only. resolve rechecks every ID in a single snapshot.
    var ns: u8[>..] = []; var name: u8[>..] = []; var node: u8[>..] = [];
    let stmt, err = kboot_orm::db_prepare(db,"SELECT namespace,name,node_name FROM k3s_pods WHERE id=?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt,1,uid);
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        kboot_orm::stmt_text(stmt,0,ns);
        kboot_orm::stmt_text(stmt,1,name);
        kboot_orm::stmt_text(stmt,2,node);
    }
    kboot_orm::sqlite_finalize(stmt);
    let explicit, ok = json::as_bool(json::member(root,"pr"));
    var projection = Projection { explicit: ok && explicit };
    return resolve(db,ns[..],name[..],uid,node[..],field(root,"nodeUID"),0,false,subject,account,disabled,projection) &&
        subject[..] == field(root,"sub") && account[..] == field(root,"saUID");
}

fn issue(db: const kboot_orm::Db&, secret: const u8[:], ns: const u8[:],
         name: const u8[:], uid: const u8[:], node: const u8[:], node_uid: const u8[:],
         version: i64, volume: const u8[:], path: const u8[:], out: u8[>..]&) -> bool {
    if secret.len == 0 || volume.len > 63 || path.len > 4095 || (volume.len == 0) != (path.len == 0) { return false; }
    var projection = Projection { volume: kboot_ddd::clip(volume,63), path: kboot_ddd::clip(path,4095), explicit: volume.len > 0 };
    var subject: u8[>..] = []; var account: u8[>..] = []; var disabled = false;
    if !resolve(db,ns,name,uid,node,node_uid,version,true,subject,account,disabled,projection) {
        if disabled { out.append("{\"mounted\":false}"); }
        return disabled;
    }
    let now = kboot_ddd::now_ms() / 1000;
    var payload: u8[>..] = [];
    var token: u8[>..] = [];
    if projection.audience.len > 0 {
        // Never fall back to an API bearer token on OIDC signing failure.
        var key: u8[>..] = [];
        if !enterprise_service::ensure_oidc_key(db,key) { return false; }
        payload.append("{\"iss\":\"https://kubernetes.default.svc.cluster.local\",\"aud\":[");
        json::format_string(payload,projection.audience[..]);
        payload.append("],\"sub\":"); json::format_string(payload,subject[..]);
        payload.append(",\"kubernetes.io\":{\"namespace\":"); json::format_string(payload,ns);
        payload.append(",\"pod\":{\"name\":"); json::format_string(payload,name);
        payload.append(",\"uid\":"); json::format_string(payload,uid);
        payload.append("},\"serviceaccount\":{\"uid\":"); json::format_string(payload,account[..]);
        payload.append(",\"name\":"); json::format_string(payload,projection.account_name[..]);
        format(payload,"}},\"nbf\":",now,",\"iat\":",now,",\"exp\":",now+projection.ttl,"}");
        if !tls_pki::jwt_sign_es256(key[..],"k3s-sa-key-1",payload[..],token) { return false; }
    } else {
        payload.append("{\"iss\":\"k3s/pod\",\"role\":\"serviceaccount\",\"sub\":");
        json::format_string(payload,subject[..]);
        payload.append(",\"pu\":"); json::format_string(payload,uid);
        payload.append(",\"nodeUID\":"); json::format_string(payload,node_uid);
        payload.append(",\"saUID\":"); json::format_string(payload,account[..]);
        if projection.explicit { payload.append(",\"pr\":true"); }
        format(payload,",\"iat\":",now,",\"exp\":",now+projection.ttl,"}");
        kboot_auth::jwt_sign_hs256(payload[..],secret,token);
    }
    if token.len == 0 { return false; }
    out.append("{\"mounted\":true,\"token\":");
    json::format_string(out,token[..]); out.push('}');
    return true;
}

// Resolve assignment, account, lease and mounted source in the same transaction
// as creation. The worker only chooses its public key and a declared path.
fn pod_certificate(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                   req: json::Node?, out: u8[>..]&) -> bool {
    let node = field(req,"nodeName"); let node_uid = field(req,"nodeUID");
    let uid = field(req,"uid"); let volume = field(req,"volume"); let path = field(req,"path");
    let version, ok = json::as_i64(json::member(req,"expectedVersion"));
    let csr = field(req,"stubPKCS10Request");
    let request = field(req,"requestName");
    if !ok || version <= 0 || volume.len == 0 || volume.len > 63 || path.len == 0 ||
       path.len > 4095 || path[0] == '/' || find(path,"..") >= 0 || request.len > 253 { return false; }
    var source = Projection { volume: kboot_ddd::clip(volume,63),
                              path: kboot_ddd::clip(path,4095), explicit: true, certificate: true, .. };
    var subject: u8[>..] = []; var account: u8[>..] = []; var disabled = false;
    let kind = "certificates.k8s.io/v1/podcertificaterequests";
    if kboot_ddd::is_err(kboot_orm::db_exec(db,"BEGIN;")) { return false; }
    var committed = false;
    defer { if !committed { let _ = kboot_orm::db_rollback(db); } }
    if !resolve_snapshot(db,ns,name,uid,node,node_uid,version,true,subject,account,disabled,source) { return false; }
    if request.len > 0 {
        var doc: u8[>..] = [];
        let found, err = generic_store::qry_get(db,kind,ns,request,doc);
        if !found || kboot_ddd::is_err(err) { return false; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(doc[..],nodes,buf);
        let spec = json::member(root,"spec");
        if perr.len != 0 || !spec || field(spec,"podName") != name || field(spec,"podUID") != uid ||
           field(spec,"nodeName") != node || field(spec,"nodeUID") != node_uid ||
           field(spec,"serviceAccountUID") != account[..] || field(spec,"serviceAccountName") != source.account_name[..] ||
           field(spec,"signerName") != source.signer[..] || csr.len == 0 || field(spec,"stubPKCS10Request") != csr { return false; }
        out.append("{\"certificateChain\":");
        json::format_string(out,field(json::member(root,"status"),"certificateChain"));
        out.push('}');
        return true;
    }
    var spki: u8[>..] = [];
    if !tls_pki::verify_pod_request(csr,spki) { return false; }
    var encoded: u8[>..] = []; base64::encode(encoded,spki[..]);
    var body: u8[>..] = [];
    body.append("{\"apiVersion\":\"certificates.k8s.io/v1\",\"kind\":\"PodCertificateRequest\",\"metadata\":{\"generateName\":\"pcr-\",\"namespace\":");
    json::format_string(body,ns);
    body.append("},\"spec\":{\"podName\":"); json::format_string(body,name);
    body.append(",\"podUID\":"); json::format_string(body,uid);
    body.append(",\"nodeName\":"); json::format_string(body,node);
    body.append(",\"nodeUID\":"); json::format_string(body,node_uid);
    body.append(",\"serviceAccountName\":"); json::format_string(body,source.account_name[..]);
    body.append(",\"serviceAccountUID\":"); json::format_string(body,account[..]);
    body.append(",\"signerName\":"); json::format_string(body,source.signer[..]);
    format(body,",\"maxExpirationSeconds\":",source.ttl,",\"pkixPublicKey\":");
    json::format_string(body,encoded[..]);
    body.append(",\"stubPKCS10Request\":"); json::format_string(body,csr);
    if source.annotations.len > 0 {
        body.append(",\"unverifiedUserAnnotations\":"); body.append(source.annotations[..]);
    }
    body.append("}}");
    var created: u8[>..] = [];
    let err = generic_store::cmd_create(db,kind,"certificates.k8s.io/v1","PodCertificateRequest",ns,body[..],created);
    if kboot_ddd::is_err(err) || kboot_ddd::is_err(kboot_orm::db_commit(db)) { return false; }
    committed = true;
    out.append(created[..]);
    return true;
}
