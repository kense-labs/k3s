// Interfaces Layer: Kubernetes API Server HTTP/1.1 Router powered by KBoot HTTP

namespace k8s_router;

import std;
import json;
import base64;
import kboot_ddd;
import kboot_config;
import kboot_http;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;
import src.domain.config_ctx;
import src.domain.enterprise_ctx;
import src.infrastructure.schema;
import src.infrastructure.kiri_runtime;
import src.application.apiserver_service;
import src.application.enterprise_service;
import src.application.scheduler_service;
import src.application.controller_service;
import src.application.kubelet_service;
import src.interfaces.k8s_format;
import src.interfaces.auth_middleware;
import src.interfaces.enterprise_router;

struct ServerCtx {
    port: i32 = 6443,
    https_port: i32 = 6443,
    node_name: u8[..63] = "k3s-node-1",
    admin_token: u8[..127] = "k3s-dev-admin-token",
    jwt_secret: u8[..127] = "k3s-dev-jwt-secret",
    enc_master_key: u8[..127] = "k3s-default-32byte-master-key!!",
    enc_key_id: u8[..31] = "k1",
    storage_dir: u8[..255] = "/tmp/k3s-storage",
    tls_internal_secret: u8[..63] = "",
    audit_log_path: u8[..255] = "",
    kiri: kiri_runtime::KiriClient = kiri_runtime::KiriClient { .. },
}

fn reply_err(resp: kboot_http::Response&, err: kboot_ddd::DomainError) {
    var out: u8[>..] = [];
    let code = k8s_format::format_domain_status(err, out);
    kboot_http::resp_json(resp, code, out[..]);
}

fn reply_auth_err(resp: kboot_http::Response&, code: i32, msg: const u8[:]) {
    var out: u8[>..] = [];
    let reason = if code == 401 { "Unauthorized" } else { "Forbidden" };
    k8s_format::format_k8s_status(code, reason, msg, out);
    kboot_http::resp_json(resp, code, out[..]);
}

fn extract_ns_from_path(path: const u8[:]) -> const u8[:] {
    let idx = find(path, "/namespaces/");
    if idx < 0 { return ""; }
    let rest = path[idx + 12..];
    let sl = find(rest, "/");
    // `/api/v1/namespaces/<name>` targets the cluster-scoped Namespace resource itself -> req_ns = ""
    return if sl > 0 { rest[..sl] } else { "" };
}

fn wants_table(req: const kboot_http::Request&) -> bool {
    let acc = kboot_http::req_header(req, "Accept");
    return find(acc, "as=Table") >= 0;
}

fn require_access(ctx: const ServerCtx&, db: const kboot_orm::Db&, req: const kboot_http::Request&, resp: kboot_http::Response&,
                  resource: const u8[:], id_out: auth_middleware::AuthIdentity&) -> bool {
    let id = auth_middleware::authenticate_full(db, req, ctx.admin_token[..], ctx.jwt_secret[..], ctx.tls_internal_secret[..], kboot_ddd::now_sec());
    if !id.authenticated {
        auth_middleware::write_audit_event(ctx.audit_log_path[..], id, req.method[..], req.path[..], resource, 401);
        reply_auth_err(resp, 401, "missing or invalid credentials");
        return false;
    }
    let req_ns = extract_ns_from_path(req.path[..]);
    if !auth_middleware::authorize_full(db, id, req.method[..], resource, req_ns) {
        auth_middleware::write_audit_event(ctx.audit_log_path[..], id, req.method[..], req.path[..], resource, 403);
        reply_auth_err(resp, 403, "RBAC policy denied access to resource");
        return false;
    }
    auth_middleware::write_audit_event(ctx.audit_log_path[..], id, req.method[..], req.path[..], resource, 200);
    id_out = id;
    return true;
}

// Helper: extract string member cleanly
fn jstr(node: json::Node?, key: const u8[:]) -> const u8[:] {
    let s, ok = json::as_string(json::member(node, key));
    return if ok { s } else { "" };
}

fn jint(node: json::Node?, key: const u8[:], defv: i64) -> i64 {
    let v, ok = json::as_i64(json::member(node, key));
    return if ok { v } else { defv };
}

fn jbool(node: json::Node?, key: const u8[:], defv: bool) -> bool {
    let v, ok = json::as_bool(json::member(node, key));
    return if ok { v } else { defv };
}

// Re-serialize a JSON object node of string key-values into `{...}`
fn serialize_str_map(obj: json::Node?, out: u8[>..]&) {
    out.push('{');
    if obj {
        var f = obj.first;
        var cnt: i64 = 0;
        while f {
            let v, ok = json::as_string(f);
            if ok && f.key.len > 0 {
                if cnt > 0 { out.push(','); }
                json::format_string(out, f.key);
                out.push(':');
                json::format_string(out, v);
                cnt += 1;
            }
            f .= f.next;
        }
    }
    out.push('}');
}

// Re-serialize a K8s Secret JSON `data` map (base64 values) into raw plaintext JSON `{"K":"V"}`
fn serialize_b64_str_map(obj: json::Node?, out: u8[>..]&) {
    out.push('{');
    if obj {
        var f = obj.first;
        var cnt: i64 = 0;
        while f {
            let v, ok = json::as_string(f);
            if ok && f.key.len > 0 {
                if cnt > 0 { out.push(','); }
                json::format_string(out, f.key);
                out.push(':');
                var dec: u8[>..] = [];
                if base64::decode(dec, v) {
                    json::format_string(out, dec[..]);
                } else {
                    json::format_string(out, v);
                }
                cnt += 1;
            }
            f .= f.next;
        }
    }
    out.push('}');
}

// Minimal K8s `k8s\0` protobuf wire decoder for Namespace / ConfigMap / Secret (`kubectl create ...`)
fn pb_varint(buf: const u8[:], pos: i64&) -> u64 {
    var val: u64 = 0;
    var shift: u32 = 0;
    while pos < buf.len && shift < 64 {
        let b = buf[pos];
        pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 { break; }
        shift += 7;
    }
    return val;
}

fn pb_skip(buf: const u8[:], pos: i64&, wtype: u64) {
    if wtype == 0 { let _ = pb_varint(buf, pos); }
    else if wtype == 1 { pos += 8; }
    else if wtype == 2 {
        let un = pb_varint(buf, pos);
        if un > (buf.len - pos) as! u64 { pos = buf.len; }
        else { pos += un as! i64; }
    }
    else if wtype == 5 { pos += 4; }
    else { pos = buf.len; }
    if pos > buf.len { pos = buf.len; }
}

fn pb_read_kv(entry: const u8[:], k_out: u8[>..]&, v_out: u8[>..]&) {
    k_out.clear(); v_out.clear();
    var p: i64 = 0;
    while p < entry.len {
        let tag = pb_varint(entry, p);
        let fnum = tag >> 3; let wt = tag & 7;
        if wt == 2 {
            let uln = pb_varint(entry, p);
            if uln > (entry.len - p) as! u64 { break; }
            let ln = uln as! i64;
            if fnum == 1 { k_out.append(entry[p..p + ln]); }
            else if fnum == 2 { v_out.append(entry[p..p + ln]); }
            p += ln;
        } else { pb_skip(entry, p, wt); }
    }
}

fn decode_k8s_pb_to_json(raw: const u8[:], is_secret: bool, out: u8[>..]&) -> bool {
    if raw.len < 5 || raw[0] != 'k' || raw[1] != '8' || raw[2] != 's' || raw[3] != 0 {
        return false;
    }
    var p: i64 = 4;
    var inner_s: i64 = 0; var inner_e: i64 = 0;
    while p < raw.len {
        let tag = pb_varint(raw, p);
        let fnum = tag >> 3; let wt = tag & 7;
        if fnum == 2 && wt == 2 {
            let uln = pb_varint(raw, p);
            if uln <= (raw.len - p) as! u64 { inner_s = p; inner_e = p + (uln as! i64); }
            break;
        }
        pb_skip(raw, p, wt);
    }
    if inner_e <= inner_s { return false; }
    let msg = raw[inner_s..inner_e];
    var name: u8[>..] = [];
    var labels_j: u8[>..] = []; var lbl_cnt: i64 = 0;
    var data_j: u8[>..] = []; var data_cnt: i64 = 0;
    var stype: u8[>..] = [];
    var imm = false;
    var kbuf: u8[>..] = []; var vbuf: u8[>..] = [];
    p = 0;
    while p < msg.len {
        let tag = pb_varint(msg, p);
        let fnum = tag >> 3; let wt = tag & 7;
        if fnum == 1 && wt == 2 {
            let uln = pb_varint(msg, p);
            if uln > (msg.len - p) as! u64 { break; }
            let ln = uln as! i64;
            let meta = msg[p..p + ln];
            var mp: i64 = 0;
            while mp < meta.len {
                let mt = pb_varint(meta, mp);
                let mf = mt >> 3; let mw = mt & 7;
                if mf == 1 && mw == 2 {
                    let umln = pb_varint(meta, mp);
                    if umln > (meta.len - mp) as! u64 { break; }
                    let mln = umln as! i64;
                    name.clear(); name.append(meta[mp..mp + mln]);
                    mp += mln;
                } else if mf == 11 && mw == 2 {
                    let umln = pb_varint(meta, mp);
                    if umln > (meta.len - mp) as! u64 { break; }
                    let mln = umln as! i64;
                    pb_read_kv(meta[mp..mp + mln], kbuf, vbuf);
                    if kbuf.len > 0 {
                        if lbl_cnt > 0 { labels_j.push(','); }
                        json::format_string(labels_j, kbuf[..]); labels_j.push(':'); json::format_string(labels_j, vbuf[..]);
                        lbl_cnt += 1;
                    }
                    mp += mln;
                } else { pb_skip(meta, mp, mw); }
            }
            p += ln;
        } else if (fnum == 2 || (is_secret && fnum == 4)) && wt == 2 {
            let uln = pb_varint(msg, p);
            if uln > (msg.len - p) as! u64 { break; }
            let ln = uln as! i64;
            pb_read_kv(msg[p..p + ln], kbuf, vbuf);
            if kbuf.len > 0 {
                if data_cnt > 0 { data_j.push(','); }
                json::format_string(data_j, kbuf[..]); data_j.push(':'); json::format_string(data_j, vbuf[..]);
                data_cnt += 1;
            }
            p += ln;
        } else if is_secret && fnum == 3 && wt == 2 {
            let uln = pb_varint(msg, p);
            if uln > (msg.len - p) as! u64 { break; }
            let ln = uln as! i64;
            stype.clear(); stype.append(msg[p..p + ln]);
            p += ln;
        } else if !is_secret && fnum == 4 && wt == 0 {
            imm = pb_varint(msg, p) != 0;
        } else { pb_skip(msg, p, wt); }
    }
    out.clear();
    out.append("{\"metadata\":{\"name\":");
    json::format_string(out, name[..]);
    out.append(",\"labels\":{"); out.append(labels_j[..]); out.append("}}");
    if is_secret {
        if stype.len > 0 { out.append(",\"type\":"); json::format_string(out, stype[..]); }
        out.append(",\"stringData\":{"); out.append(data_j[..]); out.push('}');
    } else {
        out.append(",\"data\":{"); out.append(data_j[..]); out.push('}');
        if imm { out.append(",\"immutable\":true"); }
    }
    out.push('}');
    return true;
}

// Extract K8s env array `[{"name":"K","value":"V"}]` into flat JSON object `{"K":"V"}`
fn extract_k8s_env_array(arr: json::Node?, out: u8[>..]&) {
    out.push('{');
    if arr {
        var item = arr.first;
        var cnt: i64 = 0;
        while item {
            let k = jstr(item, "name");
            let v = jstr(item, "value");
            if k.len > 0 {
                if cnt > 0 { out.push(','); }
                json::format_string(out, k);
                out.push(':');
                json::format_string(out, v);
                cnt += 1;
            }
            item .= item.next;
        }
    }
    out.push('}');
}

// Parse standard K8s Pod JSON OR flat Pod JSON cleanly
fn parse_pod_request(body: const u8[:], name_out: u8[>..]&, img_out: u8[>..]&,
                     cmd_out: u8[>..]&, args_out: u8[>..]&, env_out: u8[>..]&,
                     lbl_out: u8[>..]&, cm_ref_out: u8[>..]&, sec_ref_out: u8[>..]&,
                     cport_out: i64&, hport_out: i64&, rp_out: u8[>..]&,
                     posture_out: workload_ctx::PodSecurityPosture&) -> bool {
    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, err = json::parse(body, nodes, buf);
    if err.len > 0 { return false; }

    let meta = json::member(root, "metadata");
    let spec = json::member(root, "spec");

    var nm = jstr(meta, "name");
    if nm.len == 0 { nm = jstr(root, "name"); }
    name_out.append(nm);

    let lbls = json::member(meta, "labels");
    if lbls { serialize_str_map(lbls, lbl_out); }
    else if json::member(root, "labels") { serialize_str_map(json::member(root, "labels"), lbl_out); }
    else { lbl_out.append("{}"); }

    var img = jstr(root, "image");
    var cmd = jstr(root, "command");
    var args = jstr(root, "args");
    var cmr = jstr(root, "configMapRef");
    var secr = jstr(root, "secretRef");
    var cp = jint(root, "containerPort", 0);
    var hp = jint(root, "hostPort", 0);
    var rp = jstr(spec, "restartPolicy");
    if rp.len == 0 { rp = jstr(root, "restartPolicy"); }

    var posture = workload_ctx::PodSecurityPosture {
        host_network: jbool(spec, "hostNetwork", jbool(root, "hostNetwork", false)),
        host_pid: jbool(spec, "hostPID", jbool(root, "hostPID", false)),
        privileged: jbool(root, "privileged", false),
        run_as_non_root: jbool(root, "runAsNonRoot", false),
        allow_priv_esc: jbool(root, "allowPrivilegeEscalation", false),
        read_only_root_fs: jbool(root, "readOnlyRootFilesystem", false),
    };

    // Standard K8s spec.containers[0]
    let ctrs = json::member(spec, "containers");
    if ctrs {
        var c0 .= ctrs.first;
        if c0 {
        let ci = jstr(c0, "image");
        if ci.len > 0 { img = ci; }
        let cmd_arr = json::member(c0, "command");
        if cmd_arr {
            var cf .= cmd_arr.first;
            if cf {
                let c0s, okc = json::as_string(cf);
                if okc && c0s.len > 0 { cmd = c0s; }
                var cur .= cf.next;
                if cur {
                    let s1, ok1 = json::as_string(cur);
                    var cn .= cur.next;
                    if ok1 && s1 == "-c" && cn {
                        let s2, ok2 = json::as_string(cn);
                        if ok2 { args = s2; }
                    } else {
                        var joined: u8[>..] = [];
                        var k: i64 = 0;
                        while cur {
                            let tok, okt = json::as_string(cur);
                            if okt {
                                if k > 0 { joined.push(' '); }
                                joined.append(tok);
                                k += 1;
                            }
                            cur .= cur.next;
                        }
                        if joined.len > 0 { args_out.append(joined[..]); }
                    }
                }
            }
        }
        let args_arr = json::member(c0, "args");
        if args_arr && args_out.len == 0 {
            var cur .= args_arr.first;
            if cur {
                let a0, oka0 = json::as_string(cur);
                var an .= cur.next;
                if oka0 && a0 == "-c" && an {
                    let a1, oka1 = json::as_string(an);
                    if oka1 { args_out.append(a1); }
                } else {
                    var k: i64 = 0;
                    while cur {
                        let tok, okt = json::as_string(cur);
                        if okt {
                            if k > 0 { args_out.push(' '); }
                            args_out.append(tok);
                            k += 1;
                        }
                        cur .= cur.next;
                    }
                }
            }
        }
        let env_arr = json::member(c0, "env");
        if env_arr { extract_k8s_env_array(env_arr, env_out); }
        let env_from = json::member(c0, "envFrom");
        if env_from {
            var ef .= env_from.first;
            while ef {
                let cm_name = jstr(json::member(ef, "configMapRef"), "name");
                if cm_name.len > 0 { cmr = cm_name; }
                let sec_name = jstr(json::member(ef, "secretRef"), "name");
                if sec_name.len > 0 { secr = sec_name; }
                ef .= ef.next;
            }
        }
        let ports = json::member(c0, "ports");
        if ports {
            var pf .= ports.first;
            if pf {
                cp = jint(pf, "containerPort", cp);
                hp = jint(pf, "hostPort", hp);
            }
        }
        let sc = json::member(c0, "securityContext");
        if sc {
            posture.privileged = jbool(sc, "privileged", posture.privileged);
            posture.run_as_non_root = jbool(sc, "runAsNonRoot", posture.run_as_non_root);
            posture.allow_priv_esc = jbool(sc, "allowPrivilegeEscalation", posture.allow_priv_esc);
            posture.read_only_root_fs = jbool(sc, "readOnlyRootFilesystem", posture.read_only_root_fs);
        }
        }
    }

    if env_out.len == 0 {
        let flat_env = json::member(root, "env");
        if flat_env { serialize_str_map(flat_env, env_out); } else { env_out.append("{}"); }
    }
    if args_out.len == 0 && args.len > 0 { args_out.append(args); }
    img_out.append(img);
    cmd_out.append(cmd);
    cm_ref_out.append(cmr);
    sec_ref_out.append(secr);
    cport_out = cp;
    hport_out = hp;
    rp_out.append(rp);
    posture_out = posture;
    return true;
}

// Trigger full control-plane + kubelet reconciliation pass
fn run_reconcile_pass(ctx: const ServerCtx&, db: const kboot_orm::Db&,
                      hub: kboot_realtime::WakeHub&, now_ms: i64,
                      out_json: u8[>..]&) {
    let c_ops = controller_service::reconcile_controllers_ext(db, hub, ctx.storage_dir[..], now_ms);
    let s_ops = scheduler_service::schedule_pending_pods(db, hub, now_ms);
    let k_ops = kubelet_service::kubelet_sync_once(db, ctx.kiri, hub, ctx.node_name[..], ctx.enc_master_key[..], now_ms);
    let e_ops = controller_service::reconcile_endpoints(db, now_ms);
    format(out_json, "{\"controller_ops\":", c_ops, ",\"scheduled\":", s_ops, ",\"kubelet_ops\":", k_ops, ",\"endpoints_synced\":", e_ops, "}");
}

// ---------------------------------------------------------------------------
// Main HTTP Request Dispatcher
// ---------------------------------------------------------------------------

fn dispatch(ctx: const ServerCtx&, db: const kboot_orm::Db&,
            hub: kboot_realtime::WakeHub&, metrics: kboot_config::Metrics&,
            req: kboot_http::Request&, resp: kboot_http::Response&) {
    kboot_config::metric_inc(metrics, "k3s_apiserver_requests_total", 1);

    // 1. Unauthenticated Health & Discovery endpoints (kubectl compatibility)
    if kboot_http::match_route("GET", "/healthz", req) || kboot_http::match_route("GET", "/livez", req) || kboot_http::match_route("GET", "/readyz", req) {
        kboot_http::resp_text(resp, 200, "ok\n");
        return;
    }
    if kboot_http::match_route("GET", "/version", req) {
        kboot_http::resp_json(resp, 200, "{\"major\":\"1\",\"minor\":\"37\",\"gitVersion\":\"v1.37.4+k3s1\",\"platform\":\"k3s/kiri\"}");
        return;
    }
    if kboot_http::match_route("GET", "/api", req) {
        var out: u8[>..] = [];
        k8s_format::format_api_discovery(ctx.port, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_core_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis", req) {
        var crds: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, crds);
        var out: u8[>..] = [];
        k8s_format::format_apis_groups_with_crds(crds[..], out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_apps_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/batch/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_batch_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/networking.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_networking_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_rbac_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/apiextensions.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_apiext_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/openapi/v2", req) {
        if find(kboot_http::req_header(req, "Accept"), "protobuf") >= 0 {
            var pb: u8[5] = [0x0a, 0x03, '2', '.', '0'];
            kboot_http::resp_bytes(resp, 200, "application/octet-stream", pb[..]);
            return;
        }
        kboot_http::resp_json(resp, 200, "{\"swagger\":\"2.0\",\"info\":{\"title\":\"Kubernetes\",\"version\":\"v1.37.4+k3s1\"},\"paths\":{},\"definitions\":{}}");
        return;
    }
    if kboot_http::match_route("GET", "/openapi/v3", req) {
        kboot_http::resp_json(resp, 200, "{\"paths\":{}}");
        return;
    }
    if kboot_http::match_route("GET", "/metrics", req) {
        var out: u8[>..] = [];
        kboot_config::metrics_render_prometheus(metrics, out);
        kboot_http::resp_bytes(resp, 200, "text/plain; version=0.0.4", out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/k3s/ddd", req) {
        var out: u8[>..] = [];
        out.append("{\"architecture\":\"KBoot-DDD-4-Layer\",\"edition\":\"Enterprise-GA\",\"runtime\":\"kiri\",\"bounded_contexts\":[\"cluster\",\"workload\",\"configuration\",\"runtime\",\"enterprise\"],\"kiri_socket\":");
        json::format_string(out, ctx.kiri.socket_path[..]);
        out.append(",\"kiri_alive\":");
        out.append(if ctx.kiri.socket_path.len > 0 && kiri_runtime::kiri_ping(ctx.kiri) { "true" } else { "false" });
        out.push('}');
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }

    // 2. Manual reconcile endpoint (authenticated admin)
    if kboot_http::match_route("POST", "/k3s/reconcile", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        var out: u8[>..] = [];
        run_reconcile_pass(ctx, db, hub, kboot_ddd::now_ms(), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }

    // 3. Namespaces
    if kboot_http::match_route("GET", "/api/v1/namespaces", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "namespaces", id) { return; }
        var items: cluster_ctx::NamespaceAggregate[>..] = [];
        let err = apiserver_service::qry_list_namespaces(db, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_namespace_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "namespaces", id) { return; }
        var pb_json: u8[>..] = [];
        let body_slice = if decode_k8s_pb_to_json(req.body[..], false, pb_json) { pb_json[..] } else { req.body[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(body_slice, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let meta = json::member(root, "metadata");
        var nm = jstr(meta, "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        var psa = jstr(json::member(meta, "labels"), "pod-security.kubernetes.io/enforce");
        if psa.len == 0 { psa = jstr(root, "psaEnforce"); }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], "cluster");
        var created = cluster_ctx::NamespaceAggregate { .. };
        let err = apiserver_service::cmd_create_namespace(db, hub, nm, psa, corr, created);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_namespace(created, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "namespaces", id) { return; }
        let name = kboot_http::req_param(req, "name");
        var ns = cluster_ctx::NamespaceAggregate { .. };
        let found, err = apiserver_service::qry_get_namespace(db, name, ns);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("namespace", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_namespace(ns, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "namespaces", id) { return; }
        let name = kboot_http::req_param(req, "name");
        let corr = kboot_ddd::correlation_new("user", id.subject[..], "cluster");
        let err = apiserver_service::cmd_delete_namespace(db, hub, name, corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    // 4. Nodes (GET list with Table support, POST agent registration/heartbeat, GET single)
    if kboot_http::match_route("GET", "/api/v1/nodes", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        var items: cluster_ctx::NodeAggregate[>..] = [];
        let err = apiserver_service::qry_list_nodes(db, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_nodes_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_node_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/nodes", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        var nm = jstr(json::member(root, "metadata"), "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        let ip = jstr(root, "ip");
        let rtver = jstr(root, "runtimeVersion");
        let arch = jstr(root, "arch");
        let lease_ms = jint(root, "leaseMs", 30000);
        let corr = kboot_ddd::correlation_new("agent", id.subject[..], "cluster");
        var nd = cluster_ctx::NodeAggregate { .. };
        let err = apiserver_service::cmd_register_or_renew_node(
            db, hub, nm, if ip.len > 0 { ip } else { "127.0.0.1" },
            if rtver.len > 0 { rtver } else { "kiri://agent" },
            if arch.len > 0 { arch } else { "arm64" }, lease_ms, kboot_ddd::now_ms(), corr, nd,
        );
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_node(nd, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/nodes/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        let name = kboot_http::req_param(req, "name");
        var node = cluster_ctx::NodeAggregate { .. };
        let found, err = apiserver_service::qry_get_node(db, name, node);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("node", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_node(node, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }

    // 5. Pods (list all / list ns / create / get / delete / log / exec / watch)
    if kboot_http::match_route("GET", "/api/v1/pods", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        var items: workload_ctx::PodAggregate[>..] = [];
        let err = apiserver_service::qry_list_pods(db, "", items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_pod_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/watch/namespaces/{ns}/pods", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var items: workload_ctx::PodAggregate[>..] = [];
        let err = apiserver_service::qry_list_pods(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        for i in items.len {
            let ev_type = if items[i].deletion_timestamp_ms > 0 { "DELETED" } else { "ADDED" };
            out.append("{\"type\":");
            json::format_string(out, ev_type);
            out.append(",\"object\":");
            k8s_format::format_pod(items[i], out);
            out.append("}\n");
        }
        kboot_http::resp_bytes(resp, 200, "application/json", out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var items: workload_ctx::PodAggregate[>..] = [];
        let err = apiserver_service::qry_list_pods(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        if find(req.query[..], "watch=true") >= 0 || find(req.query[..], "watch=1") >= 0 {
            for i in items.len {
                let ev_type = if items[i].deletion_timestamp_ms > 0 { "DELETED" } else { "ADDED" };
                out.append("{\"type\":");
                json::format_string(out, ev_type);
                out.append(",\"object\":");
                k8s_format::format_pod(items[i], out);
                out.append("}\n");
            }
            kboot_http::resp_bytes(resp, 200, "application/json", out[..]);
            return;
        }
        if wants_table(req) { k8s_format::format_pods_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_pod_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let qerr = enterprise_service::check_namespace_quota(db, ns, "pods");
        if kboot_ddd::is_err(qerr) { reply_err(resp, qerr); return; }
        var nm: u8[>..] = []; var img: u8[>..] = []; var cmd: u8[>..] = []; var args: u8[>..] = [];
        var envj: u8[>..] = []; var lblj: u8[>..] = []; var cmr: u8[>..] = []; var secr: u8[>..] = [];
        var rp: u8[>..] = []; var cp: i64 = 0; var hp: i64 = 0;
        var posture = workload_ctx::PodSecurityPosture { .. };
        if !parse_pod_request(req.body[..], nm, img, cmd, args, envj, lblj, cmr, secr, cp, hp, rp, posture) {
            reply_err(resp, kboot_ddd::err_validation("body", "invalid Pod JSON"));
            return;
        }
        // Extract optional PVC claimName & mountPath for local-path volume mounts
        var pvc_nm: u8[..63] = "";
        var mnt_p: u8[..127] = "";
        var pnodes: json::Node[>..] = []; var pbuf: u8[>..] = [];
        let proot, pperr = json::parse(req.body[..], pnodes, pbuf);
        if pperr.len == 0 {
            let pspec = json::member(proot, "spec");
            let vols = json::member(pspec, "volumes");
            if vols {
                var v0 .= vols.first;
                if v0 {
                    let cn = jstr(json::member(v0, "persistentVolumeClaim"), "claimName");
                    if cn.len > 0 { pvc_nm = kboot_ddd::clip(cn, 63); }
                }
            }
            let ctrs = json::member(pspec, "containers");
            if ctrs {
                var c0 .= ctrs.first;
                if c0 {
                    let vms = json::member(c0, "volumeMounts");
                    if vms {
                        var vm0 .= vms.first;
                        if vm0 {
                            let mp = jstr(vm0, "mountPath");
                            if mp.len > 0 { mnt_p = kboot_ddd::clip(mp, 127); }
                        }
                    }
                }
            }
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var created = workload_ctx::PodAggregate { .. };
        let err = apiserver_service::cmd_create_pod_ext(
            db, hub, ns, nm[..], img[..], cmd[..], args[..], envj[..], lblj[..],
            cmr[..], secr[..], cp, hp, rp[..], "", pvc_nm[..], mnt_p[..], "", "", "", posture, corr, created,
        );
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_pod(created, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/log", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var pod = workload_ctx::PodAggregate { .. };
        let found, err = apiserver_service::qry_get_pod(db, ns, name, pod);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return; }
        if pod.kiri_container_id.len == 0 {
            reply_err(resp, kboot_ddd::err_validation("pod", "container not yet started in Kiri"));
            return;
        }
        var logs: u8[>..] = [];
        let lerr = kiri_runtime::kiri_container_logs(ctx.kiri, pod.kiri_container_id[..], logs);
        if kboot_ddd::is_err(lerr) { reply_err(resp, lerr); return; }
        kboot_http::resp_text(resp, 200, logs[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/exec", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods/exec", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var pod = workload_ctx::PodAggregate { .. };
        let found, err = apiserver_service::qry_get_pod(db, ns, name, pod);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return; }
        if pod.kiri_container_id.len == 0 {
            reply_err(resp, kboot_ddd::err_validation("pod", "container not running in Kiri"));
            return;
        }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let cmd_s = jstr(root, "cmd");
        var exec_out: u8[>..] = [];
        let eerr = kiri_runtime::kiri_exec_container(ctx.kiri, pod.kiri_container_id[..], cmd_s, exec_out);
        if kboot_ddd::is_err(eerr) { reply_err(resp, eerr); return; }
        var out: u8[>..] = [];
        out.append("{\"output\":");
        json::format_string(out, exec_out[..]);
        out.push('}');
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var pod = workload_ctx::PodAggregate { .. };
        let found, err = apiserver_service::qry_get_pod(db, ns, name, pod);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_pod(pod, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/pods/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var pod = workload_ctx::PodAggregate { .. };
        let err = apiserver_service::cmd_delete_pod(db, hub, ns, name, kboot_ddd::now_ms(), corr, pod);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_pod(pod, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }

    // 6. Deployments (apps/v1)
    if kboot_http::match_route("GET", "/apis/apps/v1/deployments", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        var items: workload_ctx::DeploymentAggregate[>..] = [];
        let err = apiserver_service::qry_list_deployments(db, "", items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_deployment_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/deployments", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var items: workload_ctx::DeploymentAggregate[>..] = [];
        let err = apiserver_service::qry_list_deployments(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_deployments_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_deployment_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/apis/apps/v1/namespaces/{ns}/deployments", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let meta = json::member(root, "metadata");
        let spec = json::member(root, "spec");
        var nm = jstr(meta, "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        let reps = jint(spec, "replicas", jint(root, "replicas", 1));
        var img = jstr(root, "image");
        var cmd = jstr(root, "command");
        var args = jstr(root, "args");
        var env_s: u8[>..] = [];
        var cmr = jstr(root, "configMapRef");
        var secr = jstr(root, "secretRef");
        var cp = jint(root, "containerPort", 0);
        var sk: u8[..63] = "app";
        var sv: u8[..63] = kboot_ddd::clip(nm, 63);

        let ml = json::member(json::member(spec, "selector"), "matchLabels");
        if ml {
            var mf .= ml.first;
            if mf {
                let v, ok = json::as_string(mf);
                if ok && mf.key.len > 0 { sk = kboot_ddd::clip(mf.key, 63); sv = kboot_ddd::clip(v, 63); }
            }
        }
        let ctrs = json::member(json::member(json::member(spec, "template"), "spec"), "containers");
        if ctrs {
            var c0 .= ctrs.first;
            if c0 {
                let ci = jstr(c0, "image"); if ci.len > 0 { img = ci; }
                let cmd_arr = json::member(c0, "command");
                if cmd_arr {
                    var cf .= cmd_arr.first;
                    if cf {
                        let c0s, okc = json::as_string(cf);
                        if okc { cmd = c0s; }
                        var cur .= cf.next;
                        if cur {
                            let s1, ok1 = json::as_string(cur);
                            var cn .= cur.next;
                            if ok1 && s1 == "-c" && cn {
                                let s2, ok2 = json::as_string(cn);
                                if ok2 { args = s2; }
                            }
                        }
                    }
                }
                let args_arr = json::member(c0, "args");
                if args_arr && args.len == 0 {
                    var af .= args_arr.first;
                    if af {
                        let a0, oka = json::as_string(af);
                        if oka { args = a0; }
                    }
                }
                let env_arr = json::member(c0, "env");
                if env_arr { extract_k8s_env_array(env_arr, env_s); }
                let ports = json::member(c0, "ports");
                if ports {
                    var pf .= ports.first;
                    if pf { cp = jint(pf, "containerPort", cp); }
                }
            }
        }
        if env_s.len == 0 { env_s.append("{}"); }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var created = workload_ctx::DeploymentAggregate { .. };
        let err = apiserver_service::cmd_create_deployment(
            db, hub, ns, nm, reps, img, cmd, args, env_s[..], cmr, secr, cp, sk[..], sv[..], corr, created,
        );
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_deployment(created, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/scale", req) || kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/scale", req) || kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/deployments/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let reps = jint(json::member(root, "spec"), "replicas", jint(root, "replicas", -1));
        let exp_v = jint(root, "expectedVersion", 0);
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var updated = workload_ctx::DeploymentAggregate { .. };
        // Check if PATCH carries a rolling-update container image change
        var new_img: u8[..255] = "";
        var new_args: u8[..511] = "";
        let tmpl_ctrs = json::member(json::member(json::member(json::member(root, "spec"), "template"), "spec"), "containers");
        if tmpl_ctrs {
            var tc0 .= tmpl_ctrs.first;
            if tc0 {
                let ci = jstr(tc0, "image");
                if ci.len > 0 { new_img = kboot_ddd::clip(ci, 255); }
                let ca = json::member(tc0, "args");
                if ca { var a0 .= ca.first; if a0 { let s0, ok0 = json::as_string(a0); if ok0 { new_args = kboot_ddd::clip(s0, 511); } } }
            }
        }
        var err = kboot_ddd::ok_err();
        if new_img.len > 0 {
            err = apiserver_service::cmd_update_deployment_image(db, hub, ns, name, new_img[..], new_args[..], exp_v, corr, updated);
            if !kboot_ddd::is_err(err) && json::member(json::member(root, "spec"), "replicas") {
                err = apiserver_service::cmd_scale_deployment(db, hub, ns, name, reps, updated.meta.version, corr, updated);
            }
        } else {
            err = apiserver_service::cmd_scale_deployment(db, hub, ns, name, reps, exp_v, corr, updated);
        }
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_deployment(updated, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/deployments/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var dep = workload_ctx::DeploymentAggregate { .. };
        let found, err = apiserver_service::qry_get_deployment(db, ns, name, dep);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("deployment", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_deployment(dep, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/apis/apps/v1/namespaces/{ns}/deployments/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        let err = apiserver_service::cmd_delete_deployment(db, hub, ns, name, kboot_ddd::now_ms(), corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    // 7. ConfigMaps
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/configmaps", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var items: config_ctx::ConfigMapAggregate[>..] = [];
        let err = apiserver_service::qry_list_configmaps(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_configmap_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/configmaps", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let qerr = enterprise_service::check_namespace_quota(db, ns, "configmaps");
        if kboot_ddd::is_err(qerr) { reply_err(resp, qerr); return; }
        var pb_json: u8[>..] = [];
        let body_slice = if decode_k8s_pb_to_json(req.body[..], false, pb_json) { pb_json[..] } else { req.body[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(body_slice, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        var nm = jstr(json::member(root, "metadata"), "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        var data_s: u8[>..] = [];
        serialize_str_map(json::member(root, "data"), data_s);
        let imm = jbool(root, "immutable", false);
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var cm = config_ctx::ConfigMapAggregate { .. };
        let err = apiserver_service::cmd_upsert_configmap(db, hub, ns, nm, data_s[..], imm, corr, cm);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_configmap(cm, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/configmaps/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var cm = config_ctx::ConfigMapAggregate { .. };
        let found, err = apiserver_service::qry_get_configmap(db, ns, name, cm);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("configmap", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_configmap(cm, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }

    // 8. Secrets (Encrypted-at-Rest in SQLite!)
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/secrets", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "secrets", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var items: config_ctx::SecretAggregate[>..] = [];
        let err = apiserver_service::qry_list_secrets(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"v1\",\"kind\":\"SecretList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        for i in items.len {
            if i > 0 { out.push(','); }
            var sec = config_ctx::SecretAggregate { .. };
            var pt: u8[>..] = [];
            let _, derr = apiserver_service::qry_get_secret_decrypted(db, ctx.enc_master_key[..], items[i].ns[..], items[i].name[..], sec, pt);
            if kboot_ddd::is_err(derr) { reply_err(resp, derr); return; }
            k8s_format::format_secret(items[i], pt[..], out);
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/secrets", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "secrets", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let qerr = enterprise_service::check_namespace_quota(db, ns, "secrets");
        if kboot_ddd::is_err(qerr) { reply_err(resp, qerr); return; }
        var pb_json: u8[>..] = [];
        let body_slice = if decode_k8s_pb_to_json(req.body[..], true, pb_json) { pb_json[..] } else { req.body[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(body_slice, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        var nm = jstr(json::member(root, "metadata"), "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        let stype = jstr(root, "type");
        var data_s: u8[>..] = [];
        let data_node = json::member(root, "data");
        if data_node && data_node.first { serialize_b64_str_map(data_node, data_s); }
        else { serialize_str_map(json::member(root, "stringData"), data_s); }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var sec = config_ctx::SecretAggregate { .. };
        let err = apiserver_service::cmd_create_secret(db, hub, ctx.enc_master_key[..], ctx.enc_key_id[..], ns, nm, stype, data_s[..], corr, sec);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_secret(sec, data_s[..], out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/secrets/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "secrets", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var sec = config_ctx::SecretAggregate { .. };
        var pt: u8[>..] = [];
        let found, err = apiserver_service::qry_get_secret_decrypted(db, ctx.enc_master_key[..], ns, name, sec, pt);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("secret", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_secret(sec, pt[..], out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }

    // 9. Services & Endpoints
    if kboot_http::match_route("GET", "/api/v1/services", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services", id) { return; }
        var items: config_ctx::ServiceAggregate[>..] = [];
        let err = apiserver_service::qry_list_services(db, "", items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_service_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/services", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var items: config_ctx::ServiceAggregate[>..] = [];
        let err = apiserver_service::qry_list_services(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_service_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/services/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var items: config_ctx::ServiceAggregate[>..] = [];
        let err = apiserver_service::qry_list_services(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        for i in items.len {
            if items[i].name[..] == name {
                var out: u8[>..] = [];
                k8s_format::format_service(items[i], out);
                kboot_http::resp_json(resp, 200, out[..]);
                return;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("service", name));
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/services", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        var nm = jstr(json::member(root, "metadata"), "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        let spec = json::member(root, "spec");
        let stype = jstr(spec, "type");
        var port = jint(root, "port", 80);
        var tport = jint(root, "targetPort", port);
        let ports = json::member(spec, "ports");
        if ports {
            var pf .= ports.first;
            if pf {
                port = jint(pf, "port", port);
                tport = jint(pf, "targetPort", port);
            }
        }
        var sk: u8[..63] = "app";
        var sv: u8[..63] = kboot_ddd::clip(nm, 63);
        let sel = json::member(spec, "selector");
        if sel {
            var sf .= sel.first;
            if sf {
                let v, ok = json::as_string(sf);
                if ok && sf.key.len > 0 { sk = kboot_ddd::clip(sf.key, 63); sv = kboot_ddd::clip(v, 63); }
            }
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var created = config_ctx::ServiceAggregate { .. };
        let err = apiserver_service::cmd_create_service(db, hub, ns, nm, stype, port, tport, sk[..], sv[..], corr, created);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_service(created, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/endpoints", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "endpoints", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var items: apiserver_service::EndpointRecord[>..] = [];
        let err = apiserver_service::qry_list_endpoints(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_endpoints_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/endpoints/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "endpoints", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var items: apiserver_service::EndpointRecord[>..] = [];
        let err = apiserver_service::qry_list_endpoints(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        for i in items.len {
            if items[i].name[..] == name {
                var out: u8[>..] = [];
                k8s_format::format_endpoints(items[i], out);
                kboot_http::resp_json(resp, 200, out[..]);
                return;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("endpoints", name));
        return;
    }

    // 10. Enterprise routes (DaemonSet, Job, CronJob, PVC, Ingress, SA/TokenRequest, RBAC, Quota, Events, CRDs, Agent Status)
    if enterprise_router::dispatch_enterprise(db, hub, ctx.admin_token[..], ctx.jwt_secret[..], ctx.tls_internal_secret[..], ctx.audit_log_path[..], req, resp) {
        return;
    }

    var nf: u8[>..] = [];
    k8s_format::format_k8s_status(404, "NotFound", req.path[..], nf);
    kboot_http::resp_json(resp, 404, nf[..]);
}
