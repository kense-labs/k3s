// KK3s — Single-Binary K-Language K3s built on KBoot DDD + Kiri Container Runtime
// Subcommands:
//   kk3s server [--port 6443] [--db kk3s.db] [--node kk3s-node-1] [--kiri-socket PATH] [--token TOK]
//   kk3s kubeconfig [--server http://127.0.0.1:6443] [--token TOK]
//   kk3s doctor [--kiri-socket PATH]
//   kk3s version

import std;
import os;
import kboot;
import kboot_ddd;
import kboot_config;
import kboot_http;
import kboot_orm;
import kboot_realtime;
import src.infrastructure.schema;
import src.infrastructure.kiri_runtime;
import src.application.kubelet_service;
import src.interfaces.auth_middleware;
import src.interfaces.k8s_router;

fn run_doctor(sock_arg: const u8[:]) -> i32 {
    print("kk3s doctor (KBoot DDD + Kiri Runtime)");
    let rt, err = kiri_runtime::connect(sock_arg, 5000);
    if kboot_ddd::is_err(err) {
        print("  [FAIL] kiri socket: ", err.message[..]);
        return 1;
    }
    print("  [OK]   kiri socket: ", rt.socket_path[..]);
    let alive = kiri_runtime::kiri_ping(rt);
    if !alive {
        print("  [FAIL] kiri /_ping did not return 200 OK");
        return 1;
    }
    var ver: u8[>..] = [];
    let _ = kiri_runtime::kiri_version(rt, ver);
    print("  [OK]   kiri runtime: ", ver[..]);
    return 0;
}

fn main() {
    var cfg = kboot_config::Config { .. };
    let _ = kboot_config::config_load_dotenv_file(cfg, ".env", false);

    var mode: u8[..31] = "server";
    var port: i32 = kboot_config::config_get_int(cfg, "KK3S_PORT", 6443) as! i32;
    var db_path: u8[>..] = [];
    kboot_config::config_get(cfg, "KK3S_DB", "kk3s.db", db_path);
    var node_name: u8[>..] = [];
    kboot_config::config_get(cfg, "KK3S_NODE", "kk3s-node-1", node_name);
    var kiri_sock: u8[>..] = [];
    kboot_config::config_get(cfg, "KIRI_SOCKET", "", kiri_sock);
    var token: u8[>..] = [];
    kboot_config::config_get(cfg, "KK3S_TOKEN", "kk3s-dev-admin-token", token);
    var enc_key: u8[>..] = [];
    kboot_config::config_get(cfg, "KK3S_ENC_KEY", "kk3s-default-32byte-master-key!!", enc_key);
    var server_url: u8[>..] = [];
    var ca_data: u8[>..] = [];
    var tick_ms: i32 = kboot_config::config_get_int(cfg, "KK3S_TICK_MS", 1000) as! i32;

    let argc = arg_count();
    var i: i64 = 1;
    while i < argc {
        var a: u8[>..] = [];
        arg(i, a);
        if i == 1 && (a[..] == "server" || a[..] == "kubeconfig" || a[..] == "doctor" || a[..] == "version") {
            mode = kboot_ddd::clip(a[..], 31);
        } else if a[..] == "--port" && i + 1 < argc {
            i += 1; var v: u8[>..] = []; arg(i, v);
            let p, ok = parse_int(v[..]); if ok && p > 0 && p <= 65535 { port = p as! i32; }
        } else if a[..] == "--db" && i + 1 < argc {
            i += 1; db_path.clear(); arg(i, db_path);
        } else if a[..] == "--node" && i + 1 < argc {
            i += 1; node_name.clear(); arg(i, node_name);
        } else if a[..] == "--kiri-socket" && i + 1 < argc {
            i += 1; kiri_sock.clear(); arg(i, kiri_sock);
        } else if a[..] == "--token" && i + 1 < argc {
            i += 1; token.clear(); arg(i, token);
        } else if a[..] == "--enc-key" && i + 1 < argc {
            i += 1; enc_key.clear(); arg(i, enc_key);
        } else if a[..] == "--server" && i + 1 < argc {
            i += 1; server_url.clear(); arg(i, server_url);
        } else if a[..] == "--ca-data" && i + 1 < argc {
            i += 1; ca_data.clear(); arg(i, ca_data);
        } else if a[..] == "--tick-ms" && i + 1 < argc {
            i += 1; var v: u8[>..] = []; arg(i, v);
            let t, ok = parse_int(v[..]); if ok && t >= 100 { tick_ms = t as! i32; }
        }
        i += 1;
    }

    if mode[..] == "version" {
        print("kk3s v1.37.4+kk3s1 (KBoot DDD + Kiri Runtime)");
        return;
    }
    if mode[..] == "doctor" {
        exit(run_doctor(kiri_sock[..]));
    }
    if mode[..] == "kubeconfig" {
        if server_url.len == 0 {
            format(server_url, "http://127.0.0.1:", port);
        }
        var kc: u8[>..] = [];
        auth_middleware::render_kubeconfig(server_url[..], token[..], ca_data[..], kc);
        write_stdout(kc[..]);
        return;
    }

    // Server mode: SQLite3 WAL + Kiri runtime + KBoot Reactor
    var db, eopen = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(eopen) {
        write_stderr(str("fatal: failed opening database: ", eopen.message[..], "\n"));
        exit(1);
    }
    defer kboot_orm::db_close(db);

    let emig = schema::migrate_all(db);
    if kboot_ddd::is_err(emig) {
        write_stderr(str("fatal: schema migration failed: ", emig.message[..], "\n"));
        exit(1);
    }

    let rt, rerr = kiri_runtime::connect(kiri_sock[..], 10000);
    if kboot_ddd::is_err(rerr) {
        write_stderr(str("warn: kiri socket not reachable at startup (", rerr.message[..], "); running control-plane only\n"));
    }

    let sctx = k8s_router::ServerCtx {
        port: port,
        node_name: kboot_ddd::clip(node_name[..], 63),
        admin_token: kboot_ddd::clip(token[..], 127),
        jwt_secret: kboot_ddd::clip(token[..], 127),
        enc_master_key: kboot_ddd::clip(enc_key[..], 127),
        enc_key_id: "k1",
        kiri: rt,
    };
    var hub = kboot_realtime::WakeHub { .. };
    var metrics = kboot_config::Metrics { .. };

    // Initial node registration so `kubectl get nodes` is immediately Ready!
    let _ = kubelet_service::register_local_node(db, sctx.kiri, hub, sctx.node_name[..], kboot_ddd::now_ms());

    var app = kboot::configure("kk3s", "0.1.0");
    app.host = "127.0.0.1";
    app.port = port;
    app.db_path = kboot_ddd::clip(db_path[..], 255);
    app.jwt_secret = sctx.jwt_secret;

    write_stderr(str("kk3s server listening on http://127.0.0.1:", port, " node=", sctx.node_name[..], " kiri=", sctx.kiri.socket_path[..], "\n"));

    let rc = kboot::serve_forever(app, tick_ms) { is_tick, req, resp, now =>
        if is_tick {
            var stats: u8[>..] = [];
            k8s_router::run_reconcile_pass(sctx, db, hub, now, stats);
            let _ = kboot::maintenance_tick(db, "default", now);
        } else {
            k8s_router::dispatch(sctx, db, hub, metrics, req, resp);
        }
    };
    exit(rc);
}
