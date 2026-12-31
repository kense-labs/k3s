namespace node_relay;

import std;
import src.domain.cluster_ctx;
import os;
import net;
import base64;
import channel;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import json;
import crypto_tls;
import src.infrastructure.cri_runtime;
import src.infrastructure.tls_pki;
import src.infrastructure.network_policy_store;

struct RelayPolicyCtx {
    db_target: u8[..255] = "",
    api_host: u8[..127] = "",
    api_port: i32 = 0,
    api_ca: u8[..255] = "",
    api_token: u8[..127] = "",
}

fn relay_netpol_allowed(pctx: const RelayPolicyCtx&, wdb: const kboot_orm::Db&, has_wdb: bool,
                        pod_uid: const u8[:], port: i32,
                        src_ip: const u8[:], udp: bool) -> bool {
    if pctx.db_target.len == 0 && pctx.api_host.len == 0 { return true; }
    if pod_uid.len == 0 || port <= 0 || port > 65535 { return false; }
    if pctx.db_target.len > 0 {
        if !has_wdb { return false; }
        return network_policy_store::flow_allowed(wdb, pod_uid, port, src_ip, udp);
    }
    if pctx.api_host.len > 0 && pctx.api_port > 0 && pctx.api_token.len > 0 && pctx.api_ca.len > 0 {
        var body: u8[>..] = [];
        body.append("{\"srcIp\":"); json::format_string(body, src_ip);
        body.append(",\"dstUid\":"); json::format_string(body, pod_uid);
        format(body, ",\"port\":", port, ",\"protocol\":\"", if udp { "UDP" } else { "TCP" }, "\"}");
        var code: i32 = 0; var resp: u8[>..] = [];
        let err = tls_pki::https_request(pctx.api_host[..], pctx.api_port, pctx.api_ca[..], "POST", "/_k3s/overlay/allow", pctx.api_token[..], body[..], code, resp, "", 2000);
        return !kboot_ddd::is_err(err) && code == 200 && resp[..] == "{\"allowed\":true}";
    }
    return false;
}

fn derive_relay_secret(jwt_secret: const u8[:]) -> u8[..63] {
    var hex: u8[>..] = [];
    kboot_auth::hmac_sha256_hex(jwt_secret, "k3s-node-relay-v1", hex);
    return kboot_ddd::clip(hex[..], 63);
}

// Per-node control-plane admin secret: allows CP -> node EXEC/LOGS/POD_RESIZE while
// preventing any compromised worker node from invoking admin verbs on other nodes or CP.
fn derive_node_admin_secret(jwt_secret: const u8[:], node_name: const u8[:]) -> u8[..63] {
    var hex: u8[>..] = [];
    var msg: u8[>..] = [];
    format(msg, "k3s-node-relay-admin-v1:", node_name);
    kboot_auth::hmac_sha256_hex(jwt_secret, msg[..], hex);
    return kboot_ddd::clip(hex[..], 63);
}

fn ct_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len == 0 || a.len != b.len { return false; }
    var diff: u8 = 0;
    for i in a.len { diff |= a[i] ^ b[i]; }
    return diff == 0;
}

fn read_line(fd: i64, out: u8[>..]&, max_bytes: i64) -> bool {
    out.clear();
    var ch: u8[>..] = [];
    while out.len < max_bytes {
        ch.clear();
        let n = net::read(fd, ch, 1);
        if n <= 0 { return false; }
        if ch[0] == '\n' {
            if out.len > 0 && out[out.len - 1] == '\r' { out.pop(); }
            return true;
        }
        out.push(ch[0]);
    }
    return false;
}

fn read_exact(fd: i64, n_want: i64, out: u8[>..]&) -> bool {
    out.clear();
    if n_want <= 0 { return true; }
    var tmp: u8[>..] = [];
    while out.len < n_want {
        let need = n_want - out.len;
        let take = if need > 16384 { 16384 } else { need };
        tmp.clear();
        let n = net::read(fd, tmp, take);
        if n <= 0 { return false; }
        out.append(tmp[..]);
    }
    return out.len == n_want;
}

fn next_tok(line: const u8[:], pos: i64&) -> const u8[:] {
    while pos < line.len && line[pos] == ' ' { pos += 1; }
    let s = pos;
    while pos < line.len && line[pos] != ' ' { pos += 1; }
    return line[s..pos];
}

// Relay raw TCP streams bidirectionally between `a` and `b`.
fn pump_pair(a: i64, b: i64) {
    let _ = net::set_timeout(a, 50, 5000);
    let _ = net::set_timeout(b, 50, 5000);
    var buf: u8[>..] = [];
    var a_eof = false;
    var b_eof = false;
    var last_active = clock_ns();
    while !(a_eof && b_eof) && (clock_ns() - last_active) < 600000000000 {
        var moved = false;
        if !a_eof {
            buf.clear();
            let n = net::read_some(a, buf, 16384);
            if n > 0 {
                if !net::write_all(b, buf[..]) { break; }
                moved = true;
            } else if n == 0 {
                a_eof = true;
                let _ = net::shutdown_write(b);
            } else if n != -2 {
                break;
            }
        }
        if !b_eof {
            buf.clear();
            let n = net::read_some(b, buf, 16384);
            if n > 0 {
                if !net::write_all(a, buf[..]) { break; }
                moved = true;
            } else if n == 0 {
                b_eof = true;
                let _ = net::shutdown_write(a);
            } else if n != -2 {
                break;
            }
        }
        if moved { last_active = clock_ns(); }
        else { sleep_ms(2); }
    }
}

fn relay_all_zero32(b: const u8[:]) -> bool {
    if b.len != 32 { return true; }
    var acc: u8 = 0;
    for i in 32 { acc |= b[i]; }
    return acc == 0;
}

fn relay_install_keys(ch: crypto_tls::Channel&, secret: const u8[:], shared: const u8[:],
                      c_nonce: const u8[:], s_nonce: const u8[:], is_server: bool) {
    var k_c2s_in: u8[>..] = [];
    k_c2s_in.append(secret);
    k_c2s_in.append("|k3s-relay-c2s-key|");
    k_c2s_in.append(shared);
    k_c2s_in.append(c_nonce);
    k_c2s_in.append(s_nonce);
    let k_c2s = kboot_auth::sha256(k_c2s_in[..]);

    var k_s2c_in: u8[>..] = [];
    k_s2c_in.append(secret);
    k_s2c_in.append("|k3s-relay-s2c-key|");
    k_s2c_in.append(shared);
    k_s2c_in.append(c_nonce);
    k_s2c_in.append(s_nonce);
    let k_s2c = kboot_auth::sha256(k_s2c_in[..]);

    if is_server {
        crypto_tls::install(ch.rx, k_c2s[..]);
        crypto_tls::install(ch.tx, k_s2c[..]);
    } else {
        crypto_tls::install(ch.tx, k_c2s[..]);
        crypto_tls::install(ch.rx, k_s2c[..]);
    }
}

// Ephemeral X25519 + mutual HMAC-SHA256 authenticated handshake -> ChaCha20-Poly1305 AEAD channel.
// Never sends `secret` on the wire; prevents passive sniffing, replay, and active MITM.
fn relay_server_handshake(fd: i64, peer_secret: const u8[:], admin_secret: const u8[:],
                          ch: crypto_tls::Channel&, is_admin_out: bool&) -> bool {
    crypto_tls::reset(ch);
    is_admin_out = false;
    if peer_secret.len == 0 && admin_secret.len == 0 { return false; }
    var c_msg: u8[>..] = [];
    if !read_exact(fd, 112, c_msg) { return false; }
    let c_pub = c_msg[0..32];
    let c_nonce = c_msg[32..48];
    let c_mac = c_msg[48..112];
    var c_in: u8[>..] = [];
    c_in.append("k3s-relay-c2s-v2|");
    c_in.append(c_pub);
    c_in.append(c_nonce);
    var active_sec: u8[>..] = [];
    if admin_secret.len > 0 {
        var exp_a: u8[>..] = [];
        kboot_auth::hmac_sha256_hex(admin_secret, c_in[..], exp_a);
        if ct_eq(c_mac, exp_a[..]) {
            is_admin_out = true;
            active_sec.append(admin_secret);
        }
    }
    if active_sec.len == 0 && peer_secret.len > 0 {
        var exp_p: u8[>..] = [];
        kboot_auth::hmac_sha256_hex(peer_secret, c_in[..], exp_p);
        if ct_eq(c_mac, exp_p[..]) {
            active_sec.append(peer_secret);
        }
    }
    if active_sec.len == 0 { return false; }

    var s_priv: u8[32] = [0; 32];
    var s_nonce: u8[16] = [0; 16];
    if !random_bytes(s_priv[..]) || !random_bytes(s_nonce[..]) { return false; }
    var base: u8[32] = [0; 32];
    base[0] = 9;
    var s_pub: u8[32] = [0; 32];
    var shared: u8[32] = [0; 32];
    if !crypto_tls::x25519(s_priv[..], base[..], s_pub[..]) ||
       !crypto_tls::x25519(s_priv[..], c_pub, shared[..]) ||
       relay_all_zero32(shared[..]) { return false; }

    var s_in: u8[>..] = [];
    s_in.append("k3s-relay-s2c-v2|");
    s_in.append(c_pub);
    s_in.append(c_nonce);
    s_in.append(s_pub[..]);
    s_in.append(s_nonce[..]);
    var s_mac: u8[>..] = [];
    kboot_auth::hmac_sha256_hex(active_sec[..], s_in[..], s_mac);
    if s_mac.len != 64 { return false; }

    var wire: u8[>..] = [];
    wire.append(s_pub[..]);
    wire.append(s_nonce[..]);
    wire.append(s_mac[..]);
    if !net::write_all(fd, wire[..]) { return false; }
    relay_install_keys(ch, active_sec[..], shared[..], c_nonce, s_nonce[..], true);
    return true;
}

fn relay_client_handshake(fd: i64, secret: const u8[:], ch: crypto_tls::Channel&) -> bool {
    crypto_tls::reset(ch);
    if secret.len == 0 { return false; }
    var c_priv: u8[32] = [0; 32];
    var c_nonce: u8[16] = [0; 16];
    if !random_bytes(c_priv[..]) || !random_bytes(c_nonce[..]) { return false; }
    var base: u8[32] = [0; 32];
    base[0] = 9;
    var c_pub: u8[32] = [0; 32];
    if !crypto_tls::x25519(c_priv[..], base[..], c_pub[..]) { return false; }

    var c_in: u8[>..] = [];
    c_in.append("k3s-relay-c2s-v2|");
    c_in.append(c_pub[..]);
    c_in.append(c_nonce[..]);
    var c_mac: u8[>..] = [];
    kboot_auth::hmac_sha256_hex(secret, c_in[..], c_mac);
    if c_mac.len != 64 { return false; }

    var wire: u8[>..] = [];
    wire.append(c_pub[..]);
    wire.append(c_nonce[..]);
    wire.append(c_mac[..]);
    if !net::write_all(fd, wire[..]) { return false; }

    var s_msg: u8[>..] = [];
    if !read_exact(fd, 112, s_msg) { return false; }
    let s_pub = s_msg[0..32];
    let s_nonce = s_msg[32..48];
    let s_mac = s_msg[48..112];
    var s_in: u8[>..] = [];
    s_in.append("k3s-relay-s2c-v2|");
    s_in.append(c_pub[..]);
    s_in.append(c_nonce[..]);
    s_in.append(s_pub);
    s_in.append(s_nonce);
    var exp_s: u8[>..] = [];
    kboot_auth::hmac_sha256_hex(secret, s_in[..], exp_s);
    if !ct_eq(s_mac, exp_s[..]) { return false; }

    var shared: u8[32] = [0; 32];
    if !crypto_tls::x25519(c_priv[..], s_pub, shared[..]) || relay_all_zero32(shared[..]) { return false; }
    relay_install_keys(ch, secret, shared[..], c_nonce[..], s_nonce, false);
    return true;
}

fn enc_write_all(fd: i64, ch: crypto_tls::Channel&, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let take = if data.len - off > 16384 { 16384 } else { data.len - off };
        if !crypto_tls::send(fd, ch, data[off..off + take]) { return false; }
        off += take;
    }
    return true;
}

fn enc_shift_prefix(rbuf: u8[>..]&, n: i64) {
    if n >= rbuf.len {
        rbuf.clear();
    } else if n > 0 {
        var rem: u8[>..] = [];
        rem.append(rbuf[n..]);
        rbuf.clear();
        rbuf.append(rem[..]);
    }
}

fn enc_read_line(fd: i64, ch: crypto_tls::Channel&, rbuf: u8[>..]&, out: u8[>..]&, max_bytes: i64) -> bool {
    out.clear();
    loop {
        let nl = find(rbuf[..], "\n");
        if nl >= 0 {
            if nl > max_bytes { return false; }
            let end = if nl > 0 && rbuf[nl - 1] == '\r' { nl - 1 } else { nl };
            out.append(rbuf[..end]);
            enc_shift_prefix(rbuf, nl + 1);
            return true;
        }
        if rbuf.len > max_bytes { return false; }
        if !crypto_tls::receive(fd, ch, rbuf) { return false; }
    }
}

fn enc_read_exact(fd: i64, ch: crypto_tls::Channel&, rbuf: u8[>..]&, n_want: i64, out: u8[>..]&) -> bool {
    out.clear();
    if n_want <= 0 { return true; }
    while rbuf.len < n_want {
        if !crypto_tls::receive(fd, ch, rbuf) { return false; }
    }
    out.append(rbuf[..n_want]);
    enc_shift_prefix(rbuf, n_want);
    return true;
}

// Relay raw TCP stream (`plain_fd`) bidirectionally over an encrypted ChaCha20-Poly1305 channel (`tls_fd`, `ch`).
fn pump_pair_encrypted(tls_fd: i64, ch: crypto_tls::Channel&, rbuf: u8[>..]&, plain_fd: i64) {
    let _ = net::set_timeout(tls_fd, 5000, 5000);
    let _ = net::set_timeout(plain_fd, 50, 5000);
    var pbuf: u8[>..] = [];
    var tls_eof = false;
    var plain_eof = false;
    var last_active = clock_ns();
    if rbuf.len > 0 {
        if !net::write_all(plain_fd, rbuf[..]) { return; }
        rbuf.clear();
        last_active = clock_ns();
    }
    while !(tls_eof && plain_eof) && (clock_ns() - last_active) < 600000000000 {
        var moved = false;
        if !tls_eof {
            let pr = net::poll_read(tls_fd, 0);
            if pr > 0 {
                rbuf.clear();
                if crypto_tls::receive(tls_fd, ch, rbuf) {
                    if rbuf.len > 0 {
                        if !net::write_all(plain_fd, rbuf[..]) { break; }
                        rbuf.clear();
                        moved = true;
                    }
                } else {
                    tls_eof = true;
                    let _ = net::shutdown_write(plain_fd);
                }
            } else if pr < 0 {
                tls_eof = true;
                let _ = net::shutdown_write(plain_fd);
            }
        }
        if !plain_eof {
            pbuf.clear();
            let n = net::read_some(plain_fd, pbuf, 16384);
            if n > 0 {
                if !enc_write_all(tls_fd, ch, pbuf[..]) { break; }
                moved = true;
            } else if n == 0 {
                plain_eof = true;
                let _ = crypto_tls::shutdown(tls_fd, ch);
                let _ = net::shutdown_write(tls_fd);
            } else if n != -2 {
                break;
            }
        }
        if moved { last_active = clock_ns(); }
        else { sleep_ms(2); }
    }
}

struct EncRelayJob {
    plain_fd: i64 = 0,
    tls_fd: i64 = 0,
    ch: crypto_tls::Channel = crypto_tls::Channel { .. },
    init_buf: u8[..4096] = "",
}

struct ActiveEncPair {
    plain_fd: i64 = 0,
    tls_fd: i64 = 0,
    ch: crypto_tls::Channel = crypto_tls::Channel { .. },
    tls_eof: bool = false,
    plain_eof: bool = false,
    last_active: i64 = 0,
}

// Non-blocking event-driven multiplexer for encrypted ChaCha20-Poly1305 DIAL tunnels:
// serves up to 256 simultaneous long-lived streams on ONE thread so control ops
// (EXEC/LOGS/POD_RESIZE/STOP_CONTAINER) never starve and remote_dial_pod never spawns
// unbounded OS threads.
thread_fn enc_relay_mux_thread(ch_in: channel::ByteChannel) {
    var slots: ActiveEncPair[>..] = [];
    var rbuf: u8[>..] = [];
    var pbuf: u8[>..] = [];
    var raw_job: u8[>..] = [];
    var chan_closed = false;
    loop {
        // Drain newly submitted encrypted tunnels (non-blocking if streams are active).
        var drained: i64 = 0;
        while drained < 32 && slots.len < 256 && !chan_closed {
            raw_job.clear();
            let rc = channel::try_recv(ch_in, raw_job);
            if rc == 1 {
                let jobs, ok_j = from_bytes<EncRelayJob[>..]>(raw_job[..]);
                if ok_j && jobs.len == 1 {
                    for job in jobs {
                        if job.plain_fd > 0 && job.tls_fd > 0 {
                            let _ = net::set_timeout(job.tls_fd, 5000, 5000);
                            let _ = net::set_timeout(job.plain_fd, 50, 5000);
                            var ok_init = true;
                            if job.init_buf.len > 0 {
                                ok_init = net::write_all(job.plain_fd, job.init_buf[..]);
                            }
                            if ok_init {
                                slots.push(ActiveEncPair {
                                    plain_fd: job.plain_fd, tls_fd: job.tls_fd, ch: job.ch,
                                    tls_eof: false, plain_eof: false, last_active: clock_ns(),
                                });
                            } else {
                                net::close(job.plain_fd);
                                net::close(job.tls_fd);
                            }
                        }
                    }
                }
                drained += 1;
            } else if rc < 0 {
                chan_closed = true;
                break;
            } else {
                break;
            }
        }
        if slots.len == 0 {
            if chan_closed { return; }
            raw_job.clear();
            if !channel::recv_async(ch_in, raw_job).join() { return; }
            let jobs, ok_j = from_bytes<EncRelayJob[>..]>(raw_job[..]);
            if ok_j && jobs.len == 1 {
                for job in jobs {
                    if job.plain_fd > 0 && job.tls_fd > 0 {
                        let _ = net::set_timeout(job.tls_fd, 5000, 5000);
                        let _ = net::set_timeout(job.plain_fd, 50, 5000);
                        var ok_init = true;
                        if job.init_buf.len > 0 {
                            ok_init = net::write_all(job.plain_fd, job.init_buf[..]);
                        }
                        if ok_init {
                            slots.push(ActiveEncPair {
                                plain_fd: job.plain_fd, tls_fd: job.tls_fd, ch: job.ch,
                                tls_eof: false, plain_eof: false, last_active: clock_ns(),
                            });
                        } else {
                            net::close(job.plain_fd);
                            net::close(job.tls_fd);
                        }
                    }
                }
            }
            continue;
        }
        var any_moved = false;
        let now = clock_ns();
        var i: i64 = 0;
        while i < slots.len {
            var dead = false;
            var moved = false;
            if !slots[i].tls_eof {
                let pr = net::poll_read(slots[i].tls_fd, 0);
                if pr > 0 {
                    rbuf.clear();
                    var ch_cur = slots[i].ch;
                    let ok_r = crypto_tls::receive(slots[i].tls_fd, ch_cur, rbuf);
                    slots[i].ch = ch_cur;
                    if ok_r {
                        if rbuf.len > 0 {
                            if !net::write_all(slots[i].plain_fd, rbuf[..]) { dead = true; }
                            else { moved = true; }
                        }
                    } else {
                        slots[i].tls_eof = true;
                        let _ = net::shutdown_write(slots[i].plain_fd);
                    }
                } else if pr < 0 {
                    slots[i].tls_eof = true;
                    let _ = net::shutdown_write(slots[i].plain_fd);
                }
            }
            if !dead && !slots[i].plain_eof {
                pbuf.clear();
                let n = net::read_some(slots[i].plain_fd, pbuf, 16384);
                if n > 0 {
                    var ch_cur2 = slots[i].ch;
                    let ok_w = enc_write_all(slots[i].tls_fd, ch_cur2, pbuf[..]);
                    slots[i].ch = ch_cur2;
                    if !ok_w { dead = true; }
                    else { moved = true; }
                } else if n == 0 {
                    slots[i].plain_eof = true;
                    var ch_cur3 = slots[i].ch;
                    let _ = crypto_tls::shutdown(slots[i].tls_fd, ch_cur3);
                    slots[i].ch = ch_cur3;
                    let _ = net::shutdown_write(slots[i].tls_fd);
                } else if n != -2 {
                    dead = true;
                }
            }
            if moved { slots[i].last_active = now; any_moved = true; }
            if dead || (slots[i].tls_eof && slots[i].plain_eof) || (now - slots[i].last_active) >= 600000000000 {
                net::close(slots[i].plain_fd);
                net::close(slots[i].tls_fd);
                let last = slots.len - 1;
                if i < last { slots[i] = slots[last]; }
                slots.pop();
                continue;
            }
            i += 1;
        }
        if !any_moved { sleep_ms(2); }
    }
}

struct PlainMuxPair {
    a: i64 = 0,
    b: i64 = 0,
    a_eof: bool = false,
    b_eof: bool = false,
    last_active: i64 = 0,
}

thread_fn plain_relay_mux_thread(ch_in: channel::Channel<PlainMuxPair>) {
    var slots: PlainMuxPair[>..] = [];
    var buf: u8[>..] = [];
    var chan_closed = false;
    loop {
        var drained: i64 = 0;
        while drained < 32 && slots.len < 256 && !chan_closed {
            let job, rc = channel::try_recv<PlainMuxPair>(ch_in);
            if rc == 1 {
                if job.a > 0 && job.b > 0 {
                    var p = job;
                    p.last_active = clock_ns();
                    slots.push(p);
                }
                drained += 1;
            } else if rc < 0 {
                chan_closed = true;
                break;
            } else {
                break;
            }
        }
        if slots.len == 0 {
            if chan_closed { return; }
            let job, ok = channel::recv_async<PlainMuxPair>(ch_in).join();
            if !ok { return; }
            if job.a > 0 && job.b > 0 {
                var p = job;
                p.last_active = clock_ns();
                slots.push(p);
            }
            continue;
        }
        var any_moved = false;
        let now = clock_ns();
        var i: i64 = 0;
        while i < slots.len {
            var dead = false;
            var moved = false;
            if !slots[i].a_eof {
                buf.clear();
                let n = net::read_some(slots[i].a, buf, 16384);
                if n > 0 {
                    if !net::write_all(slots[i].b, buf[..]) { dead = true; }
                    else { moved = true; }
                } else if n == 0 {
                    slots[i].a_eof = true;
                    let _ = net::shutdown_write(slots[i].b);
                } else if n != -2 { dead = true; }
            }
            if !dead && !slots[i].b_eof {
                buf.clear();
                let n = net::read_some(slots[i].b, buf, 16384);
                if n > 0 {
                    if !net::write_all(slots[i].a, buf[..]) { dead = true; }
                    else { moved = true; }
                } else if n == 0 {
                    slots[i].b_eof = true;
                    let _ = net::shutdown_write(slots[i].a);
                } else if n != -2 { dead = true; }
            }
            if moved { slots[i].last_active = now; any_moved = true; }
            if dead || (slots[i].a_eof && slots[i].b_eof) || (now - slots[i].last_active) >= 300000000000 {
                net::close(slots[i].a);
                net::close(slots[i].b);
                let last = slots.len - 1;
                if i < last { slots[i] = slots[last]; }
                slots.pop();
                continue;
            }
            i += 1;
        }
        if !any_moved { sleep_ms(2); }
    }
}

var g_client_dial_ch: channel::ByteChannel = channel::ByteChannel { .. };
var g_client_dial_tids: i64[2] = [-1; 2];

fn init_client_dial_mux() {
    if g_client_dial_ch.id != 0 { return; }
    let ch = channel::open_bytes(128, 32768);
    if ch.id == 0 { return; }
    g_client_dial_ch = ch;
    for i in 2 {
        g_client_dial_tids[i] = thread_spawn(enc_relay_mux_thread, ch);
    }
}

fn stop_client_dial_mux() {
    if g_client_dial_ch.id == 0 { return; }
    channel::close(g_client_dial_ch);
    for i in 2 {
        if cluster_ctx::proxy_thread_started(g_client_dial_tids[i]) {
            thread_wait(g_client_dial_tids[i]);
            g_client_dial_tids[i] = -1;
        }
    }
    channel::release(g_client_dial_ch);
    g_client_dial_ch = channel::ByteChannel { .. };
}

thread_fn relay_dial_bridge_thread(plain_fd: i64, tls_fd: i64, ch_in: crypto_tls::Channel, rbuf_in: u8[]) {
    defer net::close(plain_fd);
    defer net::close(tls_fd);
    var ch = ch_in;
    var rbuf: u8[>..] = [];
    rbuf.append(rbuf_in);
    pump_pair_encrypted(tls_fd, ch, rbuf, plain_fd);
}

fn handle_relay_conn(cfd: i64, rt: const cri_runtime::RuntimeClient&,
                     peer_secret: const u8[:], admin_secret: const u8[:],
                     pctx: const RelayPolicyCtx&, wdb: const kboot_orm::Db&, has_wdb: bool,
                     dial_ch: channel::ByteChannel = channel::ByteChannel { .. }) {
    var own_cfd = true;
    defer if own_cfd { net::close(cfd); };
    let _ = net::set_timeout(cfd, 10000, 10000);
    var ch = crypto_tls::Channel { .. };
    var is_admin = false;
    if !relay_server_handshake(cfd, peer_secret, admin_secret, ch, is_admin) { return; }
    var rbuf: u8[>..] = [];
    var line: u8[>..] = [];
    if !enc_read_line(cfd, ch, rbuf, line, 65536) { return; }
    var pos: i64 = 0;
    let op = next_tok(line[..], pos);
    let is_admin_op = op == "LOGS" || op == "POD_RESIZE" || op == "EXEC" || op == "STOP_CONTAINER";
    if !cluster_ctx::relay_op_allowed(is_admin_op, is_admin) {
        let _ = enc_write_all(cfd, ch, "ERR forbidden\n");
        return;
    }
    if op == "DIAL" {
        let cid = next_tok(line[..], pos);
        let pod_uid = next_tok(line[..], pos);
        let node = next_tok(line[..], pos);
        let pod_ip = next_tok(line[..], pos);
        let port_s = next_tok(line[..], pos);
        let node_uid = next_tok(line[..], pos);
        let src_ip = next_tok(line[..], pos);
        let port_i, ok = parse_int(port_s);
        if !ok || port_i <= 0 || port_i > 65535 {
            let _ = enc_write_all(cfd, ch, "ERR bad_port\n");
            return;
        }
        if !is_admin && !relay_netpol_allowed(pctx, wdb, has_wdb, pod_uid, port_i as! i32, src_ip, false) {
            let _ = enc_write_all(cfd, ch, "ERR netpol_denied\n");
            return;
        }
        let ufd = cri_runtime::dial_pod_tcp(rt, cid, pod_uid, node, pod_ip, port_i as! i32, node_uid, src_ip);
        if ufd <= 0 {
            let _ = enc_write_all(cfd, ch, "ERR dial_failed\n");
            return;
        }
        if !enc_write_all(cfd, ch, "OK\n") { net::close(ufd); return; }
        // Offload long-lived encrypted data tunnel to dedicated multiplexed data pool
        // so control ops (EXEC/LOGS/POD_RESIZE/STOP_CONTAINER) on the 16-worker pool never starve.
        if dial_ch.id != 0 && rbuf.len <= 4096 {
            let djob = EncRelayJob { plain_fd: ufd, tls_fd: cfd, ch: ch, init_buf: kboot_ddd::clip(rbuf[..], 4096) };
            let raw_d = to_bytes([djob]);
            if channel::try_send(dial_ch, raw_d[..]) == 1 {
                own_cfd = false;
                return;
            }
        }
        defer net::close(ufd);
        pump_pair_encrypted(cfd, ch, rbuf, ufd);
        return;
    }
    if op == "LOGS" {
        let cid = next_tok(line[..], pos);
        let pod_uid = next_tok(line[..], pos);
        let node = next_tok(line[..], pos);
        let node_uid = next_tok(line[..], pos);
        let cname = next_tok(line[..], pos);
        var eff_cid: u8[>..] = [];
        if cname.len > 0 {
            var found_c = false;
            for _ in 24 {
                if cri_runtime::find_pod_container_id(rt, pod_uid, node, node_uid, cname, eff_cid) {
                    found_c = true;
                    break;
                }
                sleep_ms(250);
            }
            if !found_c {
                let _ = enc_write_all(cfd, ch, "ERR container_not_found\n");
                return;
            }
        } else {
            eff_cid.append(cid);
        }
        var logs: u8[>..] = [];
        let err = cri_runtime::container_logs(rt, eff_cid[..], pod_uid, node, logs, node_uid);
        if kboot_ddd::is_err(err) {
            let _ = enc_write_all(cfd, ch, str("ERR ", err.message[..], "\n")[..]);
            return;
        }
        let _ = enc_write_all(cfd, ch, str("OK ", logs.len, "\n")[..]);
        if logs.len > 0 { let _ = enc_write_all(cfd, ch, logs[..]); }
        return;
    }
    if op == "STOP_CONTAINER" {
        let pod_uid = next_tok(line[..], pos);
        let node = next_tok(line[..], pos);
        let node_uid = next_tok(line[..], pos);
        let expected_cid = next_tok(line[..], pos);
        let grace_s = next_tok(line[..], pos);
        let grace_i, gok = parse_int(grace_s);
        let eff_grace: i64 = if gok && grace_i >= 0 && grace_i <= 300 { grace_i } else { 1 };
        if pod_uid.len == 0 || expected_cid.len == 0 {
            let _ = enc_write_all(cfd, ch, "ERR bad_args\n");
            return;
        }
        var cst = runtime_ctx::ContainerState { .. };
        let ex, ierr = cri_runtime::inspect_container(rt, expected_cid, pod_uid, node, cst, node_uid);
        if kboot_ddd::is_err(ierr) || !ex || cst.id[..] != expected_cid {
            let _ = enc_write_all(cfd, ch, "ERR generation_mismatch\n");
            return;
        }
        let _ = cri_runtime::stop_container(rt, expected_cid, eff_grace);
        let ok = cri_runtime::cleanup_pod(rt, node, node_uid, pod_uid, 0);
        let _ = enc_write_all(cfd, ch, if ok { "OK\n" } else { "ERR stop_failed\n" });
        return;
    }
    if op == "POD_RESIZE" {
        let cid = next_tok(line[..], pos);
        let mem_s = next_tok(line[..], pos);
        let quota_s = next_tok(line[..], pos);
        let period_s = next_tok(line[..], pos);
        let shares_s = next_tok(line[..], pos);
        let pod_uid = next_tok(line[..], pos);
        let node = next_tok(line[..], pos);
        let node_uid = next_tok(line[..], pos);
        let cname = next_tok(line[..], pos);
        let mv, _ = parse_int(mem_s);
        let qv, _ = parse_int(quota_s);
        let pv, _ = parse_int(period_s);
        let sv, _ = parse_int(shares_s);
        var eff_cid: u8[>..] = [];
        if cname.len > 0 && pod_uid.len > 0 {
            if !cri_runtime::find_pod_container_id(rt, pod_uid, node, node_uid, cname, eff_cid) {
                let _ = enc_write_all(cfd, ch, "ERR container_not_found\n");
                return;
            }
        } else {
            eff_cid.append(cid);
        }
        let ok = cri_runtime::update_container_resources(rt, eff_cid[..], mv, qv, pv, sv);
        let _ = enc_write_all(cfd, ch, if ok { "OK\n" } else { "ERR resize_failed\n" });
        return;
    }
    if op == "EXEC" {
        let cid = next_tok(line[..], pos);
        let pod_uid = next_tok(line[..], pos);
        let node = next_tok(line[..], pos);
        let node_uid = next_tok(line[..], pos);
        let cmd_b64 = next_tok(line[..], pos);
        let cname = next_tok(line[..], pos);
        var eff_cid: u8[>..] = [];
        if cname.len > 0 {
            var found_c = false;
            for _ in 24 {
                if cri_runtime::find_pod_container_id(rt, pod_uid, node, node_uid, cname, eff_cid) {
                    found_c = true;
                    break;
                }
                sleep_ms(250);
            }
            if !found_c {
                let _ = enc_write_all(cfd, ch, "ERR container_not_found\n");
                return;
            }
        } else {
            eff_cid.append(cid);
        }
        var cmd_json: u8[>..] = [];
        if !base64::decode(cmd_json, cmd_b64) || cmd_json.len == 0 {
            let _ = enc_write_all(cfd, ch, "ERR bad_cmd\n");
            return;
        }
        var ob: u8[>..] = [];
        var eb: u8[>..] = [];
        var code: i64 = 0;
        let err = cri_runtime::exec_container_argv(rt, eff_cid[..], pod_uid, node, cmd_json[..], ob, eb, code, node_uid);
        if kboot_ddd::is_err(err) {
            eb.append(err.message[..]);
            eb.push('\n');
            code = 1;
        }
        var ob64: u8[>..] = [];
        var eb64: u8[>..] = [];
        base64::encode(ob64, ob[..]);
        base64::encode(eb64, eb[..]);
        let hdr = str("OK ", code, " ", ob64.len, " ", eb64.len, "\n");
        let _ = enc_write_all(cfd, ch, hdr[..]);
        if ob64.len > 0 { let _ = enc_write_all(cfd, ch, ob64[..]); }
        if eb64.len > 0 { let _ = enc_write_all(cfd, ch, eb64[..]); }
        return;
    }
    if op == "POD_UDP" {
        let cid = next_tok(line[..], pos);
        let pod_uid = next_tok(line[..], pos);
        let node = next_tok(line[..], pos);
        let node_uid = next_tok(line[..], pos);
        let pod_ip = next_tok(line[..], pos);
        let port_s = next_tok(line[..], pos);
        let pl_b64 = next_tok(line[..], pos);
        let src_ip = next_tok(line[..], pos);
        let port_i, ok = parse_int(port_s);
        var payload: u8[>..] = [];
        if !ok || port_i <= 0 || port_i > 65535 || pod_ip.len == 0 || !base64::decode(payload, pl_b64) {
            let _ = enc_write_all(cfd, ch, "ERR bad_pod_udp\n"); return;
        }
        if !is_admin && !relay_netpol_allowed(pctx, wdb, has_wdb, pod_uid, port_i as! i32, src_ip, true) {
            let _ = enc_write_all(cfd, ch, "ERR netpol_denied\n"); return;
        }
        var reply: u8[>..] = [];
        if !cri_runtime::udp_pod_roundtrip(rt, cid, pod_uid, node, pod_ip, port_i as! i32, payload[..], reply, node_uid) {
            let _ = enc_write_all(cfd, ch, "ERR udp_failed\n"); return;
        }
        var rb64: u8[>..] = [];
        base64::encode(rb64, reply[..]);
        let _ = enc_write_all(cfd, ch, str("OK ", rb64[..], "\n")[..]);
        return;
    }
    let _ = enc_write_all(cfd, ch, "ERR unknown_op\n");
}

struct RelayStop { stop: bool }

struct RelayPool {
    ch: channel::Channel<i64> = channel::Channel<i64> { .. },
    dial_ch: channel::ByteChannel = channel::ByteChannel { .. },
    accept_tid: i64 = -1,
    workers: i64[16] = [0; 16],
    muxers: i64[2] = [-1; 2],
    active: bool = false,
}

thread_fn relay_worker_thread(ch: channel::Channel<i64>, dial_ch: channel::ByteChannel, rt: cri_runtime::RuntimeClient, secret: u8[], admin_secret: u8[], pctx: RelayPolicyCtx) {
    task_scope(relay_receive(ch,dial_ch,rt,secret[..],admin_secret[..],pctx)) { sc => sc.join(); }
}

// A closed channel drains queued descriptors before the worker exits.
async fn relay_receive(ch: channel::Channel<i64>, dial_ch: channel::ByteChannel, rt: cri_runtime::RuntimeClient, secret: const u8[:], admin_secret: const u8[:], pctx: const RelayPolicyCtx&) {
    var wdb = kboot_orm::Db { .. };
    var has_wdb = false;
    if pctx.db_target.len > 0 {
        let opened, oerr = kboot_orm::db_open_url(pctx.db_target[..]);
        if !kboot_ddd::is_err(oerr) {
            wdb = opened;
            has_wdb = true;
            if wdb.driver[..] != "postgres" { let _ = kboot_orm::db_exec(wdb, "PRAGMA busy_timeout=5000;"); }
        }
    }
    defer if has_wdb { kboot_orm::db_close(wdb); };
    var next_trim_ns: i64 = 0;
    loop {
        let cfd, received = await channel::recv_async<i64>(ch);
        if !received { return; }
        if cfd > 0 { handle_relay_conn(cfd,rt,secret,admin_secret,pctx,wdb,has_wdb,dial_ch); }
        let tnow = clock_ns();
        if tnow >= next_trim_ns {
            if has_wdb && wdb.driver[..] != "postgres" { let _ = kboot_orm::db_exec(wdb, "PRAGMA shrink_memory;"); }
            let _ = trim_memory();
            next_trim_ns = tnow + 60000000000;
        }
    }
}

thread_fn relay_accept_thread(lfd: i64, ch: channel::Channel<i64>) {
    defer net::close(lfd);
    loop {
        let _, stopped = qpoll<RelayStop>();
        if stopped { channel::close(ch); return; }
        let cfd = net::accept(lfd, 200);
        if cfd > 0 {
            if channel::try_send<i64>(ch, cfd) != 1 { net::close(cfd); }
        }
    }
}

// Spawn accept + worker threads directly from the caller (main) thread so all workers
// inherit initialized module globals (zero nested thread_spawn) and clean shutdown reaping.
fn start_relay_pool(lfd: i64, rt: const cri_runtime::RuntimeClient&, secret: const u8[:], pool: RelayPool&,
                    admin_secret: const u8[:] = "", pctx: const RelayPolicyCtx& = RelayPolicyCtx { .. }) {
    pool.ch = channel::open<i64>(256);
    pool.dial_ch = channel::open_bytes(128, 32768);
    pool.accept_tid = thread_spawn(relay_accept_thread, lfd, pool.ch);
    for mi in 2 {
        pool.muxers[mi] = thread_spawn(enc_relay_mux_thread, pool.dial_ch);
    }
    for i in 16 {
        var sc: u8[>..] = [];
        sc.append(secret);
        var asc: u8[>..] = [];
        asc.append(admin_secret);
        pool.workers[i] = thread_spawn(relay_worker_thread, pool.ch, pool.dial_ch, rt, sc[..], asc[..], pctx);
    }
    pool.active = true;
}

fn stop_relay_pool(pool: RelayPool&) {
    if !pool.active { return; }
    qput(RelayStop { stop: true });
    if cluster_ctx::proxy_thread_started(pool.accept_tid) { thread_wait(pool.accept_tid); }
    channel::close(pool.ch);
    for i in 16 {
        if cluster_ctx::proxy_thread_started(pool.workers[i]) { thread_wait(pool.workers[i]); }
    }
    channel::close(pool.dial_ch);
    for mi in 2 {
        if cluster_ctx::proxy_thread_started(pool.muxers[mi]) { thread_wait(pool.muxers[mi]); }
    }
    channel::release(pool.dial_ch);
    channel::release(pool.ch);
    pool.active = false;
}

// Client: open an encrypted relayed TCP connection to a Pod on a remote node.
// Returns a local loopback fd bridged over the ChaCha20-Poly1305 AEAD relay channel, or -1 on error.
fn remote_dial_pod(node_ip: const u8[:], relay_port: i32, secret: const u8[:],
                   cid: const u8[:], pod_uid: const u8[:], node: const u8[:],
                   pod_ip: const u8[:], port: i32, node_uid: const u8[:],
                   src_ip: const u8[:] = "") -> i64 {
    if node_ip.len == 0 || relay_port <= 0 || secret.len == 0 { return -1; }
    let fd = net::connect_tcp(node_ip, relay_port, 5000);
    if fd <= 0 { return -1; }
    let _ = net::set_timeout(fd, 5000, 5000);
    var ch = crypto_tls::Channel { .. };
    if !relay_client_handshake(fd, secret, ch) { net::close(fd); return -1; }
    var req: u8[>..] = [];
    if src_ip.len > 0 {
        format(req, "DIAL ", cid, " ", pod_uid, " ", node, " ", pod_ip, " ", port, " ", node_uid, " ", src_ip, "\n");
    } else {
        format(req, "DIAL ", cid, " ", pod_uid, " ", node, " ", pod_ip, " ", port, " ", node_uid, "\n");
    }
    if !enc_write_all(fd, ch, req[..]) { net::close(fd); return -1; }
    var rbuf: u8[>..] = [];
    var resp: u8[>..] = [];
    if !enc_read_line(fd, ch, rbuf, resp, 512) || resp[..] != "OK" {
        net::close(fd);
        return -1;
    }
    // Bridge encrypted remote stream onto an authenticated loopback socket pair (peer-port + 256-bit mutual nonce)
    // so local processes on 127.0.0.1 cannot hijack the ephemeral accept slot.
    let lfd = net::listen_tcp("127.0.0.1", 0);
    if lfd <= 0 { net::close(fd); return -1; }
    let lport = net::local_port(lfd);
    var tok_c2b: u8[32] = [0; 32];
    var tok_b2c: u8[32] = [0; 32];
    if !random_bytes(tok_c2b[..]) || !random_bytes(tok_b2c[..]) {
        net::close(lfd); net::close(fd); return -1;
    }
    let caller_fd = net::connect_tcp("127.0.0.1", lport, 2000);
    var c_host: u8[>..] = [];
    var c_port: i32 = 0;
    var bridge_fd: i64 = -1;
    if caller_fd > 0 && net::local_addr(caller_fd, c_host, c_port) && c_port > 0 &&
       net::set_timeout(caller_fd, 2000, 2000) && net::write_all(caller_fd, tok_c2b[..]) {
        for _ in 4 {
            let cand = net::accept(lfd, 500);
            if cand <= 0 { break; }
            var p_host: u8[>..] = [];
            var p_port: i32 = 0;
            var got_c2b: u8[>..] = [];
            if net::peer_addr(cand, p_host, p_port) && p_host[..] == "127.0.0.1" && p_port == c_port &&
               net::set_timeout(cand, 2000, 2000) && read_exact(cand, 32, got_c2b) && ct_eq(got_c2b[..], tok_c2b[..]) {
                bridge_fd = cand;
                break;
            }
            net::close(cand);
        }
    }
    net::close(lfd);
    var got_b2c: u8[>..] = [];
    if caller_fd <= 0 || bridge_fd <= 0 || !net::write_all(bridge_fd, tok_b2c[..]) ||
       !read_exact(caller_fd, 32, got_b2c) || !ct_eq(got_b2c[..], tok_b2c[..]) {
        if caller_fd > 0 { net::close(caller_fd); }
        if bridge_fd > 0 { net::close(bridge_fd); }
        net::close(fd);
        return -1;
    }
    if g_client_dial_ch.id != 0 && rbuf.len <= 4096 {
        let job = EncRelayJob { plain_fd: bridge_fd, tls_fd: fd, ch: ch, init_buf: kboot_ddd::clip(rbuf[..], 4096) };
        let raw_j = to_bytes([job]);
        if channel::try_send(g_client_dial_ch, raw_j[..]) == 1 {
            return caller_fd;
        }
    }
    let tid = thread_spawn(relay_dial_bridge_thread, bridge_fd, fd, ch, rbuf[..]);
    if !cluster_ctx::proxy_thread_started(tid) {
        net::close(caller_fd); net::close(bridge_fd); net::close(fd);
        return -1;
    }
    return caller_fd;
}

fn remote_udp_pod_roundtrip(node_ip: const u8[:], relay_port: i32, secret: const u8[:],
                            cid: const u8[:], pod_uid: const u8[:], node: const u8[:],
                            pod_ip: const u8[:], port: i32, node_uid: const u8[:],
                            payload: const u8[:], reply_out: u8[>..]&, src_ip: const u8[:] = "") -> bool {
    reply_out.clear();
    if node_ip.len == 0 || relay_port <= 0 || secret.len == 0 { return false; }
    let fd = net::connect_tcp(node_ip, relay_port, 3000);
    if fd <= 0 { return false; }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 3000, 3000);
    var ch = crypto_tls::Channel { .. };
    if !relay_client_handshake(fd, secret, ch) { return false; }
    var pb64: u8[>..] = [];
    base64::encode(pb64, payload);
    var req: u8[>..] = [];
    if src_ip.len > 0 {
        format(req, "POD_UDP ", cid, " ", pod_uid, " ", node, " ", node_uid, " ", pod_ip, " ", port, " ", pb64[..], " ", src_ip, "\n");
    } else {
        format(req, "POD_UDP ", cid, " ", pod_uid, " ", node, " ", node_uid, " ", pod_ip, " ", port, " ", pb64[..], "\n");
    }
    if !enc_write_all(fd, ch, req[..]) { return false; }
    var rbuf: u8[>..] = [];
    var resp: u8[>..] = [];
    if !enc_read_line(fd, ch, rbuf, resp, 8192) || !starts_with(resp[..], "OK ") { return false; }
    return base64::decode(reply_out, resp[3..]);
}

// Client: fetch container logs from a remote node's encrypted relay.
fn remote_container_logs(node_ip: const u8[:], relay_port: i32, secret: const u8[:],
                         cid: const u8[:], pod_uid: const u8[:], node: const u8[:],
                         node_uid: const u8[:], logs_out: u8[>..]&, cname: const u8[:] = "") -> kboot_ddd::DomainError {
    logs_out.clear();
    if node_ip.len == 0 || relay_port <= 0 || secret.len == 0 {
        return kboot_ddd::err_infra("remote_logs", "remote node relay unavailable");
    }
    let fd = net::connect_tcp(node_ip, relay_port, 5000);
    if fd <= 0 { return kboot_ddd::err_infra("remote_logs", "failed connecting to remote node relay"); }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 10000, 10000);
    var ch = crypto_tls::Channel { .. };
    if !relay_client_handshake(fd, secret, ch) { return kboot_ddd::err_infra("remote_logs", "relay handshake failed"); }
    var req: u8[>..] = [];
    if cname.len > 0 {
        format(req, "LOGS ", cid, " ", pod_uid, " ", node, " ", node_uid, " ", cname, "\n");
    } else {
        format(req, "LOGS ", cid, " ", pod_uid, " ", node, " ", node_uid, "\n");
    }
    if !enc_write_all(fd, ch, req[..]) { return kboot_ddd::err_infra("remote_logs", "write failed"); }
    var rbuf: u8[>..] = [];
    var hdr: u8[>..] = [];
    if !enc_read_line(fd, ch, rbuf, hdr, 1024) { return kboot_ddd::err_infra("remote_logs", "read header failed"); }
    var pos: i64 = 0;
    let status = next_tok(hdr[..], pos);
    // Preserve the local API's 404 for a missing named container. Other
    // relay failures (including malformed frames) remain infrastructure errors.
    if cname.len > 0 && hdr[..] == "ERR container_not_found" {
        return kboot_ddd::err_not_found("container", cname);
    }
    if status != "OK" { return kboot_ddd::err_infra("remote_logs", hdr[..]); }
    let len_s = next_tok(hdr[..], pos);
    let n_bytes, ok = parse_int(len_s);
    if !ok || n_bytes < 0 || n_bytes > 16777216 { return kboot_ddd::err_infra("remote_logs", "invalid log length"); }
    if n_bytes > 0 && !enc_read_exact(fd, ch, rbuf, n_bytes, logs_out) {
        return kboot_ddd::err_infra("remote_logs", "truncated log payload");
    }
    return kboot_ddd::ok_err();
}

// Client: stop a specific generation-checked container on a remote node over encrypted admin relay.
fn remote_stop_container(node_ip: const u8[:], relay_port: i32, secret: const u8[:],
                         pod_uid: const u8[:], node: const u8[:], node_uid: const u8[:],
                         expected_cid: const u8[:], grace_sec: i64 = 1) -> bool {
    if node_ip.len == 0 || relay_port <= 0 || secret.len == 0 || pod_uid.len == 0 || expected_cid.len == 0 { return false; }
    let fd = net::connect_tcp(node_ip, relay_port, 5000);
    if fd <= 0 { return false; }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 15000, 15000);
    var ch = crypto_tls::Channel { .. };
    if !relay_client_handshake(fd, secret, ch) { return false; }
    var req: u8[>..] = [];
    format(req, "STOP_CONTAINER ", pod_uid, " ", node, " ", node_uid, " ", expected_cid, " ", grace_sec, "\n");
    if !enc_write_all(fd, ch, req[..]) { return false; }
    var rbuf: u8[>..] = [];
    var resp: u8[>..] = [];
    return enc_read_line(fd, ch, rbuf, resp, 256) && starts_with(resp[..], "OK");
}

// Client: update container resources (live cgroup resize) on a remote node's encrypted relay.
fn remote_update_resources(node_ip: const u8[:], relay_port: i32, secret: const u8[:],
                           cid: const u8[:], mem_bytes: i64, cpu_quota: i64, cpu_period: i64, cpu_shares: i64,
                           pod_uid: const u8[:] = "", node: const u8[:] = "", node_uid: const u8[:] = "", cname: const u8[:] = "") -> bool {
    if node_ip.len == 0 || relay_port <= 0 || secret.len == 0 || (cid.len == 0 && cname.len == 0) { return false; }
    let fd = net::connect_tcp(node_ip, relay_port, 5000);
    if fd <= 0 { return false; }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 5000, 5000);
    var ch = crypto_tls::Channel { .. };
    if !relay_client_handshake(fd, secret, ch) { return false; }
    var req: u8[>..] = [];
    if cname.len > 0 && pod_uid.len > 0 {
        format(req, "POD_RESIZE ", if cid.len > 0 { cid } else { "-" }, " ", mem_bytes, " ", cpu_quota, " ", cpu_period, " ", cpu_shares, " ", pod_uid, " ", node, " ", node_uid, " ", cname, "\n");
    } else {
        format(req, "POD_RESIZE ", cid, " ", mem_bytes, " ", cpu_quota, " ", cpu_period, " ", cpu_shares, "\n");
    }
    if !enc_write_all(fd, ch, req[..]) { return false; }
    var rbuf: u8[>..] = [];
    var resp: u8[>..] = [];
    return enc_read_line(fd, ch, rbuf, resp, 256) && starts_with(resp[..], "OK");
}

// Client: execute a command inside a container running on a remote node over encrypted relay.
fn remote_exec_container(node_ip: const u8[:], relay_port: i32, secret: const u8[:],
                         cid: const u8[:], pod_uid: const u8[:], node: const u8[:],
                         node_uid: const u8[:], cmd_json: const u8[:],
                         out_buf: u8[>..]&, err_buf: u8[>..]&, exit_code: i64&, cname: const u8[:] = "") -> kboot_ddd::DomainError {
    out_buf.clear(); err_buf.clear(); exit_code = 1;
    if node_ip.len == 0 || relay_port <= 0 || secret.len == 0 {
        return kboot_ddd::err_infra("remote_exec", "remote node relay unavailable");
    }
    let fd = net::connect_tcp(node_ip, relay_port, 5000);
    if fd <= 0 { return kboot_ddd::err_infra("remote_exec", "failed connecting to remote node relay"); }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 30000, 30000);
    var ch = crypto_tls::Channel { .. };
    if !relay_client_handshake(fd, secret, ch) { return kboot_ddd::err_infra("remote_exec", "relay handshake failed"); }
    var cb64: u8[>..] = [];
    base64::encode(cb64, cmd_json);
    var req: u8[>..] = [];
    if cname.len > 0 {
        format(req, "EXEC ", cid, " ", pod_uid, " ", node, " ", node_uid, " ", cb64[..], " ", cname, "\n");
    } else {
        format(req, "EXEC ", cid, " ", pod_uid, " ", node, " ", node_uid, " ", cb64[..], "\n");
    }
    if !enc_write_all(fd, ch, req[..]) { return kboot_ddd::err_infra("remote_exec", "write failed"); }
    var rbuf: u8[>..] = [];
    var hdr: u8[>..] = [];
    if !enc_read_line(fd, ch, rbuf, hdr, 1024) { return kboot_ddd::err_infra("remote_exec", "read header failed"); }
    var pos: i64 = 0;
    let status = next_tok(hdr[..], pos);
    if status != "OK" { return kboot_ddd::err_infra("remote_exec", hdr[..]); }
    let c_s = next_tok(hdr[..], pos);
    let ol_s = next_tok(hdr[..], pos);
    let el_s = next_tok(hdr[..], pos);
    let ec, ok1 = parse_int(c_s);
    let olen, ok2 = parse_int(ol_s);
    let elen, ok3 = parse_int(el_s);
    if !ok1 || !ok2 || !ok3 || olen < 0 || elen < 0 || olen > 16777216 || elen > 16777216 {
        return kboot_ddd::err_infra("remote_exec", "invalid exec header");
    }
    var ob64: u8[>..] = [];
    var eb64: u8[>..] = [];
    if olen > 0 && !enc_read_exact(fd, ch, rbuf, olen, ob64) { return kboot_ddd::err_infra("remote_exec", "truncated stdout"); }
    if elen > 0 && !enc_read_exact(fd, ch, rbuf, elen, eb64) { return kboot_ddd::err_infra("remote_exec", "truncated stderr"); }
    if ob64.len > 0 { let _ = base64::decode(out_buf, ob64[..]); }
    if eb64.len > 0 { let _ = base64::decode(err_buf, eb64[..]); }
    exit_code = ec;
    return kboot_ddd::ok_err();
}
