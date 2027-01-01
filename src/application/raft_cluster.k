namespace raft_cluster;

import std;
import src.domain.cluster_ctx;
import sync;
import src.domain.raft_ctx;
import src.infrastructure.secret_cipher;
import os;
import net;
import crypto_tls;
import json;
import base64;
import channel;
import kboot_ddd;
import kboot_auth;
import kboot_http;
import kboot_orm;
import src.infrastructure.schema;
import src.infrastructure.tls_pki;
import src.infrastructure.snapshot_io;
import src.infrastructure.cri_runtime;
import src.application.enterprise_service;
import src.application.agent_service;

let LEADER_LEASE_MS: i64 = 5000;
let ELECTION_GUARD_MS: i64 = 10000;

struct RaftMeta {
    enabled: bool = false,
    term: i64 = 1,
    voted_for: u8[..63] = "",
    role: u8[..15] = "leader",
    self_name: u8[..63] = "",
    self_url: u8[..127] = "",
    leader_name: u8[..63] = "",
    leader_url: u8[..127] = "",
    commit_index: i64 = 0,
    last_applied: i64 = 0,
    last_applied_term: i64 = 0,
    staged_index: i64 = 0,
    staged_term: i64 = 0,
    staged_self: bool = false,
    staged_hash: u8[..64] = "",
    commit_hash: u8[..64] = "",
    lease_until_ms: i64 = 0,
    last_rv: i64 = 0,
    last_hb_ms: i64 = 0,
    delta_applied: i64 = 0,
    snap_applied: i64 = 0,
    cluster_secret: u8[..127] = "",
    peers_csv: u8[..1023] = "",
}

struct RaftPeer {
    name: u8[..63] = "",
    url: u8[..127] = "",
}

fn quorum_size(n_voters: i64) -> i64 {
    if n_voters <= 1 { return 1; }
    return (n_voters / 2) + 1;
}

fn ct_eq_secret(a: const u8[:], b: const u8[:]) -> bool {
    if a.len == 0 || a.len != b.len { return false; }
    var diff: u8 = 0;
    for i in a.len { diff |= a[i] ^ b[i]; }
    return diff == 0;
}

fn jstr(node: json::Node?, key: const u8[:]) -> const u8[:] {
    let m = json::member(node, key);
    if !m { return ""; }
    let s, ok = json::as_string(m);
    return if ok { s } else { "" };
}

fn ji64(node: json::Node?, key: const u8[:], def_v: i64) -> i64 {
    let m = json::member(node, key);
    if !m { return def_v; }
    let v, ok = json::as_i64(m);
    return if ok { v } else { def_v };
}

fn meta_path(data_dir: const u8[:], out: u8[>..]&) {
    out.clear();
    if data_dir.len == 0 { return; }
    format(out, data_dir, "/raft-meta.json");
}

// Initialize before spawning any server threads. The copied handle denotes
// one process-local lock. Never hold it across an election network round.
var g_meta_mutex = sync::Mutex { .. };

// K copies globals when spawning threads. Copy handles, never mutable
// counters or acknowledgements. The replication gate owns the single slot.
struct ConfirmedRound {
    through: i64 = 0,
    meta: RaftMeta = RaftMeta { .. },
    sent_image: bool = false,
}
var g_turn = sync::AtomicI64 { .. };
var g_ticket = sync::AtomicI64 { .. };
var g_round = channel::Channel<ConfirmedRound> { .. };
var g_write_sem = channel::Channel<i64> { .. };
var g_lease_until_mono = sync::AtomicI64 { .. };
var g_last_hb_mono = sync::AtomicI64 { .. };
var g_fwd_req_ch = channel::ByteChannel { .. };

fn mono_now_ms() -> i64 {
    return clock_ns() / 1000000;
}

fn set_lease_mono(until_ms: i64) {
    if g_lease_until_mono.h != 0 { sync::atomic_i64_store(g_lease_until_mono, until_ms); }
}

fn get_lease_mono() -> i64 {
    return if g_lease_until_mono.h != 0 { sync::atomic_i64_load(g_lease_until_mono) } else { 0 };
}

fn touch_hb_mono() {
    if g_last_hb_mono.h != 0 { sync::atomic_i64_store(g_last_hb_mono, mono_now_ms()); }
}

fn get_hb_mono() -> i64 {
    return if g_last_hb_mono.h != 0 { sync::atomic_i64_load(g_last_hb_mono) } else { 0 };
}

fn image_hash_hex(data: const u8[:], out: u8[>..]&) {
    out.clear();
    if data.len == 0 { return; }
    let d = kboot_auth::sha256(data);
    kboot_auth::hex_encode(d[..], out);
}

fn init_meta_mutex() -> bool {
    if g_meta_mutex.h != 0 { return false; }
    g_meta_mutex = sync::mutex_new();
    if g_meta_mutex.h == 0 { return false; }
    g_ticket = sync::atomic_i64_new(0);
    if g_ticket.h == 0 { sync::mutex_free(g_meta_mutex); return false; }
    g_round = channel::open<ConfirmedRound>(1,4096);
    if g_round.id == 0 {
        sync::atomic_i64_free(g_ticket);
        sync::mutex_free(g_meta_mutex);
        return false;
    }
    g_turn = sync::atomic_i64_new(0);
    if g_turn.h == 0 {
        channel::release(g_round);
        sync::atomic_i64_free(g_ticket);
        sync::mutex_free(g_meta_mutex);
        return false;
    }
    g_lease_until_mono = sync::atomic_i64_new(0);
    g_last_hb_mono = sync::atomic_i64_new(0);
    g_write_sem = channel::open<i64>(1);
    if g_lease_until_mono.h == 0 || g_last_hb_mono.h == 0 || g_write_sem.id == 0 || channel::try_send<i64>(g_write_sem, 1) != 1 {
        if g_write_sem.id != 0 { channel::release(g_write_sem); }
        if g_lease_until_mono.h != 0 { sync::atomic_i64_free(g_lease_until_mono); }
        if g_last_hb_mono.h != 0 { sync::atomic_i64_free(g_last_hb_mono); }
        sync::atomic_i64_free(g_turn);
        channel::release(g_round);
        sync::atomic_i64_free(g_ticket);
        sync::mutex_free(g_meta_mutex);
        return false;
    }
    g_fwd_req_ch = channel::open_bytes(64, 4194304);
    if g_fwd_req_ch.id != 0 {
        for wi in 8 {
            if raft_ctx::tls_pool_slot_valid(wi, 8, 0, 25000) {
                let _ = thread_spawn(raft_forward_pool_worker, g_fwd_req_ch);
            }
        }
    }
    return true;
}

fn release_meta_mutex() {
    if g_fwd_req_ch.id != 0 { channel::close(g_fwd_req_ch); channel::release(g_fwd_req_ch); }
    if g_write_sem.id != 0 { channel::release(g_write_sem); }
    if g_last_hb_mono.h != 0 { sync::atomic_i64_free(g_last_hb_mono); }
    if g_lease_until_mono.h != 0 { sync::atomic_i64_free(g_lease_until_mono); }
    sync::atomic_i64_free(g_turn);
    channel::release(g_round);
    sync::atomic_i64_free(g_ticket);
    sync::mutex_free(g_meta_mutex);
}

// Cooperative async serialization for leader write+replicate pairs so concurrent
// API writers never interleave uncommitted SQLite rows into a single Raft snapshot.
async fn acquire_write_slot() -> bool {
    if g_write_sem.id == 0 { return true; }
    let _, ok = await channel::recv_async<i64>(g_write_sem);
    return ok;
}

fn release_write_slot() {
    if g_write_sem.id != 0 { let _ = channel::try_send<i64>(g_write_sem, 1); }
}

fn seed_committed_snapshots(db: const kboot_orm::Db&, data_dir: const u8[:]) -> bool {
    if data_dir.len == 0 { return false; }
    var bp: u8[>..] = [];
    var cp: u8[>..] = [];
    base_snap_path(data_dir, bp);
    committed_snap_path(data_dir, cp);
    if file_exists(bp[..]) && file_exists(cp[..]) { return true; }
    var rb: u8[4] = [0; 4];
    let _ = random_bytes(rb[..]);
    let rnd_u: u32 = rb[0] | ((rb[1] as u32) << 8) | ((rb[2] as u32) << 16) | ((rb[3] as u32) << 24);
    let tmp = str(data_dir, "/.raft-seed-", rnd_u, ".db");
    let _ = delete_file(tmp[..]);
    let berr = kboot_orm::db_backup_to_file(db, tmp[..]);
    if kboot_ddd::is_err(berr) {
        let _ = delete_file(tmp[..]);
        return false;
    }
    var raw: u8[>..] = [];
    let rok = read_file(tmp[..], raw);
    let _ = delete_file(tmp[..]);
    if !rok || raw.len < 100 { return false; }
    var ok = true;
    if !file_exists(bp[..]) && !write_raft_file_0600(bp[..], raw[..]) { ok = false; }
    if !file_exists(cp[..]) && !write_raft_file_0600(cp[..], raw[..]) { ok = false; }
    return ok;
}

fn reset_raft_snapshots(data_dir: const u8[:], db_path: const u8[:]) {
    if data_dir.len == 0 { return; }
    var bp: u8[>..] = [];
    var cp: u8[>..] = [];
    var sp: u8[>..] = [];
    base_snap_path(data_dir, bp);
    committed_snap_path(data_dir, cp);
    staged_snap_path(data_dir, sp);
    let _ = delete_file(bp[..]);
    let _ = delete_file(cp[..]);
    let _ = delete_file(sp[..]);
    var m = RaftMeta { .. };
    if load_meta(data_dir, m) && m.enabled {
        var chash: u8[>..] = [];
        if db_path.len > 0 && file_exists(db_path) {
            var craw: u8[>..] = [];
            if read_file(db_path, craw) && craw.len > 0 {
                let _ = write_file_atomic(bp[..], craw[..]);
                let _ = write_file_atomic(cp[..], craw[..]);
                image_hash_hex(craw[..], chash);
            }
        }
        m.commit_index = 0;
        m.last_applied = 0;
        m.last_applied_term = 0;
        m.staged_index = 0;
        m.staged_term = 0;
        m.staged_self = false;
        m.staged_hash = "";
        m.commit_hash = kboot_ddd::clip(chash[..], 64);
        m.last_rv = 0;
        let _ = persist_meta(data_dir, m);
    }
}

fn save_meta(data_dir: const u8[:], m: const RaftMeta&) -> bool {
    if g_meta_mutex.h == 0 { return false; }
    sync::mutex_lock(g_meta_mutex);
    defer sync::mutex_unlock(g_meta_mutex);
    return persist_meta(data_dir,m);
}

fn publish_campaign(data_dir: const u8[:], before: const RaftMeta&, proposed: const RaftMeta&, pre_vote: bool) -> bool {
    if g_meta_mutex.h == 0 { return false; }
    sync::mutex_lock(g_meta_mutex);
    defer sync::mutex_unlock(g_meta_mutex);
    var current = RaftMeta { .. };
    if !load_meta(data_dir,current) || !current.enabled { return false; }
    let unchanged = current.role[..] == before.role[..] && current.voted_for[..] == before.voted_for[..] &&
        current.leader_name[..] == before.leader_name[..] && current.leader_url[..] == before.leader_url[..] &&
        current.commit_index == before.commit_index && current.last_applied == before.last_applied &&
        current.last_rv == before.last_rv && current.peers_csv[..] == before.peers_csv[..] &&
        current.self_name[..] == before.self_name[..] && current.self_url[..] == before.self_url[..];
    if !raft_ctx::campaign_current(before.term,current.term,before.last_hb_ms,current.last_hb_ms,unchanged,pre_vote) {
        return false;
    }
    return persist_meta(data_dir,proposed);
}

fn persist_meta(data_dir: const u8[:], m: const RaftMeta&) -> bool {
    if data_dir.len == 0 { return false; }
    var path: u8[>..] = [];
    meta_path(data_dir, path);
    var out: u8[>..] = [];
    out.append("{\"enabled\":");
    out.append(if m.enabled { "true" } else { "false" });
    format(out, ",\"term\":", m.term, ",\"votedFor\":");
    json::format_string(out, m.voted_for[..]);
    out.append(",\"role\":");
    json::format_string(out, m.role[..]);
    out.append(",\"selfName\":");
    json::format_string(out, m.self_name[..]);
    out.append(",\"selfUrl\":");
    json::format_string(out, m.self_url[..]);
    out.append(",\"leaderName\":");
    json::format_string(out, m.leader_name[..]);
    out.append(",\"leaderUrl\":");
    json::format_string(out, m.leader_url[..]);
    format(out, ",\"commitIndex\":", m.commit_index, ",\"lastApplied\":", m.last_applied, ",\"lastAppliedTerm\":", m.last_applied_term,
           ",\"stagedIndex\":", m.staged_index, ",\"stagedTerm\":", m.staged_term, ",\"stagedSelf\":", if m.staged_self { "true" } else { "false" },
           ",\"leaseUntilMs\":", m.lease_until_ms, ",\"lastRv\":", m.last_rv, ",\"lastHbMs\":", m.last_hb_ms,
           ",\"deltaApplied\":", m.delta_applied, ",\"snapApplied\":", m.snap_applied);
    out.append(",\"stagedHash\":");
    json::format_string(out, m.staged_hash[..]);
    out.append(",\"commitHash\":");
    json::format_string(out, m.commit_hash[..]);
    out.append(",\"clusterSecret\":");
    json::format_string(out, m.cluster_secret[..]);
    out.append(",\"peersCsv\":");
    json::format_string(out, m.peers_csv[..]);
    out.push('}');
    return tls_pki::write_secret_file_atomic(path[..], out[..]);
}

fn load_meta(data_dir: const u8[:], out: RaftMeta&) -> bool {
    out = RaftMeta { .. };
    if data_dir.len == 0 { return false; }
    var path: u8[>..] = [];
    meta_path(data_dir, path);
    var raw: u8[>..] = [];
    if !read_file(path[..], raw) || raw.len < 2 { return false; }
    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, err = json::parse(raw[..], nodes, buf);
    if err.len > 0 || !root { return false; }
    let en = json::member(root, "enabled");
    if en {
        let ev, eok = json::as_bool(en);
        if eok { out.enabled = ev; }
    }
    out.term = ji64(root, "term", 1);
    out.voted_for = kboot_ddd::clip(jstr(root, "votedFor"), 63);
    out.role = kboot_ddd::clip(jstr(root, "role"), 15);
    out.self_name = kboot_ddd::clip(jstr(root, "selfName"), 63);
    out.self_url = kboot_ddd::clip(jstr(root, "selfUrl"), 127);
    out.leader_name = kboot_ddd::clip(jstr(root, "leaderName"), 63);
    out.leader_url = kboot_ddd::clip(jstr(root, "leaderUrl"), 127);
    out.commit_index = ji64(root, "commitIndex", 0);
    out.last_applied = ji64(root, "lastApplied", 0);
    out.last_applied_term = ji64(root, "lastAppliedTerm", 0);
    out.staged_index = ji64(root, "stagedIndex", out.last_applied);
    out.staged_term = ji64(root, "stagedTerm", out.last_applied_term);
    let ss_n = json::member(root, "stagedSelf");
    if ss_n {
        let sv, sok = json::as_bool(ss_n);
        if sok { out.staged_self = sv; }
    }
    out.staged_hash = kboot_ddd::clip(jstr(root, "stagedHash"), 64);
    out.commit_hash = kboot_ddd::clip(jstr(root, "commitHash"), 64);
    out.lease_until_ms = ji64(root, "leaseUntilMs", 0);
    out.last_rv = ji64(root, "lastRv", 0);
    out.last_hb_ms = ji64(root, "lastHbMs", 0);
    out.delta_applied = ji64(root, "deltaApplied", 0);
    out.snap_applied = ji64(root, "snapApplied", 0);
    out.cluster_secret = kboot_ddd::clip(jstr(root, "clusterSecret"), 127);
    out.peers_csv = kboot_ddd::clip(jstr(root, "peersCsv"), 1023);
    return true;
}

fn parse_peers(csv: const u8[:], out: RaftPeer[>..]&) {
    out.clear();
    var p: i64 = 0;
    while p < csv.len {
        var e = p;
        while e < csv.len && csv[e] != ',' { e += 1; }
        let seg = csv[p..e];
        let eq = find(seg, "=");
        if eq > 0 && eq + 1 < seg.len {
            let nm = seg[..eq];
            let url = seg[eq + 1..];
            var dup = false;
            for i in out.len {
                if out[i].name[..] == nm { dup = true; break; }
            }
            if !dup {
                out.push(RaftPeer { name: kboot_ddd::clip(nm, 63), url: kboot_ddd::clip(url, 127) });
            }
        }
        p = e + 1;
    }
}

fn format_peers_csv(peers: const RaftPeer[:], out: u8[>..]&) {
    out.clear();
    for i in peers.len {
        if i > 0 { out.push(','); }
        format(out, peers[i].name[..], "=", peers[i].url[..]);
    }
}

fn upsert_peer(peers: RaftPeer[>..]&, name: const u8[:], url: const u8[:]) {
    if name.len == 0 || url.len == 0 { return; }
    for i in peers.len {
        if peers[i].name[..] == name {
            peers[i].url = kboot_ddd::clip(url, 127);
            return;
        }
    }
    peers.push(RaftPeer { name: kboot_ddd::clip(name, 63), url: kboot_ddd::clip(url, 127) });
}

fn sync_peers_from_db(db: const kboot_orm::Db&, m: RaftMeta&) {
    var peers: RaftPeer[>..] = [];
    var mems: enterprise_service::ClusterMemberRecord[>..] = [];
    let _ = enterprise_service::qry_list_cluster_members(db, mems);
    if mems.len == 0 {
        parse_peers(m.peers_csv[..], peers);
    }
    upsert_peer(peers, m.self_name[..], m.self_url[..]);
    for i in mems.len {
        if mems[i].name.len > 0 && mems[i].client_url.len > 0 {
            upsert_peer(peers, mems[i].name[..], mems[i].client_url[..]);
        }
    }
    var csv: u8[>..] = [];
    format_peers_csv(peers[..], csv);
    m.peers_csv = kboot_ddd::clip(csv[..], 1023);
}

fn is_leader_or_standalone(data_dir: const u8[:]) -> bool {
    var m = RaftMeta { .. };
    if !load_meta(data_dir, m) || !m.enabled { return true; }
    return m.role[..] == "leader";
}

// Leader lease fencing for controllers, schedulers, and linearizable lease reads.
// Uses monotonic clock_ns() when initialized (immune to NTP wall-clock stepbacks) with proved lease_window_safe margin.
fn has_valid_leader_lease(data_dir: const u8[:]) -> bool {
    var m = RaftMeta { .. };
    if !load_meta(data_dir, m) || !m.enabled { return true; }
    if m.role[..] != "leader" { return false; }
    var peers: RaftPeer[>..] = [];
    parse_peers(m.peers_csv[..], peers);
    if peers.len <= 1 { return true; }
    if !raft_ctx::lease_window_safe(LEADER_LEASE_MS, ELECTION_GUARD_MS, 100) { return false; }
    if g_lease_until_mono.h != 0 {
        return raft_ctx::leader_lease_active(true, mono_now_ms(), get_lease_mono());
    }
    return raft_ctx::leader_lease_active(true, kboot_ddd::now_ms(), m.lease_until_ms);
}

fn is_enabled(data_dir: const u8[:]) -> bool {
    var m = RaftMeta { .. };
    return load_meta(data_dir, m) && m.enabled;
}

fn election_timeout_for(node_name: const u8[:]) -> i64 {
    var rnd: u8[2] = [0; 2];
    if random_bytes(rnd[..]) {
        let v: i64 = rnd[0] | ((rnd[1] as i64) << 8);
        return 1500 + (v % 1500);
    }
    var h: u64 = 1469598103934665603;
    for ch in node_name {
        h ^= ch;
        h = h * 1099511628211;
    }
    return 1600 + ((h % 10) as i64) * 100;
}

fn verify_raft_bearer(req: const kboot_http::RequestSync&, expected_secret: const u8[:]) -> bool {
    if expected_secret.len == 0 { return false; }
    let ah = kboot_http::req_header(req, "Authorization");
    if !starts_with(ah, "Bearer ") { return false; }
    return ct_eq_secret(ah[7..], expected_secret);
}

fn write_u32_le(out: u8[>..]&, v: u32) {
    out.push((v & 0xff) as u8);
    out.push(((v >> 8) & 0xff) as u8);
    out.push(((v >> 16) & 0xff) as u8);
    out.push(((v >> 24) & 0xff) as u8);
}

fn read_u32_le(src: const u8[:], off: i64) -> u32 {
    let b0: u32 = src[off];
    let b1: u32 = src[off + 1];
    let b2: u32 = src[off + 2];
    let b3: u32 = src[off + 3];
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
}

fn read_u32_be(src: const u8[:], off: i64) -> u32 {
    let b0: u32 = src[off];
    let b1: u32 = src[off + 1];
    let b2: u32 = src[off + 2];
    let b3: u32 = src[off + 3];
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
}

fn wal_cksum_step(src: const u8[:], off: i64, len: i64, big_endian: bool, s0: u32&, s1: u32&) {
    var i: i64 = 0;
    while i + 8 <= len {
        let w0 = if big_endian { read_u32_be(src, off + i) } else { read_u32_le(src, off + i) };
        let w1 = if big_endian { read_u32_be(src, off + i + 4) } else { read_u32_le(src, off + i + 4) };
        s0 = ((s0 as u64) + (w0 as u64) + (s1 as u64)) as! u32;
        s1 = ((s1 as u64) + (w1 as u64) + (s0 as u64)) as! u32;
        i += 8;
    }
}

// Physical-limit zero-full-backup WAL-frame reader: reconstructs the exact committed SQLite
// image in RAM by overlaying checksum-verified committed WAL frames onto `state.db`, avoiding
// `db_backup_to_file`'s 4+ MiB temporary DB write and fsync on every Raft commit.
fn try_read_committed_wal_image(data_dir: const u8[:], raw_out: u8[>..]&) -> bool {
    var dis: u8[>..] = [];
    if env("K3S_RAFT_DISABLE_WAL_FASTPATH", dis) && dis[..] == "1" { return false; }
    let wal_path = str(data_dir, "/state.db-wal");
    let db_path = str(data_dir, "/state.db");
    var wal: u8[>..] = [];
    if !read_file(wal_path[..], wal) || wal.len < 32 + 4120 || wal.len > 268435456 { return false; }
    let magic = read_u32_be(wal[..], 0);
    if magic != 0x377f0682 && magic != 0x377f0683 { return false; }
    let big_endian = magic == 0x377f0683;
    if read_u32_be(wal[..], 8) != 4096 { return false; }
    let hdr_salt1 = read_u32_be(wal[..], 16);
    let hdr_salt2 = read_u32_be(wal[..], 20);
    var s0: u32 = 0;
    var s1: u32 = 0;
    wal_cksum_step(wal[..], 0, 24, big_endian, s0, s1);
    if s0 != read_u32_be(wal[..], 24) || s1 != read_u32_be(wal[..], 28) { return false; }

    var fi: i64 = 0;
    var last_commit_frame: i64 = -1;
    var committed_pages: i64 = 0;
    while raft_ctx::wal_frame_offset_ok(fi, wal.len) {
        let foff = 32 + fi * 4120;
        let fsalt1 = read_u32_be(wal[..], foff + 8);
        let fsalt2 = read_u32_be(wal[..], foff + 12);
        if fsalt1 != hdr_salt1 || fsalt2 != hdr_salt2 { break; }
        wal_cksum_step(wal[..], foff, 8, big_endian, s0, s1);
        wal_cksum_step(wal[..], foff + 24, 4096, big_endian, s0, s1);
        if s0 != read_u32_be(wal[..], foff + 16) || s1 != read_u32_be(wal[..], foff + 20) { break; }
        let db_sz = read_u32_be(wal[..], foff + 4) as i64;
        if db_sz > 0 {
            last_commit_frame = fi;
            committed_pages = db_sz;
        }
        fi += 1;
    }
    if last_commit_frame < 0 || !raft_ctx::wal_checkpoint_safe(last_commit_frame + 1, last_commit_frame + 1, committed_pages) {
        return false;
    }
    raw_out.clear();
    if !read_file(db_path[..], raw_out) || raw_out.len < 4096 || (raw_out.len % 4096) != 0 || raw_out.len > 268435456 {
        raw_out.clear();
        return false;
    }
    let target_len = committed_pages * 4096;
    if target_len < 4096 || target_len > 268435456 { raw_out.clear(); return false; }
    raw_out.resize(target_len, 0);
    var apply_i: i64 = 0;
    while apply_i <= last_commit_frame {
        let foff = 32 + apply_i * 4120;
        let page_no = read_u32_be(wal[..], foff) as i64;
        if raft_ctx::wal_dirty_page_valid(page_no, committed_pages) {
            let dst = (page_no - 1) * 4096;
            for b in 4096 { raw_out[dst + b] = wal[foff + 24 + b]; }
        }
        apply_i += 1;
    }
    return true;
}

fn base_snap_path(data_dir: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, data_dir, "/.raft-base.db");
}

fn committed_snap_path(data_dir: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, data_dir, "/.raft-committed.db");
}

fn staged_snap_path(data_dir: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, data_dir, "/.raft-staged.db");
}

fn write_raft_file_0600(path: const u8[:], data: const u8[:]) -> bool {
    if !write_file_atomic(path, data) { return false; }
    return chmod(path, 384);
}

fn encode_db_snapshot_gz_b64(db: const kboot_orm::Db&, data_dir: const u8[:], tag: const u8[:],
                             out_b64: u8[>..]&, update_base: bool = true) -> bool {
    out_b64.clear();
    var rb: u8[4] = [0; 4];
    let _ = random_bytes(rb[..]);
    let rnd_u: u32 = rb[0] | ((rb[1] as u32) << 8) | ((rb[2] as u32) << 16) | ((rb[3] as u32) << 24);
    let tmp = str(data_dir, "/.raft-", tag, "-", rnd_u, ".db");
    let _ = delete_file(tmp[..]);
    let berr = kboot_orm::db_backup_to_file(db, tmp[..]);
    if kboot_ddd::is_err(berr) {
        let _ = delete_file(tmp[..]);
        return false;
    }
    var raw: u8[>..] = [];
    let rok = read_file(tmp[..], raw);
    let _ = delete_file(tmp[..]);
    if !rok || raw.len == 0 || raw.len > 268435456 { return false; }
    if update_base {
        var bp: u8[>..] = [];
        base_snap_path(data_dir, bp);
        let _ = write_raft_file_0600(bp[..], raw[..]);
    }
    var gz: u8[>..] = [];
    snapshot_io::gzip_compress(raw[..], gz);
    base64::encode(out_b64, gz[..]);
    return out_b64.len > 0;
}

// Compute a 4 KiB SQLite page-level binary delta against `<data_dir>/.raft-base.db`.
// Falls back cleanly to a full gzip snapshot if no prior base exists or delta is not smaller.
fn encode_db_delta_or_snap(db: const kboot_orm::Db&, data_dir: const u8[:], tmp: const u8[:],
                           raw: u8[>..]&, delta_b64_out: u8[>..]&, snap_b64_out: u8[>..]&) -> bool {
    delta_b64_out.clear();
    snap_b64_out.clear();
    raw.clear();
    if !try_read_committed_wal_image(data_dir, raw) {
        let berr = kboot_orm::db_backup_to_file(db, tmp);
        if kboot_ddd::is_err(berr) { return false; }
        let rok = read_file(tmp, raw);
        if !rok || raw.len == 0 || raw.len > 268435456 { return false; }
    }

    var bp: u8[>..] = [];
    base_snap_path(data_dir, bp);
    var base: u8[>..] = [];
    if read_file(bp[..], base) && base.len >= 4096 && (base.len % 4096) == 0 && raw.len >= 4096 && (raw.len % 4096) == 0 {
        let n_pages = raw.len / 4096;
        var changed: i64[>..] = [];
        for p in n_pages {
            let off = p * 4096;
            if off + 4096 > base.len || raw[off..off + 4096] != base[off..off + 4096] {
                changed.push(p);
            }
        }
        if changed.len * 4100 + 16 < raw.len {
            var delta: u8[>..] = [];
            write_u32_le(delta, snapshot_io::crc32(base[..]));
            write_u32_le(delta, snapshot_io::crc32(raw[..]));
            write_u32_le(delta, raw.len as! u32);
            write_u32_le(delta, changed.len as! u32);
            for i in changed.len {
                let p = changed[i];
                let off = p * 4096;
                write_u32_le(delta, p as! u32);
                delta.append(raw[off..off + 4096]);
            }
            var dgz: u8[>..] = [];
            snapshot_io::gzip_compress(delta[..], dgz);
            base64::encode(delta_b64_out, dgz[..]);
        }
    }
    // Do NOT overwrite .raft-base.db before quorum succeeds (P0-14)!
    // Caller updates .raft-base.db and .raft-committed.db strictly after quorum confirmation.
    if delta_b64_out.len == 0 {
        var gz: u8[>..] = [];
        snapshot_io::gzip_compress(raw[..], gz);
        base64::encode(snap_b64_out, gz[..]);
        return snap_b64_out.len > 0;
    }
    return true;
}

fn decode_raft_image(snap_b64: const u8[:], raw: u8[>..]&) -> bool {
    if snap_b64.len == 0 { return false; }
    var gz: u8[>..] = [];
    if !base64::decode(gz, snap_b64) || gz.len < 18 { return false; }
    return snapshot_io::gzip_decompress(gz[..], raw) && raw.len >= 100 && raw.len <= 268435456;
}

fn decode_gz_b64_to_file(snap_b64: const u8[:], dst_path: const u8[:], base_dir: const u8[:] = "") -> bool {
    var raw: u8[>..] = [];
    if !decode_raft_image(snap_b64, raw) { return false; }
    if base_dir.len > 0 {
        var bp: u8[>..] = [];
        base_snap_path(base_dir, bp);
        if !write_raft_file_0600(bp[..], raw[..]) { return false; }
        var cp: u8[>..] = [];
        committed_snap_path(base_dir, cp);
        if !write_raft_file_0600(cp[..], raw[..]) { return false; }
    }
    return write_raft_file_0600(dst_path, raw[..]);
}

fn decode_delta_to_buf(data_dir: const u8[:], delta_b64: const u8[:], buf_out: u8[>..]&) -> bool {
    buf_out.clear();
    var gz: u8[>..] = [];
    if !base64::decode(gz, delta_b64) || gz.len < 18 { return false; }
    var plain: u8[>..] = [];
    if !snapshot_io::gzip_decompress(gz[..], plain) || plain.len < 16 { return false; }
    let prev_crc = read_u32_le(plain[..], 0);
    let new_crc = read_u32_le(plain[..], 4);
    let new_len = read_u32_le(plain[..], 8) as i64;
    let count = read_u32_le(plain[..], 12) as i64;
    if new_len < 4096 || new_len > 268435456 || (new_len % 4096) != 0 || 16 + count * 4100 != plain.len {
        return false;
    }
    var bp: u8[>..] = [];
    base_snap_path(data_dir, bp);
    if !read_file(bp[..], buf_out) || snapshot_io::crc32(buf_out[..]) != prev_crc { return false; }
    buf_out.resize(new_len, 0);
    var pos: i64 = 16;
    for _ in count {
        let p = read_u32_le(plain[..], pos) as i64;
        pos += 4;
        if !raft_ctx::delta_patch_bounds_ok(p, new_len, 268435456) { return false; }
        let off = p * 4096;
        for b in 4096 { buf_out[off + b] = plain[pos + b]; }
        pos += 4096;
    }
    return snapshot_io::crc32(buf_out[..]) == new_crc;
}

// The restore API can open its source read/write. Only reuse the closed
// scratch file as a delta baseline if it still contains the exact wire image.
fn restore_source_matches(path: const u8[:], raw: const u8[:]) -> bool {
    let id = os_reader::open(path);
    if id == 0 { return false; }
    defer os_reader::close(id);
    var chunk: u8[>..] = [];
    var pos: i64 = 0;
    while pos < raw.len {
        chunk.clear();
        let n = os_reader::read(id,chunk,65536);
        if n <= 0 || n > raw.len-pos || chunk[..] != raw[pos..pos+n] { return false; }
        pos += n;
    }
    chunk.clear();
    return os_reader::read(id,chunk,1) == 0;
}

// Only the closed, private backup used for this exact round can be promoted.
// Never alias a staged file with the rollback baseline or committed image.
fn publish_leader_stage(dir: const u8[:], tmp: const u8[:], staged: const u8[:], raw: const u8[:]) -> bool {
    if raw.len < 100 { return false; }
    if tmp.len > 0 && restore_source_matches(tmp, raw) && chmod(tmp, 384) &&
       sync_file(tmp) && rename_file(tmp, staged) && sync_file(dir) {
        return true;
    }
    return write_raft_file_0600(staged, raw);
}

fn apply_raw_db_image(db: const kboot_orm::Db&, data_dir: const u8[:], raw: const u8[:]) -> bool {
    if raw.len < 100 { return false; }
    var tmp: u8[>..] = [];
    unique_apply_path(data_dir, tmp);
    if !write_raft_file_0600(tmp[..], raw) { return false; }
    let rerr = kboot_orm::db_restore_from_file(db, tmp[..]);
    defer { let _ = delete_file(tmp[..]); }
    let _ = delete_file(str(tmp[..], "-wal")[..]);
    let _ = delete_file(str(tmp[..], "-shm")[..]);
    let _ = delete_file(str(tmp[..], "-journal")[..]);
    if kboot_ddd::is_err(rerr) { return false; }
    // Restore changed the live DB even if later publication fails. Invalidate
    // caches in both cases, but never acknowledge an unpublishable image.
    defer schema::bump_write_epoch();
    var bp: u8[>..] = [];
    base_snap_path(data_dir, bp);
    // The scratch image was flushed by write_file_atomic. Keep the committed
    // copy independent, and fall back to the original atomic write on failure.
    if !restore_source_matches(tmp[..],raw) || !chmod(tmp[..],384) || !rename_file(tmp[..],bp[..]) {
        if !write_raft_file_0600(bp[..], raw) { return false; }
    }
    var cp: u8[>..] = [];
    committed_snap_path(data_dir, cp);
    return write_raft_file_0600(cp[..], raw);
}

fn encode_file_gz_b64(src_path: const u8[:], snap_b64_out: u8[>..]&) -> bool {
    snap_b64_out.clear();
    var raw: u8[>..] = [];
    if !read_file(src_path, raw) || raw.len < 100 || raw.len > 268435456 { return false; }
    var gz: u8[>..] = [];
    snapshot_io::gzip_compress(raw[..], gz);
    base64::encode(snap_b64_out, gz[..]);
    return snap_b64_out.len > 0;
}

fn apply_staged_to_live(db: const kboot_orm::Db&, data_dir: const u8[:], expect_hash: const u8[:] = "") -> bool {
    var sp: u8[>..] = [];
    staged_snap_path(data_dir, sp);
    var raw: u8[>..] = [];
    if !read_file(sp[..], raw) || raw.len < 100 { return false; }
    if expect_hash.len > 0 {
        var got_h: u8[>..] = [];
        image_hash_hex(raw[..], got_h);
        if got_h[..] != expect_hash { return false; }
    }
    return apply_raw_db_image(db, data_dir, raw[..]);
}

fn unique_apply_path(data_dir: const u8[:], out: u8[>..]&) {
    var rb: u8[4] = [0; 4];
    let _ = random_bytes(rb[..]);
    let tag: u32 = rb[0] | ((rb[1] as u32) << 8) | ((rb[2] as u32) << 16) | ((rb[3] as u32) << 24);
    out.clear();
    format(out, data_dir, "/.raft-apply-", tag, ".db");
}

fn decode_and_apply_delta(db: const kboot_orm::Db&, data_dir: const u8[:], delta_b64: const u8[:]) -> bool {
    var buf: u8[>..] = [];
    if !decode_delta_to_buf(data_dir, delta_b64, buf) { return false; }
    return apply_raw_db_image(db, data_dir, buf[..]);
}

// Join an existing cluster leader over HTTPS during `k3s server --server <url> --token <secret>`.
// Fetches shared Cluster Root CA (`server-ca.crt` + `server-ca.key`), online SQLite snapshot,
// current Raft term/commitIndex, and peer topology into this node's independent local `data_dir`.
fn bootstrap_join(server_url: const u8[:], token: const u8[:], ca_cert_path: const u8[:],
                  self_name: const u8[:], self_url: const u8[:],
                  data_dir: const u8[:], db_path: const u8[:], tls_dir: const u8[:],
                  disable_etcd: bool = false) -> bool {
    var host: u8[>..] = [];
    var port: i32 = 6443;
    if !tls_pki::parse_https_url(server_url, host, port) { return false; }
    // A local directory at a required credential path must not create a voter.
    if !make_dir_all(data_dir) || !make_dir_all(tls_dir) || !make_dir_all(str(data_dir,"/server")[..]) { return false; }
    for suffix in ["/server-ca.crt","/server-ca.key"] {
        let kind = stat_kind(str(tls_dir,suffix)[..],false);
        if kind != 0 && kind != 1 { return false; }
    }
    let jwt_kind = stat_kind(str(data_dir,"/server/jwt-key")[..],false);
    if jwt_kind != 0 && jwt_kind != 1 { return false; }
    var body: u8[>..] = [];
    body.append("{\"name\":");
    json::format_string(body, self_name);
    body.append(",\"url\":");
    json::format_string(body, self_url);
    if disable_etcd { body.append(",\"disableEtcd\":true"); }
    body.push('}');
    var st: i32 = 0;
    var resp: u8[>..] = [];
    var joined = false;
    for _ in 15 {
        let err = tls_pki::https_request(host[..], port, ca_cert_path, "POST", "/_k3s/raft/join", token, body[..], st, resp, "", 8000);
        if !kboot_ddd::is_err(err) && st == 200 { joined = true; break; }
        sleep_ms(400);
    }
    if !joined { return false; }
    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, perr = json::parse(resp[..], nodes, buf);
    if perr.len > 0 || !root { return false; }
    let ca_crt = jstr(root, "caCrt");
    let ca_key = jstr(root, "caKey");
    let jwt_key = jstr(root, "jwtKey");
    let agent_tok = jstr(root, "agentToken");
    let snap_b64 = jstr(root, "snapGzB64");
    let term = ji64(root, "term", 1);
    let cidx = ji64(root, "commitIndex", 0);
    let lat = ji64(root, "lastAppliedTerm", term);
    let lname = jstr(root, "leaderName");
    let lurl = jstr(root, "leaderUrl");
    let pcsv = jstr(root, "peersCsv");
    if ca_crt.len == 0 || ca_key.len == 0 || snap_b64.len == 0 { return false; }
    let srv_dir = str(data_dir, "/server");
    if !make_dir_all(data_dir) || !make_dir_all(tls_dir) || !make_dir_all(srv_dir[..]) { return false; }
    let ca_crt_p = str(tls_dir, "/server-ca.crt");
    let ca_key_p = str(tls_dir, "/server-ca.key");
    if !write_file_atomic(ca_crt_p[..], ca_crt) || !tls_pki::write_secret_file_atomic(ca_key_p[..], ca_key) {
        return false;
    }
    if jwt_key.len == 64 {
        let jwt_p = str(srv_dir[..], "/jwt-key");
        if !tls_pki::write_secret_file_atomic(jwt_p[..], jwt_key) { return false; }
    }
    if agent_tok.len >= 32 {
        let at_p = str(srv_dir[..], "/agent-token");
        if !tls_pki::write_secret_file_atomic(at_p[..], agent_tok) { return false; }
    }
    let lname_c: u8[..63] = kboot_ddd::clip(lname, 63);
    let lurl_c: u8[..127] = kboot_ddd::clip(if lurl.len > 0 { lurl } else { server_url }, 127);
    let pcsv_c: u8[..1023] = kboot_ddd::clip(pcsv, 1023);
    if !decode_gz_b64_to_file(snap_b64, db_path, data_dir) { return false; }
    var init_raw: u8[>..] = [];
    var init_hash: u8[>..] = [];
    if read_file(db_path, init_raw) && init_raw.len > 0 { image_hash_hex(init_raw[..], init_hash); }
    let m = RaftMeta {
        enabled: true,
        term: term,
        voted_for: "",
        role: "follower",
        self_name: kboot_ddd::clip(self_name, 63),
        self_url: kboot_ddd::clip(self_url, 127),
        leader_name: lname_c,
        leader_url: lurl_c,
        commit_index: cidx,
        last_applied: cidx,
        last_applied_term: lat,
        staged_index: cidx,
        staged_term: lat,
        staged_self: false,
        staged_hash: kboot_ddd::clip(init_hash[..], 64),
        commit_hash: kboot_ddd::clip(init_hash[..], 64),
        lease_until_ms: 0,
        last_rv: 0,
        last_hb_ms: kboot_ddd::now_ms(),
        cluster_secret: kboot_ddd::clip(token, 127),
        peers_csv: pcsv_c,
    };
    return save_meta(data_dir, m);
}

fn step_down_to_term(data_dir: const u8[:], m: RaftMeta&, rterm: i64) {
    if g_meta_mutex.h == 0 { return; }
    sync::mutex_lock(g_meta_mutex);
    defer sync::mutex_unlock(g_meta_mutex);
    var cur = RaftMeta { .. };
    if !load_meta(data_dir, cur) || !cur.enabled { return; }
    // Never overwrite a newer term or clobber a concurrent voted_for in the same term.
    if rterm <= cur.term { return; }
    cur.term = rterm;
    cur.role = "follower";
    cur.voted_for = "";
    cur.lease_until_ms = 0;
    cur.last_hb_ms = kboot_ddd::now_ms();
    set_lease_mono(0);
    touch_hb_mono();
    if persist_meta(data_dir, cur) {
        m = cur;
    }
}

// The server owns one Raft group. The metadata lock protects ticket
// assignment. Round records are accessed only inside the replication gate.
fn round_ticket(register: bool) -> i64 {
    if g_meta_mutex.h == 0 { return 0; }
    sync::mutex_lock(g_meta_mutex);
    defer sync::mutex_unlock(g_meta_mutex);
    let ticket = sync::atomic_i64_load(g_ticket);
    if !register { return ticket; }
    if ticket < 0 || ticket == 9223372036854775807 { return 0; }
    sync::atomic_i64_store(g_ticket,ticket+1);
    return ticket+1;
}

// Queue locally before entering SQLite's cross-process gate. New arrivals
// cannot continually overtake a writer sleeping in SQLite busy backoff.
fn acquire_turn(ticket: i64, started: i64) -> i64 {
    loop {
        sync::mutex_lock(g_meta_mutex);
        let cursor = sync::atomic_i64_load(g_turn);
        let now = clock_ns() / 1000000;
        if now < started || now - started >= 5000 {
            sync::atomic_i64_store(g_turn,raft_ctx::expire_turn(cursor,ticket));
            sync::mutex_unlock(g_meta_mutex);
            return 0;
        }
        if cursor == ticket - 1 {
            sync::atomic_i64_store(g_turn,-ticket);
            sync::mutex_unlock(g_meta_mutex);
            return 5000 - (now - started);
        }
        sync::mutex_unlock(g_meta_mutex);
        if cursor >= ticket || cursor <= -ticket { return 0; }
        sleep_ms(2);
    }
}

fn release_turn() {
    sync::mutex_lock(g_meta_mutex);
    let cursor = sync::atomic_i64_load(g_turn);
    if cursor < 0 { sync::atomic_i64_store(g_turn,-cursor); }
    sync::mutex_unlock(g_meta_mutex);
}

fn raft_sqlite_write_succeeded(step_rc: i32, changes: i64) -> bool
    ensures exact: result == (step_rc == 101 && changes > 0)
{
    return step_rc == kboot_orm::SQLITE_DONE && changes > 0;
}

// Persist an uncommitted Log-First Raft journal entry inside state.db before replication.
fn append_raft_log_entry(db: const kboot_orm::Db&, idx: i64, term: i64, rv: i64) -> bool {
    return append_raft_log_status(db, idx, term, rv) == 1;
}

// Use an integer success flag so the debug compiler can prove the bound
// even on paths that call SQLite. Zero always denotes failure.
fn append_raft_log_status(db: const kboot_orm::Db&, idx: i64, term: i64, rv: i64) -> i32
    ensures invalid_index_rejected: (idx > 0 && term > 0) || result == 0
{
    if idx <= 0 || term <= 0 { return 0; }
    let st, err = kboot_orm::db_prepare(db,
        "INSERT INTO k3s_raft_log (idx, term, rv, committed, applied, created_at_ms) VALUES (?, ?, ?, 0, 0, ?) ON CONFLICT(idx) DO UPDATE SET term=excluded.term, rv=excluded.rv, committed=0, applied=0, created_at_ms=excluded.created_at_ms");
    if kboot_ddd::is_err(err) { return 0; }
    defer kboot_orm::sqlite_finalize(st);
    if kboot_orm::sqlite_bind_int(st, 1, idx) != 0 ||
       kboot_orm::sqlite_bind_int(st, 2, term) != 0 ||
       kboot_orm::sqlite_bind_int(st, 3, rv) != 0 ||
       kboot_orm::sqlite_bind_int(st, 4, kboot_ddd::now_ms()) != 0 { return 0; }
    let rc = kboot_orm::sqlite_step(st);
    if !raft_sqlite_write_succeeded(rc, kboot_orm::sqlite_changes(db.handle)) { return 0; }
    return 1;
}

// Mark Raft log entries committed & applied strictly after quorum confirmation (proved invariant).
fn commit_raft_log_up_to(db: const kboot_orm::Db&, log_idx: i64, commit_idx: i64, has_quorum: bool) -> bool {
    if !raft_ctx::raft_log_commit_safe(log_idx, commit_idx, commit_idx, has_quorum) { return false; }
    let st, err = kboot_orm::db_prepare(db, "UPDATE k3s_raft_log SET committed=1, applied=1 WHERE idx <= ? AND committed=0");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    if kboot_orm::sqlite_bind_int(st, 1, commit_idx) != 0 { return false; }
    let rc = kboot_orm::sqlite_step(st);
    return raft_sqlite_write_succeeded(rc, kboot_orm::sqlite_changes(db.handle));
}

// Restore the last committed snapshot when a local Raft journal or metadata write fails.
// The caller has not published a new commitIndex, so returning false keeps the leader fail-closed.
fn rollback_leader_stage(db: const kboot_orm::Db&, data_dir: const u8[:], term: i64) -> bool {
    var committed_p: u8[>..] = [];
    committed_snap_path(data_dir, committed_p);
    let restored = file_exists(committed_p[..]) && !kboot_ddd::is_err(kboot_orm::db_restore_from_file(db, committed_p[..]));
    if !restored {
        set_lease_mono(0);
        step_down_on_lease_expiry(data_dir, term);
        return false;
    }
    schema::bump_write_epoch();
    var meta_ok = g_meta_mutex.h != 0;
    if g_meta_mutex.h != 0 {
        sync::mutex_lock(g_meta_mutex);
        var rm_rb = RaftMeta { .. };
        if load_meta(data_dir, rm_rb) && rm_rb.enabled && rm_rb.term == term {
            rm_rb.staged_index = rm_rb.commit_index;
            rm_rb.staged_term = rm_rb.last_applied_term;
            rm_rb.staged_hash = rm_rb.commit_hash;
            rm_rb.staged_self = false;
            meta_ok = persist_meta(data_dir, rm_rb);
        }
        sync::mutex_unlock(g_meta_mutex);
    }
    if !meta_ok {
        set_lease_mono(0);
        step_down_on_lease_expiry(data_dir, term);
    }
    return meta_ok;
}

// Transport only. Quorum, term changes and snapshot catch-up are processed
// on the original replication turn after both transports have finished.
fn append_reply_term(reply: const u8[:]) -> i64 {
    if reply.len == 0 { return -1; }
    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, err = json::parse(reply, nodes, buf);
    if err.len > 0 || !root { return -1; }
    return ji64(root, "term", -1);
}

fn append_rpc(url: const u8[:], ca: const u8[:], secret: const u8[:], body: const u8[:],
              timeout_ms: i32, response: u8[>..]&) -> bool {
    var host: u8[>..] = [];
    var port: i32 = 6443;
    if !tls_pki::parse_https_url(url, host, port) { return false; }
    var status: i32 = 0;
    let err = tls_pki::https_request(host[..], port, ca, "POST", "/_k3s/raft/append", secret,
                                     body, status, response, "", timeout_ms);
    return !kboot_ddd::is_err(err) && status == 200;
}

thread_fn append_peer_thread(ch: channel::ByteChannel, url: u8[], ca: u8[], secret: u8[],
                             body: u8[], timeout_ms: i32) {
    var response: u8[>..] = [];
    if append_rpc(url[..], ca[..], secret[..], body[..], timeout_ms, response) {
        let _ = channel::try_send(ch, response[..]);
    }
}

// Only one background transport per round. A missing reply is never an ACK.
// Failure to allocate the channel or start the thread falls back to serial I/O.
fn append_pair(first: const u8[:], second: const u8[:], ca: const u8[:], secret: const u8[:],
               body: const u8[:], timeout_ms: i32, reply_a: u8[>..]&, reply_b: u8[>..]&) {
    let ch = channel::open_bytes(1, 65536);
    defer if ch.id != 0 { channel::release(ch); };
    var tid: i64 = -1;
    if ch.id != 0 {
        var url: u8[>..] = []; url.append(second);
        var cert: u8[>..] = []; cert.append(ca);
        var auth: u8[>..] = []; auth.append(secret);
        var message: u8[>..] = []; message.append(body);
        tid = thread_spawn(append_peer_thread, ch, url[..], cert[..], auth[..], message[..], timeout_ms);
    }
    if !append_rpc(first, ca, secret, body, timeout_ms, reply_a) { reply_a.clear(); }
    if cluster_ctx::proxy_thread_started(tid) {
        thread_wait(tid);
        if channel::try_recv(ch, reply_b) != 1 { reply_b.clear(); }
    } else if !append_rpc(second, ca, secret, body, timeout_ms, reply_b) {
        reply_b.clear();
    }
}

// Core locked Raft replication implementing two-phase commit:
// Phase 1: Stage delta/snapshot on followers (.raft-staged.db) WITHOUT advancing follower commit_index/state.db.
// Phase 2: Once quorum confirms Phase 1, persist leader commit_index + update .raft-base.db/.raft-committed.db,
//          then push lightweight commitIndex advance so followers apply .raft-staged.db into state.db.
// Caller MUST already hold `.raft-repl.lock`.
fn replicate_locked(db: const kboot_orm::Db&, data_dir: const u8[:], ca_cert_path: const u8[:],
                    image_requested: bool, ticket: i64, through: i64,
                    quorum_peers_csv: const u8[:] = "", new_peers_csv: const u8[:] = "",
                    allow_rollback: bool = true, tick_term: i64 = 0) -> bool {
    let round_start_ms = kboot_ddd::now_ms();
    let round_start_mono = mono_now_ms();
    var m = RaftMeta { .. };
    if !load_meta(data_dir, m) || !m.enabled || m.role[..] != "leader" { return false; }
    // Recheck after acquiring the replication turn. A covered tick still
    // executes the quorum heartbeat, with no new image or log entry.
    let send_snap = image_requested && !(tick_term > 0 &&
        raft_ctx::tick_image_covered(tick_term, m.term, schema::current_rv(db), m.last_rv,
                                     m.commit_index, m.last_applied, m.staged_index, m.commit_hash.len));
    let disk_peers_csv = m.peers_csv;
    if new_peers_csv.len > 0 {
        m.peers_csv = kboot_ddd::clip(new_peers_csv, 1023);
    } else if quorum_peers_csv.len == 0 {
        sync_peers_from_db(db, m);
    }
    if ticket > 0 && quorum_peers_csv.len == 0 && new_peers_csv.len == 0 {
        let prior, available = channel::try_recv<ConfirmedRound>(g_round);
        if available < 0 { return false; }
        if available == 1 {
            let same_group = m.self_name[..] == prior.meta.self_name[..] &&
                m.self_url[..] == prior.meta.self_url[..] && m.peers_csv[..] == prior.meta.peers_csv[..] &&
                m.cluster_secret[..] == prior.meta.cluster_secret[..];
            if !send_snap && raft_ctx::covered_by_round(ticket,prior.through,m.term,prior.meta.term,
                 m.commit_index,prior.meta.commit_index,same_group,send_snap,prior.sent_image) {
                return channel::try_send<ConfirmedRound>(g_round,prior) == 1;
            }
        }
    }
    let eff_quorum_csv: const u8[:] = if quorum_peers_csv.len > 0 { quorum_peers_csv } else { m.peers_csv[..] };
    var peers: RaftPeer[>..] = [];
    parse_peers(eff_quorum_csv, peers);
    var delta_b64: u8[>..] = [];
    var snap_b64: u8[>..] = [];
    var image: u8[>..] = [];
    var img_hash: u8[>..] = [];
    let prev_index = m.commit_index;
    let target_index = if send_snap { prev_index + 1 } else { prev_index };
    let cur_rv = if send_snap { schema::current_rv(db) } else { m.last_rv };
    var committed_p: u8[>..] = [];
    committed_snap_path(data_dir, committed_p);
    var bp: u8[>..] = [];
    base_snap_path(data_dir, bp);
    if send_snap && !file_exists(committed_p[..]) {
        var pre_raw: u8[>..] = [];
        if read_file(bp[..], pre_raw) && pre_raw.len > 0 {
            let _ = write_raft_file_0600(committed_p[..], pre_raw[..]);
        }
    }
    if send_snap {
        if !append_raft_log_entry(db, target_index, m.term, cur_rv) {
            let _ = rollback_leader_stage(db, data_dir, m.term);
            return false;
        }
        var backup: u8[>..] = [];
        unique_apply_path(data_dir, backup);
        defer {
            let _ = delete_file(backup[..]);
            let _ = delete_file(str(backup[..], "-wal")[..]);
            let _ = delete_file(str(backup[..], "-shm")[..]);
            let _ = delete_file(str(backup[..], "-journal")[..]);
        }
        let captured = encode_db_delta_or_snap(db, data_dir, backup[..], image, delta_b64, snap_b64);
        if !captured {
            if !encode_db_snapshot_gz_b64(db, data_dir, "full", snap_b64, false) {
                let _ = rollback_leader_stage(db, data_dir, m.term);
                return false;
            }
            var gz_fb: u8[>..] = [];
            if !base64::decode(gz_fb, snap_b64[..]) || !snapshot_io::gzip_decompress(gz_fb[..], image) || image.len < 100 {
                let _ = rollback_leader_stage(db, data_dir, m.term);
                return false;
            }
        }
        image_hash_hex(image[..], img_hash);
        // Persist leader's own staged index/term/hash BEFORE sending Phase 1 RPCs so crash recovery sees our log entry.
        var sp_self: u8[>..] = [];
        staged_snap_path(data_dir, sp_self);
        let source: const u8[:] = if captured && file_exists(backup[..]) { backup[..] } else { "" };
        if !publish_leader_stage(data_dir, source, sp_self[..], image[..]) {
            let _ = rollback_leader_stage(db, data_dir, m.term);
            return false;
        }
        var pre_ok = g_meta_mutex.h != 0;
        if g_meta_mutex.h != 0 {
            sync::mutex_lock(g_meta_mutex);
            var pre_m = RaftMeta { .. };
            if load_meta(data_dir, pre_m) && pre_m.enabled && pre_m.role[..] == "leader" && pre_m.term == m.term {
                pre_m.staged_index = target_index;
                pre_m.staged_term = m.term;
                pre_m.staged_self = allow_rollback;
                pre_m.staged_hash = kboot_ddd::clip(img_hash[..], 64);
                pre_ok = persist_meta(data_dir, pre_m);
            } else {
                pre_ok = false;
            }
            sync::mutex_unlock(g_meta_mutex);
        }
        if !pre_ok {
            let _ = rollback_leader_stage(db, data_dir, m.term);
            return false;
        }
    }

    if peers.len <= 1 {
        if !raft_ctx::has_write_quorum(peers.len, 1) { return false; }
        if send_snap {
            if !commit_raft_log_up_to(db, target_index, target_index, true) {
                let _ = rollback_leader_stage(db, data_dir, m.term);
                return false;
            }
            if image.len > 0 {
                if !write_raft_file_0600(bp[..], image[..]) || !write_raft_file_0600(committed_p[..], image[..]) {
                    let _ = rollback_leader_stage(db, data_dir, m.term);
                    return false;
                }
            }
            m.commit_index = target_index;
            m.last_applied = target_index;
            m.last_applied_term = m.term;
            m.staged_index = target_index;
            m.staged_term = m.term;
            m.staged_self = false;
            m.staged_hash = kboot_ddd::clip(img_hash[..], 64);
            m.commit_hash = kboot_ddd::clip(img_hash[..], 64);
            m.last_rv = cur_rv;
        }
        set_lease_mono(round_start_mono + LEADER_LEASE_MS);
        touch_hb_mono();
        m.lease_until_ms = round_start_ms + LEADER_LEASE_MS;
        m.last_hb_ms = kboot_ddd::now_ms();
        let saved = save_meta(data_dir, m);
        if !saved && send_snap {
            let _ = rollback_leader_stage(db, data_dir, m.term);
        }
        return saved;
    }

    // Phase 1 AppendEntries: send stagedIndex=target_index with commitIndex=prev_index
    // (followers stage into .raft-staged.db without applying uncommitted writes to state.db).
    var body: u8[>..] = [];
    format(body, "{\"term\":", m.term, ",\"leaderName\":");
    json::format_string(body, m.self_name[..]);
    body.append(",\"leaderUrl\":");
    json::format_string(body, m.self_url[..]);
    format(body, ",\"prevIndex\":", prev_index, ",\"stagedIndex\":", target_index, ",\"stagedTerm\":", m.term,
           ",\"commitIndex\":", prev_index, ",\"lastAppliedTerm\":", m.last_applied_term, ",\"commitTerm\":", m.last_applied_term, ",\"peersCsv\":");
    json::format_string(body, m.peers_csv[..]);
    let eff_shash: const u8[:] = if img_hash.len > 0 { img_hash[..] } else { m.commit_hash[..] };
    if eff_shash.len > 0 {
        body.append(",\"stagedHash\":");
        json::format_string(body, eff_shash);
    }
    if delta_b64.len > 0 {
        body.append(",\"deltaGzB64\":");
        json::format_string(body, delta_b64[..]);
    } else if snap_b64.len > 0 {
        body.append(",\"snapGzB64\":");
        json::format_string(body, snap_b64[..]);
    }
    body.push('}');

    var acks: i64 = 1; // Self
    var acked_urls: u8[..127][>..] = [];
    var pair_a: i64 = -1;
    var pair_b: i64 = -1;
    var reply_a: u8[>..] = [];
    var reply_b: u8[>..] = [];
    // Heartbeats also require two independent replies to be inspected (a
    // higher term overrides an ACK). Overlap transport only, never counting.
    if peers.len == 3 && body.len <= 1048576 {
        for i in peers.len {
            if peers[i].name[..] == m.self_name[..] { continue; }
            if pair_a < 0 { pair_a = i; } else { pair_b = i; }
        }
        if raft_ctx::pair_indexes(pair_a, pair_b, peers.len) && peers[pair_a].url[..] != peers[pair_b].url[..] {
            append_pair(peers[pair_a].url[..], peers[pair_b].url[..], ca_cert_path, m.cluster_secret[..],
                        body[..], 4000, reply_a, reply_b);
        } else {
            pair_a = -1;
            pair_b = -1;
        }
    }
    for i in peers.len {
        if peers[i].name[..] == m.self_name[..] { continue; }
        var phost: u8[>..] = [];
        var pport: i32 = 6443;
        if !tls_pki::parse_https_url(peers[i].url[..], phost, pport) { continue; }
        var st: i32 = 0;
        var resp: u8[>..] = [];
        if i == pair_a {
            resp.append(reply_a[..]);
        } else if i == pair_b {
            resp.append(reply_b[..]);
        } else {
            let err = tls_pki::https_request(phost[..], pport, ca_cert_path, "POST", "/_k3s/raft/append", m.cluster_secret[..], body[..], st, resp, "", 4000);
            if kboot_ddd::is_err(err) || st != 200 { continue; }
        }
        if resp.len > 0 {
            var nodes: json::Node[>..] = [];
            var buf: u8[>..] = [];
            let root, perr = json::parse(resp[..], nodes, buf);
            if perr.len == 0 && root {
                let rterm = ji64(root, "term", -1);
                if rterm > m.term {
                    step_down_to_term(data_dir, m, rterm);
                    return false;
                }
                if rterm != m.term { continue; }
                let ok_n = json::member(root, "ok");
                var ok_v = false;
                if ok_n { let v, ok2 = json::as_bool(ok_n); if ok2 { ok_v = v; } }
                let applied = ji64(root, "applied", -1);
                let staged = ji64(root, "staged", applied);
                let accepted = ok_v && (if send_snap { staged >= target_index } else { applied >= target_index });
                let need_catchup = (!ok_v && delta_b64.len > 0) ||
                                   (ok_v && (if send_snap { staged < target_index } else { applied >= 0 && applied < target_index }));
                if accepted {
                    acks += 1;
                    acked_urls.push(peers[i].url);
                }
                if need_catchup {
                    if raft_ctx::can_capture_catchup(send_snap,delta_b64.len,snap_b64.len) {
                        let _ = encode_db_snapshot_gz_b64(db,data_dir,"catchup",snap_b64,false);
                    } else if snap_b64.len == 0 {
                        if image.len == 0 { return false; }
                        var gz: u8[>..] = [];
                        snapshot_io::gzip_compress(image[..],gz);
                        base64::encode(snap_b64,gz[..]);
                    }
                    if snap_b64.len > 0 {
                        var cbody: u8[>..] = [];
                        format(cbody, "{\"term\":", m.term, ",\"leaderName\":");
                        json::format_string(cbody, m.self_name[..]);
                        cbody.append(",\"leaderUrl\":");
                        json::format_string(cbody, m.self_url[..]);
                        format(cbody, ",\"stagedIndex\":", target_index, ",\"stagedTerm\":", m.term,
                               ",\"commitIndex\":", if send_snap { prev_index } else { target_index },
                               ",\"lastAppliedTerm\":", if send_snap { m.last_applied_term } else { m.term },
                               ",\"commitTerm\":", if send_snap { m.last_applied_term } else { m.term }, ",\"peersCsv\":");
                        json::format_string(cbody, m.peers_csv[..]);
                        if eff_shash.len > 0 {
                            cbody.append(",\"stagedHash\":");
                            json::format_string(cbody, eff_shash);
                        }
                        cbody.append(",\"snapGzB64\":");
                        json::format_string(cbody, snap_b64[..]);
                        cbody.push('}');
                        var cst: i32 = 0; var cresp: u8[>..] = [];
                        let cerr = tls_pki::https_request(phost[..], pport, ca_cert_path, "POST", "/_k3s/raft/append", m.cluster_secret[..], cbody[..], cst, cresp, "", 2500);
                        if !kboot_ddd::is_err(cerr) && cst == 200 {
                            var cnodes: json::Node[>..] = [];
                            var cbuf: u8[>..] = [];
                            let croot, cerror = json::parse(cresp[..], cnodes, cbuf);
                            if cerror.len == 0 && croot {
                                let cterm = ji64(croot, "term", -1);
                                if cterm > m.term {
                                    step_down_to_term(data_dir, m, cterm);
                                    return false;
                                }
                                let accepted_node = json::member(croot, "ok");
                                let capplied = ji64(croot, "applied", -1);
                                let cstaged = ji64(croot, "staged", capplied);
                                let cok = if send_snap { cstaged >= target_index } else { capplied >= target_index };
                                if accepted_node && cterm == m.term && cok {
                                    let flag, valid = json::as_bool(accepted_node);
                                    if flag && valid {
                                        acks += 1;
                                        acked_urls.push(peers[i].url);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let quorum_ok = raft_ctx::has_write_quorum(peers.len, acks);
    if !quorum_ok {
        // Quorum lost: never advance commit_index or overwrite .raft-base.db.
        // Existing proven lease_mono remains valid only until round_start_mono + LEADER_LEASE_MS (5000ms < ELECTION_GUARD_MS).
        // Only roll back brand-new writes staged by this leader (never an inherited prior-term stage).
        // Fail closed: if restoring the committed baseline fails, demote leader immediately.
        if send_snap && allow_rollback {
            let _ = rollback_leader_stage(db, data_dir, m.term);
        }
        return false;
    }
    // Persist committed image files BEFORE advancing commit_index in raft-meta.json (crash-safe durability order).
    if send_snap {
        if image.len <= 0 {
            let _ = rollback_leader_stage(db, data_dir, m.term);
            return false;
        }
        if !commit_raft_log_up_to(db, target_index, target_index, quorum_ok) {
            let _ = rollback_leader_stage(db, data_dir, m.term);
            return false;
        }
        if !write_raft_file_0600(bp[..], image[..]) || !write_raft_file_0600(committed_p[..], image[..]) {
            let _ = rollback_leader_stage(db, data_dir, m.term);
            return false;
        }
    }
    var final_meta = RaftMeta { .. };
    var confirmed = false;
    if g_meta_mutex.h != 0 {
        sync::mutex_lock(g_meta_mutex);
        if load_meta(data_dir, final_meta) && final_meta.enabled && final_meta.role[..] == "leader" &&
           final_meta.term == m.term && final_meta.commit_index == prev_index &&
           (final_meta.peers_csv[..] == m.peers_csv[..] || final_meta.peers_csv[..] == disk_peers_csv[..]) &&
           raft_ctx::commit_advance_allowed(quorum_ok, final_meta.commit_index, target_index) {
            final_meta.peers_csv = m.peers_csv;
            if send_snap {
                final_meta.commit_index = target_index;
                final_meta.last_applied = target_index;
                final_meta.last_applied_term = final_meta.term;
                final_meta.staged_index = target_index;
                final_meta.staged_term = final_meta.term;
                final_meta.staged_self = false;
                final_meta.staged_hash = kboot_ddd::clip(img_hash[..], 64);
                final_meta.commit_hash = kboot_ddd::clip(img_hash[..], 64);
                final_meta.last_rv = cur_rv;
            }
            final_meta.lease_until_ms = round_start_ms + LEADER_LEASE_MS;
            final_meta.last_hb_ms = kboot_ddd::now_ms();
            confirmed = persist_meta(data_dir, final_meta);
            if confirmed {
                set_lease_mono(round_start_mono + LEADER_LEASE_MS);
                touch_hb_mono();
            }
        }
        sync::mutex_unlock(g_meta_mutex);
    }
    if !confirmed && send_snap {
        let _ = rollback_leader_stage(db, data_dir, m.term);
        return false;
    }
    if confirmed {
        if send_snap {
            // Phase 2 commit push: tell acked followers to apply their .raft-staged.db immediately.
            var p2body: u8[>..] = [];
            format(p2body, "{\"term\":", final_meta.term, ",\"leaderName\":");
            json::format_string(p2body, final_meta.self_name[..]);
            p2body.append(",\"leaderUrl\":");
            json::format_string(p2body, final_meta.self_url[..]);
            format(p2body, ",\"stagedIndex\":", target_index, ",\"stagedTerm\":", final_meta.term,
                   ",\"commitIndex\":", target_index, ",\"lastAppliedTerm\":", final_meta.term,
                   ",\"commitTerm\":", final_meta.term, ",\"peersCsv\":");
            json::format_string(p2body, final_meta.peers_csv[..]);
            if img_hash.len > 0 {
                p2body.append(",\"stagedHash\":");
                json::format_string(p2body, img_hash[..]);
            }
            p2body.push('}');
            var observed_term = final_meta.term;
            if acked_urls.len == 2 && acked_urls[0][..] != acked_urls[1][..] {
                var commit_a: u8[>..] = [];
                var commit_b: u8[>..] = [];
                append_pair(acked_urls[0][..], acked_urls[1][..], ca_cert_path, final_meta.cluster_secret[..],
                            p2body[..], 1200, commit_a, commit_b);
                let ta = append_reply_term(commit_a[..]);
                let tb = append_reply_term(commit_b[..]);
                if ta > observed_term { observed_term = ta; }
                if tb > observed_term { observed_term = tb; }
            } else { for ai in acked_urls.len {
                var aresp: u8[>..] = [];
                if append_rpc(acked_urls[ai][..], ca_cert_path, final_meta.cluster_secret[..], p2body[..], 1200, aresp) {
                    let term = append_reply_term(aresp[..]);
                    if term > observed_term { observed_term = term; break; }
                }
            } }
            // The quorum already committed this write. Relinquish authority
            // without undoing it or publishing a stale reusable admission.
            if observed_term > final_meta.term {
                step_down_to_term(data_dir, final_meta, observed_term);
                return true;
            }
        }
        if ticket > 0 && quorum_peers_csv.len == 0 && new_peers_csv.len == 0 {
            let proof = ConfirmedRound { through: through, meta: final_meta, sent_image: send_snap };
            return channel::try_send<ConfirmedRound>(g_round,proof) == 1;
        }
        return true;
    }
    return false;
}

// Replicate current Leader DB change (4 KiB page delta, or full snapshot fallback) to quorum (`floor(N/2) + 1`).
fn replicate_to_quorum(db: const kboot_orm::Db&, data_dir: const u8[:], ca_cert_path: const u8[:],
                       send_snap: bool, allow_rollback: bool = true, tick_term: i64 = 0) -> bool {
    let started = clock_ns() / 1000000;
    let ticket = round_ticket(true);
    if ticket <= 0 { return false; }
    let remaining = acquire_turn(ticket,started);
    if remaining <= 0 { return false; }
    defer release_turn();
    let ldb, lerr = kboot_orm::db_open_sqlite(str(data_dir, "/.raft-repl.lock"));
    if kboot_ddd::is_err(lerr) { return false; }
    defer kboot_orm::db_close(ldb);
    if kboot_ddd::is_err(kboot_orm::db_exec(ldb, str("PRAGMA busy_timeout=",remaining,"; BEGIN IMMEDIATE")[..])) { return false; }
    defer { let _ = kboot_orm::db_exec(ldb, "COMMIT"); }
    let through = round_ticket(false);
    return replicate_locked(db, data_dir, ca_cert_path, send_snap, ticket, through, "", "", allow_rollback, tick_term);
}

// Build a join image on a private copy first. A failed backup must not
// publish a voter that never received an image.
fn set_join_member(db: const kboot_orm::Db&, name: const u8[:], url: const u8[:],
                   peer: const u8[:], observer: bool) -> bool {
    if observer {
        let _ = enterprise_service::cmd_delete_cluster_member(db,name);
    } else {
        enterprise_service::cmd_register_cluster_member(db,name,url,peer);
    }
    var members: enterprise_service::ClusterMemberRecord[>..] = [];
    if kboot_ddd::is_err(enterprise_service::qry_list_cluster_members(db,members)) { return false; }
    for i in members.len {
        if members[i].name[..] == name { return !observer && members[i].client_url[..] == url; }
    }
    return observer;
}

fn stage_join(db: const kboot_orm::Db&, data_dir: const u8[:], name: const u8[:], url: const u8[:],
              peer: const u8[:], observer: bool, image: u8[>..]&) -> bool {
    var copy: u8[>..] = [];
    unique_apply_path(data_dir,copy);
    if stat_kind(copy[..],false) != 0 { return false; }
    defer { let _ = delete_file(copy[..]); }
    if kboot_ddd::is_err(kboot_orm::db_backup_to_file(db,copy[..])) { return false; }
    let staged, failure = kboot_orm::db_open_sqlite(copy[..]);
    if kboot_ddd::is_err(failure) { return false; }
    defer kboot_orm::db_close(staged);
    return set_join_member(staged,name,url,peer,observer) &&
           encode_db_snapshot_gz_b64(staged,data_dir,"join",image,false);
}

// Handle `/_k3s/raft/*` RPC endpoints. Returns true if handled.
fn handle_raft_rpc(db: const kboot_orm::Db&, data_dir: const u8[:], ca_cert_path: const u8[:],
                   req: const kboot_http::RequestSync&, resp: kboot_http::ResponseSync&) -> bool {
    if !starts_with(req.path[..], "/_k3s/raft/") { return false; }
    var m = RaftMeta { .. };
    if !load_meta(data_dir, m) || !m.enabled {
        kboot_http::resp_json(resp, 404, "{\"error\":\"raft not enabled\"}");
        return true;
    }
    if !verify_raft_bearer(req, m.cluster_secret[..]) {
        kboot_http::resp_json(resp, 401, "{\"error\":\"unauthorized raft peer\"}");
        return true;
    }
    if req.path[..] == "/_k3s/raft/status" {
        var out: u8[>..] = [];
        format(out, "{\"role\":");
        json::format_string(out, m.role[..]);
        format(out, ",\"term\":", m.term, ",\"leaderName\":");
        json::format_string(out, m.leader_name[..]);
        out.append(",\"leaderUrl\":");
        json::format_string(out, m.leader_url[..]);
        format(out, ",\"commitIndex\":", m.commit_index, ",\"lastApplied\":", m.last_applied, ",\"lastAppliedTerm\":", m.last_applied_term, ",\"deltaApplied\":", m.delta_applied, ",\"snapApplied\":", m.snap_applied, ",\"peersCsv\":");
        json::format_string(out, m.peers_csv[..]);
        out.push('}');
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    // Linearizable ReadIndex endpoint: confirms live leader quorum before returning authoritative commitIndex & rv.
    if req.path[..] == "/_k3s/raft/read-index" {
        if m.role[..] != "leader" {
            var out: u8[>..] = [];
            out.append("{\"ok\":false,\"error\":\"not leader\",\"leaderUrl\":");
            json::format_string(out, m.leader_url[..]);
            out.push('}');
            kboot_http::resp_json(resp, 409, out[..]);
            return true;
        }
        if !replicate_to_quorum(db, data_dir, ca_cert_path, false) {
            kboot_http::resp_json(resp, 503, "{\"ok\":false,\"error\":\"raft quorum unavailable\"}");
            return true;
        }
        var cur_m = RaftMeta { .. };
        let _ = load_meta(data_dir, cur_m);
        var out: u8[>..] = [];
        format(out, "{\"ok\":true,\"term\":", cur_m.term, ",\"commitIndex\":", cur_m.commit_index, ",\"rv\":", schema::current_rv(db), "}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, perr = json::parse(req.body[..], nodes, buf);
    if perr.len > 0 || !root {
        kboot_http::resp_json(resp, 400, "{\"error\":\"invalid raft payload\"}");
        return true;
    }
    if req.path[..] == "/_k3s/raft/join" {
        if m.role[..] != "leader" {
            var out: u8[>..] = [];
            out.append("{\"error\":\"not leader\",\"leaderUrl\":");
            json::format_string(out, m.leader_url[..]);
            out.push('}');
            kboot_http::resp_json(resp, 409, out[..]);
            return true;
        }
        let jname = jstr(root, "name");
        let jurl = jstr(root, "url");
        var j_no_etcd = false;
        let de_n = json::member(root, "disableEtcd");
        if de_n {
            let dv, dok = json::as_bool(de_n);
            if dok && dv { j_no_etcd = true; }
        }
        if jname.len == 0 || jurl.len == 0 {
            kboot_http::resp_json(resp, 400, "{\"error\":\"name and url required\"}");
            return true;
        }
        var phost: u8[>..] = []; var pport: i32 = 6443;
        if jname.len > 63 || jurl.len > 127 || !tls_pki::parse_https_url(jurl,phost,pport) ||
           find(jname,",") >= 0 || find(jname,"=") >= 0 || find(jurl,",") >= 0 {
            kboot_http::resp_json(resp,400,"{\"error\":\"invalid member\"}");
            return true;
        }
        let purl = str("https://", phost[..], ":2380");
        let gate, gate_error = kboot_orm::db_open_sqlite(str(data_dir,"/.raft-repl.lock"));
        if kboot_ddd::is_err(gate_error) {
            kboot_http::resp_json(resp,503,"{\"error\":\"membership unavailable\"}");
            return true;
        }
        defer kboot_orm::db_close(gate);
        if kboot_ddd::is_err(kboot_orm::db_exec(gate,"PRAGMA busy_timeout=5000; BEGIN IMMEDIATE")) ||
           !load_meta(data_dir,m) || !m.enabled || m.role[..] != "leader" || m.commit_index == 9223372036854775807 {
            kboot_http::resp_json(resp,503,"{\"error\":\"membership unavailable\"}");
            return true;
        }
        var snap_b64: u8[>..] = [];
        var ca_crt: u8[>..] = []; var ca_key: u8[>..] = []; var jwt_key: u8[>..] = []; var agent_tok: u8[>..] = [];
        if !read_file(str(data_dir, "/tls/server-ca.crt")[..], ca_crt) || ca_crt.len == 0 ||
           !read_file(str(data_dir, "/tls/server-ca.key")[..], ca_key) || ca_key.len == 0 ||
           !read_file(str(data_dir, "/server/jwt-key")[..], jwt_key) || trim(jwt_key[..]).len != 64 ||
           !stage_join(db,data_dir,jname,jurl,purl[..],j_no_etcd,snap_b64) {
            kboot_http::resp_json(resp, 500, "{\"error\":\"snapshot backup failed\"}");
            return true;
        }
        let _ = read_file(str(data_dir, "/server/agent-token")[..], agent_tok);
        var latest = RaftMeta { .. };
        let old_peers_csv = m.peers_csv;
        if !load_meta(data_dir,latest) || latest.peers_csv[..] != m.peers_csv[..] ||
           !raft_ctx::can_publish_join(latest.enabled && latest.role[..] == "leader",m.term,m.commit_index,
                                      latest.term,latest.commit_index) ||
           !set_join_member(db,jname,jurl,purl[..],j_no_etcd) {
            let _ = kboot_orm::db_exec(gate, "COMMIT");
            kboot_http::resp_json(resp,503,"{\"error\":\"membership changed\"}");
            return true;
        }
        sync_peers_from_db(db, m);
        // Replicate new membership change to a quorum of the OLD configuration and update
        // .raft-base.db + .raft-committed.db BEFORE returning the join snapshot to the new member!
        if !replicate_locked(db, data_dir, ca_cert_path, true, 0, 0, old_peers_csv[..], m.peers_csv[..], true) {
            let _ = kboot_orm::db_exec(gate, "COMMIT");
            kboot_http::resp_json(resp, 503, "{\"error\":\"failed committing membership join to old quorum\"}");
            return true;
        }
        let _ = load_meta(data_dir, m);
        // Re-encode the post-commit snapshot so the joiner's DB matches the committed base image!
        let _ = encode_db_snapshot_gz_b64(db, data_dir, "join-final", snap_b64, false);
        let _ = kboot_orm::db_exec(gate, "COMMIT");
        var out: u8[>..] = [];
        out.append("{\"caCrt\":"); json::format_string(out, ca_crt[..]);
        out.append(",\"caKey\":"); json::format_string(out, ca_key[..]);
        out.append(",\"jwtKey\":"); json::format_string(out, trim(jwt_key[..]));
        if trim(agent_tok[..]).len >= 32 {
            out.append(",\"agentToken\":"); json::format_string(out, trim(agent_tok[..]));
        }
        format(out, ",\"term\":", m.term, ",\"commitIndex\":", m.commit_index, ",\"lastAppliedTerm\":", m.last_applied_term, ",\"leaderName\":");
        json::format_string(out, m.self_name[..]);
        out.append(",\"leaderUrl\":"); json::format_string(out, m.self_url[..]);
        out.append(",\"peersCsv\":"); json::format_string(out, m.peers_csv[..]);
        out.append(",\"snapGzB64\":"); json::format_string(out, snap_b64[..]);
        out.push('}');
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if req.path[..] == "/_k3s/raft/sync" {
        if m.role[..] != "leader" {
            var out: u8[>..] = [];
            out.append("{\"error\":\"not leader\",\"leaderUrl\":");
            json::format_string(out, m.leader_url[..]);
            out.push('}');
            kboot_http::resp_json(resp, 409, out[..]);
            return true;
        }
        let want_rv = ji64(root, "lastRv", -1);
        let cur_rv = if m.last_rv > 0 { m.last_rv } else { schema::current_rv(db) };
        if want_rv == cur_rv && cur_rv > 0 {
            var out: u8[>..] = [];
            format(out, "{\"upToDate\":true,\"term\":", m.term, ",\"commitIndex\":", m.commit_index, ",\"lastAppliedTerm\":", m.last_applied_term, ",\"rv\":", cur_rv, "}");
            kboot_http::resp_json(resp, 200, out[..]);
            return true;
        }
        // Serve strictly the committed snapshot (.raft-committed.db) so uncommitted writes on live state.db are never leaked.
        var snap_b64: u8[>..] = [];
        var cp_sync: u8[>..] = [];
        committed_snap_path(data_dir, cp_sync);
        var got_sync = false;
        if file_exists(cp_sync[..]) {
            got_sync = encode_file_gz_b64(cp_sync[..], snap_b64);
        } else if m.commit_index == 0 {
            got_sync = encode_db_snapshot_gz_b64(db, data_dir, "sync", snap_b64, false);
        }
        if !got_sync {
            kboot_http::resp_json(resp, 500, "{\"error\":\"committed snapshot unavailable\"}");
            return true;
        }
        var out: u8[>..] = [];
        format(out, "{\"upToDate\":false,\"term\":", m.term, ",\"commitIndex\":", m.commit_index, ",\"lastAppliedTerm\":", m.last_applied_term, ",\"rv\":", cur_rv, ",\"commitHash\":");
        json::format_string(out, m.commit_hash[..]);
        out.append(",\"peersCsv\":");
        json::format_string(out, m.peers_csv[..]);
        out.append(",\"snapGzB64\":");
        json::format_string(out, snap_b64[..]);
        out.push('}');
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    // Refresh the local ballot after taking the same lock used by campaign
    // publication. Neither AppendEntries, PreVote, nor RequestVote calls another peer.
    let ballot = req.path[..] == "/_k3s/raft/append" || req.path[..] == "/_k3s/raft/vote" || req.path[..] == "/_k3s/raft/prevote";
    if ballot {
        if g_meta_mutex.h == 0 { kboot_http::resp_json(resp,503,"{}"); return true; }
        sync::mutex_lock(g_meta_mutex);
        if !load_meta(data_dir,m) || !m.enabled || !verify_raft_bearer(req,m.cluster_secret[..]) {
            sync::mutex_unlock(g_meta_mutex);
            kboot_http::resp_json(resp,503,"{}"); return true;
        }
    }
    defer { if ballot { sync::mutex_unlock(g_meta_mutex); } }
    if req.path[..] == "/_k3s/raft/append" {
        let rterm = ji64(root, "term", 0);
        if rterm < m.term {
            var out: u8[>..] = [];
            format(out, "{\"ok\":false,\"term\":", m.term, ",\"staged\":", m.staged_index, ",\"applied\":", m.last_applied, "}");
            kboot_http::resp_json(resp, 200, out[..]);
            return true;
        }
        let lname = jstr(root, "leaderName");
        let lurl = jstr(root, "leaderUrl");
        let cidx = ji64(root, "commitIndex", m.commit_index);
        let sidx = ji64(root, "stagedIndex", cidx);
        let sterm = ji64(root, "stagedTerm", rterm);
        let pidx = ji64(root, "prevIndex", -1);
        let lterm_applied = ji64(root, "lastAppliedTerm", rterm);
        let c_term = ji64(root, "commitTerm", lterm_applied);
        let shash_in = jstr(root, "stagedHash");
        let pcsv = jstr(root, "peersCsv");
        let delta_b64 = jstr(root, "deltaGzB64");
        let snap_b64 = jstr(root, "snapGzB64");
        let old_term = m.term;
        if rterm > m.term { m.voted_for = ""; }
        m.term = rterm;
        m.role = "follower";
        m.lease_until_ms = 0;
        set_lease_mono(0);
        touch_hb_mono();
        if lname.len > 0 { m.leader_name = kboot_ddd::clip(lname, 63); }
        if lurl.len > 0 { m.leader_url = kboot_ddd::clip(lurl, 127); }
        if pcsv.len > 0 { m.peers_csv = kboot_ddd::clip(pcsv, 1023); }
        m.last_hb_ms = kboot_ddd::now_ms();
        var ok = true;
        var sp: u8[>..] = [];
        staged_snap_path(data_dir, sp);
        if delta_b64.len > 0 {
            var dbuf: u8[>..] = [];
            if pidx == m.last_applied && decode_delta_to_buf(data_dir, delta_b64, dbuf) {
                var dhash: u8[>..] = [];
                image_hash_hex(dbuf[..], dhash);
                if shash_in.len > 0 && dhash[..] != shash_in {
                    ok = false;
                } else if sidx > cidx {
                    // Phase 1: durably stage image WITHOUT advancing commit_index or mutating live state.db!
                    // Never overwrite an already-committed index with an uncommitted stage (TLC NoCrossTermStagedApply).
                    if sidx > m.commit_index {
                        ok = write_raft_file_0600(sp[..], dbuf[..]);
                        if ok {
                            m.staged_index = sidx;
                            m.staged_term = sterm;
                            m.staged_self = false;
                            m.staged_hash = kboot_ddd::clip(dhash[..], 64);
                            m.delta_applied += 1;
                        }
                    }
                } else {
                    ok = apply_raw_db_image(db, data_dir, dbuf[..]);
                    if ok {
                        m.commit_index = cidx;
                        m.last_applied = cidx;
                        m.last_applied_term = lterm_applied;
                        m.commit_hash = kboot_ddd::clip(dhash[..], 64);
                        if cidx >= m.staged_index {
                            let _ = write_raft_file_0600(sp[..], dbuf[..]);
                            m.staged_index = cidx;
                            m.staged_term = lterm_applied;
                            m.staged_hash = kboot_ddd::clip(dhash[..], 64);
                            m.staged_self = false;
                        }
                        m.last_rv = schema::current_rv(db);
                        m.delta_applied += 1;
                    }
                }
            } else {
                ok = false;
            }
        } else if snap_b64.len > 0 {
            if sidx > cidx {
                // Phase 1 full snapshot fallback: stage to .raft-staged.db without advancing commit_index!
                // Never overwrite an already-committed index with an uncommitted stage (TLC NoCrossTermStagedApply).
                if sidx > m.commit_index {
                    // Validate before replacing the last accepted stage. A rejected
                    // retransmission must leave the previous phase-2 input intact.
                    var sraw: u8[>..] = [];
                    ok = decode_raft_image(snap_b64, sraw);
                    if ok {
                        var sh: u8[>..] = [];
                        image_hash_hex(sraw[..], sh);
                        ok = (shash_in.len == 0 || sh[..] == shash_in) &&
                             write_raft_file_0600(sp[..], sraw[..]);
                        if ok {
                            m.staged_index = sidx;
                            m.staged_term = sterm;
                            m.staged_self = false;
                            m.staged_hash = kboot_ddd::clip(sh[..], 64);
                            m.snap_applied += 1;
                        }
                    }
                }
            } else if cidx > m.last_applied || lterm_applied > m.last_applied_term || rterm > old_term {
                // Direct catch-up has the same publication requirements as
                // phase two. Hash the exact wire image, not a stale disk copy.
                var craw: u8[>..] = [];
                ok = decode_raft_image(snap_b64, craw) && apply_raw_db_image(db, data_dir, craw[..]);
                if ok {
                    var chash: u8[>..] = [];
                    image_hash_hex(craw[..], chash);
                    m.commit_index = cidx;
                    m.last_applied = cidx;
                    m.last_applied_term = lterm_applied;
                    m.commit_hash = kboot_ddd::clip(chash[..], 64);
                    if cidx >= m.staged_index {
                        m.staged_index = cidx;
                        m.staged_term = lterm_applied;
                        m.staged_hash = kboot_ddd::clip(chash[..], 64);
                        m.staged_self = false;
                    }
                    m.last_rv = schema::current_rv(db);
                    m.snap_applied += 1;
                }
            }
        } else {
            // Phase 2 commit push or Heartbeat: apply staged image ONLY if (index, term, digest) match proved gate.
            let eff_staged = if m.staged_index >= m.commit_index { m.staged_index } else { m.commit_index };
            let next_c = if eff_staged >= 0 && cidx >= 0 && m.commit_index >= 0 {
                raft_ctx::raft_follower_commit_bound(eff_staged, cidx, m.commit_index)
            } else { m.commit_index };
            if next_c > m.commit_index {
                let hash_ok = shash_in.len == 0 || m.staged_hash[..] == shash_in;
                if raft_ctx::staged_apply_term_match(m.staged_index, m.staged_term, next_c, c_term, hash_ok, file_exists(sp[..])) {
                    if apply_staged_to_live(db, data_dir, m.staged_hash[..]) {
                        m.commit_index = next_c;
                        m.last_applied = next_c;
                        m.last_applied_term = c_term;
                        m.commit_hash = m.staged_hash;
                        m.staged_self = false;
                        m.last_rv = schema::current_rv(db);
                    } else {
                        ok = false;
                    }
                } else {
                    // Cross-term or digest mismatch: refuse stale .raft-staged.db and force full snapshot catch-up.
                    ok = false;
                }
            }
        }
        if !persist_meta(data_dir, m) { ok = false; }
        var out: u8[>..] = [];
        format(out, "{\"ok\":", if ok { "true" } else { "false" }, ",\"term\":", m.term, ",\"staged\":", m.staged_index, ",\"applied\":", m.last_applied, "}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if req.path[..] == "/_k3s/raft/prevote" {
        let next_term = ji64(root, "nextTerm", 0);
        let cname = jstr(root, "candidateName");
        let ccommit = ji64(root, "lastCommitIndex", 0);
        let cterm = ji64(root, "lastAppliedTerm", m.last_applied_term);
        let now_mono = mono_now_ms();
        let hb_mono = get_hb_mono();
        let lease_mono = get_lease_mono();
        let active_leader = (m.role[..] == "leader" && lease_mono > now_mono) ||
                            (m.role[..] != "leader" && m.leader_name.len > 0 && m.leader_name[..] != m.self_name[..] && hb_mono > 0 && now_mono >= hb_mono && now_mono - hb_mono < ELECTION_GUARD_MS);
        let loc_idx = if m.staged_index > m.last_applied { m.staged_index } else { m.last_applied };
        let loc_term = if m.staged_index > m.last_applied { m.staged_term } else { m.last_applied_term };
        let up_to_date = raft_ctx::candidate_log_up_to_date(cterm, ccommit, loc_term, loc_idx);
        let granted = !active_leader && next_term > m.term && up_to_date && cname.len > 0;
        var out: u8[>..] = [];
        format(out, "{\"preVoteGranted\":", if granted { "true" } else { "false" }, ",\"term\":", m.term, "}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if req.path[..] == "/_k3s/raft/enc-sync" {
        if m.role[..] != "leader" {
            kboot_http::resp_json(resp, 409, "{\"error\":\"not leader\"}");
            return true;
        }
        let act = jstr(root, "action");
        if act == "get-state" {
            var cur = enterprise_service::EncStateRecord { .. };
            if !enterprise_service::qry_get_enc_state(db, cur) {
                kboot_http::resp_json(resp, 404, "{\"error\":\"no enc state\"}");
                return true;
            }
            // When external KEK is configured, NEVER transmit plaintext DEKs over RPC — send wrapped DEKs!
            var wire_pk: u8[>..] = []; var wire_prev: u8[>..] = [];
            if !secret_cipher::store_key(cur.primary_key_id[..], cur.primary_key[..], wire_pk) ||
               !secret_cipher::store_key(cur.prev_key_id[..], cur.prev_key[..], wire_prev) {
                kboot_http::resp_json(resp, 500, "{\"error\":\"wrap enc state failed\"}");
                return true;
            }
            var out: u8[>..] = [];
            format(out, "{\"enabled\":", if cur.enabled { "true" } else { "false" }, ",\"stage\":");
            json::format_string(out, cur.stage[..]);
            out.append(",\"provider\":"); json::format_string(out, cur.provider[..]);
            out.append(",\"primaryKeyId\":"); json::format_string(out, cur.primary_key_id[..]);
            out.append(",\"primaryKey\":"); json::format_string(out, wire_pk[..]);
            out.append(",\"prevKeyId\":"); json::format_string(out, cur.prev_key_id[..]);
            out.append(",\"prevKey\":"); json::format_string(out, wire_prev[..]);
            out.push('}');
            kboot_http::resp_json(resp, 200, out[..]);
            return true;
        }
        if act == "set-state" {
            var cur = enterprise_service::EncStateRecord { .. };
            if !enterprise_service::qry_get_enc_state(db, cur) {
                kboot_http::resp_json(resp, 404, "{\"error\":\"no enc state\"}");
                return true;
            }
            let en, eok = json::as_bool(json::member(root, "enabled"));
            if eok { cur.enabled = en; }
            if secret_cipher::external_keys() && !cur.enabled {
                kboot_http::resp_json(resp, 403, "{\"error\":\"external KEK forbids disabling encryption\"}");
                return true;
            }
            let stg = jstr(root, "stage");
            if stg.len > 0 { cur.stage = kboot_ddd::clip(stg, 31); }
            let prv = jstr(root, "provider");
            if prv.len > 0 { cur.provider = kboot_ddd::clip(prv, 31); }
            let pkid = jstr(root, "primaryKeyId");
            if pkid.len > 0 { cur.primary_key_id = kboot_ddd::clip(pkid, 31); }
            let pk_in = jstr(root, "primaryKey");
            if pk_in.len > 0 {
                if secret_cipher::external_keys() {
                    var unwrapped: u8[>..] = [];
                    if !secret_cipher::open_key(cur.primary_key_id[..], pk_in, unwrapped) {
                        kboot_http::resp_json(resp, 403, "{\"error\":\"wrapped primaryKey rejected by external KEK\"}");
                        return true;
                    }
                    cur.primary_key = kboot_ddd::clip(unwrapped[..], 127);
                } else {
                    cur.primary_key = kboot_ddd::clip(pk_in, 127);
                }
            }
            cur.prev_key_id = kboot_ddd::clip(jstr(root, "prevKeyId"), 31);
            let prev_in = jstr(root, "prevKey");
            if prev_in.len > 0 && secret_cipher::external_keys() {
                var unwrapped_p: u8[>..] = [];
                if !secret_cipher::open_key(cur.prev_key_id[..], prev_in, unwrapped_p) {
                    kboot_http::resp_json(resp, 403, "{\"error\":\"wrapped prevKey rejected by external KEK\"}");
                    return true;
                }
                cur.prev_key = kboot_ddd::clip(unwrapped_p[..], 127);
            } else {
                cur.prev_key = kboot_ddd::clip(prev_in, 127);
            }
            let apply_v, apply_ok = json::as_bool(json::member(root, "apply"));
            var cnt: i64 = 0;
            if apply_ok && apply_v {
                let _ = schema::secure_secret_rewrite(db);
                let aerr = enterprise_service::cmd_apply_enc_state(db, cur, cnt);
                if kboot_ddd::is_err(aerr) {
                    kboot_http::resp_json(resp, 500, "{\"error\":\"apply enc failed\"}");
                    return true;
                }
                let _ = schema::truncate_secret_wal(db);
            } else {
                let serr = enterprise_service::cmd_save_enc_state(db, cur);
                if kboot_ddd::is_err(serr) {
                    kboot_http::resp_json(resp, 500, "{\"error\":\"save enc failed\"}");
                    return true;
                }
            }
            let nname = jstr(root, "nodeName");
            let ehash = jstr(root, "hash");
            if nname.len > 0 && ehash.len > 0 {
                let _ = enterprise_service::cmd_upsert_enc_node_hash(db, nname, ehash);
            }
            if !replicate_to_quorum(db, data_dir, ca_cert_path, true) {
                kboot_http::resp_json(resp, 503, "{\"error\":\"failed replicating enc-sync to raft quorum\"}");
                return true;
            }
            var out: u8[>..] = [];
            format(out, "{\"ok\":true,\"count\":", cnt, "}");
            kboot_http::resp_json(resp, 200, out[..]);
            return true;
        }
        let nname = jstr(root, "nodeName");
        let ehash = jstr(root, "hash");
        if nname.len == 0 || ehash.len == 0 {
            kboot_http::resp_json(resp, 400, "{\"error\":\"missing nodeName or hash\"}");
            return true;
        }
        let _ = enterprise_service::cmd_upsert_enc_node_hash(db, nname, ehash);
        if !replicate_to_quorum(db, data_dir, ca_cert_path, true) {
            kboot_http::resp_json(resp, 503, "{\"error\":\"failed replicating enc hash to raft quorum\"}");
            return true;
        }
        kboot_http::resp_json(resp, 200, "{\"ok\":true}");
        return true;
    }
    if req.path[..] == "/_k3s/raft/enc-hash" {
        if m.role[..] != "leader" {
            kboot_http::resp_json(resp, 409, "{\"error\":\"not leader\"}");
            return true;
        }
        let nname = jstr(root, "nodeName");
        let ehash = jstr(root, "hash");
        if nname.len == 0 || ehash.len == 0 {
            kboot_http::resp_json(resp, 400, "{\"error\":\"missing nodeName or hash\"}");
            return true;
        }
        let _ = enterprise_service::cmd_upsert_enc_node_hash(db, nname, ehash);
        if !replicate_to_quorum(db, data_dir, ca_cert_path, true) {
            kboot_http::resp_json(resp, 503, "{\"error\":\"failed replicating enc hash to raft quorum\"}");
            return true;
        }
        kboot_http::resp_json(resp, 200, "{\"ok\":true}");
        return true;
    }
    if req.path[..] == "/_k3s/raft/member/remove" {
        if m.role[..] != "leader" {
            kboot_http::resp_json(resp, 409, "{\"error\":\"not leader\"}");
            return true;
        }
        let target = jstr(root, "name");
        if target.len == 0 || target == m.self_name[..] {
            kboot_http::resp_json(resp, 400, "{\"error\":\"invalid member name\"}");
            return true;
        }
        let gate, gate_error = kboot_orm::db_open_sqlite(str(data_dir,"/.raft-repl.lock"));
        if kboot_ddd::is_err(gate_error) {
            kboot_http::resp_json(resp,503,"{\"error\":\"membership unavailable\"}");
            return true;
        }
        defer kboot_orm::db_close(gate);
        if kboot_ddd::is_err(kboot_orm::db_exec(gate,"PRAGMA busy_timeout=5000; BEGIN IMMEDIATE")) ||
           !load_meta(data_dir,m) || !m.enabled || m.role[..] != "leader" {
            kboot_http::resp_json(resp,503,"{\"error\":\"membership unavailable\"}");
            return true;
        }
        defer { let _ = kboot_orm::db_exec(gate, "COMMIT"); }
        // Capture OLD peer set BEFORE deletion so minority partitions CANNOT shrink quorum!
        let old_peers_csv = m.peers_csv;
        if !enterprise_service::cmd_delete_cluster_member(db, target) {
            kboot_http::resp_json(resp, 404, "{\"error\":\"member not found\"}");
            return true;
        }
        sync_peers_from_db(db, m);
        if !replicate_locked(db, data_dir, ca_cert_path, true, 0, 0, old_peers_csv[..], m.peers_csv[..], true) {
            kboot_http::resp_json(resp, 503, "{\"error\":\"failed committing membership removal to old quorum\"}");
            return true;
        }
        let _ = load_meta(data_dir, m);
        var out: u8[>..] = [];
        out.append("{\"removed\":"); json::format_string(out, target);
        out.append(",\"peersCsv\":"); json::format_string(out, m.peers_csv[..]);
        out.push('}');
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if req.path[..] == "/_k3s/raft/vote" {
        let rterm = ji64(root, "term", 0);
        let cname = jstr(root, "candidateName");
        let ccommit = ji64(root, "lastCommitIndex", 0);
        let cterm = ji64(root, "lastAppliedTerm", m.last_applied_term);
        let now_mono = mono_now_ms();
        let hb_mono = get_hb_mono();
        let lease_mono = get_lease_mono();
        // Raft §4.2.3 leader lease protection: followers reject RequestVote within ELECTION_GUARD_MS
        // of active leader contact; a leader receiving higher-term RequestVote steps down and clears its lease before voting.
        let active_leader = m.role[..] != "leader" && m.leader_name.len > 0 && m.leader_name[..] != m.self_name[..] &&
                            hb_mono > 0 && now_mono >= hb_mono && now_mono - hb_mono < ELECTION_GUARD_MS;
        var granted = false;
        if !active_leader && rterm >= m.term {
            if rterm > m.term {
                m.term = rterm;
                m.voted_for = "";
                m.role = "follower";
                m.lease_until_ms = 0;
                set_lease_mono(0);
            }
            let loc_idx = if m.staged_index > m.last_applied { m.staged_index } else { m.last_applied };
            let loc_term = if m.staged_index > m.last_applied { m.staged_term } else { m.last_applied_term };
            let up_to_date = raft_ctx::candidate_log_up_to_date(cterm, ccommit, loc_term, loc_idx);
            if (m.voted_for.len == 0 || m.voted_for[..] == cname) && up_to_date && cname.len > 0 {
                m.voted_for = kboot_ddd::clip(cname, 63);
                m.last_hb_ms = kboot_ddd::now_ms();
                touch_hb_mono();
                granted = true;
            }
            if !persist_meta(data_dir,m) { granted = false; }
        }
        var out: u8[>..] = [];
        format(out, "{\"voteGranted\":", if granted { "true" } else { "false" }, ",\"term\":", m.term, "}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    kboot_http::resp_json(resp, 404, "{\"error\":\"unknown raft rpc\"}");
    return true;
}

fn step_down_on_lease_expiry(data_dir: const u8[:], expect_term: i64) {
    if g_meta_mutex.h == 0 { return; }
    sync::mutex_lock(g_meta_mutex);
    defer sync::mutex_unlock(g_meta_mutex);
    var cur = RaftMeta { .. };
    if !load_meta(data_dir, cur) || !cur.enabled || cur.role[..] != "leader" || cur.term != expect_term { return; }
    let now_m = mono_now_ms();
    let lm = get_lease_mono();
    if lm > 0 && now_m < lm { return; }
    cur.role = "follower";
    cur.leader_name = "";
    cur.leader_url = "";
    cur.lease_until_ms = 0;
    set_lease_mono(0);
    let _ = persist_meta(data_dir, cur);
    write_stderr(str("k3s raft: leader ", cur.self_name[..], " lease expired in term ", cur.term, ", stepping down to follower\n"));
}

// Background Raft heartbeat, PreVote anti-disruption, leader lease step-down & leader election tick.
fn tick(db: const kboot_orm::Db&, data_dir: const u8[:], ca_cert_path: const u8[:], now_ms: i64) {
    var m = RaftMeta { .. };
    if !load_meta(data_dir, m) || !m.enabled { return; }
    if m.role[..] == "leader" {
        var peers: RaftPeer[>..] = [];
        parse_peers(m.peers_csv[..], peers);
        let cur_rv = schema::current_rv(db);
        let dirty = cur_rv != m.last_rv;
        let now_m = mono_now_ms();
        let lm = get_lease_mono();
        let hb_m = get_hb_mono();
        let lease_due = peers.len > 1 && (lm == 0 || raft_ctx::lease_should_prerenew(lm, now_m, 2000));
        if dirty || lease_due || (hb_m > 0 && now_m - hb_m >= 250) || now_ms - m.last_hb_ms >= 300 {
            let ok = replicate_to_quorum(db, data_dir, ca_cert_path, dirty, true, m.term);
            if !ok && peers.len > 1 {
                let after_m = mono_now_ms();
                if hb_m > 0 && after_m - hb_m >= 4500 {
                    step_down_on_lease_expiry(data_dir, m.term);
                }
            }
        }
        return;
    }
    let timeout = election_timeout_for(m.self_name[..]);
    if m.term <= 0 || m.term == 9223372036854775807 || m.last_hb_ms < 0 { return; }
    let hb_m_f = get_hb_mono();
    let now_m_f = mono_now_ms();
    if hb_m_f > 0 {
        if now_m_f < hb_m_f || now_m_f - hb_m_f < timeout { return; }
    } else if now_ms < m.last_hb_ms || now_ms - m.last_hb_ms < timeout { return; }

    var peers: RaftPeer[>..] = [];
    parse_peers(m.peers_csv[..], peers);
    upsert_peer(peers, m.self_name[..], m.self_url[..]);
    let needed = quorum_size(peers.len);
    let cand_idx = if m.staged_index > m.last_applied { m.staged_index } else { m.last_applied };
    let cand_term = if m.staged_index > m.last_applied { m.staged_term } else { m.last_applied_term };

    // Phase 1: PreVote (does NOT bump term or disrupt healthy cluster when partitioned node reconnects)
    var pv_body: u8[>..] = [];
    format(pv_body, "{\"nextTerm\":", m.term + 1, ",\"candidateName\":");
    json::format_string(pv_body, m.self_name[..]);
    format(pv_body, ",\"lastCommitIndex\":", cand_idx, ",\"lastAppliedTerm\":", cand_term, "}");
    var pre_votes: i64 = 1;
    for i in peers.len {
        if peers[i].name[..] == m.self_name[..] { continue; }
        var phost: u8[>..] = [];
        var pport: i32 = 6443;
        if !tls_pki::parse_https_url(peers[i].url[..], phost, pport) { continue; }
        var st: i32 = 0; var pvresp: u8[>..] = [];
        let err = tls_pki::https_request(phost[..], pport, ca_cert_path, "POST", "/_k3s/raft/prevote", m.cluster_secret[..], pv_body[..], st, pvresp, "", 1200);
        if !kboot_ddd::is_err(err) && st == 200 {
            var pnodes: json::Node[>..] = []; var pbuf: u8[>..] = [];
            let proot, pperr = json::parse(pvresp[..], pnodes, pbuf);
            if pperr.len == 0 && proot {
                let rterm = ji64(proot, "term", m.term);
                if rterm > m.term { step_down_to_term(data_dir, m, rterm); return; }
                let pgn = json::member(proot, "preVoteGranted");
                if pgn {
                    let pv, pok = json::as_bool(pgn);
                    if pok && pv { pre_votes += 1; }
                }
            }
        }
    }
    if pre_votes < needed {
        return;
    }

    // Phase 2: PreVote quorum succeeded -> increment term and run real RequestVote!
    let campaign = m;
    m.term += 1;
    m.role = "candidate";
    m.voted_for = m.self_name;
    m.lease_until_ms = 0;
    m.last_hb_ms = now_ms;
    if !publish_campaign(data_dir,campaign,m,true) { return; }

    var vbody: u8[>..] = [];
    format(vbody, "{\"term\":", m.term, ",\"candidateName\":");
    json::format_string(vbody, m.self_name[..]);
    vbody.append(",\"candidateUrl\":");
    json::format_string(vbody, m.self_url[..]);
    format(vbody, ",\"lastCommitIndex\":", cand_idx, ",\"lastAppliedTerm\":", cand_term, "}");

    var votes: i64 = 1; // Self vote
    for i in peers.len {
        if peers[i].name[..] == m.self_name[..] { continue; }
        var phost: u8[>..] = [];
        var pport: i32 = 6443;
        if !tls_pki::parse_https_url(peers[i].url[..], phost, pport) { continue; }
        var st: i32 = 0;
        var vresp: u8[>..] = [];
        let err = tls_pki::https_request(phost[..], pport, ca_cert_path, "POST", "/_k3s/raft/vote", m.cluster_secret[..], vbody[..], st, vresp, "", 1200);
        if !kboot_ddd::is_err(err) && st == 200 {
            var nodes: json::Node[>..] = [];
            var buf: u8[>..] = [];
            let root, perr = json::parse(vresp[..], nodes, buf);
            if perr.len == 0 && root {
                let rterm = ji64(root, "term", m.term);
                if rterm > m.term { step_down_to_term(data_dir, m, rterm); return; }
                let gn = json::member(root, "voteGranted");
                if gn {
                    let gv, gok = json::as_bool(gn);
                    if gok && gv { votes += 1; }
                }
            }
        }
    }
    if votes >= needed {
        let candidate = m;
        let has_inherited = m.staged_index > m.commit_index;
        m.role = "leader";
        m.leader_name = m.self_name;
        m.leader_url = m.self_url;
        // Lease is NOT granted until this new leader confirms a quorum round in its new term.
        m.lease_until_ms = 0;
        set_lease_mono(0);
        m.last_hb_ms = kboot_ddd::now_ms();
        touch_hb_mono();
        if has_inherited { m.staged_term = m.term; m.staged_self = false; }
        if !publish_campaign(data_dir,candidate,m,false) { return; }
        write_stderr(str("k3s raft: node ", m.self_name[..], " elected LEADER for term ", m.term, " (votes=", votes, "/", peers.len, ")\n"));
        // If we inherited an uncommitted staged entry from a prior term, restore and replicate it
        // in our new term without rolling it back (it may already have been committed by the prior leader).
        if has_inherited {
            var sp_inh: u8[>..] = [];
            staged_snap_path(data_dir, sp_inh);
            if file_exists(sp_inh[..]) {
                if !apply_staged_to_live(db, data_dir, m.staged_hash[..]) {
                    step_down_on_lease_expiry(data_dir, m.term);
                    return;
                }
            }
        }
        let _ = replicate_to_quorum(db, data_dir, ca_cert_path, true, !has_inherited);
    }
}

// ---------------------------------------------------------------------------
// Non-blocking OS-thread Raft Workers (zero blocking I/O on cooperative task_scope)
// ---------------------------------------------------------------------------

struct RaftBgStop { stop: bool }

// Ask the Raft leader to remove this node from `/db/info` when restarted with `disable-etcd: true`.
fn remove_self_from_leader(data_dir: const u8[:], ca_cert_path: const u8[:], self_name: const u8[:]) {
    var m = RaftMeta { .. };
    if !load_meta(data_dir, m) || !m.enabled || m.leader_url.len == 0 || self_name.len == 0 { return; }
    var lhost: u8[>..] = []; var lport: i32 = 6443;
    if !tls_pki::parse_https_url(m.leader_url[..], lhost, lport) { return; }
    var body: u8[>..] = [];
    body.append("{\"name\":");
    json::format_string(body, self_name);
    body.push('}');
    for _ in 10 {
        var st: i32 = 0; var rresp: u8[>..] = [];
        let err = tls_pki::https_request(lhost[..], lport, ca_cert_path, "POST", "/_k3s/raft/member/remove", m.cluster_secret[..], body[..], st, rresp, "", 4000);
        if !kboot_ddd::is_err(err) && (st == 200 || st == 404) { break; }
        sleep_ms(300);
    }
}

fn call_leader_enc_rpc(data_dir: const u8[:], ca_cert_path: const u8[:], body: const u8[:],
                       skip_self: bool, resp_out: u8[>..]&) -> bool {
    resp_out.clear();
    var m = RaftMeta { .. };
    if !load_meta(data_dir, m) || !m.enabled { return false; }
    var urls: u8[..127][>..] = [];
    if m.leader_url.len > 0 && (!skip_self || m.leader_url[..] != m.self_url[..]) {
        urls.push(m.leader_url);
    }
    var peers: RaftPeer[>..] = [];
    parse_peers(m.peers_csv[..], peers);
    for i in peers.len {
        if skip_self && peers[i].url[..] == m.self_url[..] { continue; }
        var dup = false;
        for j in urls.len { if urls[j][..] == peers[i].url[..] { dup = true; break; } }
        if !dup { urls.push(peers[i].url); }
    }
    if !skip_self && m.self_url.len > 0 {
        var dup = false;
        for j in urls.len { if urls[j][..] == m.self_url[..] { dup = true; break; } }
        if !dup { urls.push(m.self_url); }
    }
    for attempt in 6 {
        for i in urls.len {
            var lhost: u8[>..] = []; var lport: i32 = 6443;
            if !tls_pki::parse_https_url(urls[i][..], lhost, lport) { continue; }
            var st: i32 = 0; var rresp: u8[>..] = [];
            let err = tls_pki::https_request(lhost[..], lport, ca_cert_path, "POST", "/_k3s/raft/enc-sync", m.cluster_secret[..], body, st, rresp, "", 2500);
            if !kboot_ddd::is_err(err) && st == 200 {
                resp_out.append(rresp[..]);
                return true;
            }
        }
        if attempt < 5 { sleep_ms(250); }
    }
    return false;
}

fn fetch_leader_enc_state(data_dir: const u8[:], ca_cert_path: const u8[:], out: enterprise_service::EncStateRecord&) -> bool {
    var resp: u8[>..] = [];
    if !call_leader_enc_rpc(data_dir, ca_cert_path, "{\"action\":\"get-state\"}", true, resp) { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(resp[..], nodes, buf);
    if perr.len > 0 || !root { return false; }
    let en, eok = json::as_bool(json::member(root, "enabled"));
    let stg_c: u8[..31] = kboot_ddd::clip(jstr(root, "stage"), 31);
    let prv_c: u8[..31] = kboot_ddd::clip(jstr(root, "provider"), 31);
    let pkid_c: u8[..31] = kboot_ddd::clip(jstr(root, "primaryKeyId"), 31);
    let prev_kid_c: u8[..31] = kboot_ddd::clip(jstr(root, "prevKeyId"), 31);
    let pk_wire_c: u8[..320] = kboot_ddd::clip(jstr(root, "primaryKey"), 320);
    let prev_wire_c: u8[..320] = kboot_ddd::clip(jstr(root, "prevKey"), 320);
    var pk_raw: u8[>..] = [];
    if !secret_cipher::open_key(pkid_c[..], pk_wire_c[..], pk_raw) || pk_raw.len < 16 { return false; }
    var prev_raw: u8[>..] = [];
    if prev_wire_c.len > 0 && !secret_cipher::open_key(prev_kid_c[..], prev_wire_c[..], prev_raw) { return false; }
    out = enterprise_service::EncStateRecord {
        exists: true,
        enabled: eok && en,
        stage: stg_c,
        provider: prv_c,
        primary_key_id: pkid_c,
        primary_key: kboot_ddd::clip(pk_raw[..], 127),
        prev_key_id: prev_kid_c,
        prev_key: kboot_ddd::clip(prev_raw[..], 127),
    };
    return true;
}

fn push_enc_state_to_leader(data_dir: const u8[:], ca_cert_path: const u8[:],
                            st: const enterprise_service::EncStateRecord&, apply: bool,
                            node_name: const u8[:], hash: const u8[:], cnt_out: i64&) -> bool {
    cnt_out = 0;
    var wire_pk: u8[>..] = []; var wire_prev: u8[>..] = [];
    if !secret_cipher::store_key(st.primary_key_id[..], st.primary_key[..], wire_pk) ||
       !secret_cipher::store_key(st.prev_key_id[..], st.prev_key[..], wire_prev) {
        return false;
    }
    var body: u8[>..] = [];
    format(body, "{\"action\":\"set-state\",\"enabled\":", if st.enabled { "true" } else { "false" },
           ",\"apply\":", if apply { "true" } else { "false" }, ",\"stage\":");
    json::format_string(body, st.stage[..]);
    body.append(",\"provider\":"); json::format_string(body, st.provider[..]);
    body.append(",\"primaryKeyId\":"); json::format_string(body, st.primary_key_id[..]);
    body.append(",\"primaryKey\":"); json::format_string(body, wire_pk[..]);
    body.append(",\"prevKeyId\":"); json::format_string(body, st.prev_key_id[..]);
    body.append(",\"prevKey\":"); json::format_string(body, wire_prev[..]);
    body.append(",\"nodeName\":"); json::format_string(body, node_name);
    body.append(",\"hash\":"); json::format_string(body, hash);
    body.push('}');
    var resp: u8[>..] = [];
    if !call_leader_enc_rpc(data_dir, ca_cert_path, body[..], false, resp) { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(resp[..], nodes, buf);
    if perr.len == 0 && root { cnt_out = ji64(root, "count", 0); }
    return true;
}

fn report_enc_hash_to_leader(data_dir: const u8[:], ca_cert_path: const u8[:], node_name: const u8[:], hash: const u8[:]) {
    var body: u8[>..] = [];
    body.append("{\"action\":\"report-hash\",\"nodeName\":"); json::format_string(body, node_name);
    body.append(",\"hash\":"); json::format_string(body, hash);
    body.push('}');
    var resp: u8[>..] = [];
    let _ = call_leader_enc_rpc(data_dir, ca_cert_path, body[..], true, resp);
}

struct RaftFollowerAgentStop { stop: bool = true, }

struct FollowerPodPass {
    config: agent_service::AgentConfig,
    uid: u8[..63],
    term: i64,
    renewed_ms: i64,
}

// A Pod pass may wait for several status writes. Never block the node lease
// loop on that work. One consumer serializes all lifecycle operations.
thread_fn follower_pod_loop(passes: channel::Channel<FollowerPodPass>, data_dir: u8[],
                            rt: cri_runtime::RuntimeClient) {
    loop {
        let job, ok = channel::recv_async<FollowerPodPass>(passes).join();
        if !ok { return; }
        var meta = RaftMeta { .. };
        if !load_meta(data_dir[..], meta) || !meta.enabled || meta.role[..] != "follower" { continue; }
        if !cluster_ctx::follower_pass_current(job.term, meta.term, job.renewed_ms, kboot_ddd::now_ms()) { continue; }
        let _ = agent_service::sync_agent_once(job.config, rt, job.uid[..]);
    }
}

// Isolated OS thread for Raft Follower kubelet/agent reconciliation so blocking image pulls,
// initContainers, or preStop hooks NEVER stall raft_bg_loop heartbeats or elections.
thread_fn raft_follower_agent_loop(data_dir: u8[], ca_cert_path: u8[],
                                   node_name: u8[], node_ip: u8[], node_ip6: u8[],
                                   local_kport: i32, rt: cri_runtime::RuntimeClient,
                                   passes: channel::Channel<FollowerPodPass>) {
    var next_trim_ms: i64 = 0;
    var last_renewal: i64 = 0;
    var bound_term: i64 = 0;
    var nuid: u8[>..] = [];
    loop {
        let _, stopped = qpoll<RaftFollowerAgentStop>();
        if stopped { return; }
        let now = kboot_ddd::now_ms();
        if !is_leader_or_standalone(data_dir[..]) {
            var rm = RaftMeta { .. };
            if load_meta(data_dir[..], rm) && rm.leader_url.len > 0 {
                var lhost: u8[>..] = [];
                var lport: i32 = 6443;
                if tls_pki::parse_https_url(rm.leader_url[..], lhost, lport) {
                    let acfg = agent_service::AgentConfig {
                        server_host: kboot_ddd::clip(lhost[..], 127),
                        node_ip: kboot_ddd::clip(node_ip[..], 63),
                        node_ip6: kboot_ddd::clip(node_ip6[..], 63),
                        server_port: lport,
                        ca_cert_path: kboot_ddd::clip(ca_cert_path[..], 255),
                        token: rm.cluster_secret,
                        node_name: kboot_ddd::clip(node_name[..], 63),
                        kubelet_port: local_kport,
                        ..
                    };
                    // Keep Pod reconciliation independent of durable Node writes.
                    if bound_term != rm.term || cluster_ctx::renewal_due(last_renewal, now) {
                        nuid.clear();
                        let hst = agent_service::heartbeat_node(acfg, rt, nuid);
                        if (hst == 200 || hst == 201) && nuid.len > 0 {
                            bound_term = rm.term;
                            last_renewal = now;
                        } else {
                            nuid.clear();
                            last_renewal = 0;
                        }
                    }
                    if nuid.len > 0 {
                        let job = FollowerPodPass {
                            config: acfg, uid: kboot_ddd::clip(nuid[..], 63),
                            term: bound_term, renewed_ms: last_renewal,
                        };
                        // A full queue already contains a request to list current assignments.
                        if channel::try_send<FollowerPodPass>(passes, job) < 0 {
                            write_stderr("k3s: follower Pod queue closed\n");
                            return;
                        }
                    }
                }
            }
        }
        if next_trim_ms == 0 || now >= next_trim_ms {
            let _ = trim_memory();
            next_trim_ms = now + 60000;
        }
        sleep_ms(300);
    }
}

thread_fn raft_bg_loop(db_path: u8[], data_dir: u8[], ca_cert_path: u8[],
                       node_name: u8[], node_ip: u8[], node_ip6: u8[], local_kport: i32,
                       disable_agent: bool, rt: cri_runtime::RuntimeClient,
                       drive_cp: bool, disable_etcd: bool) {
    var bg_db, oerr = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(oerr) { return; }
    defer kboot_orm::db_close(bg_db);
    let _ = schema::configure_connection(bg_db, 512);
    var next_agent_ms: i64 = 0;
    var next_cp_ms: i64 = 0;
    var next_sync_ms: i64 = 0;
    var next_enc_ms: i64 = 0;
    var next_trim_ms: i64 = 0;
    loop {
        let _, stopped = qpoll<RaftBgStop>();
        if stopped { return; }
        let now = kboot_ddd::now_ms();
        if !disable_etcd {
            tick(bg_db, data_dir[..], ca_cert_path[..], now);
        }
        if now >= next_enc_ms {
            let ep = str(data_dir[..], "/server/cred/encryption-state.json");
            if file_exists(ep[..]) {
                var eraw: u8[>..] = [];
                if read_file(ep[..], eraw) && eraw.len > 0 {
                    var enodes: json::Node[>..] = []; var ebuf: u8[>..] = [];
                    let eroot, eperr = json::parse(eraw[..], enodes, ebuf);
                    if eperr.len == 0 && eroot {
                        let lhash = jstr(eroot, "hash");
                        if lhash.len > 0 && !enterprise_service::qry_enc_node_hash_matches(bg_db, node_name[..], lhash) {
                            if is_leader_or_standalone(data_dir[..]) {
                                let _ = enterprise_service::cmd_upsert_enc_node_hash(bg_db, node_name[..], lhash);
                                let _ = replicate_to_quorum(bg_db, data_dir[..], ca_cert_path[..], true);
                            } else {
                                report_enc_hash_to_leader(data_dir[..], ca_cert_path[..], node_name[..], lhash);
                            }
                        }
                    }
                }
            }
            next_enc_ms = kboot_ddd::now_ms() + 1500;
        }
        if !is_leader_or_standalone(data_dir[..]) && ((drive_cp && now >= next_cp_ms) || (disable_etcd && now >= next_sync_ms)) {
            var rm = RaftMeta { .. };
            if load_meta(data_dir[..], rm) && rm.leader_url.len > 0 {
                var lhost: u8[>..] = [];
                var lport: i32 = 6443;
                if tls_pki::parse_https_url(rm.leader_url[..], lhost, lport) {
                    if drive_cp && now >= next_cp_ms {
                        var rst: i32 = 0; var rbody: u8[>..] = [];
                        let _ = tls_pki::https_request(lhost[..], lport, ca_cert_path[..], "POST", "/k3s/reconcile?force=1", rm.cluster_secret[..], "{}", rst, rbody, "X-Raft-Forwarded: 1\r\n", 4000);
                        next_cp_ms = kboot_ddd::now_ms() + 1000;
                    }
                    if disable_etcd && now >= next_sync_ms {
                        let _ = pull_snapshot_from_leader(bg_db, data_dir[..], ca_cert_path[..], lhost[..], lport, rm);
                        next_sync_ms = kboot_ddd::now_ms() + 400;
                    }
                }
            }
        }
        if next_trim_ms == 0 || now >= next_trim_ms {
            schema::shrink_conn_memory(bg_db);
            let _ = trim_memory();
            next_trim_ms = now + 60000;
        }
        sleep_ms(120);
    }
}

fn pull_snapshot_from_leader(db: const kboot_orm::Db&, data_dir: const u8[:], ca_cert_path: const u8[:],
                             lhost: const u8[:], lport: i32, rm: RaftMeta&) -> bool {
    var sreq: u8[>..] = [];
    format(sreq, "{\"lastRv\":", rm.last_rv, "}");
    var sst: i32 = 0; var sresp: u8[>..] = [];
    let serr = tls_pki::https_request(lhost, lport, ca_cert_path, "POST", "/_k3s/raft/sync", rm.cluster_secret[..], sreq[..], sst, sresp, "", 5000);
    if kboot_ddd::is_err(serr) || sst != 200 { return false; }
    var snodes: json::Node[>..] = []; var sbuf: u8[>..] = [];
    let sroot, sperr = json::parse(sresp[..], snodes, sbuf);
    if sperr.len != 0 || !sroot { return false; }
    let sb64 = jstr(sroot, "snapGzB64");
    if sb64.len == 0 { return false; }
    let in_term = ji64(sroot, "term", rm.term);
    let in_cidx = ji64(sroot, "commitIndex", rm.commit_index);
    let in_lat = ji64(sroot, "lastAppliedTerm", in_term);
    let in_rv = ji64(sroot, "rv", 0);
    var in_chash: u8[..64] = "";
    in_chash = kboot_ddd::clip(jstr(sroot, "commitHash"), 64);
    var in_peers: u8[..1023] = "";
    in_peers = kboot_ddd::clip(jstr(sroot, "peersCsv"), 1023);
    var sb64_copy: u8[>..] = [];
    sb64_copy.append(sb64);
    var gz: u8[>..] = [];
    var raw: u8[>..] = [];
    if !base64::decode(gz, sb64_copy[..]) || gz.len < 18 || !snapshot_io::gzip_decompress(gz[..], raw) || raw.len < 100 {
        return false;
    }
    if g_meta_mutex.h == 0 { return false; }
    sync::mutex_lock(g_meta_mutex);
    defer sync::mutex_unlock(g_meta_mutex);
    var cur = RaftMeta { .. };
    if !load_meta(data_dir, cur) || !cur.enabled || cur.role[..] == "leader" { return false; }
    // Monotonic (term, commit_index) CAS under g_meta_mutex: never regress term/commit or clobber voted_for!
    if in_term < cur.term || (in_term == cur.term && in_cidx < cur.commit_index) { return false; }
    if !apply_raw_db_image(db, data_dir, raw[..]) { return false; }
    var got_h: u8[>..] = [];
    image_hash_hex(raw[..], got_h);
    if in_term > cur.term {
        cur.term = in_term;
        cur.voted_for = "";
    }
    cur.role = "follower";
    cur.lease_until_ms = 0;
    set_lease_mono(0);
    touch_hb_mono();
    cur.commit_index = in_cidx;
    cur.last_applied = in_cidx;
    cur.last_applied_term = in_lat;
    cur.commit_hash = kboot_ddd::clip(if in_chash.len > 0 { in_chash[..] } else { got_h[..] }, 64);
    if in_cidx >= cur.staged_index {
        var sp_sync: u8[>..] = [];
        staged_snap_path(data_dir, sp_sync);
        let _ = write_raft_file_0600(sp_sync[..], raw[..]);
        cur.staged_index = in_cidx;
        cur.staged_term = in_lat;
        cur.staged_hash = cur.commit_hash;
        cur.staged_self = false;
    }
    if in_peers.len > 0 { cur.peers_csv = in_peers; }
    cur.last_rv = if in_rv > 0 { in_rv } else { schema::current_rv(db) };
    cur.last_hb_ms = kboot_ddd::now_ms();
    cur.snap_applied += 1;
    if !persist_meta(data_dir, cur) { return false; }
    rm = cur;
    return true;
}

thread_fn raft_replicate_once_thread(ch: channel::ByteChannel, db_path: u8[], data_dir: u8[], ca_cert_path: u8[], send_snap: bool) {
    var rdb, oerr = kboot_orm::db_open_sqlite(db_path[..]);
    var ok = false;
    if !kboot_ddd::is_err(oerr) {
        let _ = schema::configure_connection(rdb, 512);
        ok = replicate_to_quorum(rdb, data_dir[..], ca_cert_path[..], send_snap);
        kboot_orm::db_close(rdb);
    }
    let _ = channel::try_send(ch, if ok { "1" } else { "0" });
    channel::close(ch);
}

async fn replicate_async(db_path: const u8[:], data_dir: const u8[:], ca_cert_path: const u8[:], send_snap: bool) -> bool {
    let ch = channel::open_bytes(2, 64);
    defer channel::release(ch);
    var p_db: u8[>..] = []; p_db.append(db_path);
    var p_dd: u8[>..] = []; p_dd.append(data_dir);
    var p_ca: u8[>..] = []; p_ca.append(ca_cert_path);
    let tid = thread_spawn(raft_replicate_once_thread, ch, p_db[..], p_dd[..], p_ca[..], send_snap);
    if !cluster_ctx::proxy_thread_started(tid) { return false; }
    var res: u8[>..] = [];
    let got = await channel::recv_async(ch, res);
    if cluster_ctx::proxy_thread_started(tid) { thread_wait(tid); }
    return got && res.len > 0 && res[0] == '1';
}

fn write_u64_le(out: u8[>..]&, v: u64) {
    write_u32_le(out, (v & 0xffffffff) as! u32);
    write_u32_le(out, ((v >> 32) & 0xffffffff) as! u32);
}

fn read_u64_le(src: const u8[:], off: i64) -> u64 {
    let lo = read_u32_le(src, off) as u64;
    let hi = read_u32_le(src, off + 4) as u64;
    return lo | (hi << 32);
}

fn append_lp_bytes(out: u8[>..]&, data: const u8[:]) {
    write_u32_le(out, data.len as! u32);
    if data.len > 0 { out.append(data); }
}

fn read_lp_bytes(src: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    if pos + 4 > src.len { return false; }
    let n = read_u32_le(src, pos) as i64;
    pos += 4;
    if n < 0 || pos + n > src.len { return false; }
    if n > 0 { out.append(src[pos..pos + n]); }
    pos += n;
    return true;
}

// Persistent Keep-Alive TLS 1.3 worker: owns a stack-local (fd, Channel) reused across Follower->Leader calls.
thread_fn raft_forward_pool_worker(req_ch: channel::ByteChannel) {
    var ka_fd: i64 = -1;
    var ka_ch = crypto_tls::Channel { .. };
    var ka_active = false;
    var ka_host: u8[>..] = [];
    var ka_port: i32 = 0;
    var ka_last_ms: i64 = 0;
    var job: u8[>..] = [];
    var lhost: u8[>..] = []; var ca_p: u8[>..] = []; var dd: u8[>..] = [];
    var meth: u8[>..] = []; var fpath: u8[>..] = []; var bearer: u8[>..] = [];
    var xhdrs: u8[>..] = []; var body: u8[>..] = [];
    var fresp: u8[>..] = []; var fct: u8[>..] = []; var packed: u8[>..] = [];
    loop {
        job.clear();
        if !channel::recv_async(req_ch, job).join() { break; }
        if job.len < 12 { continue; }
        let reply_id = read_u64_le(job[..], 0);
        var eff_port = read_u32_le(job[..], 8) as! i32;
        var pos: i64 = 12;
        if !read_lp_bytes(job[..], pos, lhost) || !read_lp_bytes(job[..], pos, ca_p) ||
           !read_lp_bytes(job[..], pos, dd) || !read_lp_bytes(job[..], pos, meth) ||
           !read_lp_bytes(job[..], pos, fpath) || !read_lp_bytes(job[..], pos, bearer) ||
           !read_lp_bytes(job[..], pos, xhdrs) || !read_lp_bytes(job[..], pos, body) {
            continue;
        }
        var eff_host: u8[>..] = []; eff_host.append(lhost[..]);
        var st: i32 = 0;
        var err = tls_pki::https_request_keepalive(
            ka_fd, ka_ch, ka_active, ka_host, ka_port, ka_last_ms,
            eff_host[..], eff_port, ca_p[..], meth[..], fpath[..], bearer[..], body[..],
            st, fresp, fct, xhdrs[..], 10000
        );
        var retry_i: i64 = 0;
        while dd.len > 0 && raft_ctx::forward_retry_allowed(retry_i, if kboot_ddd::is_err(err) { 0 } else { st }) {
            sleep_ms(if retry_i == 0 { 100 } else { 250 });
            var rm = RaftMeta { .. };
            if load_meta(dd[..], rm) && rm.enabled && rm.leader_url.len > 0 && rm.leader_url[..] != rm.self_url[..] {
                var nhost: u8[>..] = []; var nport: i32 = 6443;
                if tls_pki::parse_https_url(rm.leader_url[..], nhost, nport) {
                    eff_host.clear(); eff_host.append(nhost[..]);
                    eff_port = nport;
                }
            }
            err = tls_pki::https_request_keepalive(
                ka_fd, ka_ch, ka_active, ka_host, ka_port, ka_last_ms,
                eff_host[..], eff_port, ca_p[..], meth[..], fpath[..], bearer[..], body[..],
                st, fresp, fct, xhdrs[..], 10000
            );
            retry_i += 1;
        }
        if !kboot_ddd::is_err(err) && st >= 200 && st < 300 && dd.len > 0 && meth[..] != "GET" {
            var fm = RaftMeta { .. };
            if load_meta(dd[..], fm) && fm.enabled && fm.role[..] != "leader" {
                let fdbp = str(dd[..], "/state.db");
                var fdb, oerr = kboot_orm::db_open_sqlite(fdbp[..]);
                if !kboot_ddd::is_err(oerr) {
                    let _ = schema::configure_connection(fdb, 512);
                    let _ = pull_snapshot_from_leader(fdb, dd[..], ca_p[..], eff_host[..], eff_port, fm);
                    kboot_orm::db_close(fdb);
                }
            }
        }
        packed.clear();
        if kboot_ddd::is_err(err) || st == 0 {
            packed.append("503\napplication/json\n{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"message\":\"failed forwarding request to raft leader\",\"code\":503}");
        } else {
            let ct_wire: const u8[:] = if fct.len > 0 { fct[..] } else { "application/json" };
            format(packed, st, "\n", ct_wire, "\n");
            packed.append(fresp[..]);
        }
        let rch = channel::ByteChannel { id: reply_id };
        let _ = channel::try_send(rch, packed[..]);
        channel::close(rch);
    }
    if ka_fd > 0 { let _ = crypto_tls::shutdown(ka_fd, ka_ch); net::close(ka_fd); }
}

thread_fn raft_forward_thread(ch: channel::ByteChannel, lhost: u8[], lport: i32, ca_cert_path: u8[],
                              data_dir: u8[],
                              method: u8[], full_path: u8[], bearer: u8[], xhdrs: u8[], body: u8[]) {
    var st: i32 = 0;
    var fresp: u8[>..] = [];
    var fct: u8[>..] = [];
    var eff_host: u8[>..] = [];
    eff_host.append(lhost[..]);
    var eff_port = lport;
    var err = tls_pki::https_request_with_ct(eff_host[..], eff_port, ca_cert_path[..], method[..], full_path[..], bearer[..], body[..], st, fresp, fct, xhdrs[..], 10000);
    var retry_i: i64 = 0;
    while data_dir.len > 0 && raft_ctx::forward_retry_allowed(retry_i, if kboot_ddd::is_err(err) { 0 } else { st }) {
        // Bounded backoff retry on transient leader lease refresh (503) or leader failover.
        sleep_ms(if retry_i == 0 { 100 } else { 250 });
        var rm = RaftMeta { .. };
        if load_meta(data_dir[..], rm) && rm.enabled && rm.leader_url.len > 0 && rm.leader_url[..] != rm.self_url[..] {
            var nhost: u8[>..] = [];
            var nport: i32 = 6443;
            if tls_pki::parse_https_url(rm.leader_url[..], nhost, nport) {
                eff_host.clear(); eff_host.append(nhost[..]);
                eff_port = nport;
            }
        }
        err = tls_pki::https_request_with_ct(eff_host[..], eff_port, ca_cert_path[..], method[..], full_path[..], bearer[..], body[..], st, fresp, fct, xhdrs[..], 10000);
        retry_i += 1;
    }
    if !kboot_ddd::is_err(err) && st >= 200 && st < 300 && data_dir.len > 0 && method[..] != "GET" {
        var fm = RaftMeta { .. };
        if load_meta(data_dir[..], fm) && fm.enabled && fm.role[..] != "leader" {
            let fdbp = str(data_dir[..], "/state.db");
            var fdb, oerr = kboot_orm::db_open_sqlite(fdbp[..]);
            if !kboot_ddd::is_err(oerr) {
                let _ = schema::configure_connection(fdb, 512);
                let _ = pull_snapshot_from_leader(fdb, data_dir[..], ca_cert_path[..], eff_host[..], eff_port, fm);
                kboot_orm::db_close(fdb);
            }
        }
    }
    var packed: u8[>..] = [];
    if kboot_ddd::is_err(err) || st == 0 {
        packed.append("503\napplication/json\n{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"message\":\"failed forwarding request to raft leader\",\"code\":503}");
    } else {
        let ct_wire: const u8[:] = if fct.len > 0 { fct[..] } else { "application/json" };
        format(packed, st, "\n", ct_wire, "\n");
        packed.append(fresp[..]);
    }
    let _ = channel::try_send(ch, packed[..]);
    channel::close(ch);
}

// Non-blocking Follower->Leader forwarder for writes AND linearizable reads (allow_get=true).
// Returns: 0 = not forwarded, 1 = immediate error written to resp, 2 = spawned OS thread (caller awaits `ch`).
fn start_forward_mutation(data_dir: const u8[:], ca_cert_path: const u8[:],
                          tls_internal_secret: const u8[:],
                          req: const kboot_http::RequestSync&, resp: kboot_http::ResponseSync&,
                          ch: channel::ByteChannel, tid_out: i64&, allow_get: bool = false) -> i32 {
    tid_out = -1;
    if data_dir.len == 0 || req.method[..] == "HEAD" || req.method[..] == "OPTIONS" { return 0; }
    if req.method[..] == "GET" && !allow_get { return 0; }
    if starts_with(req.path[..], "/_k3s/") || ends_with(req.path[..], "/selfsubjectaccessreviews") { return 0; }
    var m = RaftMeta { .. };
    if !load_meta(data_dir, m) || !m.enabled || m.role[..] == "leader" { return 0; }
    // Never trust an unauthenticated client-supplied X-Raft-Forwarded header; require valid cluster_secret HMAC.
    if kboot_http::req_header(req, "X-Raft-Forwarded") == "1" {
        let fmac = trim(kboot_http::req_header(req, "X-Raft-Fwd-Mac"));
        let fts_s = trim(kboot_http::req_header(req, "X-Raft-Fwd-Ts"));
        let fts, ts_ok = parse_int(fts_s);
        let now_s = kboot_ddd::now_ms() / 1000;
        if fmac.len > 0 && ts_ok && now_s - fts >= -30 && now_s - fts <= 30 && m.cluster_secret.len > 0 {
            let fcn = trim(kboot_http::req_header(req, "X-Raft-Client-CN"));
            let forg = trim(kboot_http::req_header(req, "X-Raft-Client-Org"));
            let fimp_u = trim(kboot_http::req_header(req, "Impersonate-User"));
            let fimp_g = trim(kboot_http::req_header(req, "Impersonate-Group"));
            let eff_q: const u8[:] = if req.long_query.len > 0 { req.long_query[..] } else { req.query[..] };
            var ftarget: u8[>..] = [];
            ftarget.append(req.path[..]);
            if eff_q.len > 0 { ftarget.push('?'); ftarget.append(eff_q); }
            var bhash: u8[>..] = [];
            kboot_auth::sha256_hex(req.body[..], bhash);
            var min_chk: u8[>..] = [];
            format(min_chk, "k3s-raft-fwd-v2\n", fts, "\n", req.method[..], "\n", ftarget[..], "\n", bhash[..], "\n", fcn, "\n", forg, "\n", fimp_u, "\n", fimp_g);
            var exp_mac: u8[>..] = [];
            kboot_auth::hmac_sha256_hex(m.cluster_secret[..], min_chk[..], exp_mac);
            if fmac == exp_mac[..] { return 0; }
        }
    }
    let ah = kboot_http::req_header(req, "Authorization");
    let mtls_ok = tls_internal_secret.len > 0 && kboot_http::req_header(req, "X-K3s-TLS-Secret") == tls_internal_secret;
    if !(starts_with(ah, "Bearer ") || mtls_ok) {
        kboot_http::resp_json(resp, 401, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"Unauthorized\",\"message\":\"Unauthorized\",\"code\":401}");
        return 1;
    }
    if m.leader_url.len == 0 {
        kboot_http::resp_json(resp, 503, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"message\":\"raft leader election in progress\",\"code\":503}");
        return 1;
    }
    var lhost: u8[>..] = [];
    var lport: i32 = 6443;
    if !tls_pki::parse_https_url(m.leader_url[..], lhost, lport) { return 0; }
    let eff_q2: const u8[:] = if req.long_query.len > 0 { req.long_query[..] } else { req.query[..] };
    var full_path: u8[>..] = [];
    full_path.append(req.path[..]);
    if eff_q2.len > 0 { full_path.push('?'); full_path.append(eff_q2); }
    let imp_u = trim(kboot_http::req_header(req, "Impersonate-User"));
    let imp_g = trim(kboot_http::req_header(req, "Impersonate-Group"));
    var bearer: u8[>..] = [];
    var xhdrs: u8[>..] = [];
    xhdrs.append("X-Raft-Forwarded: 1\r\n");
    var fwd_cn: u8[>..] = [];
    var fwd_org: u8[>..] = [];
    if starts_with(ah, "Bearer ") {
        bearer.append(ah[7..]);
    } else {
        // Never escalate an arbitrary mTLS client to m.cluster_secret (system:masters).
        // Forward verified CN/Org authenticated by a v2 HMAC over ts+method+path+body_sha256+identity+impersonation.
        let cn = trim(kboot_http::req_header(req, "X-K3s-Client-CN"));
        let org = trim(kboot_http::req_header(req, "X-K3s-Client-Org"));
        if cn.len == 0 || m.cluster_secret.len == 0 { return 0; }
        fwd_cn.append(cn);
        fwd_org.append(org);
        format(xhdrs, "X-Raft-Client-CN: ", cn, "\r\nX-Raft-Client-Org: ", org, "\r\n");
    }
    if m.cluster_secret.len > 0 {
        let now_s = kboot_ddd::now_ms() / 1000;
        var bhash2: u8[>..] = [];
        kboot_auth::sha256_hex(req.body[..], bhash2);
        var mac_in: u8[>..] = [];
        format(mac_in, "k3s-raft-fwd-v2\n", now_s, "\n", req.method[..], "\n", full_path[..], "\n", bhash2[..], "\n", fwd_cn[..], "\n", fwd_org[..], "\n", imp_u, "\n", imp_g);
        var mac_hex: u8[>..] = [];
        kboot_auth::hmac_sha256_hex(m.cluster_secret[..], mac_in[..], mac_hex);
        format(xhdrs, "X-Raft-Fwd-Ts: ", now_s, "\r\nX-Raft-Fwd-Mac: ", mac_hex[..], "\r\n");
    }
    if imp_u.len > 0 { format(xhdrs, "Impersonate-User: ", imp_u, "\r\n"); }
    if imp_g.len > 0 { format(xhdrs, "Impersonate-Group: ", imp_g, "\r\n"); }
    if kboot_http::req_header(req, "X-Agent-Relay") == "1" { xhdrs.append("X-Agent-Relay: 1\r\n"); }
    let ct = kboot_http::req_header(req, "Content-Type");
    if ct.len > 0 { format(xhdrs, "Content-Type: ", ct, "\r\n"); }
    var p_ca: u8[>..] = []; p_ca.append(ca_cert_path);
    var p_dd: u8[>..] = []; p_dd.append(data_dir);
    var p_meth: u8[>..] = []; p_meth.append(req.method[..]);
    var p_body: u8[>..] = []; p_body.append(req.body[..]);
    if g_fwd_req_ch.id != 0 {
        var job: u8[>..] = [];
        write_u64_le(job, ch.id as u64);
        write_u32_le(job, lport as! u32);
        append_lp_bytes(job, lhost[..]);
        append_lp_bytes(job, p_ca[..]);
        append_lp_bytes(job, p_dd[..]);
        append_lp_bytes(job, p_meth[..]);
        append_lp_bytes(job, full_path[..]);
        append_lp_bytes(job, bearer[..]);
        append_lp_bytes(job, xhdrs[..]);
        append_lp_bytes(job, p_body[..]);
        if job.len <= 4194304 && channel::try_send(g_fwd_req_ch, job[..]) == 1 {
            tid_out = -1;
            return 2;
        }
    }
    tid_out = thread_spawn(raft_forward_thread, ch, lhost[..], lport, p_ca[..], p_dd[..], p_meth[..], full_path[..], bearer[..], xhdrs[..], p_body[..]);
    if !cluster_ctx::proxy_thread_started(tid_out) {
        kboot_http::resp_json(resp, 503, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"message\":\"raft forwarder unavailable\",\"code\":503}");
        return 1;
    }
    return 2;
}

fn finish_forward_mutation(got: bool, packed: const u8[:], resp: kboot_http::ResponseSync&) {
    let nl1 = if got { find(packed, "\n") } else { -1 };
    let code, ok = parse_int(if nl1 > 0 { packed[..nl1] } else { "" });
    if nl1 <= 0 || !ok {
        kboot_http::resp_json(resp, 503, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"message\":\"raft forward failed\",\"code\":503}");
        return;
    }
    let rest = packed[nl1 + 1..];
    let nl2 = find(rest, "\n");
    if nl2 > 0 {
        let ct = rest[..nl2];
        let body = rest[nl2 + 1..];
        if ct != "application/json" {
            kboot_http::resp_bytes(resp, code as! i32, ct, body);
            return;
        }
        kboot_http::resp_json(resp, code as! i32, body);
        return;
    }
    kboot_http::resp_json(resp, code as! i32, rest);
}
