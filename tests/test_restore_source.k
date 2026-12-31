import std;
import os;
import k3s from "..";
import k3s.src.application.raft_cluster;

fn main() {
    var dir: u8[>..] = [];
    assert(create_temp_dir("raft-compare",dir));
    defer { let _ = delete_dir(dir[..]); }
    let path = str(dir[..],"/copy.db");
    defer { let _ = delete_file(path[..]); }
    var raw: u8[>..] = [];
    for i in 0..131073 { raw.append("x"); }
    assert(!raft_cluster::restore_source_matches(path[..],raw[..]));
    assert(write_file(path[..],raw[..]));
    assert(raft_cluster::restore_source_matches(path[..],raw[..]));
    assert(!raft_cluster::restore_source_matches(path[..],raw[..131072]));
    raw[65536] = 'y';
    assert(!raft_cluster::restore_source_matches(path[..],raw[..]));
    assert(write_file(path[..],raw[..131072]));
    assert(!raft_cluster::restore_source_matches(path[..],raw[..]));
    assert(raft_cluster::restore_source_matches(path[..],raw[..131072]));
    let stage = str(dir[..],"/stage.db");
    defer { let _ = delete_file(stage[..]); }
    // Truncated, unavailable and mismatched scratch files must never win.
    assert(raft_cluster::publish_leader_stage(dir[..],path[..],stage[..],raw[..]));
    assert(raft_cluster::restore_source_matches(stage[..],raw[..]));
    assert(file_exists(path[..]));
    assert(raft_cluster::publish_leader_stage(dir[..],"",stage[..],raw[..131072]));
    assert(raft_cluster::restore_source_matches(stage[..],raw[..131072]));
    assert(write_file(path[..],raw[..]));
    raw[65536] = 'z';
    assert(raft_cluster::publish_leader_stage(dir[..],path[..],stage[..],raw[..]));
    assert(file_exists(path[..]) && raft_cluster::restore_source_matches(stage[..],raw[..]));
    assert(write_file(path[..],raw[..]));
    assert(raft_cluster::publish_leader_stage(dir[..],path[..],stage[..],raw[..]));
    assert(!file_exists(path[..]) && raft_cluster::restore_source_matches(stage[..],raw[..]));
    assert(!raft_cluster::publish_leader_stage(dir[..],"",stage[..],raw[..99]));
    assert(raft_cluster::restore_source_matches(stage[..],raw[..]));
    assert(!raft_cluster::publish_leader_stage(dir[..],"",dir[..],raw[..]));
    print("PASS leader backup promotion, atomic fallback and publication refusal");
    print("PASS restore source equality, chunk boundaries, EOF, missing and modified data");
}
