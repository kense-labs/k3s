namespace runtime_host;

import std;
import os;
import kboot_ddd;
import src.infrastructure.cri_runtime;

// The K runtime already reports canonical architecture names (arm64, amd64).
fn architecture() -> u8[>..] {
    var arch: u8[>..] = [];
    if !host_arch(arch) { arch.clear(); arch.append("unknown"); }
    return arch;
}

// A zero handle borrows a separately managed krun socket. Only a handle returned by
// proc_spawn_ex grants the right to signal or reap a gateway.
fn stopped(child: i64) -> bool {
    if child <= 0 { return false; }
    let state = proc_poll(child,0);
    return state < 0 || (state & 4) != 0;
}

fn release(child: i64) {
    if child <= 0 { return; }
    if !stopped(child) {
        let _ = proc_kill(child,15);
        let deadline = clock_ns() + 3000000000;
        while !stopped(child) && clock_ns() < deadline { sleep_ms(10); }
        if !stopped(child) { let _ = proc_kill(child,9); }
    }
    proc_close(child);
}

fn endpoint(data_dir: const u8[:], configured: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if configured.len > 0 {
        out.append(configured);
        return true;
    }
    var root: u8[>..] = [];
    if !realpath(data_dir,root) { return false; }
    format(out,root[..],"/krun/cri.sock");
    return out.len <= 103;
}

fn install(path: const u8[:], image: const u8[:]) -> bool {
    let kind = stat_kind(path,false);
    if kind != 0 && kind != 1 { return false; }
    var current: u8[>..] = [];
    if kind == 1 && stat_size(path,false) == image.len && read_file(path,current) && current[..] == image {
        return chmod(path,448);
    }
    return write_file_atomic(path,image) && chmod(path,448);
}

fn launch(runtime: const u8[:][:], data_dir: const u8[:], socket: const u8[:], dns_port: i64) -> i64 {
    let state = socket[..socket.len-"/cri.sock".len];
    var canonical: u8[>..] = [];
    if !make_dir(state) || !realpath(state,canonical) || canonical[..] != state || !chmod(state,448) {
        write_stderr(str("k3s: cannot secure runtime directory under ",data_dir,"\n"));
        return -1;
    }
    // Different builds never replace the executables of a live gateway.
    let dir = str(state,"/bin-",runtime[0]);
    let bin = str(dir[..],"/krun");
    let knix = str(dir[..],"/knix");
    if !make_dir(dir[..]) || stat_kind(dir[..],false) != 2 || !chmod(dir[..],448) ||
       !install(bin[..],runtime[1]) || !install(knix[..],runtime[2]) ||
       (runtime[3].len > 0 && !install(str(dir[..],"/knix-bootstrap"),runtime[3])) {
        write_stderr("k3s: cannot install embedded runtime\n");
        return -1;
    }
    var argv: u8[>..] = [];
    argv.append(bin[..]); argv.push(0);
    argv.append("cri\0serve\0--socket\0"); argv.append(socket); argv.push(0);
    argv.append("--state-dir\0"); argv.append(state); argv.push(0);
    argv.append("--socket-mode\0"); argv.append("0600\0");
    var settings: u8[>..] = [];
    format(settings,"KRUN_CRI_PARENT=",getpid());
    settings.push(0);
    format(settings,"KRUN_KNIX_BIN=",knix[..]);
    settings.push(0);
    if dns_port > 0 {
        format(settings,"KRUN_DNS_PROXY=10.43.0.2:",dns_port);
        settings.push(0);
    }
    let child = proc_spawn_ex(argv[..],"",settings[..],true,"",true,false);
    if child <= 0 { return -1; }
    // The private stdout pipe establishes ownership before any socket lookup.
    // A competing server or an old socket cannot satisfy this handshake.
    let deadline = clock_ns() + 10000000000;
    var line: u8[>..] = [];
    while !is_cancelled() && clock_ns() < deadline {
        let flags = proc_poll(child,50);
        if flags < 0 || (flags & 4) != 0 { break; }
        if (flags & 1) != 0 {
            if proc_read_out(child,line,64) <= 0 { break; }
            if line[..] == "krun-cri-v1\n" { return child; }
            if !starts_with("krun-cri-v1\n",line[..]) { break; }
        }
    }
    release(child);
    return -1;
}

fn acquire(runtime: const u8[:][:], data_dir: const u8[:], configured: const u8[:], dns_port: i64,
           client: cri_runtime::RuntimeClient&, allow_offline: bool = true) -> i64 {
    var socket: u8[>..] = [];
    if data_dir.len > 1023 || (configured.len == 0 && !make_dir_all(data_dir)) || !endpoint(data_dir,configured,socket) {
        write_stderr("k3s: cannot resolve runtime directory or socket path too long\n");
        return -1;
    }
    var child: i64 = 0;
    if configured.len == 0 {
        child = launch(runtime,data_dir,socket[..],dns_port);
        if child <= 0 {
            write_stderr("k3s: managed krun failed to start\n");
            return -1;
        }
    }
    let rt, err = cri_runtime::connect(socket[..],10000);
    client = rt;
    client.receipt_dir = data_dir;
    if child > 0 && (kboot_ddd::is_err(err) || !cri_runtime::ready(rt) || stopped(child)) {
        write_stderr("k3s: managed krun failed CRI v1 readiness checks\n");
        release(child);
        return -1;
    }
    if kboot_ddd::is_err(err) {
        write_stderr(str("k3s: external krun unavailable: ",err.message[..],"\n"));
        if !allow_offline || rt.socket_path.len == 0 { return -1; }
    }
    return child;
}
