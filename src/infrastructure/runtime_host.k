namespace runtime_host;

import std;
import os;
import kboot_ddd;
import krun_client.wire;
import src.infrastructure.cri_runtime;
import build.runtime.memory_abi;

// Set the server's policy after spawning the gateway, before worker heaps
// are touched. Never change the host or re-enable THP disabled by a parent.
fn configure_worker_memory() {
    // Bound glibc per-thread arena multiplication and enable aggressive heap trimming on Linux.
    let M_TRIM_THRESHOLD: i32 = -1;
    let M_ARENA_MAX: i32 = -8;
    let _ = memory_abi::set_malloc_option(M_ARENA_MAX, 4);
    let _ = memory_abi::set_malloc_option(M_TRIM_THRESHOLD, 131072);
    let PR_SET_THP_DISABLE: i32 = 41;
    var policy: u8[>..] = [];
    if env("K3S_THP_POLICY",policy) && policy[..] == "inherit" { return; }
    if memory_abi::set_process_option(PR_SET_THP_DISABLE,1,0,0,0) != 0 {
        write_stderr("warn: unable to disable transparent huge pages for server workers\n");
    }
}

fn trim_heap_memory() {
    let _ = trim_memory();
    let _ = memory_abi::release_heap_pages(0);
}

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

fn launch(runtime: const u8[:][:], data_dir: const u8[:], socket: const u8[:], dns_port: i64, api_port: i64 = 0, reg_cfg: const u8[:] = "", pod_cidr: const u8[:] = "") -> i64 {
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
    if pod_cidr.len > 0 {
        argv.append("--cidr\0"); argv.append(pod_cidr); argv.push(0);
    }
    var settings: u8[>..] = [];
    format(settings,"KRUN_CRI_PARENT=",getpid());
    settings.push(0);
    format(settings,"KRUN_KNIX_BIN=",knix[..]);
    settings.push(0);
    if dns_port > 0 {
        format(settings,"KRUN_DNS_PROXY=10.43.0.10:",dns_port);
        settings.push(0);
    }
    if api_port > 0 {
        format(settings,"KRUN_API_PROXY=10.43.0.1:",api_port);
        settings.push(0);
    }
    var eff_reg: u8[>..] = [];
    if reg_cfg.len > 0 {
        eff_reg.append(reg_cfg);
    } else if data_dir.len > 0 {
        let local_reg = str(data_dir, "/registries.yaml");
        if stat_kind(local_reg[..], false) == 1 { eff_reg.append(local_reg[..]); }
    }
    if eff_reg.len > 0 {
        format(settings,"KRUN_REGISTRIES_CONFIG=",eff_reg[..]);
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
           client: cri_runtime::RuntimeClient&, allow_offline: bool = true, api_port: i64 = 0,
           reg_cfg: const u8[:] = "", pod_cidr: const u8[:] = "", standard_cri: bool = false) -> i64 {
    var socket: u8[>..] = [];
    // External CRI still needs local receipts and projected volumes before the first Pod.
    // A newly joined agent with an explicit CA has no local tree yet.
    // Resolve the managed socket only after its parent exists.
    if data_dir.len == 0 || data_dir.len > 1023 || !make_dir_all(data_dir) || !endpoint(data_dir,configured,socket) {
        write_stderr("k3s: cannot resolve runtime directory or socket path too long\n");
        return -1;
    }
    var child: i64 = 0;
    if configured.len == 0 {
        child = launch(runtime,data_dir,socket[..],dns_port,api_port,reg_cfg,pod_cidr);
        if child <= 0 {
            write_stderr("k3s: managed krun failed to start\n");
            return -1;
        }
    }
    var std_cri = standard_cri;
    if !std_cri && configured.len > 0 {
        var mode_env: u8[>..] = [];
        if env("K3S_CRI_MODE", mode_env) && (mode_env[..] == "cri" || mode_env[..] == "standard") {
            std_cri = true;
        }
    }
    let rt, err = cri_runtime::connect(socket[..],10000,std_cri);
    client = rt;
    client.receipt_dir = data_dir;
    if configured.len > 0 {
        var proxy: u8[>..] = [];
        if env("KRUN_DNS_PROXY",proxy) && starts_with(proxy[..],"10.43.0.2:") {
            client.cluster_dns = "10.43.0.2";
        }
    }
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

fn reset_pinned_images(data_dir: const u8[:]) {
    if data_dir.len == 0 { return; }
    let pfile = str(data_dir, "/krun/images/pinned.txt");
    if file_exists(pfile[..]) { let _ = delete_file(pfile[..]); }
}

fn record_pinned_image(data_dir: const u8[:], ref: const u8[:]) {
    if data_dir.len == 0 || ref.len == 0 { return; }
    let img_dir = str(data_dir, "/krun/images");
    if stat_kind(img_dir[..], false) != 2 { let _ = make_dir(img_dir[..]); }
    let pfile = str(img_dir[..], "/pinned.txt");
    var cur: u8[>..] = [];
    if file_exists(pfile[..]) { let _ = read_file(pfile[..], cur); }
    var pos: i64 = 0;
    while pos < cur.len {
        var end = pos;
        while end < cur.len && cur[end] != '\n' { end += 1; }
        if trim(cur[pos..end]) == ref { return; }
        pos = end + 1;
    }
    cur.append(ref);
    cur.push('\n');
    let _ = write_file_atomic(pfile[..], cur[..]);
}

// Auto-import OCI `.tar`/`.tar.gz` archives and `.txt` image reference lists placed in
// `<data_dir>/agent/images/` (equivalent to Go K3s `docker/autoimport`), using pure-K krun.
fn sync_autoimport(data_dir: const u8[:], runtime_id: const u8[:], rt: const cri_runtime::RuntimeClient&,
                   seen: u8[..255][>..]&) {
    if data_dir.len == 0 { return; }
    let img_dir = str(data_dir, "/agent/images");
    if stat_kind(img_dir[..], false) != 2 { return; }
    var raw: u8[>..] = [];
    if !list_dir(img_dir[..], raw) { return; }
    let state = str(data_dir, "/krun");
    let krun_bin = str(state[..], "/bin-", runtime_id, "/krun");
    var pos: i64 = 0;
    while pos < raw.len {
        var end = pos;
        while end < raw.len && raw[end] != '\n' { end += 1; }
        let nm = raw[pos..end];
        pos = end + 1;
        if nm.len == 0 || nm[0] == '.' || ends_with(nm, ".tmp") || contains(nm, '/') { continue; }
        let full = str(img_dir[..], "/", nm);
        if stat_kind(full[..], false) != 1 { continue; }
        let sz = stat_size(full[..], false);
        let stamp = str(nm, ":", sz);
        var already = false;
        for i in seen.len {
            if seen[i][..] == stamp[..] { already = true; break; }
        }
        if already { continue; }
        if ends_with(nm, ".tar") || ends_with(nm, ".tar.gz") {
            if stat_kind(krun_bin[..], false) != 1 { continue; }
            var argv: u8[>..] = [];
            argv.append(krun_bin[..]); argv.push(0);
            argv.append("cri\0load\0");
            argv.append(full[..]); argv.push(0);
            argv.append("--state-dir\0");
            argv.append(state[..]); argv.push(0);
            let p = proc_spawn_ex(argv[..], "", "", false, "", false, false);
            if p > 0 {
                let deadline = clock_ns() + 30000000000;
                while !is_cancelled() && clock_ns() < deadline {
                    let st = proc_poll(p, 50);
                    if st < 0 || (st & 4) != 0 { break; }
                }
                let code = proc_wait(p);
                proc_close(p);
                if code == 0 { seen.push(kboot_ddd::clip(stamp[..], 255)); }
            }
        } else if ends_with(nm, ".txt") {
            var content: u8[>..] = [];
            if !read_file(full[..], content) { continue; }
            var all_ready = true;
            var lp: i64 = 0;
            while lp < content.len {
                var le = lp;
                while le < content.len && content[le] != '\n' { le += 1; }
                let ref = trim(content[lp..le]);
                lp = le + 1;
                if ref.len == 0 || ref[0] == '#' || ref.len > 255 { continue; }
                var image: u8[>..] = []; var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
                krun_cri::pb_write_string_field(image, 1, ref);
                krun_cri::pb_write_submsg_always(req, 1, image[..]);
                if cri_runtime::rpc(rt, "ImageStatus", req[..], resp, err) == 0 && cri_runtime::value(resp[..], 1, image) {
                    record_pinned_image(data_dir, ref);
                    continue;
                }
                all_ready = false;
                let pull_tag = str("pulling:", ref);
                var queued = false;
                for i in seen.len {
                    if seen[i][..] == pull_tag[..] { queued = true; break; }
                }
                if !queued && rt.background_pull {
                    let _, available = qpoll<cri_runtime::PullSlot>();
                    if available {
                        seen.push(kboot_ddd::clip(pull_tag[..], 255));
                        qput(cri_runtime::PullRequest { image: kboot_ddd::clip(ref, 255) });
                    }
                }
            }
            if all_ready { seen.push(kboot_ddd::clip(stamp[..], 255)); }
        }
    }
}
