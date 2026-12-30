"""Count Created recovery attempts vs execution. Run after make build:
K=../kcl/build-fix/k python3 -Bu tests/start_counts.py
All probes are compiled in disposable source copies, outside the K project.
"""
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

from local_start_recovery import ROOT, crash_binary, run
from managed_runtime import ENV


def inject(path, anchor, replacement):
    src = path.read_text()
    if src.count(anchor) != 1:
        raise RuntimeError(f'Expected one probe site in {path}: {anchor}')
    path.write_text(src.replace(anchor, replacement))


def instrument_rpc(path):
    # Each worker executes one sync pass. Append so extra attempts fail validation.
    inject(path, '        if rpc(rt,"StartContainer",req[..],resp,fault) != 0 { return false; }', r'''        var who: u8[>..] = [];
        if !env("TEST_WORKER",who) { exit(89); }
        let trace = str(who[..],".rpc");
        if !append_file(trace[..],str(record.cid[..]," ",getpid()," ",clock_ns()," send\n")) { exit(90); }
        let rc = rpc(rt,"StartContainer",req[..],resp,fault);
        if !append_file(trace[..],str(record.cid[..]," ",getpid()," ",clock_ns()," ",rc,"\n")) { exit(91); }
        if rc != 0 { return false; }''')


def build_gateway(work, instrument_gateway=None):
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from runtime import stage_sources
    finally:
        sys.path.pop(0)
    stage_sources(work, ("krun",))
    project = work/'krun'
    gateway = project/'src/application/cri_gateway.k'
    call = '        if !gw_start_container(gw, cid[..], err_msg_out) {'
    inject(gateway, call, '''        krun_cri_store::append_audit_event(gw.state_dir[..], "received", cid[..], "rpc");
'''+call+'''
            krun_cri_store::append_audit_event(gw.state_dir[..], "rejected", cid[..], err_msg_out[..]);''')
    intent = '    // Persist intent before launch. Unknown prevents replay after an interrupted start.'
    inject(gateway, intent, '    krun_cri_store::append_audit_event(gw.state_dir[..], "accepted", c.id[..], "eligible");\n'+intent)

    if instrument_gateway:
        instrument_gateway(gateway)
    infra = project/'src/infrastructure'
    session = infra/'knix_session.k'
    spawn = '    let jid = krun_posix::job_spawn(flat, "", "", "", 0, 0, 0, -1, false);'
    inject(session, spawn, '''    var probe: u8[>..] = [];
    if !env("START_TRACE",probe) { exit(90); }
    let trace = str(probe[..],"/",getpid());
    if !os::append_file(str(trace[..],".cid"),dir) { exit(91); }
'''+spawn)
    log = '        let logged = log_chunk(log, "stdout", data[..], max_bytes, files);'
    inject(session, log, '''        if data.len > 0 && !os::append_file(str(trace[..],".main"),data[..]) { exit(92); }
'''+log)
    # Linux normally uses one shared supervisor. Its launch and output
    # paths are distinct from the per-container fallback above.
    mux_spawn = '    let jid = krun_posix::job_spawn(flat[..], "", "", "", 0, 0, 0, -1, false);'
    inject(session, mux_spawn, '''    var probe: u8[>..] = [];
    if !env("START_TRACE",probe) { exit(90); }
    let trace = str(probe[..],"/",getpid());
    if !os::append_file(str(trace[..],".cid"),dir[..]) { exit(91); }
'''+mux_spawn)
    mux_log = '    let logged = log_chunk(log, "stdout", data[..], s.max_bytes, s.files);'
    inject(session, mux_log, '''    var probe: u8[>..] = [];
    if !env("START_TRACE",probe) { exit(90); }
    if data.len > 0 && !os::append_file(str(probe[..],"/",getpid(),".main"),data[..]) { exit(92); }
'''+mux_log)
    # Patch the generator, not the generated C file that make can overwrite.
    parent = '    int isolated = setpgid(pid, pid) == 0 || getpgid(pid) == pid;'
    inject(infra/'abi_unix.k', parent, '''    if (g_supervisor) {
        char path[1024];
        int n = snprintf(path, sizeof(path), "%s/%d.fork", getenv("START_TRACE"), getpid());
        if (n < 0 || n >= sizeof(path)) abort();
        int fd = open(path, O_WRONLY|O_APPEND|O_CREAT, 0600);
        if (fd < 0 || write(fd, &pid, sizeof(pid)) != sizeof(pid)) abort();
        close(fd);
    }
'''+parent)
    compiler = Path(shutil.which(os.getenv('K','k'))).resolve()
    subprocess.run(['make','build/krun',f'K={compiler}'], cwd=project, check=True)
    binary = project/'build/krun'
    assert b'%d.fork' in binary.read_bytes(), 'missing fork probe'
    return binary


def build_guest(work):
    src = work/'guest.c'
    shutil.copyfile(ROOT/'tests/guest.c',src)
    main = 'int main(int argc, char **argv) {'
    inject(src, main, main+r'''
    if (write(1,"MAIN_MARK\n",10) != 10) return 99;''')
    arch = {'arm64':'aarch64','aarch64':'aarch64','x86_64':'x86_64'}[platform.machine().lower()]
    elf = work/'guest'
    subprocess.run(['zig','cc','-target',arch+'-linux-musl','-static','-fPIE','-pie','-O2',src,'-o',elf],check=True)
    return elf


def check(root, workers):
    records = [json.loads(line) for line in (root/'cri/audit.jsonl').read_text().splitlines()]
    def ids(event):
        return [r['resource_id'] for r in records if r['event']==event]
    cid, = ids('CreateContainer')
    statuses = []
    pids = set()
    for index in range(workers):
        sent, returned = (root/f'worker-{index}.rpc').read_text().splitlines()
        a,b = sent.split(),returned.split()
        assert a[:2]==b[:2] and a[0]==cid and a[3]=='send' and int(a[2])<=int(b[2])
        pids.add(a[1])
        statuses.append(int(b[3]))
        print(f'worker={index} pid={a[1]} seq=1 sent_ns={a[2]} returned_ns={b[2]} rc={b[3]}')
    assert len(pids)==workers and sorted(statuses)==[0]+[13]*(workers-1),statuses
    assert ids('received')==[cid]*workers and ids('rejected')==[cid]*(workers-1)
    assert all(r['detail']=='container is not in CREATED state' for r in records if r['event']=='rejected')
    assert ids('accepted')==ids('StartContainer')==[cid]
    child = check_execution(root,cid)
    print(f'PASS {root.name} cid={cid} rpc={len(statuses)} accepted=1 fork=1 child={child} main=1')


def check_execution(root, cid):
    traces = {ext: sorted(p.stem for p in root.glob('*.'+ext)) for ext in ('fork','cid','main')}
    assert len(traces['fork']) == 1 and traces['fork'] == traces['cid'] == traces['main'], traces
    fork, = root.glob('*.fork')
    child, = struct.unpack('i',fork.read_bytes())
    assert child>0 and list(root.glob('*.cid'))==[fork.with_suffix('.cid')]
    assert Path(fork.with_suffix('.cid').read_text())==root/'cri/containers'/cid
    stdout, = root.glob('*.main')
    assert stdout.stem==fork.stem and stdout.read_bytes().count(b'MAIN_MARK\n')==1
    return child


def main():
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='counts-') as tmp:
        work = Path(tmp)
        runtime = build_gateway(work)
        guest = build_guest(work)
        # crash_binary stages its own krun SDK beside the K3s copy.
        project = work/'server'
        project.mkdir()
        crash = crash_binary(project,instrument_rpc)
        for case,n in [('dualstart',2),('dualburst',2),('dualburst',4),('dualburst',8)]:
            root = work/f'{case}-{n}'
            env = dict(START_TRACE=str(root), KRUN_KNIX_BIN=str(ROOT/'build/runtime/knix'),
                       K3S_GUEST_ELF=str(guest), KRUN_BIN=str(runtime))
            with patch.dict(ENV,env), patch.dict(os.environ,env):
                run(root,crash,case,worker_count=n,runtime=runtime,log_prefix='MAIN_MARK\n')
            check(root,n)


if __name__=='__main__':
    main()
