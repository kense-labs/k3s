"""A rejected full-image retry must preserve the accepted phase-one image."""
import base64
import gzip
import hashlib
import json
import os
import sys
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
from contextlib import closing, ExitStack

from enterprise_multinode_contracts import api_json, wait_ready
from managed_runtime import command, process


def write_bytes(pid):
    if sys.platform == "linux":
        fields = dict(line.split(": ") for line in Path(f"/proc/{pid}/io").read_text().splitlines())
        return int(fields["write_bytes"])
    if sys.platform == "darwin":
        import ctypes
        # Darwin rusage_info_v2 ends in ri_diskio_byteswritten.
        info = (ctypes.c_uint64 * 20)()
        lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        if lib.proc_pid_rusage(pid, 2, ctypes.byref(info)) != 0:
            raise OSError(ctypes.get_errno(), "proc_pid_rusage")
        return info[-1]
    raise RuntimeError("write accounting requires Linux or Darwin")


def exercise(root, blocked=None, full=False, restart=False):
    token = secrets.token_hex(24)
    args = command(root, "--disable-agent", "--node-ip", "127.0.0.1", "--bind-address", "127.0.0.1",
                   "--node", "local", "--token", token, "--dns-port", "0", "--ingress-port", "0")
    port = int(args[args.index("--https-listen-port")+1])
    ca = root / "tls/server-ca.crt"
    with process(args + ["--cluster-init"]):
        wait_ready(port, token, ca)
    candidate = root / "candidate.db"
    with closing(sqlite3.connect(root / "state.db")) as source, closing(sqlite3.connect(candidate)) as dest:
        source.backup(dest)
        dest.execute("PRAGMA journal_mode=DELETE")
        dest.execute("CREATE TABLE stage_marker(value INTEGER)")
        dest.execute("INSERT INTO stage_marker VALUES(1)")
        dest.commit()
        accepted = candidate.read_bytes()
        dest.execute("UPDATE stage_marker SET value=2")
        dest.commit()
        other = candidate.read_bytes()
    assert accepted != other
    meta_file = root / "raft-meta.json"
    stage = root / ".raft-staged.db"
    # Start a follower so a local leader tick cannot advance the proposed index.
    bootstrap = json.loads(meta_file.read_text())
    bootstrap.update(role="follower", leaderName="peer", leaderUrl="https://127.0.0.1:1",
                     peersCsv=f"local=https://127.0.0.1:{port},peer=https://127.0.0.1:1",
                     lastHbMs=int(time.time()*1000))
    meta_file.write_text(json.dumps(bootstrap))
    with ExitStack() as stack:
        follower = stack.enter_context(process(args))
        wait_ready(port, token, ca)
        meta = json.loads(meta_file.read_text())
        term = meta["term"] + 1
        index = meta["commitIndex"] + 1
        message = dict(term=term, leaderName="peer", leaderUrl="https://127.0.0.1:1",
                       stagedIndex=index, stagedTerm=term, stagedHash=hashlib.sha256(accepted).hexdigest())

        def append(image=None):
            body = dict(message)
            if image is None and full:
                body.update(commitIndex=index, commitTerm=term,
                            snapGzB64=base64.b64encode(gzip.compress(accepted)).decode())
            elif image is None:
                body.update(commitIndex=index, commitTerm=term)
            else:
                body.update(commitIndex=index-1, snapGzB64=base64.b64encode(gzip.compress(image)).decode())
            return api_json(port, "POST", "/_k3s/raft/append", token, body, ca_path=ca)[1]

        initial = append(accepted)
        assert initial["ok"] and initial["staged"] == index, initial
        assert stage.read_bytes() == accepted, "accepted stage not persisted"
        rejected = append(other)
        assert not rejected["ok"] and rejected["applied"] == index-1
        assert stage.read_bytes() == accepted, "rejected retry replaced the accepted image"
        if blocked:
            # A directory cannot be replaced by the atomic file publisher.
            path = root / blocked
            path.unlink(missing_ok=True)
            path.mkdir()
            failed = append()
            assert not failed["ok"] and failed["applied"] == index-1, (blocked, full, failed)
            persisted = json.loads(meta_file.read_text())
            assert persisted["commitIndex"] == index-1 and persisted["lastApplied"] == index-1
            assert stage.read_bytes() == accepted and not list(root.glob(".raft-apply-*"))
            if restart:
                # Kill only our temporary follower, after the negative reply,
                # before repairing the publication path or retrying the RPC.
                follower.kill()
                follower.wait(timeout=10)
            path.rmdir()
            if restart:
                follower = stack.enter_context(process(args))
                wait_ready(port, token, ca)
                recovered = json.loads(meta_file.read_text())
                for field in ("commitIndex", "lastApplied", "stagedIndex", "stagedHash"):
                    assert recovered[field] == persisted[field], (field, recovered, persisted)
                assert stage.read_bytes() == accepted
                with closing(sqlite3.connect(root / "state.db")) as db:
                    assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        measure = os.environ.get("RAFT_STAGE_METRICS") == "1"
        if measure:
            before = write_bytes(follower.pid)
            start = time.monotonic_ns()
        result = append()
        if measure:
            elapsed = time.monotonic_ns() - start
            written = write_bytes(follower.pid) - before
        assert result["ok"] and result["applied"] == index
        copies = [stage, root / ".raft-base.db", root / ".raft-committed.db"]
        assert len({p.stat().st_ino for p in copies}) == len(copies)
        for path in copies:
            assert path.read_bytes() == accepted, path
            assert path.stat().st_mode & 0o777 == 0o600, path
        assert not list(root.glob(".raft-apply-*"))
        with closing(sqlite3.connect(root / "state.db")) as db:
            assert db.execute("SELECT value FROM stage_marker").fetchall() == [(1,)]
        if measure and not blocked:
            print(json.dumps(dict(binary=args[0], image_bytes=len(accepted),
                                  write_bytes=written, apply_ms=elapsed / 1e6), default=str))


if __name__ == "__main__":
    parent = os.environ.get("RAFT_STAGE_DIR", "/tmp")
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        exercise(Path(tmp))
    print("PASS rejected retry preserves the accepted image through commit")
    for full in (False, True):
        for blocked in (".raft-base.db", ".raft-committed.db"):
            with tempfile.TemporaryDirectory(dir=parent) as tmp:
                exercise(Path(tmp), blocked, full)
            print("PASS publication failure and retry", blocked, "full", full)
            with tempfile.TemporaryDirectory(dir=parent) as tmp:
                exercise(Path(tmp), blocked, full, restart=True)
            print("PASS publication failure, forced restart and retry", blocked, "full", full)
