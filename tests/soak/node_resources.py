"""Read-only Linux node observer for a fixed-duration soak. Emit one JSON row per minute."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time


def inventory(root):
    pods = {}
    for path in sorted((root / "krun/sandboxes").glob("*.json")):
        try:
            item = json.loads(path.read_bytes())
        except FileNotFoundError:
            continue  # Removed between directory enumeration and open.
        if item["ns"] == "default" and item["name"].startswith("mn-"):
            pods[item["id"]] = {k: item[k] for k in ("name", "uid", "pod_ip", "state")}
    return pods


def observe(root, pid, control):
    proc = Path("/proc") / str(pid)
    stat = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    io = dict(line.split(":", 1) for line in (proc / "io").read_text().splitlines())
    row = dict(pid=pid, server_rss_kib=int(stat["VmRSS"].split()[0]),
               server_threads=int(stat["Threads"]), server_fds=len(os.listdir(proc / "fd")),
               write_bytes=int(io["write_bytes"]), sandboxes=inventory(root))
    if control:
        meta = json.loads((root / "raft-meta.json").read_bytes())
        row.update(term=meta["term"], commit_index=meta["commitIndex"],
                   applied=meta["lastApplied"], commit_hash=meta["commitHash"],
                   db_bytes=(root / "state.db").stat().st_size)
        try:
            row["wal_bytes"] = (root / "state.db-wal").stat().st_size
        except FileNotFoundError:
            row["wal_bytes"] = 0
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unit")
    parser.add_argument("root", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("until", type=int, help="stop at this UTC Unix timestamp")
    args = parser.parse_args()
    if not (args.root / "krun/sandboxes").is_dir():
        raise SystemExit("missing sandbox directory")
    control = (args.root / "raft-meta.json").is_file()
    identity = None
    while time.time() < args.until:
        start = time.monotonic()
        row = dict(time=int(time.time()), unit=args.unit)
        try:
            pid = int(subprocess.check_output(
                ["systemctl", "show", args.unit, "-p", "MainPID", "--value"], timeout=5))
            exe = Path("/proc") / str(pid) / "exe"
            stat = exe.stat()
            key = (pid, stat.st_ino, stat.st_mtime_ns)
            if key != identity:
                if hashlib.sha256(exe.read_bytes()).hexdigest() != args.sha256:
                    raise ValueError("candidate mismatch")
                identity = key
            row.update(observe(args.root, pid, control))
            row["sha256"] = args.sha256
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            row["error"] = str(error)
        print(json.dumps(row, sort_keys=True), flush=True)
        time.sleep(max(0, 60 - (time.monotonic() - start)))


if __name__ == "__main__":
    main()
