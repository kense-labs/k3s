"""Profile the same managed server across two unmodified 100-Pod exercises."""
import json
import os
from pathlib import Path
import sys

from bench_managed_maps import summarize
from bench_pod_burst import group_path, main, members


def observe(pid, stage):
    gateway, = members(group_path()) - {pid, os.getpid()}
    row = {"stage": stage}
    for name, process in (("server", pid), ("gateway", gateway)):
        proc = Path("/proc")/str(process)
        row[name] = summarize((proc/"smaps").read_text().splitlines())
        row[name]["fds"] = len(list((proc/"fd").iterdir()))
    print(json.dumps(row), file=sys.stderr, flush=True)


if __name__ == "__main__":
    main(100, 2, observer=observe)
