"""Time each phase of the deployed multinode_soak_rolefix driver without changing its workload."""
import argparse
from collections import Counter
from functools import wraps
import json
from pathlib import Path
import sys
import time


def prefer_last_leader(driver):
    """Reorder discovery only. Every call still needs a fresh leader response."""
    order = driver.SERVERS

    def discover():
        nonlocal order
        for server in order:
            try:
                status = driver.request(server, '/_k3s/raft/status')
            except Exception:
                continue
            if status.get('role') == 'leader':
                order = (server,) + tuple(other for other in order if other != server)
                return server
        raise RuntimeError('no Raft leader endpoint available')

    driver.leader_server = discover


def instrument(driver, trace):
    row = {}
    cycle_start = 0.0

    def wrap(name):
        original = getattr(driver, name)

        @wraps(original)
        def timed(*args, **kwargs):
            nonlocal cycle_start
            start = time.monotonic()
            if name == 'delete':
                cycle_start = start
                row.clear()
                row.update(victim=args[1], start=time.time(), requests=Counter(), errors=Counter(), slow_calls=[])
            if name == 'launch' and row:
                row.update(pod=args[1], node=args[2])
            result = None
            try:
                result = original(*args, **kwargs)
            except Exception as exc:
                if row:
                    row['errors'][name + ':' + type(exc).__name__] += 1
                raise
            finally:
                elapsed = round(time.monotonic() - start, 4)
                if row:
                    if name == 'request':
                        key = args[1]
                        row['requests'][key] += 1
                        if elapsed >= 0.5:
                            method = args[2] if len(args) > 2 else kwargs.get('method', 'GET')
                            row['slow_calls'].append([round(start-cycle_start, 4), method, key, elapsed])
                            if method == 'POST' and key == '/k3s/reconcile':
                                timing = result.get('raft_timing_ns') if isinstance(result, dict) else None
                                row.setdefault('slow_reconcile_ns', []).append(timing)
                        if elapsed > row.get('max_http_s', -1):
                            row.update(max_http_s=elapsed, slow_path=key)
                    else:
                        row[name + '_s'] = elapsed
            if name == 'verify' and row and 'pod' in row:
                row.update(end=time.time(), through_verify_s=round(time.monotonic()-cycle_start, 4))
                print(json.dumps(row), file=trace, flush=True)
                row.clear()
            return result

        setattr(driver, name, timed)

    for name in ('request', 'delete', 'wait_pod_absent', 'launch', 'verify'):
        wrap(name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('trace', type=Path)
    parser.add_argument('--seconds', type=int, default=259200)
    args = parser.parse_args()
    if args.seconds <= 0:
        parser.error('--seconds must be positive')
    sys.path.insert(0, str(Path.cwd()))
    import multinode_soak_rolefix as driver
    prefer_last_leader(driver)
    if driver.pod_state(driver.leader_server()) or any(
            s['metadata']['name'] == 'soak-multinode'
            for s in driver.leader_request(driver.SERVICE_COLLECTION)['items']):
        raise SystemExit('Expected an empty dedicated test namespace')
    with args.trace.open('x') as trace:
        instrument(driver, trace)
        driver.run(duration=args.seconds)


if __name__ == '__main__':
    main()
