# Reproducible worker deployment

The checked-in `deploy/k3s-worker.service` unit runs an agent with a stable
kubelet relay port. `deploy/install-worker-service.sh` writes the node-specific
values to `/etc/default/k3s-worker`, installs the unit atomically, reloads
systemd, and enables the service.

```sh
sudo sh deploy/install-worker-service.sh \
  --binary /usr/local/src/k3s \
  --server https://cp-1.example:6443,https://cp-2.example:6443 \
  --ca-cert /etc/k3s/server-ca.crt \
  --token 'K10...::agent:worker-1' \
  --node worker-1 \
  --node-ip 10.0.0.21 \
  --kubelet-port 41939 \
  --data-dir /var/lib/k3s-worker
```

The installer rejects a missing or invalid port, unsafe values, relative paths,
and non-service unit names. Set `K3S_DEPLOY_ROOT` to render the same files into
a staging root for image builds and deployment tests without touching the host
systemd instance.

K builds load SQLite dynamically. The installer discovers the system
`libsqlite3` by default or accepts `--sqlite-lib PATH`, copies it to
`/usr/local/lib/k3s/libsqlite3.so`, and adds that directory to `LD_LIBRARY_PATH`.

## Linux x86-64 release checks

Use a clean checkout for cross-compilation. Stage all three Linux executables
from the same runtime release together. The staging tool reads
`knix-bootstrap` next to `knix`, checks the ELF architecture, computes the
runtime ID and selects the Linux memory bindings. Generate the standalone
translation unit only after staging.

```sh
mkdir -p build
python3 scripts/runtime.py --prebuilt "$RUNTIME/krun" "$RUNTIME/knix" --target linux-x64
k -o build/k3s.c --standalone -O2 main.k
# Run on Linux x86-64 with the generated translation unit
gcc -O2 -pthread build/k3s.c -lm -ldl -o build/k3s
sha256sum build/k3s
```

Check the running executable under `/proc/<MainPID>/exe` against this digest
on each node. Confirm a managed runtime starts on the worker before rolling
control planes one at a time. A successful `check-config` against an already
running socket alone cannot establish that the embedded runtime starts.

On the isolated four-node test cluster, set `K3S_API_HOST` to the leader,
`K3S_CA_CERT` to the cluster CA and `K3S_TOKEN` via the test environment.
Run both gates before starting the soak. The scale test expects the three
`k3s-cp-1` through `k3s-cp-3` nodes and `k3s-worker-1`, with
`krun-demo:test` on every node.

```sh
python3 tests/ga_multinode_dataplane.py
python3 tests/ga_multinode_scale.py
```

Record the byte length of the append-only soak log immediately before
starting a new run. On cp1, run the read-only sampler alongside the soak.

```sh
python3 tests/ga_soak_sample.py "$SOAK_LOG" "$DATA_DIR/state.db-wal" --offset "$START_BYTES"
```

The sampler emits JSON every minute. A live snapshot may catch a Pod being
replaced. Use the soak's converged reports for the 16-Pod distribution.
A negative WAL delta can reflect a checkpoint. Review sampler errors,
the service exit status and the final soak report independently.

For worker recovery testing, run `python3 tests/ga_worker_recovery.py prepare`
against the leader before restarting the worker unit. Confirm the worker PID
changed and the relay is listening. Run the same script with `verify` and
compare Pod UIDs and the response from the Service. Use `cleanup` to delete
the test Pod and Service. Pass `--port` if the configured relay differs from
41939. Reserve the name `ga-worker-recovery` for this test. Run fault
injection before the soak.

### Node resource sampling

Run the Linux observer on each node before the first soak cycle. Use a
dedicated unit, the absolute data directory, the verified executable SHA-256
and a UTC Unix deadline covering startup, the entire steady state and drain.
Keep the log outside the database and use a new output path per run.

```sh
python3 -u tests/soak/node_resources.py "$UNIT" "$DATA_DIR" "$SHA256" "$UNTIL" > "$NODE_LOG"
```

Compare timestamps with the driver log. A missing baseline, an error record,
a sampling gap over 120 seconds or a candidate mismatch requires review.
Never backfill a missing sample. The observer records the server or worker
process, sandbox ID, Pod name, UID and IP, and control-plane Raft and SQLite
counters. A restart changes the PID and resets process I/O counters. Compare
commit hashes only at matching indexes. File length alone cannot measure WAL
write traffic. Check write_bytes deltas, database size and churn throughput
together. A fall in WAL length can occur during a checkpoint.

Use the driver reports for converged placement, since a live sample can fall
between deletion and recreation. Compute seconds per completed cycle as the
difference in reported seconds divided by the difference in cycle counts.
This interval includes the inter-cycle pause. The reported worst_s is a
running maximum of individual cycle durations. Neither metric replaces the
other. Keep independent traffic probes and final runtime cleanup checks.

For lease investigations run the following on the leader with a separate log.

```sh
python3 -u tests/soak/lease_timing.py "$DATA_DIR" "$WORKER_NAME" "$UNTIL" > "$LEASE_LOG"
```

This samples the local SQLite row once a second with a read-only connection.
Compare expiry advances and remaining milliseconds with the worker journal.
Use only leader samples for leader timing. A changed term, role or commit
during the query is flagged. A persisted renewal cannot establish that its
acknowledgement reached the worker. Preserve error samples and note gaps.

### Worker continuity during scale and soak

On the worker, record the invocation after the planned worker restart and
before starting traffic. Keep the same value through cleanup and check again
at the end of the soak. Preserve both the journal and the exit status.

```sh
invocation=$(systemctl show "$UNIT" -p InvocationID --value)
# Run traffic, scale and cleanup from the test driver.
python3 tests/soak/check_worker_lease.py "$UNIT" "$WORKER_NAME" "$invocation"
```

Require a successful check in addition to placement and cleanup. A new
invocation, missing join, expired acknowledgement or self-fence blocks the
run. Review retry diagnostics alongside the independent lease and traffic
samples. Journal retention must cover the join and the entire test.

### External KRun gateway on a worker

For the KRun overlay, keep the CRI socket in the gateway state directory.
For example, pair `krun cri serve --state-dir /var/lib/krun --socket /var/lib/krun/cri.sock`
with `k3s agent --container-runtime-endpoint /var/lib/krun/cri.sock` and the
usual worker identity and server flags. Give the agent write access to this
private directory. Use one agent per gateway. Standard CRI mode skips the
KRun route manifest.

The agent publishes `overlay-routes.txt` beside the socket. When the agent
restarts and the gateway stays up, the agent replaces its previous loopback
targets. KRun reserves the virtual IP directories for its built-in DNS and
API proxies, including the legacy DNS alias. With a loopback control plane
the agent does not start a DNS forwarder.

Run `make -C kstack/platform external-overlay PYTHON=python3.12` from the
parent of the four sibling repositories to exercise the local sandbox and
API bridge before and after an agent restart. This test uses the guest-facing
Unix socket directly and does not exercise cross-host packet delivery.
