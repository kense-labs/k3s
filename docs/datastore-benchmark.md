# Datastore benchmark and GA evidence

The local SQLite path has a repeatable benchmark in
`tests/sqlite_benchmark.py`. It keeps a WAL connection open while concurrent
writers run, records successful writes, lock errors, latency percentiles, WAL
bytes, integrity, and row recovery after reopening the database.

```sh
python3 -B tests/sqlite_benchmark.py \
  --workers 24 --writes 192 --min-ops 50 --max-p95-ms 1000
```

The default gate requires every write to succeed, zero lock errors, at least
50 writes per second, p95 latency no higher than 1000 ms, `integrity_check=ok`,
and all rows present after reopening. These are engineering smoke thresholds,
not a universal enterprise capacity SLO. Production sizing still requires the
same command with workload-specific limits and a longer soak duration.

SQLite correctness and recovery remain covered by the k3s Wave A, WAL recovery,
ConfigMap capacity, and Wave G suites. PostgreSQL compatibility is covered by
`tests/waveK_upstream_tls_pg.py`, including TLS fail-closed behavior, migration
DDL, worker connections, and the absence of SQLite-only SQL or a local
`state.db` in PostgreSQL mode. The Wave K mock server validates protocol and
SQL shape. It does not measure PostgreSQL throughput.

Before enterprise GA, run the benchmark on representative hardware with
`--writes` and `--workers` matching the target control-plane load, collect
multiple runs, and define the final p50, p95, p99, lock-error, WAL-growth,
backup/restore, and recovery thresholds from those measurements.
