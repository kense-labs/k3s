## K3s v1.37.8

- K3s now uses krun exclusively. Server and agent check CRI v1 on every new connection. A separately managed krun is supported over a local Unix socket.
- PVC deletion returns HTTP 409 while a Pod holds the claim. Durable reclamation survives restarts and protects replacement volumes.
- Online snapshots include committed WAL data. Offline saves also work with the default SQLite on macOS.
- The release includes English and Chinese architecture diagrams, test records and coverage reports.

### Deployment and verification

Use a fresh data directory when moving from the old Kiri schema. Preserve the old database and volume files. Reapply manifests in the new cluster. Database snapshots do not include volume contents.

Linux ARM64 passed the live cluster and manifest suites. The server coverage report combines real end-to-end runs with fault injection. Formal checks are bounded. This release does not certify enterprise GA. See the included audit for limits on networking, guest execution and long-duration testing.

macOS ARM64 supports the tested static ELF guest. The Alpine example requires Linux. Verify the downloaded tarball against SHA256SUMS before installation.
