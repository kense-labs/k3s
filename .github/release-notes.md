## K3s v1.37.9

This patch release fixes Linux guest execution on macOS ARM64. K3s continues to support krun exclusively. The standalone package includes krun and knix.

- Alpine 3.10 BusyBox can run shell commands and access persistent volumes on macOS ARM64. The Linux ELF loader separates executable code from read-only data on mixed pages and preserves Linux x18 for the tested instructions.
- Root directory listings include mounted directories and image entries. Short reads retain the next entry for subsequent calls.
- Regression tests cover interpreter startup, missing interpreters, unsupported CPU extensions, shared library loading and PVC recovery.

### Scope and upgrade

Verify the archive against SHA256SUMS. Back up the database and volume files separately. After an abrupt server stop, allow the managed krun socket to disappear before restarting.

The macOS tests cover static musl, Alpine BusyBox and a glibc 2.43 smoke test. Other images and multithreaded workloads require separate validation. The Linux ARM64 server coverage report includes live workloads and fault injection. Formal checks are bounded. This release does not certify enterprise GA.
