## K3s v1.37.10 — 462 / 462 (100.0%) Kubernetes v1.37.3 CNCF Conformance

**K3s v1.37.10** marks a major milestone: the **100% Pure-K single-binary Kubernetes distribution (`k3s + krun + knix + k-crypto-tls`)** now passes **462 / 462 (100.0%) official, unmodified Kubernetes v1.37.3 CNCF Conformance tests** (`433` parallel + `29` `[Serial]`, `0` failures) on a real multi-node cluster (`server-0` + `agent-0`) with **zero Go shims, zero hand-written C production code, and zero hardware virtualization**.

### Highlights

- **462 / 462 (100.0%) Official Kubernetes v1.37.3 CNCF Conformance**: Verified end-to-end via `hydrophone` against a single `-O2` pure-K binary (`krun://2.2.0-k`), covering multi-container Pods, `initContainers`, restartable sidecar containers, `ephemeralContainers`, `ProjectedVolume` (`configMap`, `secret`, `downwardAPI`, `serviceAccountToken`, `image`), `preStop`/`postStart` HTTP & Exec lifecycle hooks, `Deployment`/`ReplicaSet`/`DaemonSet`/`StatefulSet`, `Job` (`successPolicy` & `Indexed`), `CronJob`, `HPA`, `PDB`, `PriorityClass` preemption (`matchExpressions` + `matchFields`), `Service`/`Endpoints`/`EndpointSlice`/`DNS`/`Ingress`/`NetworkPolicy`, `CRD` OpenAPI v3 schema & `enum` validation, Server-Side Apply, StrategicMergePatch, `APIService` aggregation, Admission Webhooks, `RBAC`, and `Watch` consistency.
- **Multi-Node Pure-K Overlay & Agent Concurrency**: Decoupled `agent_sync_thread` prevents blocking lifecycle hooks or image pulls from stalling overlay routing or NodeLease heartbeats; `system:nodes` overlay topology sync preserves container target ports and registers cross-node TCP/UDP routes cleanly.
- **Embedded `krun` + `knix` Runtime Upgrades**:
  - `knix`: added `hostpod:` networking mode, `/dev/fd/N` & `/proc/self/fd/N` duplication, and 256 network socket slots.
  - `krun`: added `krun.io/host-network` annotation routing, `/docker-entrypoint.d` immutable code grant, and immediate container cascade stop during sandbox teardown.
  - All runtime patches are now upstreamed directly into `krun` (`53027aa`) and `knix` (`120320d`), removing all 10 legacy `.github/runtime/*.patch` files.
- **Canonical Pure-K Dependencies & Formal Verification**: Migrated to canonical `kcli`, `k-crypto-tls v0.2.3`, and `kboot` `main` (zero `vendor/` directories), gated by **36 TLA+ models** (10 control-plane + 26 runtime/storage/identity with mutation testing) and **30 Z3 proofs**.

### Scope and Upgrade

- Verify release archives against `SHA256SUMS`. Back up `state.db` and PVC directories separately (`umask 077`).
- K3s continues to support `krun` (`knix`) exclusively; `privileged: true` host-escape workloads and host iptables/eBPF CNI plugins remain outside the zero-HV security boundary.
- Formal verification checks are bounded; see `benchmarks/conformance-v1.37.10-linux-arm64.json` for exact JUnit digests and test counts.
