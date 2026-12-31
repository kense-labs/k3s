K ?= k
# CRI and API gates require TLS 1.3. Prefer a native Python 3.12+ OpenSSL
# interpreter when the host exposes one through uv, then fall back to PATH.
TLS_PYTHON ?= $(shell \
  if command -v python3.12 >/dev/null 2>&1 && python3.12 -c 'import ssl; raise SystemExit(0 if hasattr(ssl,"TLSVersion") and ssl.OPENSSL_VERSION.find("LibreSSL") < 0 else 1)' >/dev/null 2>&1; then command -v python3.12; \
  elif command -v uv >/dev/null 2>&1 && uv python find 3.12 >/dev/null 2>&1; then uv python find 3.12; \
  else command -v python3; fi)
JAVA_BIN ?= /opt/homebrew/opt/openjdk/bin
TLA_SKILL ?= $(HOME)/.gemini/config/plugins/dmoka-skills/skills/model-check-design

.PHONY: runtime lock audit test build e2e e2e-parity coverage verify all clean

lock:
	"$(K)" lock

audit:
	"$(K)" audit --locked
	python3 -B tests/architecture.py
	python3 -B tests/runtime_pins.py
	python3 -B tests/test_runtime_pins.py
	python3 -B tests/test_runtime_stage.py

# Set RUNTIME_PREBUILT to a directory containing krun, knix and (Linux only)
# knix-bootstrap. Never fall back to compiling when a supplied input is invalid.
runtime:
ifeq ($(origin RUNTIME_PREBUILT),undefined)
	python3 -B scripts/runtime.py --compiler "$(K)"
else
	@test -n "$(strip $(RUNTIME_PREBUILT))" || { echo 'RUNTIME_PREBUILT requires a directory' >&2; exit 1; }
	python3 -B scripts/runtime.py --prebuilt "$(RUNTIME_PREBUILT)/krun" "$(RUNTIME_PREBUILT)/knix"
endif

test: build
	"$(TLS_PYTHON)" -B -m unittest discover -s tests/soak
	"$(TLS_PYTHON)" -B tests/test_linux_coverage.py
	"$(K)" run verify_proto_table.k >build/verified-proto.txt
	"$(TLS_PYTHON)" -B tests/check_proto_table.py <build/verified-proto.txt
	"$(TLS_PYTHON)" -B tests/test_bench_efficiency.py
	"$(TLS_PYTHON)" -B tests/test_write_phases.py
	"$(TLS_PYTHON)" -B tests/test_burst_audit.py
	"$(TLS_PYTHON)" -B tests/test_report_tls_pairs.py
	"$(TLS_PYTHON)" -B tests/test_configmap_stages.py
	"$(TLS_PYTHON)" -B tests/tls_dispatch.py
	"$(TLS_PYTHON)" -B tests/tls_validity.py
	"$(TLS_PYTHON)" -B tests/tls_resumption.py
	"$(TLS_PYTHON)" -B tests/node_cidr.py
	"$(TLS_PYTHON)" -B tests/raft_race.py
	"$(TLS_PYTHON)" -B tests/raft_image.py
	"$(TLS_PYTHON)" -B tests/raft_stage.py
	"$(TLS_PYTHON)" -B tests/test_coredns_stability.py -v
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" python3 -B tests/run_cri_e2e.py "$(K)" test --build --locked --offline
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/audit_delivery.py
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/secret_collection.py
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/network_policy_store.py
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/write_transactions.py
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/wal_recovery.py
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/configmap_capacity.py
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/deployment_projection.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/phase0_security_regressions.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/phase1_consensus_storage.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/phase2_3_control_plane.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/wave1_runtime_ha_observability.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/wave2_ssa_smp_cel_gc.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/wave3_net_dns_ingress.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/wave4_aead_aad_raft.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/waveA_soak_hygiene.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/waveB_security_isolation.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/waveC_raft_durability_crypto.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/waveD_api_helm_ssa.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/waveE_controllers_runtime_net.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/waveF_zero_trust_security.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/waveG_consensus_soak_recovery.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/waveH_api_watch_ssa_crd_yaml.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/waveI_controllers_sched_kubelet.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/waveJ_dataplane_dns_ingress.py
	K3S_BIN="$(CURDIR)/build/k3s" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/waveK_upstream_tls_pg.py
	K3S_BIN="$(CURDIR)/build/k3s" "$(TLS_PYTHON)" -B tests/h2_raft_watch.py

.PHONY: probe-clusterip probe-coredns
probe-clusterip: build
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" "$(TLS_PYTHON)" -B tests/probe_clusterip.py

probe-coredns: build
	"$(TLS_PYTHON)" -B tests/probe_coredns.py build/go-assert-ref/manifests/coredns.yaml

build: runtime
	"$(K)" build --locked --offline main.k -O2 -o build/k3s

e2e: build
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" python3 -B tests/run_cri_e2e.py bash tests/run_live_krun_e2e.sh

e2e-parity: build
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" python3 -B tests/run_cri_e2e.py bash tests/run_k3s_go_parity_e2e.sh

coverage: runtime
	K="$(K)" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" K3S_GO_ROOT="$${K3S_GO_ROOT:-$(CURDIR)/../k3s-go}" python3 -B tests/coverage_live.py
	python3 -B tests/coverage_live.py --check build/live-coverage.json

# Fast local proof over production code. Full verification always recomputes it.
.PHONY: verify-native
verify-native:
	python3 -B tests/verify_native.py "$(K)" $(NATIVE_VERIFY_FLAGS)
	"$(K)" run verify_models.k

# Keep each comparison tied to a single uncached run, including concurrent CI jobs.
verify: SHELL := /bin/bash
verify:
	@set -eo pipefail; \
		log=$$(mktemp "$${TMPDIR:-/tmp}/k3s-verify.XXXXXXXX"); \
		trap 'rm -f "$$log"' EXIT; \
		$(MAKE) verify-proofs 2>&1 | tee "$$log"; \
		python3 -B tests/check_native_models.py "$$log"
	python3 -B tests/test_check_native_models.py

.PHONY: verify-proofs
verify-proofs: override NATIVE_VERIFY_FLAGS = --no-cache
verify-proofs: verify-native
	PATH="$(JAVA_BIN):$$PATH" python3 -B tests/verify_raft_admission.py
	python3 -B tests/verify_poly1305.py
	python3 -B tests/verify_api.py
	python3 -B tests/verify_crc.py
	python3 -B tests/verify_darwin_elf.py
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_raft_campaign.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_raft_image.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_job_retirement.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_raft_round.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_raft_turn.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_pod_identity.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_projection_scope.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_service_udp.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_pod_certificate.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_daemon_placement.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_secret_wal.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_snapshot_watch.sh
	PATH="$(JAVA_BIN):$$PATH" bash tests/verify_cri.sh
	PATH="$(JAVA_BIN):$$PATH" DMOKA_TLA_SCRIPTS="$(TLA_SKILL)/scripts" bash tests/verify_tla.sh

all: audit test build e2e verify

clean:
	rm -rf build *.db *.db-wal *.db-shm

.PHONY: verify-go-parity
verify-go-parity:
	@test -n "$(GO_EVIDENCE)" && test -n "$(RUN_ID)" || (echo 'Set GO_EVIDENCE and RUN_ID'; exit 1)
	python3 -B tests/test_go_parity.py
	python3 -B tests/go_parity.py --check "$(GO_EVIDENCE)" --run "$(RUN_ID)"
	python3 -B tests/linux_coverage.py --run "$(RUN_ID)" --check "$(GO_EVIDENCE)/coverage-linux-x86_64.json" "$(GO_EVIDENCE)/coverage-linux-aarch64.json"
	$(MAKE) verify

.PHONY: verify-conformance
verify-conformance:
	@test -n "$(CONFORMANCE_EVIDENCE)" && test -n "$(RUN_ID)"
	@set -eu; for arch in aarch64 x86_64; do \
		dir="$(CONFORMANCE_EVIDENCE)/$$arch"; \
		python3 -B tests/check_conformance.py "$$dir" --binary "$$dir/k3s" \
		  --commit "$$(git rev-parse HEAD)" --arch "$$arch" --run "$(RUN_ID)"; \
	done

.PHONY: verify-start-ownership check-start-recovery
verify-start-ownership:
	python3 -B specs/ownership/verify.py

check-start-recovery: build verify-start-ownership
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" K="$(K)" "$(TLS_PYTHON)" -B tests/host_port_commit.py
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" K="$(K)" python3 -B tests/start_counts.py
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" K="$(K)" python3 -B tests/local_start_recovery.py
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" K="$(K)" python3 -B tests/first_notfound.py
