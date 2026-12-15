K ?= k
JAVA_BIN ?= /opt/homebrew/opt/openjdk/bin
TLA_SKILL ?= $(HOME)/.gemini/config/plugins/dmoka-skills/skills/model-check-design

.PHONY: runtime lock audit test build e2e e2e-parity coverage verify all clean

lock:
	"$(K)" lock

audit:
	"$(K)" audit --locked

runtime:
	python3 -B scripts/runtime.py --compiler "$(K)"

test: runtime
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" python3 -B tests/run_cri_e2e.py "$(K)" test --build --locked --offline

build: runtime
	"$(K)" build --locked --offline main.k -O2 -o build/k3s

e2e: build
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" python3 -B tests/run_cri_e2e.py bash tests/run_live_krun_e2e.sh

e2e-parity: build
	KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" python3 -B tests/run_cri_e2e.py bash tests/run_k3s_go_parity_e2e.sh

coverage: runtime
	K="$(K)" KRUN_BIN="$(CURDIR)/build/runtime/krun" KRUN_KNIX_BIN="$(CURDIR)/build/runtime/knix" K3S_GO_ROOT="$${K3S_GO_ROOT:-$(CURDIR)/../k3s-go}" python3 -B tests/coverage_live.py
	python3 -B tests/coverage_live.py --check build/live-coverage.json

verify:
	python3 -B tests/verify_poly1305.py
	python3 -B tests/verify_api.py
	python3 -B tests/verify_darwin_elf.py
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
