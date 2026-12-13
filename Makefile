K ?= $(if $(wildcard /Volumes/GXF-Q-8T/kense/kcl/build/k),/Volumes/GXF-Q-8T/kense/kcl/build/k,k)
JAVA_BIN ?= /opt/homebrew/opt/openjdk/bin
TLA_SKILL ?= /Users/roylin/.gemini/config/plugins/dmoka-skills/skills/model-check-design

.PHONY: lock audit test build bundle-kact bundle e2e e2e-parity verify all clean

lock:
	@if "$(K)" help 2>&1 | grep -Eq '^[[:space:]]+lock([[:space:]]|$$)'; then "$(K)" lock; fi

audit:
	@if "$(K)" help 2>&1 | grep -Eq '^[[:space:]]+audit([[:space:]]|$$)'; then "$(K)" audit; fi

test:
	$(K) test --locked

build:
	@mkdir -p build
	$(K) build main.k -O2 -o build/k3s

bundle-kact:
	bash scripts/bundle_kact.sh

bundle: build bundle-kact

e2e: build
	bash tests/run_live_kiri_e2e.sh

e2e-parity: build
	bash tests/run_k3s_go_parity_e2e.sh

verify:
	PATH="$(JAVA_BIN):$$PATH" DMOKA_TLA_SCRIPTS="$(TLA_SKILL)/scripts" bash tests/verify_tla.sh

all: lock audit test build e2e verify

clean:
	rm -rf build *.db *.db-wal *.db-shm
