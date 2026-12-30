# -------------------------------------------------------------------------------------------------
# Makefile
# -------------------------------------------------------------------------------------------------

.DEFAULT_GOAL := help

# -- help -----------------------------------------------------------------------------------------
.PHONY: help
help:
	@printf "\nTargets:\n\n"
	@awk 'BEGIN {FS = ":.*##"; OFS = ""} /^[a-zA-Z0-9_.-]+:.*?##/ { printf "  \033[36m%-24s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@printf "\nCrate Testing:\n"
	@printf "  make test-air                    # Test air crate\n"
	@printf "  make test-assembly               # Test assembly crate\n"
	@printf "  make test-assembly-syntax        # Test assembly-syntax crate\n"
	@printf "  make test-core                   # Test core crate\n"
	@printf "  make test-vm                     # Test miden-vm crate\n"
	@printf "  make test-crypto                 # Test specialized crypto feature configurations\n"
	@printf "  make test-processor              # Test processor crate\n"
	@printf "  make test-prover                 # Test prover crate\n"
	@printf "  make test-prover-service         # Test prover service crate\n"
	@printf "  make test-core-lib               # Test core-lib crate\n"
	@printf "  make test-verifier               # Test verifier crate\n"
	@printf "  make check-constraints           # Check core-lib constraint artifacts\n"
	@printf "  make check-pvm-constants         # Check PVM verifier MASM artifacts\n"
	@printf "  make regenerate-constraints      # Regenerate core-lib constraint artifacts\n"
	@printf "  make regenerate-pvm-constants    # Regenerate PVM verifier MASM artifacts\n"
	@printf "\nExamples:\n"
	@printf "  make test-air test=\"some_test\" # Test specific function\n"
	@printf "  make test-fast                   # Fast tests (no proptests/CLI)\n"
	@printf "  make test-skip-proptests         # All tests except proptests\n"
	@printf "  make check-features              # Check all feature combinations with cargo-hack\n"
	@printf "  make check-user-doc-cycles       # Diff generated core-lib docs + run clk cycle fixtures\n\n"


# -- environment toggles --------------------------------------------------------------------------
BACKTRACE                := RUST_BACKTRACE=1
BUILDDOCS                := MIDEN_BUILD_LIB_DOCS=1
# Stable and beta rustfmt ignore the unstable settings even with RUSTC_BOOTSTRAP.
RUSTFMT_TOOLCHAIN        := nightly-2026-10-09
FUZZ_CARGO               := RUSTC_BOOTSTRAP=1 cargo +stable
FUZZ_ARGS                ?= -max_total_time=60
# -- feature configuration ------------------------------------------------------------------------
ALL_FEATURES             := --all-features

# Workspace-wide test features
WORKSPACE_TEST_FEATURES  := concurrent,testing,executable,fixture-tools,constants-tools,midenc-hir-type/arbitrary
MIDEN_CRYPTO_FUZZ_TARGETS := smt word merkle merkle_store smt_serde partial_smt mmr crypto aead signatures
MIDEN_SERDE_UTILS_FUZZ_TARGETS := primitives collections string vint64 goldilocks budgeted
EXECUTION_PROOF_FUZZ_LIMITS := -rss_limit_mb=512 -timeout=10
MIDEN_STARK_TEST_PACKAGES := -p miden-stark

# Feature sets for executable builds
FEATURES_CONCURRENT_EXEC := --features concurrent,executable
FEATURES_METAL_EXEC      := --features concurrent,executable,tracing-forest
FEATURES_LOG_TREE        := --features concurrent,executable,tracing-forest

# Target triple used when producing release artifacts. Defaults to the host's triple.
BUILD_TARGET             ?= $(shell rustc -vV | grep host | awk '{print $$2}')
NO_STD_TARGET            ?= wasm32-unknown-unknown
BARE_METAL_TARGET        ?= wasm32v1-none

# Per-crate default features
FEATURES_air             := testing
FEATURES_assembly        := testing
FEATURES_assembly-syntax := testing,serde
FEATURES_core            :=
FEATURES_vm              := concurrent,executable,internal,testing
FEATURES_mast-package    := serde
FEATURES_processor       := concurrent,testing
FEATURES_project         := resolver,serde
FEATURES_package-registry:= resolver
FEATURES_prover          := concurrent
FEATURES_core-lib        := testing
FEATURES_vm-stark        := concurrent,prover
FEATURES_precompiles-stark := concurrent,prover
FEATURES_verifier        :=

# -- linting --------------------------------------------------------------------------------------

# Deny Cargo and rustc lints in the all-targets checks used locally and in CI.
# Cargo's dependency lint can flag valid bench-only dependencies when tests omit benches,
# so keep enforcement here rather than in manifests that also govern test builds.
DENY_WARNINGS := CARGO_BUILD_WARNINGS=deny RUSTFLAGS="$(RUSTFLAGS) -D warnings"

# The clippy lint set is defined once, in the `xclippy` cargo alias in
# .cargo/config.toml, and extracted here so the check and fix paths cannot
# drift apart. cargo-fixit (a faster drop-in for `cargo clippy --fix`) cannot
# take lint flags as trailing arguments, so the fix path passes them via
# RUSTFLAGS instead.
CLIPPY_LINT_FLAGS := $(shell sed -n '/^xclippy = \[/,/^]/p' .cargo/config.toml | grep -oE '"-[WD][^"]+"' | tr -d '"' | tr '\n' ' ')

.PHONY: clippy
clippy: ## Runs Clippy with configs (alias for xclippy)
	$(DENY_WARNINGS) cargo +stable xclippy


.PHONY: xclippy
xclippy: ## Runs Clippy with custom lint config from .cargo/config.toml
	$(DENY_WARNINGS) cargo +stable xclippy


.PHONY: fix
fix: xclippy-fix format ## Applies automatic lint and format fixes

.PHONY: xclippy-fix
xclippy-fix: ## Applies clippy lint fixes via cargo-fixit (a faster `cargo clippy --fix`)
	@if ! command -v cargo-fixit >/dev/null 2>&1; then \
		echo "cargo-fixit is not installed; skipping clippy lint fixes." >&2; \
		echo "It is a faster drop-in replacement for 'cargo clippy --fix'." >&2; \
		echo "Install it with:  cargo install cargo-fixit --locked" >&2; \
	else \
		RUSTFLAGS="$(CLIPPY_LINT_FLAGS)" cargo +stable fixit --clippy \
			--allow-dirty --allow-staged \
			--workspace --all-targets --all-features; \
	fi


.PHONY: install-rustfmt
install-rustfmt: ## Installs the pinned nightly formatter
	rustup toolchain install $(RUSTFMT_TOOLCHAIN) --profile minimal --component rustfmt --no-self-update

.PHONY: format
format: ## Runs Format using nightly toolchain
	cargo +$(RUSTFMT_TOOLCHAIN) fmt --all


.PHONY: format-check
format-check: ## Runs Format using nightly toolchain but only in check mode
	cargo +$(RUSTFMT_TOOLCHAIN) fmt --all --check

.PHONY: shear
shear: ## Runs cargo-shear to find unused or misplaced dependencies
	cargo shear

.PHONY: lint
lint: xclippy format-check shear ## Runs all lint checks without modifying files

.PHONY: check-dependencies
check-dependencies: ## Checks dependency policy with cargo-deny
	cargo deny check

# --- docs ----------------------------------------------------------------------------------------

.PHONY: check-docs-site
check-docs-site: ## Builds the documentation site and checks dependency audits
	npm --prefix docs ci
	npm --prefix docs run build:dev
	npm --prefix docs run test:audit
	npm --prefix docs run audit:ci

.PHONY: doc
doc: ## Generates & checks documentation for workspace crates only
	rm -rf "$${CARGO_TARGET_DIR:-target}/doc"
	$(BUILDDOCS) RUSTC_BOOTSTRAP=1 RUSTDOCFLAGS="--enable-index-page -Zunstable-options -D warnings" cargo +stable doc ${ALL_FEATURES} --keep-going --release --no-deps

.PHONY: serve-docs
serve-docs: ## Serves the docs
	mkdir -p docs/external && cd docs/external && npm run start:dev

# -- core knobs (overridable from CLI or by caller targets) --------------------
# Advanced usage (most users should use pattern rules like 'make test-air'):
#   make core-test CRATE=miden-air FEATURES=testing
#   make core-test CARGO_PROFILE=test-dev FEATURES=testing
#   make core-test CRATE=miden-processor FEATURES=testing EXPR="-E 'not test(#*proptest)'"

NEXTEST_PROFILE ?= default
CARGO_PROFILE   ?= test-dev
CRATE           ?=
FEATURES        ?=
# Some VM-style tests overflow the default nextest thread stack when the processor is built
# without optimization in the test-dev profile.
TEST_RUST_MIN_STACK ?= 16777216
# Filter expression/selector passed through to nextest, e.g.:
#   -E 'not test(#*proptest)'   or   'my::module::test_name'
EXPR            ?=
# Extra args to nextest (e.g., --no-run)
EXTRA           ?=

define _CARGO_NEXTEST
	$(BACKTRACE) RUST_MIN_STACK=$(TEST_RUST_MIN_STACK) cargo nextest run \
		--profile $(NEXTEST_PROFILE) \
		--cargo-profile $(CARGO_PROFILE) \
		$(if $(FEATURES),--features $(FEATURES),) \
		$(if $(CRATE),-p $(CRATE),) \
		$(EXTRA) $(EXPR)
endef

.PHONY: core-test core-test-build
## Core: run tests with overridable CRATE/FEATURES/PROFILES/EXPR/EXTRA
core-test:
	$(BUILDDOCS) $(_CARGO_NEXTEST)

## Core: build test binaries only (no run)
core-test-build:
	$(MAKE) core-test EXTRA="--no-run"

# -- pattern rule: `make test-<crate> [test=...]` ------------------------------
# Primary method for testing individual crates (automatically uses correct features):
#   make test-air                              # Test air crate with default features
#   make test-processor                        # Test processor crate with default features
#   make test-air test="'my::mod::some_test'"  # Test specific function in air crate
.PHONY: test-%
test-%: ## Tests a specific crate; accepts 'test=' to pass a selector or nextest expr
	$(MAKE) core-test \
		CRATE=miden-$* \
		FEATURES=$(FEATURES_$*) \
		EXPR=$(if $(test),$(test),)


# -- workspace-wide tests -------------------------------------------------------------------------

.PHONY: test-build
test-build: ## Build the test binaries for the workspace (no run)
	$(MAKE) core-test-build FEATURES="$(WORKSPACE_TEST_FEATURES)"

.PHONY: test
test: test-masm-root-stability ## Run the standard workspace test suite
	$(MAKE) core-test FEATURES="$(WORKSPACE_TEST_FEATURES)"

.PHONY: test-masm-root-stability
test-masm-root-stability: ## Test the release gate's version policy
	bash scripts/test-check-masm-root-stability.sh

.PHONY: coverage
coverage: ## Collect all workspace test coverage without a collection deadline
	bash scripts/coverage.sh

.PHONY: test-crypto
# Ordinary crypto, field, serde, derive, and Wycheproof tests run in the standard workspace suite.
# This target only adds feature configurations which that suite does not cover.
test-crypto: ## Run crypto tests requiring specialized feature configurations
	cargo nextest run \
		--profile ci \
		--cargo-profile test-dev \
		-p miden-crypto \
		--features miden-crypto/persistent-forest
	$(MAKE) test-stark

.PHONY: test-debugger test-debugger-lit
test-debugger: ## Run debugger Rust tests
	RUST_MIN_STACK=$(TEST_RUST_MIN_STACK) cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		-p miden-debug -p miden-debug-engine -p miden-debug-dap

test-debugger-lit: ## Run debugger fixtures, including Python scripting
	cargo build --locked -p miden-debug --bin miden-debug
	cargo build --locked -p miden-debug --bin miden-debug-python --features miden-debug/python
	cargo build --locked -p miden-debug-lit-support --bins
	litcheck lit run --verbose --path \
		"$$(cargo metadata --no-deps --format-version 1 | jq -r .target_directory)/debug" \
		crates/debugger/tests/lit

.PHONY: test-docs
test-docs: ## Run documentation tests (cargo test - nextest doesn't support doctests)
	$(BUILDDOCS) cargo test --doc $(ALL_FEATURES)

# -- filtered test runs ---------------------------------------------------------------------------

.PHONY: test-fast
test-fast: test-masm-root-stability ## Runs fast tests (excludes all CLI tests and proptests)
	# Keep this feature set aligned with `test` so both targets reuse the same test binaries.
	$(MAKE) core-test \
		FEATURES="$(WORKSPACE_TEST_FEATURES)" \
		EXPR="-E 'not test(#*proptest) and not test(cli_)'"

.PHONY: test-skip-proptests
test-skip-proptests: ## Runs all tests, except property-based tests
	$(MAKE) core-test \
		FEATURES="$(WORKSPACE_TEST_FEATURES)" \
		EXPR="-E 'not test(#*proptest)'"

.PHONY: test-loom
test-loom: ## Runs all loom-based tests
	RUSTFLAGS="--cfg loom" $(MAKE) core-test \
		CRATE=miden-utils-sync \
		FEATURES= \
		EXPR="-E 'test(#*loom)'"

# --- checking ------------------------------------------------------------------------------------

.PHONY: check
check: ## Checks all targets and features for errors without code generation
	$(BUILDDOCS) CARGO_BUILD_WARNINGS=deny cargo check --all-targets ${ALL_FEATURES}

.PHONY: check-features
check-features: ## Checks each workspace feature without warnings using cargo-hack
	@scripts/check-features.sh

.PHONY: check-user-doc-cycles
check-user-doc-cycles: ## Diffs generated core-lib docs and runs clk cycle fixtures
	@bash scripts/check-user-doc-cycles.sh
.PHONY: check-no-std
check-no-std: ## Checks each no_std library on a target without std
	python3 scripts/check-no-std.py --target $(BARE_METAL_TARGET)

# --- building ------------------------------------------------------------------------------------

.PHONY: build
build: ## Builds with default parameters
	$(BUILDDOCS) cargo build --release --features concurrent

.PHONY: build-no-std
build-no-std: ## Builds the workspace with default features disabled
	$(BUILDDOCS) cargo build --no-default-features --target $(NO_STD_TARGET) --workspace \
		--exclude miden-vm-blake3-bench \
		--exclude miden-vm-synthetic-bench \
		--exclude miden-crypto-smt-codspeed-bench \
		--exclude miden-bench \
		--exclude miden-crypto-wycheproof-tests \
		--exclude miden-debug \
		--exclude miden-debug-dap \
		--exclude miden-debug-engine \
		--exclude miden-debug-lit-support \
		--exclude miden-prover-service

.PHONY: build-target-miden
build-target-miden: ## Builds miden-field for wasm32-wasip2 with cfg(miden)
	RUSTFLAGS="$${RUSTFLAGS:+$$RUSTFLAGS }--cfg miden" cargo build --release -p miden-field --target wasm32-wasip2

.PHONY: test-wasm-handlers-host
test-wasm-handlers-host: ## Runs the Wasm event handler tests inside a wasm32 host via wasmtime (smoke test for browser-class hosts)
	CARGO_TARGET_WASM32_WASIP1_RUNNER="wasmtime run --dir=." \
	cargo test -p miden-wasm-event-handlers --target wasm32-wasip1 --test handlers --test determinism

.PHONY: test-wasm-simd
test-wasm-simd: ## Runs the packed Goldilocks/Eidos vs scalar tests under WASM SIMD128 (requires wasmtime)
	CARGO_TARGET_WASM32_WASIP1_RUNNER="wasmtime run --dir=." \
	RUSTFLAGS="-C target-feature=+simd128" \
	cargo test -p miden-field -p miden-crypto --no-default-features --lib --target wasm32-wasip1 -- packed

# Exercise witness recording and trace construction on a target without threads.
# Require a passing test because libtest exits successfully when zero tests run.
.PHONY: test-wasm-threadless
test-wasm-threadless: ## Runs the witness trace-size tests on a threadless wasm target (requires wasmtime)
	@dir=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$dir"' EXIT INT TERM; \
	{ CARGO_TARGET_WASM32_WASIP1_RUNNER="wasmtime run --dir=." \
		cargo test -p miden-processor --test witness_trace_sizes --target wasm32-wasip1 \
		-- --test-threads=1 2>&1; \
	  echo $$? >"$$dir/status"; } | tee "$$dir/log"; \
	status=$$(cat "$$dir/status" 2>/dev/null); \
	case "$$status" in ''|*[!0-9]*) status=1;; esac; \
	if [ "$$status" -eq 0 ] && ! grep -q "^test result: ok\. [1-9][0-9]* passed" "$$dir/log"; then \
		echo "no test passed on the threadless target; the filter selected nothing, or everything it selected was ignored" >&2; \
		status=1; \
	fi; \
	exit "$$status"

.PHONY: check-fuzz
check-fuzz: ## Checks standalone fuzz workspaces and the crypto harness tests
	cd tools/miden-core-fuzz && cargo check --locked
	cd tools/miden-crypto-fuzz && cargo check --locked
	cd tools/miden-crypto-fuzz && cargo test --locked
	$(MAKE) fuzz-format-check
	cd tools/miden-serde-utils-fuzz && cargo check --locked

FUZZ_CRYPTO_FORMAT_FILES := fuzz_targets/signatures.rs src/lib.rs tests/falcon_paths.rs

.PHONY: fuzz-format fuzz-format-check
fuzz-format: ## Formats the modified standalone crypto fuzz sources
	cd tools/miden-crypto-fuzz && rustfmt --edition 2024 $(FUZZ_CRYPTO_FORMAT_FILES)

fuzz-format-check: ## Checks the modified standalone crypto fuzz sources
	cd tools/miden-crypto-fuzz && rustfmt --edition 2024 --check $(FUZZ_CRYPTO_FORMAT_FILES)

.PHONY: fuzz-build-crypto
fuzz-build-crypto: ## Builds imported crypto fuzz targets
	for target in $(MIDEN_CRYPTO_FUZZ_TARGETS); do \
		$(FUZZ_CARGO) fuzz build --fuzz-dir tools/miden-crypto-fuzz $$target; \
	done
	for target in $(MIDEN_SERDE_UTILS_FUZZ_TARGETS); do \
		$(FUZZ_CARGO) fuzz build --fuzz-dir tools/miden-serde-utils-fuzz $$target; \
	done

.PHONY: test-stark
test-stark: ## Runs imported lifted STARK crate tests with parallel feature enabled
	cargo test $(MIDEN_STARK_TEST_PACKAGES) -F miden-stark/concurrent
	cargo test -p miden-crypto --lib hash::stateful

# --- executable ----------------------------------------------------------------------------------

.PHONY: exec
exec: ## Builds an executable with optimized profile and features
	cargo build --profile optimized $(FEATURES_CONCURRENT_EXEC)

.PHONY: exec-single
exec-single: ## Builds a single-threaded executable
	cargo build --profile optimized --features executable

.PHONY: exec-avx2
exec-avx2: ## Builds an executable with AVX2 acceleration enabled
	RUSTFLAGS="-C target-feature=+avx2" cargo build --profile optimized $(FEATURES_CONCURRENT_EXEC)

.PHONY: exec-sve
exec-sve: ## Builds an executable with SVE acceleration enabled
	RUSTFLAGS="-C target-feature=+sve" cargo build --profile optimized $(FEATURES_CONCURRENT_EXEC)

.PHONY: regenerate-constraints
regenerate-constraints: ## Regenerate the checked-in VM verifier MASM artifacts
	cargo run --package miden-core-lib --features constraints-tools --bin regenerate-constraints -- --write
	@$(MAKE) --no-print-directory recursive-verifier-regeneration-handoff

.PHONY: regenerate-pvm-constants
regenerate-pvm-constants: ## Regenerate PVM verifier MASM artifacts
	cargo run --release --package miden-precompiles-stark --features constants-tools --bin pvm-constants-regen -- --write
	@$(MAKE) --no-print-directory recursive-verifier-regeneration-handoff

.PHONY: recursive-verifier-regeneration-handoff
recursive-verifier-regeneration-handoff:
	@printf '%s\n' \
		'' \
		'Required manual post-regeneration steps:' \
		'  1. Rebuild generated MASM docs: MIDEN_BUILD_LIB_DOCS=1 cargo build -p miden-core-lib' \
		'  2. Check embedded roots: cargo test -p miden-core-lib --lib proof_compatibility_roots_match_the_embedded_core_library' \
		'  3. Verify the pinned PVM fixture: make check-pvm-proof-fixture' \
		'Review generated docs; update roots or the fixture only when the corresponding change is intentional.'

.PHONY: check-pvm-artifacts
check-pvm-artifacts: check-precompile-masm check-pvm-constants check-pvm-proof-fixture ## Check generated artifacts for this release line

.PHONY: check-pvm-constants
check-pvm-constants: ## Check PVM verifier MASM artifacts and pinned relation identities for drift
	cargo run --release --package miden-precompiles-stark --features constants-tools --bin pvm-constants-regen -- --check

.PHONY: check-precompile-masm
check-precompile-masm: ## Check generated precompile MASM artifacts for drift
	@set -eu; \
	generated_masm_tmp=$$(mktemp -d); \
	trap 'rm -rf "$$generated_masm_tmp"' EXIT INT TERM; \
	cargo run --quiet --locked --package miden-core-lib-codegen -- --out "$$generated_masm_tmp/generated"; \
	mkdir -p "$$generated_masm_tmp/tracked/asm/fields" "$$generated_masm_tmp/tracked/asm/curves"; \
	cp crates/lib/core/asm/precompiles/u256.masm "$$generated_masm_tmp/tracked/asm/u256.masm"; \
	cp crates/lib/core/asm/precompiles/fields/k1_base.masm "$$generated_masm_tmp/tracked/asm/fields/k1_base.masm"; \
	cp crates/lib/core/asm/precompiles/fields/k1_scalar.masm "$$generated_masm_tmp/tracked/asm/fields/k1_scalar.masm"; \
	cp crates/lib/core/asm/precompiles/fields/ed25519_base.masm "$$generated_masm_tmp/tracked/asm/fields/ed25519_base.masm"; \
	cp crates/lib/core/asm/precompiles/fields/ed25519_order.masm "$$generated_masm_tmp/tracked/asm/fields/ed25519_order.masm"; \
	cp crates/lib/core/asm/precompiles/fields/ed25519_scalar.masm "$$generated_masm_tmp/tracked/asm/fields/ed25519_scalar.masm"; \
	cp crates/lib/core/asm/precompiles/curves/secp256k1.masm "$$generated_masm_tmp/tracked/asm/curves/secp256k1.masm"; \
	cp crates/lib/core/asm/precompiles/curves/ed25519.masm "$$generated_masm_tmp/tracked/asm/curves/ed25519.masm"; \
	cp crates/lib/core/asm/precompiles/fields/p256_base.masm "$$generated_masm_tmp/tracked/asm/fields/p256_base.masm"; \
	cp crates/lib/core/asm/precompiles/fields/p256_scalar.masm "$$generated_masm_tmp/tracked/asm/fields/p256_scalar.masm"; \
	cp crates/lib/core/asm/precompiles/curves/p256.masm "$$generated_masm_tmp/tracked/asm/curves/p256.masm"; \
	dsa=crates/lib/core/asm/crypto/dsa; \
	tracked_dsa="$$generated_masm_tmp/tracked/asm/crypto/dsa"; \
	mkdir -p "$$tracked_dsa/ml_dsa"; \
	for set in 44 65 87; do \
		cp "$$dsa/ml_dsa_$$set.masm" "$$tracked_dsa/"; \
		cp "$$dsa/ml_dsa/set_$$set.masm" "$$tracked_dsa/ml_dsa/"; \
	done; \
	kem=crates/lib/core/asm/crypto/kem; \
	tracked_kem="$$generated_masm_tmp/tracked/asm/crypto/kem"; \
	mkdir -p "$$tracked_kem/ml_kem"; \
	for set in 512 768 1024; do \
		cp "$$kem/ml_kem_$$set.masm" "$$kem/ml_kem_$${set}_eidos.masm" "$$tracked_kem/"; \
		cp "$$kem/ml_kem/set_$$set.masm" "$$tracked_kem/ml_kem/"; \
	done; \
	diff -ru "$$generated_masm_tmp/tracked" "$$generated_masm_tmp/generated"

.PHONY: regenerate-pvm-proof-fixture
regenerate-pvm-proof-fixture: ## Regenerate the pinned Eidos PVM proof and deferred root
	cargo run --release --no-default-features --package miden-precompiles-stark --features fixture-tools --bin pvm-proof-fixture -- --write

.PHONY: check-pvm-proof-fixture
check-pvm-proof-fixture: ## Check the pinned Eidos PVM proof and deferred root for drift
	cargo run --release --no-default-features --package miden-precompiles-stark --features fixture-tools --bin pvm-proof-fixture -- --check

.PHONY: check-constraints
check-constraints: ## Check the checked-in VM verifier MASM artifacts and pinned relation identities for drift
	cargo run --package miden-core-lib --features constraints-tools --bin regenerate-constraints -- --check

.PHONY: exec-info
exec-info: ## Builds an executable with log tree enabled
	cargo build --profile optimized $(FEATURES_LOG_TREE)

.PHONY: exec-dist
exec-dist: miden-vm-dist miden-format-dist miden-registry-dist miden-debug-dist ## Builds CLIs for $(BUILD_TARGET) with --locked (for release artifact uploads)
# NOTE: the resulting binaries are stored in target/<$(BUILD_TARGET)>/optimized/

.PHONY: miden-vm-dist
miden-vm-dist:
	cargo build -p miden-vm --bin miden-vm --profile optimized $(FEATURES_CONCURRENT_EXEC) --target $(BUILD_TARGET) --locked

.PHONY: miden-format-dist
miden-format-dist:
	cargo build -p miden-format --bin miden-format --profile optimized --target $(BUILD_TARGET) --locked

.PHONY: miden-debug-dist
miden-debug-dist:
	cargo build -p miden-debug --bin miden-debug --profile optimized --target $(BUILD_TARGET) --locked

.PHONY: miden-registry-dist
miden-registry-dist:
	cargo build -p miden-package-registry-local --bin miden-registry --profile optimized --target $(BUILD_TARGET) --locked

.PHONY: packages
packages: ## Builds .masp packages and store them in target/packages
	cargo run --locked --package miden-core-lib --bin generate-package -- target/packages/miden-core.masp

# --- examples ------------------------------------------------------------------------------------

.PHONY: run-examples
run-examples: exec ## Runs all masm examples to verify they execute correctly
	@echo "Running masm examples..."
	@failed=0; \
	for masm in miden-vm/masm-examples/*/*.masm miden-vm/masm-examples/*/*/*.masm; do \
		[ -f "$$masm" ] || continue; \
		echo "  $$masm"; \
		if ! ./target/optimized/miden-vm run "$$masm" > /dev/null; then \
			echo "    FAILED: $$masm"; \
			failed=1; \
		fi; \
	done; \
	if [ $$failed -eq 1 ]; then \
		echo "Some examples failed!"; \
		exit 1; \
	fi; \
	echo "All examples passed."

# --- benchmarking --------------------------------------------------------------------------------

.PHONY: check-bench
check-bench: ## Builds all benchmarks
	cargo check --benches --features internal

# -- pattern rule: `make bench [benchmark=...]` ------------------------------
# Primary method for executing invididual benchmarks:
#   make bench                                   # Run all benchmarks
#   make bench benchmark="deserialize_core_lib"  # Run the deserialize_core_lib benchmark
.PHONY: bench
bench: ## Benchmarks either a specific bench or all; accepts 'benchmark=' to select a benchmark
	cargo bench --profile optimized --features internal $(if $(benchmark),--bench $(benchmark),)

PROVER_PERF_RESULTS ?= target/prover-service-perf
PROVER_PERF_FLAGS ?=

.PHONY: bench-prover-service test-prover-service-perf
bench-prover-service: ## Compares service and native proving; pass PROVER_PERF_FLAGS=--enforce to fail on regressions
	bash scripts/prover-service-perf.sh "$(PROVER_PERF_RESULTS)" $(PROVER_PERF_FLAGS)

test-prover-service-perf: ## Tests the performance comparison and invalid-result handling
	bash scripts/test-prover-service-perf.sh

# ============================================================
# Fuzzing targets
# ============================================================

.PHONY: fuzz-sparse-mast-forest
fuzz-sparse-mast-forest: fuzz-seeds ## Run bounded sparse MAST replay fuzzing
	@$(FUZZ_CARGO) fuzz run sparse_mast_forest_deserialize --release --fuzz-dir tools/miden-core-fuzz -- $(FUZZ_ARGS)

.PHONY: fuzz-mast-forest
fuzz-mast-forest: fuzz-seeds ## Run fuzzing for MastForest deserialization
	@$(FUZZ_CARGO) fuzz run mast_forest_deserialize --release --fuzz-dir tools/miden-core-fuzz

.PHONY: fuzz-mast-validate
fuzz-mast-validate: fuzz-seeds ## Run fuzzing for UntrustedMastForest validation
	@$(FUZZ_CARGO) fuzz run mast_forest_validate --release --fuzz-dir tools/miden-core-fuzz

.PHONY: fuzz-mast-node-info
fuzz-mast-node-info: fuzz-seeds ## Run fuzzing for SerializedMastForest node metadata access
	@$(FUZZ_CARGO) fuzz run mast_node_info --release --fuzz-dir tools/miden-core-fuzz

.PHONY: fuzz-mast-forest-wire-view
fuzz-mast-forest-wire-view: fuzz-seeds ## Run fuzzing for MastForestWireView structural inspection
	@$(FUZZ_CARGO) fuzz run mast_forest_wire_view_new --release --fuzz-dir tools/miden-core-fuzz

.PHONY: fuzz-execution-proof
fuzz-execution-proof: fuzz-seeds ## Run bounded ExecutionProof deserialization fuzzing
	@$(FUZZ_CARGO) fuzz run execution_proof_deserialize --release --fuzz-dir tools/miden-core-fuzz -- $(EXECUTION_PROOF_FUZZ_LIMITS) $(FUZZ_ARGS)

.PHONY: fuzz-signatures
fuzz-signatures: fuzz-seeds-crypto ## Run bounded Falcon signature and constructor fuzzing
	@$(FUZZ_CARGO) fuzz run signatures --release --fuzz-dir tools/miden-crypto-fuzz -- $(FUZZ_ARGS)

.PHONY: fuzz-all
fuzz-all: fuzz-seeds fuzz-seeds-crypto ## Run all fuzz targets (in sequence)
	FAILED=0; \
	$(FUZZ_CARGO) fuzz run sparse_mast_forest_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run mast_forest_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run mast_forest_serde_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run mast_forest_validate --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run mast_node_info --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run mast_forest_wire_view_new --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run basic_block_data --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run debug_info --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run program_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run program_serde_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run kernel_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run kernel_serde_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run stack_io_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run advice_map_serde_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run advice_inputs_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run operation_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run operation_serde_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run execution_proof_deserialize --release --fuzz-dir tools/miden-core-fuzz -- $(EXECUTION_PROOF_FUZZ_LIMITS) -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run execution_proof_serde_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run execution_witness_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run deferred_state_wire_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run package_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run package_semantic_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run project_toml_parse --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run project_load --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run project_assemble --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run event_handler_section_deserialize --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run wasm_handler_manifest --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	$(FUZZ_CARGO) fuzz run wasm_section_walk_differential --release --fuzz-dir tools/miden-core-fuzz -- -max_total_time=300 || FAILED=1; \
	for target in $(MIDEN_CRYPTO_FUZZ_TARGETS); do \
		$(FUZZ_CARGO) fuzz run $$target --release --fuzz-dir tools/miden-crypto-fuzz -- -max_total_time=300 || FAILED=1; \
	done; \
	for target in $(MIDEN_SERDE_UTILS_FUZZ_TARGETS); do \
		$(FUZZ_CARGO) fuzz run $$target --release --fuzz-dir tools/miden-serde-utils-fuzz -- -max_total_time=300 || FAILED=1; \
	done; \
	exit $$FAILED

.PHONY: fuzz-list
fuzz-list: ## List available fuzz targets in all standalone workspaces
	$(FUZZ_CARGO) fuzz list --fuzz-dir tools/miden-core-fuzz
	$(FUZZ_CARGO) fuzz list --fuzz-dir tools/miden-crypto-fuzz
	$(FUZZ_CARGO) fuzz list --fuzz-dir tools/miden-serde-utils-fuzz

.PHONY: fuzz-coverage
fuzz-coverage: ## Generate coverage report for fuzz targets
	$(FUZZ_CARGO) fuzz coverage mast_forest_deserialize --fuzz-dir tools/miden-core-fuzz
	$(FUZZ_CARGO) fuzz coverage mast_forest_validate --fuzz-dir tools/miden-core-fuzz

.PHONY: fuzz-seeds
fuzz-seeds: ## Generate core seed corpus files for fuzzing
	cargo test -p miden-core generate_fuzz_seeds -- --ignored --nocapture
	cargo test -p miden-mast-package generate_fuzz_seeds -- --ignored --nocapture
	cargo test -p miden-vm --features internal --test miden-cli generate_execution_witness_fuzz_seeds -- --ignored --nocapture

.PHONY: fuzz-seeds-crypto
fuzz-seeds-crypto: ## Generate crypto fuzz seed corpus
	cargo test -p miden-crypto --lib generate_fuzz_seeds -- --ignored --nocapture
