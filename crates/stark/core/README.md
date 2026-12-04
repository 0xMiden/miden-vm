# Lifted STARK Protocol

Multi-trace STARK prover and verifier using LMCS commitments, DEEP quotient
batching, and lifted FRI for low-degree testing.

This README is protocol-level documentation (intended for maintainers and
reviewers). Per-module API details live in `src/prover/README.md` and
`src/verifier/README.md`.

## Overview

This crate owns shared AIR contracts, transcript channels, LogUp lookup support,
configuration factories, common MASM advice encoding, and the lifted STARK prover and
verifier. Production AIR owns relation-specific PCS presets and protocol versions; relation
backends construct configurations with the corresponding transcript domains.

```
miden-stark              ← this crate
├── src/prover/                    ← Proving: trace commitment, constraint evaluation, quotient construction
├── src/verifier/                  ← Verification: OOD check, quotient reconstruction, transcript canonicality
├── src/pcs/                       ← PCS (DEEP + FRI)
├── src/lmcs/                      ← Merkle commitments with lifting
├── src/air/                       ← AIR contracts, statements, and symbolic analysis
├── src/transcript/                ← Fiat-Shamir channels
├── src/lookup/                    ← Generic LogUp mechanisms
├── src/recursive/                 ← Shared MASM proof payloads, Merkle advice, and request packaging
└── src/config/                    ← Shared hash configurations and transcript initialization
```

The system supports **multiple traces of different power-of-two heights of at
least 2 rows**. Shorter traces are virtually lifted to the maximum height via
LMCS upsampling, so the PCS and verifier operate on a single uniform view.

## Notation

- `N = 2^n`: maximum trace height across all traces in a proof.
- `n_j`: height of trace `j`.
- `r_j = N / n_j`: lift ratio (a power of two).
- `H`: two-adic subgroup of size `N` with generator `omega_H`.
- `g`: multiplicative coset shift (`F::GENERATOR` by convention).
- `D`: quotient-domain blowup, derived per AIR from its constraint degree; the batch value is the max over AIRs.
- `gJ`: quotient-domain coset (size `N * D`).
- `gK`: PCS/LDE coset (size `N * B`, where `B` is the FRI blowup).
- `z`: global out-of-domain point sampled once.
- `z_next = z * omega_H`: "next row" point for max height.

When referring to LMCS, a *tree index* means a bit-reversed leaf index.

## Liftable AIR Assumption

LMCS makes shorter traces indistinguishable from explicit repetition at height
`N`. This is safe only if the AIR constraints are compatible with that lifted
view.

Informally, an AIR is "liftable" if transition constraints do not rely on the
wrap-around row (last -> first) unless that behavior is explicitly constrained.
See the "Mathematical background" in `src/prover/README.md` and
`src/verifier/README.md` for a deeper discussion and sufficient conditions.

## Proving modes

Call `miden_stark::prove(&config, witness, setup, challenger)` for an ordinary
proof. A supported configuration can also supply
`config.with_zk(&mut rng)` as the first argument. The prover derives the
per-column mask budget from the configured query count and the extension degree.
It uses the original trace matrices to construct auxiliary rows in both modes.

The payload carries a layout tag, the global log height before LDE expansion,
original heights, and a private commitment permutation. Ordinary proofs use tag 0.
Blinded proofs use tag 1 for a doubled domain or tag 2 for positive rate slack.
With tag 2, both parties derive the coefficient bound from the height, fold
schedule and transcript-bound slack. The final polynomial can have a
non-power-of-two length. A blinded prover interpolates
the original rows, spaces coefficients in the native polynomial, and adds a
mask vanishing on the repeated-row subgroup. The constraint evaluator uses
the original heights for public columns and the repeated-row subgroup for
vanishing and successor rotation. After quotient reconstruction is arranged
with masked chunks, the PCS authenticates the private salts and a query-only
DEEP mask. The existing FRI checks the resulting composition. See the [VM
profile](../vm/README.md#native-blinded-proofs).

## Protocol Summary

The steps below describe the ordinary path and the shared round order.

### Prover (`prove`)

1. **Validate and bind instance shape** — Validate runtime inputs, call
   `Statement::observe`, then observe the instance count and log trace heights
   in instance order.
2. **Commit main traces** — Evaluate each trace on its lifted coset in bit-reversed
   order, build the LMCS tree and send its root.
3. **Sample randomness** — Grind, then squeeze auxiliary randomness from the Fiat-Shamir
   channel. Build and commit auxiliary traces.
4. **Sample challenges** — Grind, then sample `alpha` (constraint folding) and `beta`
   (cross-trace accumulation).
5. **Evaluate per-AIR quotients** — For each trace in ascending height order,
   evaluate AIR constraints on that AIR's native quotient domain using
   SIMD-packed arithmetic and divide by its trace vanishing polynomial.
   Produces Q_j per trace.
6. **Accumulate quotients** — Interpolate each quotient on its native grid and add
   its weighted coefficients at the lifted indices.
7. **Commit quotient** — Compute the residues of Q on the D reconstruction cosets,
   evaluate the resulting chunks on the LDE domain and commit via LMCS.
8. **Sample OOD point z** — Grind, then rejection-sample outside H and the LDE
   coset.
9. **Open via PCS** — Delegate to the internal `pcs` modules.

### Verifier (`verify`)

1. **Validate and bind instance shape** — Validate proof heights against the
   AIRs, including their fixed preprocessing heights, call `Statement::observe`, then
   observe the instance count and log trace heights in instance order.
2. **Receive commitments** — Main, auxiliary, and quotient roots from transcript.
3. **Re-derive challenges** — Check grinding witnesses and derive the same challenges via Fiat-Shamir.
4. **Verify PCS openings** — At `[z, z_next]` where `z_next = z * omega_H`.
5. **Reconstruct Q(z)** — Barycentric interpolation over the D quotient
   chunks.
6. **Evaluate constraints at OOD** — For each AIR at the lifted OOD point
   `y_j = z^{r_j}`: compute selectors, evaluate periodic polynomials,
   fold constraints with alpha, accumulate with beta.
7. **Evaluate external assertions** — Call `Statement::eval_external`
   once over the global view (challenges, aux values, log heights); each
   returned EF value must equal zero.
8. **Check identity** — `accumulated == Q(z) * Z_H(z)`.
9. **Ensure transcript is fully consumed** — Canonicality enforcement.

## Grinding

A `GrindingSchedule` sets the proof-of-work difficulty before the auxiliary challenges, the
constraint-composition challenges, the OOD point, the two DEEP challenges, each FRI fold, and
query sampling. Each difficulty is in `0..=31`. For a Miden configuration, initialize the
prover's and verifier's transcripts with `protocol_challenger(&config)`. It binds the PCS
geometry and grinding schedule before the statement.

FRI grinding can be uniform or use an explicit schedule of at most 63 entries, starting at the
first fold. The schedule must cover the proof's fold count, derived from its trace height,
folding arity, and remainder cap. The transcript binds whether the schedule is explicit, its
length, and all entries. Only active folds require work and contribute to the security estimate.
For an initial LDE domain of size `N` and folding arity `a`, entry `i` applies to a domain of
size `N / a^i`, starting at `i = 0`.

The proof carries one base-field witness for each of these sampling steps. At difficulty zero,
the witness must be zero and the challenger leaves it unabsorbed. At positive difficulty, the
challenger absorbs the witness and checks the resulting sample against the configured difficulty.

## Math Sketch

### Multi-Trace Lifting

Each trace j has height `n_j = n_max / r_j` where `r_j` is a power-of-two
lift ratio. The committed polynomial is `p_j(X^{r_j})`, so opening the LMCS
commitment at `z` yields `p_j(z^{r_j})`. The coset shift for trace j
is `g^{r_j}` where g is the multiplicative generator.

### Constraint Folding

For a single trace, constraints `C_0, C_1, ...` are folded via Horner
accumulation:

```
folded = (...((C_0 * alpha + C_1) * alpha + C_2)...) * alpha + C_k
```

This avoids precomputing alpha powers and does not require knowing the
constraint count ahead of time.

### Cross-Trace Accumulation

For AIR `j` in commitment order, divide the folded numerator by its trace
vanishing polynomial on the native quotient coset. Interpolating there gives
the coefficients of `Q_j`. With `k` AIRs, native height `n_j` and batch height
`N`, the combined polynomial is

```
Q(X) = sum_j beta^(k - 1 - j) * Q_j(X^(N/n_j))
```

Coefficient `i` of `Q_j` contributes directly to index `i * (N/n_j)` of the
accumulator. This avoids extending each quotient to the maximum degree grid.

### Quotient Decomposition

For ordinary proofs, split Q into D consecutive blocks of N coefficients.
Evaluating the blocks as a polynomial in `X^N` at each node `a_t` gives the
degree-below-N residue on the corresponding reconstruction coset.

```
Q(X) = sum_j X^(j*N) * B_j(X)
q_t(X) = Q(X) mod (X^N - a_t) = sum_j a_t^j * B_j(X)
```

The prover commits evaluations of each `q_t` over the LDE domain. The
verifier reconstructs `Q(z)` from `q_t(z)` via barycentric
interpolation:

```
Q(z) = (sum_t w_t * q_t(z)) / (sum_t w_t)
    where w_t = omega_S^t / (u - omega_S^t),  u = (z/g)^N
```

### Virtual OOD Point

For a trace with lift ratio `r_j`, the effective OOD evaluation point is
`y_j = z^{r_j}`. The verifier evaluates selectors and periodic polynomials
at `y_j`, and the opened trace values already correspond to `p_j(y_j)`.

## Optimizations

- **SIMD constraint evaluation** — Constraints are evaluated on `PackedVal::WIDTH`
  points simultaneously. Main trace stays in base field; only auxiliary columns
  use extension field arithmetic.
- **Horner folding** — Constraint accumulation via `acc = acc * alpha + C_i`
  avoids precomputing and storing alpha powers.
- **Per-coset FFT** — Evaluate each coset independently, writing its rows
  directly in the bit-reversed order used by the commitment.
- **Periodic vanishing exploit** — On each AIR's quotient coset `gJ_j`,
  `Z_{H_j}(x)` takes only `D_j` distinct values; batch inverse computes those
  once.
- **Zero-copy quotient domain** — `split_rows().bit_reverse_rows()` gives a
  natural-order view of committed LDE data without copying.
- **Efficient periodic columns** — Only `max_period * blowup` LDE values
  stored per periodic table; accessed via modular indexing.
- **Parallel execution** — Rayon parallelism throughout constraint evaluation
  and per-AIR quotient division (gated by `concurrent` feature).

## Entry Points

| Item | Purpose |
|------|---------|
| `ProverInstance::prove` | Prove one or more AIR instances |
| `ProverStatement` | Validated proving input: a `Statement` plus per-AIR main witness traces in instance order |
| `Statement` | A `MultiAir` plus validated per-proof caller inputs (`air_inputs`, optional `aux_inputs`) |
| `MultiAir` | Trusted statement definition: AIR instances, cross-AIR assertions, and statement observation hooks |
| `VerifierInstance::verify` | Verify a multi-trace proof |
| `MultiAir::eval_external` | Cross-AIR assertion hook: returns assertion expression values to be checked for zero (default: no assertions) |
| `Statement::air_inputs` | Public-input vectors in AIR instance order; only AIRs with no public inputs may be omitted |
| `Statement::aux_inputs` | Auxiliary public inputs consumed only by `eval_external` (empty unless provided) |
| `StarkProof` | Structured parse-only view of the proof; `log_trace_heights()` exposes instance-order heights and `air_order()` exposes the derived proof-order mapping |
| `StarkConfig` | PCS geometry, grinding schedule, LMCS, DFT, and challenger |
| `pcs` | Structured PCS sub-proof types (DEEP / FRI) for inspection and error matching |

## Modules

| Path | Purpose |
|------|---------|
| `src/config.rs` | STARK configuration and Miden transcript initialization |
| `src/grinding.rs` | STARK and PCS grinding difficulties, including per-fold schedules |
| `src/domain.rs` | `TwoAdicSubgroup`, `TwoAdicCoset`, `LiftedDomain` — the domain hierarchy; `log_quotient_degree`, `DomainError` (incl. the `log_quotient_degree ≤ log_blowup` compat bound) |
| `src/selectors.rs` | `Selectors<T>` — generic container for row selectors |
| `src/prover/mod.rs` | `prove` — orchestration and protocol flow |
| `src/prover/commit.rs` | `Committed` — LDE, bit-reverse, LMCS tree construction |
| `src/prover/constraints/` | Constraint evaluation (SIMD) and layout discovery |
| `src/prover/periodic.rs` | `PeriodicLde` — precomputed periodic column LDEs |
| `src/prover/quotient.rs` | Native quotient interpolation, coefficient lifting, and commitment |
| `src/verifier/mod.rs` | `verify` — orchestration and identity check |
| `src/verifier/constraints.rs` | `ConstraintFolder` — OOD constraint evaluation, quotient reconstruction |
| `src/verifier/periodic.rs` | `PeriodicPolys` — polynomial coefficients for OOD evaluation |
| `src/proof.rs` | `StarkProofData`, `StarkProof` — wire artifact and structured parse-only view |
| `src/order.rs` | public `ShapeError` plus the crate-internal instance↔proof ordering helper; `TraceOrder` construction validates the proof's log heights against the AIRs |
| `src/debug.rs` | `check_constraints` (row-by-row), structural assertion (`assert_prover_setup`) over `miden_stark::air::debug::assert_multi_air_valid` |

## Conventions & Assumptions

- **AIR ordering** — Private commitment order sorts by native coefficient
  capacity, breaking ties by AIR index. Public setup keeps original-height order.
  The caller binds the AIR list into the Fiat–Shamir challenger.
- **Power-of-two heights** — All trace heights are powers of two and at least 2 rows.
- **Bit-reversed storage** — All evaluation matrices are in bit-reversed order.
- **Quotient degree** — Derived per AIR from symbolic constraint-degree analysis
  (`log_quotient_degree`); the proof uses the max over AIRs. Degree-2 AIRs are
  valid and use the protocol's minimum quotient chunk count. Each AIR must
  satisfy `log_quotient_degree(air) ≤ log_blowup`.
- **Transcript ordering** — `Statement::observe` absorbs statement-owned inputs;
  prover and verifier then observe the instance count and original heights in
  statement order. The canonical ordinary layout derives capacity and order
  from those heights. Blinded and excess-capacity proofs also absorb their
  layout tag, capacity and commitment order before the first root.
- **Extension field discipline** — Main trace and preprocessed data stay in
  the base field. Only auxiliary columns, challenges, alpha powers, and the
  accumulator use the extension field.
- **Periodic columns** — Column periods must be powers of two and divide the
  trace height. Columns are grouped by period for batch interpolation.

## Tests

The end-to-end unit-test suite lives in `src/testing/`. For external tests and benchmarks, the
`testing` feature exposes the hash configurations and example AIRs used by the full test and
benchmark matrix:

- **`test_tiny_air.rs`** — `TinyAir` exercising single-trace, multi-trace
  (same and different heights), periodic columns, and malformed transcript
  rejection.
- **`test_external_assertions.rs`** — `MultiAir::eval_external` and `aux_inputs`.
- **`test_multi_aux_alignment.rs`** — aux-trace alignment across multiple AIRs.
- **`test_per_air_degree.rs`** — per-AIR quotient degrees.

Run with:
```bash
cargo test -p miden-stark --features testing
```

## Security

Audits should start with `SECURITY.md` at the workspace root for transcript
ordering, lifting correctness, constraint identity, and critical paths.

## License

Dual-licensed under MIT and Apache-2.0 at the workspace root.
