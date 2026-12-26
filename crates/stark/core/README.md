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
- `g`: canonical coset shift for size `N * B`, a power of `F::GENERATOR`.
- `D`: quotient-domain blowup, derived per AIR from its constraint degree; the batch value is the max over AIRs.
- `gJ`: quotient-domain coset (size `N * D`).
- `gK`: PCS/LDE coset (size `N * B`, where `B` is the FRI blowup).
- `z`: global out-of-domain point sampled once.
- `z_next = z * omega_H`: "next row" point for max height.

When referring to LMCS, a *tree index* means a bit-reversed leaf index.

## Liftable AIR Assumption

Ordinary and blinded proofs both rely on liftability. LMCS makes shorter
traces indistinguishable from explicit repetition at the common height.
Satisfying the lifted relation must imply the statement at the original trace
heights, including its public auxiliary claims.

The obligation also applies to a single AIR when masking requires extra rows.
One way to discharge it is to extract one original-height block and show that
closing its last row onto its own first row preserves the constraints and
public auxiliary claims. See the mathematical background in the [prover](src/prover/README.md#mathematical-background)
and [verifier](src/verifier/README.md#mathematical-background) guides for the lifting argument.

Every implementation of [`LiftedAir`](src/air/contracts.rs), including a custom
AIR, must justify liftability. The verifier cannot infer it from the proof shape.
The [VM argument](../vm/README.md#restricting-the-lifted-relation-to-original-blocks)
shows how block extraction works for the VM AIRs.

## Proving modes

The prover chooses a `ProtocolParams` value. Use `ProofMode::Clear` with
`miden_stark::prove(&config, &params, witness, setup)`. For blinded proving, set
`params.mode` to `ProofMode::Blinded { extra_final_coefficients, salt_width }` and
call `miden_stark::prove_zk(&config, &params, witness, setup, &mut rng)`. The extra
count is a `NonZeroU32`. The width counts independent base-field elements per private
leaf. A width of zero keeps polynomial masking and skips leaf salting. The blinded
VM preset uses four elements.

The prover derives the mask budget from the query count and extension degree.
Both modes use the original trace matrices to construct auxiliary rows.

### Miden proof encoding

The versioned payload lets a verifier recover the protocol without a separate copy
of the prover settings. The outer execution proof still uses transport format 2.
Regenerate version 3 proofs and older proofs with legacy layout tags 0 and 2,
including standalone precompile proofs. The new transcript changes challenges
and invalidates earlier proofs.

| Bytes in wire order | Contents |
| --- | --- |
| 0–4 | Inner version 4, mode (0 ordinary or 2 blinded), log blowup, log folding arity, log final degree |
| 5–8 | Query count as a little-endian `u32` |
| 9–13 | Auxiliary, composition, OOD, DEEP and query difficulties |
| 14 | Uniform fold difficulty in `0..=31` or `0x80 + n` for an explicit schedule |
| Next `n` bytes for explicit folding | All fold difficulties in order, including unused entries and trailing zeroes |
| Next 5 bytes for blinded mode | Extra coefficients as a little-endian `u32` and one byte of salt width |
| Body | Original log heights in instance order, field elements and commitments, each vector prefixed by a little-endian `u64` count |

`ProofHeader::read` reads the bounded prefix without allocating the body. Its fields
are untrusted. Select the preprocessing commitment from the trusted relation, hash
and blowup. Pass the header and limits to `VerifierInstance::verify_encoded`. It
decodes with the statement's AIR count, checks vector lengths and exact byte consumption,
then verifies the proof. The codec accepts only fixed-width Miden commitments (32 bytes).
For in-memory proofs, `VerifierInstance::verify` rechecks the current limits. Both paths
derive the largest encoded height and commitment order from the AIRs and original heights.
The proof carries neither a preprocessing root nor a separate capacity.

### Blinded polynomial bounds

Let `C = 2^log_final_degree` be the ordinary remainder cap and
`E` the configured extra coefficient count at that cap. For a repeated trace of height
`m`, the prover reserves up to `floor(m E / C)` extra coefficients. If folding leaves
`t` ordinary coefficients, both parties compute the final length as `t + ceil(t E / C)`.
For example, with `C = 128` and `E = 16`, a remainder of 64 becomes 72 and 128 becomes 144.

A blinded prover interpolates the original rows, spaces coefficients in the native
polynomial, and adds a mask vanishing on the repeated-row subgroup. The constraint evaluator uses
the original heights for public columns and the repeated-row subgroup for
vanishing and successor rotation. Correlated masks preserve quotient
reconstruction. The PCS authenticates any private salts and a query-only
DEEP mask. FRI checks the resulting composition. Public auxiliary claims
remain visible. See the [VM
profile](../vm/README.md#native-blinded-proofs).

## Protocol Summary

The steps below describe the ordinary path and the shared round order.

### Prover (`prove`)

1. **Validate and bind instance shape** — Validate runtime inputs, absorb the relation digest,
   optional trusted setup root and geometry, then call `Statement::observe` to bind the
   public inputs and original log heights in instance order.
2. **Commit main traces** — Evaluate each trace on its lifted coset in bit-reversed
   order, build the LMCS tree and send its root.
3. **Sample randomness** — Grind, then squeeze auxiliary randomness from the Fiat-Shamir
   channel. Build auxiliary traces and check external assertions in instance
   order. Commit the traces and send public auxiliary values in proof order.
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
8. **Sample OOD point z** — Grind, then rejection-sample a nonzero point outside H
   and the LDE coset.
9. **Open via PCS** — Delegate to the internal `pcs` modules.

### Verifier (`VerifierInstance::verify`)

1. **Validate and bind instance shape** — Validate proof heights against the
   AIRs, including their fixed preprocessing heights. Observe the same relation digest,
   trusted setup root when present, geometry, statement and original log heights as the prover.
2. **Receive trace commitments** — Read the main root, check the grinding witness, sample auxiliary
   randomness, then read the auxiliary root and public auxiliary values.
3. **Re-derive challenges** — Check the composition witness and sample `alpha` and
   `beta`. Read the quotient root, check the OOD witness and sample `z` via Fiat-Shamir.
4. **Verify PCS openings** — At `[z, z_next]` where `z_next = z * omega_H`.
5. **Evaluate constraints at OOD** — For each AIR at the lifted OOD point
   `y_j = z^{r_j}`: compute selectors, evaluate periodic polynomials,
   fold constraints with alpha, accumulate with beta.
6. **Evaluate external assertions** — Call `Statement::eval_external`
   once over the global view (challenges, aux values, log heights); each
   returned EF value must equal zero.
7. **Reconstruct Q(z)** — Barycentric interpolation over the D quotient
   chunks.
8. **Check identity** — `accumulated == Q(z) * Z_H(z)`.
9. **Finalize the transcript** — Reject trailing data, then return the digest and `VerifierParams`.

Use `verified.protocol()` and `verified.log_capacity()` together when estimating security.
Capacity is the largest encoded trace height before LDE expansion. For example, if the
largest original trace has 16 rows and masking requires repeating one trace to 64 rows,
`log_capacity()` returns 6. Structured parsing with `StarkProof::from_data` returns a
digest for replay comparisons. Only full verification yields `VerifierParams`.

## Transcript and grinding

The challenger starts in a versioned domain. After the relation digest and optional setup
commitment, both parties absorb eight geometry fields in order.

```text
num_airs, mode, extra_final_coefficients, salt_width,
log_blowup, log_folding_arity, log_final_degree, num_queries
```

Ordinary proofs set both masking fields to zero. The VM observes the execution claim
commitment and deferred root. The PVM observes the aggregate deferred root. Both follow
these values with each original log height in instance order and the main commitment.
Other relations retain their own statement encoding. The protocol inserts no padding
between these observations.

A `GrindingSchedule` specifies difficulties from 0 through 31 before auxiliary,
constraint-composition, OOD, DEEP, FRI folding and query sampling. At each site absorb the
difficulty first, then the proof's witness. For a positive difficulty, check the low bits
of the next sample before drawing the challenge. For zero, require a zero witness, absorb
both zeros and skip the work sample.

The proof header declares a uniform folding difficulty or up to 63 explicit difficulties.
An explicit schedule must cover every fold. For an initial LDE domain of size `N` and
folding arity `a`, entry `i` applies to a domain of size `N / a^i`, starting at `i = 0`.
Each active difficulty is observed after its layer commitment. After the remainder and
before the query difficulty, absorb `[0, uniform_difficulty]` or
`[1, declared_length, ...unused_entries]`. This preserves the schedule kind, explicitly
empty lists and trailing zeros. Only active folds contribute to the security estimate.

## Math Sketch

### Multi-Trace Lifting

Each trace j has height `n_j = N / r_j` where `r_j` is a power-of-two
lift ratio. The committed polynomial is `p_j(X^{r_j})`, so opening the LMCS
commitment at `z` yields `p_j(z^{r_j})`. The coset shift for trace j
is `g^{r_j}` where g is the canonical shift of the largest LDE coset.

### Constraint Folding

For a single trace, the verifier folds constraints `C_0, C_1, ...` via Horner
accumulation:

```
folded = (...((C_0 * alpha + C_1) * alpha + C_2)...) * alpha + C_k
```

This avoids precomputing alpha powers and does not require knowing the
constraint count ahead of time. The prover discovers the constraint layout
in AIR emission order and precomputes the corresponding powers of `alpha`.
It can then batch base and extension constraints separately while assigning
the same weight `alpha^(k - i)` to each constraint `C_i`.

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
Evaluating the blocks as a polynomial in `X^N` at each node
`a_t = g^N * omega_S^t`, where `omega_S` has order D, gives the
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
- **Batched constraint folding** — Decomposing the powers of `alpha` into
  base-field coordinates keeps base constraints in packed base-field arithmetic
  until the final sum.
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
| `prover::prove` | Prove one or more AIR instances |
| `prover::prove_zk` | Prove with fresh trace and quotient masks, optional leaf salts and a DEEP mask |
| `ProverStatement` | Validated proving input: a `Statement` plus per-AIR main witness traces in instance order |
| `Statement` | A `MultiAir` plus validated per-proof caller inputs (`air_inputs`, optional `aux_inputs`) |
| `MultiAir` | Trusted statement definition: AIR instances, cross-AIR assertions, and statement observation hooks |
| `VerifierInstance::verify` | Verify a multi-trace proof and return its digest and authenticated parameters |
| `ProtocolParams` | PCS geometry, mode, query count and complete grinding schedule |
| `VerifierLimits` | Exact protocol, recursive bounds or caller-supplied native limits |
| `VerifierParams` | Verified protocol settings and log capacity |
| `MultiAir::eval_external` | Cross-AIR assertion hook: returns assertion expression values to be checked for zero (default: no assertions) |
| `Statement::air_inputs` | Public-input vectors in AIR instance order; only AIRs with no public inputs may be omitted |
| `Statement::new` | Accepts per-AIR public inputs and auxiliary public inputs for cross-AIR assertions |
| `StarkProof` | Structured parse-only view of the proof; `log_trace_heights()` exposes instance-order heights and `air_order()` exposes the derived proof-order mapping |
| `StarkConfig` | LMCS, DFT and relation-seeded challenger |
| `pcs` | Structured PCS sub-proof types (DEEP / FRI) for inspection and error matching |

## Modules

| Path | Purpose |
|------|---------|
| `src/config.rs` | STARK configuration and Miden transcript initialization |
| `src/grinding.rs` | STARK and PCS grinding difficulties, including per-fold schedules |
| `src/params.rs` | Protocol parameters and their Fiat-Shamir encoding |
| `src/domain.rs` | `TwoAdicSubgroup`, `TwoAdicCoset`, `LiftedDomain` — the domain hierarchy, quotient reconstruction, `log_quotient_degree`, `DomainError` (incl. the `log_quotient_degree ≤ log_blowup` compat bound) |
| `src/selectors.rs` | `Selectors<T>` — generic container for row selectors |
| `src/shape.rs` | Native heights, quotient grids and aggregate degree bound |
| `src/prover/mod.rs` | `prove` and `prove_zk` — orchestration and protocol flow |
| `src/prover/lde.rs` | Per-coset LDE and extra current/next samples |
| `src/prover/commit.rs` | `Committed` — LDE, bit-reverse, LMCS tree construction |
| `src/prover/constraints/` | Constraint evaluation (SIMD) and layout discovery |
| `src/prover/periodic.rs` | `PeriodicLde` — precomputed periodic column LDEs |
| `src/prover/quotient.rs` | Native quotient interpolation, coefficient lifting, and commitment |
| `src/verifier/mod.rs` | `verify` — orchestration and identity check |
| `src/verifier/constraints.rs` | `ConstraintFolder` — OOD constraint evaluation |
| `src/verifier/periodic.rs` | `PeriodicPolys` — polynomial coefficients for OOD evaluation |
| `src/proof.rs` | `StarkProofData`, `StarkProof` — wire artifact and structured parse-only view |
| `src/order.rs` | `TraceShape` validates original heights against the AIRs and exposes them in instance order to both `MultiAir` hooks. `CommitmentOrder` maps private proof positions to AIRs by encoded height and AIR index. `PreprocessedOrder` maps fixed tables to AIRs using the heights declared by the AIRs. |
| `src/debug.rs` | `check_constraints` (row-by-row), structural assertion (`assert_prover_setup`) over `miden_stark::air::debug::assert_multi_air_valid` |

## Conventions & Assumptions

- **AIR ordering** — Private commitment order sorts by encoded height,
  breaking ties by AIR index. Each statement derives the fixed table order once
  from the declared preprocessing heights, breaking ties by AIR index.
  The caller binds the AIR list into the Fiat–Shamir challenger.
- **Power-of-two heights** — All trace heights are powers of two and at least 2 rows.
- **Bit-reversed storage** — Committed LDE matrices are in bit-reversed order.
- **Quotient degree** — Derived per AIR from symbolic constraint-degree analysis
  (`log_quotient_degree`); the proof uses the max over AIRs. Degree-2 AIRs are
  valid and use the protocol's minimum quotient chunk count. Each AIR must
  satisfy `log_quotient_degree(air) ≤ log_blowup`.
- **Transcript ordering** — In both layouts, `Statement::observe` calls `MultiAir::observe`
  for the public inputs and appends the original log heights in instance order before
  the first private commitment. The geometry block already binds the AIR count.
- **Extension field discipline** — Main trace and preprocessed data stay in
  the base field. Auxiliary columns, challenges, alpha powers, quotient chunks
  and the accumulator use the extension field.
- **Periodic columns** — Column periods must be powers of two and divide the
  trace height. The prover repeats columns to the maximum period for batch interpolation.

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
