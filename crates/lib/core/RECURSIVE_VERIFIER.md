# Recursive verifier design principles

The [VM](asm/sys/vm/mod.masm) and [PVM](asm/sys/pvm/mod.masm) entrypoints supply statements and
relation parameters to the [generic STARK verifier](asm/stark/verifier.masm). Its entry contract
defines the required state and five hooks: public inputs, auxiliary-boundary checks, OOD routing,
constraint evaluation, and DEEP queries.

## Share algorithms; specialize geometry

The generic STARK verifier owns the transcript and verification sequence and calls shared FRI
code. Shared `miden-ace` renderers generate the LogUp, OOD, constraint-evaluation, and DEEP hooks
from relation metadata. Widths, AIR counts, and message widths are compile-time inputs to these
algorithms. Generic MASM must not depend on `sys/vm` or `sys/pvm`.

Each relation has one generated row per supported log blowup. It contains the pinned preprocessed
commitment, the quotient's first shift and weight, and the preprocessed tree's index mask and depth.
The adapter calls `stark::utils::load_proof_parameters` to decode and store the proof's log blowup.
During `load_air_context`, it looks up and stores the corresponding row. A missing row fails
before the adapter calls `stark::verifier::verify`.

Relation adapters own statement encoding, trace-height checks, external LogUp boundary corrections,
and the meaning of canonical AIR indices. The common LogUp stage absorbs and weights the auxiliary
sums and asserts that their total plus the relation's boundary correction is zero. The common DEEP
reader hashes, folds, and authenticates each opened row using generated group parameters.

## Derive geometry from native definitions

The generators derive widths, quotient geometry, security metadata, and the ACE circuit from
captured native AIRs and protocol configuration. Cargo builds native evaluators and ACE streams
into `OUT_DIR`. Library builds assemble tracked MASM; regenerate it explicitly from these sources:

| Responsibility | Source |
|---|---|
| AIRs, statements, and bus-message definitions | [AIR source](../../air/source/src/) |
| Common hook renderers and templates | [miden-ace compiler](../../ace/src/compiler/) |
| VM parameters, ACE addresses, and shared FRI parameters | [VM generator](src/constraints_regen.rs) |
| PVM parameters, layout, and boundary instructions | [PVM generator and templates](../../stark/precompiles/src/recursive/) |

An AIR or statement change still requires reviewing the handwritten adapters: `mod.masm`,
`public_inputs.masm`, layout field aliases, and allocation extents in the memory audit. PVM boundary
changes also require reviewing the [fixed-message catalogue](../../air/source/src/precompiles/fixed.rs)
and its generator templates. Keep these dependencies explicit rather than duplicating derived counts.

All three native presets use FRI folding factor four. The ordinary VM and PVM cap the remainder
at 128 coefficients. The blinded VM allows 16 more, for a total of 144. Regeneration checks
that the workspace fits the layers and coefficients for every preset. Remainder sizes and
streaming counts are independent of LDE blowup. The generic verifier reads the log blowup
from the proof parameters. Each relation supplies the corresponding row of constants.

Both relations accept log blowups `b` from 3 through 6. Distinct constraints bound this range:

- Lower bound (`b >= 3`): the VM requires eight quotient chunks (`log_quotient_degree = 3`), and
  the proven estimator scales its LDR query rate relative to `b = 3`.
- Upper bound (`b <= 6`): `random_coin::init_seed` computes `lde_g^(2^b)` with `exp.u7`, which
  requires `2^b < 2^7`. The fast path for the proven estimator's cap also requires `b <= 6`.
- Joint domain limit (`h + b <= 32`): for maximum AIR log height `h`, the LDE needs a root of
  unity of order `2^(h + b)` in the Goldilocks field. `utils::validate_inputs` asserts this bound
  for both relations alongside each adapter's `LOG_HEIGHT_MAX` (29), limiting each AIR trace to
  `2^(32 - b)` rows. For blinded VM proofs, `vm::load_air_context` requires `h + b + 1 <= 32`
  because the native verifier reserves one extra domain bit for quotient evaluation.

The conjectured and proven estimators take the descriptor returned by the verifier. They check
`h + b <= 32` and cap blinded heights at 28. They rely on the VM verifier to enforce
the tighter blinded limit at log blowups above 3.
Their coefficients for each log blowup are written in `stark/security.masm`, and
`common_security_estimator_matches_native` compares them with the native values.

For a uniform schedule without auxiliary grinding, both estimators can skip the folds
when computing the cap. The lookup round contributes at most `117 - h` bits. A fold
contributes at least `124 - b - h` conjectured bits and `123 - b - h` bits under unique
decoding. Both meet the lookup bound for `b <= 6`. At `b = 7`, a first fold without grinding
can fall one bit below lookup under unique decoding.

Before widening the range, recheck each bound above and the proven estimator's unsigned
subtractions `E - U(2M + 1)` and `G - 3 * U(2M + 1)`, whose margins shrink as the list-size term
`(b - 2) / 2` and the `2b` fold loss grow. Each new blowup also needs a row in each relation's
blowup table and rate coefficients in both estimators. The agreement estimator below
reserves two bits for the log blowup. Widening the range requires revisiting the index
layout and regenerating the table.

## Enforce a minimum security level by agreement

Pass the descriptor returned by `vm::verify_proof` or `pvm::verify_proof` to the
estimator. To require at least 100 bits for this STARK, execute

```masm
exec.security::compute_finite_security_level
u32lt.100 assertz
```

The caller must also settle any deferred obligation returned by the VM verifier.

Loading `CoreLibrary` into the host registers the `stark::security::open_profile`
event handler. The estimator requests a profile using the proof shape and the two
packed proof parameters. The handler selects the best agreement count and supplies
the rank and Merkle path for that call.

MASM authenticates the selected row against a fixed root. The row gives the round
bounds before grinding and the query rate at one agreement count. MASM applies the
query count and grinding schedule from the verified descriptor. The native policy
maximizes the level over all admissible agreement counts, so a different valid
opening can only maintain or lower the result.

The 16-bit leaf index binds each row to a proof shape. From high to low, the fields are

| Bits | Value |
|---|---|
| 15..14 | Ordinary VM (0), blinded VM (1) or PVM (2) |
| 13..12 | Log blowup minus 3 |
| 11..8 | Maximum log height minus 16 |
| 7..0 | Zero-based rank among the shape's stored agreement counts, in increasing order |

The estimator derives the high byte from the descriptor. Each relation includes a
fixed lookup table of height `2^16`, so the maximum log height is at least 16.
A zero agreement marks an unused leaf and is rejected.

To reach `T` bits with `g` bits of query grinding, the queries must supply at least
`max(0, T - g)` bits. For each query count, the generator enumerates these requirements
from 0 to 126. As in the native search, it takes the largest agreement count meeting
each requirement. A count can be discarded if an earlier round falls short even with
maximum grinding. Among counts with the same integer scores for every earlier round,
the smallest gives the highest query rate. Keeping it preserves the best attainable level.

The lookup score is monotone in the number of kernel procedures. The generator checks
that both endpoints round down to the same score for each stored agreement, so every
kernel size can use the same VM row.

After changing the bounds or supported shapes, run `make regenerate-constraints` to
rebuild the host index, the MASM root and the descriptor checks from the AIR metadata.
Run `make check-constraints` to check these artifacts for drift.

## Give memory a clear owner and checked bounds

Each `verify_proof` call runs in a fresh execution context. Shared and relation-owned allocations
must be disjoint within that context; separate calls can reuse the same addresses.

The [shared layout](asm/stark/constants.masm) owns protocol state, lookup challenges, per-AIR
arrays, and OOD dispatch storage. Relation layouts own statement fields and boundary scratch.
Boundaries within the ACE input vector are generated from its native `InputLayout`. Import
addresses directly from their owning module. Derive OOD dispatch readers and writers from the
same scatter plan.

Fixed anchors leave ample room for circuit growth without moving unrelated state or query scratch.
The ACE challenge and query-row anchors are `12 * 2^20` felts apart; unused address space adds no
VM operations or trace rows. Keep allocation capacity separate from the live AIR count: shared
arrays reserve sixteen entries, while the proof-order encoding supports twelve AIRs because its
permutation tag must fit in a `u32`.

The [placement constructor](../../ace/src/compiler/masm_memory.rs) checks relation extents and
alignment against the shared anchors. The [memory audit](tests/stark_asserts/memory_layout.rs)
checks coverage and disjointness, alias bounds, and the full width of immediate memory accesses.
Documented gaps are not allocations. Dynamic addresses and streaming lengths also need bounds
established by geometry checks and procedure contracts, with execution tests covering their use.

Keep the memory map beside the constants. Sizes count base-field felts and ranges exclude their
upper endpoint; word accesses require four-felt alignment and streaming regions require eight.
Preserve the literal declarations and capacity-comment syntax identified there: generators read them.

## Preserve verification contracts

Procedure contracts should identify caller-owned stack values, memory inputs and outputs, and
scratch lifetimes. Explain non-obvious stack manipulations where they occur. When changing shared
code, check these protocol invariants in both relations:

- Required properties of advice-derived witnesses are enforced by AIR-constrained checks.
- Transcript observations and challenge draws match the native verifier.
- The proof-order maps sort AIRs by encoded height and AIR index. Each AIR receives its folding
  coefficient by commitment position and its selectors by original height. The transcript caches
  the lifted points and inverse generators while computing the accepted OOD point's power. Both
  relations read this table in canonical AIR order.
- Query values remain associated with their indices through DEEP and FRI. Every opened row is
  checked against its authenticated leaf digest, and final folds match remainder evaluations.

Native/MASM parity tests should compare intermediate values where acceptance alone could hide
an error. Rejection tests should identify the intended guard, so a later failure cannot conceal
missing authentication. For optimizations, report cycles per proof and all AIR row counts;
unchanged padded trace dimensions do not establish unchanged prover runtime.

## Review identity changes explicitly

Relation and ACE circuit digests are pinned in the
[VM configuration](../../air/generated/src/vm/config.rs) and
[PVM protocol](../../air/generated/src/precompiles/protocol.rs). The generators reject a
mismatch between the compiled digests and these pins.

The VM's `And8` and the PVM's `BytePairLut` have the same columns in the same order. Both
backends check their preprocessed commitments against the shared
[byte-pair commitments](../../air/generated/src/byte_pair_commitments.rs). The MASM blowup
tables embed only the Eidos commitments. If one changes, regenerate both tables and check
both verifier roots. Changes to Blake3 or Keccak commitments alone leave the roots unchanged.

An intentional relation change updates its pins as an explicit reviewable edit before MASM
regeneration. Check assembled verifier roots against [the root pins](../../../core/src/proof.rs)
and update those pins for intended root changes.

## Change and validate

Regenerate the affected relation from the repository root, or both for shared changes:

| Relation | Regenerate | Check freshness |
|---|---|---|
| VM, including shared FRI parameters | `make regenerate-constraints` | `make check-constraints` |
| PVM | `make regenerate-pvm-constants` | `make check-pvm-constants` |

Inspect generated values and instruction order. Update affected stack contracts, memory maps,
and audit extents. For MASM documentation or export changes, regenerate tracked documentation
with `MIDEN_BUILD_LIB_DOCS=1 cargo build -p miden-core-lib`; a second build should leave it unchanged.

Run relevant native/MASM parity, rejection, layout, and root-consistency tests. Before integration,
run the repository gates, which include the documentation build:

```sh
make format-check
make clippy
make test NEXTEST_PROFILE=ci
```
