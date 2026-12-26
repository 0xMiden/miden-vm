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
The adapter calls `stark::utils::load_proof_parameters` to validate and store the protocol.
During `load_air_context`, it looks up and stores the corresponding row. A missing row fails
before the adapter calls `stark::verifier::verify`.

Relation adapters own statement encoding, trace-height checks, external LogUp boundary corrections,
and the meaning of canonical AIR indices. The common LogUp stage absorbs and weights the auxiliary
sums and asserts that their total plus the relation's boundary correction is zero. The common DEEP
reader hashes, folds, and authenticates each opened row using generated group parameters.

## Commit the verified parameters

The [recursive encoder](../../stark/core/src/recursive/params.rs) and
[MASM types](asm/stark/types.masm) share this layout, one felt per scalar.

| Offsets | Fields in memory order |
| --- | --- |
| 0–3 | Log blowup, log folding arity, log final degree, query count |
| 4–7 | Auxiliary, composition, OOD and DEEP grinding difficulties |
| 8–11 | Query and uniform folding difficulties, explicit flag, schedule length |
| 12–23 | Eleven explicit difficulties followed by the mode tag |
| 24–27 | Extra coefficients, salt width, log capacity, hash function |
| 28–31 | Field bits in Q16, collision resistance, OOD points, lookup boundary terms |
| 32–35 | Composed constraints, maximum degree, quotient chunks, maximum combination |
| 36–39 | Raw DEEP terms, maximum message width, lookup fractions per row, reserved zero |

The first 24 felts arrive on the advice stack. The verifier checks the mode and geometry,
derives the encoded capacity, and fills the remaining fields from the relation and
authenticated kernel. A separate cursor traverses the immutable schedule. After successful
verification, [security_params](asm/stark/security_params.masm) hashes the full record
under `SECURITY_DESCRIPTOR` version 3 and publishes it with `adv.insert_mem`. The VM returns
the digest above the deferred root. The PVM returns the digest alone.

The [native transcript](../../stark/core/README.md#transcript-and-grinding) uses a different
order. The first Eidos block pairs the relation digest with the preprocessing commitment.
The second contains the AIR count, mode, masking parameters and first four record fields.
Then the VM observes the claim commitment and deferred root, or the PVM observes its root.
Both observe original heights and the main commitment before the first difficulty and
witness. The transcript binds every active difficulty at its challenge and the fold
declaration and unused suffix immediately before query grinding.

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
  requires `2^b < 2^7`, and the conjectured fast path omits fold checks only while `b <= 6`.
- Joint domain limit (`h + b <= 32`): for maximum AIR log height `h`, the LDE needs a root of
  unity of order `2^(h + b)` in the Goldilocks field. `utils::validate_inputs` asserts this bound
  for both relations alongside each adapter's `LOG_HEIGHT_MAX` (29), limiting each AIR trace to
  `2^(32 - b)` rows. A blinded VM proof also requires `h <= 28` because its quotient
  evaluation needs a root of order `2^(h + 4)`.

Both security estimators grade log blowups 3 through 6 and assert `h + b <= 32` on the descriptor.
Their coefficients for each log blowup are written in `stark/security.masm`, and
`common_security_estimator_matches_native` compares them with the native values.

For a uniform schedule without auxiliary grinding, the conjectured estimator skips the folds.
The lookup round contributes at most `117 - h` bits. Every fold contributes at least
`123 - b - h` bits, which meets the lookup bound for `b <= 6`. At `b = 7`, the first fold
without grinding can score one bit below the lookup round.

Before widening the range, recheck each bound above and the proven estimator's unsigned
subtractions `E - U(2M + 1)` and `G - 3 * U(2M + 1)`, whose margins shrink as the list-size term
`(b - 2) / 2` and the `2b` fold loss grow. Each new blowup also needs a row in each relation's
blowup table and rate coefficients in both estimators.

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

Relation digests, ACE circuit digests, and preprocessed commitments are pinned in the native
[VM configuration](../../air/generated/src/vm/config.rs) and
[PVM protocol](../../air/generated/src/precompiles/protocol.rs). The generators compare compiled
circuit and relation digests with these pins and fail on a mismatch. They copy the preprocessed
commitments into the blowup tables. Each backend checks the pins against the commitments its
prover builds from the fixed tables.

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
