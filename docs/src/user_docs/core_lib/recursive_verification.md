---
title: "Verifying proofs in MASM"
sidebar_position: 9
---

# Verifying proofs in MASM

## Verifier contracts

`C` is the commitment to the execution claim (program, kernel, input stack, output stack),
`D` is its deferred root, and `S` is the commitment to the verified security descriptor.
Each commitment and root occupies one word.

| Procedure | Input stack | Output stack |
| --- | --- | --- |
| `sys::vm::verify_proof` | `[C, ...]` | `[S, D, ...]` |
| `sys::pvm::request_proof` | `[D, ...]` | `[D, ...]` |
| `sys::pvm::verify_proof` | `[D, ...]` | `[S, ...]` |
| `stark::security::compute_conjectured_security_level` | `[S, ...]` | `[level, ...]` |
| `stark::security::compute_proven_security_level` | `[S, ...]` | `[level, ...]` |

Both verifiers consume Eidos proof data from the advice stack. The VM verifier accepts
blinded proofs only when `D = TRUE_DIGEST`. The PVM verifier accepts ordinary proofs only.

`D = TRUE_DIGEST` (`[0, 0, 0, 0]`) means the execution left no deferred work,
so no PVM proof is needed.
Otherwise, to fully close verification we need to settle `D` or explicitly propagate it as an obligation for a later verifier.

## Checking proof security

Both verifiers publish a `SecurityDescriptor` in the advice map under its versioned Eidos
commitment `S`. Version 2 commits all 32 felts, including the zero padding. The first 24 felts
form a `ProofParameters` record in STARK transcript order.

| Felt offsets | Contents |
| --- | --- |
| 0–3 | `num_queries`, `query_pow_bits`, `deep_pow_bits`, `folding_pow_bits` |
| 4–7 | `log_blowup`, `log_final_degree`, `folding_arity`, `explicit_schedule` |
| 8–11 | `auxiliary_pow_bits`, `composition_pow_bits`, `ood_pow_bits`, `schedule_len` |
| 12–23 | `schedule_and_slack` |
| 24–27 | `num_composed_constraints`, `max_constraint_degree`, `num_deep_terms`, `max_message_width` |
| 28–31 | `num_lookup_boundary_terms`, `lookup_fractions_per_row`, `log_max_height`, `layout` |

The suffix starts with one difficulty per explicit folding round. Blinded proofs append
`extra_final_coefficients` and `salt_width` in that order, then complete the Eidos block with zeros.
The recursive verifiers currently support uniform folding only, so `explicit_schedule` and
`schedule_len` are zero. Ordinary proofs absorb 12 parameter felts. Blinded proofs absorb
16, including the suffix word `[16, 4, 0, 0]`. The first felt allows 16 extra coefficients
at the ordinary FRI remainder cap of 128. If folding leaves only 64 ordinary coefficients,
the verifier allows eight extra coefficients. The second felt specifies four salt elements
per private commitment leaf at either length.

To inspect the fields directly, pass `[S, dst, ...]` to `stark::security_descriptor::open`.
Reserve 32 writable felts at an address divisible by eight. The procedure authenticates the
record against `S` as it writes it. Use the digest returned by a successful verifier invocation.

In Rust, derive the same commitment and advice-map value from a successful native verification.
For a PVM proof, use the outcome's `precompile_security_parameters()` when present.

```rust,ignore
use miden_stark::recursive::SecurityDescriptor;

let outcome = verifier.verify(&claim, &proof)?;
let descriptor = SecurityDescriptor::try_from(outcome.vm_security_parameters())?;
let entry = (descriptor.commitment(), descriptor.to_elements().to_vec());
```

Conversion checks compatibility with the recursive verifier. It cannot authenticate
parameters constructed independently of verification.

Pass the returned `S` directly to the estimator. It authenticates all 32 felts and checks
the supported layouts, grinding modes, and arithmetic bounds. It relies on the verifier to
set the FRI geometry, uniform schedule length, extra coefficient count, salt width, and padding.
A caller-supplied digest alone cannot establish that a proof was verified.

Both estimators accept ordinary proofs (layout 0) and blinded MVM proofs (layout 2).
For blinded proofs they charge the larger FRI remainder and the extra DEEP batching term.
The proven estimator also accounts for both openings in the blinded query rates and
the higher degree of the out-of-domain identity.
Check the returned bit count against your required minimum security target for each proof.
The proven estimator selects the stronger complete
unique- or list-decoding bound, rounded conservatively to whole bits. It retains the hash and
Fiat-Shamir assumptions, including Eidos pseudorandomness. Because the descriptor omits the
quotient-chunk count, the MASM estimate conservatively uses the verifier's maximum of eight
chunks and constraint degree nine. Its arithmetic bounds can also make it slightly lower than
the native proven estimate. Estimation is optional and does not change either verifier's
root. Hosts can identify the proven estimator with
`miden_core_lib::proven_security_estimator_root()`.
Remember that the weakest proof limits the security of the whole.

## Example: settle a deferred execution

This example uses an `ExecutionProof` named `proof` with an ordinary Eidos VM proof
and a nonzero deferred root. The corresponding `ExecutionClaim` is named `claim`.

```rust
use miden_core_lib::CoreLibrary;
use miden_processor::StackInputs;
use miden_vm_stark::recursive::RecursiveVerifierInputs;

let core_lib = CoreLibrary::default();
let inputs = RecursiveVerifierInputs::for_request(
    core_lib.vm_recursive_verifier_root(),
    &proof,
    &claim,
)?;
let (advice_inputs, claim_commitment) = inputs.into_parts();
let stack_inputs = StackInputs::new(claim_commitment.as_elements())?;
```

The adapter stores the MVM proof under `proof_request_key(verifier_root, claim_commitment)` and
supplies the claim preimage, kernel procedure list, and advice data. MASM derives the same key
with `procref.vm::verify_proof` and takes `claim_commitment` as public input. If `proof` includes
a PVM proof, supply it through the separate PVM request described below.

This example enforces 96 bits of conjectured security. To enforce proven security, call
`compute_proven_security_level` at both estimation sites and choose the application's required
proven threshold; the same proof generally has a lower proven bound.

```masm title="settle_deferred.masm"
use miden::core::sys
use miden::core::stark::security
use miden::core::sys::pvm
use miden::core::sys::vm

const MIN_SECURITY_BITS = 96

begin
    # Keep C for verify_proof while fetching the proof from advice.
    dupw
    procref.vm::verify_proof exec.sys::build_proof_request_key
    adv.push_mapval dropw
    exec.vm::verify_proof
    # => [S, D, ...]

    exec.security::compute_conjectured_security_level
    # => [level, D, ...]
    u32lt.MIN_SECURITY_BITS assertz.err="MVM proof security is below the required minimum"
    # => [D, ...]

    # Request a proof for the root returned by the MVM verifier.
    exec.pvm::request_proof
    exec.pvm::verify_proof
    # => [S, ...]

    exec.security::compute_conjectured_security_level
    u32lt.MIN_SECURITY_BITS assertz.err="PVM proof security is below the required minimum"
end
```

## Supplying the PVM proof

`pvm::request_proof` emits a `miden_core_lib::PVM_PROOF_REQUEST_EVENT_NAME` event. A `Host::on_event`
handler supplies the PVM proof and may await its generation or retrieval. The core library
provides no default handler.

At the event, the operand stack is `[event_id, VERIFIER_ROOT, D, ...]`. The handler then checks that `VERIFIER_ROOT` matches the PVM verifier your host supports, then obtains
a PVM proof for `D` compatible with `VERIFIER_ROOT`. Generating it requires the original execution's deferred witness data.

Package `pvm_proof` with `PvmRecursiveVerifierInputs::for_request`, which uses
`pvm_proof.aggregate_root()` for the request key. For a single execution and hence for a single root, `pvm_proof.roots` is
`[D]`. Return the advice map and Merkle nodes from the event handler:

```rust
use miden_precompiles_stark::recursive::PvmRecursiveVerifierInputs;
use miden_processor::advice::AdviceMutation;

let package = PvmRecursiveVerifierInputs::for_request(verifier_root, &pvm_proof)?;
let (advice, _) = package.into_parts();
let (_, advice_map, store) = advice.into_parts();

Ok(vec![
    AdviceMutation::extend_map(advice_map),
    AdviceMutation::extend_merkle_store(store.inner_nodes()),
])
```

`request_proof` loads advice under `proof_request_key(verifier_root, D)`. The PVM verifier checks
the proof against `D` returned by the MVM verifier.

For proof generation and the event handler, see the
[settlement integration test](https://github.com/0xMiden/miden-vm/blob/next/crates/lib/core/tests/stark/pvm_settlement.rs).

## Example: batch N executions

`verify_batch` in the [MASM batcher](https://github.com/0xMiden/miden-vm/blob/next/crates/lib/core/tests/stark/pvm_settlement/batch.masm)
accepts a caller-provided buffer and an even runtime count from 2 through `MAX_CLAIMS` (4).
The [Rust example](https://github.com/0xMiden/miden-vm/blob/next/crates/lib/core/tests/stark/pvm_settlement/batch.rs)
uses two ECDSA executions as transaction stand-ins but this is generalisable in a straightforward manner to N transactions.

`CLAIMS_COMMITMENT` is the hash of the ordered claim commitments `[C1, ..., CN]`. The
example exposes `[N, CLAIMS_COMMITMENT]` as public inputs and supplies the list and MVM proofs
through advice. MASM checks the list's hash before verifying the claims.

### Combining the deferred roots

Skip TRUE roots and use the first nonzero root unchanged. Append subsequent roots in claim order
using AND nodes. For `[A, TRUE, B, A]`, the folded root is:

```text
D = digest(AND(digest(AND(A, B)), A))
```

Order and repeated nonzero roots are preserved. Each AND node compresses its two child digests
with Eidos under `DEFERRED_AND_FRAME`, matching `miden_core::deferred::fold_deferred_root`.

### Proving the combined work

Before executing the batcher, collect the singleton witnesses carried by
`PrecompileStatus::Deferred` in claim order, including repeats. Prove this nonempty vector and
merge its packaged verifier advice into the batch inputs:

```rust
let pvm_proof = prover.prove_precompiles(witnesses)?;
let package = PvmRecursiveVerifierInputs::for_request(
    core_lib.pvm_recursive_verifier_root(),
    &pvm_proof,
)?;
let (pvm_advice, _) = package.into_parts();
batch_advice.extend(pvm_advice);
```

The prover imports and evaluates the witnesses, folds their roots into `D`, and proves the
combined work. The batcher independently computes `D` from the verified MVM proofs and fetches
the prepared proof through its request key:

```masm
# => [D, ...]
dupw procref.pvm::verify_proof exec.sys::build_proof_request_key
adv.push_mapval dropw
# => [D, ...]; the proof stream is staged for pvm::verify_proof.
```

Batch execution uses a regular host; it does not request proof generation through an event.

The resulting `PrecompileProof` contains one STARK proof for `roots = [A, B, A]`. Its `aggregate_root()`
recomputes `D` from the metadata. The batcher verifies the PVM proof against `D`, which it computed
from the deferred roots returned by the MVM verifiers, and checks the proof's security level.

If all roots are TRUE, skip precompile proving and loading a PVM proof.

### Proving the batcher

After settlement, the batcher's MVM proof has no deferred work. Its claim includes
`[N, CLAIMS_COMMITMENT]` as public inputs, identifying the ordered batch it settles.

For the meaning and composition of deferred roots, see
[deferred proof obligations](../../design/deferred/semantics.md#proof-obligations-and-composition).
