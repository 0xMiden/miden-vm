---
title: "Verifying proofs in MASM"
sidebar_position: 9
---

# Verifying proofs in MASM

## Verifier contracts

`C` is the commitment to the execution claim (program, kernel, input stack, output stack)
and `D` is its deferred root. `S` commits to the verified security parameters. Each occupies one word.

| Procedure | Input stack | Output stack |
| --- | --- | --- |
| `sys::vm::verify_proof` | `[C, ...]` | `[S, D, ...]` |
| `sys::pvm::request_proof` | `[D, ...]` | `[D, ...]` |
| `sys::pvm::verify_proof` | `[D, ...]` | `[S, ...]` |
| `stark::security::compute_conjectured_security_level` | `[S, ...]` | `[level, ...]` |
| `stark::security::compute_proven_security_level` | `[S, ...]` | `[level, ...]` |

Both verifiers consume Eidos proof data from the advice stack. The VM verifier accepts
blinded proofs only when `D = TRUE_DIGEST`. The PVM verifier accepts ordinary proofs only.
Both accept log blowups `b` from 3 through 6 (blowup factors 8 through 64). The maximum
trace height is `2^(32 - b)` rows, with a further limit of `2^28` rows for blinded VM proofs.

`D = TRUE_DIGEST` (`[0, 0, 0, 0]`) means the execution left no deferred work,
so no PVM proof is needed.
Otherwise, to fully close verification we need to settle `D` or explicitly propagate it as an obligation for a later verifier.

## Checking proof security

Both verifiers publish 40 felts in the advice map under `S`. Pass the returned word
directly to either estimator. It checks the entry length, authenticates every field
against `S`, validates the encoding and returns the level in bits. The entry remains
available for repeated use.

```masm
exec.vm::verify_proof                 # [S, D, ...]
dupw
exec.security::compute_conjectured_security_level
u32lt.MIN_CONJECTURED_BITS assertz    # [S, D, ...]
exec.security::compute_proven_security_level
u32lt.MIN_PROVEN_BITS assertz          # [D, ...]
```

Use the commitment returned by successful verification when enforcing a security policy.
Anyone can commit to hypothetical parameters. Two distinct claims with the same security
parameters have the same `S`. Continue to check the claim and settle the deferred root
separately.

The recursive proof stream starts with 24 felts. An explicit schedule lists up to eleven
fold difficulties, covers every fold and has zeroes after its declared length. A uniform
schedule sets the explicit flag, length and all schedule slots to zero. Ordinary proofs use
mode 0. Blinded VM proofs use mode 2, 16 extra coefficients at the ordinary cap of 128,
and salt width 4. With a remainder of 64 ordinary coefficients the verifier allows eight extra.

When migrating, regenerate v3 proofs with the v4 prover and rebuild request packages with
the new verifier roots. The outer execution format remains at version 2. Replace callers
that copy or discard three descriptor words with a single `dupw` or `dropw`. Native code
can derive the same word with `ProofSecurityParameters::recursive_commitment()`.

For blinded proofs both estimators account for the larger FRI remainder and add one
mask term to the raw `num_deep_terms`. The proven estimator also accounts for both
openings in the blinded query rates and the higher degree of the out-of-domain identity.

Check the returned bit count against your required minimum security target for each proof.
The proven estimator selects the stronger complete
unique- or list-decoding bound, rounded conservatively to whole bits. It retains the hash and
Fiat-Shamir assumptions, including Eidos pseudorandomness. For its out-of-domain bound, the
proven estimator allows up to eight quotient chunks and constraint degree nine at every
supported blowup. These bounds cover both relations and, together with conservative rounding,
can give a lower level than the native proven estimate. Estimation is optional. Each estimator
has its own root, which lets hosts identify the proven estimator with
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
