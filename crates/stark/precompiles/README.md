# miden-precompiles-stark

STARK proving, verification, runtime setup, and recursive advice for the Miden precompile
relation. Authored AIRs live in `miden_air_definitions::precompiles`; `miden_air::precompiles`
supplies production evaluators, geometry, embedded ACE instructions, and the identity pins consumed
by the recursive verifier.

Native verification is available with `default-features = false` and requires neither `std` nor
prover implementation dependencies. The default `std` feature exposes
`recursive::PvmRecursiveVerifierInputs`, which adapts Eidos proofs for the in-VM PVM verifier.
Neither path symbolically captures AIRs at runtime.

Enable `prover` for `prover::prove_precompiles(Vec<PrecompileWitness>, HashFunction)` and its
variants that accept explicit work limits and memory budgets. Witnesses are prepared and admitted
independently, then combined in a proving session that shares repeated computations.
Root order and repetitions are preserved, and empty batches or batches above `MAX_PRECOMPILE_ROOTS`
are rejected. The memory budget bounds conservative reservations for preparation and session
construction, then the modelled proving peak before trace allocation.

`verifier::verify_deferred` checks a proof with the default parameters against an aggregate
root. For other supported parameters, use `verifier::verify_deferred_with_parameters` and
enforce a minimum on the returned security parameters. In both cases the caller checks
that the batch covers the execution's precompile root.

The native verifier and recursive adapter read preprocessed
commitments from `miden_air::precompiles::protocol`. The `setup` module supplies configuration
factories, the preprocessing cache and PVM security parameters. Proving uses the shared
`miden_stark::memory` estimator.

The `fixture-tools` feature enables the `pvm-proof-fixture` binary for regenerating and checking
the proof fixture.

The `constants-tools` feature enables the PVM MASM parameter and artifact generator. See
[Maintaining recursive-verifier MASM](../../lib/core/RECURSIVE_VERIFIER.md) for source ownership
and regeneration commands.

Generic configuration factories and transcript observation come from `miden_stark::config`.
`miden_air::precompiles::policy` defines the default PVM parameters.
`setup::config::eidos_config` supplies the PVM transcript domain.
