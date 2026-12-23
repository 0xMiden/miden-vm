//! Test-side adapter over the production recursive-verifier advice builder
//! (`miden_vm_stark::recursive`).
//!
//! The production builder produces the advice-stack stream, Merkle store, and advice map; the
//! test harness additionally needs the claim commitment on the operand stack and the proof stream
//! as `u64`s for `build_test!`. This module bundles those into [`VerifierData`] so the
//! recursive-verification tests drive the real MASM verifier over production-built advice.

use alloc::vec::Vec;

use miden_core::{
    Felt, Word,
    program::{ExecutionClaim, proof_request_key},
    proof::ExecutionProof,
};
use miden_vm_stark::recursive::RecursiveVerifierInputs;
pub use miden_vm_stark::recursive::RecursiveVerifierInputsError;

use crate::crypto::MerkleStore;

/// The advice inputs plus test operand-stack layout for one recursive verification.
///
/// `claim_advice` is retained for tests in which a consumer derives the commitment in-VM. The
/// verifier itself loads the authenticated claim preimage from the advice map.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct VerifierData {
    /// Canonical claim encoding used by tests that derive the commitment in-VM.
    pub claim_advice: Vec<u64>,
    /// Advice-stack values for a direct verifier call. Empty when the proof is request-addressed.
    pub proof_stream: Vec<u64>,
    pub store: MerkleStore,
    pub advice_map: Vec<(Word, Vec<Felt>)>,
    /// Commitment to the execution claim (the content address the proof is registered under).
    pub claim_commitment: Word,
}

impl VerifierData {
    /// Operand stack for `vm::verify_proof`: `[CLAIM_COMMITMENT]`.
    pub fn initial_stack(&self) -> [u64; 4] {
        self.claim_commitment
            .into_elements()
            .map(|felt| felt.as_canonical_u64())
    }

    /// The proof stream consumed by a direct verifier invocation.
    pub fn advice_stack(&self) -> &[u64] {
        &self.proof_stream
    }
}

/// Builds [`VerifierData`] for directly exercising the verifier in tests.
///
/// Production construction always creates a request package. This test adapter extracts that
/// package's proof stream back onto the advice stack so low-level verifier tests can invoke
/// `vm::verify_proof` without also exercising request lookup.
pub fn generate_advice_inputs(
    verifier_root: Word,
    proof: &ExecutionProof,
    claim: &ExecutionClaim,
) -> Result<VerifierData, RecursiveVerifierInputsError> {
    let inputs = RecursiveVerifierInputs::for_request(verifier_root, proof, claim)?;
    Ok(direct_verifier_data(verifier_root, inputs, claim))
}

/// Builds [`VerifierData`] for a direct verifier call from a request package that the caller
/// built, for example for a proof made with another grinding schedule.
///
/// `inputs` must be the package built for `verifier_root` and `claim`. The proof stream is looked
/// up under the request key of `verifier_root` and the package's claim commitment, and this
/// function panics if the package holds no stream under that key. The claim advice is taken from
/// `claim` as given, so a different claim would be paired with the package's commitment.
pub fn direct_verifier_data(
    verifier_root: Word,
    inputs: RecursiveVerifierInputs,
    claim: &ExecutionClaim,
) -> VerifierData {
    let mut data = verifier_data(inputs, claim);
    let request_key = proof_request_key(verifier_root, data.claim_commitment);
    let request_index = data
        .advice_map
        .iter()
        .position(|(key, _)| *key == request_key)
        .expect("production request package contains the proof stream");
    let (_, proof_stream) = data.advice_map.remove(request_index);
    data.proof_stream = proof_stream.iter().map(Felt::as_canonical_u64).collect();
    data
}

/// Builds [`VerifierData`] with the proof registered under the verifier and claim commitments.
pub fn generate_request_inputs(
    verifier_root: Word,
    proof: &ExecutionProof,
    claim: &ExecutionClaim,
) -> Result<VerifierData, RecursiveVerifierInputsError> {
    let inputs = RecursiveVerifierInputs::for_request(verifier_root, proof, claim)?;
    Ok(verifier_data(inputs, claim))
}

fn verifier_data(inputs: RecursiveVerifierInputs, claim: &ExecutionClaim) -> VerifierData {
    let (advice, claim_commitment) = inputs.into_parts();
    let (proof_stream, advice_map, store) = advice.into_parts();

    // The consumer's claim: the canonical 40-felt encoding. In a real protocol consumer these
    // fields are derived/held; here the test supplies the proof's own claim.
    let claim_advice: Vec<u64> = claim
        .to_elements()
        .iter()
        .map(Felt::as_canonical_u64)
        .collect();

    VerifierData {
        claim_advice,
        proof_stream: proof_stream.iter().map(Felt::as_canonical_u64).collect(),
        store,
        advice_map: advice_map
            .into_iter()
            .map(|(key, value)| (key, value.to_vec()))
            .collect(),
        claim_commitment,
    }
}
