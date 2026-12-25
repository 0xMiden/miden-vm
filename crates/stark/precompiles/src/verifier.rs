//! Native verification against an explicit precompile root.

use alloc::{vec, vec::Vec};

use miden_air::precompiles::{ChipletAir, ChipletMultiAir, policy, protocol};
use miden_core::{
    Felt,
    deferred::DeferredRoot,
    field::QuadFelt,
    proof::{HashFunction, MAX_STARK_PROOF_BYTES, StarkProof},
};
use miden_stark::{
    PreprocessedValidationError, StarkConfig, VerifierError, VerifierInstance, VerifierLimits,
    air::Statement,
    config::{blake3_256_config, keccak_config},
    lmcs::Lmcs as LmcsTrait,
    proof::{ProofDecodingError, ProofHeader},
    security::ProofSecurityParameters,
};
use serde::de::DeserializeOwned;

use crate::setup::{
    config::{PRECOMPILE_RELATION_DIGEST, eidos_config},
    security,
};

/// Verifies a precompile STARK against an explicit deferred root and returns its authenticated
/// security parameters.
///
/// The returned parameters include the largest chiplet trace height and the DEEP term count
/// implied by the commitment scheme's column alignment. The PCS parameters and commitment
/// collision resistance come from the configuration used to verify the proof.
pub fn verify_deferred(
    proof: &StarkProof,
    public_root: DeferredRoot,
) -> Result<ProofSecurityParameters, VerifyError> {
    verify_deferred_with_limits(
        proof,
        public_root,
        &VerifierLimits::Exact(policy::default_params()),
    )
}

/// Verify under explicit resource limits. The caller must check the returned security level.
pub fn verify_deferred_with_limits(
    proof: &StarkProof,
    public_root: DeferredRoot,
    limits: &VerifierLimits,
) -> Result<ProofSecurityParameters, VerifyError> {
    if proof.bytes().len() > MAX_STARK_PROOF_BYTES {
        return Err(VerifyError::ProofTooLarge {
            size: proof.bytes().len(),
            max: MAX_STARK_PROOF_BYTES,
        });
    }

    let header = ProofHeader::read(proof.bytes())?;
    let protocol = *header.params();
    if protocol.mode.is_blinded() {
        return Err(VerifierError::from(miden_stark::ShapeError::UnsupportedBlinding).into());
    }
    let params = limits.check::<Felt>(&protocol).map_err(VerifierError::from)?;
    if proof.hash_fn() != HashFunction::Eidos
        && (protocol.log_blowup != policy::LOG_BLOWUP
            || matches!(limits, VerifierLimits::Recursive))
    {
        return Err(VerifyError::UnsupportedProtocol);
    }
    match proof.hash_fn() {
        HashFunction::Blake3_256 => {
            let config = blake3_256_config(params, protocol.grinding, PRECOMPILE_RELATION_DIGEST);
            verify_stark_with_config(
                &config,
                proof.hash_fn(),
                protocol::PVM_BLAKE3_PREPROCESSED_COMMITMENT.into(),
                header,
                limits,
                public_root,
            )
        },
        HashFunction::Keccak => {
            let config = keccak_config(params, protocol.grinding, PRECOMPILE_RELATION_DIGEST);
            verify_stark_with_config(
                &config,
                proof.hash_fn(),
                protocol::PVM_KECCAK_PREPROCESSED_COMMITMENT.into(),
                header,
                limits,
                public_root,
            )
        },
        HashFunction::Eidos => {
            let config = eidos_config(params, protocol.grinding, PRECOMPILE_RELATION_DIGEST);
            verify_stark_with_config(
                &config,
                proof.hash_fn(),
                protocol::eidos_preprocessed_commitment(protocol.log_blowup)
                    .ok_or(VerifyError::UnsupportedProtocol)?
                    .into(),
                header,
                limits,
                public_root,
            )
        },
    }
}

type PreprocessedCommitment<SC> =
    <<SC as StarkConfig<Felt, QuadFelt>>::Lmcs as LmcsTrait>::Commitment;

fn verify_stark_with_config<SC>(
    config: &SC,
    hash_fn: HashFunction,
    preprocessed_commitment: PreprocessedCommitment<SC>,
    header: ProofHeader<'_>,
    limits: &VerifierLimits,
    public_root: DeferredRoot,
) -> Result<ProofSecurityParameters, VerifyError>
where
    SC: StarkConfig<Felt, QuadFelt>,
    <SC::Lmcs as LmcsTrait>::Commitment: DeserializeOwned,
{
    let statement = Statement::new(
        ChipletMultiAir::new(),
        vec![(ChipletAir::TRANSCRIPT_EVAL_INDEX, public_root.as_elements().to_vec())],
        Vec::new(),
    )
    .expect("chiplet statement inputs are valid");

    let proof = header.decode(limits, statement.airs().len())?;
    let verifier = VerifierInstance::new(config, &statement, Some(preprocessed_commitment))?
        .with_limits(*limits);
    let (_, verified) = verifier.verify(&proof)?;

    Ok(security::proof_security_parameters(
        &verified,
        config.lmcs().alignment(),
        hash_fn,
    ))
}

/// Why precompile STARK verification rejected a proof.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("unsupported precompile STARK protocol or preprocessing commitment")]
    UnsupportedProtocol,
    /// The serialized STARK proof bytes could not be decoded for the selected hash function.
    #[error("failed to deserialize STARK proof: {0}")]
    Deserialization(#[from] ProofDecodingError),
    /// The serialized STARK proof exceeds the verifier's byte size limit.
    #[error("STARK proof is too large: {size} bytes exceeds the {max} byte limit")]
    ProofTooLarge { size: usize, max: usize },
    /// The preprocessed commitment did not match the declared AIR columns and configuration.
    #[error(transparent)]
    Preprocessed(#[from] PreprocessedValidationError),
    /// The verifier rejected the proof.
    #[error(transparent)]
    Verifier(#[from] VerifierError),
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use miden_core::{Felt, Word, deferred::TRUE_DIGEST, proof::MAX_STARK_PROOF_BYTES};

    use super::*;

    fn fixture_root(text: &str) -> Word {
        let root: [Felt; 4] = text
            .split_ascii_whitespace()
            .map(|value| Felt::new_unchecked(value.parse().expect("root element must be a u64")))
            .collect::<Vec<_>>()
            .try_into()
            .expect("fixture root must contain four elements");
        Word::new(root)
    }

    #[test]
    fn rejects_pinned_old_eidos_proof() {
        let root = fixture_root(include_str!("../tests/fixtures/pvm_eidos_v0_31.root"));
        let proof = StarkProof::new(
            include_bytes!("../tests/fixtures/pvm_eidos_v0_31.bin").to_vec(),
            HashFunction::Eidos,
        );

        assert!(verify_deferred(&proof, root).is_err());
        assert!(verify_deferred(&proof, TRUE_DIGEST).is_err());
    }

    #[test]
    fn rejects_pinned_v0_35_eidos_proof() {
        let root = fixture_root(include_str!("../tests/fixtures/pvm_eidos_v0_35.root"));
        let proof = StarkProof::new(
            include_bytes!("../tests/fixtures/pvm_eidos_v0_35.bin").to_vec(),
            HashFunction::Eidos,
        );

        assert!(verify_deferred(&proof, root).is_err());
    }

    #[test]
    fn verifies_pinned_current_eidos_proof() {
        let root = fixture_root(include_str!("../tests/fixtures/pvm_eidos_v1_0.root"));
        let proof = StarkProof::new(
            include_bytes!("../tests/fixtures/pvm_eidos_v1_0.bin").to_vec(),
            HashFunction::Eidos,
        );

        verify_deferred(&proof, root).expect("current Eidos proof must verify");
        assert!(verify_deferred(&proof, TRUE_DIGEST).is_err());
    }

    #[test]
    fn verify_deferred_enforces_fixed_stark_proof_size_ceiling() {
        let proof = StarkProof::new(vec![0; MAX_STARK_PROOF_BYTES + 1], HashFunction::Blake3_256);

        assert!(matches!(
            verify_deferred(&proof, TRUE_DIGEST),
            Err(VerifyError::ProofTooLarge { size: _, max: MAX_STARK_PROOF_BYTES })
        ));
    }
}
