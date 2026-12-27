//! Proving for the precompile multi-AIR relation.

use alloc::{vec, vec::Vec};

use miden_air::precompiles::{ChipletAir, ChipletMultiAir};
#[cfg(test)]
use miden_core::utils::RowMajorMatrix;
use miden_core::{
    Felt,
    field::QuadFelt,
    proof::{HashFunction, StarkProof},
};
#[cfg(test)]
use miden_stark::check_constraints;
use miden_stark::{
    Preprocessed, ProverError, StarkConfig,
    air::{ProverStatement, Statement},
    config::{blake3_256_config, keccak_config},
    lmcs::Lmcs as LmcsTrait,
};

use super::SessionTraces;
#[cfg(test)]
use crate::setup::config::test_challenger;
use crate::{
    prover::ProveError,
    setup::{
        config::{PRECOMPILE_RELATION_DIGEST, eidos_config},
        preprocessed,
    },
};

impl SessionTraces {
    fn statement(&self) -> Statement<Felt, QuadFelt, ChipletMultiAir> {
        Statement::new(
            ChipletMultiAir::new(),
            vec![(ChipletAir::TRANSCRIPT_EVAL_INDEX, self.air_inputs())],
            Vec::new(),
        )
        .expect("chiplet statement inputs are valid")
    }

    /// Checks each AIR and the cross-chiplet assertion with the lightweight test configuration.
    #[cfg(test)]
    pub(crate) fn check(&self) {
        let mains: Vec<RowMajorMatrix<Felt>> = self.mains().into_iter().cloned().collect();
        let statement =
            ProverStatement::new(self.statement(), mains).expect("chiplet trace shapes are valid");
        check_constraints(&statement, test_challenger());
    }

    #[cfg(test)]
    pub(crate) fn prove_stark(self, hash_fn: HashFunction) -> Result<StarkProof, ProveError> {
        self.prove_stark_with_parameters(hash_fn, &crate::default_params())
    }

    /// Proves all chiplets with the supplied PCS parameters and grinding schedule.
    #[tracing::instrument(
        target = "miden::vm::prove",
        level = "trace",
        name = "prove_stark",
        skip_all
    )]
    pub(crate) fn prove_stark_with_parameters(
        self,
        hash_fn: HashFunction,
        protocol: &miden_stark::ProtocolParams,
    ) -> Result<StarkProof, ProveError> {
        let digest = PRECOMPILE_RELATION_DIGEST;
        match hash_fn {
            HashFunction::Blake3_256 => {
                self.prove_stark_with_config(&blake3_256_config(digest), protocol, hash_fn)
            },
            HashFunction::Keccak => {
                self.prove_stark_with_config(&keccak_config(digest), protocol, hash_fn)
            },
            HashFunction::Eidos => {
                self.prove_stark_with_config(&eidos_config(digest), protocol, hash_fn)
            },
        }
    }

    fn prove_stark_with_config<SC>(
        self,
        config: &SC,
        protocol: &miden_stark::ProtocolParams,
        hash_fn: HashFunction,
    ) -> Result<StarkProof, ProveError>
    where
        SC: StarkConfig<Felt, QuadFelt> + 'static,
        <SC::Lmcs as LmcsTrait>::Commitment: miden_stark::proof::WireCommitment,
        Preprocessed<Felt, SC::Lmcs>: Send + Sync + 'static,
    {
        let prover_statement = ProverStatement::new(self.statement(), self.into_mains())
            .expect("chiplet trace shapes are valid");
        prover_statement
            .check_lde_domain(protocol.log_blowup)
            .map_err(ProverError::from)?;
        let preprocessed =
            preprocessed::setup(config, protocol.log_blowup).map_err(ProverError::from)?;
        let (output, _statement) =
            miden_stark::prove(config, protocol, prover_statement, Some(&preprocessed))?;

        let proof_bytes = output.proof.to_bytes()?;
        Ok(StarkProof::new(proof_bytes, hash_fn))
    }
}
