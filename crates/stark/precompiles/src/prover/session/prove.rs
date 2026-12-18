//! Proving for the precompile multi-AIR relation.

use alloc::{vec, vec::Vec};

use miden_air::precompiles::{
    ChipletAir, ChipletMultiAir,
    policy::{precompile_grinding, precompile_pcs_params},
};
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
    Preprocessed, ProverError, ProverInstance, StarkConfig,
    air::{ProverStatement, Statement},
    config::{blake3_256_config, keccak_config, protocol_challenger},
    grinding::GrindingSchedule,
    lmcs::Lmcs as LmcsTrait,
    pcs::PcsParams,
    proof::{StarkOutput, StarkProofData},
};
use serde::Serialize;
use serde_wincode::SerdeCompat;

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

    /// Proves the whole chiplet stack with the requested hash function.
    #[tracing::instrument(
        target = "miden::vm::prove",
        level = "trace",
        name = "prove_stark",
        skip_all
    )]
    pub(crate) fn prove_stark(self, hash_fn: HashFunction) -> Result<StarkProof, ProveError> {
        self.prove_stark_with_parameters(hash_fn, precompile_pcs_params(), precompile_grinding())
    }

    /// Proves all chiplets with the supplied PCS parameters and grinding schedule.
    pub(crate) fn prove_stark_with_parameters(
        self,
        hash_fn: HashFunction,
        params: PcsParams,
        grinding: GrindingSchedule,
    ) -> Result<StarkProof, ProveError> {
        let digest = PRECOMPILE_RELATION_DIGEST;
        match hash_fn {
            HashFunction::Blake3_256 => {
                self.prove_stark_with_config(&blake3_256_config(params, grinding, digest), hash_fn)
            },
            HashFunction::Keccak => {
                self.prove_stark_with_config(&keccak_config(params, grinding, digest), hash_fn)
            },
            HashFunction::Eidos => {
                self.prove_stark_with_config(&eidos_config(params, grinding, digest), hash_fn)
            },
        }
    }

    fn prove_stark_with_config<SC>(
        self,
        config: &SC,
        hash_fn: HashFunction,
    ) -> Result<StarkProof, ProveError>
    where
        SC: StarkConfig<Felt, QuadFelt> + 'static,
        <SC::Lmcs as LmcsTrait>::Commitment: Serialize,
        Preprocessed<Felt, SC::Lmcs>: Send + Sync + 'static,
    {
        let prover_statement = ProverStatement::new(self.statement(), self.into_mains())
            .expect("chiplet trace shapes are valid");
        prover_statement
            .check_lde_domain(config.pcs().log_blowup())
            .map_err(ProverError::from)?;
        let preprocessed =
            preprocessed::setup(prover_statement.statement(), config).map_err(ProverError::from)?;
        let challenger = protocol_challenger(config);

        let (output, _statement): (StarkOutput<Felt, QuadFelt, SC>, _) =
            ProverInstance::new(config, prover_statement, Some(&preprocessed))?
                .prove(challenger)?;

        let proof_encoding_config = wincode::config::Configuration::default();
        let proof_bytes = <SerdeCompat<StarkProofData<Felt, QuadFelt, SC>> as wincode::config::Serialize<
            _,
        >>::serialize(&output.proof, proof_encoding_config)?;
        Ok(StarkProof::new(proof_bytes, hash_fn))
    }
}
