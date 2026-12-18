//! Prover preprocessing for the fixed `BytePairLut` table.

use alloc::sync::Arc;

use miden_air::precompiles::ChipletMultiAir;
use miden_core::{Felt, field::QuadFelt};
use miden_stark::{
    DomainError, Preprocessed, StarkConfig, air::Statement, prover::PreprocessedCache,
};

static CACHE: PreprocessedCache = PreprocessedCache::new();

/// Returns the `BytePairLut` table and its committed LDE tree for `config`.
///
/// # Errors
///
/// Returns an error if the table's LDE size exceeds the field or host domain limit.
pub(crate) fn setup<SC>(
    statement: &Statement<Felt, QuadFelt, ChipletMultiAir>,
    config: &SC,
) -> Result<Arc<Preprocessed<Felt, SC::Lmcs>>, DomainError>
where
    SC: StarkConfig<Felt, QuadFelt> + 'static,
    Preprocessed<Felt, SC::Lmcs>: Send + Sync + 'static,
{
    Ok(CACHE
        .get(statement, config)?
        .expect("the chiplet stack declares BytePairLut preprocessed columns"))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use miden_air::precompiles::{
        ChipletAir,
        policy::{precompile_grinding, precompile_pcs_params},
        protocol,
    };
    use miden_stark::{
        air::BaseAir,
        config::{blake3_256_config, keccak_config},
        pcs::PcsParams,
        recursive::advice::RECURSIVE_LOG_BLOWUPS,
    };

    use super::*;
    use crate::setup::config::{PRECOMPILE_RELATION_DIGEST, eidos_config};

    const UPDATE_HINT: &str =
        "If the relation changed intentionally, update the pins and the verifier root.";

    #[test]
    fn preprocessed_commitments_match_the_pins() {
        let statement = test_statement();
        let preset = precompile_pcs_params();
        let grinding = precompile_grinding();
        let digest = PRECOMPILE_RELATION_DIGEST;

        let blake3 = setup(&statement, &blake3_256_config(preset, grinding, digest)).unwrap();
        let keccak = setup(&statement, &keccak_config(preset, grinding, digest)).unwrap();
        assert_eq!(
            <[u8; 32]>::from(blake3.commitment()),
            protocol::PVM_BLAKE3_PREPROCESSED_COMMITMENT,
            "Blake3 preprocessed commitment is stale. {UPDATE_HINT}"
        );
        assert_eq!(
            <[u64; 4]>::from(keccak.commitment()),
            protocol::PVM_KECCAK_PREPROCESSED_COMMITMENT,
            "Keccak preprocessed commitment is stale. {UPDATE_HINT}"
        );

        for log_blowup in RECURSIVE_LOG_BLOWUPS {
            let params = PcsParams::new(
                log_blowup,
                preset.log_folding_arity(),
                preset.log_final_degree(),
                preset.num_queries(),
            )
            .expect("valid PCS parameters");
            let config = eidos_config(params, grinding, digest);
            let eidos = setup(&statement, &config).unwrap();
            assert_eq!(
                Some(<[u64; 4]>::from(eidos.commitment())),
                protocol::eidos_preprocessed_commitment(log_blowup),
                "Eidos preprocessed commitment is stale at log blowup {log_blowup}. {UPDATE_HINT}"
            );
            #[cfg(feature = "std")]
            assert!(
                Arc::ptr_eq(&eidos, &setup(&statement, &config).unwrap()),
                "repeated PVM preprocessing lookups at log blowup {log_blowup} must reuse the \
                 cached bundle"
            );
        }
    }

    fn test_statement() -> Statement<Felt, QuadFelt, ChipletMultiAir> {
        let inputs = vec![Felt::ZERO; ChipletAir::TRANSCRIPT_EVAL.num_public_values()];
        Statement::new(
            ChipletMultiAir::new(),
            vec![(ChipletAir::TRANSCRIPT_EVAL_INDEX, inputs)],
            vec![],
        )
        .expect("valid chiplet statement")
    }
}
