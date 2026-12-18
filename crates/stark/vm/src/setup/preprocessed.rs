//! Prover preprocessing for the fixed `And8` table.

use alloc::sync::Arc;

use miden_air::vm::MidenMultiAir;
use miden_core::{Felt, field::QuadFelt};
use miden_stark::{
    DomainError, Preprocessed, StarkConfig, air::Statement, prover::PreprocessedCache,
};

static CACHE: PreprocessedCache = PreprocessedCache::new();

/// Returns the `And8` table and its committed LDE tree for `config`.
///
/// # Errors
///
/// Returns an error if the table's LDE size exceeds the field or host domain limit.
pub(crate) fn setup<SC>(
    statement: &Statement<Felt, QuadFelt, MidenMultiAir>,
    config: &SC,
) -> Result<Arc<Preprocessed<Felt, SC::Lmcs>>, DomainError>
where
    SC: StarkConfig<Felt, QuadFelt> + 'static,
    Preprocessed<Felt, SC::Lmcs>: Send + Sync + 'static,
{
    Ok(CACHE
        .get(statement, config)?
        .expect("the VM declares And8 preprocessed columns"))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use miden_air::vm::{NUM_PUBLIC_VALUES, config};
    use miden_stark::{
        config::{blake3_256_config, keccak_config},
        pcs::PcsParams,
        recursive::advice::RECURSIVE_LOG_BLOWUPS,
    };

    use super::*;
    use crate::setup::config::eidos_config;

    const UPDATE_HINT: &str =
        "If the relation changed intentionally, update the pins and the verifier root.";

    #[test]
    fn preprocessed_commitments_match_the_pins() {
        let statement = test_statement();
        let preset = config::pcs_params();
        let grinding = config::grinding();
        let digest = config::RELATION_DIGEST;

        let blake3 = setup(&statement, &blake3_256_config(preset, grinding, digest)).unwrap();
        let keccak = setup(&statement, &keccak_config(preset, grinding, digest)).unwrap();
        assert_eq!(
            <[u8; 32]>::from(blake3.commitment()),
            config::BLAKE3_PREPROCESSED_COMMITMENT,
            "Blake3 preprocessed commitment is stale. {UPDATE_HINT}"
        );
        assert_eq!(
            <[u64; 4]>::from(keccak.commitment()),
            config::KECCAK_PREPROCESSED_COMMITMENT,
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
                config::eidos_preprocessed_commitment(log_blowup),
                "Eidos preprocessed commitment is stale at log blowup {log_blowup}. {UPDATE_HINT}"
            );
            #[cfg(feature = "std")]
            assert!(
                Arc::ptr_eq(&eidos, &setup(&statement, &config).unwrap()),
                "repeated VM preprocessing lookups at log blowup {log_blowup} must reuse the \
                 cached bundle"
            );
        }
    }

    fn test_statement() -> Statement<Felt, QuadFelt, MidenMultiAir> {
        let inputs = vec![Felt::ZERO; NUM_PUBLIC_VALUES];
        Statement::new(MidenMultiAir::new(), vec![(0, inputs)], vec![]).expect("valid VM statement")
    }
}
