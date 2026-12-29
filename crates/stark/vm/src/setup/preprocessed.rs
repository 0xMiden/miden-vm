//! Prover preprocessing for the fixed `And8` table.

use alloc::sync::Arc;

use miden_air::vm::MidenMultiAir;
use miden_core::{Felt, field::QuadFelt};
use miden_stark::{DomainError, Preprocessed, StarkConfig, prover::PreprocessedCache};

static CACHE: PreprocessedCache = PreprocessedCache::new();

/// Returns the `And8` table and its committed LDE tree for `config`.
///
/// # Errors
///
/// Returns an error if the table's LDE size exceeds the field or host domain limit.
pub(crate) fn setup<SC>(config: &SC) -> Result<Arc<Preprocessed<Felt, SC::Lmcs>>, DomainError>
where
    SC: StarkConfig<Felt, QuadFelt> + 'static,
    Preprocessed<Felt, SC::Lmcs>: Send + Sync + 'static,
{
    Ok(CACHE
        .get(&MidenMultiAir::new(), config)?
        .expect("the VM declares And8 preprocessed columns"))
}

#[cfg(test)]
mod tests {
    use miden_air::vm::config;
    use miden_stark::{
        config::{blake3_256_config, keccak_config},
        pcs::PcsParams,
    };

    use super::*;
    use crate::setup::config::eidos_config;

    const COMMITMENT_HINT: &str =
        "Check the shared commitments in crates/air/generated/src/byte_pair_commitments.rs.";

    #[test]
    fn preprocessed_commitments_match_the_pins() {
        let preset = config::pcs_params();
        let grinding = config::grinding();
        let digest = config::RELATION_DIGEST;

        let air = MidenMultiAir::new();
        for log_blowup in 3..=6 {
            let params = PcsParams::new(
                log_blowup,
                preset.log_folding_arity(),
                preset.log_final_degree(),
                preset.num_queries(),
            )
            .expect("valid PCS parameters");

            let blake3 = blake3_256_config(params, grinding, digest);
            let commitment = Preprocessed::build(&air, &blake3).unwrap().commitment();
            assert_eq!(
                Some(<[u8; 32]>::from(commitment)),
                config::blake3_preprocessed_commitment(log_blowup),
                "Blake3 commitment at log blowup {log_blowup}. {COMMITMENT_HINT}"
            );

            let keccak = keccak_config(params, grinding, digest);
            let commitment = Preprocessed::build(&air, &keccak).unwrap().commitment();
            assert_eq!(
                Some(<[u64; 4]>::from(commitment)),
                config::keccak_preprocessed_commitment(log_blowup),
                "Keccak commitment at log blowup {log_blowup}. {COMMITMENT_HINT}"
            );

            let config = eidos_config(params, grinding, digest);
            let eidos = setup(&config).unwrap();
            assert_eq!(
                Some(<[u64; 4]>::from(eidos.commitment())),
                config::eidos_preprocessed_commitment(log_blowup),
                "Eidos commitment at log blowup {log_blowup}. {COMMITMENT_HINT}"
            );
            #[cfg(feature = "std")]
            assert!(
                Arc::ptr_eq(&eidos, &setup(&config).unwrap()),
                "repeated VM preprocessing lookups at log blowup {log_blowup} must reuse the \
                 cached bundle"
            );
        }
    }
}
