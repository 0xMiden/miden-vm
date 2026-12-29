//! Prover preprocessing for the fixed `BytePairLut` table.

use alloc::sync::Arc;

use miden_air::precompiles::ChipletMultiAir;
use miden_core::{Felt, field::QuadFelt};
use miden_stark::{DomainError, Preprocessed, StarkConfig, prover::PreprocessedCache};

static CACHE: PreprocessedCache = PreprocessedCache::new();

/// Returns the `BytePairLut` table and its committed LDE tree for `config`.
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
        .get(&ChipletMultiAir::new(), config)?
        .expect("the chiplet stack declares BytePairLut preprocessed columns"))
}

#[cfg(test)]
mod tests {
    use miden_air::precompiles::{
        policy::{precompile_grinding, precompile_pcs_params},
        protocol,
    };
    use miden_stark::{
        config::{blake3_256_config, keccak_config},
        pcs::PcsParams,
    };

    use super::*;
    use crate::setup::config::{PRECOMPILE_RELATION_DIGEST, eidos_config};

    const COMMITMENT_HINT: &str =
        "Check the shared commitments in crates/air/generated/src/byte_pair_commitments.rs.";

    #[test]
    fn preprocessed_commitments_match_the_pins() {
        let preset = precompile_pcs_params();
        let grinding = precompile_grinding();
        let digest = PRECOMPILE_RELATION_DIGEST;

        let air = ChipletMultiAir::new();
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
                protocol::blake3_preprocessed_commitment(log_blowup),
                "Blake3 commitment at log blowup {log_blowup}. {COMMITMENT_HINT}"
            );

            let keccak = keccak_config(params, grinding, digest);
            let commitment = Preprocessed::build(&air, &keccak).unwrap().commitment();
            assert_eq!(
                Some(<[u64; 4]>::from(commitment)),
                protocol::keccak_preprocessed_commitment(log_blowup),
                "Keccak commitment at log blowup {log_blowup}. {COMMITMENT_HINT}"
            );

            let config = eidos_config(params, grinding, digest);
            let eidos = setup(&config).unwrap();
            assert_eq!(
                Some(<[u64; 4]>::from(eidos.commitment())),
                protocol::eidos_preprocessed_commitment(log_blowup),
                "Eidos commitment at log blowup {log_blowup}. {COMMITMENT_HINT}"
            );
            #[cfg(feature = "std")]
            assert!(
                Arc::ptr_eq(&eidos, &setup(&config).unwrap()),
                "repeated PVM preprocessing lookups at log blowup {log_blowup} must reuse the \
                 cached bundle"
            );
        }
    }
}
