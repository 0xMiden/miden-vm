//! Concrete VM configuration and setup policy.

#[cfg(all(feature = "std", feature = "prover"))]
pub(crate) mod preprocessed;

pub mod ace;

pub mod config {
    use miden_core::program::domain::STARK_TRANSCRIPT;
    pub use miden_stark::{
        config::{EidosConfig, RelationDigest},
        grinding::GrindingSchedule,
        pcs::PcsParams,
    };

    /// Per-column mask budget from 2q base points plus three quadratic points.
    pub(crate) fn log_h(params: &PcsParams) -> u8 {
        (2 * params.num_queries() + 6).next_power_of_two().ilog2() as u8
    }

    /// Creates the Eidos configuration bound to the VM transcript domain.
    pub fn eidos_config(
        params: PcsParams,
        grinding: GrindingSchedule,
        relation_digest: RelationDigest,
    ) -> EidosConfig {
        miden_stark::config::eidos_config(params, grinding, relation_digest, STARK_TRANSCRIPT)
            .with_log_preprocessed_expansion(miden_air::vm::config::EIDOS_LOG_SETUP_EXPANSION)
    }

    #[cfg(test)]
    mod tests {
        use alloc::vec;

        use miden_air::vm::{MidenMultiAir, config};
        use miden_air_definitions::vm::NUM_PUBLIC_VALUES;
        use miden_core::{Felt, field::QuadFelt};
        use miden_stark::{
            Preprocessed, StarkConfig,
            air::Statement,
            config::{blake3_256_config, keccak_config},
            lmcs::Lmcs,
        };

        use super::eidos_config;
        const UPDATE_HINT: &str =
            "an intentional relation change must update the production pins and verifier root";
        /// The And8 setup commitment the given configuration builds from the canonical VM setup.
        fn canonical_setup_commitment<SC: StarkConfig<Felt, QuadFelt>>(
            config: &SC,
        ) -> <SC::Lmcs as Lmcs>::Commitment {
            let statement = Statement::<Felt, QuadFelt, MidenMultiAir>::new(
                MidenMultiAir::new(),
                vec![(0, vec![Felt::ZERO; NUM_PUBLIC_VALUES])],
                vec![],
            )
            .expect("canonical VM statement");
            Preprocessed::build(statement.airs(), config)
                .expect("valid setup domain")
                .expect("fixed And8 setup")
                .commitment()
        }

        /// Each pinned And8 setup commitment must be the one its configuration builds from the
        /// canonical VM setup.
        macro_rules! setup_commitment_matches_canonical_setup {
            ($test:ident, $config:ident, $pinned:ident, $repr:ty) => {
                #[test]
                fn $test() {
                    let config = $config(
                        config::pcs_params(),
                        config::grinding(),
                        config::RELATION_DIGEST,
                    );
                    assert_eq!(
                        <$repr>::from(canonical_setup_commitment(&config)),
                        config::$pinned,
                        "{} is stale; {UPDATE_HINT}",
                        stringify!($pinned)
                    );
                }
            };
        }

        setup_commitment_matches_canonical_setup!(
            blake3_setup_commitment_is_current,
            blake3_256_config,
            BLAKE3_PREPROCESSED_COMMITMENT,
            [u8; 32]
        );
        setup_commitment_matches_canonical_setup!(
            eidos_setup_commitment_is_current,
            eidos_config,
            EIDOS_PREPROCESSED_COMMITMENT,
            [u64; 4]
        );
        setup_commitment_matches_canonical_setup!(
            keccak_setup_commitment_is_current,
            keccak_config,
            KECCAK_PREPROCESSED_COMMITMENT,
            [u64; 4]
        );
    }
}
