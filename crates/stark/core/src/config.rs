//! STARK configuration trait and generic implementation.
//!
//! [`StarkConfig`] bundles the LMCS, DFT, and challenger as associated types.
//! The base field `F` and extension field `EF` are generic parameters so that
//! functions using `SC: StarkConfig<F, EF>` can refer to `F` and `EF` directly
//! instead of going through `SC::F` / `SC::EF`.
//!
//! [`GenericStarkConfig`] provides a ready-made implementation for tests and
//! examples. Production integrations can implement `StarkConfig` on their own
//! concrete struct.

mod miden;

use core::marker::PhantomData;

pub use miden::{
    Blake3Config, EidosConfig, KeccakConfig, MidenStarkConfig, RelationDigest, blake3_256_config,
    eidos_config, keccak_config, observe_protocol_params, relation_digest,
};
use miden_crypto::hash::eidos::{
    DIGEST_WIDTH, EidosLmcsCompressor, EidosLmcsHasher, PACKED_LANES, PackedFelt,
};
use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{bitrev::BitReversibleMatrix, dense::RowMajorMatrix};

use crate::{
    lmcs::{Lmcs, config::LmcsConfig},
    pcs::params::PcsParams,
    transcript::TranscriptChallenger,
};

/// Lifted STARK configuration.
///
/// `F` and `EF` are generic parameters rather than associated types so that
/// functions bounded by `SC: StarkConfig<F, EF>` can refer to them directly.
/// Bounds on `F` and `EF` are declared once here and inherited by every user.
pub trait StarkConfig<F: TwoAdicField, EF: ExtensionField<F>>: Clone {
    /// LMCS (Merkle commitment scheme).
    type Lmcs: Lmcs<F = F>;
    /// DFT for LDE computation.
    ///
    /// Its evaluations must bit-reverse to an owned [`RowMajorMatrix`] so committed LDEs are
    /// stored in a single concrete layout (e.g. `Radix2DitParallel`).
    type Dft: TwoAdicSubgroupDft<F, Evaluations: BitReversibleMatrix<F, BitRev = RowMajorMatrix<F>>>;
    /// Fiat-Shamir challenger.
    type Challenger: TranscriptChallenger<F, <Self::Lmcs as Lmcs>::Commitment>;

    /// PCS parameters (DEEP + FRI settings).
    fn pcs(&self) -> &PcsParams;
    /// LMCS instance for commitments.
    fn lmcs(&self) -> &Self::Lmcs;
    /// DFT implementation for LDE computation.
    fn dft(&self) -> &Self::Dft;
    /// Create a fresh challenger for a new proof/verification.
    fn challenger(&self) -> Self::Challenger;

    /// Optional lower bound on the ordinary proof's global coefficient capacity.
    fn min_log_capacity(&self) -> u8 {
        0
    }

    /// Physical expansion of fixed public setup relative to the ordinary PCS grid.
    fn log_preprocessed_expansion(&self) -> u8 {
        0
    }

    /// Width of private commitment salts. Zero disables blinded proving and verification.
    fn blinding_salt_width(&self) -> usize {
        self.lmcs().salt_width()
    }

    /// Hash completed blocks of the final trace LDE during its computation.
    ///
    /// Disabled by default. This changes prover scheduling only, preserving commitments and proofs.
    /// LMCS implementations without block support use eager hashing.
    fn hash_lde_blocks(&self) -> bool {
        false
    }
}

/// Generic [`StarkConfig`] implementation.
///
/// Stores the PCS parameters, LMCS, DFT, and a challenger prototype
/// (cloned for each proof/verification). Use this for tests and examples;
/// production code can implement `StarkConfig` on a custom struct.
pub struct GenericStarkConfig<F, EF, L, Dft, Ch> {
    pub(crate) pcs: PcsParams,
    pub(crate) lmcs: L,
    pub(crate) dft: Dft,
    pub(crate) challenger: Ch,
    /// Whether to hash completed blocks during the final trace LDE. Defaults to `false`.
    pub hash_lde_blocks: bool,
    log_preprocessed_expansion: u8,
    min_log_capacity: u8,
    _phantom: PhantomData<fn() -> (F, EF)>,
}

impl<F, EF, L, Dft, Ch> GenericStarkConfig<F, EF, L, Dft, Ch> {
    pub fn new(pcs: PcsParams, lmcs: L, dft: Dft, challenger: Ch) -> Self {
        Self {
            pcs,
            lmcs,
            dft,
            challenger,
            hash_lde_blocks: false,
            log_preprocessed_expansion: 0,
            min_log_capacity: 0,
            _phantom: PhantomData,
        }
    }
    /// Allow an ordinary proof to use a larger global PCS domain.
    pub fn with_min_log_capacity(mut self, log_capacity: u8) -> Self {
        self.min_log_capacity = log_capacity;
        self
    }

    /// Set the fixed public setup expansion for a deployed configuration.
    pub fn with_log_preprocessed_expansion(mut self, log_expansion: u8) -> Self {
        self.log_preprocessed_expansion = log_expansion;
        self
    }
}

// Manual Clone: avoids requiring F: Clone, EF: Clone.
impl<F, EF, L: Clone, Dft: Clone, Ch: Clone> Clone for GenericStarkConfig<F, EF, L, Dft, Ch> {
    fn clone(&self) -> Self {
        Self {
            pcs: self.pcs,
            lmcs: self.lmcs.clone(),
            dft: self.dft.clone(),
            challenger: self.challenger.clone(),
            hash_lde_blocks: self.hash_lde_blocks,
            log_preprocessed_expansion: self.log_preprocessed_expansion,
            min_log_capacity: self.min_log_capacity,
            _phantom: PhantomData,
        }
    }
}

impl<F, EF, L, Dft, Ch> StarkConfig<F, EF> for GenericStarkConfig<F, EF, L, Dft, Ch>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    L: Lmcs<F = F>,
    Dft: TwoAdicSubgroupDft<F, Evaluations: BitReversibleMatrix<F, BitRev = RowMajorMatrix<F>>>
        + Clone,
    Ch: TranscriptChallenger<F, L::Commitment>,
{
    type Lmcs = L;
    type Dft = Dft;
    type Challenger = Ch;

    fn pcs(&self) -> &PcsParams {
        &self.pcs
    }

    fn lmcs(&self) -> &L {
        &self.lmcs
    }

    fn dft(&self) -> &Dft {
        &self.dft
    }

    fn challenger(&self) -> Ch {
        self.challenger.clone()
    }

    fn min_log_capacity(&self) -> u8 {
        self.min_log_capacity
    }

    fn log_preprocessed_expansion(&self) -> u8 {
        self.log_preprocessed_expansion
    }

    fn hash_lde_blocks(&self) -> bool {
        self.hash_lde_blocks
    }
}

/// Eidos LMCS configuration used by Miden STARK proofs.
pub type EidosLmcs = LmcsConfig<
    PackedFelt,
    [u64; PACKED_LANES],
    EidosLmcsHasher,
    EidosLmcsCompressor,
    DIGEST_WIDTH,
    DIGEST_WIDTH,
>;

/// Creates the Eidos LMCS configuration used by Miden STARK proofs.
pub(crate) const fn lmcs_config() -> EidosLmcs {
    LmcsConfig::new(EidosLmcsHasher, EidosLmcsCompressor)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use miden_crypto::{Felt, hash::stateful::StatefulHasher};
    use p3_challenger::CanObserve;
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::{Matrix, dense::RowMajorMatrixView};
    use rand::{SeedableRng, rngs::SmallRng};

    use super::*;
    use crate::lmcs::LmcsTree;

    type Digest = [u64; DIGEST_WIDTH];

    #[derive(Default)]
    struct RecordingChallenger(Vec<Felt>);

    impl CanObserve<Felt> for RecordingChallenger {
        fn observe(&mut self, value: Felt) {
            self.0.push(value);
        }
    }

    /// Transcript domain separation must bind the parameters supplied to the config.
    #[test]
    fn protocol_observation_uses_the_supplied_pcs_params() {
        let params = PcsParams::new(4, 3, 6, 5, 11, 19, 13).expect("valid distinct PCS params");
        let mut challenger = RecordingChallenger::default();
        observe_protocol_params(&params, &mut challenger);
        assert_eq!(
            challenger.0,
            [19, 13, 11, 5, 4, 6, 8, 0].map(Felt::new_unchecked),
            "the transcript must encode [queries, query PoW, DEEP PoW, folding PoW, blowup log, \
             final-degree log, folding arity, padding]",
        );
        let mut blinded = RecordingChallenger::default();
        observe_protocol_params(&params.with_rate_slack(5, 64).unwrap(), &mut blinded);
        assert_eq!(&blinded.0[..7], &challenger.0[..7]);
        assert_eq!(blinded.0[7], Felt::new_unchecked(0x0540));
    }

    #[test]
    fn block_hashing_preserves_length_bound_salted_commitment() {
        let lmcs = lmcs_config().with_salt_width(4);
        let mut rng = SmallRng::seed_from_u64(42);
        for with_prefix in [false, true] {
            let mut matrices = Vec::new();
            if with_prefix {
                matrices.push(RowMajorMatrix::new(vec![Felt::ONE; 3], 3));
            }
            matrices.push(RowMajorMatrix::new(
                (1..=2 * PACKED_LANES * 9).map(Felt::from_usize).collect(),
                9,
            ));
            let salt = RowMajorMatrix::rand(&mut rng, matrices.last().unwrap().height(), 4);
            let expected =
                lmcs.build_aligned_with_optional_salt(matrices.clone(), Some(salt.clone()));
            let expected_root = expected.root();
            drop(expected);
            let matrix = matrices.pop().unwrap();
            let actual = lmcs.build_aligned_tree_with_blocks_and_salt(
                matrices,
                matrix.dimensions(),
                Some(salt),
                |make_consumer| {
                    let consume = make_consumer.unwrap()(PACKED_LANES);
                    for (index, values) in
                        matrix.values.chunks_exact(PACKED_LANES * matrix.width()).enumerate()
                    {
                        consume(
                            index * PACKED_LANES,
                            RowMajorMatrixView::new(values, matrix.width()),
                        );
                    }
                    matrix
                },
            );
            assert_eq!(actual.root(), expected_root);
        }
    }

    #[test]
    fn lmcs_paths_bind_the_sum_of_independently_padded_rows() {
        let first = (1..=3).map(Felt::new_unchecked).collect::<Vec<_>>();
        let second = (4..=12).map(Felt::new_unchecked).collect::<Vec<_>>();
        let matrices = vec![
            RowMajorMatrix::new(first.clone(), first.len()),
            RowMajorMatrix::new(second.clone(), second.len()),
        ];
        let lmcs = lmcs_config();

        let hasher = EidosLmcsHasher;
        let mut expected_state = Digest::default();
        <EidosLmcsHasher as StatefulHasher<Felt, Digest>>::initialize_state(
            &hasher,
            &mut expected_state,
            24,
        );
        <EidosLmcsHasher as StatefulHasher<Felt, Digest>>::absorb_into(
            &hasher,
            &mut expected_state,
            first.iter().copied(),
        );
        <EidosLmcsHasher as StatefulHasher<Felt, Digest>>::absorb_into(
            &hasher,
            &mut expected_state,
            second.iter().copied(),
        );

        let leaf = lmcs.hash([first.as_slice(), second.as_slice()]);
        assert_eq!(*leaf.as_ref(), expected_state);
        let tree = lmcs.build_tree(matrices.clone());
        let aligned_tree = lmcs.build_aligned_tree(matrices);
        assert_eq!(tree.root(), leaf);
        assert_eq!(aligned_tree.root(), leaf);
    }
}
