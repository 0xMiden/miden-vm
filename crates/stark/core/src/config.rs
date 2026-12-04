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
    eidos_config, keccak_config, protocol_challenger, relation_digest,
};
use miden_crypto::hash::eidos::{
    DIGEST_WIDTH, EidosLmcsCompressor, EidosLmcsHasher, PACKED_LANES, PackedFelt,
};
use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{bitrev::BitReversibleMatrix, dense::RowMajorMatrix};

use crate::{
    grinding::GrindingSchedule,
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

    /// PCS geometry: LDE blowup, FRI folding, remainder cap, and query count.
    fn pcs(&self) -> &PcsParams;
    /// Proof-of-work difficulty before each verifier challenge.
    fn grinding(&self) -> &GrindingSchedule;
    /// LMCS instance for commitments.
    fn lmcs(&self) -> &Self::Lmcs;
    /// DFT implementation for LDE computation.
    fn dft(&self) -> &Self::Dft;
    /// Returns the configuration's initial challenger. Miden factories seed it with the relation
    /// digest. Use [`protocol_challenger`] to bind the PCS geometry and grinding schedule as well.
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
/// Holds the parameters and components shared by the prover and verifier.
/// [`StarkConfig::challenger`] clones the supplied challenger prototype.
pub struct GenericStarkConfig<F, EF, L, Dft, Ch> {
    pub(crate) pcs: PcsParams,
    pub(crate) grinding: GrindingSchedule,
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
    pub fn new(
        pcs: PcsParams,
        grinding: GrindingSchedule,
        lmcs: L,
        dft: Dft,
        challenger: Ch,
    ) -> Self {
        Self {
            pcs,
            grinding,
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
            grinding: self.grinding,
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

    fn grinding(&self) -> &GrindingSchedule {
        &self.grinding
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
    use p3_challenger::{CanFinalizeDigest, CanObserve};
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::{Matrix, dense::RowMajorMatrixView};
    use rand::{SeedableRng, rngs::SmallRng};

    use super::*;
    use crate::lmcs::LmcsTree;

    type Digest = [u64; DIGEST_WIDTH];

    #[test]
    fn protocol_challenger_binds_geometry_and_grinding() {
        use crate::grinding::{FoldingGrinding, PcsGrinding};

        let params = PcsParams::new(4, 3, 6, 19).unwrap();
        for (folding, uniform_bits, explicit_flag, length_and_entries) in [
            (FoldingGrinding::uniform(5), 5, 0, &[0][..]),
            (FoldingGrinding::per_round(&[]).unwrap(), 0, 1, &[0]),
            (FoldingGrinding::per_round(&[3]).unwrap(), 0, 1, &[1, 3]),
            (FoldingGrinding::per_round(&[3, 0]).unwrap(), 0, 1, &[2, 3, 0]),
        ] {
            let pcs = PcsGrinding::new(11, folding, 13).unwrap();
            let grinding = GrindingSchedule::new(2, 3, 7, pcs).unwrap();
            let config = blake3_256_config(params, grinding.clone(), [Felt::ONE; 4]);
            let mut expected_challenger = config.challenger();
            let prefix = [19, 13, 11, uniform_bits, 4, 6, 8, explicit_flag, 2, 3, 7];
            for value in prefix.into_iter().chain(length_and_entries.iter().copied()) {
                expected_challenger.observe(Felt::new_unchecked(value));
            }
            assert_eq!(protocol_challenger(&config).finalize(), expected_challenger.finalize());

            let blinded =
                blake3_256_config(params.with_rate_slack(1, 8).unwrap(), grinding, [Felt::ONE; 4]);
            let suffix: &[u64] = match length_and_entries.len() {
                1 => &[0x0108, 0, 0, 0],
                2 => &[0x0108, 0, 0],
                3 => &[0x0108, 0],
                _ => unreachable!(),
            };
            let mut expected = blinded.challenger();
            for value in prefix.into_iter().chain(length_and_entries.iter().chain(suffix).copied())
            {
                expected.observe(Felt::new_unchecked(value));
            }
            assert_eq!(protocol_challenger(&blinded).finalize(), expected.finalize());
        }
    }

    #[cfg(feature = "testing")]
    #[test]
    fn proof_binds_inactive_fold_difficulties() {
        use crate::{
            VerifierInstance,
            air::{ProverStatement, Statement},
            grinding::{FoldingGrinding, PcsGrinding},
            prove,
            testing::{airs::miden::DummyMidenAir, configs::goldilocks_poseidon2::TestMultiAir},
        };

        // This trace needs two folds. The transcript binds even the last entry of a 63-entry
        // schedule.
        let config = |last_fold| {
            let pcs = PcsParams::new(3, 2, 2, 4).unwrap();
            let mut entries = [0; 63];
            *entries.last_mut().unwrap() = last_fold;
            let folding = FoldingGrinding::per_round(&entries).unwrap();
            let grinding = GrindingSchedule::from_pcs(PcsGrinding::new(0, folding, 0).unwrap());
            blake3_256_config(pcs, grinding, [Felt::ONE; 4])
        };
        let original = config(7);
        let airs = TestMultiAir::new(vec![DummyMidenAir::new(9, 1)]);
        let statement = Statement::new(airs, vec![], vec![]).unwrap();
        let trace = RowMajorMatrix::new(vec![Felt::ZERO; 64 * 9], 9);
        let input = ProverStatement::new(statement, vec![trace]).unwrap();
        let (output, statement) =
            prove(&original, input, None, protocol_challenger(&original)).unwrap();
        let verify = |config: &_| {
            VerifierInstance::new(config, &statement, None)
                .unwrap()
                .verify(&output.proof, protocol_challenger(config))
        };
        assert_eq!(verify(&original).unwrap(), output.digest);
        assert!(verify(&config(8)).is_err());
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
