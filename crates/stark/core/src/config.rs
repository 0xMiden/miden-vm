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
    eidos_config, keccak_config, relation_digest,
};
use miden_crypto::hash::eidos::{
    DIGEST_WIDTH, EidosLmcsCompressor, EidosLmcsHasher, PACKED_LANES, PackedFelt,
};
use p3_challenger::CanObserve;
use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, Field, TwoAdicField};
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

    /// Proof mode and PCS geometry, including the FRI parameters and query count.
    fn pcs(&self) -> &PcsParams;
    /// Proof-of-work difficulty before each verifier challenge.
    fn grinding(&self) -> &GrindingSchedule;
    /// LMCS instance for commitments.
    fn lmcs(&self) -> &Self::Lmcs;
    /// DFT implementation for LDE computation.
    fn dft(&self) -> &Self::Dft;
    /// Returns the configuration's initial challenger. Miden factories seed it with the relation
    /// digest. The STARK binds the PCS geometry and grinding schedule internally.
    fn challenger(&self) -> Self::Challenger;
}

/// Starts a transcript with the relation seed, PCS geometry and full grinding schedule.
///
/// Proving, verification and structured parsing call this internally. It is also useful for
/// comparing the native transcript to a recursive implementation.
pub fn protocol_challenger<F, EF, SC>(config: &SC) -> SC::Challenger
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    bind_protocol(config, &crate::ProtocolParams::from_pcs(config.pcs(), config.grinding()))
}

pub(crate) fn bind_protocol<F, EF, SC>(
    config: &SC,
    params: &crate::ProtocolParams,
) -> SC::Challenger
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let mut challenger = config.challenger();
    // A word occupies one element in Goldilocks. Smaller prime fields need fixed-width
    // limbs so distinct query counts or masking parameters cannot alias under reduction.
    let bits = (F::PrimeSubfield::bits() - 1).min(32);
    let mask = u32::MAX >> (32 - bits);
    for word in params.transcript_words() {
        for shift in (0..32).step_by(bits) {
            challenger.observe(F::from_u32((word >> shift) & mask));
        }
    }
    challenger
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
            _phantom: PhantomData,
        }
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
    use crate::{lmcs::LmcsTree, testing::params::blinded_mode};

    type Digest = [u64; DIGEST_WIDTH];

    #[test]
    fn protocol_challenger_binds_geometry_and_grinding() {
        use crate::grinding::FoldingGrinding;

        let params = PcsParams::new(4, 3, 6, 19).unwrap();
        for (folding, uniform_bits, explicit_flag, length_and_entries) in [
            (FoldingGrinding::uniform(5), 5, 0, &[0][..]),
            (FoldingGrinding::per_round(&[]).unwrap(), 0, 1, &[0]),
            (FoldingGrinding::per_round(&[3]).unwrap(), 0, 1, &[1, 3]),
            (FoldingGrinding::per_round(&[3, 0]).unwrap(), 0, 1, &[2, 3, 0]),
            (FoldingGrinding::per_round(&[1, 2, 3]).unwrap(), 0, 1, &[3, 1, 2, 3]),
            (FoldingGrinding::per_round(&[1, 2, 3, 4]).unwrap(), 0, 1, &[4, 1, 2, 3, 4]),
        ] {
            let grinding = GrindingSchedule {
                auxiliary: 2,
                composition: 3,
                ood: 7,
                deep: 11,
                folding,
                query: 13,
            };
            let config = blake3_256_config(params, grinding, [Felt::ONE; 4]);
            let mut expected_challenger = config.challenger();
            let prefix = [19, 13, 11, uniform_bits, 4, 6, 8, explicit_flag, 2, 3, 7];
            for value in prefix.into_iter().chain(length_and_entries.iter().copied()) {
                expected_challenger.observe(Felt::new_unchecked(value));
            }
            assert_eq!(protocol_challenger(&config).finalize(), expected_challenger.finalize());

            let blinded = blake3_256_config(
                params.with_mode(blinded_mode(8, 4)).unwrap(),
                grinding,
                [Felt::ONE; 4],
            );
            let suffix: &[u64] = match length_and_entries.len() {
                1 => &[8, 4, 0, 0],
                2 => &[8, 4, 0],
                3 => &[8, 4],
                4 => &[8, 4, 0, 0, 0, 0, 0, 0, 0],
                5 => &[8, 4, 0, 0, 0, 0, 0, 0],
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
            grinding::FoldingGrinding,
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
            let grinding = GrindingSchedule { folding, ..GrindingSchedule::NONE };
            blake3_256_config(pcs, grinding, [Felt::ONE; 4])
        };
        let original = config(7);
        let airs = TestMultiAir::new(vec![DummyMidenAir::new(9, 1)]);
        let statement = Statement::new(airs, vec![], vec![]).unwrap();
        let trace = RowMajorMatrix::new(vec![Felt::ZERO; 64 * 9], 9);
        let input = ProverStatement::new(statement, vec![trace]).unwrap();
        let (output, statement) = prove(&original, input, None).unwrap();
        let instance = VerifierInstance::new(&original, &statement, None).unwrap();
        let limits = crate::testing::params::test_limits();
        assert_eq!(instance.verify(&output.proof, &limits).unwrap().0, output.digest);
        let mut altered = output.proof;
        altered.params.grinding = config(8).grinding;
        assert!(instance.verify(&altered, &limits).is_err());
    }

    #[test]
    fn block_hashing_preserves_length_bound_salted_commitment() {
        let lmcs = lmcs_config();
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
