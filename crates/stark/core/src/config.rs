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
    lmcs::{Lmcs, config::LmcsConfig},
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
/// This reproduces the prefix that proving, verification and structured parsing bind
/// internally. Use it to compare native and recursive transcript implementations.
pub fn protocol_challenger<F, EF, SC>(
    config: &SC,
    params: &crate::ProtocolParams,
) -> Result<SC::Challenger, crate::pcs::PcsParamsError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    params.validate::<F>()?;
    Ok(bind_protocol(config, params))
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
/// Holds the backend components shared by the prover and verifier.
/// [`StarkConfig::challenger`] clones the supplied challenger prototype.
pub struct GenericStarkConfig<F, EF, L, Dft, Ch> {
    pub(crate) lmcs: L,
    pub(crate) dft: Dft,
    pub(crate) challenger: Ch,
    _phantom: PhantomData<fn() -> (F, EF)>,
}

impl<F, EF, L, Dft, Ch> GenericStarkConfig<F, EF, L, Dft, Ch> {
    pub fn new(lmcs: L, dft: Dft, challenger: Ch) -> Self {
        Self {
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
    use crate::{
        ProofMode, ProtocolParams, grinding::GrindingSchedule, lmcs::LmcsTree,
        testing::params::blinded_mode,
    };

    type Digest = [u64; DIGEST_WIDTH];

    #[test]
    fn protocol_challenger_binds_geometry_and_grinding() {
        use crate::grinding::FoldingGrinding;

        let config = blake3_256_config([Felt::ONE; 4]);
        for (folding, uniform_bits, explicit_flag, length_and_entries) in [
            (FoldingGrinding::uniform(5), 5, 0, &[0][..]),
            (FoldingGrinding::per_round(&[]).unwrap(), 0, 1, &[0]),
            (FoldingGrinding::per_round(&[3]).unwrap(), 0, 1, &[1, 3]),
            (FoldingGrinding::per_round(&[3, 0]).unwrap(), 0, 1, &[2, 3, 0]),
            (FoldingGrinding::per_round(&[1, 2, 3]).unwrap(), 0, 1, &[3, 1, 2, 3]),
            (FoldingGrinding::per_round(&[1, 2, 3, 4]).unwrap(), 0, 1, &[4, 1, 2, 3, 4]),
        ] {
            let protocol = ProtocolParams {
                log_blowup: 4,
                log_folding_arity: 3,
                log_final_degree: 6,
                num_queries: 19,
                mode: ProofMode::Clear,
                grinding: GrindingSchedule {
                    auxiliary: 2,
                    composition: 3,
                    ood: 7,
                    deep: 11,
                    folding,
                    query: 13,
                },
            };
            let mut expected_challenger = config.challenger();
            let prefix = [19, 13, 11, uniform_bits, 4, 6, 8, explicit_flag, 2, 3, 7];
            for value in prefix.into_iter().chain(length_and_entries.iter().copied()) {
                expected_challenger.observe(Felt::new_unchecked(value));
            }
            assert_eq!(
                protocol_challenger(&config, &protocol).unwrap().finalize(),
                expected_challenger.finalize()
            );

            let blinded = ProtocolParams { mode: blinded_mode(8, 4), ..protocol };
            let suffix: &[u64] = match length_and_entries.len() {
                1 => &[8, 4, 0, 0],
                2 => &[8, 4, 0],
                3 => &[8, 4],
                4 => &[8, 4, 0, 0, 0, 0, 0, 0, 0],
                5 => &[8, 4, 0, 0, 0, 0, 0, 0],
                _ => unreachable!(),
            };
            let mut expected = config.challenger();
            for value in prefix.into_iter().chain(length_and_entries.iter().chain(suffix).copied())
            {
                expected.observe(Felt::new_unchecked(value));
            }
            assert_eq!(
                protocol_challenger(&config, &blinded).unwrap().finalize(),
                expected.finalize()
            );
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
        let mut entries = [0; 63];
        entries[62] = 7;
        let protocol = ProtocolParams {
            num_queries: 4,
            grinding: GrindingSchedule {
                folding: FoldingGrinding::per_round(&entries).unwrap(),
                ..GrindingSchedule::NONE
            },
            ..crate::testing::params::test_params()
        };
        let original = blake3_256_config([Felt::ONE; 4]);
        let airs = TestMultiAir::new(vec![DummyMidenAir::new(9, 1)]);
        let statement = Statement::new(airs, vec![], vec![]).unwrap();
        let trace = RowMajorMatrix::new(vec![Felt::ZERO; 64 * 9], 9);
        let input = ProverStatement::new(statement, vec![trace]).unwrap();
        let (output, statement) = prove(&original, &protocol, input, None).unwrap();
        let instance = VerifierInstance::new(&original, &statement, None).unwrap();
        let limits = crate::testing::params::test_limits();
        assert_eq!(instance.verify(&output.proof, &limits).unwrap().0, output.digest);
        let mut altered = output.proof;
        entries[62] = 8;
        altered.params.grinding.folding = FoldingGrinding::per_round(&entries).unwrap();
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
