//! Common STARK transcript and opening data consumed by MASM recursive verifiers.
//!
//! Relation adapters validate their proof shapes and supply their statement-specific headers and
//! ACE circuits. These helpers encode the common proof payload without selecting a relation or
//! changing the order of its AIRs.

use alloc::vec::Vec;

use miden_core::{
    Felt, Word,
    advice::{AdviceInputs, AdviceStack},
    crypto::merkle::{MerklePath, MerkleStore, PartialMerkleTree},
    field::QuadFelt,
    program::proof_request_key,
};
use miden_crypto::field::BasedVectorSpace;

use crate::{
    ProofMode,
    grinding::GrindingSchedule,
    lmcs::{Lmcs, proof::BatchProofView},
    pcs::{OpenedValues, PcsParams},
    proof::{ProofLayout, StarkProof},
    security::{ProtocolParams, protocol_params},
};

/// A malformed proof component encountered while encoding recursive verifier advice.
#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
#[error("{}", self.message())]
pub enum AdviceError {
    UnsupportedParameters,
    UnsupportedGrinding,
    InvalidOodMatrix,
    MissingOpening,
    MissingMerklePath,
    MissingSalt,
    InvalidSaltWidth,
    MissingLeafHash,
    InvalidMerklePaths,
}

impl AdviceError {
    /// Returns the malformed component's description for relation-specific error adapters.
    pub fn message(self) -> &'static str {
        match self {
            Self::UnsupportedParameters => {
                "PCS geometry, proof mode or query count is unsupported by the MASM verifier"
            },
            Self::UnsupportedGrinding => "grinding settings are unsupported by the MASM verifier",
            Self::InvalidOodMatrix => "OOD matrix must hold exactly one or two rows",
            Self::MissingOpening => "missing opening for query index",
            Self::MissingMerklePath => "missing Merkle path for query index",
            Self::MissingSalt => "missing LMCS salt for query index",
            Self::InvalidSaltWidth => "LMCS salt must be empty or exactly one word",
            Self::MissingLeafHash => "missing leaf hash for query index",
            Self::InvalidMerklePaths => "invalid merkle paths",
        }
    }
}

/// Merkle store and content-addressed leaf data, without a relation's ACE circuit.
pub type MerkleAdvice = (MerkleStore, Vec<(Word, Vec<Felt>)>);

/// LDE blowup, FRI arity, and remainder cap hard-coded by the recursive verifier
/// (`stark/constants.masm`, `pcs/fri/parameters.masm`), as base-two logarithms.
const RECURSIVE_LOG_BLOWUP: u32 = 3;
const RECURSIVE_LOG_FOLDING_ARITY: u32 = 2;
const RECURSIVE_LOG_FINAL_DEGREE: u32 = 7;
/// Query counts accepted by the recursive verifier (`stark/utils.masm`).
const RECURSIVE_QUERIES: core::ops::RangeInclusive<u32> = 7..=150;

/// Returns the MASM security header `[queries, query grinding, DEEP grinding, fold grinding]`.
///
/// The recursive verifier uses blowup 8, arity-four FRI and an ordinary remainder cap of 128
/// coefficients. The blinded layout adds 16 coefficients at that cap and four salt elements per
/// private leaf. The verifier accepts 7 to 150 queries and uniform FRI grinding. The Rust proof
/// parser checks that the auxiliary, constraint-composition and OOD grinding witnesses are zero,
/// so advice omits them.
///
/// # Errors
///
/// - [`AdviceError::UnsupportedParameters`] for any other geometry, proof mode or query count.
/// - [`AdviceError::UnsupportedGrinding`] for any other grinding schedule.
pub fn security_parameter_words(
    params: &PcsParams,
    grinding: &GrindingSchedule,
) -> Result<[Felt; 4], AdviceError> {
    let params = protocol_params(params, grinding);
    check_geometry_and_grinding(&params)?;
    recursive_layout(params.mode).ok_or(AdviceError::UnsupportedParameters)?;
    let mut elements = params.to_elements();
    Ok(core::array::from_fn(|_| elements.next().expect("four-felt protocol header")))
}

/// MASM derives both blinded parameters from the layout tag. They must match the
/// native transcript even when two modes have the same terminal length.
pub(super) fn recursive_layout(mode: ProofMode) -> Option<ProofLayout> {
    match mode {
        ProofMode::Clear => Some(ProofLayout::Ordinary),
        ProofMode::Blinded {
            extra_final_coefficients: extra,
            salt_width: 4,
        } if extra.get() == 16 => Some(ProofLayout::Blinded),
        ProofMode::Blinded { .. } => None,
    }
}

pub(super) fn check_geometry_and_grinding(params: &ProtocolParams) -> Result<(), AdviceError> {
    let supported_geometry = params.log_blowup == RECURSIVE_LOG_BLOWUP
        && params.log_folding_arity == RECURSIVE_LOG_FOLDING_ARITY
        && params.log_final_degree == RECURSIVE_LOG_FINAL_DEGREE
        && RECURSIVE_QUERIES.contains(&params.num_queries);
    if !supported_geometry {
        return Err(AdviceError::UnsupportedParameters);
    }
    if params.lookup_pow_bits != 0
        || params.composition_pow_bits != 0
        || params.ood_pow_bits != 0
        || params.query_pow_bits > 31
        || params.deep_pow_bits > 31
        || !matches!(params.folding_grinding.uniform_bits(), Some(0..=31))
    {
        return Err(AdviceError::UnsupportedGrinding);
    }
    Ok(())
}

/// Appends commitments, auxiliary finals, DEEP evaluations and witnesses, and the FRI proof.
///
/// The adapter must first append its security header and relation-specific statement data and
/// heights. Auxiliary final groups and opening matrices retain the parsed proof's order.
pub fn append_proof_payload<L>(
    advice_stack: &mut Vec<Felt>,
    stark: &StarkProof<QuadFelt, L>,
) -> Result<(), AdviceError>
where
    L: Lmcs<F = Felt>,
    L::Commitment: Copy + Into<[u64; 4]>,
{
    let pcs = &stark.pcs_proof;
    advice_stack.extend_from_slice(&commitment_felts(stark.main_commit));
    advice_stack.extend_from_slice(&commitment_felts(stark.aux_commit));
    for aux_values in &stark.all_aux_values {
        advice_stack.extend_from_slice(&challenge_felts(aux_values));
    }
    advice_stack.extend_from_slice(&commitment_felts(stark.quotient_commit));

    // The verifier consumes the DEEP alpha's two extension coordinates high-first.
    let deep_alpha = pcs.deep_proof.challenge_columns;
    let deep_coeffs: &[Felt] = deep_alpha.as_basis_coefficients_slice();
    advice_stack.extend_from_slice(&[deep_coeffs[1], deep_coeffs[0]]);
    append_ood_evaluations(advice_stack, &pcs.deep_proof.evals)?;
    advice_stack.push(pcs.deep_proof.pow_witness);

    for round in &pcs.fri_proof.rounds {
        advice_stack.extend_from_slice(&commitment_felts(round.commitment));
        advice_stack.push(round.pow_witness);
    }
    advice_stack.extend_from_slice(&QuadFelt::flatten_to_base(pcs.fri_proof.final_poly.to_vec()));
    advice_stack.push(pcs.query_pow_witness);
    Ok(())
}

/// Builds Merkle paths and content-addressed rows from DEEP openings followed by FRI openings.
pub fn build_merkle_advice<L>(stark: &StarkProof<QuadFelt, L>) -> Result<MerkleAdvice, AdviceError>
where
    L: Lmcs<F = Felt>,
    L::Commitment: Copy + PartialEq + Into<[u64; 4]>,
    L::BatchProof: BatchProofView<Felt, L::Commitment>,
{
    let mut store = MerkleStore::new();
    let mut advice_map = Vec::new();
    let pcs = &stark.pcs_proof;
    for batch_proof in pcs.deep_witnesses.iter().chain(pcs.fri_witnesses.iter()) {
        let (tree, entries) = batch_proof_to_merkle::<L::Commitment, _>(batch_proof)?;
        store.extend(tree.inner_nodes());
        advice_map.extend(entries);
    }
    Ok((store, advice_map))
}

/// Moves the proof stream into the advice map under the verifier and claim's request key.
pub fn package_for_request(
    verifier_root: Word,
    claim_commitment: Word,
    advice: AdviceInputs,
) -> AdviceInputs {
    let key = proof_request_key(verifier_root, claim_commitment);
    let (proof_stream, mut map, store) = advice.into_parts();
    map.insert(key, proof_stream.into_elements());
    AdviceInputs::new(AdviceStack::default(), map, store)
}

/// Encodes commitment limbs as canonical advice field elements.
fn commitment_felts<C: Copy + Into<[u64; 4]>>(commitment: C) -> [Felt; 4] {
    // Eidos LMCS commitments are canonical, but this generic adapter accepts raw u64 limbs.
    commitment.into().map(|limb| Felt::new_unchecked(limb % Felt::ORDER))
}

fn challenge_felts(challenges: &[QuadFelt]) -> Vec<Felt> {
    QuadFelt::flatten_to_base(challenges.to_vec())
}

/// Appends all local OOD rows (at z), then all next rows (at z*g).
fn append_ood_evaluations(
    advice_stack: &mut Vec<Felt>,
    evals: &OpenedValues<QuadFelt>,
) -> Result<(), AdviceError> {
    let mut local_values = Vec::new();
    let mut next_values = Vec::new();
    for group in evals {
        for matrix in group {
            let width = matrix.width;
            let values = matrix.values.as_slice();
            if values.len() != width && values.len() != 2 * width {
                return Err(AdviceError::InvalidOodMatrix);
            }
            local_values.extend_from_slice(&values[..width]);
            if values.len() == 2 * width {
                next_values.extend_from_slice(&values[width..]);
            }
        }
    }
    advice_stack.extend_from_slice(&QuadFelt::flatten_to_base(local_values));
    advice_stack.extend_from_slice(&QuadFelt::flatten_to_base(next_values));
    Ok(())
}

/// Converts batch openings to paths and `leaf_hash -> leaf_data` entries.
fn batch_proof_to_merkle<C, B>(
    batch_proof: &B,
) -> Result<(PartialMerkleTree, Vec<(Word, Vec<Felt>)>), AdviceError>
where
    C: Copy + PartialEq + Into<[u64; 4]>,
    B: BatchProofView<Felt, C>,
{
    let mut paths = Vec::new();
    let mut advice_entries = Vec::new();
    for index in batch_proof.indices() {
        let rows = batch_proof.opening(index).ok_or(AdviceError::MissingOpening)?;
        let siblings = batch_proof.path(index).ok_or(AdviceError::MissingMerklePath)?;
        let salt = batch_proof.salt(index).ok_or(AdviceError::MissingSalt)?;
        if !matches!(salt.len(), 0 | 4) {
            return Err(AdviceError::InvalidSaltWidth);
        }
        // The opening already includes the padded mask row when present. MASM supplies
        // the zero padding for the separate salt block, so only its raw word travels here.
        let leaf_data = [rows.as_slice(), salt].concat();
        let leaf_hash = *batch_proof.leaf_hash(index).ok_or(AdviceError::MissingLeafHash)?;
        let leaf_word = Word::new(commitment_felts(leaf_hash));
        let merkle_path =
            MerklePath::new(siblings.into_iter().map(|c| Word::new(commitment_felts(c))).collect());
        paths.push((index as u64, leaf_word, merkle_path));
        advice_entries.push((leaf_word, leaf_data));
    }
    let tree = PartialMerkleTree::with_paths(paths).map_err(|_| AdviceError::InvalidMerklePaths)?;
    Ok((tree, advice_entries))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use p3_matrix::dense::RowMajorMatrix;

    use super::*;
    use crate::lmcs::row_list::RowList;

    #[test]
    fn commitment_limbs_are_canonicalized_before_entering_advice() {
        let felts = commitment_felts([Felt::ORDER + 7, u64::MAX, 0, Felt::ORDER - 1]);
        assert_eq!(
            felts.map(|felt| felt.as_canonical_u64()),
            [7, u32::MAX as u64 - 1, 0, Felt::ORDER - 1],
        );
    }

    /// The header must describe the supplied parameters, independently of either relation preset,
    /// and reject settings the recursive verifier does not implement.
    #[test]
    fn security_parameter_header_uses_the_supplied_pcs_params() {
        use crate::{
            grinding::{FoldingGrinding, PcsGrinding},
            testing::params::blinded_mode,
        };

        let params = PcsParams::new(3, 2, 7, 19).unwrap();
        let pcs = PcsGrinding::new(11, FoldingGrinding::uniform(5), 13).unwrap();
        let grinding = GrindingSchedule::from_pcs(pcs);
        let blinded = params.with_mode(blinded_mode(16, 4)).unwrap();
        let header = [19, 13, 11, 5].map(Felt::new_unchecked);
        for supported in [params, blinded] {
            assert_eq!(security_parameter_words(&supported, &grinding), Ok(header));
        }
        // All have a 72-coefficient remainder at height 2^16 but a different transcript.
        for mode in [blinded_mode(15, 4), blinded_mode(16, 0), blinded_mode(16, 2)] {
            let unsupported = params.with_mode(mode).unwrap();
            assert_eq!(unsupported.coefficient_bound(16), blinded.coefficient_bound(16));
            assert_eq!(
                security_parameter_words(&unsupported, &grinding),
                Err(AdviceError::UnsupportedParameters)
            );
        }
        for outer in [[1, 0, 0], [0, 1, 0], [0, 0, 1]] {
            let [auxiliary, composition, ood] = outer;
            let grinding = GrindingSchedule::new(auxiliary, composition, ood, pcs).unwrap();
            assert_eq!(
                security_parameter_words(&params, &grinding),
                Err(AdviceError::UnsupportedGrinding)
            );
        }
        let explicit = PcsGrinding::new(11, FoldingGrinding::per_round(&[5]).unwrap(), 13).unwrap();
        assert_eq!(
            security_parameter_words(&params, &GrindingSchedule::from_pcs(explicit)),
            Err(AdviceError::UnsupportedGrinding)
        );
        for unsupported in
            [(4, 2, 7, 19), (3, 3, 7, 19), (3, 2, 6, 19), (3, 2, 7, 6), (3, 2, 7, 151)]
        {
            let (log_blowup, log_arity, log_final_degree, queries) = unsupported;
            let params = PcsParams::new(log_blowup, log_arity, log_final_degree, queries).unwrap();
            assert_eq!(
                security_parameter_words(&params, &grinding),
                Err(AdviceError::UnsupportedParameters)
            );
        }
    }

    #[test]
    fn malformed_ood_rows_do_not_append_partial_advice() {
        // A valid two-point matrix stages both local and next evaluations before the malformed
        // matrix is encountered. Neither staged group may leak into the caller's advice.
        let valid = RowMajorMatrix::new(vec![QuadFelt::default(); 2], 1);
        let sentinel = Felt::new_unchecked(37);
        for num_values in [0, 1, 3, 6] {
            let mut malformed = RowMajorMatrix::new_col(vec![QuadFelt::default(); num_values]);
            malformed.width = 2;
            let evals = vec![vec![valid.clone()], vec![malformed]];
            let mut output = vec![sentinel];

            assert_eq!(
                append_ood_evaluations(&mut output, &evals),
                Err(AdviceError::InvalidOodMatrix),
                "width-two OOD matrix with {num_values} values must be rejected",
            );
            assert_eq!(output, [sentinel], "malformed OOD rows must not append partial advice");
        }
    }

    /// An incomplete view exercises defensive checks without constructing a STARK or bypassing
    /// the invariants enforced by the concrete LMCS proof constructors.
    #[derive(Default)]
    struct TestBatch {
        opening: Option<RowList<Felt>>,
        path: Option<Vec<[u64; 4]>>,
        salt: Option<Vec<Felt>>,
        leaf_hash: Option<[u64; 4]>,
    }

    impl BatchProofView<Felt, [u64; 4]> for TestBatch {
        fn opening(&self, _index: usize) -> Option<&RowList<Felt>> {
            self.opening.as_ref()
        }

        fn leaf_hash(&self, _index: usize) -> Option<&[u64; 4]> {
            self.leaf_hash.as_ref()
        }

        fn salt(&self, _index: usize) -> Option<&[Felt]> {
            self.salt.as_deref()
        }

        fn path(&self, _index: usize) -> Option<Vec<[u64; 4]>> {
            self.path.clone()
        }

        fn indices(&self) -> impl Iterator<Item = usize> + '_ {
            core::iter::once(0)
        }
    }

    #[test]
    fn incomplete_batch_openings_reject_in_consumption_order() {
        let mut batch = TestBatch::default();
        assert_eq!(
            batch_proof_to_merkle::<[u64; 4], _>(&batch).unwrap_err(),
            AdviceError::MissingOpening,
        );

        batch.opening = Some(RowList::new(vec![Felt::new_unchecked(1)], vec![1]));
        assert_eq!(
            batch_proof_to_merkle::<[u64; 4], _>(&batch).unwrap_err(),
            AdviceError::MissingMerklePath,
        );

        batch.path = Some(vec![[2; 4]]);
        assert_eq!(
            batch_proof_to_merkle::<[u64; 4], _>(&batch).unwrap_err(),
            AdviceError::MissingSalt,
        );

        batch.salt = Some(vec![Felt::new_unchecked(1)]);
        assert_eq!(
            batch_proof_to_merkle::<[u64; 4], _>(&batch).unwrap_err(),
            AdviceError::InvalidSaltWidth,
        );

        batch.salt = Some(Vec::new());
        assert_eq!(
            batch_proof_to_merkle::<[u64; 4], _>(&batch).unwrap_err(),
            AdviceError::MissingLeafHash,
        );
    }

    #[test]
    fn leaf_advice_preserves_padded_rows_and_appends_only_the_raw_salt() {
        let source = [1, 2, 3, 4, 5, 6, 7, 8].map(Felt::new_unchecked);
        let mask = [9, 10, 0, 0, 0, 0, 0, 0].map(Felt::new_unchecked);
        let salt = [11, 12, 13, 14].map(Felt::new_unchecked);
        let mut batch = TestBatch {
            opening: Some(RowList::from_rows([source])),
            path: Some(vec![[2; 4]]),
            salt: Some(Vec::new()),
            leaf_hash: Some([1; 4]),
        };
        let data = |batch: &TestBatch| {
            let (_, mut entries) = batch_proof_to_merkle::<[u64; 4], _>(batch).unwrap();
            entries.pop().unwrap().1
        };
        assert_eq!(data(&batch), source);
        batch.salt = Some(salt.to_vec());
        assert_eq!(data(&batch), [source.as_slice(), &salt].concat());
        batch.opening = Some(RowList::from_rows([source, mask]));
        assert_eq!(data(&batch), [source.as_slice(), &mask, &salt].concat());
    }

    #[test]
    fn batch_openings_reject_invalid_merkle_paths() {
        let batch = TestBatch {
            opening: Some(RowList::new(vec![Felt::new_unchecked(1)], vec![1])),
            path: Some(Vec::new()),
            salt: Some(Vec::new()),
            leaf_hash: Some([1; 4]),
        };
        assert_eq!(
            batch_proof_to_merkle::<[u64; 4], _>(&batch).unwrap_err(),
            AdviceError::InvalidMerklePaths,
        );
    }
}
