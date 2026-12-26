//! Common STARK transcript and opening data consumed by MASM recursive verifiers.
//!
//! Relation adapters validate their proof shapes and supply their statement-specific headers and
//! ACE circuits. These helpers encode the common proof payload without selecting a relation or
//! changing the order of its AIRs.

use alloc::vec::Vec;

use miden_core::{
    Felt, Word,
    advice::{AdviceInputs, AdviceMap, AdviceStack},
    crypto::merkle::{MerklePath, MerkleStore, PartialMerkleTree},
    field::QuadFelt,
    program::proof_request_key,
};
use miden_crypto::field::BasedVectorSpace;

use crate::{
    ProofMode, config::EidosLmcs, lmcs::proof::BatchProofView, pcs::OpenedValues, proof::StarkProof,
};

/// A malformed proof component encountered while encoding recursive verifier advice.
#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
#[error("{}", self.message())]
pub enum AdviceError {
    UnsupportedParameters,
    #[error("FRI grinding schedule has {provided} entries, but the recursive limit is {max}")]
    UnsupportedGrinding {
        provided: usize,
        max: usize,
    },
    UnsupportedSecurityShape,
    UnsupportedHashFunction,
    InvalidOodMatrix,
    MissingOpening,
    MissingMerklePath,
    MissingSalt,
    InvalidSaltWidth,
    MissingLeafHash,
    InvalidMerklePaths,
}

impl AdviceError {
    /// Returns a static description. Use `Display` to include the schedule length and limit.
    pub fn message(self) -> &'static str {
        match self {
            Self::UnsupportedParameters => {
                "PCS geometry, proof mode or query count is unsupported by the MASM verifier"
            },
            Self::UnsupportedGrinding { .. } => "FRI grinding schedule exceeds the recursive limit",
            Self::UnsupportedSecurityShape => {
                "instance or AIR shape exceeds the MASM estimator envelope"
            },
            Self::UnsupportedHashFunction => "recursive verification requires Eidos",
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

/// Log blowups accepted by the recursive verifier (`LOG_BLOWUP_MIN` and `LOG_BLOWUP_MAX` in
/// `stark/constants.masm`).
pub const RECURSIVE_LOG_BLOWUPS: core::ops::RangeInclusive<u8> = 3..=6;
/// Base-two logarithm of the recursive verifier's FRI folding arity.
pub const RECURSIVE_LOG_FOLDING_ARITY: u8 = 2;
/// Base-two logarithm of the maximum number of FRI remainder coefficients.
const RECURSIVE_LOG_FINAL_DEGREE: u8 = 7;
/// Query counts accepted by the recursive verifier (`stark/constants.masm`).
const RECURSIVE_QUERIES: core::ops::RangeInclusive<u32> = 7..=150;

// At the smallest blowup, a trace can have 2^29 rows. Reducing it to 2^7 coefficients
// takes (29 - 7) / 2 folds of arity four.
const FOLD_SLOTS: usize = 11;

/// Packs the proof parameters for the recursive verifier into two felts.
///
/// Both layouts use four-way FRI folds and a log blowup in [`RECURSIVE_LOG_BLOWUPS`].
/// The VM passes the layout tag separately.
/// For blinded proofs the tag raises the ordinary remainder cap from 128 to
/// 144 coefficients and specifies four salt elements per private leaf.
///
/// The `stark_params` felt contains the log blowup, little-endian query count, auxiliary,
/// composition, OOD and DEEP difficulties, and the schedule tag, in that byte order. Tag zero
/// denotes uniform grinding. An explicit schedule of length `n` has tag `n + 1`. The
/// `fri_grinding` felt holds eleven five-bit fold slots followed by the query difficulty. Unused
/// slots are zero. The core library's `proof_parameters::decode` validates both felts, and
/// `random_coin::init_seed` absorbs the decoded values in the native preamble's order.
///
/// # Errors
///
/// Returns [`AdviceError::UnsupportedParameters`] if the geometry, proof mode or query count
/// is unsupported, or [`AdviceError::UnsupportedGrinding`] if an explicit schedule has more
/// than eleven entries.
pub fn packed_proof_parameters(params: &crate::ProtocolParams) -> Result<[Felt; 2], AdviceError> {
    const SLOT_BITS: usize = 5;

    validate_recursive_geometry(params)?;
    let grinding = &params.grinding;
    params.validate::<Felt>().map_err(|_| AdviceError::UnsupportedParameters)?;
    let (tag, folds) = match grinding.folding.per_round_bits() {
        Some(entries) => {
            let folds = entries
                .iter()
                .rev()
                .fold(0u64, |acc, &bits| (acc << SLOT_BITS) | u64::from(bits));
            (entries.len() as u8 + 1, folds)
        },
        None => (0, grinding.folding.uniform_bits().expect("uniform schedule") as u64),
    };
    let [queries_lo, queries_hi] = (params.num_queries as u16).to_le_bytes();
    let stark_params = u64::from_le_bytes([
        params.log_blowup,
        queries_lo,
        queries_hi,
        grinding.auxiliary,
        grinding.composition,
        grinding.ood,
        grinding.deep,
        tag,
    ]);
    let fri_grinding = folds | ((u64::from(grinding.query)) << (FOLD_SLOTS * SLOT_BITS));
    // The tag is at most 12 and the query difficulty occupies bits 55..60. Both fit in 60 bits.
    Ok([Felt::new_unchecked(stark_params), Felt::new_unchecked(fri_grinding)])
}

pub(crate) fn validate_recursive_geometry(
    params: &crate::ProtocolParams,
) -> Result<(), AdviceError> {
    if let Some(entries) = params.grinding.folding.per_round_bits()
        && entries.len() > FOLD_SLOTS
    {
        return Err(AdviceError::UnsupportedGrinding { provided: entries.len(), max: FOLD_SLOTS });
    }
    let supported_geometry = RECURSIVE_LOG_BLOWUPS.contains(&params.log_blowup)
        && params.log_folding_arity == RECURSIVE_LOG_FOLDING_ARITY
        && params.log_final_degree == RECURSIVE_LOG_FINAL_DEGREE
        && RECURSIVE_QUERIES.contains(&params.num_queries);
    if let ProofMode::Blinded { extra_final_coefficients, salt_width } = params.mode
        && (extra_final_coefficients.get() != 16 || salt_width != 4)
    {
        return Err(AdviceError::UnsupportedParameters);
    }
    if !supported_geometry {
        return Err(AdviceError::UnsupportedParameters);
    }
    Ok(())
}

/// Builds request-keyed advice for an Eidos proof, leaving the advice stack empty.
///
/// The adapter supplies the packed parameters, relation-specific fields and original heights
/// in `proof_stream`, plus the ACE circuit and any claim witnesses in `relation_entries`.
/// The verifier loads the completed stream from the map using [`proof_request_key`].
///
/// # Errors
///
/// Returns an error for malformed OOD matrices, openings or Merkle paths.
pub fn build_request_advice<'a>(
    verifier_root: Word,
    claim_commitment: Word,
    stark: &StarkProof<QuadFelt, EidosLmcs>,
    mut proof_stream: Vec<Felt>,
    relation_entries: impl IntoIterator<Item = (Word, &'a [Felt])>,
) -> Result<AdviceInputs, AdviceError> {
    append_proof_payload(&mut proof_stream, stark)?;

    // MASM fetches authentication paths from the store and opened rows by leaf hash.
    let mut store = MerkleStore::new();
    let mut map = AdviceMap::default();
    let pcs = &stark.pcs_proof;
    for batch in pcs.deep_witnesses.iter().chain(&pcs.fri_witnesses) {
        let (tree, entries) = batch_proof_to_merkle(batch)?;
        store.extend(tree.inner_nodes());
        map.extend(entries);
    }
    map.extend(relation_entries);
    map.insert(proof_request_key(verifier_root, claim_commitment), proof_stream);
    Ok(AdviceInputs::new(AdviceStack::default(), map, store))
}

/// Appends commitments, auxiliary finals, grinding witnesses, DEEP evaluations, and the FRI proof.
///
/// The adapter must first append its proof parameters and relation-specific statement data and
/// heights. Each grinding witness follows the transcript data that precedes its challenge.
/// Auxiliary final groups and opening matrices retain the parsed proof's order.
fn append_proof_payload(
    stream: &mut Vec<Felt>,
    stark: &StarkProof<QuadFelt, EidosLmcs>,
) -> Result<(), AdviceError> {
    let pcs = &stark.pcs_proof;
    stream.extend_from_slice(&commitment_felts(stark.main_commit));
    stream.push(stark.auxiliary_pow_witness);
    stream.extend_from_slice(&commitment_felts(stark.aux_commit));
    for aux_values in &stark.all_aux_values {
        stream.extend_from_slice(&challenge_felts(aux_values));
    }
    stream.push(stark.composition_pow_witness);
    stream.extend_from_slice(&commitment_felts(stark.quotient_commit));
    stream.push(stark.ood_pow_witness);

    // The verifier consumes the DEEP alpha's two extension coordinates high-first.
    let deep_alpha = pcs.deep_proof.challenge_columns;
    let deep_coeffs: &[Felt] = deep_alpha.as_basis_coefficients_slice();
    stream.extend_from_slice(&[deep_coeffs[1], deep_coeffs[0]]);
    append_ood_evaluations(stream, &pcs.deep_proof.evals)?;
    stream.push(pcs.deep_proof.pow_witness);

    for round in &pcs.fri_proof.rounds {
        stream.extend_from_slice(&commitment_felts(round.commitment));
        stream.push(round.pow_witness);
    }
    stream.extend_from_slice(&QuadFelt::flatten_to_base(pcs.fri_proof.final_poly.to_vec()));
    stream.push(pcs.query_pow_witness);
    Ok(())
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
    stream: &mut Vec<Felt>,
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
    stream.extend_from_slice(&QuadFelt::flatten_to_base(local_values));
    stream.extend_from_slice(&QuadFelt::flatten_to_base(next_values));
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
    use alloc::{string::ToString, vec};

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

    /// The two felts describe the supplied parameters, independently of either relation preset,
    /// at every accepted log blowup, and settings the recursive verifier does not implement are
    /// rejected.
    #[test]
    fn packed_proof_parameters_encode_the_supplied_parameters() {
        use crate::{
            ProtocolParams,
            grinding::{FoldingGrinding, GrindingSchedule},
            testing::params::blinded_mode,
        };

        let params = ProtocolParams {
            log_blowup: 3,
            log_folding_arity: 2,
            log_final_degree: 7,
            num_queries: 150,
            mode: ProofMode::Clear,
            grinding: GrindingSchedule {
                auxiliary: 1,
                composition: 2,
                ood: 3,
                deep: 4,
                folding: FoldingGrinding::uniform(5),
                query: 31,
            },
        };
        let pack = |params: &ProtocolParams| {
            packed_proof_parameters(params).map(|felts| felts.map(|felt| felt.as_canonical_u64()))
        };
        // Bytes from the lowest: log blowup, the query count, four difficulties, and the tag.
        assert_eq!(pack(&params), Ok([0x0004_0302_0100_9603, (31 << 55) | 5]));
        let mut altered = params;
        altered.grinding.folding = FoldingGrinding::uniform(32);
        assert_eq!(pack(&altered), Err(AdviceError::UnsupportedParameters));
        // The first and last fold slots exercise both ends of an explicit schedule.
        let bits = [17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 29];
        altered.grinding.folding = FoldingGrinding::per_round(&bits).unwrap();
        assert_eq!(pack(&altered), Ok([0x0c04_0302_0100_9603, (31 << 55) | (29 << 50) | 17]));
        altered.grinding.folding = FoldingGrinding::per_round(&[0; 12]).unwrap();
        let error = pack(&altered).unwrap_err();
        assert_eq!(error, AdviceError::UnsupportedGrinding { provided: 12, max: 11 });
        assert_eq!(
            error.to_string(),
            "FRI grinding schedule has 12 entries, but the recursive limit is 11"
        );
        for log_blowup in RECURSIVE_LOG_BLOWUPS {
            assert_eq!(
                pack(&ProtocolParams { log_blowup, ..params }),
                Ok([0x0004_0302_0100_9600 | u64::from(log_blowup), (31 << 55) | 5])
            );
        }
        let below = RECURSIVE_LOG_BLOWUPS.start() - 1;
        let above = RECURSIVE_LOG_BLOWUPS.end() + 1;
        for (log_blowup, log_folding_arity, log_final_degree, num_queries) in [
            (below, 2, 7, 19),
            (above, 2, 7, 19),
            (3, 3, 7, 19),
            (3, 2, 6, 19),
            (3, 2, 7, 6),
            (3, 2, 7, 151),
        ] {
            let unsupported = ProtocolParams {
                log_blowup,
                log_folding_arity,
                log_final_degree,
                num_queries,
                ..params
            };
            unsupported.validate::<Felt>().unwrap();
            assert_eq!(pack(&unsupported), Err(AdviceError::UnsupportedParameters));
        }

        // The layout tag, rather than either packed felt, selects the blinded parameters.
        let blinded = ProtocolParams { mode: blinded_mode(16, 4), ..params };
        assert_eq!(pack(&blinded), pack(&params));
        // Matching the remainder length alone does not identify the transcript.
        let bound = blinded.validate::<Felt>().unwrap().coefficient_bound(16);
        for mode in [blinded_mode(15, 4), blinded_mode(16, 0), blinded_mode(16, 2)] {
            let unsupported = ProtocolParams { mode, ..params };
            assert_eq!(unsupported.validate::<Felt>().unwrap().coefficient_bound(16), bound);
            assert_eq!(pack(&unsupported), Err(AdviceError::UnsupportedParameters));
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
