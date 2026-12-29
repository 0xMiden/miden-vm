//! Merkle openings for the recursive agreement estimator.

use alloc::{vec, vec::Vec};
use core::ops::RangeInclusive;

use miden_core::{
    Word,
    crypto::merkle::{InnerNodeInfo, MerklePath, MerkleTree, NodeIndex},
    proof::HashFunction,
};
use miden_utils_sync::OnceLockCompat;
use p3_maybe_rayon::prelude::*;

use super::{
    Accounting, FiniteAgreement, Geometry, ProofSecurityParameters, Rounds, SecurityEstimateError,
    fixed,
};
use crate::{
    grinding::GrindingSchedule,
    proof::{
        ProofLayout, StarkParameterError, StarkParameters,
        params::{LOG_BLOWUPS, QUERY_COUNTS},
    },
    security::{
        AirShape, CHALLENGE_FIELD_BITS, COLLISION_RESISTANCE, InstanceShape, protocol_params,
    },
};

/// One relation and proof layout in a recursive estimator's profile table.
pub struct ProfileRelation {
    pub air: AirShape,
    pub layout: ProofLayout,
    /// The lookup score must agree at both endpoints for every stored profile.
    pub boundary_terms: RangeInclusive<u32>,
}

/// A Merkle index of the round bounds used by the recursive agreement estimator.
///
/// The high byte of the leaf index encodes the relation, log blowup and log height.
/// The low byte is the rank of an agreement count within that shape.
pub struct FiniteProfiles {
    relations: &'static [ProfileRelation],
    index: &'static [u8],
    top: OnceLockCompat<MerkleTree>,
    subtrees: [OnceLockCompat<Option<MerkleTree>>; WIDTH],
}

const DEPTH: u8 = 8;
const WIDTH: usize = 1 << DEPTH;
const FIRST_HEIGHT: u32 = 16;
const HEIGHT_SLOTS: usize = 16;
const BLOWUP_SLOTS: usize = 4;

impl FiniteProfiles {
    /// Binds the ordered relations to their generated index. The relation order
    /// must match the verifier's encoding of the high byte.
    ///
    /// Use the trusted output of [`Self::generate`] for the same relations.
    ///
    /// # Panics
    ///
    /// Panics if the relation list exceeds the two-bit selector or if a relation has
    /// no lookup argument. A malformed index can panic when a subtree is first read.
    pub const fn new(relations: &'static [ProfileRelation], index: &'static [u8]) -> Self {
        assert!(relations.len() <= WIDTH / (BLOWUP_SLOTS * HEIGHT_SLOTS));
        let mut i = 0;
        while i < relations.len() {
            assert!(relations[i].air.lookup.is_some(), "profile requires LogUp");
            i += 1;
        }
        Self {
            relations,
            index,
            top: OnceLockCompat::new(),
            subtrees: [const { OnceLockCompat::new() }; WIDTH],
        }
    }

    /// Opens a profile attaining the native estimate for the given shape and packed
    /// `[stark_params, fri_grinding]`. Returns its rank and the inner nodes of the Merkle path.
    ///
    /// # Errors
    ///
    /// Rejects unsupported shapes, inconsistent proof parameters and stale subtree roots.
    pub fn open(
        &self,
        shape: u8,
        words: [u64; 2],
    ) -> Result<(u8, Vec<InnerNodeInfo>), SecurityEstimateError> {
        let shape = usize::from(shape);
        let params = StarkParameters::from_words(words).map_err(|err| match err {
            StarkParameterError::LogBlowup(_) => SecurityEstimateError::InvalidDomain,
            _ => SecurityEstimateError::InvalidSchedule,
        })?;
        let proof = self.descriptor(shape, params).ok_or(SecurityEstimateError::InvalidShape)?;
        let geometry = Geometry::two_openings(&proof)?;
        let rounds = Rounds::new(&proof, geometry, Accounting::Finite)?;
        let best = proof.best_finite_report(&rounds)?;
        let top = self.top.get_or_init(|| tree(shape_roots(self.index)));
        let agreements = agreements(self.index, shape);
        let slot = &self.subtrees[shape];
        let subtree = if let Some(tree) = slot.get() {
            tree
        } else {
            // A Rayon worker waiting for its peers can pick up a second request for this
            // shape. Finish the parallel work before locking the cache slot.
            let leaves = agreements.par_iter().map(|&a| profile(&rounds, a)).collect();
            // The expected root is fixed for this shape. A mismatch means the embedded
            // index is stale. Keep only trees that match it.
            slot.get_or_init(|| {
                let subtree = tree(leaves);
                (top.get_node(node(shape)).unwrap() == subtree.root()).then_some(subtree)
            })
        };
        let subtree = subtree.as_ref().ok_or(SecurityEstimateError::InvalidShape)?;

        // The first count with the same integral round scores gives at least
        // as many query bits as the native choice.
        let rank = agreements
            .partition_point(|&a| a <= best.agreement)
            .checked_sub(1)
            .ok_or(SecurityEstimateError::NoCandidate)?;
        let leaf = subtree.get_node(node(rank)).unwrap();
        let mut path: Vec<_> = subtree.get_path(node(rank)).unwrap().into();
        path.extend_from_slice(top.get_path(node(shape)).unwrap().nodes());
        let index = (shape * WIDTH + rank) as u64;
        let nodes = MerklePath::new(path).authenticated_nodes(index, leaf).unwrap().collect();
        Ok((rank as u8, nodes))
    }

    /// Recomputes the host index and the root embedded in MASM from the relation metadata.
    ///
    /// # Panics
    ///
    /// Panics if a relation does not fit the verifier's encoding, a boundary count
    /// changes a stored score, or the profiles exceed the index capacity.
    pub fn generate(&self) -> (Vec<u8>, Word) {
        let mut roots = vec![Word::default(); WIDTH];
        let mut counts = Vec::new();
        let mut offsets = Vec::with_capacity(2 * (WIDTH + 1));
        offsets.extend(0u16.to_le_bytes());
        for (id, root) in roots.iter_mut().enumerate() {
            // Scores exclude grinding. The stored rate applies to every admissible query count.
            let params =
                StarkParameters::new(log_blowup(id), *QUERY_COUNTS.start(), GrindingSchedule::NONE)
                    .expect("profile parameters must fit the proof header");
            if let Some(lo) = self.descriptor(id, params) {
                let hi = ProofSecurityParameters {
                    num_lookup_boundary_terms: *self.relations[relation_index(id)]
                        .boundary_terms
                        .end(),
                    ..lo
                };
                let leaves = generate_subtree(&lo, &hi);
                for leaf in &leaves {
                    counts.extend(
                        u32::try_from(leaf[0].as_canonical_u64() - 1).unwrap().to_le_bytes(),
                    );
                }
                *root = tree(leaves).root();
            }
            offsets.extend(u16::try_from(counts.len() / 4).unwrap().to_le_bytes());
        }
        let mut index = Vec::new();
        for root in &roots {
            index.extend(root.as_bytes());
        }
        index.extend(offsets);
        index.extend(counts);
        (index, tree(roots).root())
    }

    // GrindingPlans validates the PCS geometry and query range at construction.
    pub(super) fn supports(&self, proof: &ProofSecurityParameters, layout: ProofLayout) -> bool {
        proof.hash_fn == HashFunction::Eidos
            && proof.instance_shape.collision_resistance == COLLISION_RESISTANCE
            && proof.instance_shape.log_max_height >= FIRST_HEIGHT
            && self.relations.iter().any(|r| {
                r.layout == layout
                    && r.air == proof.air_shape
                    && r.boundary_terms.contains(&proof.num_lookup_boundary_terms)
            })
    }

    // The generator checks that every stored profile has the same lookup score
    // at both ends of the boundary range. The lower endpoint suffices for selection.
    fn descriptor(&self, id: usize, params: StarkParameters) -> Option<ProofSecurityParameters> {
        let relation = self.relations.get(relation_index(id))?;
        let h = FIRST_HEIGHT + (id % HEIGHT_SLOTS) as u32;
        let (pcs, grinding) = params.resolve(relation.layout);
        let b = pcs.log_blowup();
        if b != log_blowup(id)
            || h + u32::from(b) + u32::from(relation.layout == ProofLayout::Blinded) > 32
        {
            return None;
        }
        Some(ProofSecurityParameters {
            protocol_params: protocol_params(&pcs, &grinding),
            instance_shape: InstanceShape {
                log_max_height: h,
                field_bits: CHALLENGE_FIELD_BITS,
                collision_resistance: COLLISION_RESISTANCE,
            },
            hash_fn: HashFunction::Eidos,
            air_shape: relation.air,
            num_ood_points: 2,
            num_lookup_boundary_terms: *relation.boundary_terms.start(),
        })
    }
}

fn relation_index(id: usize) -> usize {
    id / (BLOWUP_SLOTS * HEIGHT_SLOTS)
}

fn log_blowup(id: usize) -> u8 {
    *LOG_BLOWUPS.start() + ((id / HEIGHT_SLOTS) % BLOWUP_SLOTS) as u8
}

// The host stores the 256 subtree roots, 257 little-endian u16 offsets into the
// agreement array, and the representatives as little-endian u32 values A - 1.
// Only the selected subtree needs its scores reconstructed from the native model.
fn shape_roots(index: &[u8]) -> Vec<Word> {
    index[..32 * WIDTH]
        .as_chunks::<32>()
        .0
        .iter()
        .map(|bytes| Word::try_from(bytes).expect("valid profile root"))
        .collect()
}

fn agreements(index: &[u8], shape: usize) -> Vec<u64> {
    let data = &index[32 * WIDTH..];
    let offset =
        |i: usize| usize::from(u16::from_le_bytes(data[2 * i..2 * i + 2].try_into().unwrap()));
    let counts = &data[2 * (WIDTH + 1)..];
    counts[4 * offset(shape)..4 * offset(shape + 1)]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&b| u64::from(u32::from_le_bytes(b)) + 1)
        .collect()
}

fn node(index: usize) -> NodeIndex {
    NodeIndex::new(DEPTH, index as u64).unwrap()
}

fn tree(mut leaves: Vec<Word>) -> MerkleTree {
    assert!(leaves.len() <= WIDTH);
    leaves.resize(WIDTH, Word::default());
    MerkleTree::new(leaves).unwrap()
}

/// The first four bytes hold lookup, composition, OOD and DEEP. The remaining twelve
/// bytes hold folds in transcript order, padded with the collision bound.
/// Adding integer grinding to these scores commutes with rounding down.
fn scores(rounds: &Rounds, point: FiniteAgreement) -> [u8; 16] {
    let (_, c) = point.candidate(rounds);
    let mut scores = [COLLISION_RESISTANCE as u8; 16];
    let early = [c.lookup.unwrap(), c.composition, c.ood, c.batching.unwrap()];
    for (i, site) in early.into_iter().chain(c.folds).enumerate() {
        scores[i] = fixed::to_bits(site.score(0)) as u8;
    }
    scores
}

/// The query rate retains Q26 precision until MASM multiplies it by the
/// verified query count. The agreement count distinguishes a leaf from padding.
fn profile(rounds: &Rounds, agreement: u64) -> Word {
    let point = FiniteAgreement::new(rounds.geometry(), agreement).unwrap();
    let scores = scores(rounds, point);
    let rate = point.agreement().rate_q26() as u32;
    let mut tail = [0; 8];
    tail[..4].copy_from_slice(&rate.to_le_bytes());
    tail[4..].copy_from_slice(&scores[12..]);
    Word::try_from([
        agreement,
        u64::from(u32::from_le_bytes(scores[..4].try_into().unwrap())),
        u64::from_le_bytes(scores[4..12].try_into().unwrap()),
        u64::from_le_bytes(tail),
    ])
    .unwrap()
}

fn generate_subtree(lo: &ProofSecurityParameters, hi: &ProofSecurityParameters) -> Vec<Word> {
    use alloc::collections::BTreeMap;

    use crate::grinding::MAX_GRINDING_BITS;

    let rounds = |proof| {
        let geometry = Geometry::two_openings(proof).expect("profile requires two openings");
        Rounds::new(proof, geometry, Accounting::Finite).expect("valid profile shape")
    };
    let lower = rounds(lo);
    let upper = rounds(hi);

    // For a target T and query grinding g, the native search tests the last
    // agreement delivering max(0, T - g) bits from the queries. Enumerating
    // that difference covers every target and schedule without a policy choice.
    let mut choices = BTreeMap::new();
    for t in 0..=COLLISION_RESISTANCE {
        for q in QUERY_COUNTS {
            if let Some(p) = FiniteAgreement::last_for_queries(lower.geometry(), q as u32, 0, t) {
                choices.entry(p.count).or_insert(t);
            }
        }
    }
    let mut leaves = Vec::new();
    let mut previous = None;
    for (a, t) in choices {
        let point = FiniteAgreement::new(lower.geometry(), a).unwrap();
        let base = scores(&lower, point);
        // Even maximum grinding cannot bring this choice up to t.
        if base.iter().any(|&v| u32::from(v) + u32::from(MAX_GRINDING_BITS) < t) {
            continue;
        }
        // Only lookup depends on the boundary count. Its score
        // decreases monotonically, so equality at the endpoints covers all sizes.
        if lo != hi {
            let (_, c) = point.candidate(&upper);
            assert_eq!(
                fixed::to_bits(c.lookup.unwrap().score(0)),
                u32::from(base[0]),
                "boundary counts change the lookup score at agreement {a} for {lo:?}",
            );
        }
        if previous != Some(base) {
            leaves.push(profile(&lower, a));
            previous = Some(base);
        }
    }
    assert!(!leaves.is_empty() && leaves.len() <= WIDTH);
    leaves
}
