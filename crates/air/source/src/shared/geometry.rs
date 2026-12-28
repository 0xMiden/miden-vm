//! Common committed-row geometry and independent symbolic security-shape validation.
use miden_ace::EXT_DEGREE;
#[cfg(any(test, feature = "compiler"))]
use miden_core::{Felt, field::QuadFelt};
#[cfg(any(test, feature = "compiler"))]
use miden_stark::air::{ConstraintCounts, ConstraintDegrees, LiftedAir};
#[cfg(any(test, feature = "compiler"))]
use miden_stark::security::{AirShape, LookupShape};

/// Both relations open every committed column at two OOD points, one for the current row
/// and one for the next row.
pub const NUM_OOD_POINTS: u32 = 2;

/// DEEP samples one challenge for columns and one for opening points. For `W` columns and
/// `P` points, the descriptor counts `M = W + P` terms. A batch of length `k` uses exponents
/// `0` through `k - 1`, so the degree bounds sum to `(W - 1) + (P - 1) = M - DEEP_CHALLENGES`.
/// Blinded proofs add a degree-one mask scale outside these two batches.
pub const DEEP_CHALLENGES: u32 = 2;

#[cfg(any(test, feature = "compiler"))]
pub(crate) fn derive_air_shape<A: LiftedAir<Felt, QuadFelt>>(
    airs: &[A],
    lookup: LookupShape,
    alignment: usize,
) -> AirShape {
    let constraints: usize = airs
        .iter()
        .map(|air| ConstraintCounts::from_air::<Felt, QuadFelt, _>(air).total())
        .sum();
    let degree = airs
        .iter()
        .map(|air| ConstraintDegrees::from_air::<Felt, QuadFelt, _>(air).max())
        .max()
        .unwrap_or(0);
    let chunks = degree.saturating_sub(1).max(1).next_power_of_two();
    let widths: usize = airs
        .iter()
        .map(|air| {
            air.preprocessed_width().next_multiple_of(alignment)
                + air.width().next_multiple_of(alignment)
                + (EXT_DEGREE * air.aux_width()).next_multiple_of(alignment)
        })
        .sum();
    let columns = widths + (EXT_DEGREE * chunks).next_multiple_of(alignment);
    AirShape {
        num_composed_constraints: (constraints + airs.len() - 1) as u32,
        max_constraint_degree: degree as u32,
        num_quotient_chunks: chunks as u32,
        max_combo: NUM_OOD_POINTS,
        num_deep_terms: Some(columns as u32 + NUM_OOD_POINTS),
        lookup: Some(lookup),
    }
}

/// Number of DEEP terms for raw committed widths emitted by the relation compiler.
/// Widths are base-field coordinates; each matrix is padded independently.
pub fn num_deep_terms_for_widths(
    raw_widths: &[(usize, usize, usize)],
    chunks: usize,
    alignment: usize,
) -> u32 {
    let columns: usize = raw_widths
        .iter()
        .map(|&(preprocessed, main, aux)| {
            preprocessed.next_multiple_of(alignment)
                + main.next_multiple_of(alignment)
                + aux.next_multiple_of(alignment)
        })
        .sum();
    (columns + (chunks * EXT_DEGREE).next_multiple_of(alignment)) as u32 + NUM_OOD_POINTS
}
