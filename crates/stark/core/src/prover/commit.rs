//! Trace commitment (LDE + LMCS).
//!
//! This module provides types and functions for committing traces with lifting support:
//!
//! - [`commit_traces`]: Commit traces with lifting support (LDE → LMCS)
//! - [`Committed`]: Wrapper around the LMCS tree with quotient domain views
//! - [`TraceCommitment`]: Committed traces and private polynomial data for quotient evaluation

use alloc::vec::Vec;

use p3_dft::{Layout, TwoAdicSubgroupDft};
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{
    Dimensions, Matrix,
    bitrev::{BitReversedMatrixView, BitReversibleMatrix},
    dense::{RowMajorMatrix, RowMajorMatrixView},
};
use p3_util::{log2_strict_usize, reverse_bits_len};
use tracing::trace_span;

use super::{
    AirDomain, ProverError,
    blinding::{Blinding, salt_matrix},
    lde::{coefficient_lde, scratch_evals},
};
use crate::{
    StarkConfig,
    domain::{Coset, EvaluationDomain},
    lmcs::{Lmcs, LmcsTree},
};

// ============================================================================
// Committed
// ============================================================================

/// Committed polynomial evaluations.
///
/// Thin wrapper around an LMCS tree. Per-matrix sizing for quotient evaluation
/// flows through the [`EvaluationDomain`] passed to
/// [`evals_on_quotient_domain`](Self::evals_on_quotient_domain) — the wrapper
/// itself doesn't carry domain metadata, so accessing matrix `m`'s evaluation
/// view doesn't trigger a per-call sub-domain construction (which would compute
/// a multiplicative inverse).
///
/// # Type Parameters
///
/// - `F`: Scalar field element type
/// - `M`: Matrix type (e.g., `RowMajorMatrix<F>`)
/// - `L`: LMCS configuration type
pub struct Committed<F, M, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
    M: Matrix<F>,
{
    /// The underlying LMCS tree.
    tree: L::Tree<M>,
}

impl<F, M, L> Committed<F, M, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
    M: Matrix<F>,
{
    /// Create a new `Committed` wrapper around an LMCS tree.
    #[inline]
    pub fn new(tree: L::Tree<M>) -> Self {
        Self { tree }
    }

    /// Get the commitment root.
    #[inline]
    pub fn root(&self) -> L::Commitment {
        self.tree.root()
    }

    /// Get a reference to the underlying tree.
    #[inline]
    pub fn tree(&self) -> &L::Tree<M> {
        &self.tree
    }
}

impl<F, L> Committed<F, RowMajorMatrix<F>, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
{
    /// Return a zero-copy view of matrix `m` on the quotient evaluation domain.
    ///
    /// This returns evaluations over the quotient coset `gJ ⊆ gK` for matrix `m`,
    /// sized to the per-matrix trace height times `eval_domain.quotient_degree()`.
    ///
    /// The tree commits to LDE evaluations on `gK` (size `N·B`). The `RowMajorMatrix`
    /// stores bit-reversed evaluations; `gJ` appears as the first `N·D` rows, so this is
    /// a zero-copy prefix view followed by `bit_reverse_rows()` to expose natural order.
    ///
    /// # Panics
    ///
    /// Panics if `m >= num_matrices()`.
    pub fn evals_on_quotient_domain(
        &self,
        m: usize,
        eval_domain: &EvaluationDomain<F>,
    ) -> BitReversedMatrixView<RowMajorMatrixView<'_, F>> {
        debug_assert_eq!(
            eval_domain.lifted().lde_height(),
            self.tree.leaves()[m].height(),
            "eval_domain LDE height must match matrix m's tree height",
        );
        self.tree.leaves()[m].split_rows(eval_domain.size()).0.bit_reverse_rows()
    }
}

// ============================================================================
// commit_traces
// ============================================================================

/// Private matrices and their quotient data in commitment order.
pub(super) struct TraceCommitment<F: TwoAdicField, L: Lmcs<F = F>> {
    pub committed: Committed<F, RowMajorMatrix<F>, L>,
    /// In blinded proofs, each matrix may need extra current and next evaluations.
    pub scratch: Vec<Option<RowMajorMatrix<F>>>,
    /// Coefficients at degrees m and above, in row-major order for each blinded matrix.
    pub tails: Vec<Vec<F>>,
}

/// Borrow a trace's coefficients before the LDE reuses the transform buffer.
/// Each row holds one degree across all base-field columns. The mask tail, if present,
/// follows the transform output in natural degree order.
pub(super) struct TraceCoefficients<'a, F> {
    low: RowMajorMatrixView<'a, F>,
    high: &'a [F],
    layout: Layout,
    lift: usize,
}

impl<'a, F> TraceCoefficients<'a, F> {
    /// Express degrees in the common variable. Only the low part can be bit-reversed.
    pub(super) fn lifted_rows(self) -> impl Iterator<Item = (usize, &'a [F])> {
        let width = self.low.width;
        let height = self.low.values.len() / width;
        let log_height = log2_strict_usize(height);
        self.low
            .values
            .chunks_exact(width)
            .chain(self.high.chunks_exact(width))
            .enumerate()
            .map(move |(i, row)| {
                let k = match self.layout {
                    Layout::BitReversed if i < height => reverse_bits_len(i, log_height),
                    _ => i,
                };
                (k * self.lift, row)
            })
    }
}

/// Commit multiple trace matrices with lifting: LDE → LMCS tree.
///
/// Traces must be sorted by native height in ascending order. Each trace is lifted to
/// the max LDE domain using the appropriate nested coset shift.
///
/// Only the bit-reversed LDEs enter the tree. Scratch rows and high coefficients
/// stay with the prover for quotient evaluation and OOD openings.
///
/// Returns a [`TraceCommitment`] whose [`Committed`] wrapper provides:
/// - Commitment root via [`Committed::root()`]
/// - Underlying LMCS tree via [`Committed::tree()`]
/// - Quotient domain views via [`Committed::evals_on_quotient_domain()`]
///
/// Lifting note: for a trace of native height `n` embedded into a max height `n_max`, let
/// `r = n_max / n`. The commitment should behave as if it contains evaluations of the
/// lifted polynomial `f_lift(X) = f(Xʳ)` on the max LDE coset. This is achieved by
/// evaluating the native trace on a *nested* coset with shift gʳ: the map
/// `(g·ω)ʳ = gʳ·ωʳ` sends the max domain down to the smaller one.
///
/// # Arguments
/// - `config`: STARK configuration containing PCS params, LMCS, and DFT
/// - `domains`: One pre-validated [`AirDomain`] per trace, in the same order as `traces`. The last
///   entry is the batch's max-trace domain (heights are sorted ascending).
/// - `traces`: Trace matrices in the same order as `domains`. Each input must have the original
///   height `domains[i].domain.trace_height() >> domains[i].log_repeat`.
/// - `blinding`: Private randomness for masks and leaf salts. Blinded proofs can repeat the input
///   before masking.
/// - `inspect`: Borrows each trace's coefficients, including any mask, once in commitment order.
///   The view is valid only until the transform resumes.
///
/// # Panics
/// - If `domains` and `traces` have different lengths
/// - If the batch is empty
pub(super) fn commit_traces<F, EF, SC>(
    config: &SC,
    domains: &[AirDomain<F>],
    mut traces: Vec<RowMajorMatrix<F>>,
    mut blinding: Option<&mut Blinding<'_, F>>,
    mut inspect: impl FnMut(TraceCoefficients<'_, F>),
) -> Result<TraceCommitment<F, SC::Lmcs>, ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    assert_eq!(domains.len(), traces.len());
    let largest = domains.last().expect("at least one trace required").domain;
    let height = largest.lde_height();
    let mut visit = |low: RowMajorMatrixView<'_, F>, high: &[F], layout| {
        let lift = largest.trace_height() / low.height();
        inspect(TraceCoefficients { low, high, layout, lift });
    };
    let mut scratch = Vec::new();
    let mut tails = Vec::new();

    // With block hashing, the LMCS consumes the last trace's LDE blocks as the DFT
    // produces them. Blinded proofs also need the mask coefficients.
    let last = (blinding.is_none() && config.hash_lde_blocks()).then(|| traces.pop().unwrap());
    let mut ldes = Vec::with_capacity(domains.len());
    for (idx, (trace, air)) in traces.into_iter().zip(domains).enumerate() {
        let domain = air.domain;
        let width = trace.width();
        let log_height = domain.log_trace_height();
        let _span = trace_span!(target: "miden::vm::prove", "LDE", trace = idx, log_height, width)
            .entered();
        let len = domain.lde_height().checked_mul(width).ok_or(ProverError::BlindingCapacity)?;
        core::alloc::Layout::array::<F>(len).map_err(|_| ProverError::BlindingCapacity)?;
        let m = domain.trace_height();
        debug_assert_eq!(trace.height(), m >> air.log_repeat);
        let mut low = config.dft().idft_batch(trace);
        if let Some(blinding) = blinding.as_deref_mut() {
            debug_assert!(blinding.h <= m);

            // Repeating n rows to height m maps T(X) to T(X^(m/n)).
            if air.log_repeat > 0 {
                let repeat = 1usize << air.log_repeat;
                let mut spaced = F::zero_vec(m * width);
                for (src, dst) in
                    low.values.chunks_exact(width).zip(spaced.chunks_mut(repeat * width))
                {
                    dst[..width].copy_from_slice(src);
                }
                low.values = spaced;
            }

            // Add (X^m - 1) rho(X), preserving every repeated trace row.
            let high: Vec<_> = (0..blinding.h * width).map(|_| blinding.draw()).collect();
            for (coeff, mask) in low.values.iter_mut().zip(&high) {
                *coeff -= *mask;
            }
            scratch
                .push(air.needs_scratch().then(|| scratch_evals(&low, &high, domain, air.samples)));
            visit(low.as_view(), &high, Layout::Natural);
            ldes.push(coefficient_lde(low, &high, domain));
            tails.push(high);
        } else {
            visit(low.as_view(), &[], Layout::Natural);
            ldes.push(coefficient_lde(low, &[], domain));
        }
    }
    let tree = if let Some(trace) = last {
        let idx = ldes.len();
        let dimensions = Dimensions { height, width: trace.width() };
        config.lmcs().build_aligned_tree_with_blocks(ldes, dimensions, |consumer| {
            let domain = domains[idx].domain;
            let Some(consumer) = consumer else {
                let low = config.dft().idft_batch(trace);
                visit(low.as_view(), &[], Layout::Natural);
                return coefficient_lde(low, &[], domain);
            };
            config
                .dft()
                .coset_lde_batch_with_blocks(
                    trace,
                    domain.log_blowup().into(),
                    domain.lde_shift(),
                    |low, order| visit(low.as_view(), &[], order),
                    consumer,
                )
                .bit_reverse_rows()
        })
    } else {
        let salt = match blinding {
            Some(rng) => salt_matrix(config.pcs().mode().salt_width(), height, rng)?,
            None => None,
        };
        config.lmcs().build_aligned_with_optional_salt(ldes, salt)
    };
    Ok(TraceCommitment {
        committed: Committed::new(tree),
        scratch,
        tails,
    })
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use alloc::vec;

    use p3_field::PrimeCharacteristicRing;
    use p3_util::reverse_bits_len;

    use super::*;
    use crate::testing::configs::goldilocks_poseidon2::Felt;

    #[test]
    fn lifted_degrees_respect_the_transform_layout_and_natural_mask_tail() {
        let low = RowMajorMatrix::new((0u64..8).map(Felt::from_u64).collect(), 2);
        let high = [8, 9, 10, 11].map(Felt::from_u64);
        for (layout, degrees) in [
            (Layout::Natural, [0, 2, 4, 6, 8, 10]),
            (Layout::BitReversed, [0, 4, 2, 6, 8, 10]),
        ] {
            let trace = TraceCoefficients {
                low: low.as_view(),
                high: &high,
                layout,
                lift: 2,
            };
            let rows = trace.lifted_rows().collect::<Vec<_>>();
            assert_eq!(rows.len(), degrees.len());
            for (i, (degree, row)) in rows.into_iter().enumerate() {
                assert_eq!(degree, degrees[i]);
                assert_eq!(row, [2 * i, 2 * i + 1].map(Felt::from_usize));
            }
        }
    }

    #[test]
    fn split_rows_truncates_correctly() {
        // Create a 16x4 matrix (LDE height = 16, width = 4)
        let data: Vec<Felt> = (0u64..64).map(Felt::from_u64).collect();
        let matrix = RowMajorMatrix::new(data, 4);

        // Truncate to 8 rows via split_rows
        let truncated = matrix.split_rows(8).0;
        assert_eq!(truncated.height(), 8);
        assert_eq!(truncated.width(), 4);

        // Verify first row is unchanged
        let row: Vec<Felt> = truncated.row(0).unwrap().into_iter().collect();
        assert_eq!(
            row,
            vec![Felt::from_u64(0), Felt::from_u64(1), Felt::from_u64(2), Felt::from_u64(3)]
        );
    }

    #[test]
    fn bit_reverse_rows_gives_natural_order() {
        // Create an 8x2 matrix with values that let us verify bit-reversal
        // Row i (bit-reversed) contains [2*i, 2*i+1]
        let data: Vec<Felt> = (0u64..16).map(Felt::from_u64).collect();
        let matrix = RowMajorMatrix::new(data, 2);

        let natural = matrix.as_view().bit_reverse_rows();
        assert_eq!(natural.height(), 8);
        assert_eq!(natural.width(), 2);

        // General verification: natural row i should have values from bit-reversed row bitrev(i)
        for i in 0..8 {
            let br_i = reverse_bits_len(i, 3);
            let natural_row: Vec<Felt> = natural.row(i).unwrap().into_iter().collect();
            let expected: Vec<Felt> =
                vec![Felt::from_u64((br_i * 2) as u64), Felt::from_u64((br_i * 2 + 1) as u64)];
            assert_eq!(natural_row, expected, "mismatch at natural row {i}");
        }
    }

    #[test]
    fn truncate_then_bit_reverse() {
        // Create a 16x2 matrix
        let data: Vec<Felt> = (0u64..32).map(Felt::from_u64).collect();
        let matrix = RowMajorMatrix::new(data, 2);

        // Truncate to 8 rows and convert to natural order
        let truncated_natural = matrix.split_rows(8).0.bit_reverse_rows();
        assert_eq!(truncated_natural.height(), 8);
        assert_eq!(truncated_natural.width(), 2);

        for i in 0..8 {
            assert_eq!(
                truncated_natural.row(i).unwrap().into_iter().count(),
                2,
                "row {i} should have 2 elements"
            );
        }
    }
}
