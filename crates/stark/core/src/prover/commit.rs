//! Trace commitment (LDE + LMCS).
//!
//! This module provides types and functions for committing traces with lifting support:
//!
//! - [`commit_traces`]: Commit traces with lifting support (LDE → LMCS)
//! - [`Committed`]: Wrapper around LMCS tree with domain metadata

use alloc::vec::Vec;

use p3_dft::{Layout, TwoAdicSubgroupDft};
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{
    Dimensions, Matrix,
    bitrev::{BitReversedMatrixView, BitReversibleMatrix},
    dense::{RowMajorMatrix, RowMajorMatrixView, RowMajorMatrixViewMut},
};
use p3_util::{log2_strict_usize, reverse_bits_len};
use tracing::trace_span;

use crate::{
    StarkConfig,
    domain::{Coset, EvaluationDomain, LiftedDomain},
    lmcs::{BlockConsumerFactory, Lmcs, LmcsTree},
    prover::{
        ProverError,
        blinding::{Blinding, matrix_size, salt_matrix},
        lde::{ExpandedCoefficientDft, coefficient_lde},
    },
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
        debug_assert!(eval_domain.size() <= self.tree.leaves()[m].height());
        self.tree.leaves()[m].split_rows(eval_domain.size()).0.bit_reverse_rows()
    }
}

// ============================================================================
// commit_traces
// ============================================================================

/// Commit multiple trace matrices with lifting: LDE → LMCS tree.
///
/// Traces must be sorted by height in ascending order. Each trace is lifted to
/// the max LDE domain using the appropriate nested coset shift.
///
/// The per-coset FFT writes rows in bit-reversed order for the LMCS.
///
/// Returns the committed traces and, for masked traces whose quotient grid would exceed the
/// commitment domain, one private scratch coset in the same matrix order. Only the former
/// enters the transcript. The [`Committed`] wrapper provides:
/// - Commitment root via [`Committed::root()`]
/// - Underlying LMCS tree via [`Committed::tree()`]
/// - Quotient domain views via [`Committed::evals_on_quotient_domain()`]
///
/// # Arguments
/// - `config`: STARK configuration containing PCS params, LMCS, and DFT
/// - `domains`: One pre-validated [`LiftedDomain`] per trace, in the same order as `traces`. The
///   last entry is the batch's max-trace domain (heights are sorted ascending).
/// - `traces`: Trace matrices, in the same order as `domains`. Each must have height matching its
///   paired `domains[i].trace_height()`.
///
/// # Panics
/// - If `domains` and `traces` have different lengths
/// - If any trace's height doesn't match its paired domain's `trace_height()`
///
/// Lifting note: for a trace of height `n` embedded into a max height `n_max`, let
/// `r = n_max / n`. The commitment should behave as if it contains evaluations of the
/// lifted polynomial `f_lift(X) = f(Xʳ)` on the max LDE coset. This is achieved by
/// evaluating the original trace on a *nested* coset with shift gʳ: the map
/// `(g·ω)ʳ = gʳ·ωʳ` sends the max domain down to the smaller one.
pub(super) fn commit_traces<F, EF, SC>(
    config: &SC,
    domains: &[LiftedDomain<F>],
    mut traces: Vec<RowMajorMatrix<F>>,
    blinding: Option<&mut Blinding<'_, F>>,
    needs_extra: impl Fn(usize) -> bool,
) -> Result<(Committed<F, RowMajorMatrix<F>, SC::Lmcs>, Vec<Option<RowMajorMatrix<F>>>), ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    assert_eq!(domains.len(), traces.len(), "domains and traces must have matching lengths");
    assert!(!traces.is_empty(), "at least one trace required");

    let mut blinding = blinding;
    for (trace, domain) in traces.iter().zip(domains) {
        matrix_size::<F>(domain.lde_height(), trace.width())?;
    }
    let last = (blinding.is_none() && config.hash_lde_blocks())
        .then(|| traces.pop().expect("nonempty traces"));
    let mut ldes = Vec::with_capacity(traces.len());
    let mut extra = Vec::new();
    let slack = blinding.is_some() && config.pcs().rate_slack().0 != 0;
    for (idx, (trace, domain)) in traces.into_iter().zip(domains).enumerate() {
        let shift = (slack && needs_extra(idx)).then(|| domain.odd_lde_coset().lde_shift());
        let (lde, scratch) =
            trace_lde(config, idx, trace, domain, blinding.as_deref_mut(), shift, None);
        ldes.push(lde);
        if slack {
            extra.push(scratch);
        }
    }
    let tree = if let Some(trace) = last {
        let idx = ldes.len();
        let domain = &domains[idx];
        let dimensions = Dimensions {
            height: domain.lde_height(),
            width: trace.width(),
        };
        config.lmcs().build_aligned_tree_with_blocks(ldes, dimensions, |make_consumer| {
            trace_lde(config, idx, trace, domain, None, None, make_consumer).0
        })
    } else {
        let height = domains.last().expect("nonempty domains").lde_height();
        let salt = blinding.map(|mode| salt_matrix(config, height, mode)).transpose()?;
        config.lmcs().build_aligned_with_optional_salt(ldes, salt)
    };
    Ok((Committed::new(tree), extra))
}

fn trace_lde<F, EF, SC>(
    config: &SC,
    idx: usize,
    trace: RowMajorMatrix<F>,
    domain: &LiftedDomain<F>,
    blinding: Option<&mut Blinding<'_, F>>,
    extra_shift: Option<F>,
    make_consumer: Option<BlockConsumerFactory<'_, F>>,
) -> (RowMajorMatrix<F>, Option<RowMajorMatrix<F>>)
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let width = trace.width();
    let log_trace_height = domain.log_trace_height();
    let shift = domain.lde_shift();
    let log_blowup = usize::from(domain.log_blowup());
    let mut extra = None;
    let lde = trace_span!(target: "miden::vm::prove", "LDE", trace = idx, log_height = log_trace_height, width)
        .in_scope(|| {
            let dft = config.dft();
            if let Some(blinding) = blinding {
                let n = trace.height();
                // The coefficient transform still needs 2m slots to write (X^m - 1)ρ.
                // With rate slack those slots occupy one of the LDE expansion bits.
                let scratch_bit = usize::from(config.pcs().rate_slack().0 != 0);
                let coefficient_added_bits = usize::from(log_trace_height) + scratch_bit - log2_strict_usize(n);
                dft.coset_lde_batch_with_expanded_coefficients(
                    trace,
                    coefficient_added_bits,
                    log_blowup - scratch_bit,
                    shift,
                    |coeffs, layout| {
                        blind_trace_coefficients(coeffs, layout, n, blinding);
                        if let Some(c) = extra_shift {
                            extra = Some(extra_coset(dft, coeffs, layout, blinding.h, c));
                        }
                    },
                )
                .bit_reverse_rows()
            } else if let Some(make_consumer) = make_consumer {
                dft.coset_lde_batch_with_blocks(trace, log_blowup, shift, |_, _| {}, make_consumer)
                    .bit_reverse_rows()
            } else {
                coefficient_lde(dft.idft_batch(trace), &[], *domain, None).0
            }
        });
    (lde, extra)
}

/// On c·H_m, X^m = c^m. Reduce the same masked coefficients used by the commitment
/// modulo X^m - c^m before evaluating them with a single m-point coset FFT.
fn extra_coset<F: TwoAdicField>(
    dft: &impl TwoAdicSubgroupDft<F, Evaluations: BitReversibleMatrix<F, BitRev = RowMajorMatrix<F>>>,
    coeffs: &RowMajorMatrixViewMut<'_, F>,
    layout: Layout,
    h: usize,
    c: F,
) -> RowMajorMatrix<F> {
    let m = coeffs.height() / 2;
    let width = coeffs.width;
    let log_capacity = log2_strict_usize(2 * m);
    let row = |i: usize| {
        let physical = match layout {
            Layout::Natural => i,
            Layout::BitReversed => reverse_bits_len(i, log_capacity),
        };
        &coeffs.values[physical * width..(physical + 1) * width]
    };
    let mut residue = Vec::with_capacity(m * width);
    let factor = c.exp_power_of_2(log_capacity - 1);
    for i in 0..h {
        residue.extend(row(i).iter().zip(row(m + i)).map(|(&lo, &hi)| lo + factor * hi));
    }
    for i in h..m {
        residue.extend_from_slice(row(i));
    }
    dft.coset_dft_batch(RowMajorMatrix::new(residue, width), c).bit_reverse_rows()
}

/// Replace the zero-extended coefficients of w with those of w(Y^r) + (Y^m - 1)ρ(Y).
fn blind_trace_coefficients<F: TwoAdicField>(
    coeffs: &mut RowMajorMatrixViewMut<'_, F>,
    layout: Layout,
    n: usize,
    blinding: &mut Blinding<'_, F>,
) {
    let capacity = coeffs.height();
    let width = coeffs.width;
    let m = capacity / 2;
    let repeat = m / n;
    debug_assert!(repeat.is_power_of_two() && blinding.h <= m);
    let log_capacity = log2_strict_usize(capacity);
    let physical = |exponent| match layout {
        Layout::Natural => exponent,
        Layout::BitReversed => reverse_bits_len(exponent, log_capacity),
    };
    if repeat > 1 {
        for row in (1..n).rev() {
            let src = physical(row) * width;
            coeffs.values.copy_within(src..src + width, physical(row * repeat) * width);
            coeffs.values[src..src + width].fill(F::ZERO);
        }
    }
    for j in 0..blinding.h {
        let (low, high) = coeffs.row_pair_mut(physical(j), physical(m + j));
        for (lo, hi) in low.iter_mut().zip(high) {
            let coeff = blinding.draw();
            *lo -= coeff;
            *hi += coeff;
        }
    }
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
    fn blinded_coefficients_recover_original_rows_and_native_coset() {
        use p3_dft::NaiveDft;
        use rand::{SeedableRng, rngs::StdRng};

        let domain = LiftedDomain::<Felt>::try_with_extra_capacity(4, 2, 1).unwrap();
        let rows: Vec<_> = Felt::two_adic_generator(2).powers().take(4).collect();
        let make_matrix = || {
            RowMajorMatrix::new(rows.iter().flat_map(|&x| [x, x + Felt::from_u8(3)]).collect(), 2)
        };
        let evaluate = |coeffs: &RowMajorMatrix<Felt>, column, point| {
            coeffs
                .values
                .as_chunks::<2>()
                .0
                .iter()
                .rev()
                .fold(Felt::ZERO, |acc, row| acc * point + row[column])
        };
        let encode = |seed| {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut blinding = crate::prover::blinding::test_blinding(8, &mut rng);
            let mut coeffs = NaiveDft.idft_batch(make_matrix());
            coeffs.values.resize(domain.trace_height() * coeffs.width, Felt::ZERO);
            blind_trace_coefficients(
                &mut coeffs.as_view_mut(),
                Layout::Natural,
                rows.len(),
                &mut blinding,
            );
            coeffs
        };

        let coeffs = encode(13);
        assert_ne!(coeffs.values, encode(17).values);
        assert!(coeffs.values.as_chunks::<2>().0.iter().skip(8).any(|row| row[0] != row[1]));
        for (i, point) in Felt::two_adic_generator(3).powers().take(8).enumerate() {
            let current = rows[i % rows.len()];
            let next = rows[(i + 1) % rows.len()];
            assert_eq!(evaluate(&coeffs, 0, point), current);
            assert_eq!(evaluate(&coeffs, 0, point * Felt::two_adic_generator(3)), next);
            assert_eq!(evaluate(&coeffs, 1, point), current + Felt::from_u8(3));
        }

        let config = crate::testing::configs::goldilocks_poseidon2::test_config();
        let mut rng = StdRng::seed_from_u64(13);
        let mut blinding = crate::prover::blinding::test_blinding(8, &mut rng);
        let (lde, _) =
            trace_lde(&config, 0, make_matrix(), &domain, Some(&mut blinding), None, None);
        for (i, point) in domain.lde_coset().bit_reversed_points().into_iter().enumerate() {
            for column in 0..2 {
                assert_eq!(lde.values[2 * i + column], evaluate(&coeffs, column, point));
            }
        }
    }

    #[test]
    fn separate_coset_matches_the_doubled_grid_with_repetition() {
        use rand::{SeedableRng, rngs::StdRng};

        let mut config = crate::testing::configs::goldilocks_poseidon2::test_config();
        let trace = RowMajorMatrix::new((1..=12).map(Felt::from_u64).collect(), 3);
        // Four original rows repeated on a native 16-row domain under a larger lift.
        let native = LiftedDomain::<Felt>::try_canonical(7, 3).unwrap().try_sub_domain(4).unwrap();
        let wide = LiftedDomain::<Felt>::try_with_extra_capacity(5, 3, 1).unwrap();
        assert_eq!(wide.lde_shift(), native.lde_shift());
        let mut rng = StdRng::seed_from_u64(91);
        let mut mode = crate::prover::blinding::test_blinding(5, &mut rng);
        let (full, _) = trace_lde(&config, 0, trace.clone(), &wide, Some(&mut mode), None, None);

        config.pcs = config.pcs.with_rate_slack(5, 64).unwrap();
        let mut rng = StdRng::seed_from_u64(91);
        let mut mode = crate::prover::blinding::test_blinding(5, &mut rng);
        let (even, extra) = trace_lde(
            &config,
            0,
            trace,
            &native,
            Some(&mut mode),
            Some(native.odd_lde_coset().lde_shift()),
            None,
        );
        // In bit-reversed order the first m odd points follow all Bm even points.
        let (expected, odd) = full.values.split_at(native.lde_height() * full.width);
        assert_eq!(even.values, expected);
        let extra = extra.unwrap();
        assert_eq!(extra.height(), native.trace_height());
        assert_eq!(extra.values, &odd[..native.trace_height() * full.width]);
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
