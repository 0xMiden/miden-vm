use alloc::vec::Vec;

use p3_dft::{Butterfly, DitButterfly, Layout, TwoAdicSubgroupDft};
use p3_field::TwoAdicField;
use p3_matrix::{
    Matrix,
    dense::{RowMajorMatrix, RowMajorMatrixViewMut},
};
use p3_maybe_rayon::prelude::*;
use p3_util::{log2_strict_usize, reverse_bits_len};

use crate::domain::{Coset, LiftedDomain};

/// Reduce each block of m coefficients modulo X^m - s^m before its coset FFT.
pub(super) fn coefficient_lde<F: TwoAdicField>(
    low: RowMajorMatrix<F>,
    high: &[F],
    domain: LiftedDomain<F>,
    extra_shift: Option<F>,
) -> (RowMajorMatrix<F>, Option<RowMajorMatrix<F>>) {
    let width = low.width;
    let mut coeffs = low.values;
    let log_m = usize::from(domain.log_trace_height());
    let m = domain.trace_height();
    debug_assert_eq!(coeffs.len(), m * width);
    let generator = domain.lde_coset().generator();
    let log_cosets = usize::from(domain.log_blowup());
    let roots: Vec<_> =
        (0..log_m).rev().map(|i| generator.exp_power_of_2(log_cosets + i)).collect();
    let evaluate = |out: &mut [F], shift: F| {
        let step = shift.exp_power_of_2(log_m);
        for (block, factor) in high.chunks(out.len()).zip(step.shifted_powers(step)) {
            for (c, &hi) in out.iter_mut().zip(block) {
                *c += factor * hi;
            }
        }
        coset_fft(out, shift, &roots);
    };
    let mut values = F::zero_vec(domain.lde_height() * width);
    values.par_chunks_mut(m * width).enumerate().for_each(|(slot, out)| {
        let exponent = reverse_bits_len(slot, log_cosets);
        out.copy_from_slice(&coeffs);
        evaluate(out, domain.lde_coset().point_at(exponent as u64));
    });
    let extra = extra_shift.map(|shift| {
        evaluate(&mut coeffs, shift);
        RowMajorMatrix::new(coeffs, width)
    });
    (RowMajorMatrix::new(values, width), extra)
}

/// Split s·H_n into s·H_(n/2) and sω_n·H_(n/2). The two halves of the
/// coefficient buffer reduce modulo X^(n/2) ∓ s^(n/2). Recursing in that
/// order writes bit-reversed rows directly into the commitment's storage.
fn coset_fft<F: TwoAdicField>(values: &mut [F], shift: F, roots: &[F]) {
    let Some((&omega, smaller)) = roots.split_last() else {
        return;
    };
    let (left, right) = values.split_at_mut(values.len() / 2);
    DitButterfly(shift.exp_power_of_2(smaller.len())).apply_to_rows(left, right);
    if smaller.is_empty() {
        return;
    }
    // Keep small transforms on the same worker to reuse the two halves in cache.
    const PARALLEL_THRESHOLD: usize = 1 << 15;
    let parallel = left.len() >= PARALLEL_THRESHOLD;
    let mut even = || coset_fft(left, shift, smaller);
    let mut odd = || coset_fft(right, shift * omega, smaller);
    if parallel {
        join(even, odd);
    } else {
        even();
        odd();
    }
}

/// Coefficient growth for backends implementing the Plonky3 0.8 DFT trait.
pub(super) trait ExpandedCoefficientDft<F: TwoAdicField>: TwoAdicSubgroupDft<F> {
    /// Interpolate the input columns and zero-extend them to `K = input_height <<
    /// coefficient_added_bits` coefficient rows. Call `transform` once, with the layout of
    /// those `K` rows, then evaluate on the coset of size `K << log_blowup` with the given
    /// shift.
    ///
    /// The input height must be a power of two. The output domain must fit the field's
    /// two-adicity, and the output matrix must fit in one allocation.
    fn coset_lde_batch_with_expanded_coefficients(
        &self,
        mut evals: RowMajorMatrix<F>,
        coefficient_added_bits: usize,
        log_blowup: usize,
        shift: F,
        transform: impl FnOnce(&mut RowMajorMatrixViewMut<'_, F>, Layout),
    ) -> Self::Evaluations {
        let n = evals.height();
        let log_n = log2_strict_usize(n);
        let log_k = log_n.checked_add(coefficient_added_bits).expect("height overflow");
        let log_output = log_k.checked_add(log_blowup).expect("LDE height overflow");
        assert!(log_output < usize::BITS as usize && log_output <= F::TWO_ADICITY);
        let output_len =
            (1usize << log_output).checked_mul(evals.width).expect("LDE matrix too large");
        core::alloc::Layout::array::<F>(output_len).expect("LDE allocation too large");
        if coefficient_added_bits == 0 {
            return self.coset_lde_batch_with_transform(evals, log_blowup, shift, transform);
        }

        let stride = 1 << coefficient_added_bits;
        let len = output_len >> log_blowup;

        // Repeated rows represent w(X^stride) when the two subgroup generators are compatible.
        let repeated_generator =
            F::two_adic_generator(log_k).exp_power_of_2(coefficient_added_bits);
        if log_blowup == 0 || repeated_generator != F::two_adic_generator(log_n) {
            let mut coeffs = self.idft_batch(evals);
            coeffs.values.resize(len, F::ZERO);
            transform(&mut coeffs.as_view_mut(), Layout::Natural);
            coeffs.values.resize(output_len, F::ZERO);
            return self.coset_dft_batch(coeffs, shift);
        }

        // Repeating w's evaluations gives w(X^stride) on the K-row subgroup. This lets the
        // backend run its optimized K-row split-coset LDE using only the public DFT interface.
        evals.values.reserve_exact(len - evals.values.len());
        for _ in 0..coefficient_added_bits {
            evals.values.extend_from_within(..);
        }
        self.coset_lde_batch_with_transform(evals, log_blowup, shift, |coeffs, layout| {
            // Undo the exponent stride before exposing the zero-extended coefficients. In
            // bit-reversed order the n live rows occupy a prefix and must spread out instead.
            match layout {
                Layout::Natural => {
                    for i in 1..n {
                        let (dest, src) = coeffs.row_pair_mut(i, i * stride);
                        dest.copy_from_slice(src);
                        src.fill(F::ZERO);
                    }
                },
                Layout::BitReversed => {
                    for i in (1..n).rev() {
                        let (src, dest) = coeffs.row_pair_mut(i, i * stride);
                        dest.copy_from_slice(src);
                        src.fill(F::ZERO);
                    }
                },
            }
            transform(coeffs, layout);
        })
    }
}

impl<F: TwoAdicField, D: TwoAdicSubgroupDft<F>> ExpandedCoefficientDft<F> for D {}

#[cfg(test)]
mod tests {
    use miden_core::Felt;
    use p3_dft::{NaiveDft, Radix2DitParallel};
    use p3_field::{Field, PrimeCharacteristicRing};
    use p3_matrix::bitrev::BitReversibleMatrix;

    use super::*;

    #[test]
    fn coset_fft_matches_backend_in_commitment_order() {
        let dft = Radix2DitParallel::default();
        // Include a partial block, more than one high block, and the parallel FFT threshold.
        for (log_m, width, tail) in [(1, 1, 0), (4, 3, 0), (4, 3, 5), (4, 3, 17), (10, 64, 1)] {
            let domain = LiftedDomain::<Felt>::try_canonical(log_m + 2, 2)
                .unwrap()
                .try_sub_domain(log_m)
                .unwrap();
            let split = domain.trace_height() * width;
            let mut data: Vec<_> = (0..split + width * tail).map(Felt::from_usize).collect();
            let low = RowMajorMatrix::new(data[..split].to_vec(), width);
            let (actual, _) = coefficient_lde(low, &data[split..], domain, None);
            data.resize(domain.lde_height() * width, Felt::ZERO);
            let expected = dft
                .coset_dft_batch(RowMajorMatrix::new(data, width), domain.lde_shift())
                .bit_reverse_rows();
            assert_eq!(actual, expected);
        }
    }

    fn check_expansion(dft: impl TwoAdicSubgroupDft<Felt>) {
        const WIDTH: usize = 3;
        for (n, growth, blowup) in
            [(1, 0, 2), (4, 0, 0), (4, 0, 2), (8, 1, 0), (8, 1, 3), (4, 3, 1), (1, 2, 1)]
        {
            let k = n << growth;
            let output_height = k << blowup;
            let mut coefficients = RowMajorMatrix::new(
                (0..n * WIDTH).map(|i| Felt::from_usize(i + 1)).collect(),
                WIDTH,
            );
            let evals = NaiveDft.dft_batch(coefficients.clone());
            coefficients.values.resize(k * WIDTH, Felt::ZERO);
            let tweak = |i, c| Felt::from_usize(17 * i + c + 5);
            let shift = Felt::GENERATOR;
            let mut calls = 0;
            let actual = dft.coset_lde_batch_with_expanded_coefficients(
                evals,
                growth,
                blowup,
                shift,
                |buf, layout| {
                    calls += 1;
                    assert_eq!(buf.dimensions(), coefficients.dimensions());
                    for i in 0..k {
                        let physical = match layout {
                            Layout::Natural => i,
                            Layout::BitReversed => reverse_bits_len(i, log2_strict_usize(k)),
                        };
                        for (c, val) in buf.row_mut(physical).iter_mut().enumerate() {
                            assert_eq!(*val, coefficients.values[i * WIDTH + c]);
                            *val += tweak(i, c);
                        }
                    }
                },
            );
            assert_eq!(calls, 1);
            assert_eq!(actual.height(), output_height);
            let omega = Felt::two_adic_generator(log2_strict_usize(output_height));
            for (row, x) in omega.shifted_powers(shift).take(output_height).enumerate() {
                for (c, value) in actual.row(row).unwrap().into_iter().enumerate() {
                    let expected = (0..k).rev().fold(Felt::ZERO, |acc, i| {
                        acc * x + coefficients.values[i * WIDTH + c] + tweak(i, c)
                    });
                    assert_eq!(value, expected);
                }
            }
        }
    }

    #[test]
    fn expanded_transform_matches_direct_evaluation() {
        check_expansion(NaiveDft);
        check_expansion(Radix2DitParallel::default());
    }
}
