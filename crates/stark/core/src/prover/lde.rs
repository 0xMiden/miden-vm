use alloc::vec::Vec;

use p3_dft::{Butterfly, DitButterfly, TwoAdicSubgroupDft};
use p3_field::TwoAdicField;
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use p3_maybe_rayon::prelude::*;
use p3_util::reverse_bits_len;

use super::blinding::Blinding;
use crate::domain::{Coset, LiftedDomain};

/// On s·H_m the mask (X^m - 1)ρ reduces to (s^m - 1)ρ. Interpolate the original
/// trace once, then adjust only the first h rows of each coset's coefficients.
pub(super) fn masked_lde<F: TwoAdicField>(
    dft: &impl TwoAdicSubgroupDft<F>,
    trace: RowMajorMatrix<F>,
    domain: LiftedDomain<F>,
    blinding: &mut Blinding<'_, F>,
    extra_shift: Option<F>,
) -> (RowMajorMatrix<F>, Option<RowMajorMatrix<F>>) {
    let width = trace.width;
    let m = domain.trace_height();
    let n = trace.height();
    debug_assert!(blinding.h <= m && n <= m);
    let repeat = m / n;
    let mut coeffs = dft.idft_batch(trace).values;
    if repeat > 1 {
        // Repeating the trace evaluates w(X^repeat) on the larger subgroup.
        coeffs.resize(m * width, F::ZERO);
        for i in (1..n).rev() {
            let src = i * width;
            coeffs.copy_within(src..src + width, src * repeat);
            coeffs[src..src + width].fill(F::ZERO);
        }
    }
    let mask: Vec<_> = (0..blinding.h * width).map(|_| blinding.draw()).collect();
    for (lo, &rho) in coeffs.iter_mut().zip(&mask) {
        *lo -= rho;
    }
    let result = coefficient_lde(RowMajorMatrix::new(coeffs, width), &mask, domain, extra_shift);
    blinding.tails.push(mask);
    result
}

/// Reduce each block of m coefficients modulo X^m - s^m before its coset FFT.
/// The FRI rounding of the independent DEEP mask can give it several high blocks.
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

#[cfg(test)]
mod tests {
    use miden_core::Felt;
    use p3_dft::Radix2DitParallel;
    use p3_field::PrimeCharacteristicRing;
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
}
