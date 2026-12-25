//! Evaluate column polynomials given in coefficient order on nested cosets.

use alloc::vec::Vec;

use p3_dft::{Butterfly, DitButterfly};
use p3_field::{TwoAdicField, add_scaled_slice_in_place};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use p3_maybe_rayon::prelude::*;
use p3_util::{log2_strict_usize, reverse_bits_len};

use crate::domain::{Coset, LiftedDomain};

/// Evaluate `low(X) + X^m high(X)` on the LDE coset in physical bit-reversed
/// order. The first m coefficient rows form `low`. Each contiguous m-row
/// block in the output is a coset of the row subgroup.
pub(super) fn coefficient_lde<F: TwoAdicField>(
    low: RowMajorMatrix<F>,
    high: &[F],
    domain: LiftedDomain<F>,
) -> RowMajorMatrix<F> {
    debug_assert_eq!(low.height(), domain.trace_height());
    debug_assert!(high.len() <= low.values.len());
    let mut values = F::zero_vec(domain.lde_height() * low.width);
    values.par_chunks_mut(low.values.len()).enumerate().for_each(|(i, block)| {
        let index = reverse_bits_len(i, domain.log_blowup().into());
        let shift = domain.lde_coset().point_at(index as u64);
        evaluate_coset(block, &low, high, shift);
    });
    RowMajorMatrix::new(values, low.width)
}

/// At full quotient degree every committed row is already in use. Evaluate
/// the extra k points on the odd coset and their successors separately.
/// Bit reversal puts the current rows first and the successors second, so a
/// natural-order view interleaves the two evaluations of each constraint.
pub(super) fn scratch_evals<F: TwoAdicField>(
    low: &RowMajorMatrix<F>,
    high: &[F],
    domain: LiftedDomain<F>,
    k: usize,
) -> RowMajorMatrix<F> {
    debug_assert!(k.is_power_of_two() && k <= low.height() / 2);
    let shift = domain.odd_lde_coset().lde_shift();
    let mut values = F::zero_vec(2 * k * low.width);
    let (current, next) = values.split_at_mut(k * low.width);
    join(
        || evaluate_coset(current, low, high, shift),
        || evaluate_coset(next, low, high, shift * domain.trace_subgroup().generator()),
    );
    RowMajorMatrix::new(values, low.width)
}

/// Reduce modulo X^k - shift^k before the k-point transform. Since k divides
/// m, the tail starts on a block boundary even for a short scratch coset.
fn evaluate_coset<F: TwoAdicField>(out: &mut [F], low: &RowMajorMatrix<F>, high: &[F], shift: F) {
    let log_k = log2_strict_usize(out.len() / low.width);
    let step = shift.exp_power_of_2(log_k);
    let mut blocks = low.values.chunks(out.len()).chain(high.chunks(out.len()));
    out.copy_from_slice(blocks.next().unwrap());
    for (block, scale) in blocks.zip(step.shifted_powers(step)) {
        add_scaled_slice_in_place(&mut out[..block.len()], block, scale);
    }
    let roots: Vec<_> = (1..=log_k).map(F::two_adic_generator).collect();
    coset_fft(out, &roots, shift);
}

/// On the even and odd halves of s·H_n, X^(n/2) equals ±s^(n/2).
/// One butterfly on the coefficient halves therefore reduces the problem
/// to two half-size transforms, writing bit-reversed rows in place.
fn coset_fft<F: TwoAdicField>(values: &mut [F], roots: &[F], shift: F) {
    let Some((&root, smaller)) = roots.split_last() else {
        return;
    };
    let (even, odd) = values.split_at_mut(values.len() / 2);
    DitButterfly(shift.exp_power_of_2(smaller.len())).apply_to_rows(even, odd);
    if smaller.is_empty() {
        return;
    }
    let odd_shift = shift * root;
    if roots.len() > 4 && should_split(even.len(), size_of::<F>() * 2) {
        join(|| coset_fft(even, smaller, shift), || coset_fft(odd, smaller, odd_shift));
    } else {
        coset_fft(even, smaller, shift);
        coset_fft(odd, smaller, odd_shift);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use miden_core::Felt;
    use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::{bitrev::BitReversibleMatrix, dense::RowMajorMatrix};

    use super::coefficient_lde;
    use crate::testing::canonical_domain;

    #[test]
    fn coset_fft_matches_backend_in_commitment_order() {
        let dft = Radix2DitParallel::default();
        // Include partial and full high blocks and a wide matrix for the parallel FFT.
        for (log_m, width, tail) in [(1, 1, 0), (4, 3, 0), (4, 3, 5), (4, 3, 16), (10, 64, 1)] {
            let domain = canonical_domain::<Felt>(log_m + 2, 2).try_sub_domain(log_m).unwrap();
            let split = domain.trace_height() * width;
            let mut data: Vec<_> = (0..split + width * tail).map(Felt::from_usize).collect();
            let low = RowMajorMatrix::new(data[..split].to_vec(), width);
            let actual = coefficient_lde(low, &data[split..], domain);
            data.resize(domain.lde_height() * width, Felt::ZERO);
            let expected = dft
                .coset_dft_batch(RowMajorMatrix::new(data, width), domain.lde_shift())
                .bit_reverse_rows();
            assert_eq!(actual, expected);
        }
    }
}
