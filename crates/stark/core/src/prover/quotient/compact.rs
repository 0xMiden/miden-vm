//! Recover the blinded quotient chunks from the reconstruction cosets and one extra coset.

use alloc::{vec, vec::Vec};

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;

use super::{Blinding, ProverError, mask_chunk_coefficients, matrix_size};
use crate::domain::{Coset, EvaluationDomain, TwoAdicSubgroup};

/// Each row of `samples` contains the D reconstruction cosets in order, followed by the
/// first odd coset of the doubled grid. The caller establishes that the sampled values
/// come from a polynomial of degree below (D+1)L, where L is the coset size.
pub(super) fn blinded_chunk_coefficients<F, EF>(
    dft: &impl TwoAdicSubgroupDft<F>,
    samples: Vec<EF>,
    reconstruction: &EvaluationDomain<F>,
    degree_bound: usize,
    blinding: &mut Blinding<'_, F>,
) -> Result<RowMajorMatrix<F>, ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
{
    let rows = reconstruction.trace_height();
    let chunks = reconstruction.quotient_degree();
    let grid = reconstruction.size();
    let width = chunks + 1;
    debug_assert_eq!(samples.len(), rows * width);
    debug_assert!((grid..=grid + rows).contains(&degree_bound));
    debug_assert!(blinding.h <= rows);

    let basis = reconstruction.recomposition_inputs();
    let doubled_subgroup = TwoAdicSubgroup::<F>::new(reconstruction.log_size() + 1);
    let extra_shift = reconstruction.shift() * doubled_subgroup.generator();
    let extra_node = extra_shift.exp_power_of_2(reconstruction.log_trace_height().into());
    // P(Y) = ∏(Y - a_j) = Y^D - a_0^D. The extra node is outside its roots.
    let inverse_product =
        (extra_node.exp_u64(chunks as u64) - basis.first_shift.exp_u64(chunks as u64)).inverse();
    let correction_weights: Vec<_> = basis
        .shift_ratio
        .powers()
        .take(chunks)
        .map(|power| basis.first_weight * power / (extra_node - basis.first_shift * power))
        .collect();
    let inverse_shifts: Vec<_> = reconstruction
        .generator_inverse()
        .shifted_powers(reconstruction.shift_inverse())
        .take(chunks)
        .chain(core::iter::once(extra_shift.inverse()))
        .collect();
    let mut unshift = vec![F::ONE; width];

    // Write Q(X) = ∑_{k<L} X^k A_k(X^L). A length-L inverse transform of the values on
    // s·H_L gives s^k A_k(s^L). Unshifting yields coefficient k of each coset residue.
    let residues = dft.idft_algebra_batch(RowMajorMatrix::new(samples, width));
    let mut coeffs = EF::zero_vec(matrix_size::<EF>(2 * rows, chunks)?);
    let (low, high) = coeffs.split_at_mut(grid);
    let mut excessive_degree = None;
    for (k, ((row, lo), hi)) in residues
        .values
        .chunks_exact(width)
        .zip(low.chunks_exact_mut(chunks))
        .zip(high.chunks_exact_mut(chunks))
        .enumerate()
    {
        // The leading coefficient of A_k is its order-D divided difference: the
        // extra residue divided by P(extra), minus ∑ residue_j / (P'(a_j)(extra-a_j)).
        // It is also coefficient k of Q div P(X^L).
        let mut tail = row[chunks] * unshift[chunks] * inverse_product;
        for j in 0..chunks {
            lo[j] = row[j] * unshift[j];
            tail -= lo[j] * correction_weights[j];
        }
        hi[chunks - 1] = tail;
        if grid + k >= degree_bound && !tail.is_zero() {
            excessive_degree = Some(grid + k);
        }
        for (factor, &inverse_shift) in unshift.iter_mut().zip(&inverse_shifts) {
            *factor *= inverse_shift;
        }
    }
    if let Some(degree) = excessive_degree {
        return Err(ProverError::QuotientDegreeTooHigh { degree, bound: degree_bound });
    }
    Ok(mask_chunk_coefficients(coeffs, reconstruction, blinding))
}
