//! # DEEP Quotient for Lifted FRI
//!
//! DEEP reduces evaluation claims to a low-degree test. Let `fᵢ` denote the `W` committed
//! columns after lifting to the common domain, including alignment padding. For each of
//! the `P` opening points `zⱼ`, let `vᵢⱼ` be the claimed value of `fᵢ(zⱼ)`. The
//! verifier samples `α` and `β` after receiving all claims. With indices starting at zero,
//! the DEEP quotient on the LDE domain is
//!
//! ```text
//! Q(X) = Σⱼ βʲ · Σᵢ αᵂ⁻¹⁻ⁱ · (vᵢⱼ - fᵢ(X)) / (zⱼ - X).
//! ```
//!
//! If all claims are correct and each `fᵢ` has degree at most `d`, then `Q` is a polynomial
//! of degree at most `d - 1` because each numerator vanishes at `zⱼ`. Incorrect claims can
//! cancel during batching. The [security estimates](crate::security) account for exceptional
//! values of both challenges.
//!
//! In ordinary mode FRI tests `Q`. In blinded mode the prover also commits to a mask
//! `M`, which is opened only at query positions. After the two batching challenges,
//! the verifier samples an independent scale `s`. FRI then tests `M + s * Q`.
//!
//! ## Batching columns and points
//!
//! All columns share the same opening points. The verifier can therefore compute
//! `f_reduced(X) = Σᵢ αᵂ⁻¹⁻ⁱ · fᵢ(X)` once per query and reuse it at every point.
//! The prover and verifier process columns in commitment order, including padding.
//! The first column has weight `αᵂ⁻¹` and the last has weight `1`. The point weights
//! run from `1` to `βᴾ⁻¹`. Thus the degrees in `α` and `β` are at most `W - 1` and
//! `P - 1`, respectively.
//!
//! ## Lifting shorter columns
//!
//! If the common domain is `r` times the size of a column's domain, the lifted
//! polynomial is `f(Xʳ)`. Its value at `zⱼ` is the original polynomial's value at
//! `zⱼʳ`. In bit-reversed order, each original evaluation occurs `r` times in a row,
//! so the prover can reuse it without materializing the lifted column.
//!
//! ## Opening points
//!
//! The caller must supply nonzero, distinct points outside the trace subgroup `H` and
//! the LDE coset `gK`. This keeps the interpolation and quotient denominators nonzero.

pub(crate) mod interpolate;
pub(crate) mod proof;
pub(crate) mod prover;
pub(crate) mod verifier;

use alloc::vec::Vec;

use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use proof::OpenedValues;

use crate::transcript::{TranscriptError, VerifierChannel};

/// Read OOD evaluation matrices from a verifier channel.
///
/// The prover sends one flat slice per evaluation point containing all matrices'
/// column values concatenated. This function splits by widths and reshapes into
/// per-group, per-matrix `RowMajorMatrix<EF>` with `num_eval_points` rows each.
fn read_eval_matrices<F, EF, Ch>(
    group_widths: &[&[usize]],
    num_eval_points: usize,
    channel: &mut Ch,
) -> Result<OpenedValues<EF>, TranscriptError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    Ch: VerifierChannel<F = F>,
{
    let all_widths: Vec<usize> = group_widths.iter().flat_map(|gw| gw.iter().copied()).collect();
    let total_width: usize = all_widths.iter().sum();

    let mut values: Vec<Vec<EF>> =
        all_widths.iter().map(|&w| Vec::with_capacity(w * num_eval_points)).collect();

    for _ in 0..num_eval_points {
        let flat = channel.receive_algebra_slice::<EF>(total_width)?;
        let mut offset = 0;
        for (m, &w) in all_widths.iter().enumerate() {
            values[m].extend_from_slice(&flat[offset..offset + w]);
            offset += w;
        }
    }

    let mut mat_iter = values
        .into_iter()
        .zip(&all_widths)
        .map(|(vals, &w)| RowMajorMatrix::new(vals, w));
    let evals = group_widths
        .iter()
        .map(|gw| mat_iter.by_ref().take(gw.len()).collect())
        .collect();

    Ok(evals)
}

#[cfg(test)]
mod tests;
