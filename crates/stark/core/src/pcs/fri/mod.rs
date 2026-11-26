//! # FRI Protocol Implementation
//!
//! Fast Reed-Solomon Interactive Oracle Proof for low-degree testing.
//! Proves that a committed polynomial has degree below a target bound.
//!
//! ## Domain Convention
//!
//! This FRI implementation treats inputs as evaluations over the unshifted two-adic
//! subgroup. If the PCS evaluates over a coset `gK`, the shift is absorbed into
//! the polynomial: `Q'(X) = Q(g·X)`. The low-degree test is run on `Q'` using
//! subgroup points.
//!
//! ## Type vocabulary
//!
//! FRI takes its initial domain as a [`LiftedDomain<F>`](crate::domain::LiftedDomain) —
//! the protocol-level LDE object carrying both the LDE subgroup size and the blowup
//! ratio relative to the trace. The unshifted subgroup view is reached via
//! `domain.lde_coset().subgroup()`. Each fold round shrinks the working subgroup by the
//! folding arity, derived via [`TwoAdicSubgroup::shrink`](crate::domain::TwoAdicSubgroup::shrink)
//! (or per-round generator squaring inside the round loop, which is equivalent and avoids
//! re-querying `F::two_adic_generator`). Internal `arity`-th roots of unity used by the fold
//! operations come from `TwoAdicSubgroup::<F>::new(log_arity).generator()`. Routing every
//! two-adic root and every multiplicative coset shift through these encapsulation types keeps
//! `F::two_adic_generator` and `F::GENERATOR` confined to their single canonical sites.

pub(crate) mod fold;
pub(crate) mod proof;
pub(crate) mod prover;
pub(crate) mod verifier;

use fold::FriFold;
use p3_field::TwoAdicField;

use crate::{domain::LiftedDomain, grinding::FoldingGrinding, pcs::PcsParamsError};

/// FRI protocol parameters.
///
/// Controls the trade-off between proof size, prover time, and verifier time.
///
/// Higher arity reduces the number of FRI rounds (fewer Merkle tree commitments) but increases
/// per-query proof size (each opening reveals `arity` siblings). `log_final_degree` reduces the
/// number of rounds and therefore the number of Merkle commitments; if too large, the final
/// polynomial's coefficients dominate the proof size.
///
/// The trace height in [`LiftedDomain`] gives the initial coefficient bound. Each full fold
/// divides that bound and the evaluation domain size by the same arity.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FriParams {
    /// The FRI folding strategy.
    ///
    /// Determines the folding arity (2, 4, or 8).
    pub(crate) fold: FriFold,

    /// Log₂ of the maximum number of final polynomial coefficients.
    ///
    /// Folding stops when the coefficient bound is at most `2^log_final_degree`.
    /// Final polynomial coefficients are sent in descending degree order
    /// `[cₙ, ..., c₁, c₀]` for direct Horner evaluation by the verifier.
    pub(crate) log_final_degree: u8,
}

impl FriParams {
    pub(super) fn try_num_rounds<F: TwoAdicField>(
        self,
        domain: &LiftedDomain<F>,
    ) -> Result<usize, PcsParamsError> {
        let log_trace_height = domain.log_trace_height();
        self.fold
            .num_rounds(u32::from(log_trace_height), u32::from(self.log_final_degree))
            .ok_or(PcsParamsError::FoldingExceedsDegree {
                log_trace_height,
                log_folding_arity: self.fold.log_arity(),
                log_final_degree: self.log_final_degree,
            })
    }

    /// Number of full folds for a validated domain.
    pub fn num_rounds<F: TwoAdicField>(self, domain: &LiftedDomain<F>) -> usize {
        self.try_num_rounds(domain)
            .expect("FRI parameters validated for this trace height")
    }

    /// Difficulties for the active folds, after the PCS has validated this proof's domain.
    pub(super) fn round_difficulties<'a, F: TwoAdicField>(
        self,
        domain: &LiftedDomain<F>,
        folding: &'a FoldingGrinding,
    ) -> impl ExactSizeIterator<Item = usize> + 'a {
        (0..self.num_rounds(domain)).map(move |round| {
            folding.bits(round).expect("validated FRI schedule covers the domain")
        })
    }

    /// Number of final polynomial coefficients after all full folds on a validated domain.
    #[inline]
    pub fn final_poly_len<F: TwoAdicField>(self, domain: &LiftedDomain<F>) -> usize {
        let folded_bits = self.num_rounds(domain) * usize::from(self.fold.log_arity());
        1 << (usize::from(domain.log_trace_height()) - folded_bits)
    }
}

#[cfg(test)]
mod tests;
