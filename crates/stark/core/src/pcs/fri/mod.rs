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

    /// Log₂ of the ordinary terminal coefficient cap.
    ///
    /// Folding stops when the ordinary coefficient count is at most `2^log_final_degree`.
    /// Blinded proofs use the same rounds with the additional rate slack below.
    /// Final polynomial coefficients are sent in descending degree order
    /// `[cₙ, ..., c₁, c₀]` for direct Horner evaluation by the verifier.
    pub(crate) log_final_degree: u8,
    /// Relative slack applied to the ordinary coefficient count after the final fold.
    pub(crate) rate_slack: (u8, u8),
}

impl FriParams {
    /// Each full fold divides both the coefficient count and domain size by the arity,
    /// so the LDE blowup cancels. The last fold can take the ordinary count below the
    /// cap. Rate slack preserves this schedule.
    pub(super) fn try_num_rounds(self, log_trace_height: u8) -> Result<usize, PcsParamsError> {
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
        self.try_num_rounds(domain.log_trace_height())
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

    /// Number of terminal coefficients read or written on the wire.
    ///
    /// After folding, the ordinary bound is the final domain size divided by the blowup.
    /// Apply the rate slack to that actual count, including when it falls below the cap.
    #[inline]
    pub fn final_poly_len<F: TwoAdicField>(self, domain: &LiftedDomain<F>) -> usize {
        let folded_bits = self.num_rounds(domain) * usize::from(self.fold.log_arity());
        self.terminal_coefficients(usize::from(domain.log_trace_height()) - folded_bits)
            .expect("validated LDE has room for the slack-adjusted remainder")
    }

    /// The final fold can undershoot the ordinary cap. Round the slack up once on
    /// the actual terminal count. A 1/8 increase takes 64 or 128 to 72 or 144.
    pub(super) fn terminal_coefficients(self, log_ordinary: usize) -> Option<usize> {
        let ordinary = 1usize.checked_shl(log_ordinary as u32)?;
        let (num, den) = self.rate_slack;
        let extra = (ordinary as u128 * u128::from(num)).div_ceil(u128::from(den));
        ordinary.checked_add(extra as usize)
    }
}

#[cfg(test)]
mod tests;
