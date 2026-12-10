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

use crate::domain::LiftedDomain;

/// FRI protocol parameters.
///
/// Controls the trade-off between proof size, prover time, and verifier time.
///
/// Higher arity reduces the number of FRI rounds (fewer Merkle tree commitments) but increases
/// per-query proof size (each opening reveals `arity` siblings). `log_final_degree` reduces the
/// number of rounds and therefore the number of Merkle commitments; if too large, the final
/// polynomial's coefficients dominate the proof size.
///
/// The LDE blowup factor is **not** stored here — it is a structural property of the codeword
/// being tested and is read from the [`LiftedDomain`] passed to
/// [`num_rounds`](Self::num_rounds), [`final_poly_degree`](Self::final_poly_degree),
/// [`FriPolys::new`](prover::FriPolys::new), and
/// [`FriOracle::new`](verifier::FriOracle::new).
#[derive(Clone, Copy, Debug)]
pub(crate) struct FriParams {
    /// The FRI folding strategy.
    ///
    /// Determines the folding arity (2, 4, or 8).
    pub(crate) fold: FriFold,

    /// Log₂ of the ordinary terminal coefficient target.
    ///
    /// The target determines the number of rounds before applying rate slack.
    /// Final polynomial coefficients are sent in descending degree order
    /// `[cₙ, ..., c₁, c₀]` for direct Horner evaluation by the verifier.
    pub(crate) log_final_degree: u8,

    /// Relative slack in the terminal coefficient count, expressed as a fraction.
    pub(crate) rate_slack: (u8, u8),

    /// Grinding bits before each folding challenge.
    pub(crate) folding_pow_bits: usize,
}

impl FriParams {
    /// Compute the number of folding rounds for a trace of height `2^log_rows`.
    ///
    /// Each round reduces the domain by `2^log_arity`. We fold until the domain
    /// size is at most `2^(log_final_degree + log_blowup)`.
    /// The LDE blowup cancels when comparing the initial and terminal domain sizes.
    /// Keep the ordinary folding schedule even when the coefficient bound has slack.
    pub(super) fn rounds(&self, log_rows: u8) -> usize {
        // `saturating_sub` covers the degenerate "LDE already at or below target" case.
        // Round up even when the folding factor doesn't divide the number of steps
        // evenly. The last round may overshoot, leaving the ordinary coefficient
        // count strictly below the target.
        usize::from(log_rows.saturating_sub(self.log_final_degree).div_ceil(self.fold.log_arity()))
    }

    /// Compute the number of folding rounds for an LDE codeword evaluated on `domain`.
    ///
    /// `PcsParams::new` rejects parameter sets whose target final domain is too small
    /// to be reachable by fixed-arity folding for all valid domains.
    #[inline]
    pub fn num_rounds<F: TwoAdicField>(&self, domain: &LiftedDomain<F>) -> usize {
        self.rounds(domain.log_trace_height())
    }

    /// Round the extra coefficients up once, after all full-arity folds. The ordinary
    /// target can overshoot by up to log_arity - 1 bits, with a minimum of one coefficient.
    pub(super) fn final_len(&self, log_rows: u8) -> usize {
        let log_fold = self.rounds(log_rows) * usize::from(self.fold.log_arity());
        let ordinary = 1usize << usize::from(log_rows).saturating_sub(log_fold);
        let (num, den) = self.rate_slack;
        // A validated LDE of blowup >= 2 has space for twice the ordinary count.
        let extra = (ordinary as u128 * u128::from(num)).div_ceil(u128::from(den));
        ordinary + extra as usize
    }

    /// Number of terminal coefficients read or written on the wire.
    ///
    /// After `num_rounds` folding rounds, the LDE domain shrinks from
    /// `2^domain.log_lde_height()` to `2^(log_lde_height − num_rounds × log_arity)`.
    /// The ordinary coefficient count is then `final_domain_size / blowup`, with
    /// a minimum of one coefficient.
    ///
    /// Due to `div_ceil` in the round count, this may be smaller than
    /// `2^log_final_degree` when the folding doesn't divide evenly. Rate slack
    /// applies to this actual count.
    #[inline]
    pub fn final_poly_degree<F: TwoAdicField>(&self, domain: &LiftedDomain<F>) -> usize {
        self.final_len(domain.log_trace_height())
    }
}

#[cfg(test)]
mod tests;
