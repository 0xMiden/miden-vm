//! The conjectured score assumes a list size of `L = 1` and uses the unique-decoding bounds
//! for DEEP batching and FRI folds. It pairs these assumptions with the random-words
//! approximation to the FRI query rate over the full challenge field.

use super::{
    COLLISION_LABEL, Geometry, LOOKUP_LABEL, ProofSecurityParameters, SecurityEstimateError,
    SecurityTerm, fixed,
    rounds::{Accounting, Batch, Decoding, Query, Rounds, Scores},
};

impl ProofSecurityParameters {
    /// Returns the conjectured score for each round of a verified proof.
    ///
    /// Use the parameters returned by the verifier. When a minimum is configured, the
    /// verifier compares it with the lowest score in this report, rounded down to whole bits.
    /// An invalid descriptor yields seven zero scores. Use
    /// [`Self::try_conjectured_security_report`] to inspect the error.
    pub fn conjectured_security_report(&self) -> SecurityReport {
        self.try_conjectured_security_report()
            .unwrap_or_else(|_| SecurityReport::from_scores(Scores::default(), 0))
    }

    /// Returns the conjectured level in whole bits, rounded down, or zero on invalid input.
    pub fn conjectured_security_level(&self) -> u32 {
        self.conjectured_security_report().security_level()
    }

    /// Computes [`Self::conjectured_security_report`] with explicit descriptor errors.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityEstimateError`] for unsupported geometry, sampling assumptions,
    /// schedules or AIR counts. This checks the estimator inputs without verifying a proof.
    pub fn try_conjectured_security_report(&self) -> Result<SecurityReport, SecurityEstimateError> {
        let geometry = Geometry::validate_descriptor(self)?;
        let cap = self.instance_shape.cap();
        let log_n = fixed::from_bits(geometry.domain.ilog2());
        let rate = fixed::query_rate(
            log_n.saturating_sub(fixed::log_loss(geometry.coefficients)),
            log_n.saturating_sub(fixed::log_lower(geometry.coefficients)),
        );
        let rounds = Rounds::new(self, geometry, Accounting::Conjectured)?;
        // TODO: Revisit `L = 1` and the unique-decoding formulas for `B(g)` in light of
        // recent results on Reed-Solomon list decoding and mutual correlated agreement.
        let candidate = rounds.candidate(Decoding {
            list_loss: 0,
            batching_loss: Batch::singleton_loss,
            query: Query::PerDraw { rate, cap },
        });
        let scores = candidate.evaluate(&self.protocol_params);
        Ok(SecurityReport::from_scores(scores, cap))
    }
}

/// Conjectured security scores in transcript order, followed by the collision bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityReport {
    terms: [SecurityTerm; 7],
}

impl SecurityReport {
    /// Lookup, composition, OOD, DEEP, folding, queries and collision, in that order.
    /// A missing round receives the report ceiling. The folding term gives the weakest
    /// active fold, or the ceiling when the remainder needs no folding.
    pub const fn terms(&self) -> &[SecurityTerm; 7] {
        &self.terms
    }

    /// The first term attaining the minimum score.
    pub const fn binding_term(&self) -> SecurityTerm {
        let mut weakest = self.terms[0];
        let mut i = 1;
        while i < self.terms.len() {
            if self.terms[i].bits < weakest.bits {
                weakest = self.terms[i];
            }
            i += 1;
        }
        weakest
    }

    /// The weakest score in Q16 units.
    pub const fn attained(&self) -> u64 {
        self.binding_term().bits
    }

    /// The weakest score in whole bits, rounded down.
    pub const fn security_level(&self) -> u32 {
        fixed::to_bits(self.attained())
    }

    fn from_scores(scores: Scores, cap: u64) -> Self {
        Self {
            terms: [
                SecurityTerm::new(LOOKUP_LABEL, scores.lookup.unwrap_or(cap)),
                SecurityTerm::new("constraint-composition", scores.composition),
                SecurityTerm::new("out-of-domain", scores.ood),
                SecurityTerm::new("deep-composition", scores.batching.unwrap_or(cap)),
                SecurityTerm::new("fri-folding", scores.folding.unwrap_or(cap)),
                SecurityTerm::new("fri-query", scores.queries),
                SecurityTerm::new(COLLISION_LABEL, cap),
            ],
        }
    }
}
