//! The conjectured estimate treats the decoding list as a singleton up to capacity.
//! Under this heuristic, algebraic rounds pay their root counts without a list multiplier.
//! FRI queries use the random-words rate over the ambient field.

use miden_core::proof::HashFunction;

use super::{
    COLLISION_LABEL, Candidate, Geometry, LOOKUP_LABEL, ProofSecurityParameters, Query, Scores,
    SecurityEstimateError, SecurityTerm, Site, fixed,
};

impl ProofSecurityParameters {
    /// Estimates the conjectured security of a verified proof for each protocol round.
    ///
    /// The verifier uses the weakest round to enforce its minimum. Use parameters returned
    /// by the verifier that authenticated the proof. An invalid descriptor yields seven zero
    /// terms. Use [`Self::try_conjectured_security_report`] to inspect the error.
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
        let candidate = self.conjectured_candidate(&geometry, cap)?;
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

impl ProofSecurityParameters {
    fn conjectured_candidate(
        &self,
        geometry: &Geometry,
        cap: u64,
    ) -> Result<Candidate<impl Iterator<Item = Site> + use<>>, SecurityEstimateError> {
        // The collision bound can lower the report ceiling below the sampling support.
        let support = self.sampling_bits();
        debug_assert!(cap <= support);
        let params = self.protocol_params;
        let air = self.air_shape;
        let h = self.instance_shape.log_max_height;
        let log_domain = h + params.log_blowup;
        let a = params.log_folding_arity;
        let base = move |coefficient, log_size| {
            support.saturating_sub(fixed::log_loss(coefficient) + fixed::from_bits(log_size))
        };

        let lookup = self
            .lookup_loss_inputs()
            .map(|(coefficient, boundary)| Site::capped(base(coefficient, h), cap, boundary));
        let composition = Site::capped(base(u64::from(air.num_composed_constraints), 0), cap, 0);

        // Eidos OOD sampling rejects at most 2^63 of 2^126 candidates, so one Q16 unit
        // after the cap covers conditioning.
        let degree = air.ood_degree(geometry.height, geometry.height, u64::from(air.max_combo))?;
        // Replacing H by the coefficient bound K in the column degrees increases
        // the OOD degree by at most K/H. The selector degrees still depend on H.
        let log_k = fixed::log_loss(geometry.coefficients);
        let expansion = log_k - fixed::from_bits(h);
        let conditioning = u64::from(self.hash_fn == HashFunction::Eidos);
        let ood = Site::capped(base(degree, 0), cap, expansion + conditioning);

        // The conjectured budget charges every DEEP slot, including a singleton batch.
        // A blinded proof also samples the scale in mask + scale * DEEP.
        let batching = air.num_deep_terms.map(|m| {
            let count = u64::from(m) + u64::from(params.mode.is_blinded());
            Site::capped(base(count, log_domain), cap, 0)
        });

        // At parent size n, doubling the degree absorbs the +1 in (arity - 1) * (n + 1).
        let fold_loss = fixed::log_loss(2 * ((1u64 << a) - 1));
        let folds = (0..geometry.rounds).map(move |i| {
            let log_points = log_domain - i as u32 * a;
            let bits = support.saturating_sub(fold_loss + fixed::from_bits(log_points));
            Site::capped(bits, cap, 0)
        });

        let log_n = fixed::from_bits(log_domain);
        let query = Query::Conjectured {
            rate: fixed::query_rate(
                log_n.saturating_sub(log_k),
                log_n.saturating_sub(fixed::truncated_log(geometry.coefficients)),
            ),
            cap,
        };
        Ok(Candidate {
            lookup,
            composition,
            ood,
            batching,
            folds,
            query,
        })
    }
}
