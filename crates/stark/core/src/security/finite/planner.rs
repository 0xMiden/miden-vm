//! Choose a query count and grinding schedule for one STARK at a fixed blowup.
//!
//! Call [`ProofSecurityParameters::grinding_plans`] with the target in bits, then
//! [`GrindingPlans::select`] with the maximum expected number of grinding trials.
//! For recursive proofs, call [`GrindingPlans::for_recursion`] before selecting a plan.

use alloc::vec::Vec;
use core::ops::RangeInclusive;

use thiserror::Error;

use super::{
    Accounting, FiniteAgreement, Geometry, ProofSecurityParameters, Rounds, SecurityEstimateError,
    Site, fixed, profiles::FiniteProfiles,
};
use crate::{
    grinding::{FoldingGrinding, GrindingSchedule, MAX_GRINDING_BITS, PcsGrinding},
    proof::{ProofLayout, StarkParameters, params::QUERY_COUNTS},
    security::protocol_params,
};

/// Feasible alternatives for a fixed proof shape and a range of query counts.
pub struct GrindingPlans {
    proof: ProofSecurityParameters,
    rounds: Rounds,
    layout: ProofLayout,
    target: u32,
    queries: RangeInclusive<usize>,
    encoding: Encoding,
}

/// A uniform schedule sets every fold to the largest required difficulty. A per-round
/// schedule sets each active fold to its own minimum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Uniform,
    PerRound,
}

/// A parameter selection that meets the target at the given agreement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrindingPlan {
    pub parameters: StarkParameters,
    pub agreement: u64,
    /// Each round with positive difficulty `g` contributes `2^g` expected trials.
    /// Each active fold counts separately, even with a uniform schedule.
    pub expected_trials: u64,
}

/// Invalid planning inputs. A valid search can have no feasible schedule.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlanningError {
    #[error("the security target must be positive")]
    ZeroTarget,
    #[error("the query range must be nonempty and fit the STARK header")]
    InvalidRange,
    #[error(transparent)]
    InvalidDescriptor(#[from] SecurityEstimateError),
}

impl ProofSecurityParameters {
    /// Plans for a target in bits under the finite Johnson/DKT estimate.
    ///
    /// Keeps the proof shape and blowup, searches all query counts supported by the proof
    /// header and chooses a separate difficulty for each FRI fold. The search replaces
    /// the original query count and grinding schedule.
    ///
    /// # Errors
    ///
    /// Rejects a zero target or a proof shape incompatible with the header or estimator.
    pub fn grinding_plans(&self, target: u32) -> Result<GrindingPlans, PlanningError> {
        GrindingPlans::new(*self, target, QUERY_COUNTS, Encoding::PerRound)
    }
}

impl GrindingPlans {
    /// Restricts [`ProofSecurityParameters::grinding_plans`] to a query range and fold encoding.
    /// The layout fixes the FRI arity, remainder cap and blinding parameters. The search
    /// checks the maximum height against the recursive domain limits. The caller checks
    /// the individual AIR heights and the other requirements of the selected verifier.
    ///
    /// # Errors
    ///
    /// Rejects zero targets, invalid query ranges and descriptors that cannot be scored
    /// under the two-opening finite estimate with this proof format.
    pub fn new(
        mut proof: ProofSecurityParameters,
        target: u32,
        queries: RangeInclusive<usize>,
        encoding: Encoding,
    ) -> Result<Self, PlanningError> {
        if target == 0 {
            return Err(PlanningError::ZeroTarget);
        }
        let p = proof.protocol_params;
        let layout = if p.mode.is_blinded() {
            ProofLayout::Blinded
        } else {
            ProofLayout::Ordinary
        };
        let b = u8::try_from(p.log_blowup).map_err(|_| SecurityEstimateError::InvalidDomain)?;
        let h = proof.instance_shape.log_max_height;
        if !crate::proof::params::LOG_BLOWUPS.contains(&b)
            || !(6..=32 - p.log_blowup - u32::from(p.mode.is_blinded())).contains(&h)
        {
            return Err(SecurityEstimateError::InvalidDomain.into());
        }
        if queries.is_empty() {
            return Err(PlanningError::InvalidRange);
        }
        let header = |q| {
            StarkParameters::new(b, q, GrindingSchedule::NONE)
                .map_err(|_| PlanningError::InvalidRange)
        };
        let (pcs, grinding) = header(*queries.start())?.resolve(layout);
        header(*queries.end())?;
        if pcs.mode() != p.mode
            || u32::from(pcs.log_folding_arity()) != p.log_folding_arity
            || u32::from(pcs.log_final_degree()) != p.log_final_degree
        {
            return Err(SecurityEstimateError::InvalidDomain.into());
        }
        // A schedule for a shorter trace may omit folds needed at this height. Validate
        // the fixed shape with an admissible query count and a uniform schedule.
        proof.protocol_params = protocol_params(&pcs, &grinding);
        let geometry = Geometry::two_openings(&proof)?;
        let rounds = Rounds::new(&proof, geometry, Accounting::Finite)?;
        Ok(Self {
            proof,
            rounds,
            layout,
            target,
            queries,
            encoding,
        })
    }

    /// Checks that the recursive estimator supports this shape before selection or iteration.
    /// The recursive verifier also checks the individual trace heights, claim and deferred root.
    ///
    /// # Errors
    ///
    /// Rejects a non-Eidos proof or a shape outside the recursive estimator's table.
    pub fn for_recursion(self, profiles: &FiniteProfiles) -> Result<Self, PlanningError> {
        if !profiles.supports(&self.proof, self.layout) {
            return Err(SecurityEstimateError::InvalidShape.into());
        }
        Ok(self)
    }

    /// Selects the fewest queries within the grinding budget, breaking ties by the
    /// lowest [expected trial count](GrindingPlan::expected_trials).
    ///
    /// The budget is inclusive. Zero permits only schedules without grinding. The actual
    /// number of trials can exceed the expectation. Returns `None` if no plan fits.
    pub fn select(&self, max_expected_trials: u64) -> Option<GrindingPlan> {
        self.query_counts().find_map(|q| {
            self.at_count(q)
                .min_by_key(|plan| plan.expected_trials)
                .filter(|plan| plan.expected_trials <= max_expected_trials)
        })
    }

    /// Returns the minimal schedules for each query count. A schedule is minimal if reducing
    /// any difficulty requires raising another to meet the target at that query count.
    pub fn iter(&self) -> impl Iterator<Item = GrindingPlan> + '_ {
        self.query_counts().flat_map(|q| self.at_count(q))
    }

    fn query_counts(&self) -> impl Iterator<Item = usize> {
        let reachable = self.target <= self.proof.instance_shape.collision_resistance;
        self.queries.clone().take_while(move |_| reachable)
    }

    fn at_count(&self, q: usize) -> impl Iterator<Item = GrindingPlan> + '_ {
        let mut last_count = 0;
        let mut last_bits = None;
        (0..=MAX_GRINDING_BITS).filter_map(move |query| {
            let point = FiniteAgreement::last_for_queries(
                self.rounds.geometry(),
                q as u32,
                query.into(),
                self.target,
            )?;
            if point.count == last_count {
                return None;
            }
            last_count = point.count;

            // As query grinding increases, the other difficulties never increase. A new
            // schedule is minimal exactly when at least one of them decreases.
            let bits = self.required_before_queries(point)?;
            if last_bits.as_ref() == Some(&bits) {
                return None;
            }
            let plan = self.build(q, point.count, query, &bits);
            last_bits = Some(bits);
            Some(plan)
        })
    }

    fn required_before_queries(&self, point: FiniteAgreement) -> Option<Vec<u8>> {
        let (_, candidate) = point.candidate(&self.rounds);
        let sites = [
            candidate.lookup,
            Some(candidate.composition),
            Some(candidate.ood),
            candidate.batching,
        ];
        // Every finite round credits a whole bit per difficulty bit, without a round cap.
        // The collision bound is independent of grinding.
        let need = |site: Option<Site>| {
            let before = site.map_or(self.target, |s| fixed::to_bits(s.score(0)));
            let g = self.target.saturating_sub(before);
            (g <= u32::from(MAX_GRINDING_BITS)).then_some(g as u8)
        };
        let mut bits = sites
            .into_iter()
            .chain(candidate.folds.map(Some))
            .map(need)
            .collect::<Option<Vec<_>>>()?;
        if self.encoding == Encoding::Uniform {
            let maximum = bits[4..].iter().copied().max().unwrap_or(0);
            bits[4..].fill(maximum);
        }
        Some(bits)
    }

    fn build(&self, q: usize, agreement: u64, query: u8, bits: &[u8]) -> GrindingPlan {
        let (&[lookup, composition, ood, deep], folds) = bits.split_first_chunk().unwrap();
        let folding = match self.encoding {
            Encoding::Uniform => FoldingGrinding::uniform(folds.first().copied().unwrap_or(0)),
            Encoding::PerRound => {
                FoldingGrinding::per_round(folds).expect("validated active folds")
            },
        };
        let pcs = PcsGrinding::new(deep, folding, query).expect("bounded PCS difficulties");
        let schedule = GrindingSchedule::new(lookup, composition, ood, pcs)
            .expect("bounded STARK difficulties");
        let parameters = StarkParameters::new(self.rounds.geometry().log_blowup as u8, q, schedule)
            .expect("validated proof geometry");
        debug_assert!(
            {
                let (pcs, grinding) = parameters.resolve(self.layout);
                let mut proof = self.proof;
                proof.protocol_params = protocol_params(&pcs, &grinding);
                proof
                    .try_finite_security_report(agreement)
                    .expect("valid agreement")
                    .security_level()
                    >= self.target
            },
            "finite score below the requested minimum"
        );
        let expected_trials =
            bits.iter().copied().chain([query]).filter(|&g| g > 0).map(|g| 1u64 << g).sum();
        GrindingPlan { parameters, agreement, expected_trials }
    }
}

#[cfg(test)]
mod tests;
