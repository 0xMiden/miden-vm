//! Finite bounds for proofs with two out-of-domain openings per column.

mod dkt;
pub mod planner;
pub mod profiles;

use alloc::vec::Vec;

use serde::Serialize;

use super::{
    COLLISION_LABEL, Geometry, LOOKUP_LABEL, ProofSecurityParameters, SecurityEstimateError,
    SecurityTerm,
    arithmetic::{Agreement, upper_log},
    fixed,
    rounds::{Accounting, Batch, Candidate, Decoding, Query, Rounds, Scores, Site},
};

/// Finite Johnson/DKT estimate at one agreement count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FiniteSecurityReport {
    /// Required number of common positions on the initial evaluation domain.
    pub agreement: u64,
    /// Johnson upper bound on the number of polynomial tuples matching the opened
    /// columns on at least [`Self::agreement`] common positions.
    pub joint_list_size: u64,
    terms: Vec<SecurityTerm>,
}

impl FiniteSecurityReport {
    /// Scores in transcript order, followed by the collision bound. Inactive rounds
    /// are omitted. If there are FRI folds, one term gives the weakest fold's score.
    pub fn terms(&self) -> &[SecurityTerm] {
        &self.terms
    }

    /// First term attaining the minimum.
    pub fn binding(&self) -> SecurityTerm {
        *self
            .terms
            .iter()
            .min_by_key(|t| t.bits)
            .expect("the collision bound is always present")
    }

    /// Whole bits, rounded down.
    pub fn security_level(&self) -> u32 {
        fixed::to_bits(self.binding().bits)
    }
}

impl ProofSecurityParameters {
    /// Estimates security at a chosen agreement threshold.
    ///
    /// `agreement` is the minimum number of common positions where the opened columns
    /// match a tuple of polynomials of degree at most `K`. The initial domain has
    /// `n = 2^(log_max_height + log_blowup)` positions.
    ///
    /// For ordinary proofs, `K = 2^log_max_height`. For blinded proofs, multiply the
    /// accepted number of terminal FRI coefficients by the product of the folding arities.
    /// [`PcsParams::coefficient_bound`](crate::pcs::PcsParams::coefficient_bound) computes
    /// `K` from `log_max_height` in either mode.
    ///
    /// Raising `agreement` can reduce the [list bound](FiniteSecurityReport::joint_list_size)
    /// for LogUp, constraint composition and OOD sampling, as well as the
    /// [exceptional-challenge counts](crate::security#decoding-regimes) for DEEP batching
    /// and FRI folds. It also increases the per-query error bound
    /// `agreement / n`. Compare the [weakest term](FiniteSecurityReport::binding) at different
    /// thresholds to see which round limits the estimate.
    ///
    /// The estimate assumes Miden's lifted AIR and lookup reductions, binding commitments,
    /// ideal challenges drawn according to the selected hash's sampling law, and independent
    /// uniform FRI queries with replacement.
    ///
    /// # Errors
    ///
    /// Requires a valid descriptor for a two-opening proof with at least one committed
    /// column. Returns [`SecurityEstimateError::InvalidAgreement`] unless
    /// `agreement <= n` and `agreement^2 > n * K`.
    pub fn try_finite_security_report(
        &self,
        agreement: u64,
    ) -> Result<FiniteSecurityReport, SecurityEstimateError> {
        let geometry = Geometry::two_openings(self)?;
        let initial = FiniteAgreement::new(&geometry, agreement)?;
        let rounds = Rounds::new(self, geometry, Accounting::Finite)?;
        Ok(initial.report(&rounds, self))
    }

    /// Returns the best security level over admissible agreement counts, or zero on error.
    pub fn finite_security_level(&self) -> u32 {
        self.try_best_finite_security_report().map_or(0, |r| r.security_level())
    }

    /// Finds the agreement count that gives the highest security level in bits.
    ///
    /// For each candidate level, choose the largest agreement that still gives that many
    /// bits from the queries. This choice minimizes the losses in the earlier rounds.
    /// The comparison rounds each level down to an integer. Ties favor the largest count.
    /// The assumptions are those of [`Self::try_finite_security_report`].
    ///
    /// # Errors
    ///
    /// Rejects invalid descriptors and shapes without two openings per column. Returns
    /// [`SecurityEstimateError::NoCandidate`] if no agreement meets the strict Johnson bound.
    pub fn try_best_finite_security_report(
        &self,
    ) -> Result<FiniteSecurityReport, SecurityEstimateError> {
        let geometry = Geometry::two_openings(self)?;
        let rounds = Rounds::new(self, geometry, Accounting::Finite)?;
        self.best_finite_report(&rounds)
    }

    fn best_finite_report(
        &self,
        rounds: &Rounds,
    ) -> Result<FiniteSecurityReport, SecurityEstimateError> {
        let geometry = rounds.geometry();
        let full = FiniteAgreement::new(geometry, geometry.domain)
            .map_err(|_| SecurityEstimateError::NoCandidate)?;
        let mut best = full.report(rounds, self);
        let mut upper = self.instance_shape.collision_resistance;
        let params = self.protocol_params;
        // Feasibility is monotone in the requested level. The collision bound is at most
        // 128 bits, so at most eight additional candidates need a full evaluation.
        while best.security_level() < upper {
            let target = (best.security_level() + upper).div_ceil(2);
            if let Some(point) = FiniteAgreement::last_for_queries(
                rounds.geometry(),
                params.num_queries,
                params.query_pow_bits,
                target,
            ) {
                let report = point.report(rounds, self);
                if report.security_level() >= target {
                    best = report;
                    continue;
                }
            }
            upper = target - 1;
        }
        Ok(best)
    }
}

impl Scores {
    fn finite_terms(self, collision: u32) -> Vec<SecurityTerm> {
        [
            self.lookup.map(|bits| SecurityTerm::new(LOOKUP_LABEL, bits)),
            Some(SecurityTerm::new("air-composition", self.composition)),
            Some(SecurityTerm::new("deep-ali", self.ood)),
            self.batching.map(|bits| SecurityTerm::new("batch-combination", bits)),
            self.folding.map(|bits| SecurityTerm::new("fri-folding", bits)),
            Some(SecurityTerm::new("fri-query", self.queries)),
            Some(SecurityTerm::new(COLLISION_LABEL, fixed::from_bits(collision))),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

impl Geometry {
    fn two_openings(proof: &ProofSecurityParameters) -> Result<Self, SecurityEstimateError> {
        let geometry = Self::validate_descriptor(proof)?;
        if proof.num_ood_points != 2 || geometry.openings != 2 || geometry.deep.is_none() {
            return Err(SecurityEstimateError::InvalidShape);
        }
        Ok(geometry)
    }
}

/// On this domain, a polynomial of degree below `coefficients` must agree with
/// the DEEP or folded word at `count` or more positions.
#[derive(Clone, Copy)]
struct FiniteAgreement {
    domain: u64,
    coefficients: u64,
    count: u64,
}

impl FiniteAgreement {
    fn new(geometry: &Geometry, count: u64) -> Result<Self, SecurityEstimateError> {
        let (domain, coefficients) = (geometry.domain, geometry.coefficients);
        if count > domain
            || u128::from(count).pow(2) <= u128::from(domain) * u128::from(coefficients)
        {
            return Err(SecurityEstimateError::InvalidAgreement);
        }
        Ok(Self { domain, coefficients, count })
    }

    /// Each child position covers `s` initial positions. The PCS lifts the terminal
    /// coefficient count through every fold, so `s` divides both `n` and `K` even after
    /// rounding the blinded remainder. Hence `ceil(A/s)^2 >= A^2/s^2 > (n/s)(K/s)`.
    fn on_domain(self, domain: u64) -> Self {
        let s = self.domain / domain;
        Self {
            domain,
            coefficients: self.coefficients / s,
            count: self.count.div_ceil(s),
        }
    }

    fn joint_list_bound(self) -> u64 {
        // A quotient explanation q of degree below K gives a column polynomial
        // v + (X - z)q of degree at most K for the claim v at z. The two openings
        // give the same polynomial because they agree at A > K positions.
        //
        // Distinct tuples differ in some column, so their agreement sets overlap
        // in at most K positions. Two sets of size A would overlap in at least 2A - n.
        let (n, k, a) = (self.domain, self.coefficients, self.count);
        if 2 * a > n + k {
            return 1;
        }

        // Trim each of L supports to A positions. For the incidence counts r_x,
        // (LA)^2/n <= sum r_x^2 <= LA + K*L*(L-1). Divide by L and floor once.
        // Here K < A < n <= 2^32, so both products fit in u64.
        n * (a - k) / (a * a - n * k)
    }

    fn bad_challenges(self, curve_degree: u64) -> u128 {
        dkt::bad_challenges(self.domain, self.coefficients - 1, self.count, curve_degree)
    }

    /// Raising A cannot improve the query score. Earlier scores cannot decrease because
    /// every searched interpolation stays feasible, the transfer ratio cannot increase
    /// and the closed-form degrees and Johnson list bound cannot grow. Ceiling division
    /// at a fold preserves this order.
    fn last_for_queries(
        geometry: &Geometry,
        queries: u32,
        difficulty: u32,
        target: u32,
    ) -> Option<Self> {
        let (domain, coefficients) = (geometry.domain, geometry.coefficients);
        if coefficients >= domain {
            return None;
        }
        // K < n <= 2^32, so n*K fits in u64 even for a full-size domain.
        let mut lo = (domain * coefficients).isqrt() + 1;
        let mut hi = domain;
        let point = |count| Self { domain, coefficients, count };
        let passes = |a| {
            Query::Agreement(point(a).agreement()).site(queries).score(difficulty)
                >= fixed::from_bits(target)
        };
        if !passes(lo) {
            return None;
        }
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if passes(mid) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        Some(point(lo))
    }

    fn report(self, rounds: &Rounds, proof: &ProofSecurityParameters) -> FiniteSecurityReport {
        let (joint_list_size, candidate) = self.candidate(rounds);
        let scores = candidate.evaluate(&proof.protocol_params);
        FiniteSecurityReport {
            agreement: self.count,
            joint_list_size,
            terms: scores.finite_terms(proof.instance_shape.collision_resistance),
        }
    }

    fn candidate(self, rounds: &Rounds) -> (u64, Candidate<impl Iterator<Item = Site> + use<>>) {
        let joint_list_size = self.joint_list_bound();
        let candidate = rounds.candidate(Decoding {
            list_loss: upper_log(joint_list_size),
            batching_loss: move |batch: Batch| {
                batch.count_loss(|domain, degree| self.on_domain(domain).bad_challenges(degree))
            },
            query: Query::Agreement(self.agreement()),
        });
        (joint_list_size, candidate)
    }

    fn agreement(self) -> Agreement {
        // Outside the exceptional DEEP and fold challenges, A passing positions would
        // explain every column and both claims. A/n therefore bounds the per-query
        // error when no such tuple exists.
        Agreement::Dyadic {
            numerator: self.count,
            log_denominator: self.domain.ilog2(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            GrindingSchedule, HashFunction, PcsParams,
            arithmetic::{ONE, count_loss, upper_log},
            protocol_params,
            tests::parameters,
        },
        SecurityEstimateError::*,
    };
    use crate::grinding::FoldingGrinding;

    fn list(
        p: &super::ProofSecurityParameters,
        agreement: u64,
    ) -> Result<u64, super::SecurityEstimateError> {
        p.try_finite_security_report(agreement).map(|report| report.joint_list_size)
    }

    #[test]
    fn best_report_matches_every_admissible_agreement() {
        use crate::proof::{ProofLayout, StarkParameters};

        for (layout, k) in [(ProofLayout::Ordinary, 256), (ProofLayout::Blinded, 288)] {
            let mut proof = parameters();
            proof.instance_shape.log_max_height = 8;
            let (pcs, schedule) =
                StarkParameters::new(3, 80, GrindingSchedule::NONE).unwrap().resolve(layout);
            proof.protocol_params = protocol_params(&pcs, &schedule);
            // One fold leaves 64 or 72 coefficients. Enumerate the strict Johnson range
            // independently and break ties in favor of the largest agreement count.
            let first = (2048u64 * k).isqrt() + 1;
            for hash in [HashFunction::Eidos, HashFunction::Blake3_256, HashFunction::Keccak] {
                proof.hash_fn = hash;
                let expected = (first..=2048)
                    .map(|a| proof.try_finite_security_report(a).unwrap())
                    .max_by_key(|r| (r.security_level(), r.agreement))
                    .unwrap();
                assert_eq!(proof.try_best_finite_security_report().unwrap(), expected);
            }
        }
    }

    #[test]
    fn finite_level_fails_closed_and_respects_the_collision_bound() {
        let mut proof = parameters();
        proof.instance_shape.collision_resistance = 31;
        // At full agreement query grinding alone supplies 31 bits, even for n = 2^32.
        let report = proof.try_best_finite_security_report().unwrap();
        assert_eq!((report.security_level(), report.agreement), (31, 1 << 32));
        proof.num_ood_points = 1;
        assert_eq!(proof.try_best_finite_security_report(), Err(InvalidShape));
        assert_eq!(proof.finite_security_level(), 0);
    }

    #[test]
    fn johnson_and_uniqueness_thresholds_are_strict() {
        let mut p = parameters();
        p.instance_shape.log_max_height = 16;
        // n = 524288. The initial code uses degree H, one more than the DEEP code.
        assert_eq!(list(&p, 185363), Err(InvalidAgreement));
        assert_eq!(list(&p, 185364), Ok(847512));
        assert_eq!(list(&p, 294912), Ok(2));
        assert_eq!(list(&p, 294913), Ok(1));

        // At m=5 the analytic multiplier is 5.5 * sqrt(8). At the same threshold
        // A = ceil(1.1 * sqrt(nH)) the integer bound costs log2(10) bits.
        let report = p.try_finite_security_report(203901).unwrap();
        let list = report.joint_list_size;
        let composition = report.terms()[1];
        assert_eq!(composition.label, "air-composition");
        assert_eq!(composition.bits, ((147 * ONE - upper_log(10)) >> 10) as u64);
        assert_eq!(list, 10);
        let analytic = upper_log(11) + ONE / 2;
        assert!(upper_log(list) < analytic && analytic < 4 * ONE);
    }

    #[test]
    fn full_domain_and_large_lists_keep_their_high_bits() {
        let mut p = parameters();
        p.instance_shape.log_max_height = 30;
        p.protocol_params.log_blowup = 2;
        assert_eq!(list(&p, 1 << 31), Err(InvalidAgreement));
        assert_eq!(list(&p, (1 << 31) + 1), Ok(1 << 30));
        assert_eq!(list(&p, 1 << 32), Ok(1));
        assert_eq!(list(&p, (1 << 32) + 1), Err(InvalidAgreement));
        assert_eq!(list(&p, u64::MAX), Err(InvalidAgreement));
        p.instance_shape.log_max_height = 31;
        p.protocol_params.log_blowup = 1;
        assert_eq!(list(&p, 3_037_000_500), Ok(26_262_017_585));
    }

    #[test]
    fn finite_report_requires_two_openings_and_a_column() {
        let mut p = parameters();
        let n = 1 << 32;
        for (points, max_combo, terms) in
            [(1, 2, Some(3)), (3, 2, Some(4)), (2, 3, Some(3)), (2, 2, None), (2, 2, Some(2))]
        {
            p.num_ood_points = points;
            p.air_shape.max_combo = max_combo;
            p.air_shape.num_deep_terms = terms;
            assert_eq!(list(&p, n), Err(InvalidShape));
        }
    }

    #[test]
    fn one_column_and_full_agreement() {
        let mut p = parameters();
        p.instance_shape.log_max_height = 1;
        p.protocol_params.log_blowup = 1;
        p.air_shape.max_combo = 1;
        p.air_shape.num_deep_terms = Some(3);
        p.air_shape.lookup = None;
        let report = p.try_finite_security_report(3).unwrap();
        assert_eq!(report.joint_list_size, 4);
        assert_eq!(report.terms().len(), 5);
        // Only the point challenge contributes. The searched count at (n,d,A,g)=(4,1,3,1) is 11.
        assert_eq!(report.terms()[2].bits, ((157 * ONE - upper_log(11)) >> 10) as u64);
        let full = p.try_finite_security_report(4).unwrap();
        assert_eq!(full.joint_list_size, 1);
        assert_eq!(full.binding().label, "fri-query");
        assert_eq!(full.security_level(), 31);
    }

    // The reference floors use exact counts and high-precision logarithms. The last term
    // is the collision bound, which is independent of the agreement threshold.
    fn assert_round_scores(report: &super::FiniteSecurityReport, floors: [u64; 6]) {
        assert_eq!(report.terms().len(), floors.len() + 1);
        for (term, floor) in report.terms().iter().zip(floors) {
            assert!((floor - 1..=floor).contains(&term.bits), "{term:?}");
        }
    }

    #[test]
    fn finite_rounds_use_the_child_threshold_and_the_selected_sampler() {
        let mut p = parameters();
        p.instance_shape.log_max_height = 8;
        p.num_lookup_boundary_terms = 13;
        // A = 363 projects to 182 positions in the first child.
        for (hash, columns, q, expected) in [
            (
                HashFunction::Eidos,
                1,
                70,
                [6665930, 7190255, 7103326, 6396568, 6664931, 2276209],
            ),
            (
                HashFunction::Blake3_256,
                272,
                100,
                // One column count (95_748_236_578) plus one point count (353_250_151).
                [6797002, 7321327, 7234398, 5997603, 6796003, 3251727],
            ),
        ] {
            p.hash_fn = hash;
            p.air_shape.num_deep_terms = Some(columns + p.num_ood_points);
            p.protocol_params =
                protocol_params(&PcsParams::new(1, 1, 1, q).unwrap(), &GrindingSchedule::NONE);
            let report = p.try_finite_security_report(363).unwrap();
            assert_eq!(report.joint_list_size, 78);
            assert_round_scores(&report, expected);
        }
    }

    #[test]
    fn blinded_report_uses_the_rounded_remainder_and_charges_the_mask() {
        use crate::testing::params::blinded_mode;

        let mut p = parameters();
        p.instance_shape.log_max_height = 8;
        p.num_lookup_boundary_terms = 13;
        p.air_shape.num_deep_terms = Some(274);
        let pcs = PcsParams::new(3, 2, 7, 65).unwrap().with_mode(blinded_mode(9, 4)).unwrap();
        p.protocol_params = protocol_params(&pcs, &GrindingSchedule::NONE);

        // One four-way fold leaves 64 coefficients. Blinding adds ceil(9 * 64 / 128) = 5,
        // so K = 4 * 69 = 276 and the first count with A^2 > 2048 * K is 752.
        assert_eq!(list(&p, 751), Err(InvalidAgreement));
        assert_eq!(list(&p, 752), Ok(3808));

        // At A = 753 the fold requires 189 positions. The point and mask challenges each
        // add 91_899_562_375 exceptional values to the column count of 24_905_228_624_043.
        let report = p.try_finite_security_report(753).unwrap();
        assert_eq!(report.joint_list_size, 554);
        assert_round_scores(&report, [6480572, 7004897, 6911563, 5340389, 6276796, 6149053]);
    }

    #[test]
    fn second_fold_projects_the_initial_agreement_over_both_folds() {
        let mut p = parameters();
        p.instance_shape.log_max_height = 11;
        // Two four-way folds. Grinding on the first makes the second determine the fold term.
        p.protocol_params.folding_grinding = FoldingGrinding::per_round(&[31, 0]).unwrap();
        // The last domain has 1024 nodes and degree bound 127. Enumerating all DKT degree
        // pairs through 64 gives these counts for 512 and 513 required positions.
        for (agreement, count) in [(8192, 40864), (8193, 40772)] {
            let report = p.try_finite_security_report(agreement).unwrap();
            let fold = report.terms().iter().find(|t| t.label == "fri-folding").unwrap();
            assert_eq!(fold.bits, ((126 * ONE - upper_log(count)) >> 10) as u64);
        }
    }

    #[test]
    fn wide_counts_round_up_across_powers_of_two() {
        for k in 63..128 {
            let n = 1u128 << k;
            let exact = i64::from(k) * ONE;
            assert!(count_loss(n - 1) <= exact);
            assert_eq!(count_loss(n), exact);
            assert!(count_loss(n + 1) > exact);
        }
        assert_eq!(count_loss(u128::MAX), 128 * ONE);
    }
}
