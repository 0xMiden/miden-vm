//! Security bounds for unique decoding and list decoding in the lifted STARK.
//!
//! Each estimate uses one agreement fraction throughout the protocol. In list decoding,
//! the multiplicity determines the list bound, the MCA bounds and the query rate. Lookup challenges
//! follow the commitment to the main trace, so the list penalty applies there too.

use alloc::vec::Vec;

use serde::Serialize;

use super::{
    COLLISION_LABEL, Geometry, LOOKUP_LABEL, ProofSecurityParameters, SecurityEstimateError,
    SecurityTerm,
    arithmetic::{Agreement, ONE, lower_log, upper_log},
    fixed,
    rounds::{Accounting, Batch, Candidate, Decoding, Query, Rounds, Scores, Site},
};

/// Largest multiplicity considered for list decoding.
const MAX_MULTIPLICITY: u32 = 1000;

const LDT_LABEL: &str = "low-degree-test";

impl ProofSecurityParameters {
    /// Computes the proven report for the parameters returned by successful verification.
    ///
    /// For each admissible multiplicity from 3 through 1000, the report takes the lowest
    /// round score after grinding, capped by the collision bound. It compares the best
    /// of these scores with the unique-decoding score. If no multiplicity is admissible,
    /// the report contains only the unique-decoding result.
    ///
    /// The bounds assume the security of the commitment scheme and Fiat-Shamir transform,
    /// the AIR and lookup reductions, and independent uniform FRI queries with replacement.
    /// For Eidos, the lookup bound uses all 126 bits of sampling support. The other root
    /// counts use 125 bits to allow for rejection of base-field OOD points.
    ///
    /// A malformed or unsupported descriptor yields a single zero-bit low-degree test. Use
    /// [`Self::try_proven_security_report`] to distinguish this case from a valid zero-bit bound.
    pub fn proven_security_report(&self) -> ProvenSecurityReport {
        self.try_proven_security_report()
            .unwrap_or_else(|_| ProvenSecurityReport::zero())
    }

    /// Returns the stronger proven bound in whole bits, rounded down, or zero on invalid input.
    pub fn proven_security_level(&self) -> u32 {
        self.proven_security_report().security_level()
    }

    /// Computes the same bounds as [`Self::proven_security_report`] with explicit errors.
    /// A descriptor supplied for planning does not establish which parameters a proof used.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityEstimateError`] for unsupported geometry, sampling assumptions,
    /// schedules or AIR counts. If the expanded trace degree leaves no decoding radius,
    /// this returns [`SecurityEstimateError::NoCandidate`].
    pub fn try_proven_security_report(
        &self,
    ) -> Result<ProvenSecurityReport, SecurityEstimateError> {
        let bounds = AnalyticBounds::new(self)?;
        let collision = fixed::from_bits(self.instance_shape.collision_resistance);
        let score = |regime| {
            bounds
                .candidate(regime)
                .map(|row| row.evaluate(&self.protocol_params).proven_terms(collision))
        };
        let unique = DecodingRegime::UniqueDecoding;
        let udr =
            RegimeReport::new(unique, score(unique).ok_or(SecurityEstimateError::NoCandidate)?);
        // TODO: Consider retiring the multiplicity-based list-decoding estimate
        // max_by_key keeps the last maximum, so ties favor the largest admissible m.
        let ldr = (3..=MAX_MULTIPLICITY)
            .take_while(|&m| bounds.rounds.geometry().admits(m))
            .filter_map(|m| {
                let regime = DecodingRegime::ListDecoding { m };
                Some((regime, score(regime)?))
            })
            .max_by_key(|(_, terms)| terms.iter().flatten().map(|term| term.bits).min())
            .map(|(regime, terms)| RegimeReport::new(regime, terms));
        Ok(ProvenSecurityReport { udr, ldr })
    }
}

/// Decoding assumption shared by every term in a regime report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DecodingRegime {
    /// At most one polynomial tuple meets the agreement threshold.
    UniqueDecoding,
    /// Johnson bound for list decoding with multiplicity `m`.
    ListDecoding { m: u32 },
}

/// Proven security breakdown in the unique- and list-decoding regimes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProvenSecurityReport {
    /// Unique-decoding bound.
    pub udr: RegimeReport,
    /// Best list-decoding score, or `None` if no multiplicity is admissible.
    /// The largest multiplicity wins a tie.
    pub ldr: Option<RegimeReport>,
}

impl ProvenSecurityReport {
    fn zero() -> Self {
        let udr = RegimeReport {
            regime: DecodingRegime::UniqueDecoding,
            terms: alloc::vec![SecurityTerm::new(LDT_LABEL, 0)],
        };
        Self { udr, ldr: None }
    }

    /// The stronger regime and its weakest term. Unique decoding wins a tie.
    pub fn binding(&self) -> (DecodingRegime, SecurityTerm) {
        let unique = self.udr.binding();
        if let Some(ldr) = &self.ldr {
            let list = ldr.binding();
            if list.bits > unique.bits {
                return (ldr.regime, list);
            }
        }
        (self.udr.regime, unique)
    }

    /// The stronger bound in whole bits, rounded down.
    pub fn security_level(&self) -> u32 {
        fixed::to_bits(self.binding().1.bits)
    }

    /// The stronger bound in fractional bits.
    pub fn security_bits(&self) -> f64 {
        self.binding().1.security_bits()
    }
}

/// Proven terms for one decoding regime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RegimeReport {
    pub regime: DecodingRegime,
    terms: Vec<SecurityTerm>,
}

impl RegimeReport {
    fn new(regime: DecodingRegime, terms: Terms) -> Self {
        Self {
            regime,
            terms: terms.into_iter().flatten().collect(),
        }
    }

    /// Active terms in report order. The low-degree test combines folds and queries.
    pub fn terms(&self) -> &[SecurityTerm] {
        &self.terms
    }

    /// The first term attaining the minimum.
    pub fn binding(&self) -> SecurityTerm {
        *self.terms.iter().min_by_key(|t| t.bits).expect("every report includes the LDT")
    }

    /// The binding term's score in fractional bits.
    pub fn security_bits(&self) -> f64 {
        self.binding().security_bits()
    }
}

type Terms = [Option<SecurityTerm>; 6];

impl Scores {
    fn proven_terms(self, collision: u64) -> Terms {
        let ldt = self.folding.map_or(self.queries, |fold| fold.min(self.queries));
        [
            Some(SecurityTerm::new("air-composition", self.composition)),
            Some(SecurityTerm::new("deep-ali", self.ood)),
            Some(SecurityTerm::new(LDT_LABEL, ldt)),
            self.batching.map(|bits| SecurityTerm::new("batch-combination", bits)),
            self.lookup.map(|bits| SecurityTerm::new(LOOKUP_LABEL, bits)),
            Some(SecurityTerm::new(COLLISION_LABEL, collision)),
        ]
    }
}

// DEEP AND FRI BATCHING BOUNDS
// ================================================================================================

/// Multiplicity-independent parts of the DEEP and FRI batching bounds in Q26.
struct AnalyticBounds {
    rounds: Rounds,
    deep: Option<BatchBounds>,
    folds: Vec<BatchBounds>,
}

impl AnalyticBounds {
    fn new(proof: &ProofSecurityParameters) -> Result<Self, SecurityEstimateError> {
        let geometry = Geometry::validate_descriptor(proof)?;
        // Unique decoding needs K + s < n. Check it before evaluating the OOD degree.
        if geometry.coefficients + geometry.openings >= geometry.domain {
            return Err(SecurityEstimateError::NoCandidate);
        }
        let rounds = Rounds::new(proof, geometry, Accounting::Analytic)?;
        let geometry = rounds.geometry();
        let bounds = |batch: Batch| {
            let (n, degree) = batch.linear();
            let b = geometry.log_blowup;
            BatchBounds {
                unique: batch.singleton_loss(),
                lines: upper_log(degree) + line_loss(n.ilog2() - b, b),
            }
        };
        let deep = geometry.deep.map(bounds);
        // For list decoding the exceptional-line count dominates reconstruction. At an
        // active parent with H >= r >= 2, n >= 2H and T = 2m+1 >= 7, their ratio is
        // ((r-1)/r) * (T^2/3) * sqrt(n/H) * H*n/((H-1)*(n+1)) > 49*sqrt(2)/6.
        // The final factor exceeds one since n+1 > H.
        let folds = geometry.folds().map(bounds).collect();
        Ok(Self { rounds, deep, folds })
    }

    /// An agreement fraction of one or more gives no decoding candidate.
    fn candidate(
        &self,
        regime: DecodingRegime,
    ) -> Option<Candidate<impl Iterator<Item = Site> + '_>> {
        let geometry = self.rounds.geometry();
        let (agreement, log_t, list_loss) = match regime {
            DecodingRegime::UniqueDecoding => {
                let agreement = Agreement::Dyadic {
                    numerator: geometry.domain + geometry.coefficients + geometry.openings,
                    log_denominator: geometry.domain.ilog2() + 1,
                };
                (agreement, None, 0)
            },
            DecodingRegime::ListDecoding { m } => {
                // With T = 2m+1, the list has size at most T * 2^(b/2-1). The exceptional
                // line bound used by opening batching and every fold scales as T^3.
                let t = upper_log(2 * u64::from(m) + 1);
                let agreement = geometry.list_agreement(m)?;
                let list = t + (i64::from(geometry.log_blowup) - 2) * (ONE / 2);
                (agreement, Some(t), list)
            },
        };
        Some(self.rounds.candidate(Decoding {
            list_loss,
            batching_loss: move |batch| match batch {
                Batch::Deep { .. } => self.deep.expect("active DEEP batch").loss(log_t),
                Batch::Fold { round, .. } => self.folds[round].loss(log_t),
            },
            query: Query::Agreement(agreement),
        }))
    }
}

impl Geometry {
    /// The list agreement is `(1 + 1/(2m)) * sqrt(D/n)`. Ordinary proofs use `D = H`.
    /// For blinded proofs, `D = K + s` includes the rounded coefficient bound and
    /// the opening count. At fixed m, the list and line bounds at H still suffice
    /// because both decrease as the dimension grows.
    fn list_agreement(&self, m: u32) -> Option<Agreement> {
        let dimension = if self.coefficients == self.height {
            self.height
        } else {
            self.coefficients + self.openings
        };
        // Both products fit in 54 bits since m <= 1000 and the domain has at most 2^32 points.
        let twice = 2 * u64::from(m);
        let numerator = (twice + 1).pow(2) * dimension;
        let denominator = twice.pow(2) * self.domain;
        (numerator < denominator).then_some(Agreement::SquareRoot { numerator, denominator })
    }

    /// Both modes search the ordinary range `(1 + 1/(2m))^2 H > H + s`,
    /// where `s` is the larger of the AIR and protocol opening counts. Expanding and
    /// clearing denominators gives `(4m + 1)H > 4m^2 s`. Dividing by `m^2` makes the left
    /// side decreasing and the right side constant, so the first failure ends the search.
    /// The blinded agreement can exceed one for small m. Check it separately
    /// since a larger m can bring it below one.
    fn admits(&self, m: u32) -> bool {
        let m = u64::from(m);
        (4 * m + 1) * self.height > 4 * m * m * self.openings
    }
}

/// Multiplicity-independent part of log2(n_i^2 * (2m+1)^3 / (3 * (H_i-1))).
/// Factoring avoids the wide numerator. Use lower logarithms for both divisors.
fn line_loss(log_height: u32, log_blowup: u32) -> i64 {
    2 * i64::from(log_height + log_blowup) * ONE
        - lower_log(3)
        - lower_log((1u64 << log_height) - 1)
}

#[derive(Clone, Copy)]
struct BatchBounds {
    unique: i64,
    lines: i64,
}

impl BatchBounds {
    fn loss(self, log_t: Option<i64>) -> i64 {
        match log_t {
            None => self.unique,
            Some(t) => self.lines + 3 * t,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{super::tests::parameters, *};

    #[test]
    fn batch_clamps_before_grinding_but_fold_keeps_its_signed_margin() {
        let mut bounds = AnalyticBounds::new(&parameters()).unwrap();
        // Isolate the two clamp rules with losses above the 125-bit sampling budget.
        // Changing the first fold's bound must leave the second fold untouched.
        let unique = DecodingRegime::UniqueDecoding;
        let second =
            |b: &AnalyticBounds| b.candidate(unique).unwrap().folds.nth(1).unwrap().score(0);
        let unchanged = second(&bounds);
        bounds.deep = Some(BatchBounds { unique: 126 * ONE, lines: 126 * ONE });
        bounds.folds[0].unique = 126 * ONE + 1;
        for regime in [unique, DecodingRegime::ListDecoding { m: 3 }] {
            let row = bounds.candidate(regime).unwrap();
            assert_eq!(row.batching.unwrap().score(5), 5 * fixed::ONE);
        }
        let fold = bounds.candidate(unique).unwrap().folds.next().unwrap();
        assert_eq!(fold.score(1), 0);
        assert_eq!(fold.score(5), 4 * fixed::ONE - 1);
        assert_eq!(second(&bounds), unchanged);
    }

    #[test]
    fn unique_losses_round_up_at_q16_boundaries() {
        let mut proof = parameters();
        proof.instance_shape.log_max_height = 26;
        proof.protocol_params.log_folding_arity = 1;
        proof.protocol_params.log_final_degree = 25;
        proof.air_shape.num_composed_constraints = 195;
        proof.air_shape.max_constraint_degree = 3;
        proof.air_shape.num_quotient_chunks = 2;

        // The losses are log2(195), log2(4H + 2) and log2(8H + 1) at H = 2^26.
        // Each upper log is one or two Q26 units above a Q16 boundary. Using the lower
        // log would put the loss on or below that boundary and grant one extra Q16 unit.
        let bounds = AnalyticBounds::new(&proof).unwrap();
        let mut row = bounds.candidate(DecodingRegime::UniqueDecoding).unwrap();
        assert_eq!(row.composition.score(0), 7_693_445);
        assert_eq!(row.ood.score(0), 6_356_991);
        assert_eq!(row.folds.next().unwrap().score(0), 6_291_455);
    }

    #[test]
    fn list_candidates_match_the_directed_q16_offsets() {
        let mut proof = parameters();
        proof.instance_shape.log_max_height = 10;
        // For 1023 columns and two points, the challenge degrees sum to 1022 + 1.
        proof.air_shape.num_deep_terms = Some(1025);
        let bounds = AnalyticBounds::new(&proof).unwrap();
        // Independently evaluated at H=1024, blowup 8, arity 4 and 150 queries. The first
        // fold loss at m=324 and batching loss at m=356 leave Q26 remainders 1 and 2
        // modulo 1024. Rounding either divisor log up changes the corresponding Q16 floor.
        for (m, lookup, outer, queries, folds) in [
            (
                324,
                [6_301_805, 7_612_525],
                [6_891_629, 6_673_850, 4_755_209],
                14_723_730,
                [5_306_604, 5_437_399],
            ),
            (
                356,
                [6_292_913, 7_603_633],
                [6_882_737, 6_664_957, 4_728_532],
                14_725_694,
                [5_279_928, 5_410_722],
            ),
        ] {
            let row = bounds.candidate(DecodingRegime::ListDecoding { m }).unwrap();
            let site = row.lookup.unwrap();
            assert_eq!([site.score(0), site.score(31)], lookup, "m={m}");
            let sites = [row.composition, row.ood, row.batching.unwrap()];
            assert_eq!(sites.map(|s| s.score(0)), outer, "m={m}");
            assert_eq!(
                row.query.site(proof.protocol_params.num_queries).score(0),
                queries,
                "m={m}"
            );
            assert_eq!(row.folds.map(|s| s.score(0)).collect::<Vec<_>>(), folds, "m={m}");
        }
    }
}
