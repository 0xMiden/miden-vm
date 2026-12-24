//! Analytic unique- and list-decoding bounds for the lifted STARK.
//!
//! Each candidate fixes one agreement fraction for all rounds. The same multiplicity
//! determines the list size, exceptional-line count and query rate. Lookup challenges
//! follow the commitment to the main trace, so the list penalty applies there too.

use alloc::vec::Vec;

use miden_core::proof::HashFunction;
use serde::Serialize;

use super::{
    COLLISION_LABEL, Candidate, Geometry, LOOKUP_LABEL, ProofSecurityParameters, Query, Scores,
    SecurityEstimateError, SecurityTerm, Site,
    arithmetic::{Agreement, ONE, lower_log, upper_log},
    fixed,
};

/// Search limit for the analytic list-decoding multiplicity.
const MAX_MULTIPLICITY: u32 = 1000;

/// Working units per Q16 unit. Only the final site offsets and ceilings are rounded to Q16.
const SCALE: i64 = ONE / fixed::ONE as i64;

const LDT_LABEL: &str = "low-degree-test";

impl ProofSecurityParameters {
    /// Computes the proven report for the parameters returned by successful verification.
    ///
    /// Each decoding candidate is graded by its weakest round after grinding. The report
    /// includes unique decoding and the strongest admissible list bound for multiplicities
    /// 3 through 1000. Estimates assume the commitment and Fiat-Shamir security of the
    /// selected hash. For Eidos the lookup challenge has 126 bits of support. The other
    /// root counts use 125 bits to allow for rejection of base-field OOD points.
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
    /// The field size must match the challenge field. A positive collision bound below the
    /// hash's resistance is a valid conservative cap. The schedule must cover each active
    /// fold and include at least one query. See [`SecurityEstimateError`] for failure cases.
    pub fn try_proven_security_report(
        &self,
    ) -> Result<ProvenSecurityReport, SecurityEstimateError> {
        let bounds = AnalyticBounds::new(self)?;
        let score = |regime| {
            bounds
                .candidate(regime)
                .evaluate(&self.protocol_params)
                .proven_terms(bounds.collision)
        };
        let unique = DecodingRegime::UniqueDecoding;
        let udr = RegimeReport::new(unique, score(unique));
        // max_by_key keeps the last maximum, so ties favor the largest admissible m.
        let ldr = (3..=MAX_MULTIPLICITY)
            .take_while(|&m| bounds.geometry.admits(m))
            .filter(|&m| bounds.geometry.list_agreement(m).is_some())
            .map(|m| {
                let regime = DecodingRegime::ListDecoding { m };
                (regime, score(regime))
            })
            .max_by_key(|(_, terms)| terms.iter().flatten().map(|term| term.bits).min())
            .map(|(regime, terms)| RegimeReport::new(regime, terms));
        Ok(ProvenSecurityReport { udr, ldr })
    }
}

/// Decoding assumption shared by every term in a regime report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DecodingRegime {
    /// At most one decoding candidate.
    UniqueDecoding,
    /// Analytic Johnson bound at the indicated multiplicity.
    ListDecoding { m: u32 },
}

/// Proven security breakdown in the unique- and list-decoding regimes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProvenSecurityReport {
    /// Unique-decoding bound.
    pub udr: RegimeReport,
    /// Strongest admissible list bound, with ties resolved by the largest multiplicity.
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

// ANALYTIC BOUNDS
// ================================================================================================

/// Quantities shared by every multiplicity. Losses and bases are in Q26 until a site is built.
struct AnalyticBounds {
    geometry: Geometry,
    collision: u64,
    lookup: Option<Lookup>,
    composition: i64,
    ood: i64,
    batching: Option<i64>,
    initial_lines: i64,
    folds: Vec<Fold>,
}

impl AnalyticBounds {
    fn new(proof: &ProofSecurityParameters) -> Result<Self, SecurityEstimateError> {
        let geometry = Geometry::validate_descriptor(proof)?;
        let h = proof.instance_shape.log_max_height;
        let b = geometry.log_blowup;
        let a = proof.protocol_params.log_folding_arity;
        let air = proof.air_shape;
        if geometry.coefficients + geometry.openings >= geometry.domain {
            return Err(SecurityEstimateError::NoCandidate);
        }
        let support = proof.sampling_bits();
        // For Eidos, allow one bit for rejecting base-field OOD points. The proven
        // root counts share this integer support, except for lookup.
        let sampling = match proof.hash_fn {
            HashFunction::Eidos => 125 * ONE,
            HashFunction::Blake3_256 | HashFunction::Keccak => {
                i64::from(fixed::to_bits(support)) * ONE
            },
        };
        let collision = fixed::from_bits(proof.instance_shape.collision_resistance);
        let lookup = proof.lookup_loss_inputs().map(|(coefficient, boundary)| Lookup {
            base: (support as i64 * SCALE - i64::from(h) * ONE - upper_log(coefficient)).max(0),
            cap: support.min(collision) as i64 * SCALE,
            boundary: boundary as i64 * SCALE,
        });

        let ood_degree =
            air.ood_degree(geometry.height, geometry.coefficients, geometry.openings)?;
        // The stored count includes column and opening-point slots. One less than this total
        // bounds the sum of the two mixing degrees. A single term needs no mixing challenge.
        let batching = air
            .num_deep_terms
            .map(|m| u64::from(m - 1) + u64::from(proof.protocol_params.mode.is_blinded()))
            .filter(|&degree| degree > 0)
            .map(|degree| sampling - upper_log(degree));
        let fold_degree = upper_log((1u64 << a) - 1);
        let folds = (0..geometry.rounds)
            .map(|i| {
                let layer = h - i as u32 * a;
                Fold {
                    unique: sampling - fold_degree - upper_log((1u64 << (layer + b)) + 1),
                    lines: sampling - fold_degree - line_loss(layer, b),
                }
            })
            .collect();
        Ok(Self {
            geometry,
            collision,
            lookup,
            composition: sampling - upper_log(u64::from(air.num_composed_constraints)),
            ood: sampling - upper_log(ood_degree),
            batching,
            initial_lines: line_loss(h, b),
            folds,
        })
    }

    fn candidate(&self, regime: DecodingRegime) -> Candidate<impl Iterator<Item = Site> + '_> {
        let geometry = &self.geometry;
        let (agreement, log_t, list_loss, mixing_loss) = match regime {
            DecodingRegime::UniqueDecoding => {
                let agreement = Agreement::Dyadic {
                    numerator: geometry.domain + geometry.coefficients + geometry.openings,
                    log_denominator: geometry.domain.ilog2() + 1,
                };
                (agreement, None, 0, i64::from(geometry.domain.ilog2()) * ONE)
            },
            DecodingRegime::ListDecoding { m } => {
                // With T = 2m+1, the list has size at most T * 2^(b/2-1). The exceptional
                // line bound used by opening batching and every fold scales as T^3.
                let t = upper_log(2 * u64::from(m) + 1);
                let agreement = geometry.list_agreement(m).expect("admissible agreement");
                let list = t + (i64::from(geometry.log_blowup) - 2) * (ONE / 2);
                (agreement, Some(t), list, self.initial_lines + 3 * t)
            },
        };
        Candidate {
            lookup: self.lookup.as_ref().map(|l| l.site(list_loss)),
            composition: Site::uncapped((self.composition - list_loss).max(0)),
            ood: Site::uncapped((self.ood - list_loss).max(0)),
            batching: self.batching.map(|base| Site::uncapped((base - mixing_loss).max(0))),
            folds: self.folds.iter().map(move |fold| fold.site(log_t)),
            query: Query::Analytic(agreement),
        }
    }
}

impl Geometry {
    /// A blinded proof expands the query dimension to K + s. The list and line
    /// bounds at the physical height H remain conservative since both decrease
    /// as the dimension grows. The fold schedule and domain sizes stay fixed.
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

    /// For m >= 3 and blowup >= 2, alpha = (1 + 1/(2m)) * sqrt(H/n) < 1. Squaring
    /// 1 + 1/(2m) > sqrt(1 + s/H) gives the test below. Thus n*alpha > n*alpha^2 > H+s.
    /// Its left side divided by m^2 decreases with m, so the first failure ends the search.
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

struct Lookup {
    base: i64,
    cap: i64,
    boundary: i64,
}

impl Lookup {
    fn site(&self, list_loss: i64) -> Site {
        let loss = self.boundary + list_loss;
        Site {
            offset: (self.base - loss).div_euclid(SCALE),
            ceiling: Some((self.cap - loss).div_euclid(SCALE)),
        }
    }
}

struct Fold {
    unique: i64,
    lines: i64,
}

impl Fold {
    fn site(&self, log_t: Option<i64>) -> Site {
        // For list decoding the exceptional-line count dominates reconstruction. At an
        // active parent with H >= r >= 2, n >= 2H and T = 2m+1 >= 7, their ratio is
        // ((r-1)/r) * (T^2/3) * sqrt(n/H) * H*n/((H-1)*(n+1)) > 49*sqrt(2)/6.
        // The final factor exceeds one since n+1 > H.
        let base = match log_t {
            None => self.unique,
            Some(t) => self.lines - 3 * t,
        };
        Site::uncapped(base)
    }
}

#[cfg(test)]
mod tests {
    use super::{super::tests::parameters, *};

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
        let mut row = bounds.candidate(DecodingRegime::UniqueDecoding);
        assert_eq!(row.composition.offset, 7_693_445);
        assert_eq!(row.ood.offset, 6_356_991);
        assert_eq!(row.folds.next().unwrap().offset, 6_291_455);
    }

    #[test]
    fn list_candidates_match_the_directed_q16_offsets() {
        let mut proof = parameters();
        proof.instance_shape.log_max_height = 10;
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
            let row = bounds.candidate(DecodingRegime::ListDecoding { m });
            let site = row.lookup.unwrap();
            assert_eq!([site.offset, site.ceiling.unwrap()], lookup, "m={m}");
            let sites = [row.composition, row.ood, row.batching.unwrap()];
            assert_eq!(sites.map(|s| s.offset), outer, "m={m}");
            assert_eq!(row.query.site(proof.protocol_params.num_queries).offset, queries, "m={m}");
            assert_eq!(row.folds.map(|s| s.offset).collect::<Vec<_>>(), folds, "m={m}");
        }
    }

    #[test]
    fn batch_clamps_before_grinding_but_fold_keeps_its_signed_margin() {
        let mut bounds = AnalyticBounds::new(&parameters()).unwrap();
        // Isolate the two clamp rules with losses larger than the sampling support.
        bounds.batching = Some(-ONE);
        bounds.folds[0].unique = -ONE - 1;
        for regime in [DecodingRegime::UniqueDecoding, DecodingRegime::ListDecoding { m: 3 }] {
            let row = bounds.candidate(regime);
            assert_eq!(row.batching.unwrap().score(5), 5 * fixed::ONE);
        }
        let fold = bounds.candidate(DecodingRegime::UniqueDecoding).folds.next().unwrap();
        assert_eq!(fold.score(1), 0);
        assert_eq!(fold.score(5), 4 * fixed::ONE - 1);
    }
}
