//! Round-by-round security estimation for Miden STARKs.
//!
//! The protocol fixes the algebraic checks, batching degrees and grinding schedule.
//! The decoding model supplies the joint list bound, exceptional-challenge counts and query rate.

use miden_core::{Felt, field::PrimeField64, proof::HashFunction};

use super::{
    Geometry, ProofSecurityParameters, ProtocolParams, SecurityEstimateError,
    arithmetic::{Agreement, ONE, SCALE, count_loss, lower_log, upper_log},
    fixed,
};

/// LogUp, constraint composition and OOD scores for one polynomial explanation,
/// before the list penalty and grinding. DEEP and FRI share the challenge sampling budget.
pub(super) struct Rounds {
    geometry: Geometry,
    accounting: Accounting,
    lookup: Option<Site>,
    composition: Site,
    ood: Site,
    sampling: Site,
}

/// Bounds for one decoding choice. The joint list bound applies at the initial agreement
/// threshold. Each MCA bound must hold at the threshold for the code being batched.
/// The conjectured report assumes these bounds and supplies a per-query rate directly.
pub(super) struct Decoding<F> {
    /// Upper bound on `log2(L)` in Q26 bits. One `L` must cover every transcript prefix.
    pub(super) list_loss: i64,
    /// Upper bound on the log2 of the sum of the MCA bounds for this batch, in Q26 bits.
    /// DEEP uses `B(W - 1) + B(P - 1)` and adds `B(1)` for a mask. A fold uses `B(r - 1)`.
    pub(super) batching_loss: F,
    /// Per-query rate or agreement fraction used to score the final FRI queries.
    pub(super) query: Query,
}

/// Each batch of k words uses the exponents 0 through k - 1.
/// All DEEP challenges share one grinding witness, including the optional mask scale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Batch {
    Deep {
        domain: u64,
        column_degree: u64,
        point_degree: u64,
        mask_degree: u64,
    },
    Fold {
        round: usize,
        parent: u64,
        degree: u64,
    },
}

/// Round scores before grinding, with folds in transcript order.
pub(super) struct Candidate<F> {
    pub(super) lookup: Option<Site>,
    pub(super) composition: Site,
    pub(super) ood: Site,
    pub(super) batching: Option<Site>,
    pub(super) folds: F,
    pub(super) query: Query,
}

/// Q16 scores after grinding. Each report chooses how to display absent and combined rounds.
#[derive(Default)]
pub(super) struct Scores {
    pub(super) lookup: Option<u64>,
    pub(super) composition: u64,
    pub(super) ood: u64,
    pub(super) batching: Option<u64>,
    pub(super) folding: Option<u64>,
    pub(super) queries: u64,
}

/// The conjectured model supplies a Q16 rate per query and a cap on the total.
/// With an agreement fraction, we round to Q16 only after multiplying by the query count.
pub(super) enum Query {
    PerDraw { rate: u64, cap: u64 },
    Agreement(Agreement),
}

/// Sampling support and score caps for each report.
#[derive(Clone, Copy)]
pub(super) enum Accounting {
    Conjectured,
    Analytic,
    Finite,
}

impl Rounds {
    pub(super) fn geometry(&self) -> &Geometry {
        &self.geometry
    }

    /// The union over polynomial explanations applies to LogUp, constraint composition and
    /// OOD sampling. The bounds for batching the quotient words and for the FRI folds
    /// and queries already cover arbitrary words.
    pub(super) fn candidate<F: Fn(Batch) -> i64>(
        &self,
        decoding: Decoding<F>,
    ) -> Candidate<impl Iterator<Item = Site> + use<F>> {
        let Decoding { list_loss, batching_loss, query } = decoding;
        let sampling = self.sampling;
        let accounting = self.accounting;
        let batching =
            self.geometry.deep.map(|batch| sampling.subtract_clamped(batching_loss(batch)));
        let folds = self
            .geometry
            .folds()
            .map(move |batch| accounting.fold(sampling, batching_loss(batch)));
        Candidate {
            lookup: self.lookup.map(|site| site.lookup_loss(list_loss)),
            composition: self.composition.subtract_clamped(list_loss),
            ood: self.ood.subtract_clamped(list_loss),
            batching,
            folds,
            query,
        }
    }

    pub(super) fn new(
        proof: &ProofSecurityParameters,
        geometry: Geometry,
        accounting: Accounting,
    ) -> Result<Self, SecurityEstimateError> {
        let air = proof.air_shape;
        let support = scale(proof.sampling_bits());
        let cap = scale(proof.instance_shape.cap());
        let eidos = proof.hash_fn == HashFunction::Eidos;
        let (sampling, ood_loss, coefficients) = match accounting {
            // Eidos rejects at most 2^63 of 2^126 OOD draws. One Q16 unit after
            // the cap covers the conditioning loss.
            Accounting::Conjectured => {
                // Expanding the coefficient bound from H to K increases the identity
                // degree by at most K/H. The verifier charges this ratio after the cap.
                let expansion = fixed::log_loss(geometry.coefficients)
                    - fixed::from_bits(geometry.height.ilog2());
                (
                    Site { base: support, cap: Some(cap) },
                    scale(expansion + u64::from(eidos)),
                    geometry.height,
                )
            },
            // The proven report counts whole bits of sampling support. For Eidos it reserves
            // one bit for OOD rejection, except for the independently sampled lookup challenge.
            Accounting::Analytic => {
                let bits = if eidos { 125 } else { support / ONE };
                (Site { base: bits * ONE, cap: None }, 0, geometry.coefficients)
            },
            Accounting::Finite => {
                // OOD rejection removes only base-field elements. Eidos loses
                // at most 2^-63 of its support, costing less than one Q26 unit.
                let (base, ood) = if eidos {
                    (support, support - 1)
                } else {
                    let p = Felt::ORDER_U64;
                    (2 * lower_log(p), lower_log(p) + lower_log(p - 1))
                };
                (Site { base, cap: None }, base - ood, geometry.coefficients)
            },
        };
        let lookup = if matches!(accounting, Accounting::Finite) {
            air.lookup.map(|l| {
                let fractions = u128::from(l.fractions_per_row) * u128::from(geometry.height)
                    + u128::from(proof.num_lookup_boundary_terms);
                sampling
                    .subtract_clamped(count_loss((u128::from(l.max_message_width) + 2) * fractions))
            })
        } else {
            proof.lookup_loss_inputs().map(|(coefficient, boundary)| {
                let loss = upper_log(coefficient) + i64::from(geometry.height.ilog2()) * ONE;
                Site {
                    base: (support - loss).max(0),
                    cap: Some(cap.min(support)),
                }
                .after_cap(scale(boundary))
            })
        };
        let degree = air.ood_degree(geometry.height, coefficients, geometry.openings)?;
        Ok(Self {
            geometry,
            accounting,
            lookup,
            composition: sampling
                .subtract_clamped(upper_log(u64::from(air.num_composed_constraints))),
            ood: sampling.subtract_clamped(upper_log(degree)).after_cap(ood_loss),
            sampling,
        })
    }
}

impl Geometry {
    /// The parent domain shrinks by the arity after each fold. The inverse Fourier
    /// coefficients are combined with powers 0 through arity - 1.
    pub(super) fn folds(&self) -> impl Iterator<Item = Batch> + use<> {
        let (n, a) = (self.domain, self.log_arity);
        (0..self.rounds).map(move |round| Batch::Fold {
            round,
            parent: n >> (round as u32 * a),
            degree: (1 << a) - 1,
        })
    }
}

impl Batch {
    pub(super) fn deep(domain: u64, columns: u32, points: u32, blinded: bool) -> Option<Self> {
        (columns > 1 || points > 1 || blinded).then_some(Self::Deep {
            domain,
            column_degree: u64::from(columns - 1),
            point_degree: u64::from(points - 1),
            mask_degree: u64::from(blinded),
        })
    }

    /// When `B(g) = g * C`, all DEEP draws use the same `C`, so their degrees add.
    pub(super) fn linear(self) -> (u64, u64) {
        match self {
            Self::Deep {
                domain,
                column_degree,
                point_degree,
                mask_degree,
            } => (domain, column_degree + point_degree + mask_degree),
            Self::Fold { parent, degree, .. } => (parent, degree),
        }
    }

    /// For unique decoding, `B(g) = g * n` for DEEP and `B(g) = g * (n + 1)` for a fold
    /// with parent domain size `n`. The conjectured model assumes the same bounds.
    pub(super) fn singleton_loss(self) -> i64 {
        let (n, degree) = self.linear();
        let points = n + u64::from(matches!(self, Self::Fold { .. }));
        upper_log(degree) + upper_log(points)
    }

    /// Finite bounds need not scale linearly with the curve degree. Add the exceptional
    /// counts before taking the logarithm. An arity-r fold batches its r inputs on the
    /// child domain, which has one position for every r parent positions.
    pub(super) fn count_loss(self, bound: impl Fn(u64, u64) -> u128) -> i64 {
        let count = match self {
            Self::Deep {
                domain,
                column_degree,
                point_degree,
                mask_degree,
            } => {
                let column = bound(domain, column_degree);
                let point = bound(domain, point_degree);
                // With two openings, the point and mask challenges have the same bound.
                let mask = if mask_degree == point_degree {
                    point
                } else {
                    bound(domain, mask_degree)
                };
                column.saturating_add(point).saturating_add(mask)
            },
            Self::Fold { parent, degree, .. } => bound(parent / (degree + 1), degree),
        };
        count_loss(count)
    }
}

impl<F: Iterator<Item = Site>> Candidate<F> {
    pub(super) fn evaluate(self, params: &ProtocolParams) -> Scores {
        let folding = self
            .folds
            .enumerate()
            .map(|(round, site)| {
                let bits = params.folding_grinding.bits(round).expect("validated fold schedule");
                site.score(bits as u32)
            })
            .min();
        Scores {
            lookup: self.lookup.map(|site| site.score(params.lookup_pow_bits)),
            composition: self.composition.score(params.composition_pow_bits),
            ood: self.ood.score(params.ood_pow_bits),
            batching: self.batching.map(|site| site.score(params.deep_pow_bits)),
            folding,
            queries: self.query.site(params.num_queries).score(params.query_pow_bits),
        }
    }
}

impl Query {
    pub(super) fn site(&self, count: u32) -> Site {
        match self {
            Self::PerDraw { rate, cap } => Site::from_q16(u64::from(count) * rate, Some(*cap)),
            Self::Agreement(agreement) => Site::from_q16(agreement.query_bits(count), None),
        }
    }
}

fn scale(q16: u64) -> i64 {
    q16 as i64 * SCALE
}

/// A round with grinding difficulty `g` scores `max(0, min(base + g, cap))` bits.
/// We store `base` and the optional `cap` in Q26 units and round the result down to Q16.
/// Subtracting a loss from both applies it after the cap.
#[derive(Clone, Copy)]
pub(super) struct Site {
    base: i64,
    cap: Option<i64>,
}

impl Site {
    fn from_q16(base: u64, cap: Option<u64>) -> Self {
        Self { base: scale(base), cap: cap.map(scale) }
    }

    pub(super) fn score(self, difficulty: u32) -> u64 {
        // The largest possible score fits in i64 even after grinding:
        // (32 bits per query * (2^32 - 1) queries + 31 bits) * 2^26 < 2^63.
        let credited = self.base + i64::from(difficulty) * ONE;
        let bits = self.cap.map_or(credited, |cap| credited.min(cap));
        (bits.max(0) / SCALE) as u64
    }

    fn subtract_clamped(self, loss: i64) -> Self {
        Self { base: (self.base - loss).max(0), ..self }
    }

    fn after_cap(self, loss: i64) -> Self {
        Self {
            base: self.base - loss,
            cap: self.cap.map(|cap| cap - loss),
        }
    }

    fn lookup_loss(self, loss: i64) -> Self {
        // When lookup has a ceiling, both the boundary correction and the list loss
        // apply after it.
        if self.cap.is_some() {
            self.after_cap(loss)
        } else {
            self.subtract_clamped(loss)
        }
    }
}

impl Accounting {
    fn fold(self, sampling: Site, loss: i64) -> Site {
        match self {
            Self::Conjectured | Self::Finite => sampling.subtract_clamped(loss),
            // If the loss exceeds the sampling budget, grinding first covers the deficit.
            Self::Analytic => Site { base: sampling.base - loss, ..sampling },
        }
    }
}
