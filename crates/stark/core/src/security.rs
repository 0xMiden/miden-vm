//! Security estimates for verified VM and precompile proofs.
//!
//! Use the [`ProofSecurityParameters`] returned by the verifier for each STARK. They describe
//! the authenticated proof, its AIR and the hash used for commitments and challenge sampling.
//! A hand-built descriptor can help compare parameters. Estimating it does not verify a proof.
//!
//! # Choosing a report
//!
//! - [`conjectured_security_report`](ProofSecurityParameters::conjectured_security_report) gives
//!   the score used when the native verifier has a minimum configured. It uses a random-words
//!   approximation for the FRI query rate and charges no list-size penalty to algebraic rounds.
//!   This is a heuristic. An adversarial word can have many nearby codewords.
//! - [`proven_security_report`](ProofSecurityParameters::proven_security_report) compares unique
//!   decoding with the strongest admissible analytic list-decoding bound. Each multiplicity fixes
//!   both the query rate and the losses in earlier rounds. The report compares complete candidates
//!   so that all rounds use the same decoding assumption.
//!
//! # Reading the scores
//!
//! A list bound counts tuples of polynomials that explain the committed columns on a common
//! set of positions. A mixing bound counts challenges for which the combined word has an
//! explanation but its inputs lack a joint explanation on those same positions. The latter
//! depends on how the verifier combines columns or folds a row.
//!
//! The weakest round or the commitment collision bound determines a candidate's score.
//! Each grinding step contributes once to its own round. For example, increasing query
//! grinding cannot improve a binding lookup score. [`SecurityTerm::bits`] uses Q16 units.
//! Use [`SecurityTerm::security_bits`] for fractional bits.
//!
//! The conjectured and proven reports return zero bits on invalid input. Use
//! [`ProofSecurityParameters::try_conjectured_security_report`] or
//! [`ProofSecurityParameters::try_proven_security_report`] to distinguish a
//! [`SecurityEstimateError`] from a valid zero-bit estimate.

mod arithmetic;
mod conjectured;
pub mod fixed;
mod proven;

pub use conjectured::SecurityReport;
pub use fixed::{
    FRACTIONAL_BITS as FIXED_POINT_FRACTIONAL_BITS, LOG2_E, ONE as FIXED_POINT_ONE, bits_per_query,
};
use miden_core::{
    Felt,
    field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField64, QuadFelt, TwoAdicField},
    proof::HashFunction,
};
pub use proven::{DecodingRegime, ProvenSecurityReport, RegimeReport};
use serde::{Serialize, Serializer};
use thiserror::Error;

use crate::{
    ProofMode,
    grinding::{FoldingGrinding, GrindingSchedule, MAX_GRINDING_BITS},
    pcs::{
        PcsParams, PcsParamsError,
        fri::{FriParams, fold::FriFold},
    },
};

const COLLISION_LABEL: &str = "commitment-collision";
const LOOKUP_LABEL: &str = "lookup-challenge";

/// Security parameters of a verified Miden STARK proof.
///
/// Native MVM and PVM verifiers return these parameters after deriving them from the proof, the
/// commitment scheme used to verify it, and the AIR relation selected by the verifier. Callers
/// pass the returned value to a security estimator and apply their own acceptance policy.
/// Constructing this type directly does not authenticate its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofSecurityParameters {
    /// Protocol parameters bound by the proof transcript.
    pub protocol_params: ProtocolParams,
    /// Instance shape derived from the proof and its commitment scheme.
    pub instance_shape: InstanceShape,
    /// Verified proof-hash configuration, which also selects the Fiat-Shamir challenger.
    pub hash_fn: HashFunction,
    /// Security-relevant shape of the AIR relation and commitment scheme.
    pub air_shape: AirShape,
    /// Number of out-of-domain points opened per committed column.
    ///
    /// The conjectured OOD degree uses [`AirShape::max_combo`]. The analytic bound uses
    /// the larger of that count and the number of points opened.
    pub num_ood_points: u32,
    /// Number of lookup fractions contributed by the proof's boundary messages.
    pub num_lookup_boundary_terms: u32,
}

/// Transcript parameters used to grade a verified proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolParams {
    /// Log2 of the LDE blowup factor.
    pub log_blowup: u32,
    /// Log2 of the fixed FRI folding arity.
    pub log_folding_arity: u32,
    /// Log2 of the ordinary final polynomial coefficient cap.
    pub log_final_degree: u32,
    /// Proof mode, including the extra coefficient count and salt width for blinded proofs.
    pub mode: ProofMode,
    /// Number of FRI query repetitions.
    pub num_queries: u32,
    /// Grinding before sampling query positions.
    pub query_pow_bits: u32,
    /// Grinding before the auxiliary challenge vector used by LogUp.
    pub lookup_pow_bits: u32,
    /// Grinding shared by constraint folding and cross-AIR accumulation.
    pub composition_pow_bits: u32,
    /// Grinding before the OOD point.
    pub ood_pow_bits: u32,
    /// Grinding shared by DEEP column and opening-point batching.
    pub deep_pow_bits: u32,
    /// Grinding before each FRI folding challenge, starting with the first fold.
    pub folding_grinding: FoldingGrinding,
}

impl ProtocolParams {
    /// Encodes the protocol parameters in Fiat-Shamir order for every Miden challenger.
    ///
    /// The twelve-felt header binds the PCS geometry and grinding settings. An explicit
    /// schedule sets the uniform difficulty to zero and appends all configured entries,
    /// including unused rounds. Its flag distinguishes an empty schedule from uniform grinding.
    ///
    /// Ordinary proofs end after the schedule. Blinded proofs append the extra coefficient
    /// count at the full cap and the private salt width, then pad to an eight-felt Eidos block.
    pub(crate) fn transcript_elements(&self) -> impl Iterator<Item = Felt> + '_ {
        use miden_crypto::hash::eidos::BLOCK_LEN;

        let explicit = self.folding_grinding.per_round_bits();
        let entries = explicit.unwrap_or_default();
        let header = [
            Felt::from_u32(self.num_queries),
            Felt::from_u32(self.query_pow_bits),
            Felt::from_u32(self.deep_pow_bits),
            Felt::from_u32(self.folding_grinding.uniform_bits().unwrap_or(0) as u32),
            Felt::from_u32(self.log_blowup),
            Felt::from_u32(self.log_final_degree),
            Felt::ONE.mul_2exp_u64(u64::from(self.log_folding_arity)),
            Felt::from_u32(u32::from(explicit.is_some())),
            Felt::from_u32(self.lookup_pow_bits),
            Felt::from_u32(self.composition_pow_bits),
            Felt::from_u32(self.ood_pow_bits),
            Felt::from_u32(entries.len() as u32),
        ];
        // With one slot left in the current block, the salt width starts a new block.
        let mut suffix = [Felt::ZERO; BLOCK_LEN + 1];
        let suffix_len =
            if let ProofMode::Blinded { extra_final_coefficients, salt_width } = self.mode {
                suffix[0] = Felt::from_u32(extra_final_coefficients.get());
                suffix[1] = Felt::from_u8(salt_width);
                let prefix_len = header.len() + entries.len();
                (prefix_len + 2).next_multiple_of(BLOCK_LEN) - prefix_len
            } else {
                0
            };
        header
            .into_iter()
            .chain(entries.iter().copied().map(Felt::from_u8))
            .chain(suffix.into_iter().take(suffix_len))
    }

    fn fri_params(&self) -> Option<FriParams> {
        FriParams::new(
            self.log_folding_arity.try_into().ok()?,
            self.log_final_degree.try_into().ok()?,
            self.mode,
        )
        .ok()
    }
}

/// Trace and commitment parameters authenticated by the verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstanceShape {
    /// Base-two logarithm of the largest trace height.
    pub log_max_height: u32,
    /// Q16 logarithm of the challenge-field cardinality. Must equal [`CHALLENGE_FIELD_BITS`].
    pub field_bits: u64,
    /// Collision bound in whole bits, at most the selected hash's resistance.
    pub collision_resistance: u32,
}

impl InstanceShape {
    /// The smaller of the field and collision bounds in Q16 units.
    /// Returns zero if the field bound exceeds `u32::MAX` whole bits.
    pub const fn cap(&self) -> u64 {
        let collision = fixed::from_bits(self.collision_resistance);
        if self.field_bits > fixed::from_bits(u32::MAX) {
            0
        } else if self.field_bits < collision {
            self.field_bits
        } else {
            collision
        }
    }
}

/// Counts derived from the verified AIRs and the commitment layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AirShape {
    /// Total constraint count plus one slot for each AIR after the first. The extra
    /// slots account for the challenge that combines constraints across AIRs.
    pub num_composed_constraints: u32,
    /// Largest symbolic degree of any constraint.
    pub max_constraint_degree: u32,
    /// Number of quotient chunks, a positive power of two.
    pub num_quotient_chunks: u32,
    /// Maximum number of distinct OOD points the AIR requires for any one column.
    /// Reading a column in both the current and next rows requires two points.
    pub max_combo: u32,
    /// Sum of the padded committed widths in base-field coordinates, including quotient
    /// chunks, plus one slot per OOD point. Use `None` when there is no DEEP batching round.
    pub num_deep_terms: Option<u32>,
    /// Per-row lookup counts, excluding boundary messages.
    pub lookup: Option<LookupShape>,
}

/// Parameters of the shared lookup argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookupShape {
    /// Sum of the per-row fraction counts over all AIRs. The estimator charges this
    /// count at every row of the tallest trace.
    pub fractions_per_row: u32,
    /// Largest message width over all buses, bounding the degree in the second challenge.
    pub max_message_width: u32,
}

/// A round's contribution to a security report, including grinding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SecurityTerm {
    /// Name of the round or collision bound.
    pub label: &'static str,
    /// Security in Q16 units. The serialized report expresses this value in fractional bits.
    #[serde(serialize_with = "serialize_bits")]
    pub bits: u64,
}

impl SecurityTerm {
    /// Builds a term with a Q16 score.
    pub const fn new(label: &'static str, bits: u64) -> Self {
        Self { label, bits }
    }

    /// Security in fractional bits for display.
    pub fn security_bits(&self) -> f64 {
        self.bits as f64 / fixed::ONE as f64
    }
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "Serde passes a reference to serialize_with callbacks"
)]
fn serialize_bits<S: Serializer>(bits: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_f64(*bits as f64 / fixed::ONE as f64)
}

/// A failure to establish a bound for the supplied proof parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SecurityEstimateError {
    #[error("invalid trace, LDE domain or folding geometry")]
    InvalidDomain,
    #[error("invalid query count, grinding difficulty or schedule length")]
    InvalidSchedule,
    #[error("field or collision bound incompatible with the selected hash")]
    InvalidSampler,
    #[error("invalid AIR, lookup or opening counts")]
    InvalidShape,
    #[error("the expanded trace degree leaves no admissible decoding radius")]
    NoCandidate,
}

// PROTOCOL CONSTANTS AND DESCRIPTORS
// ================================================================================================

/// Base field elements per challenge-field element.
const EXTENSION_DEGREE: usize = <QuadFelt as BasedVectorSpace<Felt>>::DIMENSION;

/// Column alignment of the Eidos commitment scheme.
pub const COMMITMENT_ALIGNMENT: usize = miden_crypto::hash::eidos::BLOCK_LEN;
/// Eidos commitment collision resistance in whole bits.
pub const COLLISION_RESISTANCE: u32 = HashFunction::Eidos.collision_resistance();

/// Conservative Q16 lower bound on the log2 of the challenge-field cardinality.
///
/// The challenge field is the quadratic extension of the Goldilocks base field. This value doubles
/// the rounded-down Q16 value for the base field. Rounding before doubling keeps the result
/// conservative.
pub const CHALLENGE_FIELD_BITS: u64 =
    EXTENSION_DEGREE as u64 * fixed::truncated_log(Felt::ORDER_U64);

/// Size of the Eidos quadratic-extension challenge support, in Q16 bits.
///
/// Each basis coefficient is a uniform 63-bit integer under the Eidos pseudorandomness assumption,
/// so the support has `2^126` elements. The conjectured root counts use this support.
/// The conjectured FRI query rate uses the cardinality of the ambient field.
pub const EIDOS_CHALLENGE_SAMPLE_BITS: u64 = fixed::from_bits(63 * EXTENSION_DEGREE as u32);

/// Security cap for Eidos proofs, in Q16 bits. It is the smaller of the challenge-field bit
/// length and the Eidos commitment's collision resistance.
pub const SECURITY_CAP: u64 = InstanceShape {
    log_max_height: 0,
    field_bits: CHALLENGE_FIELD_BITS,
    collision_resistance: COLLISION_RESISTANCE,
}
.cap();

/// Returns the Eidos challenge-support bound minus the log of the FRI folding round's error
/// coefficient, in Q16 bits.
///
/// Subtract the folded layer's log height and the log blowup, both converted to Q16, to obtain
/// the round bound before grinding.
///
/// # Errors
///
/// Returns [`PcsParamsError::InvalidFoldingArity`] for a log arity outside 1 through 3.
pub const fn folding_base(log_folding_arity: u8) -> Result<u64, PcsParamsError> {
    let Some(fold) = FriFold::new(log_folding_arity) else {
        return Err(PcsParamsError::InvalidFoldingArity(log_folding_arity));
    };
    Ok(EIDOS_CHALLENGE_SAMPLE_BITS - fixed::log_loss(2 * (fold.arity() as u64 - 1)))
}

/// Builds security metadata from the PCS geometry and grinding schedule used to verify the proof.
pub fn protocol_params(params: &PcsParams, grinding: &GrindingSchedule) -> ProtocolParams {
    let pcs = grinding.pcs();
    ProtocolParams {
        log_blowup: u32::from(params.log_blowup()),
        log_folding_arity: u32::from(params.log_folding_arity()),
        log_final_degree: u32::from(params.log_final_degree()),
        mode: params.mode(),
        num_queries: params.num_queries,
        query_pow_bits: pcs.query() as u32,
        lookup_pow_bits: grinding.auxiliary() as u32,
        composition_pow_bits: grinding.composition() as u32,
        ood_pow_bits: grinding.ood() as u32,
        deep_pow_bits: pcs.deep() as u32,
        folding_grinding: *pcs.folding(),
    }
}

/// Upper bound on `log2(1 + boundary / (fractions_per_row · 2^log_max_height))`, in fixed point,
/// via `log2(1 + x) <= x · log2(e)`.
///
/// `num_boundary_terms` is the number of one-time lookup fractions consumed on top of the
/// per-row terms counted by `fractions_per_row`. Both divisions round up, so the correction
/// covers the additional loss from the boundary fractions. The MASM estimator uses the same
/// division order, first by `fractions_per_row` and then by `2^log_max_height`. A combined
/// divisor would overflow a `u32` at larger deployed heights.
///
/// Without per-row fractions there is no lookup round to correct, or the lookup shape is malformed
/// and already earns zero bits, so the correction is zero. A height too large for a `u64` makes the
/// true correction positive but below one unit, so it rounds up to one unit.
pub fn lookup_boundary_correction(
    num_boundary_terms: u32,
    fractions_per_row: u32,
    log_max_height: u32,
) -> u64 {
    if num_boundary_terms == 0 || fractions_per_row == 0 {
        return 0;
    }
    let per_row =
        (u64::from(num_boundary_terms) * fixed::LOG2_E).div_ceil(u64::from(fractions_per_row));
    match 1u64.checked_shl(log_max_height) {
        Some(height) => per_row.div_ceil(height),
        None => 1,
    }
}

// SHARED ROUND EVALUATION
// ================================================================================================

/// Bounds for one candidate, before grinding. The folds follow transcript order.
struct Candidate<F> {
    lookup: Option<Site>,
    composition: Site,
    ood: Site,
    batching: Option<Site>,
    folds: F,
    query: Query,
}

/// Q16 scores after grinding. Each report chooses how to display absent and combined rounds.
#[derive(Default)]
struct Scores {
    lookup: Option<u64>,
    composition: u64,
    ood: u64,
    batching: Option<u64>,
    folding: Option<u64>,
    queries: u64,
}

impl<F: Iterator<Item = Site>> Candidate<F> {
    fn evaluate(self, params: &ProtocolParams) -> Scores {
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

/// The conjectured rate is rounded per draw. The analytic rate is rounded after multiplication.
enum Query {
    Conjectured { rate: u64, cap: u64 },
    Analytic(arithmetic::Agreement),
}

impl Query {
    fn site(&self, count: u32) -> Site {
        // At most 32 bits per query and a u32 count keep both products below 2^54 Q16 units.
        match self {
            Self::Conjectured { rate, cap } => Site::capped(u64::from(count) * rate, *cap, 0),
            Self::Analytic(agreement) => Site {
                offset: agreement.query_bits(count) as i64,
                ceiling: None,
            },
        }
    }
}

/// Q16 representation of `max(0, min(cap, base + grinding) - loss)`. Subtract the loss
/// from both arguments of the minimum. A negative offset must absorb grinding before
/// the site earns any bits.
#[derive(Clone, Copy)]
struct Site {
    offset: i64,
    ceiling: Option<i64>,
}

impl Site {
    /// Convert a Q26 lower bound to a Q16 offset without a per-round ceiling.
    fn uncapped(base: i64) -> Self {
        Self {
            offset: base.div_euclid(arithmetic::ONE / fixed::ONE as i64),
            ceiling: None,
        }
    }

    fn capped(base: u64, cap: u64, loss: u64) -> Self {
        Self {
            offset: base as i64 - loss as i64,
            ceiling: Some(cap as i64 - loss as i64),
        }
    }

    fn score(self, difficulty: u32) -> u64 {
        let credited = self.offset + i64::from(difficulty) * fixed::ONE as i64;
        self.ceiling.map_or(credited, |cap| credited.min(cap)).max(0) as u64
    }
}

// DESCRIPTOR VALIDATION
// ================================================================================================

/// Validated initial code and folding geometry. The u64 dimensions include domains of size 2^32.
struct Geometry {
    height: u64,
    /// Number of initial coefficients allowed by the rounded FRI remainder.
    coefficients: u64,
    domain: u64,
    openings: u64,
    log_blowup: u32,
    rounds: usize,
}

impl Geometry {
    fn validate_descriptor(proof: &ProofSecurityParameters) -> Result<Self, SecurityEstimateError> {
        use SecurityEstimateError::*;

        let params = &proof.protocol_params;
        let instance = proof.instance_shape;
        let air = proof.air_shape;
        let h = instance.log_max_height;
        let b = params.log_blowup;
        if h == 0 || b == 0 || u64::from(h) + u64::from(b) > Felt::TWO_ADICITY as u64 {
            return Err(InvalidDomain);
        }
        let fri = params.fri_params().ok_or(InvalidDomain)?;
        let rounds = fri.try_num_rounds(h as u8).map_err(|_| InvalidDomain)?;
        let coefficients = fri.coefficient_bound(h as u8).ok_or(InvalidDomain)? as u64;
        let difficulties = [
            params.composition_pow_bits,
            params.lookup_pow_bits,
            params.ood_pow_bits,
            params.deep_pow_bits,
            params.query_pow_bits,
        ];
        if params.num_queries == 0
            || difficulties.into_iter().any(|g| g > u32::from(MAX_GRINDING_BITS))
            || params
                .folding_grinding
                .uniform_bits()
                .is_some_and(|g| g > usize::from(MAX_GRINDING_BITS))
            || params.folding_grinding.validate_rounds(rounds).is_err()
        {
            return Err(InvalidSchedule);
        }
        if instance.field_bits != CHALLENGE_FIELD_BITS
            || instance.collision_resistance == 0
            || instance.collision_resistance > proof.hash_fn.collision_resistance()
        {
            return Err(InvalidSampler);
        }
        if air.num_composed_constraints == 0
            || !air.num_quotient_chunks.is_power_of_two()
            || air.max_combo == 0
            || proof.num_ood_points == 0
            || air.num_deep_terms == Some(0)
            || air.lookup.is_some_and(|l| l.fractions_per_row == 0)
        {
            return Err(InvalidShape);
        }
        let height = 1u64 << h;
        let domain = height << b;
        let openings = u64::from(air.max_combo.max(proof.num_ood_points));

        Ok(Self {
            height,
            coefficients,
            domain,
            openings,
            log_blowup: b,
            rounds,
        })
    }
}

impl ProofSecurityParameters {
    /// Sampling support for root counts, before any OOD conditioning.
    fn sampling_bits(&self) -> u64 {
        match self.hash_fn {
            HashFunction::Eidos => EIDOS_CHALLENGE_SAMPLE_BITS,
            HashFunction::Blake3_256 | HashFunction::Keccak => CHALLENGE_FIELD_BITS,
        }
    }

    /// Per-row root-count coefficient and the boundary loss charged after the cap.
    fn lookup_loss_inputs(&self) -> Option<(u64, u64)> {
        self.air_shape.lookup.map(|lookup| {
            // Even (u32::MAX + 2) * u32::MAX fits in u64. The correction is below 2^49 Q16 units.
            let coefficient =
                (u64::from(lookup.max_message_width) + 2) * u64::from(lookup.fractions_per_row);
            let correction = lookup_boundary_correction(
                self.num_lookup_boundary_terms,
                lookup.fractions_per_row,
                self.instance_shape.log_max_height,
            );
            (coefficient, correction)
        })
    }
}

impl AirShape {
    /// The OOD identity must cover both the cleared constraints and quotient reconstruction.
    /// Constant constraints use the linear bound when clearing denominators.
    fn ood_degree(
        &self,
        height: u64,
        coefficients: u64,
        openings: u64,
    ) -> Result<u64, SecurityEstimateError> {
        let degree = u64::from(self.max_constraint_degree.max(1));
        let cleared = degree
            .checked_mul(coefficients + openings - 1)
            .and_then(|value| value.checked_add(height - 1))
            .ok_or(SecurityEstimateError::InvalidShape)?;
        // The largest power-of-two chunk count and height are both 2^31.
        let quotient = u64::from(self.num_quotient_chunks) * height + coefficients + openings - 1;
        Ok(cleared.max(quotient))
    }
}

#[cfg(test)]
mod tests;
