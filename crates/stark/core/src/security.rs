//! Security estimates for verified VM and precompile proofs.
//!
//! Use the [`ProofSecurityParameters`] returned by the verifier for each STARK. They describe
//! the AIR shape, protocol parameters and hash used in the verified proof. A hand-built
//! descriptor lets you compare proposed parameters without verifying a proof.
//!
//! # Choosing a report
//!
//! - [`conjectured_security_report`](ProofSecurityParameters::conjectured_security_report) uses a
//!   random-words approximation for the FRI query rate and charges no list-size penalty to
//!   algebraic rounds. This is a heuristic. An adversarial word can have many nearby codewords.
//! - [`proven_security_report`](ProofSecurityParameters::proven_security_report) compares the
//!   security bounds for unique decoding and list decoding. For list decoding, each admissible
//!   multiplicity determines the query rate and the error bounds for earlier rounds. The report
//!   keeps the multiplicity with the highest minimum score.
//! - [`try_finite_security_report`](ProofSecurityParameters::try_finite_security_report) lets you
//!   choose the agreement count for a proof with two out-of-domain openings per column.
//!   [`try_best_finite_security_report`](ProofSecurityParameters::try_best_finite_security_report)
//!   chooses the agreement count that gives the highest security level.
//!
//! # Round-by-round soundness
//!
//! The analysis of LogUp, constraint composition and out-of-domain (OOD) sampling treats
//! the committed columns as low-degree polynomials. A prover can commit to arbitrary words,
//! and the verifier runs the low-degree test (LDT) only after these rounds. The reduction of
//! Block et al. explains how the final test justifies the earlier polynomial analysis
//! (Theorem 4.6 and Section 6, <https://eprint.iacr.org/2023/1071>).
//!
//! A round-by-round proof marks certain transcript prefixes as *doomed*. For a false statement
//! the empty prefix is doomed, and the verifier rejects every doomed complete transcript.
//! For any doomed prefix and any next prover message, the round error bounds the probability
//! that the verifier's challenge takes the transcript out of that state.
//!
//! ## The polynomial model (`delta = 0`)
//!
//! After lifting, all columns share a domain of `n` positions and a degree bound `d < n`.
//! The verifier checks the algebraic identities on the claimed openings. The ideal LDT
//! oracle checks all committed columns, including the quotient columns from constraint
//! composition. For each column `w` and value `v` claimed at a point `z` outside the domain,
//! the input to the oracle is the quotient word
//!
//! `q(x) = (v - w(x)) / (z - x)`.
//!
//! At distance zero, `q` must agree everywhere with a polynomial `Q` of degree below `d`.
//! Then `p(X) = v + (X - z) Q(X)` has degree at most `d`, agrees with `w` on the domain
//! and satisfies `p(z) = v`. Let `e_i` bound the error in algebraic round `i` of this model.
//!
//! ## The `delta`-correlated protocol
//!
//! Write `a = 1 - delta`. In the `delta`-correlated protocol (Definition 6.1), the oracle
//! requires all quotient words to agree with their respective polynomials on a common set
//! `S` of at least `a * n` positions. Assume `a * n > d`. The polynomials reconstructed from
//! different openings of one column coincide because they agree on more than `d` positions.
//! Thus if both checks pass, the reconstructed polynomials give an accepting transcript in
//! the polynomial model.
//!
//! At each prefix, the *joint list* consists of all tuples of polynomials of degree at most
//! `d` matching the columns committed so far on at least `a * n` common positions. Each tuple
//! can have its own agreement set. Replacing the columns by such a tuple gives a polynomial
//! explanation of the prefix. The prefix is doomed if all its explanations are doomed in
//! the polynomial model.
//!
//! Fix a doomed prefix and the next prover message. Form the joint list for all columns
//! received through that message, before drawing the challenge. Each explanation restricts
//! to a doomed explanation of the prefix. The transcript can leave the doomed state only
//! if at least one of these explanations does. Each has probability at most `e_i` of doing
//! so. A union bound over at most `L` explanations gives `L * e_i` for LogUp, constraint
//! composition and OOD sampling
//! (Block et al., Lemma 4.7, equation (14)).
//!
//! Some explanations may cease to fit when the prover commits more columns, so the final list
//! can be smaller than an earlier one. A uniform bound `L` for all inputs at full width covers
//! every prefix. Padding with zero columns extends every explanation by zero polynomials on
//! the same agreement set.
//!
//! For Reed-Solomon codes, encoding the column values at each position in an extension-field
//! basis preserves joint agreement. A scalar list bound valid over every extension therefore
//! applies at every width by Lemma 7.4 of Dao, Kominers and Thaler (DKT,
//! <https://opencryptology.org/2026/2056/versions/20260919T192511Z.pdf>).
//!
//! ## Replacing the oracle with a proximity test
//!
//! The compiler of Block et al. replaces the ideal oracle with an interactive oracle proof of
//! proximity (IOPP) for correlated agreement. If the transcript is still doomed and the
//! algebraic check passes, the quotient words must fail the oracle check. The IOPP then starts
//! with a false claim. Its own round-by-round soundness applies without a further factor of
//! `L` (Definition 6.2 and Lemma 4.8). If `e_IOPP` bounds the error in each IOPP round,
//! the round-by-round error of the compiled protocol is at most
//!
//! `max(L * max_i e_i, e_IOPP)`.
//!
//! ## DEEP batching and FRI
//!
//! Miden batches the DEEP quotient words for all claimed openings into one word `Q_batch`.
//! FRI tests proximity to the evaluations of a polynomial of degree below `d`.
//! For ordinary proofs it tests `Q_batch`. For blinded proofs it tests `M + s * Q_batch`. The
//! final commitment includes the mask `M`, which is opened only at query positions.
//! The verifier samples the independent scale `s` after both batching challenges.
//!
//! Powers batching combines words `w_0, ..., w_g` using a scalar challenge `gamma`.
//! Indexing each word by its exponent gives
//!
//! `w(gamma) = sum_{i=0}^g gamma^i w_i`.
//!
//! Mutual correlated agreement (MCA) relates agreement of the combined word to joint
//! agreement of the inputs. A value of `gamma` is exceptional if there is a set `S` meeting
//! the threshold on which `w(gamma)` agrees with a codeword but at least one input agrees
//! with no codeword on `S`. For each code and threshold, `B(g)` bounds the number of such
//! values for every fixed batch of `g + 1` words.
//!
//! DEEP opens `W` columns at `P` points. At each point `j`, it batches the columns'
//! quotient words with weights `alpha^(W - 1 - i)` for `0 <= i < W` to obtain `Q_j`.
//! It then batches the `P` words `Q_j` with weights `beta^j` for `0 <= j < P`.
//!
//! Suppose the word tested by FRI agrees with a polynomial of degree below `d` on
//! a set `S` with `|S| >= a * n`. In a blinded proof, MCA for the mask and `Q_batch` first
//! gives a codeword agreeing with `Q_batch` on `S`, except for at most `B(1)` values of
//! the scale. In either mode, unless `beta` is exceptional, each `Q_j` then agrees
//! with a codeword on that same set.
//!
//! Each column's tuple of quotient words is fixed before `alpha` because the verifier
//! has already received all opening claims. Since the code is linear over the challenge
//! field and the same set `S` works for every point, we can treat each column's tuple
//! as one interleaved word. A single bound `B(W - 1)` covers all `P` points, even if
//! `S` is chosen after all DEEP challenges (DKT, Lemma 7.6).
//!
//! Outside the exceptional sets, every quotient word agrees on `S` with a polynomial
//! of degree below `d`. For an opening claim `v` at `z`, let `Q` be that polynomial.
//! Then `p(X) = v + (X - z) Q(X)` matches the column on `S` and satisfies `p(z) = v`.
//! For a given column, all such polynomials have degree at most `d` and agree on `S`.
//! Since `|S| > d`, they coincide. The joint list therefore contains a tuple matching
//! all the claimed OOD values.
//!
//! If each challenge value has conditional probability at most `mu` given the preceding
//! transcript, a union bound for one attempt in ordinary mode gives
//!
//! `Pr[exceptional DEEP draw] <= mu * (B(W - 1) + B(P - 1))`.
//!
//! The descriptor counts `W + P` terms. When `B(g) = g * C`, the sum of the bounds is
//! `(W + P - 2) * C`. A blinded proof adds `B(1) = C` for the mask scale. With Miden's
//! two opening points the totals are `W * C` and `(W + 1) * C`, respectively.
//!
//! An arity-`r` FRI fold batches inverse Fourier coefficients with powers zero through `r - 1`,
//! so it uses `B(r - 1)` for that layer. Outside the exceptional challenges, `a * n` or more
//! passing positions would give a joint explanation of the openings. If none exists, `t`
//! independent uniform queries all pass with probability at most `a^t`.
//!
//! ## Decoding regimes
//!
//! Unique decoding gives `L = 1` and still requires MCA bounds. In list decoding, the proven
//! report uses one multiplicity to determine `a`, `L` and the bounds `B(g)` for every batch.
//! Its bound for a line (`g = 1`) uses the last inequality in DKT, Theorem 5.12, equation (68).
//!
//! Block et al. prove the reduction within the Johnson radius. The argument also applies beyond
//! it given enough agreement for reconstruction, a joint list bound and a sound IOPP at the
//! chosen distance.
//!
//! The finite report sets the initial agreement fraction to `A/n` for the supplied count `A`.
//! After folds of cumulative arity `s`, the required count is `ceil(A/s)`.
//!
//! - For `L`, the report uses `floor(n * (A - d) / (A^2 - n * d))`, the second term in DKT, Theorem
//!   5.12, equation (67). When `2A > n + d`, unique decoding gives `L = 1`.
//! - For `B(g)` with `g > 0`, the report uses DKT, Lemma 3.2, equation (6), for constant
//!   polynomials and Lemma 5.3, equations (37)-(38), for polynomials of positive degree. In the
//!   latter case, Miden adapts the interpolation parameters in (65)-(66) to batches weighted by
//!   powers of the challenge. It then checks whether other interpolation degrees and witness
//!   thresholds improve the bound in (38).
//!
//! For fixed `g` and a fixed positive gap from capacity, Jeronimo gives polynomial bounds on
//! `L` and `B(g)` under field and length conditions (Theorems 1.1 and 1.2, Sections 8.4 and 8.5,
//! <https://arxiv.org/abs/2609.05870>). The conjectured report pairs the random-words query
//! rate with `L = 1` and the unique-decoding formulas for `B(g)`. The asymptotic results do
//! not justify these particular choices for Miden's codes.
//!
//! ## Blinded proofs
//!
//! Write `H` for the largest encoded trace height before LDE expansion and `K` for the
//! coefficient bound obtained by lifting the accepted FRI remainder through all folds.
//! The final fold can leave fewer coefficients than the ordinary cap, so the PCS rounds
//! the extra coefficients at the actual remainder length. The query and OOD bounds account
//! for `K`. Lookup counts and the size of the evaluation domain still depend on `H`.
//!
//! # Reading a score
//!
//! A round error bound of `2^-k` gives `k` bits before grinding. Each grinding step
//! contributes once to its own round. In particular, all DEEP challenges share
//! one grinding step. For a fixed decoding choice, the reported score is the minimum
//! of the round scores and the commitment collision bound.
//!
//! [`SecurityTerm::bits`] stores a Q16 score, with 65,536 units per bit. Use
//! [`SecurityTerm::security_bits`] to read the value in bits.
//!
//! The conjectured and proven reports return zero bits on invalid input. Use
//! [`ProofSecurityParameters::try_conjectured_security_report`] or
//! [`ProofSecurityParameters::try_proven_security_report`] to distinguish a
//! [`SecurityEstimateError`] from a valid zero-bit estimate.

mod arithmetic;
mod conjectured;
mod finite;
pub mod fixed;
mod proven;
mod rounds;

pub use conjectured::SecurityReport;
pub use finite::{FiniteSecurityReport, planner, profiles};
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
    /// The OOD identity must cover both the points required by the AIR
    /// ([`AirShape::max_combo`]) and the points opened by the protocol.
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
    /// Base-two logarithm of the largest encoded trace height before LDE expansion.
    /// Repeating rows for blinding can raise the encoded height above all original trace heights.
    pub log_max_height: u32,
    /// Q16 lower bound on the log2 of the field size. Must equal [`CHALLENGE_FIELD_BITS`].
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
    /// `M = W + P` for a batch of `W >= 1` columns opened at `P` points. The width `W` counts
    /// padded base-field coordinates, including quotient chunks. The point count `P` is
    /// [`ProofSecurityParameters::num_ood_points`]. The query-only mask is excluded.
    /// Use `None` for an absent DEEP round.
    pub num_deep_terms: Option<u32>,
    /// Per-row lookup counts, excluding boundary messages.
    pub lookup: Option<LookupShape>,
}

/// Parameters of the shared lookup argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookupShape {
    /// Sum of the per-AIR bounds on denominator factors per row, charged at every row
    /// of the tallest trace. Mutually exclusive branches may share this budget only
    /// when the AIR enforces their exclusion. Count every factor in a selected batch,
    /// including those whose multiplicity is zero.
    pub fractions_per_row: u32,
    /// Largest message width over all buses, bounding the degree in the second challenge.
    pub max_message_width: u32,
}

/// A round's contribution to a security report, including grinding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SecurityTerm {
    /// Name of the round or collision bound.
    pub label: &'static str,
    /// Score in Q16 units, serialized as a floating-point number of bits.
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
    #[error("agreement outside the strict Johnson range of the joint code")]
    InvalidAgreement,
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
pub const CHALLENGE_FIELD_BITS: u64 = EXTENSION_DEGREE as u64 * fixed::log_lower(Felt::ORDER_U64);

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

/// Conjectured Eidos fold score before accounting for the domain or grinding, in Q16 bits.
///
/// An arity-`r` fold batches with powers zero through `r - 1`. The score here accounts for
/// the degree `r - 1`. For a parent domain of size `N`, the remaining loss is `log2(N + 1)`.
///
/// # Errors
///
/// Returns [`PcsParamsError::InvalidFoldingArity`] for a log arity outside 1 through 3.
pub const fn folding_base(log_folding_arity: u8) -> Result<u64, PcsParamsError> {
    let Some(fold) = FriFold::new(log_folding_arity) else {
        return Err(PcsParamsError::InvalidFoldingArity(log_folding_arity));
    };
    Ok(EIDOS_CHALLENGE_SAMPLE_BITS - fixed::log_loss(fold.arity() as u64 - 1))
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
    let per_row = (u64::from(num_boundary_terms) * LOG2_E).div_ceil(u64::from(fractions_per_row));
    match 1u64.checked_shl(log_max_height) {
        Some(height) => per_row.div_ceil(height),
        None => 1,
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
    log_arity: u32,
    deep: Option<rounds::Batch>,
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
            || air.num_deep_terms.is_some_and(|terms| terms <= proof.num_ood_points)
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
            log_arity: params.log_folding_arity,
            deep: air.num_deep_terms.and_then(|terms| {
                let columns = terms - proof.num_ood_points;
                rounds::Batch::deep(domain, columns, proof.num_ood_points, params.mode.is_blinded())
            }),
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
