//! Security contracts shared by the VM and precompile relations.

use miden_core::{
    Felt,
    field::{BasedVectorSpace, PrimeField64, QuadFelt},
    proof::HashFunction,
};
/// Proven soundness breakdown in the unique- and list-decoding regimes.
pub use p3_security::SecurityReport as ProvenSecurityReport;
pub use p3_security::budget::{
    AirShape, InstanceShape, LookupShape, ProtocolParams, SecurityReport, SecurityTerm,
};
use p3_security::{
    ErrorBits, GrindingSites, LowDegreeTest, StarkAirParams,
    budget::report::{COLLISION_LABEL, LOOKUP_LABEL, OUT_OF_DOMAIN_LABEL, QUERY_LABEL},
    fixed,
    fri::FriRegime,
};

use crate::pcs::PcsParams;

/// Base field elements per challenge-field element.
const EXTENSION_DEGREE: usize = <QuadFelt as BasedVectorSpace<Felt>>::DIMENSION;

pub const COMMITMENT_ALIGNMENT: usize = miden_crypto::hash::eidos::BLOCK_LEN;
pub const COLLISION_RESISTANCE: u32 = HashFunction::Eidos.collision_resistance();
pub(crate) const OOD_POW_BITS: u32 = 0;
pub(crate) const LOOKUP_POW_BITS: u32 = 0;

/// Security parameters of a verified Miden STARK proof.
///
/// Native MVM and PVM verifiers return these parameters after deriving them from the proof, the
/// commitment scheme used to verify it, and the AIR relation selected by the verifier. Callers
/// pass the returned value to a security estimator and apply their own acceptance policy.
/// Constructing this type directly does not authenticate its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofSecurityParameters {
    /// Whether verification used the blinded layout and its masked DEEP composition.
    pub blinded: bool,
    /// Protocol parameters bound by the proof transcript.
    pub protocol_params: ProtocolParams,
    /// Log2 of the configured final FRI polynomial degree.
    pub log_final_degree: u32,
    /// Extra coefficients above the row count admitted by the actual FRI terminal length,
    /// including rounding to a whole number of folding blocks.
    pub fri_degree_slack: u64,
    /// Instance shape derived from the proof and its commitment scheme.
    pub instance_shape: InstanceShape,
    /// Verified proof-hash configuration, which also selects the Fiat-Shamir challenger.
    pub hash_fn: HashFunction,
    /// Security-relevant shape of the AIR relation and commitment scheme.
    pub air_shape: AirShape,
    /// Number of out-of-domain points opened per committed column.
    pub num_ood_points: u32,
    /// Number of lookup fractions contributed by the proof's boundary messages.
    pub num_lookup_boundary_terms: u32,
}

/// Conservative Q16 lower bound on the log2 of the challenge-field cardinality.
///
/// The challenge field is the quadratic extension of the Goldilocks base field. This value doubles
/// the rounded-down Q16 value for the base field. Rounding before doubling keeps the result
/// conservative.
pub const CHALLENGE_FIELD_BITS: u64 = EXTENSION_DEGREE as u64 * fixed::floor_log2(Felt::ORDER_U64);

/// Size of the Eidos quadratic-extension challenge support, in Q16 bits.
///
/// Each basis coefficient is a uniform 63-bit integer under the Eidos pseudorandomness assumption,
/// so the support has `2^126` elements. Root-counting bounds use this size; the FRI query rate uses
/// the cardinality of the field in which the polynomials are defined instead.
pub const EIDOS_CHALLENGE_SAMPLE_BITS: u64 = fixed::from_bits(63 * EXTENSION_DEGREE as u32);

/// Computes conjectured security bounds for the proof's hash and challenger configuration.
///
/// This entry point assumes an ordinary, zero-slack PCS. For blinded proofs use
/// [`ProofSecurityParameters::conjectured_security_report`] after verification.
///
/// Eidos root-counting bounds use its 126-bit sampling support. The FRI query rate still uses
/// `instance.field_bits`, and the commitment cap uses `instance.collision_resistance`.
pub fn security_report_with_hash(
    params: &ProtocolParams,
    instance: &InstanceShape,
    air: &AirShape,
    hash_fn: HashFunction,
) -> SecurityReport {
    security_report_with_slack(params, instance, air, hash_fn, 0)
}

fn security_report_with_slack(
    params: &ProtocolParams,
    instance: &InstanceShape,
    air: &AirShape,
    hash_fn: HashFunction,
    slack: u64,
) -> SecurityReport {
    let mut sampling_instance = *instance;
    let eidos = hash_fn == HashFunction::Eidos;
    if eidos {
        sampling_instance.field_bits = EIDOS_CHALLENGE_SAMPLE_BITS;
    }
    let report = p3_security::budget::security_report(params, &sampling_instance, air);
    let cap = instance.cap();
    if !eidos && slack == 0 {
        return report;
    }
    // Folding and DEEP batching charge the physical LDE size, which is unchanged. The
    // Plonky3 OOD bound is max(d(H + combo - 1) + H - 1, (c + 1)H + combo - 1).
    // Enlarging polynomial capacity from H to K increases the first term by at most
    // d(K - H) and the second by K - H (the selector and vanishing degrees still use H).
    // Both therefore grow by at most K/H. Round up the loss in bits.
    let (ood_loss, per_query) = if slack == 0 || cap == 0 {
        (0, fixed::bits_per_query(params.log_blowup, instance.field_bits))
    } else {
        let log_rows = instance.log_max_height;
        let rows = 1u64 << log_rows;
        let k = rows + slack;
        let loss = fixed::ceil_log2(k) - fixed::from_bits(log_rows);
        // Plonky3's random-words bound uses b = log2(|LDE| / K). Round b down for
        // the positive term and up inside the subtracted log2(1 + (log2(e) + b)/field_bits).
        let log_lde = fixed::from_bits(log_rows + params.log_blowup);
        let lower = log_lde.saturating_sub(fixed::ceil_log2(k));
        let upper = log_lde.saturating_sub(fixed::floor_log2(k));
        let field = instance.field_bits;
        let correction = fixed::ceil_log2(field + fixed::LOG2_E + upper) - fixed::floor_log2(field);
        (loss, lower.saturating_sub(correction))
    };
    let query_bits = u64::from(params.num_queries)
        .saturating_mul(per_query)
        .saturating_add(fixed::from_bits(params.query_pow_bits));
    SecurityReport::new((*report.terms()).map(|term| match term.label {
        QUERY_LABEL => SecurityTerm::new(QUERY_LABEL, query_bits.min(cap)),
        COLLISION_LABEL => SecurityTerm::new(COLLISION_LABEL, cap),
        // OOD rejection removes only base-field points. At most 2^63 of the 2^126 Eidos
        // candidates are in the base field; one Q16 unit conservatively covers this conditioning.
        OUT_OF_DOMAIN_LABEL => SecurityTerm::new(
            OUT_OF_DOMAIN_LABEL,
            term.bits.saturating_sub(ood_loss + u64::from(eidos)),
        ),
        _ => term,
    }))
}

/// Extra coefficients accepted after rounding the terminal polynomial to an integer length.
/// The row height and PCS configuration must come from successful verification.
pub fn fri_degree_slack(params: &PcsParams, log_rows: u32) -> u64 {
    if params.rate_slack().0 == 0 {
        return 0;
    }
    let log = u8::try_from(log_rows).expect("verified row height");
    let bound = params.coefficient_bound(log).expect("verified FRI geometry");
    bound as u64 - (1u64 << log_rows)
}

/// Maps PCS parameters onto the protocol parameters the round budget reads.
///
/// The transcript observes every field of [`PcsParams`], so computing a proof's security level
/// under these parameters uses the parameters it was actually produced with.
/// The additional coefficient count depends on the verified height and is recorded separately
/// in [`ProofSecurityParameters::fri_degree_slack`].
pub fn protocol_params(params: &PcsParams) -> ProtocolParams {
    ProtocolParams {
        log_blowup: u32::from(params.log_blowup()),
        log_folding_arity: u32::from(params.log_folding_arity()),
        num_queries: params.num_queries() as u32,
        query_pow_bits: params.query_pow_bits() as u32,
        ood_pow_bits: OOD_POW_BITS,
        deep_pow_bits: params.deep_pow_bits() as u32,
        folding_pow_bits: params.folding_pow_bits() as u32,
        // The protocol samples the lookup challenges directly after the main-trace commitment,
        // with no grinding in between.
        lookup_pow_bits: LOOKUP_POW_BITS,
    }
}

/// Upper bound on `log2(1 + boundary / (fractions_per_row · 2^log_max_height))`, in fixed point,
/// via `log2(1 + x) <= x · log2(e)`.
///
/// `num_boundary_terms` is the number of one-time lookup fractions consumed on top of the
/// per-row terms counted by `fractions_per_row`. Both divisions round up, so the correction is
/// never smaller than the true log term, keeping the corrected round conservative. The two-step
/// division order (first by `fractions_per_row`, then by `2^log_max_height`) is what the common
/// MASM estimator mirrors bit-for-bit: a single combined divisor overflows a `u32` at the deployed
/// shape's larger heights.
pub fn lookup_boundary_correction(
    num_boundary_terms: u32,
    fractions_per_row: u32,
    log_max_height: u32,
) -> u64 {
    if num_boundary_terms == 0 {
        return 0;
    }
    assert!(fractions_per_row > 0, "lookup boundary terms require per-row lookup fractions");
    let height = 1u64
        .checked_shl(log_max_height)
        .expect("maximum trace height must fit in a u64");
    (u64::from(num_boundary_terms) * fixed::LOG2_E)
        .div_ceil(u64::from(fractions_per_row))
        .div_ceil(height)
}

pub fn apply_lookup_correction(report: SecurityReport, correction: u64) -> SecurityReport {
    let terms = (*report.terms()).map(|term| {
        if term.label == LOOKUP_LABEL {
            SecurityTerm::new(term.label, term.bits.saturating_sub(correction))
        } else {
            term
        }
    });
    SecurityReport::new(terms)
}

impl ProofSecurityParameters {
    /// Computes the conjectured security report for the verified proof.
    ///
    /// The same estimator handles MVM and PVM proofs because the parameters include the protocol,
    /// instance, and AIR shapes. Callers must use parameters returned by the verifier that
    /// authenticated the proof rather than values assembled independently.
    pub fn conjectured_security_report(&self) -> SecurityReport {
        let mut air = self.air_shape;
        if self.blinded {
            // S = R + gamma * d introduces one further degree-one batching challenge.
            air.num_deep_terms = air.num_deep_terms.map(|n| n + 1);
        }
        let report = security_report_with_slack(
            &self.protocol_params,
            &self.instance_shape,
            &air,
            self.hash_fn,
            self.fri_degree_slack,
        );
        let correction = lookup_boundary_correction(
            self.num_lookup_boundary_terms,
            self.air_shape.lookup.map_or(0, |lookup| lookup.fractions_per_row),
            self.instance_shape.log_max_height,
        );
        apply_lookup_correction(report, correction)
    }

    /// Returns the conjectured security level for the verified proof.
    pub fn conjectured_security_level(&self) -> u32 {
        self.conjectured_security_report().security_level()
    }

    /// Computes proven round-by-round security bounds in both decoding regimes.
    /// Returns `None` for blinded proofs or nonzero FRI degree slack.
    ///
    /// Plonky3 selects the list-decoding proximity parameter from the complete bound, including
    /// DEEP column batching, and the report keeps both regimes with their binding terms. Like the
    /// conjectured estimate, it assumes parameters returned by successful verification and keeps
    /// the hash and Fiat-Shamir assumptions.
    ///
    /// The Eidos sampling support is rounded down to 125 bits, which also covers rejecting
    /// base-field OOD points. Lookup challenges follow the main-trace commitment, so each
    /// list-decoding candidate is composed with the lookup term charged its own list size.
    pub fn proven_security_report(&self) -> Option<ProvenSecurityReport> {
        if self.blinded || self.fri_degree_slack != 0 {
            return None;
        }
        use p3_security::{
            proximity::{list_size_ldr_m, list_size_udr},
            stark::proven_security_report,
        };

        let ProvenInputs { fri, air, shape, grinding, lookup_bits } = self.proven_inputs();
        let lookup = |list_size: f64| {
            // `from_prob(L)` carries `-log2(L)` bits, so this subtracts the list-size loss.
            let bits = lookup_bits + ErrorBits::from_prob(list_size).bits();
            [p3_security::SecurityTerm::new(
                LOOKUP_LABEL,
                ErrorBits::from_log2(bits.max(0.0)),
            )]
        };

        let unique = FriCandidate { fri, ldr: None };
        let udr =
            proven_security_report(&unique, &air, &shape, &lookup(list_size_udr()), &grinding).udr;
        let ldr = p3_security::fri::ldr_candidates(&fri, &air, &shape)
            .into_iter()
            .filter_map(|candidate| {
                let list_size = list_size_ldr_m(fri.log_blowup, candidate.0);
                let ldt = FriCandidate { fri, ldr: Some(candidate) };
                proven_security_report(&ldt, &air, &shape, &lookup(list_size), &grinding).ldr
            })
            .max_by(|a, b| a.security_bits().total_cmp(&b.security_bits()));
        Some(ProvenSecurityReport { udr, ldr })
    }

    /// Returns the stronger proven security bound, in whole bits rounded down.
    pub fn proven_security_level(&self) -> Option<u32> {
        self.proven_security_report().map(|report| report.security_bits() as u32)
    }

    /// Plonky3 inputs shared by both proven regimes.
    fn proven_inputs(&self) -> ProvenInputs {
        let params = &self.protocol_params;
        let log_height = self.instance_shape.log_max_height as usize;
        let log_blowup = params.log_blowup as usize;
        let log_arity = params.log_folding_arity as usize;
        let num_rounds =
            log_height.saturating_sub(self.log_final_degree as usize).div_ceil(log_arity);
        let fri = FriRegime {
            log_blowup,
            num_queries: params.num_queries as usize,
            // Lifted FRI rounds up the number of fixed-arity folds. Use the actual final LDE
            // size so Plonky3's floor division counts that last fold, including partial rounds.
            log_final_poly_len: (log_height + log_blowup).saturating_sub(num_rounds * log_arity),
            max_log_arity: if num_rounds == 0 { 0 } else { log_arity },
            commit_pow_bits: params.folding_pow_bits as usize,
            query_pow_bits: params.query_pow_bits as usize,
        };
        let sampling_bits = match self.hash_fn {
            HashFunction::Eidos => fixed::to_bits(EIDOS_CHALLENGE_SAMPLE_BITS) - 1,
            _ => fixed::to_bits(self.instance_shape.field_bits),
        };
        let shape = p3_security::InstanceShape {
            log_trace_length: log_height,
            modulus_bits: sampling_bits as usize,
            collision_resistance: self.instance_shape.collision_resistance as usize,
            // The stored count includes both column- and opening-point-batching slots. It
            // conservatively bounds the sum of the two independent challenges' curve degrees.
            num_batched_functions: self.air_shape.num_deep_terms.unwrap_or(1) as usize,
        };
        let air = StarkAirParams {
            num_constraints: self.air_shape.num_composed_constraints as usize,
            max_constraint_degree: self.air_shape.max_constraint_degree as usize,
            num_quotient_chunks: self.air_shape.num_quotient_chunks as usize,
            max_combo: self.air_shape.max_combo.max(self.num_ood_points) as usize,
        };
        // This lookup term is a Schwartz-Zippel bound and does not use the proximity conjecture.
        let lookup = self
            .conjectured_security_report()
            .terms()
            .iter()
            .find(|term| term.label == LOOKUP_LABEL)
            .copied()
            .expect("the round budget includes the lookup term");
        let grinding = GrindingSites {
            out_of_domain: params.ood_pow_bits as usize,
            batch_combination: params.deep_pow_bits as usize,
            ..GrindingSites::NONE
        };
        ProvenInputs {
            fri,
            air,
            shape,
            grinding,
            lookup_bits: lookup.bits as f64 / fixed::ONE as f64,
        }
    }
}

/// Plonky3 inputs for [`ProofSecurityParameters::proven_security_report`].
struct ProvenInputs {
    fri: FriRegime,
    air: StarkAirParams,
    shape: p3_security::InstanceShape,
    grinding: GrindingSites,
    /// Lookup round before any list-size loss, in bits.
    lookup_bits: f64,
}

/// FRI restricted to unique decoding or to one list-decoding candidate, so that
/// [`ProofSecurityParameters::proven_security_report`] can charge each candidate's list size.
#[derive(Clone, Copy)]
struct FriCandidate {
    fri: FriRegime,
    ldr: Option<(usize, ErrorBits)>,
}

impl LowDegreeTest for FriCandidate {
    fn log_blowup(&self) -> usize {
        self.fri.log_blowup
    }

    fn proven_error_udr(
        &self,
        air: &StarkAirParams,
        shape: &p3_security::InstanceShape,
    ) -> ErrorBits {
        p3_security::fri::proven_error_udr(&self.fri, air, shape)
    }

    fn best_ldr(
        &self,
        _air: &StarkAirParams,
        _shape: &p3_security::InstanceShape,
    ) -> Option<(usize, ErrorBits)> {
        self.ldr
    }

    fn conjectured_error(&self, shape: &p3_security::InstanceShape) -> ErrorBits {
        p3_security::fri::conjectured_error(&self.fri, shape)
    }
}
