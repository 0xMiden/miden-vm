//! Security contracts shared by the VM and precompile relations.

use alloc::vec::Vec;

use miden_core::{
    Felt,
    field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField64, QuadFelt, TwoAdicField},
    proof::HashFunction,
};
pub use p3_security::budget::{AirShape, InstanceShape, LookupShape, SecurityReport, SecurityTerm};
use p3_security::{
    ErrorBits, GrindingSites, LowDegreeTest, StarkAirParams,
    budget::report::{
        COLLISION_LABEL, COMPOSITION_LABEL, FOLDING_LABEL, LOOKUP_LABEL, OUT_OF_DOMAIN_LABEL,
        QUERY_LABEL,
    },
    fixed,
    fri::FriRegime,
};

use crate::{
    ProofMode,
    grinding::{FoldingGrinding, GrindingSchedule},
    pcs::{
        PcsParams, PcsParamsError,
        fri::{FriParams, fold::FriFold},
    },
};

/// Protocol parameters bound by the transcript and used to grade a verified proof.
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

    fn num_rounds(&self, log_height: u32) -> Option<usize> {
        self.fri_params()?.try_num_rounds(log_height.try_into().ok()?).ok()
    }

    fn coefficient_bound(&self, log_height: u32) -> Option<usize> {
        self.fri_params()?.coefficient_bound(log_height.try_into().ok()?)
    }

    fn budget_params(&self, folding_pow_bits: u32) -> p3_security::budget::ProtocolParams {
        p3_security::budget::ProtocolParams {
            log_blowup: self.log_blowup,
            log_folding_arity: self.log_folding_arity,
            num_queries: self.num_queries,
            query_pow_bits: self.query_pow_bits,
            lookup_pow_bits: self.lookup_pow_bits,
            ood_pow_bits: self.ood_pow_bits,
            deep_pow_bits: self.deep_pow_bits,
            folding_pow_bits,
        }
    }
}

/// Proven soundness terms for one decoding regime.
#[derive(Clone, Debug, serde::Serialize)]
pub struct RegimeReport {
    pub regime: p3_security::Regime,
    terms: Vec<p3_security::SecurityTerm>,
}

impl RegimeReport {
    // Plonky3 exposes read-only regime terms. Grade each candidate before allocating the
    // adjusted term list for the winning report.
    fn graded_terms(
        report: &p3_security::RegimeReport,
        composition_bits: usize,
    ) -> impl Iterator<Item = p3_security::SecurityTerm> + '_ {
        report.terms().iter().copied().map(move |mut term| {
            if term.label == p3_security::report::ALI_LABEL {
                term.bits = p3_security::grinding::boost(term.bits, composition_bits);
            }
            term
        })
    }

    fn with_composition_grinding(report: p3_security::RegimeReport, bits: usize) -> Self {
        Self {
            regime: report.regime,
            terms: Self::graded_terms(&report, bits).collect(),
        }
    }

    /// Soundness terms used to grade this regime.
    pub fn terms(&self) -> &[p3_security::SecurityTerm] {
        &self.terms
    }

    /// The term with the fewest security bits.
    pub fn binding(&self) -> p3_security::SecurityTerm {
        self.terms
            .iter()
            .copied()
            .min_by(|a, b| a.bits.bits().total_cmp(&b.bits.bits()))
            .expect("a regime report contains at least one term")
    }

    /// Security bits of the binding term.
    pub fn security_bits(&self) -> f64 {
        self.binding().bits.bits()
    }
}

/// Proven soundness breakdown in the unique- and list-decoding regimes.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ProvenSecurityReport {
    pub udr: RegimeReport,
    pub ldr: Option<RegimeReport>,
}

impl ProvenSecurityReport {
    /// A report with zero security, for parameters that no verified proof has.
    fn zero() -> Self {
        let term = p3_security::SecurityTerm::new(
            p3_security::report::LDT_LABEL,
            ErrorBits::from_log2(0.0),
        );
        Self {
            udr: RegimeReport {
                regime: p3_security::Regime::UniqueDecoding,
                terms: alloc::vec![term],
            },
            ldr: None,
        }
    }

    /// The stronger of the unique- and list-decoding bounds.
    pub fn security_bits(&self) -> f64 {
        self.udr
            .security_bits()
            .max(self.ldr.as_ref().map_or(0.0, RegimeReport::security_bits))
    }

    /// The stronger regime and its binding term.
    pub fn binding(&self) -> (p3_security::Regime, p3_security::SecurityTerm) {
        let report = match &self.ldr {
            Some(ldr) if ldr.security_bits() > self.udr.security_bits() => ldr,
            _ => &self.udr,
        };
        (report.regime, report.binding())
    }
}

/// Base field elements per challenge-field element.
const EXTENSION_DEGREE: usize = <QuadFelt as BasedVectorSpace<Felt>>::DIMENSION;

pub const COMMITMENT_ALIGNMENT: usize = miden_crypto::hash::eidos::BLOCK_LEN;
pub const COLLISION_RESISTANCE: u32 = HashFunction::Eidos.collision_resistance();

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

/// Fractional bits of the Q16 fixed-point format shared by the native and MASM estimators.
pub const FIXED_POINT_FRACTIONAL_BITS: u32 = fixed::FRACTIONAL_BITS;

/// One in the shared Q16 fixed-point format.
pub const FIXED_POINT_ONE: u64 = fixed::ONE;

/// `log2(e)`, rounded up, in Q16 bits.
pub const LOG2_E: u64 = fixed::LOG2_E;

/// Security cap for Eidos proofs, in Q16 bits. It is the smaller of the challenge-field bit
/// length and the Eidos commitment's collision resistance.
pub const SECURITY_CAP: u64 = InstanceShape {
    log_max_height: 0,
    field_bits: CHALLENGE_FIELD_BITS,
    collision_resistance: COLLISION_RESISTANCE,
}
.cap();

/// Conjectured security contributed by one FRI query at `log_blowup`, in Q16 bits.
///
/// The rate uses the cardinality of the challenge field, in which the polynomials are defined.
pub const fn bits_per_query(log_blowup: u32) -> u64 {
    fixed::bits_per_query(log_blowup, CHALLENGE_FIELD_BITS)
}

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
    Ok(EIDOS_CHALLENGE_SAMPLE_BITS - fixed::ceil_log2(2 * (fold.arity() as u64 - 1)))
}

/// Computes conjectured security bounds for the proof's hash and challenger configuration.
///
/// For blinded proofs this includes the DEEP mask and the extra coefficients admitted by the
/// actual FRI remainder length. Pass the AIR shape before masking. For verified proofs,
/// [`ProofSecurityParameters::conjectured_security_report`] also accounts for lookup boundary
/// terms.
///
/// Eidos root-counting bounds use its 126-bit sampling support. The FRI query rate still uses
/// `instance.field_bits`, and the commitment cap uses `instance.collision_resistance`.
pub fn security_report_with_hash(
    params: &ProtocolParams,
    instance: &InstanceShape,
    air: &AirShape,
    hash_fn: HashFunction,
) -> SecurityReport {
    let sampling_instance = InstanceShape {
        field_bits: if hash_fn == HashFunction::Eidos {
            EIDOS_CHALLENGE_SAMPLE_BITS
        } else {
            instance.field_bits
        },
        ..*instance
    };
    let budget = params.budget_params(params.folding_grinding.bits(0).unwrap_or(0) as u32);
    let mut air = *air;
    if params.mode.is_blinded() {
        // S = R + gamma * d introduces one further degree-one batching challenge.
        air.num_deep_terms = air.num_deep_terms.map(|n| n + 1);
    }
    let report = p3_security::budget::security_report(&budget, &sampling_instance, &air);
    let cap = instance.cap();
    // Folding and DEEP batching charge the physical LDE size, which is unchanged. The
    // Plonky3 OOD bound is max(d(H + combo - 1) + H - 1, (c + 1)H + combo - 1).
    // Enlarging polynomial capacity from H to K increases the first term by at most
    // d(K - H) and the second by K - H (the selector and vanishing degrees still use H).
    // Both therefore grow by at most K/H. Round up the loss in bits.
    let (ood_loss, per_query) = if !params.mode.is_blinded() || cap == 0 {
        (0, fixed::bits_per_query(params.log_blowup, instance.field_bits))
    } else {
        let log_rows = instance.log_max_height;
        // The last fold can undershoot the cap. Charge every coefficient admitted by
        // the resulting wire length, including the effect of rounding at that fold.
        let Some(bound) = params.coefficient_bound(log_rows) else {
            return SecurityReport::new(
                (*report.terms()).map(|term| SecurityTerm::new(term.label, 0)),
            );
        };
        let k = bound as u64;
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
        COMPOSITION_LABEL if air.num_composed_constraints > 0 => SecurityTerm::new(
            COMPOSITION_LABEL,
            term.bits.saturating_add(fixed::from_bits(params.composition_pow_bits)).min(cap),
        ),
        FOLDING_LABEL => SecurityTerm::new(
            FOLDING_LABEL,
            conjectured_folding_bits(params, &sampling_instance, &air, term.bits, cap),
        ),
        // OOD rejection removes only base-field points. At most 2^63 of the 2^126 Eidos candidates
        // are in the base field; one Q16 unit conservatively covers this conditioning.
        OUT_OF_DOMAIN_LABEL => SecurityTerm::new(
            OUT_OF_DOMAIN_LABEL,
            term.bits.saturating_sub(ood_loss + u64::from(hash_fn == HashFunction::Eidos)),
        ),
        _ => term,
    }))
}

/// Returns the security bits (Q16) of the FRI folding term in the conjectured report.
///
/// Each FRI fold samples a folding challenge, and a report term gives the security bits of one
/// such sampling round. The proof is as weak as its weakest fold, so the folding term is the
/// minimum over the active folds.
///
/// `first_fold` is the `FOLDING_LABEL` term of the Plonky3 report, which grades only the first
/// fold, on the full LDE domain and at that fold's difficulty. At equal difficulty, a fold on a
/// smaller domain earns at least as many bits, so for a uniform schedule `first_fold` is already
/// the minimum. An explicit schedule can give a later fold less grinding. Each fold whose
/// difficulty is below that of every earlier fold is therefore graded on its own input domain.
///
/// Returns zero if full folds cannot reach the remainder cap at this height or the schedule does
/// not cover every fold, and `cap` if the proof has no folds.
fn conjectured_folding_bits(
    params: &ProtocolParams,
    instance: &InstanceShape,
    air: &AirShape,
    first_fold: u64,
    cap: u64,
) -> u64 {
    let Some(rounds) = params.num_rounds(instance.log_max_height) else {
        return 0;
    };
    if rounds == 0 {
        return cap;
    }
    let Some(schedule) = params.folding_grinding.per_round_bits() else {
        return first_fold;
    };
    let Some(active) = schedule.get(..rounds) else {
        return 0;
    };
    let mut bound = first_fold;
    let mut lowest = active[0];
    for (round, &bits) in active.iter().enumerate().skip(1) {
        if bits >= lowest {
            continue;
        }
        lowest = bits;
        let layer = InstanceShape {
            log_max_height: instance.log_max_height - round as u32 * params.log_folding_arity,
            ..*instance
        };
        let budget = params.budget_params(u32::from(bits));
        let report = p3_security::budget::security_report(&budget, &layer, air);
        let fold = report
            .terms()
            .iter()
            .find(|t| t.label == FOLDING_LABEL)
            .expect("the round budget includes the folding term");
        bound = bound.min(fold.bits);
    }
    bound
}

/// Builds security metadata from the PCS geometry and grinding schedule used to verify the proof.
pub fn protocol_params(params: &PcsParams, grinding: &GrindingSchedule) -> ProtocolParams {
    ProtocolParams {
        log_blowup: u32::from(params.log_blowup()),
        log_folding_arity: u32::from(params.log_folding_arity()),
        log_final_degree: u32::from(params.log_final_degree()),
        mode: params.mode(),
        num_queries: params.num_queries,
        query_pow_bits: u32::from(grinding.query),
        lookup_pow_bits: u32::from(grinding.auxiliary),
        composition_pow_bits: u32::from(grinding.composition),
        ood_pow_bits: u32::from(grinding.ood),
        deep_pow_bits: u32::from(grinding.deep),
        folding_grinding: grinding.folding,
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
        let report = security_report_with_hash(
            &self.protocol_params,
            &self.instance_shape,
            &self.air_shape,
            self.hash_fn,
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
    ///
    /// Each list-decoding candidate is graded with the configured grinding at every grinding site
    /// before selecting the strongest complete bound. The report retains both decoding regimes
    /// and their binding terms. It assumes parameters returned by successful verification and
    /// retains the hash and Fiat-Shamir assumptions of the Plonky3 bounds. An unsupported domain
    /// or a schedule that does not cover its folds yields a single zero-bit LDT term.
    ///
    /// The Eidos sampling support is rounded down to 125 bits, which also covers rejecting
    /// base-field OOD points. Lookup challenges follow the main-trace commitment, so each
    /// list-decoding candidate is composed with the lookup term charged its own list size.
    ///
    /// Blinded proofs use the rounded FRI coefficient bound for query agreement and DEEP-ALI
    /// degree, and include the independent mask challenge in the batching degree. The physical
    /// trace and LDE sizes stay fixed.
    pub fn proven_security_report(&self) -> ProvenSecurityReport {
        use p3_security::{
            proximity::{list_size_ldr_m, list_size_udr},
            stark::proven_security_report,
        };

        // A positive log blowup and log LDE size at most 32 imply a log trace height at most 31.
        // This keeps Plonky3's `usize` trace-size shift and `u64` LDE-size shift in range.
        let log_lde_height = u64::from(self.instance_shape.log_max_height)
            + u64::from(self.protocol_params.log_blowup);
        if self.protocol_params.log_blowup == 0 || log_lde_height > Felt::TWO_ADICITY as u64 {
            return ProvenSecurityReport::zero();
        }

        let log_height = self.instance_shape.log_max_height;
        let Some(num_rounds) = self.protocol_params.num_rounds(log_height) else {
            return ProvenSecurityReport::zero();
        };
        let active_folds = match self.protocol_params.folding_grinding.per_round_bits() {
            Some(schedule) if schedule.len() < num_rounds => {
                return ProvenSecurityReport::zero();
            },
            Some(schedule) => Some(&schedule[..num_rounds]),
            None => None,
        };
        let ProvenInputs {
            fri,
            mut air,
            shape,
            grinding,
            lookup_bits,
        } = self.proven_inputs(num_rounds);

        // Let H be the trace height, N the LDE size, K the accepted coefficient count and
        // b the number of OOD openings. Plonky3 expresses the expanded dimension as H + max_combo.
        // Substitute K + b for UDR and DEEP-ALI only. This gives the identity degree bound
        // max(d(K + b - 1) + H - 1, chunks * H + K + b - 1), retaining the original selectors.
        let base_air = air;
        let blinded_rate = if self.protocol_params.mode.is_blinded() {
            let Some(k) = self.protocol_params.coefficient_bound(log_height) else {
                return ProvenSecurityReport::zero();
            };
            let expanded = k as u64 + base_air.max_combo as u64;
            let domain = 1u64 << log_lde_height;
            if expanded >= domain {
                return ProvenSecurityReport::zero();
            }
            air.max_combo = (expanded - (1u64 << log_height)) as usize;
            Some(expanded as f64 / domain as f64)
        } else {
            None
        };
        // Without a lookup round there is no lookup challenge to charge.
        let lookup = |list_size: f64| {
            self.air_shape.lookup.map(|_| {
                // `from_prob(L)` carries `-log2(L)` bits, so this subtracts the list-size loss.
                let bits = lookup_bits + ErrorBits::from_prob(list_size).bits();
                p3_security::SecurityTerm::new(LOOKUP_LABEL, ErrorBits::from_log2(bits.max(0.0)))
            })
        };

        // Plonky3 already grades a uniform schedule at its largest domain. For an explicit
        // schedule, start from its query-only bound and charge the active folds below.
        let baseline = match active_folds {
            None => fri,
            Some(_) => FriRegime { max_log_arity: 0, ..fri },
        };
        let with_folds = |base, m| match active_folds {
            None => base,
            Some(bits) => scheduled_fri_error(base, &fri, &shape, bits, m),
        };
        let udr_error =
            with_folds(p3_security::fri::proven_error_udr(&baseline, &air, &shape), None);
        let unique = FriCandidate { fri, udr_error, ldr: None };
        // Plonky3 reports zero for an invalid composition shape. Grinding only credits a
        // composition challenge for which the underlying bound applies.
        let composition_bits = if air.num_constraints == 0 || shape.modulus_bits == 0 {
            0
        } else {
            self.protocol_params.composition_pow_bits as usize
        };
        let udr = RegimeReport::with_composition_grinding(
            proven_security_report(
                &unique,
                &air,
                &shape,
                lookup(list_size_udr()).as_slice(),
                &grinding,
            )
            .udr,
            composition_bits,
        );
        // Keep the ordinary search range and conservative list and proximity losses. At fixed
        // m, replacing H by K >= H can only decrease both (m + 1/2) / sqrt(H/N) and the
        // exceptional-line count proportional to N²/(H - 1). Full folds preserve K/H.
        let ldr = p3_security::fri::ldr_candidates(&baseline, &base_air, &shape)
            .into_iter()
            .filter_map(|(m, bound)| {
                // Use the expanded agreement threshold from Haböck, ePrint 2022/1216, Thm 8.
                // The ordinary query gives at least as many bits. Taking the minimum with
                // the blinded query keeps any tighter folding bound from Plonky3.
                let bound = if let Some(rate) = blinded_rate {
                    let t = 1.0 + 0.5 / m as f64;
                    let alpha_squared = t * t * rate;
                    if alpha_squared >= 1.0 {
                        return None;
                    }
                    let per_query = 0.5 * ErrorBits::from_prob(alpha_squared).bits();
                    let query = per_query * fri.num_queries as f64 + fri.query_pow_bits as f64;
                    ErrorBits::min(&[bound, ErrorBits::from_log2(query)])
                } else {
                    bound
                };
                let list_size = list_size_ldr_m(fri.log_blowup, m);
                let ldt = FriCandidate {
                    ldr: Some((m, with_folds(bound, Some(m)))),
                    ..unique
                };
                proven_security_report(&ldt, &air, &shape, lookup(list_size).as_slice(), &grinding)
                    .ldr
            })
            .map(|report| {
                let score = RegimeReport::graded_terms(&report, composition_bits)
                    .map(|term| term.bits.bits())
                    .fold(f64::INFINITY, f64::min);
                (score, report)
            })
            .max_by(|(a, _), (b, _)| a.total_cmp(b))
            .map(|(_, report)| RegimeReport::with_composition_grinding(report, composition_bits));
        ProvenSecurityReport { udr, ldr }
    }

    /// Returns the stronger proven security bound, in whole bits rounded down.
    pub fn proven_security_level(&self) -> u32 {
        self.proven_security_report().security_bits() as u32
    }

    /// Plonky3 inputs shared by both proven regimes.
    fn proven_inputs(&self, num_rounds: usize) -> ProvenInputs {
        let params = &self.protocol_params;
        let log_height = self.instance_shape.log_max_height as usize;
        let log_blowup = params.log_blowup as usize;
        let log_arity = params.log_folding_arity as usize;
        let fri = FriRegime {
            log_blowup,
            num_queries: params.num_queries as usize,
            // Plonky3 counts folds from the final LDE size. The last full fold can leave
            // fewer coefficients than the configured remainder cap.
            log_final_poly_len: log_height - num_rounds * log_arity + log_blowup,
            max_log_arity: if num_rounds == 0 { 0 } else { log_arity },
            commit_pow_bits: params.folding_grinding.uniform_bits().unwrap_or(0),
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
            // The independent scale in mask + scale * DEEP adds one more degree.
            num_batched_functions: self.air_shape.num_deep_terms.unwrap_or(1) as usize
                + usize::from(params.mode.is_blinded()),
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
    udr_error: ErrorBits,
    ldr: Option<(usize, ErrorBits)>,
}

impl LowDegreeTest for FriCandidate {
    fn log_blowup(&self) -> usize {
        self.fri.log_blowup
    }

    fn proven_error_udr(
        &self,
        _air: &StarkAirParams,
        _shape: &p3_security::InstanceShape,
    ) -> ErrorBits {
        self.udr_error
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

/// Combines the query bound with the commit bound at the input domain of each active fold.
fn scheduled_fri_error(
    mut result: ErrorBits,
    fri: &FriRegime,
    shape: &p3_security::InstanceShape,
    active_folds: &[u8],
    m: Option<usize>,
) -> ErrorBits {
    for (round, &bits) in active_folds.iter().enumerate() {
        let layer = p3_security::InstanceShape {
            log_trace_length: shape.log_trace_length.saturating_sub(round * fri.max_log_arity),
            ..*shape
        };
        let layer_fri = FriRegime {
            commit_pow_bits: usize::from(bits),
            ..*fri
        };
        let commit = match m {
            Some(m) => p3_security::fri::commit_phase_error_ldr_m(&layer_fri, &layer, m),
            None => p3_security::fri::commit_phase_error_udr(&layer_fri, &layer),
        };
        if let Some(commit) = commit {
            result = ErrorBits::min(&[result, commit]);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::testing::params::blinded_mode;

    fn parameters() -> ProofSecurityParameters {
        ProofSecurityParameters {
            protocol_params: protocol_params(
                &PcsParams::new(3, 2, 7, 150).unwrap(),
                &GrindingSchedule {
                    auxiliary: 31,
                    composition: 31,
                    ood: 31,
                    deep: 31,
                    folding: FoldingGrinding::uniform(20),
                    query: 31,
                },
            ),
            instance_shape: InstanceShape {
                log_max_height: 29,
                field_bits: CHALLENGE_FIELD_BITS,
                collision_resistance: 128,
            },
            hash_fn: HashFunction::Eidos,
            air_shape: AirShape {
                num_composed_constraints: 1024,
                max_constraint_degree: 9,
                num_quotient_chunks: 8,
                max_combo: 2,
                num_deep_terms: Some(1024),
                lookup: Some(LookupShape {
                    max_message_width: 6,
                    fractions_per_row: 128,
                }),
            },
            num_ood_points: 2,
            num_lookup_boundary_terms: 0,
        }
    }

    /// The shared constants, checked against a fixed numeric snapshot so that a change to any of
    /// them is reviewed with the MASM estimator's literals.
    #[test]
    fn shared_security_constants_match_snapshot() {
        assert_eq!(FIXED_POINT_FRACTIONAL_BITS, 16);
        assert_eq!(FIXED_POINT_ONE, 65_536);
        assert_eq!(LOG2_E, 94_549);
        assert_eq!(SECURITY_CAP, 8_257_536);
        assert_eq!([3, 4, 5, 6].map(bits_per_query), [193_381, 258_205, 323_035, 387_871]);
        assert_eq!(
            [1, 2, 3].map(|arity| folding_base(arity).unwrap()),
            [8_192_000, 8_088_127, 8_008_017]
        );
    }

    #[test]
    fn folding_base_rejects_unsupported_arities() {
        for arity in [0, 4, u8::MAX] {
            assert!(
                matches!(folding_base(arity), Err(PcsParamsError::InvalidFoldingArity(n)) if n == arity)
            );
        }
    }

    #[test]
    fn protocol_elements_bind_long_schedules_coefficient_count_and_salt_width() {
        let pcs = PcsParams::new(3, 2, 7, 29).unwrap();
        let first = pcs.with_mode(blinded_mode(15, 4)).unwrap();
        let second = pcs.with_mode(blinded_mode(16, 4)).unwrap();
        // At height 2^16 both remainders have 72 coefficients. The transcript still
        // distinguishes their respective full lengths of 143 and 144.
        assert_eq!(first.coefficient_bound(16), second.coefficient_bound(16));
        assert_ne!(first.coefficient_bound(17), second.coefficient_bound(17));

        // Ten entries leave two slots in the third block. Eleven push the width into the fourth.
        for (entries, padded_len) in [(&[3; 10][..], 24), (&[3; 11][..], 32), (&[7; 63][..], 80)] {
            let folding = FoldingGrinding::per_round(entries).unwrap();
            let grinding = GrindingSchedule {
                deep: 11,
                folding,
                query: 13,
                ..GrindingSchedule::NONE
            };
            let mut expected = [29, 13, 11, 0, 3, 7, 4, 1, 0, 0, 0, entries.len() as u32]
                .map(Felt::from_u32)
                .to_vec();
            expected.extend(entries.iter().copied().map(Felt::from_u8));
            let elements = |params: &PcsParams| {
                protocol_params(params, &grinding).transcript_elements().collect::<Vec<_>>()
            };
            assert_eq!(elements(&pcs), expected);

            let unsalted = pcs.with_mode(blinded_mode(16, 0)).unwrap();
            for (params, extra, width) in [(first, 15, 4), (second, 16, 4), (unsalted, 16, 0)] {
                let mut blinded = expected.clone();
                blinded.extend([Felt::from_u32(extra), Felt::from_u8(width)]);
                blinded.resize(padded_len, Felt::ZERO);
                assert_eq!(elements(&params), blinded);
            }
        }
    }

    #[test]
    fn invalid_remainder_extension_earns_zero_bits() {
        let mut parameters = parameters();
        parameters.protocol_params.mode = blinded_mode(128, 4);
        assert_eq!(parameters.conjectured_security_level(), 0);
        assert_eq!(parameters.proven_security_level(), 0);
    }

    #[test]
    fn folding_degree_bound_matches_the_pcs() {
        use crate::{domain::LiftedDomain, pcs::PcsParamsError};

        let pcs = PcsParams::new(3, 3, 1, 20).unwrap();
        let mut parameters = parameters();
        parameters.protocol_params = protocol_params(&pcs, &GrindingSchedule::NONE);

        // At height 256, full folds reduce the coefficient bound to 32 and then 4.
        // Neither fits the two-coefficient cap, and another arity-eight fold exceeds the bound.
        for (log_height, final_coefficients) in [(7, Some(2)), (8, None), (9, Some(1))] {
            let domain = LiftedDomain::<Felt>::try_canonical(log_height, pcs.log_blowup()).unwrap();
            let validation = pcs.validate_domain(&domain, &GrindingSchedule::NONE);
            parameters.instance_shape.log_max_height = u32::from(log_height);
            let conjectured = parameters.conjectured_security_report().binding_term();
            let (_, proven) = parameters.proven_security_report().binding();
            if let Some(expected) = final_coefficients {
                validation.unwrap();
                assert_eq!(pcs.fri.final_poly_len(&domain), expected);
                assert!(conjectured.bits > 0 && proven.bits.bits() > 0.0);
            } else {
                assert!(matches!(validation, Err(PcsParamsError::FoldingExceedsDegree { .. })));
                assert_eq!(conjectured, SecurityTerm::new(FOLDING_LABEL, 0));
                assert_eq!(proven.label, p3_security::report::LDT_LABEL);
                assert_eq!(proven.bits, ErrorBits::from_log2(0.0));
            }
        }
    }

    #[test]
    fn reports_grade_only_active_folds() {
        let mut parameters = parameters();
        let uniform = parameters.conjectured_security_report();
        let proven_uniform = parameters.proven_security_report();
        let mut extended = vec![20; 11];
        extended.extend([0, 31]);
        parameters.protocol_params.folding_grinding =
            FoldingGrinding::per_round(&extended).unwrap();
        assert_eq!(parameters.conjectured_security_report(), uniform);
        let explicit = parameters.proven_security_report();
        assert_eq!(explicit.udr.terms(), proven_uniform.udr.terms());
        assert_eq!(explicit.ldr.unwrap().terms(), proven_uniform.ldr.as_ref().unwrap().terms());
        let folding_bits = |report: SecurityReport| {
            report.terms().iter().find(|t| t.label == FOLDING_LABEL).unwrap().bits
        };
        let mut schedule = vec![20; 11];
        schedule[1] = 0;
        parameters.protocol_params.folding_grinding =
            FoldingGrinding::per_round(&schedule).unwrap();
        let mixed = parameters.proven_security_level();
        parameters.protocol_params.folding_grinding = FoldingGrinding::uniform(0);
        assert!(parameters.proven_security_level() < mixed);
        assert!(f64::from(mixed) < proven_uniform.security_bits());

        parameters.protocol_params.folding_grinding =
            FoldingGrinding::per_round(&[20; 10]).unwrap();
        assert_eq!(folding_bits(parameters.conjectured_security_report()), 0);
        assert_eq!(parameters.proven_security_level(), 0);
        parameters.protocol_params.log_final_degree = 29;
        parameters.protocol_params.folding_grinding = FoldingGrinding::per_round(&[]).unwrap();
        assert_eq!(
            folding_bits(parameters.conjectured_security_report()),
            parameters.instance_shape.cap()
        );
        assert!(parameters.proven_security_level() > 0);
    }

    #[test]
    fn weakest_fold_matches_plonky3_at_its_parent_domain() {
        use p3_security::{Regime, fri, report::LDT_LABEL};

        let mut params = parameters();
        params.hash_fn = HashFunction::Blake3_256;
        params.instance_shape.log_max_height = 10;
        params.protocol_params.log_final_degree = 3;
        // Each entry is a parent trace log height before a fold. With arity 4 or 8, the last
        // fold leaves fewer coefficients than the remainder cap. Give one fold zero bits and all
        // others 31.
        for (log_arity, parents) in
            [(1, &[10, 9, 8, 7, 6, 5, 4][..]), (2, &[10, 8, 6, 4]), (3, &[10, 7, 4])]
        {
            params.protocol_params.log_folding_arity = log_arity;
            for (round, &log_height) in parents.iter().enumerate() {
                let mut schedule = vec![31; parents.len()];
                schedule[round] = 0;
                params.protocol_params.folding_grinding =
                    FoldingGrinding::per_round(&schedule).unwrap();
                let layer = InstanceShape {
                    log_max_height: log_height,
                    ..params.instance_shape
                };
                let expected = p3_security::budget::security_report(
                    &params.protocol_params.budget_params(0),
                    &layer,
                    &params.air_shape,
                );
                let fold = |report: &SecurityReport| {
                    report.terms().iter().find(|t| t.label == FOLDING_LABEL).unwrap().bits
                };
                assert_eq!(fold(&params.conjectured_security_report()), fold(&expected));

                let ProvenInputs { fri, air, shape, .. } = params.proven_inputs(parents.len());
                let layer = p3_security::InstanceShape {
                    log_trace_length: log_height as usize,
                    ..shape
                };
                let query_only = FriRegime { max_log_arity: 0, ..fri };
                let proven = params.proven_security_report();
                for regime in [proven.udr, proven.ldr.unwrap()] {
                    let (query, commit) = match regime.regime {
                        Regime::UniqueDecoding => (
                            fri::proven_error_udr(&query_only, &air, &shape),
                            fri::commit_phase_error_udr(&fri, &layer),
                        ),
                        Regime::ListDecoding { m } => (
                            fri::proven_error_ldr_m(&query_only, &air, &shape, m),
                            fri::commit_phase_error_ldr_m(&fri, &layer, m),
                        ),
                        _ => unreachable!(),
                    };
                    let ldt = regime.terms().iter().find(|t| t.label == LDT_LABEL).unwrap();
                    assert_eq!(ldt.bits, ErrorBits::min(&[query, commit.unwrap()]));
                }
            }
        }
    }

    #[test]
    fn outer_grinding_is_credited_to_its_own_term() {
        let mut parameters = parameters();
        parameters.protocol_params.lookup_pow_bits = 0;
        parameters.protocol_params.composition_pow_bits = 0;
        parameters.protocol_params.ood_pow_bits = 0;
        let baseline = parameters.conjectured_security_report();
        let proven = parameters.proven_security_report();
        for (label, proven_label) in [
            (LOOKUP_LABEL, LOOKUP_LABEL),
            (COMPOSITION_LABEL, p3_security::report::ALI_LABEL),
            (OUT_OF_DOMAIN_LABEL, p3_security::report::DEEP_LABEL),
        ] {
            let mut changed = parameters;
            match label {
                LOOKUP_LABEL => changed.protocol_params.lookup_pow_bits = 3,
                COMPOSITION_LABEL => changed.protocol_params.composition_pow_bits = 3,
                OUT_OF_DOMAIN_LABEL => changed.protocol_params.ood_pow_bits = 3,
                _ => unreachable!(),
            }
            let report = changed.conjectured_security_report();
            for (before, after) in baseline.terms().iter().zip(report.terms()) {
                let expected = if before.label == label {
                    before.bits + 3 * fixed::ONE
                } else {
                    before.bits
                };
                assert_eq!(after.bits, expected.min(parameters.instance_shape.cap()));
            }
            let changed = changed.proven_security_report();
            for (before, after) in proven.udr.terms().iter().zip(changed.udr.terms()) {
                let credit = if before.label == proven_label { 3.0 } else { 0.0 };
                assert_eq!(after.bits.bits(), before.bits.bits() + credit);
            }
        }
        parameters.air_shape.num_composed_constraints = 0;
        parameters.protocol_params.composition_pow_bits = 3;
        assert_eq!(parameters.conjectured_security_level(), 0);
        assert_eq!(parameters.proven_security_level(), 0);
    }

    /// A relation without a lookup argument has no lookup challenge, so no regime charges one.
    #[test]
    fn lookup_free_shapes_charge_no_lookup_round() {
        let mut parameters = parameters();
        parameters.air_shape.lookup = None;
        parameters.num_lookup_boundary_terms = 3;
        let conjectured = parameters.conjectured_security_report();
        // Plonky3 reports an absent round at the cap of the 126-bit Eidos sampling support.
        let lookup = conjectured.terms().iter().find(|t| t.label == LOOKUP_LABEL).unwrap();
        assert_eq!(lookup.bits, EIDOS_CHALLENGE_SAMPLE_BITS);
        let proven = parameters.proven_security_report();
        for regime in [Some(&proven.udr), proven.ldr.as_ref()].into_iter().flatten() {
            assert!(regime.terms().iter().all(|t| t.label != LOOKUP_LABEL));
        }
    }

    #[test]
    fn unsupported_domains_report_zero_proven_security() {
        let mut parameters = parameters();
        parameters.instance_shape.log_max_height = 29;
        assert!(parameters.proven_security_level() > 0);
        for log_max_height in [30, 32, 61, u32::MAX] {
            parameters.instance_shape.log_max_height = log_max_height;
            assert_eq!(parameters.proven_security_level(), 0, "log height {log_max_height}");
        }
        // Rate one admits a 2^32 trace inside the subgroup, which overflows a 32-bit `usize`.
        // Plonky3 also scores rate one at zero bits on 64-bit targets, so check that the zero
        // report is returned before Plonky3 is called.
        parameters.protocol_params.log_blowup = 0;
        for log_max_height in [20, 32] {
            parameters.instance_shape.log_max_height = log_max_height;
            let report = parameters.proven_security_report();
            assert!(
                report.ldr.is_none() && report.udr.terms().len() == 1,
                "rate one, log height {log_max_height}: {report:?}"
            );
            assert_eq!(parameters.proven_security_level(), 0);
        }
        assert_eq!(lookup_boundary_correction(0, 73, 6), 0);
        assert_eq!(lookup_boundary_correction(3, 0, 6), 0);
        assert_eq!(lookup_boundary_correction(3, 73, 64), 1);
        assert_eq!(lookup_boundary_correction(u32::MAX, 1, u32::MAX), 1);
        assert_eq!(
            lookup_boundary_correction(3, 73, 6),
            (3 * fixed::LOG2_E).div_ceil(73).div_ceil(64)
        );
    }

    /// Composition grinding raises the ALI term, so the strongest list-decoding multiplicity can
    /// move. Selecting the multiplicity before crediting the grind would keep the old winner.
    #[test]
    fn composition_grinding_can_change_the_winning_multiplicity() {
        let ldr = |composition: u8| {
            let mut parameters = parameters();
            parameters.protocol_params = protocol_params(
                &PcsParams::new(3, 2, 7, 60).unwrap(),
                &GrindingSchedule {
                    composition,
                    ood: 31,
                    deep: 31,
                    folding: FoldingGrinding::uniform(31),
                    ..GrindingSchedule::NONE
                },
            );
            parameters.instance_shape.log_max_height = 20;
            parameters.air_shape.num_composed_constraints = u32::MAX;
            parameters.air_shape.num_deep_terms = None;
            parameters.air_shape.lookup = None;
            parameters.proven_security_report().ldr.unwrap()
        };
        let multiplicity = |report: &RegimeReport| match report.regime {
            p3_security::Regime::ListDecoding { m } => m,
            _ => unreachable!(),
        };
        let without = ldr(0);
        let with = ldr(31);
        assert!(multiplicity(&with) > multiplicity(&without));
        // Crediting the grind at the old winner yields less than the new winner.
        let boosted_old = without
            .terms()
            .iter()
            .map(|term| {
                let credit = if term.label == p3_security::report::ALI_LABEL {
                    31.0
                } else {
                    0.0
                };
                term.bits.bits() + credit
            })
            .fold(f64::INFINITY, f64::min);
        assert!(with.security_bits() > boosted_old + 1.0);
    }
}
