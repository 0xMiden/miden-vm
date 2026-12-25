//! Test-side snapshot of the recursive verifier's accepted security-parameter envelope.
//!
//! Behavioral boundary tests pin these values to the MASM validators. Estimator tests consume the
//! same constants, so changing the verifier envelope requires one explicit review of both sides.

use miden_air::vm::config;
use miden_stark::{
    grinding::{FoldingGrinding, GrindingSchedule},
    pcs::PcsParams,
    recursive::advice::packed_proof_parameters,
    security::ProtocolParams,
};

/// Log blowups accepted by the recursive verifier.
pub(crate) const LOG_BLOWUPS: core::ops::RangeInclusive<u64> = 3..=6;
/// Largest log size of an LDE domain, which caps the trace height at each log blowup.
pub(crate) const LOG_LDE_SIZE_MAX: u64 = 32;

/// Largest log trace height that the recursive verifier accepts at `log_blowup`.
pub(crate) fn log_height_max(log_blowup: u64) -> u64 {
    (LOG_LDE_SIZE_MAX - log_blowup).min(LOG_HEIGHT_MAX)
}

pub(crate) const NUM_QUERIES_MIN: u64 = 7;
pub(crate) const NUM_QUERIES_MAX: u64 = 150;
pub(crate) const POW_BITS_MAX: u64 = 31;

// Lower bound on each of the three MVM AIR log heights supplied through advice.
pub(crate) const MVM_AIR_LOG_HEIGHT_MIN: u64 = 6;
// The maximum in each proof descriptor includes the fixed And8 (MVM) or BytePairLut (PVM) AIR.
pub(crate) const MVM_LOG_HEIGHT_MIN: u64 = 16;
pub(crate) const PVM_LOG_HEIGHT_MIN: u64 = 16;
// The common estimators also accept synthetic descriptors with log heights 6 through 15.
pub(crate) const ESTIMATOR_LOG_HEIGHT_MIN: u64 = 6;
// Common inclusive upper bound for every AIR and for the descriptor's maximum height.
pub(crate) const LOG_HEIGHT_MAX: u64 = 29;

// The estimator's bounds on the AIR shape. The smallest log blowup admits `2^log_blowup` quotient
// chunks and therefore a constraint degree of at most `2^log_blowup + 1`.
pub(crate) const MAX_CONSTRAINT_DEGREE: u32 = (1 << *LOG_BLOWUPS.start()) + 1;
pub(crate) const MAX_COMPOSED_CONSTRAINTS: u32 = 8192;
pub(crate) const MAX_DEEP_TERMS: u32 = 8192;

/// Returns `preset` with `log_blowup` in place of its log blowup.
pub(crate) fn at_log_blowup(preset: PcsParams, log_blowup: u8) -> PcsParams {
    PcsParams::new(
        log_blowup,
        preset.log_folding_arity(),
        preset.log_final_degree(),
        preset.num_queries(),
    )
    .expect("the native PCS accepts a nonzero log blowup")
    .with_mode(preset.mode())
    .expect("the proof mode supports this blowup")
}

/// Encodes the PCS parameters with the VM grinding schedule for `utils::load_proof_parameters`.
pub(crate) fn vm_proof_parameter_advice(params: PcsParams) -> [u64; 2] {
    packed_proof_parameters(&params, &config::grinding())
        .expect("the MVM preset fits the recursive verifier at every accepted log blowup")
        .map(|felt| felt.as_canonical_u64())
}

/// The semantic fields of the recursive verifier's two proof-parameter felts.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProofParameters {
    pub(crate) log_blowup: u32,
    pub(crate) num_queries: u32,
    pub(crate) query_pow_bits: u32,
    pub(crate) deep_pow_bits: u32,
    pub(crate) auxiliary_pow_bits: u32,
    pub(crate) composition_pow_bits: u32,
    pub(crate) ood_pow_bits: u32,
    pub(crate) folds: FoldingGrinding,
}

impl ProofParameters {
    /// Reads these settings from native protocol parameters.
    pub(crate) fn of(protocol: &ProtocolParams) -> Self {
        Self {
            log_blowup: protocol.log_blowup,
            num_queries: protocol.num_queries,
            query_pow_bits: protocol.query_pow_bits,
            deep_pow_bits: protocol.deep_pow_bits,
            auxiliary_pow_bits: protocol.lookup_pow_bits,
            composition_pow_bits: protocol.composition_pow_bits,
            ood_pow_bits: protocol.ood_pow_bits,
            folds: protocol.folding_grinding,
        }
    }

    /// Writes these settings into native protocol parameters.
    pub(crate) fn apply(&self, protocol: &mut ProtocolParams) {
        protocol.log_blowup = self.log_blowup;
        protocol.num_queries = self.num_queries;
        protocol.query_pow_bits = self.query_pow_bits;
        protocol.deep_pow_bits = self.deep_pow_bits;
        protocol.lookup_pow_bits = self.auxiliary_pow_bits;
        protocol.composition_pow_bits = self.composition_pow_bits;
        protocol.ood_pow_bits = self.ood_pow_bits;
        protocol.folding_grinding = self.folds;
    }

    /// Packs the two felts as `miden_stark::recursive::advice::packed_proof_parameters` does,
    /// without validating any field. Tests can therefore also build descriptors outside the
    /// verifier's envelope.
    pub(crate) fn pack(&self) -> [u64; 2] {
        let (tag, slots) = match self.folds.per_round_bits() {
            Some(entries) => (
                entries.len() as u64 + 1,
                entries.iter().rev().fold(0, |acc, &bits| (acc << 5) | u64::from(bits)),
            ),
            None => (0, self.folds.uniform_bits().expect("a uniform schedule") as u64),
        };
        let stark_params = u64::from(self.log_blowup)
            | (u64::from(self.num_queries) << 8)
            | (u64::from(self.auxiliary_pow_bits) << 24)
            | (u64::from(self.composition_pow_bits) << 32)
            | (u64::from(self.ood_pow_bits) << 40)
            | (u64::from(self.deep_pow_bits) << 48)
            | (tag << 56);
        [stark_params, slots | (u64::from(self.query_pow_bits) << 55)]
    }
}

/// With 27 queries, 21 bits of query grinding give the query round 100 whole bits. The MVM and
/// PVM tests vary the LogUp difficulty to see when each proof meets that target.
pub(crate) fn logup_grinding(logup_bits: u8) -> GrindingSchedule {
    GrindingSchedule {
        auxiliary: logup_bits,
        deep: 12,
        folding: FoldingGrinding::uniform(4),
        query: 21,
        ..GrindingSchedule::NONE
    }
}

/// A grinding schedule that neither deployed relation uses: nonzero difficulties before the
/// auxiliary, composition, and OOD challenges, and an explicit fold schedule with a zero entry and
/// later entries below earlier ones. Its eleven entries cover every accepted height. Each nonzero
/// difficulty has at least eight bits, so a changed witness rarely passes its check.
pub(crate) fn nonuniform_grinding() -> GrindingSchedule {
    let folds = FoldingGrinding::per_round(&[10, 0, 9, 8, 10, 8, 9, 10, 8, 9, 0])
        .expect("the schedule has eleven entries");
    GrindingSchedule {
        auxiliary: 9,
        composition: 10,
        ood: 11,
        deep: 12,
        folding: folds,
        query: 17,
    }
}
