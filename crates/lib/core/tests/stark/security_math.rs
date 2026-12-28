//! Native checks for the mathematics used by the common recursive security estimator.

use miden_air::vm::{config, security as metadata};
use miden_air_definitions::shared::geometry::NUM_OOD_POINTS;
use miden_core::program::KernelDescriptor;
use miden_stark::{
    grinding::FoldingGrinding,
    security::{
        EIDOS_CHALLENGE_SAMPLE_BITS, FIXED_POINT_FRACTIONAL_BITS, FIXED_POINT_ONE, LOG2_E,
        SECURITY_CAP, fixed,
    },
};
use miden_vm_stark::security::{
    self, AirShape, ProofSecurityParameters, ProtocolParams, SecurityReport,
};
use p3_security::budget::report::{
    COMPOSITION_LABEL, DEEP_COMPOSITION_LABEL, FOLDING_LABEL, OUT_OF_DOMAIN_LABEL,
};

use crate::support::security::{
    ESTIMATOR_LOG_HEIGHT_MIN, LOG_BLOWUPS, LOG_HEIGHT_MAX, MAX_COMPOSED_CONSTRAINTS,
    MAX_CONSTRAINT_DEGREE, MAX_DEEP_TERMS, POW_BITS_MAX, PVM_LOG_HEIGHT_MIN, log_height_max,
};

// The whole-bit constants of the MASM estimator: the challenge support, the security cap, and the
// OOD round's cap, which its base-field correction lowers by one fixed-point unit.
const SAMPLE_BITS: u64 = EIDOS_CHALLENGE_SAMPLE_BITS >> FIXED_POINT_FRACTIONAL_BITS;
const CAP_BITS: u64 = SECURITY_CAP >> FIXED_POINT_FRACTIONAL_BITS;
const OOD_CAP_BITS: u64 = (SECURITY_CAP - 1) >> FIXED_POINT_FRACTIONAL_BITS;

/// Returns `ceil(log2(n))` for a positive `n` from a leading-zero count, as the MASM estimator
/// computes it.
fn ceil_log2(n: u64) -> u64 {
    u64::from(u64::BITS - (n - 1).leading_zeros())
}

fn security_parameters(
    protocol_params: ProtocolParams,
    log_max_height: u32,
    air_shape: AirShape,
    num_lookup_boundary_terms: u32,
) -> ProofSecurityParameters {
    let mut parameters = security::proof_security_parameters(
        &config::pcs_params(),
        &config::grinding(),
        log_max_height,
        0,
        metadata::COMMITMENT_ALIGNMENT,
        miden_core::proof::HashFunction::Eidos,
    );
    parameters.protocol_params = protocol_params;
    parameters.instance_shape.log_max_height = log_max_height;
    parameters.air_shape = air_shape;
    parameters.num_lookup_boundary_terms = num_lookup_boundary_terms;
    parameters
}

/// Checks the lookup slack bound at every coefficient and every remainder where either the native
/// or bounded fractional-bit decision can change.
#[test]
fn lookup_slack_bound_is_conservative_at_every_transition() {
    use miden_precompiles_stark::setup::security as pvm;

    const COEFFICIENT_MAX: u64 = 65_536;

    let bound = |a: u64| {
        let q = u64::from(64 - (a - 1).leading_zeros());
        let p = 1u64 << q;
        let g = p - a;
        let t1 = LOG2_E * g / p;
        (q, g, t1 + t1 * g / (2 * p))
    };

    for a in 2..=COEFFICIENT_MAX {
        let (q, g, bounded_slack) = bound(a);
        let native_slack = q * FIXED_POINT_ONE - fixed::log_loss(a);

        assert!(
            bounded_slack <= native_slack,
            "slack bound exceeds the native slack at {a}: {bounded_slack} > {native_slack}"
        );
        assert_eq!(
            native_slack == 0,
            g == 0,
            "zero slack must coincide with a power of two at {a}"
        );

        let remainders = [
            0,
            65_535,
            bounded_slack.saturating_sub(2),
            bounded_slack.saturating_sub(1),
            bounded_slack,
            bounded_slack + 1,
            bounded_slack + 2,
            native_slack.saturating_sub(2),
            native_slack.saturating_sub(1),
            native_slack,
            native_slack + 1,
            native_slack + 2,
        ];
        for r_f in remainders.into_iter().filter(|r_f| *r_f <= 65_535) {
            let native_bit = i64::from(native_slack < r_f);
            let bounded_bit = i64::from(bounded_slack < r_f);
            assert!(
                bounded_bit >= native_bit && bounded_bit - native_bit <= 1,
                "fractional-bit decision out of band at A = {a}, remainder {r_f}: bounded \
                 {bounded_bit} vs native {native_bit}"
            );
        }
    }

    let mvm_shape = metadata::LOOKUP_SHAPE;
    let mvm_coefficient =
        (u64::from(mvm_shape.max_message_width) + 2) * u64::from(mvm_shape.fractions_per_row);
    let (_, _, mvm_bound) = bound(mvm_coefficient);
    for log_height in ESTIMATOR_LOG_HEIGHT_MIN..=LOG_HEIGHT_MAX {
        for num_kernel_procedures in 0..=KernelDescriptor::MAX_NUM_PROCEDURES as u64 {
            let boundary_terms =
                u64::from(metadata::FIXED_LOOKUP_ERROR_TERMS) + num_kernel_procedures;
            let correction = (boundary_terms * LOG2_E)
                .div_ceil(u64::from(mvm_shape.fractions_per_row))
                .div_ceil(1 << log_height);
            let remainder = correction % FIXED_POINT_ONE;
            assert!(
                mvm_bound >= remainder,
                "MVM lookup decision is inconclusive at height {log_height} with \
                 {num_kernel_procedures} kernel procedures"
            );
        }
    }

    let pvm_shape = pvm::testing::LOOKUP_SHAPE;
    let pvm_coefficient =
        (u64::from(pvm_shape.max_message_width) + 2) * u64::from(pvm_shape.fractions_per_row);
    let (_, _, pvm_bound) = bound(pvm_coefficient);
    for log_height in PVM_LOG_HEIGHT_MIN..=LOG_HEIGHT_MAX {
        let correction = (u64::from(pvm::FIXED_LOOKUP_ERROR_TERMS) * LOG2_E)
            .div_ceil(u64::from(pvm_shape.fractions_per_row))
            .div_ceil(1 << log_height);
        assert_eq!(correction, 1, "PVM correction moved at height {log_height}");
        assert!(pvm_bound >= correction);
    }

    // The largest lookup coefficient and boundary correction can occur together when the
    // fractions-per-row count is one. Check every accepted height to show that the envelope keeps
    // the estimator's lookup subtraction `x - r_w - borrow` from wrapping.
    let mut minimum_base = u64::MAX;
    for log_height in ESTIMATOR_LOG_HEIGHT_MIN..=LOG_HEIGHT_MAX {
        let correction = (4_096 * LOG2_E).div_ceil(1 << log_height);
        let base = SAMPLE_BITS - 16 - log_height - (correction >> fixed::FRACTIONAL_BITS);
        minimum_base = minimum_base.min(base);
        assert!(base >= 1, "lookup base falls below one at height {log_height}");
    }
    assert_eq!(minimum_base, 12);
}

/// The MASM out-of-domain and composition rounds use closed forms in whole bits:
///
///   ood = min(126 + ood_pow - height - k, 125), k = bitlen(max(d, c) + 1),
///   composition = min(126 + composition_pow - ceil(log2(n)), 126),
///
/// for degree d = max(max_constraint_degree, 1) and c = next_pow2(max(d - 1, 1)) quotient chunks.
/// Both must match the native fixed-point rounds, including the OOD round's base-field correction,
/// at every accepted degree and height, around each power-of-two constraint count, and at both
/// grinding extremes.
#[test]
fn ood_and_composition_whole_bit_formulas_match_native_rounding() {
    let whole_bits = |report: &SecurityReport, label| {
        report.terms().iter().find(|term| term.label == label).unwrap().bits
            >> FIXED_POINT_FRACTIONAL_BITS
    };
    let base = miden_stark::security::protocol_params(&config::pcs_params(), &config::grinding());
    for degree in 0..=MAX_CONSTRAINT_DEGREE {
        let chunks = degree.saturating_sub(1).max(1).next_power_of_two();
        let k = u64::from(32 - (degree.max(1).max(chunks) + 1).leading_zeros());
        // The MASM estimator evaluates k in this closed form.
        assert_eq!(k, 2 + u64::from(degree >= 3) + u64::from(degree >= 6), "degree {degree}");
        for composed in
            (1..=MAX_COMPOSED_CONSTRAINTS).filter(|&n| (n - 1..=n + 1).any(u32::is_power_of_two))
        {
            let air_shape = AirShape {
                num_composed_constraints: composed,
                max_constraint_degree: degree,
                num_quotient_chunks: chunks,
                ..metadata::AIR_SHAPE
            };
            let q = ceil_log2(u64::from(composed));
            for log_max_height in ESTIMATOR_LOG_HEIGHT_MIN as u32..=LOG_HEIGHT_MAX as u32 {
                for pow_bits in [0, POW_BITS_MAX as u32] {
                    let protocol_params = ProtocolParams {
                        ood_pow_bits: pow_bits,
                        composition_pow_bits: pow_bits,
                        ..base
                    };
                    let report = security_parameters(protocol_params, log_max_height, air_shape, 0)
                        .conjectured_security_report();
                    let (height, pow) = (u64::from(log_max_height), u64::from(pow_bits));
                    assert_eq!(
                        whole_bits(&report, OUT_OF_DOMAIN_LABEL),
                        (SAMPLE_BITS + pow - height - k).min(OOD_CAP_BITS),
                        "OOD at degree {degree}, height {log_max_height}, grinding {pow_bits}"
                    );
                    assert_eq!(
                        whole_bits(&report, COMPOSITION_LABEL),
                        (SAMPLE_BITS + pow - q).min(CAP_BITS),
                        "composition at {composed} constraints, grinding {pow_bits}"
                    );
                }
            }
        }
    }
}

/// The MASM DEEP calculation needs only an integer logarithm, at every log blowup.
#[test]
fn deep_whole_bit_formula_matches_native_fixed_point_rounding() {
    let base = miden_stark::security::protocol_params(&config::pcs_params(), &config::grinding());
    for log_blowup in LOG_BLOWUPS {
        for terms in NUM_OOD_POINTS + 1..=MAX_DEEP_TERMS {
            let columns = terms - NUM_OOD_POINTS;
            let degree = (columns - 1) + (NUM_OOD_POINTS - 1);
            let loss = ceil_log2(u64::from(degree));
            let shape = AirShape {
                num_deep_terms: Some(terms),
                ..metadata::AIR_SHAPE
            };
            for height in [ESTIMATOR_LOG_HEIGHT_MIN, log_height_max(log_blowup)] {
                for pow_bits in [0, POW_BITS_MAX] {
                    let params = ProtocolParams {
                        log_blowup: log_blowup as u32,
                        deep_pow_bits: pow_bits as u32,
                        ..base
                    };
                    let report = security_parameters(params, height as u32, shape, 0)
                        .try_conjectured_security_report()
                        .unwrap();
                    let deep =
                        report.terms().iter().find(|t| t.label == DEEP_COMPOSITION_LABEL).unwrap();
                    let native = deep.bits / FIXED_POINT_ONE;
                    let masm = (SAMPLE_BITS - loss - height - log_blowup + pow_bits).min(CAP_BITS);
                    assert_eq!(
                        masm, native,
                        "log_blowup={log_blowup}, terms={terms}, height={height}, pow_bits={pow_bits}"
                    );
                }
            }
        }
    }
}

/// Checks that every supported DEEP and FRI folding grinding value can only raise its native
/// round, up to the common security cap.
#[test]
fn deep_and_fri_grinding_only_raise_their_rounds() {
    let term_bits = |report: &SecurityReport, label| {
        report.terms().iter().find(|term| term.label == label).unwrap().bits
    };
    let base = miden_stark::security::protocol_params(&config::pcs_params(), &config::grinding());
    let zero = security::testing::security_report(
        &ProtocolParams {
            deep_pow_bits: 0,
            folding_grinding: FoldingGrinding::uniform(0),
            ..base
        },
        LOG_HEIGHT_MAX as u32,
        miden_core::proof::HashFunction::Eidos,
        255,
    );
    let zero_deep = term_bits(&zero, DEEP_COMPOSITION_LABEL);
    let zero_folding = term_bits(&zero, FOLDING_LABEL);

    for pow_bits in 0..=POW_BITS_MAX as u32 {
        let deep = security::testing::security_report(
            &ProtocolParams {
                deep_pow_bits: pow_bits,
                folding_grinding: FoldingGrinding::uniform(0),
                ..base
            },
            LOG_HEIGHT_MAX as u32,
            miden_core::proof::HashFunction::Eidos,
            255,
        );
        assert_eq!(
            term_bits(&deep, DEEP_COMPOSITION_LABEL),
            (zero_deep + fixed::from_bits(pow_bits)).min(SECURITY_CAP),
            "DEEP grinding was not credited at {pow_bits} bits"
        );

        let folding = security::testing::security_report(
            &ProtocolParams {
                deep_pow_bits: 0,
                folding_grinding: FoldingGrinding::uniform(pow_bits as u8),
                ..base
            },
            LOG_HEIGHT_MAX as u32,
            miden_core::proof::HashFunction::Eidos,
            255,
        );
        assert_eq!(
            term_bits(&folding, FOLDING_LABEL),
            (zero_folding + fixed::from_bits(pow_bits)).min(SECURITY_CAP),
            "FRI folding grinding was not credited at {pow_bits} bits"
        );
    }
}
