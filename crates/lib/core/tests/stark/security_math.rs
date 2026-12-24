//! Native checks for the mathematics used by the common recursive security estimator.

use miden_air::vm::{config, security as metadata};
use miden_air_definitions::shared::geometry::NUM_OOD_POINTS;
use miden_core::program::KernelDescriptor;
use miden_stark::{grinding::FoldingGrinding, security::fixed};
use miden_vm_stark::security::{
    self, AirShape, LookupShape, ProofSecurityParameters, ProtocolParams, SecurityReport,
};
use p3_security::budget::report::{
    COLLISION_LABEL, COMPOSITION_LABEL, DEEP_COMPOSITION_LABEL, FOLDING_LABEL, LOOKUP_LABEL,
    OUT_OF_DOMAIN_LABEL, QUERY_LABEL,
};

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
        let t1 = metadata::LOG2_E * g / p;
        (q, g, t1 + t1 * g / (2 * p))
    };

    for a in 2..=COEFFICIENT_MAX {
        let (q, g, bounded_slack) = bound(a);
        let native_slack = q * metadata::FIXED_POINT_ONE - fixed::log_loss(a);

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
    for log_height in 6..=29 {
        for num_kernel_procedures in 0..=KernelDescriptor::MAX_NUM_PROCEDURES as u64 {
            let boundary_terms =
                u64::from(metadata::FIXED_LOOKUP_ERROR_TERMS) + num_kernel_procedures;
            let correction = (boundary_terms * metadata::LOG2_E)
                .div_ceil(u64::from(mvm_shape.fractions_per_row))
                .div_ceil(1 << log_height);
            let remainder = correction % metadata::FIXED_POINT_ONE;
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
    for log_height in 16..=29 {
        let correction = (u64::from(pvm::FIXED_LOOKUP_ERROR_TERMS) * metadata::LOG2_E)
            .div_ceil(u64::from(pvm_shape.fractions_per_row))
            .div_ceil(1 << log_height);
        assert_eq!(correction, 1, "PVM correction moved at height {log_height}");
        assert!(pvm_bound >= correction);
    }

    // The largest lookup coefficient and boundary correction can occur together when the
    // fractions-per-row count is one. Check every accepted height to show that the estimator's
    // `base >= 1` assertion follows from the preceding envelope bounds.
    let field_whole_bits =
        miden_stark::security::EIDOS_CHALLENGE_SAMPLE_BITS >> fixed::FRACTIONAL_BITS;
    let mut minimum_base = u64::MAX;
    for log_height in 6..=29 {
        let correction = (4_096 * metadata::LOG2_E).div_ceil(1 << log_height);
        let base = field_whole_bits - 16 - log_height - (correction >> fixed::FRACTIONAL_BITS);
        minimum_base = minimum_base.min(base);
        assert!(base >= 1, "lookup base falls below one at height {log_height}");
    }
    assert_eq!(minimum_base, 12);
}

/// Checks that the four terms omitted by the MASM estimator remain above the lookup term.
///
/// The minimum lookup coefficient and zero boundary correction make the lookup term as large as
/// the accepted bounds permit. The maximum constraint count and degree make the omitted terms as
/// small as the bounds permit. Moving any of these values away from this corner increases the
/// margin. Check every height because the OOD, lookup and folding terms all depend on it.
#[test]
fn omitted_rounds_are_dominated_at_envelope_extremes() {
    let base = miden_stark::security::protocol_params(&config::pcs_params(), &config::grinding());
    let air_shape = AirShape {
        num_composed_constraints: 8192,
        max_constraint_degree: 9,
        num_quotient_chunks: 8,
        max_combo: metadata::AIR_SHAPE.max_combo,
        num_deep_terms: Some(8192),
        lookup: Some(LookupShape {
            fractions_per_row: 1,
            max_message_width: 255,
        }),
    };

    for log_max_height in 6..=29 {
        for (num_queries, query_pow_bits) in [(7, 0), (150, 31)] {
            let protocol_params = ProtocolParams {
                num_queries,
                query_pow_bits,
                deep_pow_bits: 0,
                folding_grinding: FoldingGrinding::uniform(0),
                ..base
            };
            let report = security_parameters(protocol_params, log_max_height, air_shape, 0)
                .conjectured_security_report();
            let lookup = report
                .terms()
                .iter()
                .find(|term| term.label == LOOKUP_LABEL)
                .expect("the lookup round must be present")
                .bits;

            for label in [COMPOSITION_LABEL, OUT_OF_DOMAIN_LABEL, FOLDING_LABEL, COLLISION_LABEL] {
                let term = report
                    .terms()
                    .iter()
                    .find(|term| term.label == label)
                    .expect("every native round must be present");
                assert!(
                    term.bits > lookup,
                    "{label} is not dominated by lookup at height {log_max_height}"
                );
            }

            let computed_minimum = report
                .terms()
                .iter()
                .filter(|term| {
                    term.label == LOOKUP_LABEL
                        || term.label == QUERY_LABEL
                        || term.label == DEEP_COMPOSITION_LABEL
                })
                .map(|term| term.bits)
                .min()
                .expect("all computed rounds must be present")
                >> metadata::FIXED_POINT_FRACTIONAL_BITS;
            assert_eq!(
                u64::from(report.security_level()),
                computed_minimum,
                "a dominated round binds at height {log_max_height}, queries {num_queries}, \
                 query grinding {query_pow_bits}"
            );
        }
    }
}

/// The MASM DEEP calculation needs only an integer logarithm.
#[test]
fn deep_whole_bit_formula_matches_native_fixed_point_rounding() {
    let base = miden_stark::security::protocol_params(&config::pcs_params(), &config::grinding());
    for terms in NUM_OOD_POINTS + 1..=8192 {
        let columns = terms - NUM_OOD_POINTS;
        let degree = (columns - 1) + (NUM_OOD_POINTS - 1);
        let q = u64::from(32 - (degree - 1).leading_zeros());
        let shape = AirShape {
            num_deep_terms: Some(terms),
            ..metadata::AIR_SHAPE
        };
        for height in [6, 29] {
            for pow_bits in [0, 31] {
                let params = ProtocolParams { deep_pow_bits: pow_bits, ..base };
                let report =
                    security_parameters(params, height, shape, 0).conjectured_security_report();
                let deep =
                    report.terms().iter().find(|t| t.label == DEEP_COMPOSITION_LABEL).unwrap();
                let native = deep.bits / metadata::FIXED_POINT_ONE;
                let masm = (123 - q - u64::from(height) + u64::from(pow_bits)).min(126);
                assert_eq!(masm, native, "terms={terms}, height={height}, pow_bits={pow_bits}");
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
        29,
        miden_core::proof::HashFunction::Eidos,
        255,
    );
    let zero_deep = term_bits(&zero, DEEP_COMPOSITION_LABEL);
    let zero_folding = term_bits(&zero, FOLDING_LABEL);

    for pow_bits in 0..=31 {
        let deep = security::testing::security_report(
            &ProtocolParams {
                deep_pow_bits: pow_bits,
                folding_grinding: FoldingGrinding::uniform(0),
                ..base
            },
            29,
            miden_core::proof::HashFunction::Eidos,
            255,
        );
        assert_eq!(
            term_bits(&deep, DEEP_COMPOSITION_LABEL),
            (zero_deep + fixed::from_bits(pow_bits)).min(metadata::SECURITY_CAP),
            "DEEP grinding was not credited at {pow_bits} bits"
        );

        let folding = security::testing::security_report(
            &ProtocolParams {
                deep_pow_bits: 0,
                folding_grinding: FoldingGrinding::uniform(pow_bits as u8),
                ..base
            },
            29,
            miden_core::proof::HashFunction::Eidos,
            255,
        );
        assert_eq!(
            term_bits(&folding, FOLDING_LABEL),
            (zero_folding + fixed::from_bits(pow_bits)).min(metadata::SECURITY_CAP),
            "FRI folding grinding was not credited at {pow_bits} bits"
        );
    }
}
