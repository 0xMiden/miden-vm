use alloc::{vec, vec::Vec};

use p3_security::budget::{
    self,
    report::{COMPOSITION_LABEL, FOLDING_LABEL, OUT_OF_DOMAIN_LABEL},
};

use super::*;
use crate::{grinding::PcsGrinding, testing::params::blinded_mode};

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

pub(super) fn parameters() -> ProofSecurityParameters {
    ProofSecurityParameters {
        protocol_params: protocol_params(
            &PcsParams::new(3, 2, 7, 150).unwrap(),
            &GrindingSchedule::new(
                31,
                31,
                31,
                PcsGrinding::new(31, FoldingGrinding::uniform(20), 31).unwrap(),
            )
            .unwrap(),
        ),
        instance_shape: InstanceShape {
            log_max_height: 29,
            field_bits: CHALLENGE_FIELD_BITS,
            collision_resistance: COLLISION_RESISTANCE,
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

#[test]
fn protocol_params_preserve_each_grinding_site() {
    let pcs = PcsParams::new(4, 3, 6, 37).unwrap();
    let folds = FoldingGrinding::per_round(&[5, 6, 7]).unwrap();
    let grinding = GrindingSchedule::new(1, 2, 3, PcsGrinding::new(4, folds, 8).unwrap()).unwrap();

    assert_eq!(
        protocol_params(&pcs, &grinding),
        ProtocolParams {
            log_blowup: 4,
            log_folding_arity: 3,
            log_final_degree: 6,
            mode: pcs.mode(),
            num_queries: 37,
            lookup_pow_bits: 1,
            composition_pow_bits: 2,
            ood_pow_bits: 3,
            deep_pow_bits: 4,
            folding_grinding: folds,
            query_pow_bits: 8,
        }
    );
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
        let grinding = GrindingSchedule::from_pcs(PcsGrinding::new(11, folding, 13).unwrap());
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
        let validation = pcs.validate_domain(&domain, &PcsGrinding::NONE);
        parameters.instance_shape.log_max_height = u32::from(log_height);
        let conjectured = parameters.conjectured_security_report().binding_term();
        let (_, proven) = parameters.proven_security_report().binding();
        if let Some(expected) = final_coefficients {
            validation.unwrap();
            assert_eq!(pcs.fri.final_poly_len(&domain), expected);
            assert!(conjectured.bits > 0 && proven.bits > 0);
        } else {
            assert!(matches!(validation, Err(PcsParamsError::FoldingExceedsDegree { .. })));
            assert_eq!(
                parameters.try_conjectured_security_report(),
                Err(SecurityEstimateError::InvalidDomain)
            );
            assert_eq!(conjectured.bits, 0);
            assert_eq!(proven.label, p3_security::report::LDT_LABEL);
            assert_eq!(proven.bits, 0);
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
    parameters.protocol_params.folding_grinding = FoldingGrinding::per_round(&extended).unwrap();
    assert_eq!(parameters.conjectured_security_report(), uniform);
    let explicit = parameters.proven_security_report();
    assert_eq!(explicit.udr.terms(), proven_uniform.udr.terms());
    assert_eq!(explicit.ldr.unwrap().terms(), proven_uniform.ldr.as_ref().unwrap().terms());
    let folding_bits = |report: SecurityReport| {
        report.terms().iter().find(|t| t.label == FOLDING_LABEL).unwrap().bits
    };
    let mut schedule = vec![20; 11];
    schedule[1] = 0;
    parameters.protocol_params.folding_grinding = FoldingGrinding::per_round(&schedule).unwrap();
    let mixed = parameters.proven_security_level();
    parameters.protocol_params.folding_grinding = FoldingGrinding::uniform(0);
    assert!(parameters.proven_security_level() < mixed);
    assert!(f64::from(mixed) < proven_uniform.security_bits());

    parameters.protocol_params.folding_grinding = FoldingGrinding::per_round(&[20; 10]).unwrap();
    assert_eq!(
        parameters.try_conjectured_security_report(),
        Err(SecurityEstimateError::InvalidSchedule)
    );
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

// Build the upstream inputs directly from the descriptor. Plonky3 grades one fold at
// the supplied parent height and uses the same field size for sampling and queries.
fn reference_budget(p: &ProofSecurityParameters, height: u32, fold: u32) -> budget::SecurityReport {
    let protocol = p.protocol_params;
    let air = p.air_shape;
    budget::security_report(
        &budget::ProtocolParams {
            log_blowup: protocol.log_blowup,
            log_folding_arity: protocol.log_folding_arity,
            num_queries: protocol.num_queries,
            query_pow_bits: protocol.query_pow_bits,
            ood_pow_bits: protocol.ood_pow_bits,
            deep_pow_bits: protocol.deep_pow_bits,
            folding_pow_bits: fold,
            lookup_pow_bits: protocol.lookup_pow_bits,
        },
        &budget::InstanceShape {
            log_max_height: height,
            field_bits: match p.hash_fn {
                HashFunction::Eidos => 126 << 16,
                _ => p.instance_shape.field_bits,
            },
            collision_resistance: p.instance_shape.collision_resistance,
        },
        &budget::AirShape {
            num_composed_constraints: air.num_composed_constraints,
            max_constraint_degree: air.max_constraint_degree,
            num_quotient_chunks: air.num_quotient_chunks,
            max_combo: air.max_combo,
            num_deep_terms: air.num_deep_terms,
            lookup: air.lookup.map(|l| budget::LookupShape {
                fractions_per_row: l.fractions_per_row,
                max_message_width: l.max_message_width,
            }),
        },
    )
}

#[test]
fn conjectured_arithmetic_matches_plonky3() {
    use p3_security::fixed as upstream;

    // The first coefficient at which a Q31 mantissa differs from Q32 is 38893.
    for x in (1..=65536).chain([u64::from(u32::MAX) + 2, u64::MAX]) {
        assert_eq!(fixed::log_loss(x), upstream::ceil_log2(x), "coefficient {x}");
    }
    for b in 1..32 {
        assert_eq!(fixed::bits_per_query(b), upstream::bits_per_query(b, CHALLENGE_FIELD_BITS));
    }
    assert_eq!(fixed::log_loss(14917), 908635);
    assert_eq!(fixed::bits_per_query(3), 193381);
}

#[test]
fn conjectured_terms_match_the_plonky3_budget_with_miden_sampling_and_grinding() {
    for hash in [HashFunction::Eidos, HashFunction::Blake3_256, HashFunction::Keccak] {
        // At height 64 the uncapped OOD score distinguishes the two points required by
        // the AIR from the three opened by the protocol. Grinding to the cap hides this.
        for (height, blowup, credit, queries) in
            [(6, 1, 0, 7), (6, 1, 31, 7), (16, 4, 0, 27), (29, 3, 3, 150)]
        {
            let mut p = parameters();
            p.hash_fn = hash;
            p.instance_shape.log_max_height = height;
            p.instance_shape.collision_resistance = hash.collision_resistance();
            p.num_lookup_boundary_terms = 81;
            p.num_ood_points = 3;
            p.air_shape.num_composed_constraints = 195;
            p.air_shape.num_quotient_chunks = 16;
            p.protocol_params = ProtocolParams {
                log_blowup: blowup,
                num_queries: queries,
                query_pow_bits: credit,
                lookup_pow_bits: credit,
                composition_pow_bits: credit,
                deep_pow_bits: credit,
                ood_pow_bits: credit,
                folding_grinding: FoldingGrinding::uniform(credit as u8),
                ..p.protocol_params
            };
            check_conjectured_budget(&p);
            p.air_shape.lookup = None;
            p.air_shape.num_deep_terms = None;
            p.instance_shape.collision_resistance = 20;
            check_conjectured_budget(&p);
            p.air_shape.num_deep_terms = Some(1);
            p.instance_shape.collision_resistance = hash.collision_resistance();
            check_conjectured_budget(&p);
        }
    }
}

fn check_conjectured_budget(p: &ProofSecurityParameters) {
    use p3_security::fixed as upstream;

    let h = p.instance_shape.log_max_height;
    let params = p.protocol_params;
    let fold = params.folding_grinding.uniform_bits().unwrap() as u32;
    let reference = reference_budget(p, h, fold);
    let mut expected = reference.terms().map(|t| SecurityTerm::new(t.label, t.bits));
    let cap =
        upstream::from_bits(p.instance_shape.collision_resistance).min(p.instance_shape.field_bits);
    if let Some(lookup) = p.air_shape.lookup {
        let correction = (u64::from(p.num_lookup_boundary_terms) * upstream::LOG2_E)
            .div_ceil(u64::from(lookup.fractions_per_row) << h);
        expected[0].bits = expected[0].bits.saturating_sub(correction);
    }
    expected[1].bits =
        (expected[1].bits + upstream::from_bits(params.composition_pow_bits)).min(cap);
    expected[2].bits -= u64::from(p.hash_fn == HashFunction::Eidos);
    // Uniform grinding makes the first active fold the weakest.
    if h <= params.log_final_degree {
        expected[4].bits = cap;
    }
    let rate = upstream::bits_per_query(params.log_blowup, p.instance_shape.field_bits);
    expected[5].bits = (rate * u64::from(params.num_queries)
        + upstream::from_bits(params.query_pow_bits))
    .min(cap);
    expected[6].bits = cap;
    let actual = p.try_conjectured_security_report().unwrap();
    assert_eq!(*actual.terms(), expected, "{p:?}");
    let binding = expected.iter().min_by_key(|t| t.bits).unwrap();
    assert_eq!(actual.binding_term(), *binding);
    assert_eq!(actual.security_level(), (binding.bits >> 16) as u32);
}

#[test]
fn weakest_fold_matches_plonky3_at_its_parent_domain() {
    use p3_security::{
        fri::{self, FriRegime},
        report::LDT_LABEL,
    };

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
            let expected = reference_budget(&params, log_height, 0);
            assert_eq!(
                params.conjectured_security_report().terms()[4].bits,
                expected.terms()[4].bits,
            );

            let (fri, air, shape) = reference_inputs(&params);
            let layer = p3_security::InstanceShape {
                log_trace_length: log_height as usize,
                ..shape
            };
            let query_only = FriRegime { max_log_arity: 0, ..fri };
            let proven = params.proven_security_report();
            for regime in [proven.udr, proven.ldr.unwrap()] {
                let (query, commit) = match regime.regime {
                    DecodingRegime::UniqueDecoding => (
                        fri::proven_error_udr(&query_only, &air, &shape),
                        fri::commit_phase_error_udr(&fri, &layer),
                    ),
                    DecodingRegime::ListDecoding { m } => (
                        fri::proven_error_ldr_m(&query_only, &air, &shape, m as usize),
                        fri::commit_phase_error_ldr_m(&fri, &layer, m as usize),
                    ),
                };
                let ldt = regime.terms().iter().find(|t| t.label == LDT_LABEL).unwrap();
                assert_directed(ldt.bits, query.bits().min(commit.unwrap().bits()));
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
            let credit = if before.label == proven_label {
                3 * fixed::ONE
            } else {
                0
            };
            assert_eq!(after.bits, before.bits + credit);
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

// Build the reference directly from the descriptor so errors in candidate construction
// cannot change both sides of the comparison.
fn reference_inputs(
    p: &ProofSecurityParameters,
) -> (
    p3_security::fri::FriRegime,
    p3_security::StarkAirParams,
    p3_security::InstanceShape,
) {
    let params = p.protocol_params;
    let h = p.instance_shape.log_max_height;
    let a = params.log_folding_arity;
    let rounds = h.saturating_sub(params.log_final_degree).div_ceil(a);
    let fri = p3_security::fri::FriRegime {
        log_blowup: params.log_blowup as usize,
        num_queries: params.num_queries as usize,
        log_final_poly_len: (h + params.log_blowup - a * rounds) as usize,
        max_log_arity: if rounds == 0 { 0 } else { a as usize },
        commit_pow_bits: params.folding_grinding.uniform_bits().unwrap_or(0),
        query_pow_bits: params.query_pow_bits as usize,
    };
    let air = p3_security::StarkAirParams {
        num_constraints: p.air_shape.num_composed_constraints as usize,
        max_constraint_degree: p.air_shape.max_constraint_degree as usize,
        num_quotient_chunks: p.air_shape.num_quotient_chunks as usize,
        max_combo: p.air_shape.max_combo.max(p.num_ood_points) as usize,
    };
    let shape = p3_security::InstanceShape {
        log_trace_length: h as usize,
        modulus_bits: if p.hash_fn == HashFunction::Eidos { 125 } else { 127 },
        collision_resistance: p.instance_shape.collision_resistance as usize,
        num_batched_functions: p.air_shape.num_deep_terms.unwrap_or(1) as usize,
    };
    (fri, air, shape)
}

fn assert_directed(actual: u64, expected: f64) {
    let floor = (expected * fixed::ONE as f64) as u64;
    assert!(actual <= floor && floor - actual <= 1, "{actual} vs {floor}");
}

fn compare_terms(actual: &RegimeReport, expected: &p3_security::report::RegimeReport) {
    let regime = match actual.regime {
        DecodingRegime::UniqueDecoding => p3_security::Regime::UniqueDecoding,
        DecodingRegime::ListDecoding { m } => p3_security::Regime::ListDecoding { m: m as usize },
    };
    assert_eq!(regime, expected.regime);
    assert_eq!(actual.terms().len(), expected.terms().len());
    for (actual, expected) in actual.terms().iter().zip(expected.terms()) {
        assert_eq!(actual.label, expected.label);
        assert_directed(actual.bits, expected.bits.bits());
    }
}

/// Compare every term, including those that do not bind, with Plonky3's composite report.
#[test]
fn proven_reports_match_plonky3_with_and_without_opening_batching() {
    use p3_security::{ErrorBits, GrindingSites, stark::proven_security_report};

    let mut params = parameters();
    params.protocol_params.composition_pow_bits = 0;
    params.protocol_params.ood_pow_bits = 3;
    params.protocol_params.deep_pow_bits = 17;
    let grinding = GrindingSites {
        out_of_domain: 3,
        batch_combination: 17,
        ..GrindingSites::NONE
    };
    let (fri, air, mut shape) = reference_inputs(&params);

    // The lookup term follows opening batching. With a singleton list its bound is
    // 126 + 31 - 29 - log2((6 + 2) * 128) = 118 bits.
    let lookup = [p3_security::SecurityTerm::new(LOOKUP_LABEL, ErrorBits::from_log2(118.0))];
    let expected = proven_security_report(&fri, &air, &shape, &lookup, &grinding);
    compare_terms(&params.proven_security_report().udr, &expected.udr);

    // Plonky3 applies the same extra term to every multiplicity. Miden subtracts each
    // candidate's list penalty from lookup, so compare both regimes without lookups.
    params.air_shape.lookup = None;
    for (deep_terms, functions) in [(None, 1), (Some(1), 1), (Some(2), 2), (Some(1024), 1024)] {
        params.air_shape.num_deep_terms = deep_terms;
        shape.num_batched_functions = functions;
        let expected = proven_security_report(&fri, &air, &shape, &[], &grinding);
        let actual = params.proven_security_report();
        compare_terms(&actual.udr, &expected.udr);
        compare_terms(&actual.ldr.unwrap(), &expected.ldr.unwrap());
    }
}

#[test]
fn invalid_descriptors_earn_no_grinding_credit() {
    use SecurityEstimateError::*;

    let check = |p: ProofSecurityParameters, reason| {
        assert_eq!(p.try_conjectured_security_report(), Err(reason));
        assert!(p.conjectured_security_report().terms().iter().all(|term| term.bits == 0));
        assert_eq!(p.try_proven_security_report(), Err(reason));
        assert_eq!(p.proven_security_level(), 0);
    };
    // All outer challenges in this fixture have 31 bits of grinding.
    let mut p = parameters();
    p.instance_shape.log_max_height = 0;
    check(p, InvalidDomain);
    let mut p = parameters();
    p.air_shape.max_combo = 0;
    check(p, InvalidShape);
    let mut p = parameters();
    p.air_shape.num_quotient_chunks = 3;
    check(p, InvalidShape);
    let mut p = parameters();
    p.air_shape.num_deep_terms = Some(0);
    check(p, InvalidShape);
    let mut p = parameters();
    p.air_shape.lookup.as_mut().unwrap().fractions_per_row = 0;
    check(p, InvalidShape);
    let mut p = parameters();
    p.num_ood_points = 0;
    check(p, InvalidShape);
    let mut p = parameters();
    p.instance_shape.collision_resistance += 1;
    check(p, InvalidSampler);
    let mut p = parameters();
    p.instance_shape.field_bits -= 1;
    check(p, InvalidSampler);
    let mut p = parameters();
    p.protocol_params.num_queries = 0;
    check(p, InvalidSchedule);
    let mut p = parameters();
    p.protocol_params.ood_pow_bits = 32;
    check(p, InvalidSchedule);
    let mut p = parameters();
    p.protocol_params.folding_grinding = FoldingGrinding::uniform(32);
    check(p, InvalidSchedule);

    // An empty analytic decoding interval is specific to the proven estimator.
    let mut p = parameters();
    p.instance_shape.log_max_height = 1;
    p.protocol_params.log_blowup = 1;
    assert_eq!(p.try_proven_security_report(), Err(NoCandidate));
    assert!(p.try_conjectured_security_report().is_ok());
}

#[test]
fn ood_degree_uses_the_opening_count_for_each_model() {
    use SecurityEstimateError::{InvalidShape, NoCandidate};

    let mut p = parameters();
    p.instance_shape.log_max_height = 31;
    p.protocol_params.log_blowup = 1;
    p.air_shape.max_constraint_degree = u32::MAX;
    // The opened points exhaust the proven decoding interval. The conjectured degree
    // still fits in u64 because the AIR requires only two points per column.
    p.num_ood_points = u32::MAX;
    assert_eq!(p.try_proven_security_report(), Err(NoCandidate));
    assert!(p.try_conjectured_security_report().is_ok());

    // Requiring all those points in the AIR overflows the conjectured degree.
    p.air_shape.max_combo = u32::MAX;
    assert_eq!(p.try_conjectured_security_report(), Err(InvalidShape));
    assert_eq!(p.try_proven_security_report(), Err(NoCandidate));
}

#[test]
fn lookup_rounds_the_full_loss_and_preserves_the_conjectured_grade() {
    let mut p = parameters();
    p.instance_shape.log_max_height = 16;
    p.protocol_params.lookup_pow_bits = 0;
    p.air_shape.lookup = Some(LookupShape {
        max_message_width: 14915,
        fractions_per_row: 1,
    });
    p.num_lookup_boundary_terms = 6147;

    // The coefficient is 14917. Its correctly rounded upper log is 908636 in Q16,
    // one unit above the compatibility logarithm. The boundary contributes 8869.
    let proven = p.try_proven_security_report().unwrap();
    assert_eq!(proven.binding().1.label, LOOKUP_LABEL);
    assert_eq!(proven.binding().1.bits, 96 * fixed::ONE - 1);
    assert_eq!(proven.security_level(), 95);
    assert_eq!(p.conjectured_security_report().binding_term().bits, 96 * fixed::ONE);
}

#[test]
fn lookup_charges_boundary_and_list_after_capping() {
    let mut p = parameters();
    p.instance_shape.collision_resistance = 20;
    p.num_lookup_boundary_terms = 1;
    let report = p.try_proven_security_report().unwrap();
    // The boundary costs one Q16 unit. At m=3 the list costs log2(3.5 * sqrt(8)).
    let capped = 20 * fixed::ONE - 1;
    // The Eidos OOD correction also costs one unit. Lookup wins this tie by order.
    let conjectured = p.try_conjectured_security_report().unwrap();
    assert_eq!(conjectured.terms()[2].bits, capped);
    assert_eq!(conjectured.binding_term(), SecurityTerm::new(LOOKUP_LABEL, capped));
    assert_eq!(report.udr.binding().bits, capped);
    let list = report.ldr.unwrap();
    assert_eq!(list.regime, DecodingRegime::ListDecoding { m: 3 });
    assert_eq!(list.binding().label, LOOKUP_LABEL);
    assert_directed(list.binding().bits, capped as f64 / fixed::ONE as f64 - 3.5f64.log2() - 1.5);

    // An excessive boundary charge gives a valid zero-bit estimate in both regimes.
    p.instance_shape.log_max_height = 6;
    p.num_lookup_boundary_terms = u32::MAX;
    assert_eq!(p.try_conjectured_security_report().unwrap().attained(), 0);
    let report = p.try_proven_security_report().unwrap();
    assert_eq!(report.udr.binding().bits, 0);
    assert_eq!(report.ldr.unwrap().binding().bits, 0);
}

#[test]
fn strict_multiplicity_cutoff_uses_the_larger_opening_count() {
    let mut p = parameters();
    p.instance_shape.log_max_height = 6;
    p.instance_shape.collision_resistance = 20;
    p.air_shape.lookup = None;
    // All admissible candidates tie at the collision cap. With H=64 and s=17,
    // m=4 gives equality in (4m+1)H > 4m^2*s and is excluded.
    for (combo, openings, m) in [(17, 2, 3), (2, 17, 3), (2, 16, 4)] {
        p.air_shape.max_combo = combo;
        p.num_ood_points = openings;
        let list = p.try_proven_security_report().unwrap().ldr.unwrap();
        assert_eq!(list.regime, DecodingRegime::ListDecoding { m });
    }
}

#[test]
fn quotient_reconstruction_can_determine_the_ood_loss() {
    let mut p = parameters();
    p.instance_shape.log_max_height = 6;
    p.air_shape.max_constraint_degree = 1;
    p.num_ood_points = 4;
    p.protocol_params.ood_pow_bits = 0;
    // The chunked quotient contributes (8+1)*64+4-1 = 579, the cleared identity only 130.
    let report = p.try_proven_security_report().unwrap();
    let ood = report.udr.terms().iter().find(|t| t.label == "deep-ali").unwrap();
    assert_directed(ood.bits, 125.0 - 579f64.log2());
}

#[test]
fn largest_domain_and_counts_do_not_wrap() {
    let mut p = parameters();
    p.instance_shape.log_max_height = 1;
    p.protocol_params.log_blowup = 31;
    p.protocol_params.num_queries = u32::MAX;
    p.protocol_params.query_pow_bits = 0;
    p.air_shape.max_constraint_degree = u32::MAX;
    p.air_shape.num_quotient_chunks = 1 << 31;
    p.air_shape.lookup = Some(LookupShape {
        max_message_width: u32::MAX,
        fractions_per_row: u32::MAX,
    });
    // The lookup coefficient is u64::MAX and the unique agreement is 1 - 2^-33.
    p.num_ood_points = u32::MAX - 2;
    let report = p.try_proven_security_report().unwrap();
    assert!(report.ldr.is_none());
    assert_eq!(report.binding().1.bits, 47_273);
    let conjectured = p.try_conjectured_security_report().unwrap();
    assert_eq!(conjectured.terms()[5].bits, p.instance_shape.cap());
    assert_eq!(conjectured.terms()[0].bits, (126 - 64 - 1 + 31) * fixed::ONE);
}

#[test]
fn list_decoding_ties_favor_the_largest_multiplicity() {
    use p3_security::proximity::LDR_M_CAP;

    let mut params = parameters();
    // Without lookup, the collision bound limits every admissible multiplicity equally.
    // Plonky3 selects the last candidate in increasing order of multiplicity.
    params.air_shape.lookup = None;
    params.instance_shape.collision_resistance = 20;
    let report = params.try_proven_security_report().unwrap();
    assert_eq!(report.binding().0, DecodingRegime::UniqueDecoding);
    let ldr = report.ldr.unwrap();
    assert_eq!(ldr.binding().label, COLLISION_LABEL);
    assert_eq!(ldr.regime, DecodingRegime::ListDecoding { m: LDR_M_CAP as u32 });
}

#[test]
fn unsupported_domains_report_zero_security() {
    let mut parameters = parameters();
    parameters.instance_shape.log_max_height = 29;
    assert!(parameters.proven_security_level() > 0);
    for log_max_height in [30, 32, 61, u32::MAX] {
        parameters.instance_shape.log_max_height = log_max_height;
        assert_eq!(parameters.proven_security_level(), 0, "log height {log_max_height}");
        assert_eq!(
            parameters.try_conjectured_security_report(),
            Err(SecurityEstimateError::InvalidDomain)
        );
    }
    // Rate one admits a 2^32 trace inside the subgroup, which overflows a 32-bit `usize`.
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
        let pcs = PcsGrinding::new(31, FoldingGrinding::uniform(31), 0).unwrap();
        let mut parameters = parameters();
        parameters.protocol_params = protocol_params(
            &PcsParams::new(3, 2, 7, 60).unwrap(),
            &GrindingSchedule::new(0, composition, 31, pcs).unwrap(),
        );
        parameters.instance_shape.log_max_height = 20;
        parameters.air_shape.num_composed_constraints = u32::MAX;
        parameters.air_shape.num_deep_terms = None;
        parameters.air_shape.lookup = None;
        parameters.proven_security_report().ldr.unwrap()
    };
    let multiplicity = |report: &RegimeReport| match report.regime {
        DecodingRegime::ListDecoding { m } => m,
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
            term.security_bits() + credit
        })
        .fold(f64::INFINITY, f64::min);
    assert!(with.security_bits() > boosted_old + 1.0);
}
