use alloc::{vec, vec::Vec};

use p3_security::budget::report::{
    COMPOSITION_LABEL, DEEP_COMPOSITION_LABEL, FOLDING_LABEL, OUT_OF_DOMAIN_LABEL, QUERY_LABEL,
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
        [8_257_536, 8_153_663, 8_073_553]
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
fn blinded_list_search_skips_agreements_at_or_above_one() {
    let mut p = parameters();
    p.instance_shape.log_max_height = 6;
    p.protocol_params.log_blowup = 1;
    // At H = 64 the remainder admits half the extra coefficients at the cap of 128.
    // With K + 2 = 98 and n = 128, the agreement exceeds one at m = 3 but falls below it at m = 4.
    p.protocol_params.mode = blinded_mode(64, 4);
    let report = p.try_proven_security_report().unwrap();
    assert!(matches!(report.ldr.unwrap().regime, DecodingRegime::ListDecoding { m: 4.. }));

    // With K + 2 = 127, even m = 32 (the largest admissible m) needs more than 128 positions.
    p.protocol_params.mode = blinded_mode(122, 4);
    assert!(p.try_proven_security_report().unwrap().ldr.is_none());
    p.protocol_params.mode = blinded_mode(124, 4);
    assert_eq!(p.try_proven_security_report(), Err(SecurityEstimateError::NoCandidate));
}

#[test]
fn list_and_batching_losses_apply_to_their_own_rounds() {
    use super::{
        arithmetic::{Agreement, ONE},
        rounds::{Accounting, Batch, Decoding, Query, Rounds},
    };

    let mut p = parameters();
    p.instance_shape.log_max_height = 10;
    p.protocol_params.folding_grinding = FoldingGrinding::per_round(&[1, 3]).unwrap();
    let geometry = Geometry::validate_descriptor(&p).unwrap();
    let rounds = Rounds::new(&p, geometry, Accounting::Analytic).unwrap();

    // Two arity-four folds start on domains of 8192 and 2048 points. Give the
    // second fold the larger loss so omitting it changes the weakest fold.
    let scores = |list_loss| {
        rounds
            .candidate(Decoding {
                list_loss,
                batching_loss: |batch| match batch {
                    Batch::Deep {
                        domain: 8192,
                        column_degree: 1021,
                        point_degree: 1,
                        mask_degree: 0,
                    } => 20 * ONE,
                    Batch::Fold { round: 0, parent: 8192, degree: 3 } => 30 * ONE,
                    Batch::Fold { round: 1, parent: 2048, degree: 3 } => 40 * ONE,
                    _ => panic!("unexpected DEEP or FRI batch"),
                },
                query: Query::Agreement(Agreement::Dyadic { numerator: 1, log_denominator: 1 }),
            })
            .evaluate(&p.protocol_params)
    };
    let a = scores(0);
    let b = scores(ONE);
    assert_eq!(b.lookup, Some(a.lookup.unwrap() - fixed::ONE));
    assert_eq!(b.composition, a.composition - fixed::ONE);
    assert_eq!(b.ood, a.ood - fixed::ONE);
    assert_eq!(a.batching, Some(fixed::from_bits(125 - 20 + 31)));
    assert_eq!(a.folding, Some(fixed::from_bits(125 - 40 + 3)));
    assert_eq!(b.batching, a.batching);
    assert_eq!(b.folding, a.folding);
    assert_eq!(b.queries, a.queries);
}

#[test]
fn deep_uses_the_sum_of_the_degree_bounds() {
    let mut p = parameters();
    p.protocol_params.deep_pow_bits = 0;
    p.air_shape.max_combo = 1;
    // With W + P = 6, the degree sum is four for every split. On a domain of
    // size 2^32 the loss is log2(4 * 2^32) = 34 bits.
    p.air_shape.num_deep_terms = Some(6);
    for points in [1, 2, 3, 5] {
        p.num_ood_points = points;
        let c = p.try_conjectured_security_report().unwrap();
        assert_eq!(c.terms()[3].bits, fixed::from_bits(126 - 34));
        let u = p.try_proven_security_report().unwrap().udr;
        let batch = u.terms().iter().find(|t| t.label == "batch-combination").unwrap();
        assert_eq!(batch.bits, fixed::from_bits(125 - 34));
    }

    // A single column and a single point need neither challenge.
    p.num_ood_points = 1;
    p.air_shape.num_deep_terms = Some(2);
    assert_eq!(
        p.try_conjectured_security_report().unwrap().terms()[3].bits,
        p.instance_shape.cap()
    );
    let u = p.try_proven_security_report().unwrap().udr;
    assert!(u.terms().iter().all(|t| t.label != "batch-combination"));

    // With a mask, the independent scale still contributes a degree-one batch.
    p.protocol_params.mode = blinded_mode(16, 4);
    let c = p.try_conjectured_security_report().unwrap();
    assert_eq!(c.terms()[3].bits, fixed::from_bits(126 - 32));
    let u = p.try_proven_security_report().unwrap().udr;
    let batch = u.terms().iter().find(|t| t.label == "batch-combination").unwrap();
    assert_eq!(batch.bits, fixed::from_bits(125 - 32));
}

#[test]
fn folding_degree_bound_matches_the_pcs() {
    use crate::domain::LiftedDomain;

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

#[test]
fn coefficient_losses_round_up_and_query_rates_round_down() {
    for x in (1..=65536).chain([u64::from(u32::MAX) + 2, u64::MAX]) {
        let ceiling = ((x as f64).log2() * fixed::ONE as f64).ceil() as u64;
        assert!(matches!(fixed::log_loss(x).checked_sub(ceiling), Some(0 | 1)), "{x}");
    }
    for b in 1..32 {
        let f = CHALLENGE_FIELD_BITS as f64 / fixed::ONE as f64;
        let loss = ((f + core::f64::consts::LOG2_E + f64::from(b)) / f).log2();
        let floor = ((f64::from(b) - loss) * fixed::ONE as f64) as u64;
        assert!(matches!(floor.checked_sub(bits_per_query(b)), Some(0..=2)), "{b}");
    }
    assert_eq!(fixed::log_loss(14917), 908636);
    assert_eq!(bits_per_query(3), 193381);
}

#[test]
fn conjectured_terms_use_miden_sampling_batching_and_grinding() {
    for hash in [HashFunction::Eidos, HashFunction::Blake3_256, HashFunction::Keccak] {
        // Three openings raise the OOD degree even though the AIR needs only two.
        // At height 64 the difference is visible before grinding reaches the cap.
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
            // DEEP and fold losses reduce the base score, leaving the cap intact.
            p.instance_shape.collision_resistance = 20;
            check_conjectured_budget(&p);
            p.air_shape.lookup = None;
            p.air_shape.num_deep_terms = None;
            check_conjectured_budget(&p);
            p.air_shape.num_deep_terms = Some(4);
            p.instance_shape.collision_resistance = hash.collision_resistance();
            check_conjectured_budget(&p);
        }
    }
}

// Evaluate the round formulas directly for the uniform schedules above.
fn check_conjectured_budget(p: &ProofSecurityParameters) {
    let params = p.protocol_params;
    let air = p.air_shape;
    let h = p.instance_shape.log_max_height;
    let height = 1u64 << h;
    let n = (height << params.log_blowup) as f64;
    let cap = p.instance_shape.cap();
    let support = if p.hash_fn == HashFunction::Eidos {
        126.0
    } else {
        p.instance_shape.field_bits as f64 / fixed::ONE as f64
    };
    let score = |count: f64, grinding: u32| {
        (((support - count.log2() + f64::from(grinding)) * fixed::ONE as f64) as u64).min(cap)
    };
    let lookup = air.lookup.map_or(cap, |l| {
        let rows = height * u64::from(l.fractions_per_row);
        let loss = (u64::from(p.num_lookup_boundary_terms) * LOG2_E).div_ceil(rows);
        score((f64::from(l.max_message_width) + 2.0) * rows as f64, params.lookup_pow_bits) - loss
    });
    let openings = u64::from(air.max_combo.max(p.num_ood_points));
    let cleared = u64::from(air.max_constraint_degree) * (height + openings - 1) + height - 1;
    let quotient = (u64::from(air.num_quotient_chunks) + 1) * height + openings - 1;
    let ood = score(cleared.max(quotient) as f64, params.ood_pow_bits)
        - u64::from(p.hash_fn == HashFunction::Eidos);
    let deep = air.num_deep_terms.map_or(cap, |terms| {
        let columns = terms - p.num_ood_points;
        let degree = (columns - 1) + (p.num_ood_points - 1);
        score(f64::from(degree) * n, params.deep_pow_bits)
    });
    // Uniform grinding makes the first active fold the weakest.
    let fold = if h <= params.log_final_degree {
        cap
    } else {
        let degree = (1u32 << params.log_folding_arity) - 1;
        let grinding = params.folding_grinding.uniform_bits().unwrap();
        score(f64::from(degree) * (n + 1.0), grinding as u32)
    };
    let query = (bits_per_query(params.log_blowup) * u64::from(params.num_queries)
        + fixed::from_bits(params.query_pow_bits))
    .min(cap);
    let expected = [
        (LOOKUP_LABEL, lookup),
        (
            COMPOSITION_LABEL,
            score(f64::from(air.num_composed_constraints), params.composition_pow_bits),
        ),
        (OUT_OF_DOMAIN_LABEL, ood),
        (DEEP_COMPOSITION_LABEL, deep),
        (FOLDING_LABEL, fold),
        (QUERY_LABEL, query),
        (COLLISION_LABEL, cap),
    ];
    let actual = p.try_conjectured_security_report().unwrap();
    for (term, (label, bits)) in actual.terms().iter().zip(expected) {
        assert_eq!(term.label, label);
        // Directed rounding can lower a root-count score by one Q16 unit.
        assert!(matches!(bits.checked_sub(term.bits), Some(0 | 1)), "{label}: {p:?}");
    }
    let (label, bits) = expected.into_iter().min_by_key(|&(_, bits)| bits).unwrap();
    assert_eq!(actual.binding_term().label, label);
    assert_eq!(actual.security_level(), (bits >> 16) as u32);
}

#[test]
fn weakest_fold_uses_its_parent_domain() {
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
            let parent = 1u64 << (log_height + params.protocol_params.log_blowup);
            let degree = (1u64 << log_arity) - 1;
            let field = params.sampling_bits() as f64 / fixed::ONE as f64;
            assert_directed(
                params.conjectured_security_report().terms()[4].bits,
                field - ((parent + 1) as f64 * degree as f64).log2(),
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
    // In the conjectured report an absent round receives the 126-bit Eidos cap.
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
        // Match the Plonky3 degree k - 1 to (W - 1) + (P - 1) = M - 2.
        num_batched_functions: p.air_shape.num_deep_terms.map_or(1, |m| m as usize - 1),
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

    // With a singleton list, the lookup score in bits is
    // 126 + 31 - 29 - log2((6 + 2) * 128) = 118 bits.
    let lookup = [p3_security::SecurityTerm::new(LOOKUP_LABEL, ErrorBits::from_log2(118.0))];
    let expected = proven_security_report(&fri, &air, &shape, &lookup, &grinding);
    compare_terms(&params.proven_security_report().udr, &expected.udr);

    // Plonky3 applies the same extra term to every multiplicity. Miden subtracts each
    // candidate's list penalty from lookup, so compare both regimes without lookups.
    params.air_shape.lookup = None;
    for (deep_terms, functions) in [(None, 1), (Some(3), 2), (Some(1024), 1023)] {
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
    for terms in [0, 1, 2] {
        p.air_shape.num_deep_terms = Some(terms);
        check(p, InvalidShape);
    }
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

    // The proven report requires `coefficients + openings < domain`. Here both sides equal 4.
    let mut p = parameters();
    p.instance_shape.log_max_height = 1;
    p.protocol_params.log_blowup = 1;
    assert_eq!(p.try_proven_security_report(), Err(NoCandidate));
    assert!(p.try_conjectured_security_report().is_ok());
}

#[test]
fn ood_degree_overflow_rejects_either_source_of_opening_points() {
    let mut p = parameters();
    p.instance_shape.log_max_height = 31;
    p.protocol_params.log_blowup = 1;
    p.air_shape.max_constraint_degree = u32::MAX;
    p.air_shape.num_deep_terms = None;
    for (required, opened) in [(2, u32::MAX), (u32::MAX, 2)] {
        p.air_shape.max_combo = required;
        p.num_ood_points = opened;
        assert_eq!(p.try_conjectured_security_report(), Err(SecurityEstimateError::InvalidShape));
        // The proven report rejects `coefficients + openings >= domain` before computing the OOD
        // degree.
        assert_eq!(p.try_proven_security_report(), Err(SecurityEstimateError::NoCandidate));
    }
}

#[test]
fn both_reports_round_the_lookup_loss_up_at_a_whole_bit_boundary() {
    let mut p = parameters();
    p.instance_shape.log_max_height = 16;
    p.protocol_params.lookup_pow_bits = 0;
    p.air_shape.lookup = Some(LookupShape {
        max_message_width: 14915,
        fractions_per_row: 1,
    });
    p.num_lookup_boundary_terms = 6147;

    // The Q16 logarithm of 14917 lies just above 908635. Rounding up and
    // subtracting the 8869-unit boundary loss leaves one unit less than 96 bits.
    let proven = p.try_proven_security_report().unwrap();
    assert_eq!(proven.binding().1.label, LOOKUP_LABEL);
    assert_eq!(proven.binding().1.bits, 96 * fixed::ONE - 1);
    assert_eq!(proven.security_level(), 95);
    let conjectured = p.try_conjectured_security_report().unwrap();
    assert_eq!(conjectured.binding_term(), proven.binding().1);
    assert_eq!(conjectured.security_level(), 95);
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
    p.air_shape.num_deep_terms = Some(u32::MAX);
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
    assert_eq!(lookup_boundary_correction(3, 73, 6), (3 * LOG2_E).div_ceil(73).div_ceil(64));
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
