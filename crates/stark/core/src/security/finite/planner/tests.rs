use alloc::{collections::BTreeSet, vec};

use super::*;
use crate::security::tests::parameters;

fn shape(layout: ProofLayout, b: u8, h: u32) -> ProofSecurityParameters {
    let mut proof = parameters();
    proof.instance_shape.log_max_height = h;
    let (pcs, grinding) =
        StarkParameters::new(b, 80, GrindingSchedule::NONE).unwrap().resolve(layout);
    proof.protocol_params = protocol_params(&pcs, &grinding);
    proof
}

fn check_plan(
    proof: ProofSecurityParameters,
    plan: GrindingPlan,
    layout: ProofLayout,
    target: u32,
) {
    let (pcs, grinding) = plan.parameters.resolve(layout);
    let mut selected = proof;
    selected.protocol_params = protocol_params(&pcs, &grinding);
    assert!(
        selected.try_finite_security_report(plan.agreement).unwrap().security_level() >= target
    );
    let rounds = (proof.instance_shape.log_max_height - 6) / 2;
    let p = selected.protocol_params;
    let fixed = [
        p.lookup_pow_bits,
        p.composition_pow_bits,
        p.ood_pow_bits,
        p.deep_pow_bits,
        p.query_pow_bits,
    ];
    let folds = (0..rounds).map(|i| p.folding_grinding.bits(i as usize).unwrap() as u32);
    let trials: u64 = fixed.into_iter().chain(folds).filter(|&g| g > 0).map(|g| 1u64 << g).sum();
    assert_eq!(plan.expected_trials, trials);
}

// At height 64 there are no folds. For every agreement, the first five scores
// give the required grinding at each challenge when the input schedule is empty.
fn small_domain_schedules(proof: ProofSecurityParameters, target: u32) -> BTreeSet<Vec<u32>> {
    let mut valid = BTreeSet::new();
    for a in 1..=512 {
        let Ok(report) = proof.try_finite_security_report(a) else {
            continue;
        };
        let bits: Vec<_> = report
            .terms()
            .iter()
            .take(5)
            .map(|t| target.saturating_sub((t.bits >> 16) as u32))
            .collect();
        if bits.iter().all(|&g| g <= 31) {
            valid.insert(bits);
        }
    }
    valid
}

#[test]
fn matches_every_agreement_on_a_small_domain() {
    for layout in [ProofLayout::Ordinary, ProofLayout::Blinded] {
        let p = shape(layout, 3, 6);
        let target = 112u32;
        let valid = small_domain_schedules(p, target);
        let minima: BTreeSet<_> = valid
            .iter()
            .filter(|a| {
                !valid.iter().any(|b| b != *a && b.iter().zip(a.iter()).all(|(x, y)| x <= y))
            })
            .cloned()
            .collect();
        assert!(minima.len() > 1);
        let plans = GrindingPlans::new(p, target, 80..=80, Encoding::Uniform).unwrap();
        let mut selected = BTreeSet::new();
        for plan in plans.iter() {
            check_plan(p, plan, layout, target);
            let (_, g) = plan.parameters.resolve(layout);
            let schedule = vec![
                g.auxiliary() as u32,
                g.composition() as u32,
                g.ood() as u32,
                g.pcs().deep() as u32,
                g.pcs().query() as u32,
            ];
            assert!(selected.insert(schedule));
        }
        assert_eq!(selected, minima);
    }
}

#[test]
fn schedules_preserve_layout_and_charge_active_folds() {
    for layout in [ProofLayout::Ordinary, ProofLayout::Blinded] {
        for b in 3..=6 {
            let proof = shape(layout, b, 20);
            for encoding in [Encoding::Uniform, Encoding::PerRound] {
                let plans = GrindingPlans::new(proof, 100, 56..=56, encoding).unwrap();
                let mut count = 0;
                for plan in plans.iter() {
                    let (pcs, grinding) = plan.parameters.resolve(layout);
                    assert_eq!((pcs.log_blowup(), pcs.num_queries()), (b, 56));
                    let slots = grinding.pcs().folding().per_round_bits();
                    assert_eq!(
                        slots.map(<[u8]>::len),
                        (encoding == Encoding::PerRound).then_some(7)
                    );
                    check_plan(proof, plan, layout, 100);
                    count += 1;
                }
                assert!(count > 0);
            }
        }
    }
}

#[test]
fn domain_and_header_limits_precede_the_search() {
    let plans =
        |layout, h, range| GrindingPlans::new(shape(layout, 4, h), 100, range, Encoding::Uniform);
    assert!(plans(ProofLayout::Ordinary, 28, 7..=150).is_ok());
    assert!(plans(ProofLayout::Blinded, 27, 7..=150).is_ok());
    assert!(matches!(
        plans(ProofLayout::Blinded, 28, 7..=150),
        Err(PlanningError::InvalidDescriptor(SecurityEstimateError::InvalidDomain))
    ));
    for queries in [6..=150, 7..=151] {
        assert!(matches!(
            plans(ProofLayout::Ordinary, 20, queries),
            Err(PlanningError::InvalidRange)
        ));
    }
    let unreachable = plans(ProofLayout::Ordinary, 20, 7..=7).unwrap();
    assert!(unreachable.iter().next().is_none());

    let mut proof = shape(ProofLayout::Ordinary, 4, 20);
    proof.instance_shape.collision_resistance = 90;
    let at = |target| GrindingPlans::new(proof, target, 100..=100, Encoding::Uniform).unwrap();
    assert!(at(90).iter().next().is_some());
    assert!(at(91).iter().next().is_none());
}

#[test]
fn the_search_replaces_the_entire_schedule() {
    let plans = |shape| {
        GrindingPlans::new(shape, 100, 49..=50, Encoding::PerRound)
            .unwrap()
            .iter()
            .collect::<Vec<_>>()
    };
    let mut proof = shape(ProofLayout::Blinded, 4, 16);
    let expected = plans(proof);
    let counts: BTreeSet<_> = expected
        .iter()
        .map(|p| p.parameters.resolve(ProofLayout::Blinded).0.num_queries())
        .collect();
    assert_eq!(counts, BTreeSet::from([49, 50]));

    // A schedule from a shorter trace has too few slots for the new height.
    proof.protocol_params.folding_grinding = FoldingGrinding::per_round(&[]).unwrap();
    assert_eq!(plans(proof), expected);
    proof.protocol_params.folding_grinding = FoldingGrinding::uniform(0);
    proof.protocol_params.num_queries = 0;
    assert_eq!(plans(proof), expected);
}

#[test]
fn selection_minimizes_queries_then_expected_trials() {
    let proof = shape(ProofLayout::Ordinary, 3, 6);
    let target = 112;
    let plans = GrindingPlans::new(proof, target, 79..=80, Encoding::PerRound).unwrap();
    let select = |budget| {
        plans.select(budget).map(|plan| {
            let (pcs, _) = plan.parameters.resolve(ProofLayout::Ordinary);
            (pcs.num_queries(), plan.expected_trials)
        })
    };

    // Derive both costs from the public report independently of the planner.
    let [at_79, at_80] = [79, 80].map(|q| {
        let mut p = proof;
        p.protocol_params.num_queries = q;
        small_domain_schedules(p, target)
            .iter()
            .map(|bits| bits.iter().filter(|&&g| g > 0).map(|&g| 1u64 << g).sum::<u64>())
            .min()
            .unwrap()
    });
    assert!(at_79 > at_80);
    assert_eq!(select(u64::MAX), Some((79, at_79)));
    assert_eq!(select(at_79), Some((79, at_79)));
    assert_eq!(select(at_79 - 1), Some((80, at_80)));
    assert_eq!(select(at_80 - 1), None);
}

#[test]
fn zero_budget_allows_a_schedule_without_grinding() {
    let proof = shape(ProofLayout::Ordinary, 4, 16);
    let plan = proof.grinding_plans(1).unwrap().select(0).unwrap();
    let (pcs, _) = plan.parameters.resolve(ProofLayout::Ordinary);
    assert_eq!((pcs.log_blowup(), pcs.num_queries()), (4, 7));
    assert_eq!(plan.expected_trials, 0);
    check_plan(proof, plan, ProofLayout::Ordinary, 1);
}
