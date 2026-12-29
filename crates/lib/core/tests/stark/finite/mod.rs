//! Check the authenticated agreement profiles against the native estimator.

use miden_air::profiles::FINITE_PROFILES;
use miden_core::{Felt, crypto::merkle::InnerNodeInfo, program::KernelDescriptor};
use miden_core_lib::{CoreLibrary, handlers::security::OPEN_PROFILE_EVENT_NAME};
use miden_processor::{
    ContextId, ProcessorError, ProcessorState,
    advice::{AdviceError, AdviceMutation},
};
use miden_stark::{
    grinding::FoldingGrinding,
    security::{ProofSecurityParameters, SecurityEstimateError},
};
use miden_utils_testing::{Test, expect_exec_error_matches};

use super::{
    security::{descriptor, run_estimator},
    security_proven::{blinded_parameters, pvm_parameters, vm_parameters},
};

pub(super) fn check_best(stack: &[u64; 12], proof: &ProofSecurityParameters) {
    let level = run_estimator("compute_finite_security_level", stack).unwrap();
    assert_eq!(level, u64::from(proof.finite_security_level()));
}

// Supply a chosen opening to exercise the MASM checks independently of host selection.
fn with_opening(stack: &[u64; 12], rank: u64, nodes: &[InnerNodeInfo]) -> Test {
    let source = "use miden::core::stark::security
        begin exec.security::compute_finite_security_level end";
    let nodes = nodes.to_vec();
    miden_utils_testing::build_test!(source, stack)
        .with_library(CoreLibrary::default().package())
        .with_event_handler(OPEN_PROFILE_EVENT_NAME, move |_: &ProcessorState| {
            Ok(vec![
                AdviceMutation::extend_advice_stack_with([Felt::new_unchecked(rank)]),
                AdviceMutation::ExtendMerkleStore { inner_nodes: nodes.clone() },
            ])
        })
}

#[test]
fn blinded_vm_at_the_hundred_bit_boundary() {
    let mut proof = blinded_parameters(4, 16);
    let p = &mut proof.protocol_params;
    p.num_queries = 42;
    p.lookup_pow_bits = 7;
    p.ood_pow_bits = 0;
    p.composition_pow_bits = 0;
    p.deep_pow_bits = 20;
    p.folding_grinding = FoldingGrinding::uniform(12);
    p.query_pow_bits = 21;
    assert_eq!(proof.finite_security_level(), 100);
    check_best(&descriptor(&proof), &proof);
    proof.protocol_params.deep_pow_bits -= 1;
    assert_eq!(proof.finite_security_level(), 99);
    check_best(&descriptor(&proof), &proof);
}

#[test]
fn openings_are_bound_to_the_verified_shape() {
    let proof = vm_parameters(3, 17);
    let stack = descriptor(&proof);
    // Shape 1 is the ordinary VM at log blowup 3 and log height 17.
    let (rank, path) = FINITE_PROFILES.open(1, [stack[0], stack[1]]).unwrap();
    let rank = u64::from(rank);
    with_opening(&stack, rank, &path).expect_stack(&[u64::from(proof.finite_security_level())]);
    for other in [
        vm_parameters(3, 16),
        vm_parameters(4, 17),
        blinded_parameters(3, 17),
        pvm_parameters(3, 17),
    ] {
        let other_stack = descriptor(&other);
        check_best(&other_stack, &other);
        expect_exec_error_matches!(
            with_opening(&other_stack, rank, &path),
            ProcessorError::Advice(AdviceError::MerkleStoreLookupFailed(_))
        );
    }

    // These fields do not enter the leaf index. Keep the opening valid and vary each field alone.
    let mut wrong_terms = proof;
    wrong_terms.air_shape.num_deep_terms = proof.air_shape.num_deep_terms.map(|n| n + 1);
    let mut oversized = proof;
    oversized.num_lookup_boundary_terms += KernelDescriptor::MAX_NUM_PROCEDURES as u32 + 1;
    for other in [wrong_terms, oversized] {
        expect_assert_error_message!(with_opening(&descriptor(&other), rank, &path));
    }

    // The Merkle store can open the empty right half of this subtree. The
    // estimator must reject its zero leaf even though the path is valid.
    let test = with_opening(&stack, 255, &path);
    expect_assert_error_code_from_msg!(test, "unused security profile");

    let test = with_opening(&stack, 256, &path);
    expect_assert_error_code_from_msg!(test, "profile rank out of range");
}

#[test]
fn profile_requests_are_checked_even_on_a_cache_hit() {
    let [params, folds, ..] = descriptor(&vm_parameters(3, 16));
    let words = [params, folds];
    FINITE_PROFILES.open(0, words).unwrap();
    let [different_blowup, ..] = descriptor(&vm_parameters(4, 16));
    assert_eq!(
        FINITE_PROFILES.open(0, [different_blowup, folds]),
        Err(SecurityEstimateError::InvalidShape)
    );
    assert_eq!(
        FINITE_PROFILES.open(0, [params, folds | (1 << 60)]),
        Err(SecurityEstimateError::InvalidSchedule)
    );
    // Keep the height and blowup unchanged and select the unused fourth relation.
    assert_eq!(FINITE_PROFILES.open(3 << 6, words), Err(SecurityEstimateError::InvalidShape));
}

#[test]
fn valid_suboptimal_advice_lowers_the_level() {
    let mut proof = vm_parameters(3, 17);
    proof.protocol_params.num_queries = 7;
    let [params, folds, ..] = descriptor(&proof);
    let (rank, path) = FINITE_PROFILES.open(1, [params, folds]).unwrap();
    let selected = proof.try_best_finite_security_report().unwrap().agreement;
    proof.protocol_params.num_queries = 150;
    let stack = descriptor(&proof);
    let (out, _) = with_opening(&stack, u64::from(rank), &path).execute_for_output().unwrap();
    let reduced = out.stack[0].as_canonical_u64();
    // With 150 queries an earlier round limits this choice. Its score is the
    // same everywhere in the group represented by the authenticated leaf.
    let expected = proof.try_finite_security_report(selected).unwrap().security_level();
    assert_eq!(reduced, u64::from(expected));
    let best = proof.finite_security_level();
    assert!(reduced < u64::from(best), "{reduced} vs {best}");
    check_best(&stack, &proof);
}

#[test]
fn every_plan_for_a_supported_shape_has_recursive_advice() {
    use miden_core::proof::HashFunction;
    use miden_stark::{
        proof::ProofLayout,
        security::{
            planner::{Encoding, GrindingPlans, PlanningError},
            protocol_params,
        },
    };

    let proof = vm_parameters(6, 26);
    let search = |proof| GrindingPlans::new(proof, 90, 24..=24, Encoding::PerRound).unwrap();
    let plans = search(proof);
    let native: Vec<_> = plans.iter().collect();
    assert!(native.len() > 1);
    let recursive = plans.for_recursion(&FINITE_PROFILES).unwrap();
    assert!(recursive.iter().eq(native.iter().copied()));
    for plan in native {
        let (pcs, grinding) = plan.parameters.resolve(ProofLayout::Ordinary);
        let selected = ProofSecurityParameters {
            protocol_params: protocol_params(&pcs, &grinding),
            ..proof
        };
        assert!(selected.finite_security_level() >= 90);
        check_best(&descriptor(&selected), &selected);
    }

    let mut max_kernel = proof;
    max_kernel.num_lookup_boundary_terms += KernelDescriptor::MAX_NUM_PROCEDURES as u32;
    for supported in [vm_parameters(6, 16), max_kernel] {
        let plans = search(supported).for_recursion(&FINITE_PROFILES).unwrap();
        assert!(plans.select(u64::MAX).is_some());
    }

    let mut oversized = max_kernel;
    oversized.num_lookup_boundary_terms += 1;
    let keccak = ProofSecurityParameters { hash_fn: HashFunction::Keccak, ..proof };
    for unsupported in [keccak, vm_parameters(6, 15), oversized] {
        let plans = search(unsupported);
        assert!(plans.iter().next().is_some());
        assert!(matches!(
            plans.for_recursion(&FINITE_PROFILES),
            Err(PlanningError::InvalidDescriptor(SecurityEstimateError::InvalidShape))
        ));
    }
}

#[test]
fn all_heights_and_blowups() {
    let mut cases = Vec::new();
    for b in 3..=6u64 {
        for h in 16..=32 - b as u32 {
            let mut add = |mut proof: ProofSecurityParameters, extra_terms| {
                cases.push(proof);
                proof.num_lookup_boundary_terms += extra_terms;
                let p = &mut proof.protocol_params;
                p.num_queries = 7;
                p.folding_grinding = FoldingGrinding::uniform(31);
                cases.push(proof);
                let p = &mut proof.protocol_params;
                p.num_queries = 150;
                p.lookup_pow_bits = 31;
                p.composition_pow_bits = 31;
                p.ood_pow_bits = 31;
                p.deep_pow_bits = 31;
                let count = ((proof.instance_shape.log_max_height - 6) / 2) as usize;
                p.folding_grinding =
                    FoldingGrinding::per_round(&[5, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9][..count])
                        .unwrap();
                cases.push(proof);
            };
            let kernel = KernelDescriptor::MAX_NUM_PROCEDURES as u32;
            add(vm_parameters(b, h), kernel);
            add(pvm_parameters(b, h), 0);
            if h + (b as u32) < 32 {
                add(blinded_parameters(b, h), kernel);
            }
        }
    }
    for batch in cases.chunks(128) {
        check_batch(batch);
    }
}

// Each event must leave the next descriptor on the advice stack and preserve the
// caller's operand stack. Sentinels on both stacks check the final iteration.
fn check_batch(cases: &[ProofSecurityParameters]) {
    let source = format!(
        "use miden::core::stark::security
    begin
        push.321.0
        dup push.{end} u32lt
        while.true
            repeat.12 adv_push end
            clk dup.13 mem_store
            exec.security::compute_finite_security_level
            clk dup.2 add.1 mem_store
            dup.1 add.2 mem_store
            add.3
            dup push.{end} u32lt
        end
        drop eq.321 assert
        adv_push eq.4321 assert
    end",
        end = 3 * cases.len()
    );
    let mut tape = Vec::new();
    for proof in cases {
        tape.extend(descriptor(proof).into_iter().rev());
    }
    tape.push(4321);
    let (out, _) = build_test!(source.as_str(), &[], &tape).execute_for_output().unwrap();
    let read = |i| {
        out.memory
            .read_element(ContextId::root(), Felt::new_unchecked(i))
            .unwrap()
            .as_canonical_u64()
    };
    for (i, proof) in cases.iter().enumerate() {
        let offset = 3 * i as u64;
        assert_eq!(
            read(offset + 2),
            u64::from(proof.try_best_finite_security_report().unwrap().security_level()),
            "{proof:?}"
        );
        let cycles = read(offset + 1) - read(offset);
        assert!(cycles < 1000, "finite estimator used {cycles} cycles");
    }
}
