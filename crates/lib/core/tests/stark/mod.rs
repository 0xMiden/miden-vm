use std::{fmt::Write as _, sync::Arc};

use miden_air::vm::{MIDEN_AIR_COUNT, MidenAir, config};
use miden_assembly::{Assembler, testing::source_file};
use miden_core::{
    Felt, WORD_SIZE, Word,
    program::{ExecutionClaim, KernelDescriptor, NUM_CLAIM_ELEMENTS},
    proof::{ExecutionProof, HashFunction, StarkProof},
};
use miden_mast_package::Package;
use miden_processor::{
    DefaultHost, ExecutionError, Processor, ProcessorError, Program, WitnessOutput,
    operation::OperationError,
};
use miden_stark::{
    grinding::GrindingSchedule,
    pcs::PcsParams,
    proof::StarkParameters,
    recursive::advice::{RECURSIVE_LOG_BLOWUPS, packed_proof_parameters},
};
use miden_utils_testing::{
    Prover, Test,
    recursive_verifier::{VerifierData, direct_verifier_data, generate_advice_inputs},
    stack_inputs_from_ints,
};
use miden_vm_stark::recursive::RecursiveVerifierInputs;
use rstest::rstest;

use crate::support::security::{at_log_blowup, logup_grinding, nonuniform_grinding};

mod ace_circuit;
mod ace_read_check;
mod batch_query_gen;
mod deep_queries;
mod finite;
mod grinding;
mod isolation;
mod proof_order_maps;
mod pvm_aux_trace;
mod pvm_deep_queries;
mod pvm_public_inputs;
mod pvm_scatter_bench;
mod pvm_settlement;
mod pvm_sigma_scatter;
mod pvm_verifier;
mod pvm_wrapper;
mod random_coin;
mod security;
mod security_math;
mod security_proven;
mod verifier_stack;
mod vm_public_inputs;
mod vm_scatter_bench;
mod vm_sigma_scatter;

use verifier_stack::{CALLER_WORD, VERIFIER_RETURN, VerifierStack};

// The VM proof stream starts with two proof-parameter felts, the layout tag, the deferred
// root and the execution-dependent heights. And8Lookup has a fixed setup height.
const PROOF_LAYOUT_OFFSET: usize = 2;
const DEFERRED_ROOT_OFFSET: usize = PROOF_LAYOUT_OFFSET + 1;
const FIRST_LOG_HEIGHT: usize = DEFERRED_ROOT_OFFSET + WORD_SIZE;
const ADVICE_SUPPLIED_HEIGHTS: usize = MIDEN_AIR_COUNT - 1;

/// Advice consumed by the shared parameter loader and the VM layout check.
fn vm_security_header(params: PcsParams, layout: u64) -> Vec<u64> {
    let header =
        packed_proof_parameters(&params, &config::grinding()).expect("valid VM parameters");
    let mut advice = header.map(|felt| felt.as_canonical_u64()).to_vec();
    advice.push(layout);
    advice
}

pub(crate) fn pvm_layout_const(name: &str) -> u32 {
    let source = include_str!("../../asm/sys/pvm/layout.masm");
    let prefix = format!("const {name} = ");
    let region_prefix = format!("### {name}: ");
    let value = source
        .lines()
        .find_map(|line| {
            let line = line.trim();
            let value =
                line.strip_prefix("pub ").unwrap_or(line).strip_prefix(&prefix).or_else(|| {
                    let (_, range) = line.strip_prefix(&region_prefix)?.split_once(" felts at ")?;
                    range.split_once("..").map(|(start, _)| start)
                })?;
            value.parse::<u64>().ok()
        })
        .unwrap_or_else(|| panic!("missing generated PVM layout constant {name}"));
    u32::try_from(value).expect("PVM layout pointer must fit in u32")
}

pub(crate) fn vm_layout_const(name: &str) -> u32 {
    let source = include_str!("../../asm/sys/vm/layout.masm");
    let prefix = format!("const {name} = ");
    let value = source
        .lines()
        .chain(include_str!("../../asm/sys/vm/parameters.masm").lines())
        .find_map(|line| {
            let line = line.trim();
            line.strip_prefix("pub ")
                .unwrap_or(line)
                .strip_prefix(&prefix)?
                .parse::<u64>()
                .ok()
        })
        .unwrap_or_else(|| panic!("missing generated VM layout constant {name}"));
    u32::try_from(value).expect("VM layout pointer must fit in u32")
}

// RECURSIVE VERIFIER TESTS
// ================================================================================================

#[test]
fn stark_verifier_e2f4_small() {
    deep_queries::check_vm_queries(EXAMPLE_FIB_SMALL);
}

#[test]
fn stark_verifier_e2f4_blinded() {
    use miden_crypto::hash::eidos::BLOCK_LEN;
    use rand::{SeedableRng, rngs::StdRng};

    let WitnessOutput { claim, witness, .. } =
        recursive_witness(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);
    let proof = Prover::new().prove_zk(witness, &mut StdRng::seed_from_u64(5)).unwrap();
    let honest = generate_advice_inputs(vm_verify_proof_root(), &proof, &claim).unwrap();
    assert_eq!(honest.proof_stream[PROOF_LAYOUT_OFFSET], 2);

    let native = miden_verifier::Verifier::new().verify(&claim, &proof).unwrap();
    let parameters = native.vm_security_parameters();
    let expected_bits = parameters.conjectured_security_level();
    let proven_bits = parameters.proven_security_level();
    assert_eq!(proven_bits, 58);
    let consumer = format!(
        "
        use miden::core::sys
        use miden::core::sys::vm
        use miden::core::stark::security
        const VERIFIER_RETURN = event(\"{VERIFIER_RETURN}\")

        begin
            exec.vm::verify_proof
            trace.VERIFIER_RETURN
            # Each estimator consumes three descriptor words and leaves D in place.
            dupw.2 dupw.2 dupw.2
            exec.security::compute_finite_security_level
            mem_store.1
            dupw.2 dupw.2 dupw.2
            exec.security::compute_proven_security_level
            mem_store.0
            exec.security::compute_conjectured_security_level
            exec.sys::truncate_stack
        end
        "
    );
    let (test, verifier_stack) = traced_verifier_test(&honest, &consumer);
    let (output, _) = test.execute_for_output().expect("valid blinded proof must verify and grade");
    let mut expected = security::descriptor(parameters).to_vec();
    expected.extend([0; WORD_SIZE]);
    verifier_stack.assert_outputs_and_caller(&expected);
    assert_eq!(crate::helpers::read_memory_felt(&output, 0), Felt::from_u32(proven_bits));
    assert_eq!(
        crate::helpers::read_memory_felt(&output, 1),
        Felt::from_u32(parameters.finite_security_level())
    );
    assert_eq!(output.stack[0], Felt::from_u32(expected_bits));
    assert_eq!(output.stack.get_num_elements(5)[1..], [Felt::ZERO; WORD_SIZE]);
    assert_eq!(output.stack.get_num_elements(9)[5..], CALLER_WORD.map(Felt::new_unchecked));

    // The three salted groups have distinct opening widths. A quotient opening carries
    // one extra block for the padded mask immediately before the four-felt salt.
    for (blocks, mask_len, message) in [
        ("MAIN_ROW_DOUBLE_WORDS", 0, "main query leaf hash mismatch"),
        ("AUX_ROW_DOUBLE_WORDS", 0, "aux query leaf hash mismatch"),
        ("QUOTIENT_ROW_DOUBLE_WORDS", BLOCK_LEN, "quotient query leaf hash mismatch"),
    ] {
        let source_len = vm_layout_const(blocks) as usize * BLOCK_LEN;
        let salt_start = source_len + mask_len;
        let corrupt = |offset: usize| {
            let mut forged = honest.clone();
            let (_, row) = forged
                .advice_map
                .iter_mut()
                .find(|(_, row)| row.len() == salt_start + WORD_SIZE)
                .expect("an authenticated query opening of this width");
            row[offset] += Felt::ONE;
            verifier_test(forged)
        };
        let test = corrupt(salt_start);
        expect_assert_error_code_from_msg!(test, message);
        if mask_len != 0 {
            let test = corrupt(source_len);
            expect_assert_error_code_from_msg!(test, message);
            let test = corrupt(source_len + 2);
            expect_assert_error_code_from_msg!(test, "nonzero DEEP mask padding");
        }
    }
}

#[test]
fn stark_verifier_e2f4_large() {
    deep_queries::check_vm_queries(EXAMPLE_FIB_LARGE);
}

#[rstest]
#[case::even(KERNEL_EVEN_NUM_PROC)]
#[case::odd(KERNEL_ODD_NUM_PROC)]
#[case::single(KERNEL_SINGLE_PROC)]
fn stark_verifier_e2f4_with_kernel(#[case] kernel: &str) {
    check_vm_execution(EXAMPLE_FIB_KERNEL_SMALL, fib_stack_inputs(), Some(kernel));
}

#[test]
fn stark_verifier_e2f4_with_max_kernel() {
    let kernel = max_kernel_source();
    check_vm_execution(EXAMPLE_FIB_KERNEL_SMALL, fib_stack_inputs(), Some(&kernel));
}

#[test]
fn stark_verifier_e2f4_with_deferred_root() {
    check_vm_execution(EXAMPLE_LOG_DEFERRED, log_deferred_stack_inputs(), None);
}

#[test]
fn stark_verifier_e2f4_with_kernel_flipped_order() {
    let order =
        check_vm_execution(EXAMPLE_FIB_KERNEL_LARGE, fib_stack_inputs(), Some(KERNEL_SINGLE_PROC));
    assert_ne!(order, (0..MIDEN_AIR_COUNT).collect::<Vec<_>>());
}

#[test]
fn stark_verifier_e2f4_derives_the_shape_proof_order_for_small_proofs() {
    check_vm_execution(EXAMPLE_EQUAL_HEIGHTS, vec![], None);
    check_vm_execution(EXAMPLE_FIB_LARGE, fib_stack_inputs(), None);
}

#[test]
fn stark_verifier_e2f4_rejects_missing_ace_circuit_stream() {
    let mut data = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);
    let circuit_key = recursive_circuit_key();
    data.advice_map.retain(|(key, _)| *key != circuit_key);

    assert_recursive_verifier_rejects(data, "missing ACE circuit stream should fail");
}

#[test]
fn stark_verifier_e2f4_rejects_corrupted_ace_circuit_stream() {
    let mut data = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);
    let circuit_key = recursive_circuit_key();
    let stream = advice_map_value_mut(&mut data, circuit_key);
    stream[0] += Felt::ONE;

    assert_recursive_verifier_rejects(data, "corrupted ACE circuit stream should fail");
}

/// A forged per-AIR log height must be rejected.
///
/// The transcript-bound per-AIR heights are the verifier's authoritative proof-order input.
/// `stage_proof_order_maps` derives both position maps from them once; scatter staging, boundary
/// placement, and fold-coefficient staging read those maps. No standalone order tag is stored.
/// The heights arrive on the advice stack, so
/// `sys/vm/public_inputs.masm` observes them into the Fiat-Shamir transcript: a forged height
/// diverges the transcript, and the proof cannot survive that divergence.
///
/// The non-vacuity guard at the end is what makes this cover *order* binding rather than height
/// binding alone: at least one forgery must land the verifier on a different proof order, which is
/// exactly the case a verifier that took the heights on trust would scatter wrongly for.
#[test]
fn each_air_log_height_is_transcript_bound() {
    let base = generate_recursive_verifier_data(EXAMPLE_FIB_LARGE, fib_stack_inputs(), None);
    let honest_order = expected_order_from_shape(&base);
    let mut reordering_forgeries = 0usize;

    for air in 0..ADVICE_SUPPLIED_HEIGHTS {
        let mut data = base.clone();
        // Raise the height rather than lower it: `assert_shape_log`'s bounds stay satisfied either
        // way, so rejection cannot be explained by the structural check firing first.
        data.proof_stream[FIRST_LOG_HEIGHT + air] += 1;
        if expected_order_from_shape(&data) != honest_order {
            reordering_forgeries += 1;
        }

        assert_recursive_verifier_rejects(
            data,
            &format!("verifier accepted a forged log height for AIR {air}"),
        );
    }

    assert!(
        reordering_forgeries > 0,
        "no forged height moved the proof order, so this fixture cannot cover order binding"
    );
}

/// The negative direction of order binding cannot be explained by transcript divergence alone:
/// `each_air_log_height_is_transcript_bound` above would pass identically against a verifier
/// whose scatter, sigma placement and fold staging were hard-wired to the identity order, since a
/// forged height already diverges the transcript regardless of routing. This builds a mutant
/// `vm::verify_proof` from a fully staged scatter table, exchanging only the equal-width Core and
/// Chiplets auxiliary destinations. A paired control from the same source template accepts the
/// proof with correct routing; the mutant rejects it with only those destinations exchanged,
/// showing that the routing is load-bearing.
#[test]
fn verifier_rejects_a_non_identity_order_when_scatter_destinations_are_swapped() {
    let data = generate_recursive_verifier_data(EXAMPLE_FIB_LARGE, fib_stack_inputs(), None);
    let proof_order = expected_order_from_shape(&data);
    assert_ne!(
        proof_order,
        (0..MIDEN_AIR_COUNT).collect::<Vec<_>>(),
        "fixture must have a non-identity proof order to exercise scatter routing"
    );

    let proof_position = |target| {
        proof_order
            .iter()
            .position(|&air| air == target)
            .expect("each Miden AIR occurs once in the proof order")
    };
    // Dispatch words begin at table offset 4; lane 2 holds the auxiliary destination.
    // Core and Chiplets both use `pipe_2`, so exchanging only these cells keeps every procedure
    // digest and segment length valid while corrupting the routing permutation.
    let core_aux_destination = 6 + 4 * proof_position(MidenAir::CORE.instance_index());
    let chiplets_aux_destination = 6 + 4 * proof_position(MidenAir::CHIPLETS.instance_index());

    let source = |swap_destinations: bool| {
        let routing_mutation = if swap_destinations {
            format!(
                "push.{scatter_table} add.{core_aux_destination} mem_load\n            \
                 push.{scatter_table} add.{chiplets_aux_destination} mem_load\n            \
                 push.{scatter_table} add.{core_aux_destination} mem_store\n            \
                 push.{scatter_table} add.{chiplets_aux_destination} mem_store",
                scatter_table = crate::helpers::stark_constant("OOD_SCATTER_TABLE_PTR"),
            )
        } else {
            String::new()
        };
        format!(
            "
        use miden::core::mem
        use miden::core::sys
        use miden::core::stark::utils
        use miden::core::stark::verifier

        use miden::core::sys::vm
        use miden::core::sys::vm::claim
        use miden::core::sys::vm::constraints_eval
        use miden::core::sys::vm::deep_queries
        use {{
            CLAIM_COMMITMENT_PTR, CLAIM_PTR, KERNEL_WITNESS_PTR, NUM_KERNEL_PROCEDURES_PTR
        }} from miden::core::sys::vm::layout
        use miden::core::sys::vm::ood_frames
        use miden::core::sys::vm::public_inputs
        use miden::core::sys::vm::aux_trace

        const KERNEL_COMMITMENT_OFFSET = 4
        const KERNEL_DOMAIN_TAG = 0x01000001
        const FELTS_PER_KERNEL_DIGEST = 4
        const MAX_NUM_KERNEL_PROCEDURES = 255
        # Mirrors the private `vm::materialize_kernel_witness`; any drift fails the control below.
        proc materialize_kernel_witness
            padw push.CLAIM_PTR add.KERNEL_COMMITMENT_OFFSET mem_loadw_le
            adv.push_mapvaln
            adv_push
            u32assert.err=\"kernel witness length must fit in a u32\"
            dup u32mod.FELTS_PER_KERNEL_DIGEST
            assertz.err=\"kernel witness length must be word-aligned\"
            div.FELTS_PER_KERNEL_DIGEST
            dup u32lte.MAX_NUM_KERNEL_PROCEDURES
            assert.err=\"number of kernel procedures exceeds KernelDescriptor::MAX_NUM_PROCEDURES\"
            dup push.NUM_KERNEL_PROCEDURES_PTR mem_store
            push.KERNEL_WITNESS_PTR swap
            push.KERNEL_DOMAIN_TAG
            exec.mem::pipe_words_to_memory_in_domain
            movup.4 drop
            assert_eqw.err=\"fetched kernel digests do not hash to the claim's kernel commitment\"
        end

        begin
            push.CLAIM_COMMITMENT_PTR mem_storew_le
            push.CLAIM_PTR exec.claim::materialize_claim

            exec.utils::load_proof_parameters
            exec.vm::load_proof_layout
            exec.materialize_kernel_witness
            exec.public_inputs::stage_boundary_inputs
            exec.vm::load_air_context
            {routing_mutation}

            procref.deep_queries::compute_deep_composition_polynomial_queries
            procref.constraints_eval::execute_constraint_evaluation_check
            procref.ood_frames::process_row_ood_evaluations
            procref.public_inputs::process_public_inputs
            procref.aux_trace::observe_aux_trace

            exec.verifier::verify
            exec.sys::truncate_stack
        end
    "
        )
    };

    let control_data = data.clone();
    let control_source = source(false);
    let control = build_test!(
        control_source.as_str(),
        &control_data.initial_stack(),
        control_data.advice_stack(),
        control_data.store,
        control_data.advice_map
    );
    control
        .execute_for_output()
        .expect("the paired control with correct scatter destinations must accept the proof");

    let mutated_source = source(true);
    let test = build_test!(
        mutated_source.as_str(),
        &data.initial_stack(),
        data.advice_stack(),
        data.store,
        data.advice_map
    );
    test.execute().expect_err(
        "verifier must reject a non-identity proof order when two scatter destinations are swapped",
    );
}

fn verifier_test(data: VerifierData) -> Test {
    let source = vm_verify_proof_program();
    build_test!(
        source.as_str(),
        &data.initial_stack(),
        data.advice_stack(),
        data.store,
        data.advice_map
    )
}

fn assert_recursive_verifier_rejects(data: VerifierData, message: &str) {
    assert!(verifier_test(data).execute_for_output().is_err(), "{message}");
}

// Helper function for recursive verification
pub fn generate_recursive_verifier_data(
    source: &str,
    stack_inputs: Vec<u64>,
    kernel: Option<&str>,
) -> VerifierData {
    let (proof, claim) = generate_recursive_proof(source, stack_inputs, kernel);
    generate_advice_inputs(vm_verify_proof_root(), &proof, &claim).unwrap()
}

/// Proves the kernel-free Fibonacci program with the given PCS parameters and grinding schedule.
fn prove_fibonacci(
    params: PcsParams,
    grinding: GrindingSchedule,
) -> (ExecutionProof, ExecutionClaim) {
    use rand::{SeedableRng, rngs::StdRng};

    let WitnessOutput { claim, witness, .. } =
        recursive_witness(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);
    let prover = Prover::new().with_vm_parameters(stark_parameters(params, grinding));
    let proof = if params.mode().is_blinded() {
        prover.prove_zk(witness, &mut StdRng::seed_from_u64(7))
    } else {
        prover.prove(witness)
    };
    (proof.unwrap(), claim)
}

fn stark_parameters(params: PcsParams, grinding: GrindingSchedule) -> StarkParameters {
    StarkParameters::new(params.log_blowup(), params.num_queries(), grinding).unwrap()
}

/// The low byte of the first parameter word encodes the log blowup.
fn with_log_blowup(proof: StarkProof, log_blowup: u8) -> StarkProof {
    let (mut bytes, hash_fn) = proof.into_parts();
    bytes[0] = log_blowup;
    StarkProof::new(bytes, hash_fn)
}

fn generate_grinding_verifier_data(params: PcsParams, grinding: GrindingSchedule) -> VerifierData {
    let (proof, claim) = prove_fibonacci(params, grinding);
    let inputs =
        RecursiveVerifierInputs::for_request(vm_verify_proof_root(), &proof, &claim).unwrap();
    direct_verifier_data(vm_verify_proof_root(), inputs, &claim)
}

fn generate_recursive_proof(
    source: &str,
    stack_inputs: Vec<u64>,
    kernel: Option<&str>,
) -> (ExecutionProof, ExecutionClaim) {
    let WitnessOutput { claim, witness, .. } = recursive_witness(source, stack_inputs, kernel);
    let proof = Prover::new().with_hash_fn(HashFunction::Eidos).prove(witness).unwrap();
    (proof, claim)
}

fn recursive_witness(source: &str, stack_inputs: Vec<u64>, kernel: Option<&str>) -> WitnessOutput {
    let (program, kernel_lib) = {
        match kernel {
            Some(kernel) => {
                let context = miden_assembly::testing::TestContext::new();
                let kernel = context.parse_kernel(source_file!(&context, kernel)).unwrap();
                let kernel_lib = Assembler::new(context.source_manager())
                    .assemble_kernel("kernel", kernel, None)
                    .map(Arc::<Package>::from)
                    .unwrap();
                let assembler =
                    Assembler::with_kernel(context.source_manager(), kernel_lib.clone()).unwrap();
                let program: Program =
                    assembler.assemble_program("program", source).unwrap().unwrap_program();
                (program, Some(kernel_lib))
            },
            None => {
                let program: Program = Assembler::default()
                    .assemble_program("program", source)
                    .unwrap()
                    .unwrap_program();
                (program, None)
            },
        }
    };
    let stack_inputs = stack_inputs_from_ints(stack_inputs);
    let mut host = DefaultHost::default();
    if let Some(ref kernel_lib) = kernel_lib {
        host.load_library(kernel_lib.mast_forest()).unwrap();
    }

    Processor::new(&program)
        .with_stack_inputs(stack_inputs)
        .record_witness()
        .run_sync(&mut host)
        .unwrap()
}

/// Returns the MAST root used to identify `sys::vm::verify_proof` in proof-request keys.
///
/// Operators obtain it through `CoreLibrary::vm_recursive_verifier_root`. Consumers obtain the
/// same value in MASM with `procref.vm::verify_proof`; the root belongs to the procedure itself and
/// does not depend on the program that calls it.
fn vm_verify_proof_root() -> Word {
    miden_core_lib::CoreLibrary::default().vm_recursive_verifier_root()
}

/// Test helper that copies `count` felts (a multiple of 4) from advice into memory at `dst`.
pub(crate) const COPY_ADVICE_TO_MEM: &str = "
        proc copy_advice_to_mem
            dup.1 push.0 neq
            while.true
                padw adv_loadw
                dup.4 mem_storew_le dropw
                add.4
                swap sub.4 swap
                dup.1 push.0 neq
            end
            drop drop
        end
";

/// Builds the consumer program: stage the claim from the consumer's own inputs, derive its
/// commitment, fetch the proof package registered under
/// `proof_request_key(verifier_root, claim_commitment)`, verify it, compute its security level, and
/// enforce the consumer's threshold. `vm::verify_proof` contains neither the estimator nor the
/// policy.
fn request_consumer_source(bound: &str, target: u32) -> String {
    format!(
        "
        use miden::core::sys
        use miden::core::stark::security
        use miden::core::sys::vm
        use miden::core::sys::vm::claim

        {COPY_ADVICE_TO_MEM}

        begin
            # 1) Fill the canonical claim encoding into VM memory from the consumer's own inputs
            #    (the advice tape) and derive the commitment that names it.
            push.{NUM_CLAIM_ELEMENTS} push.{CONSUMER_CLAIM_PTR}
            exec.copy_advice_to_mem
            push.{CONSUMER_CLAIM_PTR} exec.claim::claim_commitment
            # => [CLAIM_COMMITMENT]

            # 2) Fetch the registered proof package by content: request keys name
            #    vm::verify_proof's root, derived in-VM via procref.
            dupw
            procref.vm::verify_proof exec.sys::build_proof_request_key
            adv.push_mapval dropw
            # => [CLAIM_COMMITMENT]

            # 3) Verify the claim; vm::verify_proof returns the common security descriptor followed
            #    by the deferred obligation.
            exec.vm::verify_proof
            # => [security_descriptor(12), D]

            # 4) Compute the security level and enforce the consumer's threshold.
            exec.security::compute_{bound}_security_level
            # => [level, D]
            u32lt.{target} assertz.err=\"proof security level is below the accepted target\"
            # => [D]
            exec.sys::truncate_stack
        end
        "
    )
}

/// The end-to-end guarantee of fetching by content: a proof fetched via `proof_request_key` and
/// `adv.push_mapval` verifies when it matches the consumer's claim, and is rejected when it
/// does not. No separate binding check is needed for the fetched proof package.
#[test]
fn request_flow_binds_proof_to_claim() {
    use miden_core::program::proof_request_key;

    let intended = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);

    let source = request_consumer_source("conjectured", 96);
    let entry = |proof_stream: &[u64]| -> (Word, Vec<Felt>) {
        let felts: Vec<Felt> = proof_stream.iter().map(|&v| Felt::new_unchecked(v)).collect();
        (proof_request_key(vm_verify_proof_root(), intended.claim_commitment), felts)
    };

    // Control: the intended proof, registered under its key, verifies.
    let (k, v) = entry(&intended.proof_stream);
    let mut advice_map = intended.advice_map.clone();
    advice_map.push((k, v));
    // Both estimators consume the same authenticated descriptor without disturbing the
    // deferred obligation. The proven threshold reflects the weaker proven query bound.
    for consumer in [&source, &request_consumer_source("proven", 56)] {
        let ok = build_test!(
            consumer.as_str(),
            &[],
            &intended.claim_advice,
            intended.store.clone(),
            advice_map.clone()
        );
        ok.execute_for_output()
            .expect("the matching proof must satisfy either security policy");
    }

    // Substitution: a different claim's proof under the same key fails against the consumer's
    // claim — the advice provider cannot pass off another proof. The intended claim's own
    // content-addressed entries stay available so the kernel-witness fetch succeeds and
    // rejection happens in verification, not because of a missing key.
    let other =
        generate_recursive_verifier_data(EXAMPLE_LOG_DEFERRED, log_deferred_stack_inputs(), None);
    let (k, v) = entry(&other.proof_stream);
    let mut advice_map = other.advice_map.clone();
    advice_map.extend(intended.advice_map.iter().cloned());
    advice_map.push((k, v));
    let bad = build_test!(source.as_str(), &[], &intended.claim_advice, other.store, advice_map);
    assert!(
        bad.execute_for_output().is_err(),
        "a proof for a different claim must be rejected by verification"
    );
}

/// Two independently proven executions of one program (distinct stack i/o) verified inside a
/// single consumer program — each proof is registered
/// under `proof_request_key(verifier_root, claim_commitment)` and fetched by content, independent
/// of its position in the advice. The consumer stages each claim from its own inputs and derives
/// the commitment that names the claim and addresses its proof entry, so passing requires the
/// in-VM claim-commitment, kernel-commitment, and request-key derivations to match their native
/// mirrors (a mismatch is a missing advice-map key).
#[test]
fn stark_verifier_e2f4_request_multi_proof() {
    use miden_core::program::proof_request_key;
    use miden_utils_testing::crypto::MerkleStore;

    let mut inputs = fib_stack_inputs();
    let tx0 = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, inputs.clone(), None);
    inputs[13] = 7; // distinct claim: same program, different stack inputs
    let tx1 = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, inputs, None);

    // One advice provider for both proofs: the tape carries the claims from which the consumer
    // derives the commitments. Claim preimages, proof streams, query rows, and kernel witnesses
    // are content-addressed in the advice map.
    let verifier_root = vm_verify_proof_root();
    let mut tape = Vec::new();
    let mut store = MerkleStore::new();
    let mut advice_map = Vec::new();
    for tx in [&tx0, &tx1] {
        tape.extend(tx.claim_advice.iter().copied());
        store.extend(tx.store.inner_nodes());
        advice_map.extend(tx.advice_map.iter().cloned());
        let stream: Vec<Felt> = tx.proof_stream.iter().map(|&v| Felt::new_unchecked(v)).collect();
        advice_map.push((proof_request_key(verifier_root, tx.claim_commitment), stream));
    }

    let source = format!(
        "
        use miden::core::sys
        use miden::core::stark::security
        use miden::core::sys::vm
        use miden::core::sys::vm::claim

        {COPY_ADVICE_TO_MEM}

        proc verify_one_claim
            # Per claim: stage the fields from the consumer's own inputs, derive the
            # commitment that names the claim, fetch and verify the proof package it
            # addresses, then compute the security level and enforce the acceptance threshold.
            push.{NUM_CLAIM_ELEMENTS} push.{CONSUMER_CLAIM_PTR} exec.copy_advice_to_mem
            push.{CONSUMER_CLAIM_PTR} exec.claim::claim_commitment # => [CLAIM_COMMITMENT]
            dupw
            procref.vm::verify_proof exec.sys::build_proof_request_key
            adv.push_mapval dropw                        # => [CLAIM_COMMITMENT]
            exec.vm::verify_proof                        # => [security_descriptor(12), D]
            exec.security::compute_conjectured_security_level # => [level, D]
            u32lt.96 assertz.err=\"proof security level is below the accepted target\"
            # => [D]
        end

        begin
            exec.verify_one_claim dropw
            exec.verify_one_claim dropw
            exec.sys::truncate_stack
        end
        "
    );

    let test = build_test!(source.as_str(), &[], &tape, store, advice_map);
    test.execute_for_output().expect("both content-addressed proofs must verify");
}

fn vm_verify_proof_program() -> String {
    format!(
        "
        use miden::core::sys
        use miden::core::sys::vm

        const VERIFIER_RETURN = event(\"{VERIFIER_RETURN}\")

        begin
            exec.vm::verify_proof
            # => [security_descriptor(12), D, ...]
            trace.VERIFIER_RETURN
            exec.sys::truncate_stack
        end
        "
    )
}

fn check_vm_execution(source: &str, stack_inputs: Vec<u64>, kernel: Option<&str>) -> Vec<usize> {
    let (proof, claim) = generate_recursive_proof(source, stack_inputs, kernel);
    let data = generate_advice_inputs(vm_verify_proof_root(), &proof, &claim).unwrap();
    run_recursive_verifier(&data, &proof, &claim)
}

fn traced_verifier_test(data: &VerifierData, source: &str) -> (Test, VerifierStack) {
    let mut initial_stack = data.initial_stack().to_vec();
    initial_stack.extend(CALLER_WORD);
    let verifier_stack = VerifierStack::default();
    let test = build_test!(
        source,
        &initial_stack,
        data.advice_stack(),
        data.store.clone(),
        data.advice_map.clone()
    )
    .with_trace_handler(VERIFIER_RETURN, verifier_stack.clone());
    (test, verifier_stack)
}

fn run_recursive_verifier(
    data: &VerifierData,
    proof: &ExecutionProof,
    claim: &ExecutionClaim,
) -> Vec<usize> {
    let parameters = miden_vm_stark::verifier::verify(claim, proof.vm())
        .expect("native VM verifier rejected a valid proof");
    check_vm_descriptor(data, &parameters)
}

fn check_vm_descriptor(
    data: &VerifierData,
    parameters: &miden_vm_stark::security::ProofSecurityParameters,
) -> Vec<usize> {
    let (test, verifier_stack) = traced_verifier_test(data, &vm_verify_proof_program());
    let order = ace_read_check::execute_and_check(&test, &data.proof_stream, &data.claim_advice);
    assert_eq!(order, expected_order_from_shape(data));

    assert_vm_outputs(data, &verifier_stack, parameters);
    order
}

fn assert_vm_outputs(
    data: &VerifierData,
    verifier_stack: &VerifierStack,
    parameters: &miden_vm_stark::security::ProofSecurityParameters,
) {
    let descriptor = security::descriptor(parameters);
    security::assert_estimates_match_native(&descriptor, parameters);
    let mut expected = descriptor.to_vec();
    expected.extend_from_slice(&data.proof_stream[DEFERRED_ROOT_OFFSET..FIRST_LOG_HEIGHT]);
    verifier_stack.assert_outputs_and_caller(&expected);
}

/// Derives the expected proof order from the log heights carried in the proof stream.
fn expected_order_from_shape(data: &VerifierData) -> Vec<usize> {
    vm_scatter_bench::proof_order(&[
        data.proof_stream[FIRST_LOG_HEIGHT],
        data.proof_stream[FIRST_LOG_HEIGHT + 1],
        data.proof_stream[FIRST_LOG_HEIGHT + 2],
        u64::from(AND8_LOOKUP_LOG_HEIGHT),
    ])
}

#[test]
fn vm_verify_proof_rejects_unsupported_layouts() {
    let base = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);
    for layout in [1, 3, 1u64 << 32] {
        let mut data = base.clone();
        data.proof_stream[PROOF_LAYOUT_OFFSET] = layout;
        let test = verifier_test(data);
        expect_assert_error_code_from_msg!(test, "unsupported VM proof layout");
    }
}

#[test]
fn blinded_layout_requires_empty_deferred_root() {
    let mut data = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);
    data.proof_stream[PROOF_LAYOUT_OFFSET] = 2;
    data.proof_stream[DEFERRED_ROOT_OFFSET] = 1;
    let test = verifier_test(data);
    expect_assert_error_code_from_msg!(test, "blinded proofs require an empty deferred root");
}

/// Check the descriptor and security estimates against the native proof parameters.
fn check_grinding_proof(
    data: &VerifierData,
    params: PcsParams,
    grinding: &GrindingSchedule,
) -> miden_vm_stark::security::ProofSecurityParameters {
    let parameters = miden_vm_stark::security::proof_security_parameters(
        &params,
        grinding,
        vm_log_max_height(data) as u32,
        0,
        miden_air::vm::security::COMMITMENT_ALIGNMENT,
        HashFunction::Eidos,
    );
    if params.mode().is_blinded() {
        // Blinding changes the commitment order, so the ordinary ACE row offsets do not apply.
        let (test, stack) = traced_verifier_test(data, &vm_verify_proof_program());
        test.execute_for_output().expect("blinded proof must verify");
        assert_vm_outputs(data, &stack, &parameters);
    } else {
        check_vm_descriptor(data, &parameters);
    }
    parameters
}

/// Every field of the two proof-parameter felts, `proof_stream[0..2]`, is absorbed into the
/// Fiat-Shamir transcript, so forging any one of them diverges the transcript and fails
/// verification.
#[test]
fn each_proof_parameter_is_transcript_bound() {
    let base = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);
    let [stark_params, fri_grinding] = [base.proof_stream[0], base.proof_stream[1]];
    // The preset's uniform difficulty as an explicit schedule for every fold of this proof. The
    // same nonces satisfy both schedules, so only the transcript binding can reject it.
    let folds = vm_num_folds(&base);
    let uniform = fri_grinding & 31;
    let explicit_slots = (0..folds).fold(0, |slots, _| (slots << 5) | uniform);
    let explicit = [stark_params | ((folds + 1) << 56), (fri_grinding & !31) | explicit_slots];
    assert_proof_parameter_changes_are_rejected(
        &base,
        &[
            // Lowering the query count or a difficulty keeps the proof's nonces valid, so
            // rejection must come from the changed transcript.
            ("query count", [stark_params - (1 << 8), fri_grinding]),
            ("DEEP difficulty", [stark_params - (1 << 48), fri_grinding]),
            ("query difficulty", [stark_params, fri_grinding - (1 << 55)]),
            ("fold difficulty", [stark_params, fri_grinding - 1]),
            ("explicit schedule", explicit),
        ],
    );

    // Every difficulty of the nonuniform schedule is zero or at least eight bits, so lowering a
    // nonzero one keeps its nonce valid. Entries past the proof's folds have no witness, so only
    // the transcript can reject a change to one, or a shorter schedule that still covers the folds.
    let base = generate_grinding_verifier_data(config::pcs_params(), nonuniform_grinding());
    let [stark_params, fri_grinding] = [base.proof_stream[0], base.proof_stream[1]];
    let folds = vm_num_folds(&base);
    assert!(
        (3..10).contains(&folds),
        "the fixture must have a later fold and unused entries"
    );
    assert_proof_parameter_changes_are_rejected(
        &base,
        &[
            ("auxiliary difficulty", [stark_params - (1 << 24), fri_grinding]),
            ("composition difficulty", [stark_params - (1 << 32), fri_grinding]),
            ("OOD difficulty", [stark_params - (1 << 40), fri_grinding]),
            ("later fold difficulty", [stark_params, fri_grinding - (1 << 10)]),
            ("first unused schedule entry", [stark_params, fri_grinding + (1 << (5 * folds))]),
            ("last schedule entry", [stark_params, fri_grinding + (1 << 50)]),
            ("shorter schedule", [stark_params - (1 << 56), fri_grinding]),
        ],
    );
}

fn assert_proof_parameter_changes_are_rejected(base: &VerifierData, changes: &[(&str, [u64; 2])]) {
    for (name, felts) in changes {
        let mut data = base.clone();
        data.proof_stream[..2].copy_from_slice(felts);
        let error = verifier_test(data)
            .execute()
            .expect_err(&format!("a proof verified with a changed {name}"));
        assert!(
            matches!(
                error.kind(),
                ProcessorError::Operation(OperationError::FailedAssertion { .. })
            ),
            "a changed {name} must fail an assertion: {error:?}"
        );
    }
}

/// The number of full folds of an MVM proof, from the log heights in its proof stream.
fn vm_num_folds(data: &VerifierData) -> u64 {
    grinding::num_folds(config::pcs_params(), vm_log_max_height(data) as usize) as u64
}

fn vm_log_max_height(data: &VerifierData) -> u64 {
    data.proof_stream[FIRST_LOG_HEIGHT..FIRST_LOG_HEIGHT + ADVICE_SUPPLIED_HEIGHTS]
        .iter()
        .copied()
        .chain([u64::from(AND8_LOOKUP_LOG_HEIGHT)])
        .max()
        .expect("the MVM relation has AIR instances")
}

/// Both layouts must bind the full schedule, including entries beyond the last fold.
#[rstest]
#[case::ordinary(config::pcs_params())]
#[case::blinded(config::zk_pcs_params())]
fn vm_verifies_grinding_before_every_challenge(#[case] params: PcsParams) {
    let grinding = nonuniform_grinding();
    let data = generate_grinding_verifier_data(params, grinding);
    check_grinding_proof(&data, params, &grinding);
}

/// `vm::verify_proof` accepts ordinary and blinded proofs at every supported log blowup.
/// The returned descriptor carries the proof's log blowup to all three estimators.
///
/// The proof is bound to its log blowup: the verifier and the host adapter both reject it under
/// every other accepted log blowup.
#[rstest]
#[case::ordinary(config::pcs_params())]
#[case::blinded(config::zk_pcs_params())]
fn vm_verifies_proofs_at_every_log_blowup(
    #[case] preset: PcsParams,
    #[values(3, 4, 5, 6)] log_blowup: u8,
) {
    let params = at_log_blowup(preset, log_blowup);
    let grinding = config::grinding();
    let (mut proof, claim) = prove_fibonacci(params, grinding);
    let inputs =
        RecursiveVerifierInputs::for_request(vm_verify_proof_root(), &proof, &claim).unwrap();
    let data = direct_verifier_data(vm_verify_proof_root(), inputs, &claim);
    let native = check_grinding_proof(&data, params, &grinding);
    assert_eq!(native.protocol_params.log_blowup, u32::from(log_blowup));

    for other in RECURSIVE_LOG_BLOWUPS.filter(|other| *other != log_blowup) {
        let other_params = at_log_blowup(params, other);
        let felts = packed_proof_parameters(&other_params, &grinding)
            .expect("the parameters fit the recursive verifier")
            .map(|felt| felt.as_canonical_u64());
        assert_proof_parameter_changes_are_rejected(&data, &[("log blowup", felts)]);
        let (_, mut vm, precompile) = proof.into_parts();
        vm.proof = with_log_blowup(vm.proof, other);
        proof = ExecutionProof::new(vm, precompile);
        assert!(
            RecursiveVerifierInputs::for_request(vm_verify_proof_root(), &proof, &claim).is_err(),
            "the host adapter parsed a log blowup {log_blowup} proof at log blowup {other}"
        );
    }
}

/// LogUp grinding lifts the Fibonacci proof, whose lookup round binds at height 16, from 99 to 100
/// conjectured bits. Each MASM estimate is checked against its native counterpart.
#[test]
fn vm_reaches_100_conjectured_bits_with_logup_grinding() {
    for (logup_bits, expected_level) in [(0, 99), (1, 100)] {
        let grinding = logup_grinding(logup_bits);
        let data = generate_grinding_verifier_data(config::pcs_params(), grinding);
        assert_eq!(vm_log_max_height(&data), 16);
        let native = check_grinding_proof(&data, config::pcs_params(), &grinding);
        assert_eq!(
            native.conjectured_security_level(),
            expected_level,
            "LogUp grinding bits: {logup_bits}"
        );
    }
}

/// `vm::verify_proof` checks each grinding witness immediately before its challenge: before the
/// auxiliary, composition, OOD, and DEEP challenges, before each fold at that fold's difficulty,
/// and before the query positions. Where the difficulty is zero, which the preset uses at the
/// first three sites, the witness must be zero.
#[test]
fn vm_checks_each_grinding_witness_before_its_challenge() {
    let preset = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);
    let sites: Vec<_> = vm_grinding_sites(&preset, &config::grinding())
        .into_iter()
        .filter(|site| !site.fold)
        .collect();
    assert_eq!(
        sites.iter().filter(|site| site.difficulty == 0).count(),
        3,
        "the preset grinds only in the PCS"
    );
    grinding::assert_grinding_witnesses_are_checked(&preset.proof_stream, &sites, |stream| {
        verify_vm_stream(&preset, stream)
    });

    let schedule = nonuniform_grinding();
    let data = generate_grinding_verifier_data(config::pcs_params(), schedule);
    let sites = vm_grinding_sites(&data, &schedule);
    assert!(sites.iter().any(|site| site.fold && site.difficulty == 0));
    grinding::assert_grinding_witnesses_are_checked(&data.proof_stream, &sites, |stream| {
        verify_vm_stream(&data, stream)
    });
}

/// Grinding witnesses follow the proof header and the three execution-dependent heights.
/// Each AIR contributes one auxiliary extension element.
fn vm_grinding_sites(
    data: &VerifierData,
    schedule: &GrindingSchedule,
) -> Vec<grinding::GrindingSite> {
    const MAIN_OFFSET: usize = FIRST_LOG_HEIGHT + ADVICE_SUPPLIED_HEIGHTS;
    let challenger = vm_public_inputs::statement_challenger(
        config::pcs_params(),
        *schedule,
        &data.initial_stack(),
        &data.proof_stream[DEFERRED_ROOT_OFFSET..FIRST_LOG_HEIGHT],
        &data.proof_stream[FIRST_LOG_HEIGHT..MAIN_OFFSET],
    );
    grinding::grinding_sites(
        &data.proof_stream,
        challenger,
        MAIN_OFFSET,
        2 * MIDEN_AIR_COUNT,
        vm_log_max_height(data) as usize,
        config::pcs_params(),
        schedule,
    )
}

fn verify_vm_stream(data: &VerifierData, proof_stream: Vec<u64>) -> Result<(), ExecutionError> {
    let mut data = data.clone();
    data.proof_stream = proof_stream;
    verifier_test(data).execute_for_output().map(|_| ())
}

/// The fetched kernel digests must hash to the claim's K before the outer-LogUp fold uses them.
/// Check the explicit authentication failure because the later boundary check also rejects
/// tampered digests.
#[test]
fn tampered_kernel_witness_is_rejected() {
    let mut data = generate_recursive_verifier_data(
        EXAMPLE_FIB_KERNEL_SMALL,
        fib_stack_inputs(),
        Some(KERNEL_EVEN_NUM_PROC),
    );
    let k = claim_kernel_commitment(&data);
    let witness = advice_map_value_mut(&mut data, k);
    // Flip one felt of the first digest while preserving the witness length.
    witness[0] = Felt::new_unchecked(witness[0].as_canonical_u64() ^ 1);

    let test = verifier_test(data);
    expect_assert_error_code_from_msg!(
        test,
        "fetched kernel digests do not hash to the claim's kernel commitment"
    );
}

/// `vm::verify_proof` derives the kernel procedure count from the advice-map value length and
/// rejects a witness containing more than `KernelDescriptor::MAX_NUM_PROCEDURES` digests before
/// copying it.
#[test]
fn vm_verify_proof_rejects_oversized_kernel_witness() {
    let mut data = generate_recursive_verifier_data(
        EXAMPLE_FIB_KERNEL_SMALL,
        fib_stack_inputs(),
        Some(KERNEL_EVEN_NUM_PROC),
    );
    let k = claim_kernel_commitment(&data);
    *advice_map_value_mut(&mut data, k) =
        vec![Felt::ZERO; (KernelDescriptor::MAX_NUM_PROCEDURES + 1) * WORD_SIZE];

    let test = verifier_test(data);
    expect_assert_error_code_from_msg!(
        test,
        "number of kernel procedures exceeds KernelDescriptor::MAX_NUM_PROCEDURES"
    );
}

/// A kernel witness is a list of four-felt procedure digests.
#[test]
fn vm_verify_proof_rejects_misaligned_kernel_witness() {
    let mut data = generate_recursive_verifier_data(
        EXAMPLE_FIB_KERNEL_SMALL,
        fib_stack_inputs(),
        Some(KERNEL_EVEN_NUM_PROC),
    );
    let k = claim_kernel_commitment(&data);
    advice_map_value_mut(&mut data, k).push(Felt::ZERO);

    let test = verifier_test(data);
    expect_assert_error_code_from_msg!(test, "kernel witness length must be word-aligned");
}

/// The claim preimage is untrusted advice and must match the caller-provided commitment.
#[test]
fn tampered_claim_preimage_is_rejected() {
    let mut data = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);
    let claim_commitment = data.claim_commitment;
    let preimage = advice_map_value_mut(&mut data, claim_commitment);
    preimage[0] = Felt::new_unchecked(preimage[0].as_canonical_u64() ^ 1);

    let test = verifier_test(data);
    expect_assert_error_code_from_msg!(test, "claim preimage commitment does not match");
}

/// The advice-map value under the claim commitment must use the canonical 40-felt encoding.
#[rstest]
#[case(NUM_CLAIM_ELEMENTS - 1)]
#[case(NUM_CLAIM_ELEMENTS + 1)]
fn malformed_claim_preimage_length_is_rejected(#[case] len: usize) {
    let mut data = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);
    let claim_commitment = data.claim_commitment;
    let preimage = advice_map_value_mut(&mut data, claim_commitment);
    preimage.resize(len, Felt::ZERO);

    let test = verifier_test(data);
    expect_assert_error_code_from_msg!(test, "claim preimage has a non-canonical length");
}

/// The claim's kernel commitment K, read from felts [4, 8) of the canonical claim encoding.
fn claim_kernel_commitment(data: &VerifierData) -> Word {
    Word::new([
        Felt::new_unchecked(data.claim_advice[4]),
        Felt::new_unchecked(data.claim_advice[5]),
        Felt::new_unchecked(data.claim_advice[6]),
        Felt::new_unchecked(data.claim_advice[7]),
    ])
}

/// Mutable reference to the advice-map value stored under `key`.
fn advice_map_value_mut(data: &mut VerifierData, key: Word) -> &mut Vec<Felt> {
    let entry = data
        .advice_map
        .iter_mut()
        .find(|(k, _)| *k == key)
        .expect("advice map has an entry under the requested key");
    &mut entry.1
}

/// Advice-map key the recursive verifier fetches the ACE circuit stream under.
///
/// One circuit serves every proof order, so this is the canonical circuit's own digest — the
/// same value `build_merkle_data` keys the advice entry with and the loader pins the stream to.
fn recursive_circuit_key() -> Word {
    miden_vm_stark::setup::ace::shared_recursive_circuit().commitment
}

// EXAMPLE PROGRAMS
// ================================================================================================

const EXAMPLE_FIB_SMALL: &str = "begin
        repeat.320
            swap dup.1 add
        end
        u32split drop
    end";

const EXAMPLE_FIB_LARGE: &str = "begin
        repeat.400
            swap dup.1 add
        end
        u32split drop
    end";

/// Tiny program where every AIR lands at its minimum height.
const EXAMPLE_EQUAL_HEIGHTS: &str = "begin push.1 drop end";

/// Like EXAMPLE_FIB_SMALL but with a syscall, for kernel-aware tests.
const EXAMPLE_FIB_KERNEL_SMALL: &str = "begin
        syscall.foo
        repeat.320
            swap dup.1 add
        end
        u32split drop
    end";

/// Like EXAMPLE_FIB_LARGE but with a syscall, for kernel-aware flipped-order tests.
const EXAMPLE_FIB_KERNEL_LARGE: &str = "begin
        syscall.foo
        repeat.400
            swap dup.1 add
        end
        u32split drop
    end";

const EXAMPLE_LOG_DEFERRED: &str = "begin
        log_deferred
        dropw
    end";

fn fib_stack_inputs() -> Vec<u64> {
    let mut inputs = vec![0_u64; 16];
    inputs[15] = 0;
    inputs[14] = 1;
    inputs
}

fn log_deferred_stack_inputs() -> Vec<u64> {
    // TRUE_DIGEST is the zero word and must occupy the top four positions. A nonzero first tail
    // element makes the post-`dropw` output visibly distinct from an empty stack.
    let mut inputs = vec![0_u64; 16];
    inputs[4] = 7;
    inputs
}

fn max_kernel_source() -> String {
    let mut source = KERNEL_SINGLE_PROC.to_owned();
    for i in 1..KernelDescriptor::MAX_NUM_PROCEDURES {
        write!(source, "\npub proc unused_{i}\n    push.{i} drop\nend").unwrap();
    }
    source
}

// CONSTANTS
// ===============================================================================================

/// The verifier-fixed And8Lookup log trace height (the full byte-pair table).
const AND8_LOOKUP_LOG_HEIGHT: u8 = 16;

/// Memory used by test consumers while deriving a claim commitment.
const CONSUMER_CLAIM_PTR: u64 = 4096;

const KERNEL_SINGLE_PROC: &str = r#"
        pub proc foo
            add
        end"#;

const KERNEL_EVEN_NUM_PROC: &str = r#"
        pub proc foo
            add
        end
        pub proc bar
            div
        end"#;

const KERNEL_ODD_NUM_PROC: &str = r#"
        pub proc foo
            add
        end
        pub proc bar
            div
        end
        pub proc baz
            mul
        end"#;
