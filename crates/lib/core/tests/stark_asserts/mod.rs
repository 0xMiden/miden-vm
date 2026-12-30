//! Parameter validation and VM AIR-context contracts.

use miden_air::vm::config;
use miden_core::Felt;
use miden_processor::ExecutionOutput;
use rstest::rstest;

use crate::{
    helpers::{read_memory_felt, stark_constant},
    support::security::{
        LOG_BLOWUPS, LOG_HEIGHT_MAX, LOG_LDE_SIZE_MAX, MVM_AIR_LOG_HEIGHT_MIN, MVM_LOG_HEIGHT_MIN,
        NUM_QUERIES_MAX, NUM_QUERIES_MIN, POW_BITS_MAX, at_log_blowup, vm_proof_parameter_advice,
    },
};

mod fold_coefficients;
mod memory_layout;

/// Stores a log blowup as `utils::load_proof_parameters` does, then loads the VM AIR context.
const LOAD_AIR_CONTEXT: &str =
    "use {LOG_BLOWUP_FACTOR_PTR, LOG_BLOWUP_MIN} from miden::core::stark::constants
     use miden::core::sys::vm
     begin
         push.LOG_BLOWUP_MIN mem_store.LOG_BLOWUP_FACTOR_PTR
         exec.vm::load_air_context
     end";

fn read_memory(output: &ExecutionOutput, addr: u32) -> u64 {
    read_memory_felt(output, addr).as_canonical_u64()
}

fn execute_load_air_context(
    core_log_height: u64,
    chiplets_log_height: u64,
    eidos_compression_log_height: u64,
) -> ExecutionOutput {
    let (output, _) = build_test!(
        LOAD_AIR_CONTEXT,
        &[],
        &[core_log_height, chiplets_log_height, eidos_compression_log_height],
    )
    .execute_for_output()
    .expect("load_air_context should execute");
    assert_eq!(output.stack.get_num_elements(16), &[Felt::ZERO; 16]);
    output
}

#[rstest]
#[case::core_upper([LOG_HEIGHT_MAX + 1, 10, 10], "AIR log height above maximum")]
#[case::core_lower([MVM_AIR_LOG_HEIGHT_MIN - 1, 10, 10], "AIR log height below minimum")]
#[case::chiplets_upper([10, LOG_HEIGHT_MAX + 1, 10], "AIR log height above maximum")]
#[case::chiplets_lower([10, MVM_AIR_LOG_HEIGHT_MIN - 1, 10], "AIR log height below minimum")]
#[case::eidos_compression_upper([10, 10, LOG_HEIGHT_MAX + 1], "AIR log height above maximum")]
#[case::eidos_compression_lower([10, 10, MVM_AIR_LOG_HEIGHT_MIN - 1], "AIR log height below minimum")]
fn load_air_context_rejects_out_of_range_height(#[case] heights: [u64; 3], #[case] reason: &str) {
    let test = build_test!(LOAD_AIR_CONTEXT, &[], &heights);
    expect_assert_error_code_from_msg!(test, reason);
}

#[test]
fn load_air_context_accepts_trace_length_boundaries() {
    for (height, expected_max) in
        [(MVM_AIR_LOG_HEIGHT_MIN, MVM_LOG_HEIGHT_MIN), (LOG_HEIGHT_MAX, LOG_HEIGHT_MAX)]
    {
        let output = execute_load_air_context(height, height, height);
        assert_eq!(read_memory(&output, stark_constant("LOG_TRACE_LENGTH_PTR")), expected_max);
    }
}

#[test]
fn load_air_context_rejects_a_non_u32_trace_length() {
    let non_u32 = u64::from(u32::MAX) + 1;
    let test = build_test!(LOAD_AIR_CONTEXT, &[], &[non_u32, 10, 10]);
    assert!(test.execute().is_err(), "a non-u32 AIR height must be rejected");
}

#[test]
fn load_air_context_stores_shape_and_max_height() {
    let output = execute_load_air_context(8, 10, 9);
    let heights_ptr = stark_constant("LOG_AIR_TRACE_LENGTHS_PTR");
    for (offset, expected) in [8, 10, 9, 16].into_iter().enumerate() {
        assert_eq!(read_memory(&output, heights_ptr + offset as u32), expected, "AIR {offset}");
    }
    assert_eq!(read_memory(&output, stark_constant("LOG_TRACE_LENGTH_PTR")), 16);
}

/// Runs `utils::load_proof_parameters` on the two proof-parameter felts given as advice.
const LOAD_PROOF_PARAMETERS: &str =
    "use miden::core::stark::utils begin exec.utils::load_proof_parameters end";

#[test]
fn load_proof_parameters_accepts_query_count_and_difficulty_boundaries() {
    let difficulties = POW_BITS_MAX * ((1 << 24) | (1 << 32) | (1 << 40) | (1 << 48));
    let fri_grinding = POW_BITS_MAX | (POW_BITS_MAX << 55);
    for log_blowup in LOG_BLOWUPS {
        for num_queries in [NUM_QUERIES_MIN, NUM_QUERIES_MAX] {
            let stark_params = log_blowup | (num_queries << 8) | difficulties;
            build_test!(LOAD_PROOF_PARAMETERS, &[], &[stark_params, fri_grinding])
                .execute()
                .unwrap_or_else(|err| {
                    panic!("log_blowup={log_blowup}, num_queries={num_queries}: {err}")
                });
        }
    }
}

#[test]
fn load_proof_parameters_rejects_a_fold_slot_in_an_empty_schedule() {
    // Tag 1 encodes an explicit schedule with no entries.
    let stark_params = 3 | (27 << 8) | (1 << 56);
    build_test!(LOAD_PROOF_PARAMETERS, &[], &[stark_params, 0]).execute().unwrap();
    let test = build_test!(LOAD_PROOF_PARAMETERS, &[], &[stark_params, 1]);
    expect_assert_error_code_from_msg!(test, "unused FRI fold slots must be zero");
}

#[test]
fn load_proof_parameters_rejects_noncanonical_or_unsupported_parameters() {
    let base = 3 | (27 << 8);
    let above = POW_BITS_MAX + 1;
    for (stark_params, fri_grinding, reason) in [
        (
            (LOG_BLOWUPS.start() - 1) | (27 << 8),
            0,
            "unsupported recursive verification blowup",
        ),
        (
            (LOG_BLOWUPS.end() + 1) | (27 << 8),
            0,
            "unsupported recursive verification blowup",
        ),
        (3 | ((NUM_QUERIES_MIN - 1) << 8), 0, "query count below verifier minimum"),
        (3 | ((NUM_QUERIES_MAX + 1) << 8), 0, "query count exceeds verifier limit"),
        (base | (above << 24), 0, "invalid auxiliary difficulty"),
        (base | (above << 32), 0, "invalid composition difficulty"),
        (base | (above << 40), 0, "invalid OOD difficulty"),
        (base | (above << 48), 0, "invalid DEEP difficulty"),
        (base | (13 << 56), 0, "invalid FRI schedule tag"),
        (base, 1 << 60, "reserved fri_grinding bits must be zero"),
        (base, 1 << 5, "unused FRI fold slots must be zero"),
        (base | (2 << 56), 1 << 5, "unused FRI fold slots must be zero"),
    ] {
        let test = build_test!(LOAD_PROOF_PARAMETERS, &[], &[stark_params, fri_grinding]);
        expect_assert_error_code_from_msg!(test, reason);
    }
}

#[test]
fn explicit_fold_schedule_must_cover_every_fold() {
    let source = |tag: u8, log_height: u8, after: &str| {
        format!(
            "
            use miden::core::pcs::fri::helper
            use {{FOLD_SCHEDULE_TAG_PTR, LOG_TRACE_LENGTH_PTR}} from miden::core::stark::constants
            begin
                push.{log_height} mem_store.LOG_TRACE_LENGTH_PTR
                push.{tag} mem_store.FOLD_SCHEDULE_TAG_PTR
                exec.helper::generate_fri_parameters
                {after}
            end
            "
        )
    };
    // Tag 1 encodes an empty schedule. Tag 2 covers one four-way fold. Each fold
    // increases the largest input log height by two from the remainder's log height.
    let remainder = config::pcs_params().log_final_degree();
    for (tag, height, advice) in [(1, remainder, &[][..]), (2, remainder + 2, &[1, 2, 3, 4, 0][..])]
    {
        let covered = source(tag, height, "exec.helper::load_fri_layer_commitments");
        build_test!(covered.as_str(), &[], advice)
            .execute()
            .expect("a schedule with one entry per layer must be accepted");

        // Reject a short schedule before reading any layer commitment.
        let uncovered = source(tag, height + 1, "");
        let test = build_test!(uncovered.as_str(), &[]);
        expect_assert_error_code_from_msg!(test, "FRI schedule does not cover every fold");
    }
}

/// `validate_inputs` accepts a trace as long as the half-sized FRI remainder and rejects the next
/// shorter one.
#[test]
fn validate_inputs_bounds_the_trace_length_from_below() {
    let source = |log_height: u64| {
        format!(
            "
            use {{LOG_TRACE_LENGTH_PTR}} from miden::core::stark::constants
            use miden::core::stark::utils
            begin
                exec.utils::load_proof_parameters
                push.{log_height} mem_store.LOG_TRACE_LENGTH_PTR
                exec.utils::validate_inputs
            end
            "
        )
    };
    let advice = vm_proof_parameter_advice(config::pcs_params());
    let smallest = u64::from(config::pcs_params().log_final_degree()) - 1;
    let accepted = source(smallest);
    build_test!(accepted.as_str(), &[], &advice)
        .execute()
        .expect("a trace as long as the half-sized remainder must be accepted");
    let rejected = source(smallest - 1);
    let test = build_test!(rejected.as_str(), &[], &advice);
    expect_assert_error_code_from_msg!(test, "trace length below verifier minimum");
}

/// `validate_inputs` accepts a trace whose LDE domain has 2^32 points and rejects the next height,
/// at every log blowup. The wrappers' height bound alone admits 2^29 rows at each of them.
#[test]
fn validate_inputs_bounds_the_lde_domain_at_every_blowup() {
    let source = |log_height: u64| {
        format!(
            "
            use {{LOG_TRACE_LENGTH_PTR}} from miden::core::stark::constants
            use miden::core::stark::random_coin
            use miden::core::stark::utils
            begin
                exec.utils::load_proof_parameters
                push.{log_height} mem_store.LOG_TRACE_LENGTH_PTR
                exec.utils::validate_inputs
                exec.random_coin::init_seed
            end
            "
        )
    };
    for log_blowup in miden_stark::recursive::advice::RECURSIVE_LOG_BLOWUPS {
        let advice = vm_proof_parameter_advice(at_log_blowup(config::pcs_params(), log_blowup));
        let largest = LOG_LDE_SIZE_MAX - u64::from(log_blowup);
        assert!(largest <= LOG_HEIGHT_MAX, "the wrappers admit the largest trace");
        let accepted = source(largest);
        build_test!(accepted.as_str(), &[], &advice).execute().unwrap_or_else(|err| {
            panic!("log blowup {log_blowup} must admit log height {largest}: {err}")
        });
        let rejected = source(largest + 1);
        let test = build_test!(rejected.as_str(), &[], &advice);
        expect_assert_error_code_from_msg!(test, "LDE domain exceeds 2^32 points");
    }
}

/// `verifier::verify` applies both bounds of `validate_inputs` to the maximum trace height before
/// it reads the proof: the advice holds the proof parameters and nothing else.
#[test]
fn verify_bounds_the_trace_height_before_reading_the_proof() {
    let source = |log_height: u64| {
        format!(
            "
            use {{LOG_TRACE_LENGTH_PTR}} from miden::core::stark::constants
            use miden::core::stark::utils
            use miden::core::stark::verifier
            begin
                exec.utils::load_proof_parameters
                push.{log_height} mem_store.LOG_TRACE_LENGTH_PTR
                padw padw padw padw padw
                exec.verifier::verify
            end
            "
        )
    };

    let advice = vm_proof_parameter_advice(config::pcs_params());
    let too_short = source(u64::from(config::pcs_params().log_final_degree()) - 2);
    let test = build_test!(too_short.as_str(), &[], &advice);
    expect_assert_error_code_from_msg!(test, "trace length below verifier minimum");

    // The wrappers admit this height at every log blowup.
    let log_blowup = *miden_stark::recursive::advice::RECURSIVE_LOG_BLOWUPS.end();
    let advice = vm_proof_parameter_advice(at_log_blowup(config::pcs_params(), log_blowup));
    let log_height = LOG_LDE_SIZE_MAX - u64::from(log_blowup) + 1;
    assert!(log_height <= LOG_HEIGHT_MAX);
    let too_tall = source(log_height);
    let test = build_test!(too_tall.as_str(), &[], &advice);
    expect_assert_error_code_from_msg!(test, "LDE domain exceeds 2^32 points");
}

#[test]
fn check_pow_invalid_has_message() {
    let source = "
        use {LOG_TRACE_LENGTH_PTR} from miden::core::stark::constants
        use miden::core::stark::random_coin
        use miden::core::stark::utils
        begin
            exec.utils::load_proof_parameters
            push.10 mem_store.LOG_TRACE_LENGTH_PTR
            exec.random_coin::init_seed
            exec.random_coin::check_query_pow
        end
    ";
    let [stark_params, fri_grinding] = vm_proof_parameter_advice(config::pcs_params());
    let nonce = 0;
    let test = build_test!(source, &[], &[stark_params, fri_grinding, nonce]);
    expect_assert_error_code_from_msg!(test, "proof-of-work check failed");
}

/// Proof ordering and selector setup read the height array in canonical AIR order.
#[test]
fn relation_height_initialization_writes_the_generic_array_in_order() {
    let source = "use miden::core::sys::vm::layout
     begin
         push.11 exec.layout::set_core_trace_length_log
         push.22 exec.layout::set_chiplets_trace_length_log
         push.33 exec.layout::set_eidos_compression_trace_length_log
         exec.layout::init_and8_lookup_trace_length_log
     end";
    let (output, _) = build_test!(source, &[])
        .execute_for_output()
        .expect("height initialization should execute");
    let heights_ptr = stark_constant("LOG_AIR_TRACE_LENGTHS_PTR");
    for (offset, expected) in [11, 22, 33, 16].into_iter().enumerate() {
        assert_eq!(read_memory(&output, heights_ptr + offset as u32), expected, "AIR {offset}");
    }
}

/// Loading advice into the AIR context must preserve the caller's operand stack.
#[test]
fn vm_wrapper_preserves_the_caller_stack() {
    const SENTINELS: [u64; 8] = [16_201, 16_202, 16_203, 16_204, 16_205, 16_206, 16_207, 16_208];
    let (control, _) = build_test!("begin push.0 drop end", &SENTINELS)
        .execute_for_output()
        .expect("control program must run");
    let (subject, _) = build_test!(LOAD_AIR_CONTEXT, &SENTINELS, &[16, 16, 16])
        .execute_for_output()
        .expect("VM AIR context must load");

    assert_eq!(
        subject.stack.get_num_elements(16),
        control.stack.get_num_elements(16),
        "load_air_context must leave the caller stack unchanged"
    );
}
