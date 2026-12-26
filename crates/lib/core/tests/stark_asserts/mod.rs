//! Parameter validation and VM AIR-context contracts.

use miden_air::vm::config;
use miden_core::Felt;
use miden_processor::ExecutionOutput;
use rstest::rstest;

use crate::{
    helpers::{read_memory_felt, stark_constant},
    support::security::{
        LOG_BLOWUPS, LOG_HEIGHT_MAX, LOG_LDE_SIZE_MAX, MVM_AIR_LOG_HEIGHT_MIN, MVM_LOG_HEIGHT_MIN,
        NUM_QUERIES_MAX, NUM_QUERIES_MIN, POW_BITS_MAX, vm_proof_parameter_advice,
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

/// Runs `utils::load_proof_parameters` on the protocol record given as advice.
const LOAD_PROOF_PARAMETERS: &str =
    "use miden::core::stark::utils begin exec.utils::load_proof_parameters end";

#[test]
fn load_proof_parameters_accepts_query_count_and_difficulty_boundaries() {
    for log_blowup in LOG_BLOWUPS {
        for num_queries in [NUM_QUERIES_MIN, NUM_QUERIES_MAX] {
            let mut advice = vm_proof_parameter_advice(config::default_params());
            advice[0] = log_blowup;
            advice[3] = num_queries;
            advice[4..10].fill(POW_BITS_MAX);
            build_test!(LOAD_PROOF_PARAMETERS, &[], &advice)
                .execute()
                .unwrap_or_else(|err| {
                    panic!("log_blowup={log_blowup}, num_queries={num_queries}: {err}")
                });
        }
    }
}

#[test]
fn load_proof_parameters_rejects_noncanonical_or_unsupported_parameters() {
    let above = POW_BITS_MAX + 1;
    for (offset, value, reason) in [
        (0, LOG_BLOWUPS.start() - 1, "unsupported recursive verification blowup"),
        (0, LOG_BLOWUPS.end() + 1, "unsupported recursive verification blowup"),
        (1, 3, "invalid recursive folding arity"),
        (2, 8, "invalid recursive final degree"),
        (3, NUM_QUERIES_MIN - 1, "query count below verifier minimum"),
        (3, NUM_QUERIES_MAX + 1, "query count exceeds verifier limit"),
        (4, above, "invalid auxiliary difficulty"),
        (5, above, "invalid composition difficulty"),
        (6, above, "invalid OOD difficulty"),
        (7, above, "invalid DEEP difficulty"),
        (8, above, "invalid query difficulty"),
        (9, above, "invalid folding difficulty"),
        (10, 2, "invalid FRI schedule flag"),
        (11, 12, "invalid FRI schedule length"),
        (11, 1, "invalid FRI schedule length"),
        (12, 1, "unused FRI fold slots must be zero"),
        (22, 1, "unused FRI fold slots must be zero"),
    ] {
        let mut advice = vm_proof_parameter_advice(config::default_params());
        advice[offset] = value;
        let test = build_test!(LOAD_PROOF_PARAMETERS, &[], &advice);
        expect_assert_error_code_from_msg!(test, reason);
    }
}

#[test]
fn explicit_fold_schedule_must_cover_every_fold() {
    // A half-sized remainder has log height
    // log_final_degree - 1. Add two to the starting log height for each fold of arity four.
    let log_final_degree = u64::from(config::default_params().log_final_degree);
    let source = |layers: u64, after: &str| {
        let log_height = log_final_degree - 1 + 2 * layers;
        format!(
            "
            use miden::core::pcs::fri::helper
            use {{EXPLICIT_SCHEDULE_PTR, SCHEDULE_LEN_PTR, LOG_TRACE_LENGTH_PTR}} from miden::core::stark::constants
            begin
                push.{log_height} mem_store.LOG_TRACE_LENGTH_PTR
                push.1 mem_store.EXPLICIT_SCHEDULE_PTR
                push.1 mem_store.SCHEDULE_LEN_PTR
                exec.helper::generate_fri_parameters
                {after}
            end
            "
        )
    };
    // One layer is covered: the loop reads its commitment and its zero witness.
    let covered = source(1, "exec.helper::load_fri_layer_commitments");
    build_test!(covered.as_str(), &[], &[1, 2, 3, 4, 0])
        .execute()
        .expect("a schedule with one entry per layer must be accepted");

    // A short schedule must fail before the verifier reads any layer commitment.
    let uncovered = source(2, "");
    let test = build_test!(uncovered.as_str(), &[]);
    expect_assert_error_code_from_msg!(test, "FRI schedule does not cover every fold");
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
    let advice = vm_proof_parameter_advice(config::default_params());
    let smallest = u64::from(config::default_params().log_final_degree) - 1;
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
        let advice = vm_proof_parameter_advice(config::ProtocolParams {
            log_blowup,
            ..config::default_params()
        });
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

    let advice = vm_proof_parameter_advice(config::default_params());
    let too_short = source(u64::from(config::default_params().log_final_degree) - 2);
    let test = build_test!(too_short.as_str(), &[], &advice);
    expect_assert_error_code_from_msg!(test, "trace length below verifier minimum");

    // The wrappers admit this height at every log blowup.
    let log_blowup = *miden_stark::recursive::advice::RECURSIVE_LOG_BLOWUPS.end();
    let advice = vm_proof_parameter_advice(config::ProtocolParams {
        log_blowup,
        ..config::default_params()
    });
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
    let mut advice = vm_proof_parameter_advice(config::default_params()).to_vec();
    advice.push(0);
    let test = build_test!(source, &[], &advice);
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
