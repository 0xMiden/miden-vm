//! Parameter validation and VM AIR-context contracts.

use miden_core::Felt;
use miden_processor::ExecutionOutput;
use rstest::rstest;

use crate::{
    helpers::{read_memory_felt, stark_constant},
    support::security::{
        LOG_HEIGHT_MAX, MVM_LOG_HEIGHT_MIN, NUM_QUERIES_MAX, NUM_QUERIES_MIN, POW_BITS_MAX,
    },
};

mod fold_coefficients;
mod memory_layout;

const LOAD_AIR_CONTEXT: &str = "use miden::core::sys::vm
     begin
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
        &[
            core_log_height,
            chiplets_log_height,
            eidos_compression_log_height
        ],
    )
    .execute_for_output()
    .expect("load_air_context should execute");
    assert_eq!(output.stack.get_num_elements(16), &[Felt::ZERO; 16]);
    output
}

#[rstest]
#[case::core_upper([LOG_HEIGHT_MAX + 1, 10, 10])]
#[case::core_lower([MVM_LOG_HEIGHT_MIN - 1, 10, 10])]
#[case::chiplets_upper([10, LOG_HEIGHT_MAX + 1, 10])]
#[case::chiplets_lower([10, MVM_LOG_HEIGHT_MIN - 1, 10])]
#[case::eidos_compression_upper([10, 10, LOG_HEIGHT_MAX + 1])]
#[case::eidos_compression_lower([10, 10, MVM_LOG_HEIGHT_MIN - 1])]
fn load_air_context_rejects_out_of_range_height(#[case] heights: [u64; 3]) {
    let test = build_test!(LOAD_AIR_CONTEXT, &[], &heights);
    expect_assert_error_message!(test);
}

#[test]
fn load_air_context_accepts_trace_length_boundaries() {
    execute_load_air_context(MVM_LOG_HEIGHT_MIN, MVM_LOG_HEIGHT_MIN, MVM_LOG_HEIGHT_MIN);
    execute_load_air_context(LOG_HEIGHT_MAX, LOG_HEIGHT_MAX, LOG_HEIGHT_MAX);
}

#[test]
fn load_air_context_rejects_a_non_u32_trace_length() {
    let non_u32 = u64::from(u32::MAX) + 1;
    let test = build_test!(LOAD_AIR_CONTEXT, &[], &[non_u32, 10, 10]);
    assert!(
        test.execute().is_err(),
        "a non-u32 AIR height must be rejected"
    );
}

#[test]
fn load_air_context_stores_shape_and_max_height() {
    let output = execute_load_air_context(8, 10, 9);
    let heights_ptr = stark_constant("LOG_AIR_TRACE_LENGTHS_PTR");
    for (offset, expected) in [8, 10, 9, 16].into_iter().enumerate() {
        assert_eq!(
            read_memory(&output, heights_ptr + offset as u32),
            expected,
            "AIR {offset}"
        );
    }
    assert_eq!(
        read_memory(&output, stark_constant("LOG_TRACE_LENGTH_PTR")),
        16
    );
}

/// Runs `utils::validate_inputs` on the two proof-parameter felts given as advice.
const VALIDATE_INPUTS: &str = "use miden::core::stark::utils
    begin exec.utils::load_proof_parameters exec.utils::validate_inputs end";

#[test]
fn validate_inputs_accepts_query_count_and_difficulty_boundaries() {
    let difficulties = POW_BITS_MAX * ((1 << 24) | (1 << 32) | (1 << 40) | (1 << 48));
    let fri_grinding = POW_BITS_MAX | (POW_BITS_MAX << 55);
    for num_queries in [NUM_QUERIES_MIN, NUM_QUERIES_MAX] {
        let stark_params = 3 | (num_queries << 8) | difficulties;
        build_test!(VALIDATE_INPUTS, &[], &[stark_params, fri_grinding])
            .execute()
            .unwrap_or_else(|err| panic!("num_queries={num_queries} must be accepted: {err}"));
    }
}

#[test]
fn validate_inputs_rejects_noncanonical_or_unsupported_parameters() {
    let base = 3 | (27 << 8);
    let above = POW_BITS_MAX + 1;
    for (stark_params, fri_grinding, reason) in [
        (
            4 | (27 << 8),
            0,
            "unsupported recursive verification blowup",
        ),
        (
            3 | ((NUM_QUERIES_MIN - 1) << 8),
            0,
            "query count below verifier minimum",
        ),
        (
            3 | ((NUM_QUERIES_MAX + 1) << 8),
            0,
            "query count exceeds verifier limit",
        ),
        (base | (above << 24), 0, "invalid auxiliary difficulty"),
        (base | (above << 32), 0, "invalid composition difficulty"),
        (base | (above << 40), 0, "invalid OOD difficulty"),
        (base | (above << 48), 0, "invalid DEEP difficulty"),
        (base | (13 << 56), 0, "invalid FRI schedule tag"),
        (base, 1 << 60, "reserved fri_grinding bits must be zero"),
        (base, 1 << 5, "unused FRI fold slots must be zero"),
        (
            base | (2 << 56),
            1 << 5,
            "unused FRI fold slots must be zero",
        ),
    ] {
        let test = build_test!(VALIDATE_INPUTS, &[], &[stark_params, fri_grinding]);
        expect_assert_error_code_from_msg!(test, reason);
    }
}

#[test]
fn explicit_fold_schedule_must_cover_every_fold() {
    // The one-entry schedule of tag 2, whose entry is zero, against `layers` FRI layers.
    let source = |layers: u64| {
        format!(
            "
            use miden::core::pcs::fri::helper
            use {{FOLD_SCHEDULE_TAG_PTR, NUM_FRI_LAYERS_PTR}} from miden::core::stark::constants
            begin
                push.{layers} mem_store.NUM_FRI_LAYERS_PTR
                push.2 mem_store.FOLD_SCHEDULE_TAG_PTR
                exec.helper::load_fri_layer_commitments
            end
            "
        )
    };
    // One layer is covered: the loop reads its commitment and its zero witness.
    let (covered, uncovered) = (source(1), source(2));
    build_test!(covered.as_str(), &[], &[1, 2, 3, 4, 0])
        .execute()
        .expect("a schedule with one entry per layer must be accepted");
    let test = build_test!(uncovered.as_str(), &[]);
    expect_assert_error_code_from_msg!(test, "FRI schedule does not cover every fold");
}

#[test]
fn init_seed_trace_length_too_large_has_message() {
    // A trace length of 2^32 fails init_seed's u32 range check.
    let source = "
        use {RELATION_DIGEST_PTR, LOG_TRACE_LENGTH_PTR} from miden::core::stark::constants
        use miden::core::stark::random_coin
        use miden::core::stark::utils
        begin
            exec.utils::load_proof_parameters
            exec.utils::validate_inputs
            push.32 mem_store.LOG_TRACE_LENGTH_PTR
            push.0.0.0.0 mem_storew_le.RELATION_DIGEST_PTR dropw
            exec.random_coin::init_seed
        end
    ";
    let test = build_test!(source, &[], &[3 | (27 << 8), 0]);
    expect_assert_error_message!(test);
}

#[test]
fn check_pow_invalid_has_message() {
    // Store query_pow_bits = 16 so check_pow actually exercises the PoW path.
    // Use a valid trace height so init_seed succeeds.
    // The advice nonce (0) will fail the PoW check.
    let source = "
        use miden::core::stark::random_coin
        use miden::core::stark::utils
        use {RELATION_DIGEST_PTR, LOG_TRACE_LENGTH_PTR} from miden::core::stark::constants
        begin
            exec.utils::load_proof_parameters
            exec.utils::validate_inputs
            push.10 mem_store.LOG_TRACE_LENGTH_PTR
            push.0.0.0.0 mem_storew_le.RELATION_DIGEST_PTR dropw
            exec.random_coin::init_seed
            exec.random_coin::check_query_pow
        end
    ";
    let advice_stack = &[3 | (27_u64 << 8), (16 << 55) | 16, 0];
    let test = build_test!(source, &[], advice_stack);
    expect_assert_error_message!(test);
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
        assert_eq!(
            read_memory(&output, heights_ptr + offset as u32),
            expected,
            "AIR {offset}"
        );
    }
}

/// Loading advice into the AIR context must preserve the caller's operand stack.
#[test]
fn vm_wrapper_preserves_the_caller_stack() {
    const SENTINELS: [u64; 8] = [
        16_201, 16_202, 16_203, 16_204, 16_205, 16_206, 16_207, 16_208,
    ];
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
