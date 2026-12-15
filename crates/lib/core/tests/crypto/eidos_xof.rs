//! Compare two consecutive MASM squeezes with the native EIDOS-XOF stream.

use miden_core::{
    Felt, Word, advice::AdviceStack, mast::error_code_from_msg, utils::bytes_to_packed_u32_elements,
};
use miden_crypto::{
    eidos_domain_registry,
    hash::eidos::{
        Custom, DomainVersion, Eidos, EidosDomain, namespace,
        xof::{BLOCK_BYTES, OUTPUT_BLOCK_BYTES, eidos_xof},
    },
};
use miden_processor::{ExecutionError, ExecutionOutput, ProcessorError, operation::OperationError};
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{Rng, SeedableRng},
};

use crate::precompiles::helpers::read_memory_felts;

eidos_domain_registry! {
    registry TestDomains {
        namespace: namespace::MIDEN_CRYPTO;
        domains: {
            TEST: TestDomain {
                local_id: 0xffff,
                version: DomainVersion::numbered(1),
                encoding: Custom,
                description: "EIDOS-XOF tests.",
                schema: "EIDOS-XOF; param0 = input length in bytes; param1 = 0; param2 = 0",
            }
        }
    }
}

const INPUT: u32 = 1024;
const OUTPUT: u32 = 4096;
/// Limbs in one output block.
const OUTPUT_BLOCK_LIMBS: u32 = (OUTPUT_BLOCK_BYTES / 4) as u32;
/// The caller's stack below the arguments, which the procedures must leave as they found it.
const CALLER_STACK: [u64; 9] = [101, 102, 103, 104, 105, 106, 107, 108, 109];
/// Limbs checked on each side of the output, which must stay zero.
const GUARD_LIMBS: u32 = 8;
/// The number of blocks in a stream, also the index returned at its end.
const STREAM_BLOCKS: u64 = 1 << 32;
const ERR_PAST_STREAM_END: &str = "EIDOS-XOF blocks run past the end of the stream";

#[test]
fn eidos_xof_writes_the_native_output() {
    let input_lengths = [0, 1, 3, 4, 5, 31, 32, 33, 63, 64, 65, 100, 200];
    for (salt, length) in input_lengths.into_iter().enumerate() {
        let input = input_of_length(length, salt as u64);
        check(&input, 0, 1, 1, &native_output(&input, 0, 2));
    }
    let input = input_of_length(33, 99);
    for (counter, first, second) in
        [(0, 0, 0), (0, 0, 1), (0, 1, 0), (0, 2, 3), (3, 1, 2), (3, 4, 0)]
    {
        let expected = native_output(&input, counter, first + second);
        check(&input, counter.into(), first, second, &expected);
    }
}

#[test]
fn eidos_xof_writes_the_last_block_and_marks_the_end() {
    let input = input_of_length(33, 7);
    // Check the direct block calculation against the streaming API before using it
    // to check the last block without generating the rest of the stream.
    for index in 0..3 {
        let expected = native_output(&input, index, 1);
        assert_eq!(native_block(&input, index).as_slice(), expected, "block {index}");
    }
    let last = u32::MAX;
    // A zero-length squeeze at the end must preserve both the seed and the index.
    check(&input, last.into(), 1, 0, &native_block(&input, last));
    let expected = [native_block(&input, last - 1), native_block(&input, last)].concat();
    check(&input, u64::from(last - 1), 1, 1, &expected);
}

/// Require the procedure's own assertion, since the processor can also reject invalid operands.
#[test]
fn eidos_xof_refuses_blocks_past_the_end() {
    let input = input_of_length(33, 7);
    let p_minus_1 = Felt::ORDER - 1;
    let code = error_code_from_msg(ERR_PAST_STREAM_END);
    for (counter, first, second, assertion) in [
        (STREAM_BLOCKS - 1, 2, 0, Assertion::Range),
        (STREAM_BLOCKS, 1, 0, Assertion::Range),
        // Resume after the first call exhausted the stream.
        (STREAM_BLOCKS - 1, 1, 1, Assertion::Range),
        (STREAM_BLOCKS + 1, 0, 0, Assertion::U32),
        // The block count must itself fit in a u32, even if the range ends at 2^32.
        (0, 0, STREAM_BLOCKS, Assertion::U32),
        // (p - 1) + 2 wraps to 1 in the field.
        (p_minus_1, 2, 0, Assertion::U32),
    ] {
        let err = run(&input, counter, first, second).expect_err("a refused range");
        let case = format!("blocks {counter} + {first} + {second}");
        let refused_by =
            match err.kind() {
                ProcessorError::Operation(OperationError::FailedAssertion { err_code, .. })
                    if *err_code == code =>
                {
                    Assertion::Range
                },
                ProcessorError::Operation(OperationError::U32AssertionFailed {
                    err_code, ..
                }) if *err_code == code => Assertion::U32,
                _ => panic!("{case}: {err:?}"),
            };
        assert_eq!(refused_by, assertion, "{case}");
    }
}

#[derive(Debug, PartialEq)]
enum Assertion {
    /// `assertz` on the carry and the low limb of the sum.
    Range,
    /// `u32assert2` on the index and the number of blocks.
    U32,
}

fn check(input: &[u8], counter: u64, first: u32, second: u32, expected: &[Felt]) {
    let output = run(input, counter, first, second.into()).expect("an accepted run");
    let case = format!("input of {} bytes, blocks {counter} + {first} + {second}", input.len());

    assert!(output.advice.stack().is_empty(), "{case}: advice left unread");
    let blocks = first + second;
    let mut expected_stack = [0; 16];
    let seed: [u64; 4] = native_seed(input).into();
    expected_stack[..4].copy_from_slice(&seed);
    expected_stack[4] = counter + u64::from(blocks);
    expected_stack[5..5 + CALLER_STACK.len()].copy_from_slice(&CALLER_STACK);
    assert_eq!(
        output.stack.map(|value| value.as_canonical_u64()),
        expected_stack,
        "{case}: the stack"
    );

    let original = input_limbs(input);
    assert_eq!(read_memory_felts(&output, INPUT, original.len()), original, "{case}: input");

    let mut guarded = vec![Felt::ZERO; GUARD_LIMBS as usize];
    guarded.extend_from_slice(expected);
    guarded.extend([Felt::ZERO; GUARD_LIMBS as usize]);
    let region = read_memory_felts(
        &output,
        OUTPUT - GUARD_LIMBS,
        (OUTPUT_BLOCK_LIMBS * blocks + 2 * GUARD_LIMBS) as usize,
    );
    assert_eq!(region, guarded, "{case}: the output");
}

/// Pass the seed and counter returned by the first squeeze directly to the second.
fn run(
    input: &[u8],
    counter: u64,
    first: u32,
    second: u64,
) -> Result<ExecutionOutput, ExecutionError> {
    let source = format!(
        "
use miden::core::crypto::hashes::eidos_xof

begin
    # => [domain, input_len, chunks, counter, first, second_ptr, second, ...]
    movup.2 push.{INPUT} padw padw padw
    # => [0(12), input_ptr, chunks, domain, input_len, counter, first, second_ptr, second, ...]
    push.1
    while.true
        adv_pipe
        movup.13 sub.1 dup movdn.14 neq.0
    end
    dropw dropw dropw drop drop
    # => [domain, input_len, counter, first, second_ptr, second, ...]
    push.{INPUT} swap
    exec.eidos_xof::absorb
    # => [SEED(4), counter, first, second_ptr, second, ...]
    push.{OUTPUT} movdn.5
    exec.eidos_xof::squeeze
    # => [SEED(4), counter + first, second_ptr, second, ...]
    exec.eidos_xof::squeeze
    # => [SEED(4), counter + first + second, ...]
end
"
    );
    let chunks = input.len().div_ceil(BLOCK_BYTES).max(1) as u64;
    let arguments = [
        u64::from(TestDomain::TAG.as_u32()),
        input.len() as u64,
        chunks,
        counter,
        first.into(),
        (OUTPUT + OUTPUT_BLOCK_LIMBS * first).into(),
        second,
    ];
    let inputs: Vec<u64> = arguments.into_iter().chain(CALLER_STACK).collect();
    let advice = AdviceStack::from(input_limbs(input));
    build_test!(&source, &inputs, advice)
        .execute_for_output()
        .map(|(output, _)| output)
}

fn native_output(input: &[u8], counter: u32, blocks: u32) -> Vec<Felt> {
    let bytes = eidos_xof(TEST, input, OUTPUT_BLOCK_BYTES * (counter + blocks) as usize);
    bytes_to_packed_u32_elements(&bytes[OUTPUT_BLOCK_BYTES * counter as usize..])
}

fn native_seed(input: &[u8]) -> Word {
    let initial = Eidos::init_chaining_word(TEST, input.len() as u32);
    input_limbs(input)
        .as_chunks::<8>()
        .0
        .iter()
        .copied()
        .fold(initial, Eidos::compress)
}

fn native_block(input: &[u8], index: u32) -> [Felt; 16] {
    let mut counter_block = [Felt::ZERO; 8];
    counter_block[0] = Felt::from_u32(index);
    Eidos::compress_xof(native_seed(input), counter_block)
}

fn input_limbs(input: &[u8]) -> Vec<Felt> {
    let mut limbs = bytes_to_packed_u32_elements(input);
    limbs.resize(input.len().div_ceil(BLOCK_BYTES).max(1) * 8, Felt::ZERO);
    limbs
}

fn input_of_length(length: usize, seed: u64) -> Vec<u8> {
    let mut input = vec![0; length];
    ChaCha20Rng::seed_from_u64(seed).fill_bytes(&mut input);
    input
}
