use alloc::{sync::Arc, vec::Vec};

use miden_assembly::Assembler;
use miden_core::{
    Felt, ZERO,
    mast::error_code_from_msg,
    program::{MIN_STACK_DEPTH, StackInputs},
};
use miden_debug_types::DefaultSourceManager;
use proptest::prelude::*;

use super::{
    op_u32add, op_u32add3, op_u32and, op_u32assert2, op_u32div, op_u32madd, op_u32mul, op_u32split,
    op_u32sub, op_u32xor,
};
use crate::{
    DefaultHost, FastProcessor, Processor, ProcessorError, execution::operations::execute_op,
    fast::NoopTracer, operation::OperationError,
};

// CASTING OPERATIONS
// --------------------------------------------------------------------------------------------

proptest! {
    #[test]
    fn test_op_u32split(a in any::<u64>()) {
        // Stack: [a] with a at top
        let mut processor = FastProcessor::new(StackInputs::new(&[Felt::new_unchecked(a)]).unwrap());
        let mut tracer = NoopTracer;

        let hi = a >> 32;
        let lo = (a as u32) as u64;

        let _ = op_u32split(&mut processor, &mut tracer).unwrap();
        // Output: [lo, hi] - lo on top
        let expected = build_expected(&[lo, hi]);
        prop_assert_eq!(expected, processor.stack_top());
    }

    #[test]
    fn test_op_u32split_preserves_rest_of_stack(a in any::<u64>(), b in any::<u64>()) {
        // Stack: [a, b] with a at top - operation acts on top element (a)
        let mut processor = FastProcessor::new(StackInputs::new(&[Felt::new_unchecked(a), Felt::new_unchecked(b)]).unwrap());
        let mut tracer = NoopTracer;

        let hi = a >> 32;
        let lo = (a as u32) as u64;

        let _ = op_u32split(&mut processor, &mut tracer).unwrap();
        // Output: [lo, hi, b] - lo on top
        let expected = build_expected(&[lo, hi, b]);
        prop_assert_eq!(expected, processor.stack_top());
    }
}

// ASSERT OPERATIONS
// --------------------------------------------------------------------------------------------

proptest! {
    #[test]
    fn test_op_u32assert2(a in any::<u32>(), b in any::<u32>(), c in any::<u32>(), d in any::<u32>()) {
        // Stack: [a, b, c, d] with a at top - assert checks a and b are u32
        let mut processor = FastProcessor::new(StackInputs::new(&[
            Felt::new_unchecked(a as u64),
            Felt::new_unchecked(b as u64),
            Felt::new_unchecked(c as u64),
            Felt::new_unchecked(d as u64),
        ]).unwrap());
        let mut tracer = NoopTracer;

        let _ = op_u32assert2(&mut processor, ZERO, &mut tracer).unwrap();
        let expected = build_expected(&[a as u64, b as u64, c as u64, d as u64]);
        prop_assert_eq!(expected, processor.stack_top());
    }
}

#[test]
fn test_op_u32assert2_both_invalid_with_err_code() {
    // Both values > u32::MAX with a custom err_code: must return U32AssertionFailed
    // carrying the err_code AND the offending values (per bobbinth's review).
    let mut processor = FastProcessor::new(
        StackInputs::new(&[Felt::new_unchecked(4294967296u64), Felt::new_unchecked(4294967297u64)])
            .unwrap(),
    );
    let mut tracer = NoopTracer;
    let err_code = Felt::from_u32(123u32);

    let err = op_u32assert2(&mut processor, err_code, &mut tracer).unwrap_err();
    assert!(
        matches!(
            err,
            OperationError::U32AssertionFailed {
                err_code: c,
                ref invalid_values,
                ..
            } if c == err_code && invalid_values.len() == 2
        ),
        "expected U32AssertionFailed with err_code 123 and 2 invalid values, got: {err:?}"
    );
}

#[test]
fn test_op_u32assert2_both_invalid_no_err_code() {
    // Both values > u32::MAX with err_code=0: must return NotU32Values with both values
    let invalid1 = 4294967296u64; // 2^32
    let invalid2 = 4294967297u64; // 2^32 + 1
    let mut processor = FastProcessor::new(
        StackInputs::new(&[Felt::new_unchecked(invalid1), Felt::new_unchecked(invalid2)]).unwrap(),
    );
    let mut tracer = NoopTracer;

    let err = op_u32assert2(&mut processor, ZERO, &mut tracer).unwrap_err();
    assert!(
        matches!(err, OperationError::NotU32Values { ref values } if values.len() == 2),
        "expected NotU32Values with 2 invalid values"
    );
}

#[test]
fn test_op_u32assert2_second_invalid() {
    // Stack: [valid, invalid] with valid at top - second value > u32::MAX, no err_code
    let mut processor = FastProcessor::new(
        StackInputs::new(&[Felt::new_unchecked(1000u64), Felt::new_unchecked(4294967297u64)])
            .unwrap(),
    );
    let mut tracer = NoopTracer;

    let err = op_u32assert2(&mut processor, ZERO, &mut tracer).unwrap_err();
    assert!(
        matches!(err, OperationError::NotU32Values { .. }),
        "expected NotU32Values when err_code is zero"
    );
}

#[test]
fn test_op_u32assert2_first_invalid() {
    // Stack: [invalid, valid] with invalid at top - first value > u32::MAX, no err_code
    let mut processor = FastProcessor::new(
        StackInputs::new(&[Felt::new_unchecked(4294967296u64), Felt::new_unchecked(2000u64)])
            .unwrap(),
    );
    let mut tracer = NoopTracer;

    let err = op_u32assert2(&mut processor, ZERO, &mut tracer).unwrap_err();
    assert!(
        matches!(err, OperationError::NotU32Values { .. }),
        "expected NotU32Values when err_code is zero"
    );
}

#[test]
fn test_op_u32assert2_err_code_propagates_on_invalid() {
    // err_code and the offending value must appear in U32AssertionFailed
    let mut processor = FastProcessor::new(
        StackInputs::new(&[Felt::new_unchecked(4294967296u64), Felt::new_unchecked(1u64)]).unwrap(),
    );
    let mut tracer = NoopTracer;
    let err_code = Felt::from_u32(42);

    let err = op_u32assert2(&mut processor, err_code, &mut tracer).unwrap_err();
    assert!(
        matches!(
            err,
            OperationError::U32AssertionFailed {
                err_code: c,
                ref invalid_values,
                ..
            } if c == err_code && invalid_values.len() == 1
        ),
        "expected U32AssertionFailed with err_code 42 and 1 invalid value, got: {err:?}"
    );
}

#[test]
fn test_op_u32assert2_valid_inputs_succeed_with_nonzero_err_code() {
    // A non-zero err_code must NOT cause an error when both values are valid u32s
    let mut processor = FastProcessor::new(
        StackInputs::new(&[
            Felt::new_unchecked(1u64),
            Felt::new_unchecked(2u64),
            Felt::new_unchecked(3u64),
            Felt::new_unchecked(4u64),
        ])
        .unwrap(),
    );
    let mut tracer = NoopTracer;

    let result = op_u32assert2(&mut processor, Felt::from_u32(99), &mut tracer);
    assert!(result.is_ok(), "valid u32 inputs must succeed regardless of err_code");
}

// ASSEMBLED PROGRAM TESTS
// --------------------------------------------------------------------------------------------
//
// These tests use the full assembler and ordinary processor execution to verify that
// `.err="..."` lowers to the expected assertion error code.

#[test]
fn u32_operand_errors_survive_serialization_without_changing_program_hashes() {
    use miden_core::{
        program::Program,
        serde::{Deserializable, Serializable},
    };

    const BAD: u64 = 1 << 32;
    let assemble = |body: &str| {
        Assembler::default()
            .assemble_program(
                "program",
                format!(
                    r#"const ERR = "bad operand"
                const LIMIT = 256
                begin {body} end"#
                ),
            )
            .expect("program should assemble")
    };
    for (instruction, inputs, invalid) in [
        ("u32wrapping_add", "4294967296.4294967297", &[BAD + 1, BAD][..]),
        ("u32widening_add3", "4294967296.1.2", &[BAD]),
        ("u32overflowing_sub.1", "4294967296", &[BAD]),
        ("u32widening_mul.8", "4294967296", &[BAD]),
        ("u32widening_madd", "4294967296.4294967297.4294967298", &[BAD + 2, BAD + 1, BAD]),
        ("u32div", "4294967296.2", &[BAD]),
        ("u32mod.2", "4294967296", &[BAD]),
        ("u32divmod", "1.4294967296", &[BAD]),
        ("u32lt.LIMIT", "4294967296", &[BAD]),
        ("u32shr.3", "4294967296", &[BAD]),
        ("u32not", "4294967296", &[BAD]),
        ("u32popcnt", "4294967296", &[BAD]),
    ] {
        let body = format!("push.{inputs} {instruction}");
        let plain = assemble(&body).unwrap_program();
        let package = assemble(&format!("{body}.err=ERR"));
        let debug_info = package.debug_info().unwrap().unwrap();
        let annotated = package.unwrap_program();
        assert_eq!(plain.hash(), annotated.hash(), "{instruction}");
        let program = Program::read_from_bytes(&annotated.to_bytes()).unwrap();
        let context = crate::PackageSourceDebugContext::new_optional(&debug_info, None);
        for source in [None, Some(context)] {
            let err = Processor::new(&program)
                .with_source_context(source)
                .execute()
                .run_sync(&mut DefaultHost::default())
                .unwrap_err();
            let ProcessorError::Operation(OperationError::U32AssertionFailed {
                err_code,
                invalid_values,
                err_msg,
            }) = err.kind()
            else {
                panic!("{instruction}: {err:?}");
            };
            assert_eq!(*err_code, error_code_from_msg("bad operand"));
            assert_eq!(err_msg.as_deref(), source.map(|_| "bad operand"));
            assert_eq!(
                invalid_values.iter().map(Felt::as_canonical_u64).collect::<Vec<_>>(),
                invalid
            );
        }
    }

    let program = assemble(r#"push.1.0 u32div.err="bad operand""#).unwrap_program();
    let err = Processor::new(&program)
        .execute()
        .run_sync(&mut DefaultHost::default())
        .unwrap_err();
    assert!(matches!(err.kind(), ProcessorError::Operation(OperationError::DivideByZero)));
}

#[test]
fn test_op_u32assert2_assembled_err_msg_lookup() {
    let expected_message = "value exceeded u32 range";

    // Compile a program whose `u32assert2.err=...` text lowers to a stable error code.
    // Push 2^32 (invalid) and 1 (valid) so the assertion fails on the first element.
    let source_manager = Arc::new(DefaultSourceManager::default());
    let program = Assembler::new(source_manager)
        .assemble_program(
            "program",
            format!(r#"begin push.4294967296 push.1 u32assert2.err="{expected_message}" end"#),
        )
        .expect("program should assemble")
        .unwrap_program();

    let mut host = DefaultHost::default();
    let exec_err = Processor::new(&program)
        .execute()
        .run_sync(&mut host)
        .expect_err("expected u32 assertion failure");

    // Unwrap the OperationError from the ExecutionError wrapper.
    let op_err = match exec_err.into_kind() {
        ProcessorError::Operation(err) => err,
        other => panic!("expected OperationError, got {other:?}"),
    };

    match op_err {
        OperationError::U32AssertionFailed { err_code, err_msg, ref invalid_values } => {
            assert_eq!(err_code, error_code_from_msg(expected_message));
            assert!(err_msg.is_none(), "package debug text is not carried by MastForest");
            assert!(!invalid_values.is_empty(), "at least one invalid value should be reported");
        },
        other => panic!("expected U32AssertionFailed, got {other:?}"),
    }
}

#[test]
fn test_u32assert_err_wrapper_assembled() {
    let expected_message = "value must fit in u32";

    // `u32assert.err=...` lowers to [Pad, U32assert2(err_code), Drop].
    // Push a value > u32::MAX so the assertion fires.
    let source_manager = Arc::new(DefaultSourceManager::default());
    let program = Assembler::new(source_manager)
        .assemble_program(
            "program",
            format!(r#"begin push.4294967296 u32assert.err="{expected_message}" end"#),
        )
        .expect("program should assemble")
        .unwrap_program();

    let mut host = DefaultHost::default();
    let exec_err = Processor::new(&program)
        .execute()
        .run_sync(&mut host)
        .expect_err("expected u32 assertion failure");

    let op_err = match exec_err.into_kind() {
        ProcessorError::Operation(err) => err,
        other => panic!("expected OperationError, got {other:?}"),
    };
    match op_err {
        OperationError::U32AssertionFailed { err_code, err_msg, ref invalid_values } => {
            assert_eq!(err_code, error_code_from_msg(expected_message));
            assert!(err_msg.is_none(), "package debug text is not carried by MastForest");
            assert!(!invalid_values.is_empty(), "at least one invalid value expected");
        },
        other => panic!("expected U32AssertionFailed, got {other:?}"),
    }
}

#[test]
fn test_u32assertw_err_wrapper_assembled() {
    let expected_message = "word contains non-u32 element";

    // `u32assertw.err=...` lowers to two U32assert2(err_code) ops via `u32assertw`.
    // Push a word where the third element exceeds u32::MAX.
    let source_manager = Arc::new(DefaultSourceManager::default());
    // Stack (top->bottom): 1 2 2^32 4 — element at position 2 is out of range
    let program = Assembler::new(source_manager)
        .assemble_program(
            "program",
            format!(
                r#"begin push.4 push.4294967296 push.2 push.1 u32assertw.err="{expected_message}" end"#
            ),
        )
        .expect("program should assemble")
        .unwrap_program();

    let mut host = DefaultHost::default();
    let exec_err = Processor::new(&program)
        .execute()
        .run_sync(&mut host)
        .expect_err("expected u32 assertion failure");

    let op_err = match exec_err.into_kind() {
        ProcessorError::Operation(err) => err,
        other => panic!("expected OperationError, got {other:?}"),
    };
    match op_err {
        OperationError::U32AssertionFailed { err_code, err_msg, ref invalid_values } => {
            assert_eq!(err_code, error_code_from_msg(expected_message));
            assert!(err_msg.is_none(), "package debug text is not carried by MastForest");
            assert!(!invalid_values.is_empty(), "at least one invalid value expected");
        },
        other => panic!("expected U32AssertionFailed, got {other:?}"),
    }
}

// ARITHMETIC OPERATIONS
// --------------------------------------------------------------------------------------------

proptest! {
    #[test]
    fn test_op_u32add(a in any::<u32>(), b in any::<u32>(), c in any::<u32>(), d in any::<u32>()) {
        // Stack: [a, b, c, d] with a at top - computes a + b
        let mut processor = FastProcessor::new(StackInputs::new(&[
            Felt::new_unchecked(a as u64),
            Felt::new_unchecked(b as u64),
            Felt::new_unchecked(c as u64),
            Felt::new_unchecked(d as u64),
        ]).unwrap());
        let mut tracer = NoopTracer;

        let (result, over) = a.overflowing_add(b);

        let _ = op_u32add(&mut processor, &mut tracer).unwrap();
        // Output: [sum, carry, ...] - sum on top
        let expected = build_expected(&[result as u64, over as u64, c as u64, d as u64]);
        prop_assert_eq!(expected, processor.stack_top());
    }

    #[test]
    fn test_op_u32add3(a in any::<u32>(), b in any::<u32>(), c in any::<u32>(), d in any::<u32>()) {
        // Stack: [a, b, c, d] with a at top - computes a + b + c
        let mut processor = FastProcessor::new(StackInputs::new(&[
            Felt::new_unchecked(a as u64),
            Felt::new_unchecked(b as u64),
            Felt::new_unchecked(c as u64),
            Felt::new_unchecked(d as u64),
        ]).unwrap());
        let mut tracer = NoopTracer;

        let result = (a as u64) + (b as u64) + (c as u64);
        let hi = result >> 32;
        let lo = (result as u32) as u64;

        let _ = op_u32add3(&mut processor, &mut tracer).unwrap();
        // Output: [sum, carry, ...] - sum (lo) on top
        let expected = build_expected(&[lo, hi, d as u64]);
        prop_assert_eq!(expected, processor.stack_top());
    }

    #[test]
    fn test_op_u32sub(a in any::<u32>(), b in any::<u32>(), c in any::<u32>(), d in any::<u32>()) {
        // Stack: [a, b, c, d] with a at top - computes b - a
        let mut processor = FastProcessor::new(StackInputs::new(&[
            Felt::new_unchecked(a as u64),
            Felt::new_unchecked(b as u64),
            Felt::new_unchecked(c as u64),
            Felt::new_unchecked(d as u64),
        ]).unwrap());
        let mut tracer = NoopTracer;

        let (result, under) = b.overflowing_sub(a);

        let _ = op_u32sub(&mut processor, &mut tracer).unwrap();
        let expected = build_expected(&[under as u64, result as u64, c as u64, d as u64]);
        prop_assert_eq!(expected, processor.stack_top());
    }

    #[test]
    fn test_op_u32mul(a in any::<u32>(), b in any::<u32>(), c in any::<u32>(), d in any::<u32>()) {
        // Stack: [a, b, c, d] with a at top - computes a * b
        let mut processor = FastProcessor::new(StackInputs::new(&[
            Felt::new_unchecked(a as u64),
            Felt::new_unchecked(b as u64),
            Felt::new_unchecked(c as u64),
            Felt::new_unchecked(d as u64),
        ]).unwrap());
        let mut tracer = NoopTracer;

        let result = (a as u64) * (b as u64);
        let hi = result >> 32;
        let lo = (result as u32) as u64;

        let _ = op_u32mul(&mut processor, &mut tracer).unwrap();
        // Output: [lo, hi, ...] - lo on top
        let expected = build_expected(&[lo, hi, c as u64, d as u64]);
        prop_assert_eq!(expected, processor.stack_top());
    }

    #[test]
    fn test_op_u32madd(a in any::<u32>(), b in any::<u32>(), c in any::<u32>(), d in any::<u32>()) {
        // Stack: [a, b, c, d] with a at top - computes a * b + c
        let mut processor = FastProcessor::new(StackInputs::new(&[
            Felt::new_unchecked(a as u64),
            Felt::new_unchecked(b as u64),
            Felt::new_unchecked(c as u64),
            Felt::new_unchecked(d as u64),
        ]).unwrap());
        let mut tracer = NoopTracer;

        let result = (a as u64) * (b as u64) + (c as u64);
        let hi = result >> 32;
        let lo = (result as u32) as u64;

        let _ = op_u32madd(&mut processor, &mut tracer).unwrap();
        // Output: [lo, hi, ...] - lo on top
        let expected = build_expected(&[lo, hi, d as u64]);
        prop_assert_eq!(expected, processor.stack_top());
    }

    #[test]
    fn test_op_u32div(a in 1u32..=u32::MAX, b in any::<u32>(), c in any::<u32>(), d in any::<u32>()) {
        // Stack: [a, b, c, d] with a at top - computes b / a
        // a must be non-zero to avoid division by zero
        let mut processor = FastProcessor::new(StackInputs::new(&[
            Felt::new_unchecked(a as u64),
            Felt::new_unchecked(b as u64),
            Felt::new_unchecked(c as u64),
            Felt::new_unchecked(d as u64),
        ]).unwrap());
        let mut tracer = NoopTracer;

        let q = b / a;
        let r = b % a;

        let _ = op_u32div(&mut processor, &mut tracer).unwrap();
        // Output: [remainder, quotient, ...] - remainder on top
        let expected = build_expected(&[r as u64, q as u64, c as u64, d as u64]);
        prop_assert_eq!(expected, processor.stack_top());
    }
}

#[test]
fn test_op_u32div_by_zero() {
    // Stack: [0, 10] with 0 at top - divides 10 by 0
    let mut processor = FastProcessor::new(
        StackInputs::new(&[Felt::new_unchecked(0), Felt::new_unchecked(10)]).unwrap(),
    );
    let mut tracer = NoopTracer;
    let stack_before = processor.stack_top().to_vec();

    let err = op_u32div(&mut processor, &mut tracer).unwrap_err();
    assert!(matches!(err, OperationError::DivideByZero));
    assert_eq!(processor.stack_top(), stack_before);
}

// BITWISE OPERATIONS
// --------------------------------------------------------------------------------------------

proptest! {
    #[test]
    fn test_op_u32and(a in any::<u32>(), b in any::<u32>(), c in any::<u32>(), d in any::<u32>()) {
        // Stack: [a, b, c, d] with a at top - computes a & b
        let mut processor = FastProcessor::new(StackInputs::new(&[
            Felt::new_unchecked(a as u64),
            Felt::new_unchecked(b as u64),
            Felt::new_unchecked(c as u64),
            Felt::new_unchecked(d as u64),
        ]).unwrap());
        let mut tracer = NoopTracer;

        op_u32and(&mut processor, &mut tracer).unwrap();
        let expected = build_expected(&[(a & b) as u64, c as u64, d as u64]);
        prop_assert_eq!(expected, processor.stack_top());
    }

    #[test]
    fn test_op_u32xor(a in any::<u32>(), b in any::<u32>(), c in any::<u32>(), d in any::<u32>()) {
        // Stack: [a, b, c, d] with a at top - computes a ^ b
        let mut processor = FastProcessor::new(StackInputs::new(&[
            Felt::new_unchecked(a as u64),
            Felt::new_unchecked(b as u64),
            Felt::new_unchecked(c as u64),
            Felt::new_unchecked(d as u64),
        ]).unwrap());
        let mut tracer = NoopTracer;

        op_u32xor(&mut processor, &mut tracer).unwrap();
        let expected = build_expected(&[(a ^ b) as u64, c as u64, d as u64]);
        prop_assert_eq!(expected, processor.stack_top());
    }
}

// Minimum stack depth tests
#[test]
fn test_op_u32add3_min_stack() {
    let mut processor = FastProcessor::new(StackInputs::default());
    let mut tracer = NoopTracer;
    assert!(op_u32add3(&mut processor, &mut tracer).is_ok());
}

#[test]
fn test_op_u32madd_min_stack() {
    let mut processor = FastProcessor::new(StackInputs::default());
    let mut tracer = NoopTracer;
    assert!(op_u32madd(&mut processor, &mut tracer).is_ok());
}

#[test]
fn test_op_u32and_min_stack() {
    let mut processor = FastProcessor::new(StackInputs::default());
    let mut tracer = NoopTracer;
    assert!(op_u32and(&mut processor, &mut tracer).is_ok());
}

#[test]
fn test_op_u32xor_min_stack() {
    let mut processor = FastProcessor::new(StackInputs::default());
    let mut tracer = NoopTracer;
    assert!(op_u32xor(&mut processor, &mut tracer).is_ok());
}

// U32CLZ VERIFIER REGRESSIONS
// --------------------------------------------------------------------------------------------

fn run_verify_clz_gadget(n: u32, clz: u32) -> Result<FastProcessor, ProcessorError> {
    use miden_core::operations::Operation::*;

    let mut processor = FastProcessor::new(
        StackInputs::new(&[Felt::new_unchecked(clz as u64), Felt::new_unchecked(n as u64)])
            .unwrap(),
    );
    let mut tracer = NoopTracer;

    let ops = vec![
        // Group 1 from `verify_clz`
        Push(Felt::from_u8(32)),
        Dup1,
        Neg,
        Add,
        // `append_pow2_op` from `crates/assembly/src/instruction/field_ops.rs`
        Push(Felt::from_u8(2)),
        Pad,
        Incr,
        Swap,
        Pad,
        Expacc,
        Expacc,
        Expacc,
        Expacc,
        Expacc,
        Expacc,
        Drop,
        Drop,
        Swap,
        Eqz,
        Assert(ZERO),
        // Group 2 from `verify_clz`
        Push(Felt::from_u8(1)),
        Neg,
        Add,
        Push(Felt::from_u8(2)),
        U32div,
        Drop,
        Dup0,
        Incr,
        Push(Felt::from_u32(u32::MAX)),
        MovUp2,
        Neg,
        Add,
        Dup3,
        Eqz,
        MovDn3,
        MovUp4,
        U32and,
        Dup2,
        Push(Felt::from_u8(32)),
        Eq,
        MovUp4,
        Dup1,
        Eq,
        Assert(ZERO),
        MovDn2,
        Eq,
        Or,
        Assert(ZERO),
    ];

    for op in &ops {
        let _ = execute_op(&mut processor, op, &mut tracer)?;
    }

    Ok(processor)
}

#[test]
fn verify_clz_rejects_incorrect_clz_for_zero_input() {
    let n = 0u32;
    let bad_clz = 31u32;

    assert_ne!(n.leading_zeros(), bad_clz, "sanity: witness must be invalid");
    assert!(run_verify_clz_gadget(n, bad_clz).is_err());
}

#[test]
fn verify_clz_rejects_clz_32_for_nonzero_input() {
    let n = 1u32;
    let bad_clz = 32u32;

    assert_ne!(n.leading_zeros(), bad_clz, "sanity: witness must be invalid");
    assert!(run_verify_clz_gadget(n, bad_clz).is_err());
}

#[test]
fn verify_clz_accepts_zero_with_clz_32() {
    run_verify_clz_gadget(0, 32).expect("gadget should accept valid zero boundary witness");
}

// HELPER FUNCTIONS
// --------------------------------------------------------------------------------------------

/// Builds an expected stack state from the given values.
///
/// The values are provided in "stack order" (top of stack first), and the result is a Vec<Felt>
/// that can be compared with `processor.stack_top()`, where the top of the stack is at the
/// **last** index.
fn build_expected(values: &[u64]) -> Vec<Felt> {
    let mut expected = vec![ZERO; MIN_STACK_DEPTH];
    for (i, &value) in values.iter().enumerate() {
        // In the result, top of stack is at index 15, second at 14, etc.
        expected[15 - i] = Felt::new_unchecked(value);
    }
    expected
}
