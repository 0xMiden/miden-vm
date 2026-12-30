use alloc::vec::Vec;

use miden_core::{
    Felt,
    field::{PrimeCharacteristicRing, QuadFelt},
    operations::opcodes,
};

use super::enforce_main;
use crate::vm::constraints::{
    columns::CoreCols,
    op_flags::{OpFlags, generate_test_row},
    test_utils::ConstraintEvalBuilder,
};

fn eval_stack_arith(
    local: &CoreCols<Felt>,
    next: &CoreCols<Felt>,
    op_flags: &OpFlags<Felt>,
) -> Vec<QuadFelt> {
    let mut builder = ConstraintEvalBuilder::new();
    enforce_main(&mut builder, local, next, op_flags);
    builder.evaluations
}

fn assert_constraints_accept(
    local: &CoreCols<Felt>,
    next: &CoreCols<Felt>,
    op_flags: &OpFlags<Felt>,
    message: &str,
) {
    let evaluations = eval_stack_arith(local, next, op_flags);
    assert!(evaluations.iter().all(|value| *value == QuadFelt::ZERO), "{message}");
}

fn assert_constraints_reject(
    local: &CoreCols<Felt>,
    next: &CoreCols<Felt>,
    op_flags: &OpFlags<Felt>,
    message: &str,
) {
    let evaluations = eval_stack_arith(local, next, op_flags);
    assert!(evaluations.iter().any(|value| *value != QuadFelt::ZERO), "{message}");
}

#[test]
fn u32split_enforces_canonical_outputs_at_the_modulus() {
    // The field modulus is 2^32 * u32::MAX + 1. Both encodings use valid 16-bit limbs.
    let mut local = generate_test_row(opcodes::U32SPLIT as usize);
    let mut next = generate_test_row(0);
    local.stack.top[0] = Felt::NEG_ONE;
    local.decoder.hasher_state[4..6].fill(Felt::from_u16(u16::MAX));
    next.stack.top[1] = Felt::from_u32(u32::MAX);
    let flags = OpFlags::new(&local.decoder, &local.stack, &next.decoder);
    assert_constraints_accept(&local, &next, &flags, "p - 1 is canonical");

    // Increment the low word and its helper together so the split still reconstructs the input.
    local.stack.top[0] = Felt::ZERO;
    local.decoder.hasher_state[2] = Felt::ONE;
    next.stack.top[0] = Felt::ONE;
    assert_constraints_reject(&local, &next, &flags, "p is a noncanonical encoding of zero");
}

// Input and output bounds are enforced by lookups. See processor/src/trace/tests/range.rs.
#[test]
fn stack_arith_rejects_noncanonical_sums_and_products() {
    // 1 + 2^32 * u32::MAX is zero in the field. Both output words fit in u32, but the
    // carry bound or the canonical product constraint must rule out this encoding.
    for opcode in [opcodes::U32ADD, opcodes::U32ADD3, opcodes::U32MUL, opcodes::U32MADD] {
        let mut local = generate_test_row(opcode as usize);
        local.decoder.hasher_state[5] = Felt::from_u16(u16::MAX);
        let mut next = generate_test_row(0);
        next.stack.top[0] = Felt::ONE;
        next.stack.top[1] = Felt::from_u32(u32::MAX);
        let flags = OpFlags::new(&local.decoder, &local.stack, &next.decoder);
        assert_constraints_reject(&local, &next, &flags, "expected a canonical result");
    }
}

#[test]
fn stack_arith_u64_overflowing_add_rejects_forged_low_limb_carry() {
    let mut add_local = generate_test_row(opcodes::U32ADD as usize);
    add_local.stack.top[0] = Felt::ZERO;
    add_local.stack.top[1] = Felt::ZERO;
    add_local.decoder.hasher_state[5] = Felt::ONE;

    let mut add_next = generate_test_row(opcodes::U32ADD3 as usize);
    add_next.stack.top[0] = Felt::ZERO;
    add_next.stack.top[1] = Felt::new_unchecked(1 << 16);
    add_next.stack.top[2] = Felt::ZERO;
    add_next.stack.top[3] = Felt::ZERO;

    let mut add3_local = generate_test_row(opcodes::U32ADD3 as usize);
    add3_local.stack.top[0] = Felt::new_unchecked(1 << 16);
    add3_local.stack.top[1] = Felt::ZERO;
    add3_local.stack.top[2] = Felt::ZERO;
    add3_local.stack.top[3] = Felt::ZERO;
    add3_local.decoder.hasher_state[2] = Felt::ONE;
    add3_local.decoder.hasher_state[4] = Felt::ONE;

    let mut add3_next = generate_test_row(0);
    add3_next.stack.top[0] = Felt::new_unchecked(1 << 16);
    add3_next.stack.top[1] = Felt::ZERO;

    let add_op_flags: OpFlags<Felt> =
        OpFlags::new(&add_local.decoder, &add_local.stack, &add_next.decoder);
    let add3_op_flags: OpFlags<Felt> =
        OpFlags::new(&add3_local.decoder, &add3_local.stack, &add3_next.decoder);

    assert_constraints_reject(
        &add_local,
        &add_next,
        &add_op_flags,
        "expected the forged low-limb carry in u64::overflowing_add to be rejected at U32ADD",
    );
    assert_constraints_accept(
        &add3_local,
        &add3_next,
        &add3_op_flags,
        "expected U32ADD3 to accept honest propagation of a 65536 carry once it is on the stack",
    );
}

/// The identity `100 = 10 * 9 + 10` has 32-bit outputs but is not Euclidean division because the
/// remainder equals the divisor. The remainder-difference binding rejects it.
#[test]
fn stack_arith_u32div_constraints_reject_a_remainder_equal_to_the_divisor() {
    let mut local = generate_test_row(opcodes::U32DIV as usize);
    local.stack.top[0] = Felt::new_unchecked(10);
    local.stack.top[1] = Felt::new_unchecked(100);

    let mut next = generate_test_row(0);
    next.stack.top[0] = Felt::new_unchecked(10);
    next.stack.top[1] = Felt::new_unchecked(9);

    let op_flags: OpFlags<Felt> = OpFlags::new(&local.decoder, &local.stack, &next.decoder);
    assert_eq!(op_flags.u32div(), Felt::ONE);

    assert_constraints_reject(
        &local,
        &next,
        &op_flags,
        "expected the remainder-difference binding to reject a remainder equal to the divisor",
    );
}
