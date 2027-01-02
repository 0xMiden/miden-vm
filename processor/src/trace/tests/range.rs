//! Range-check bus tests.
//!
//! Verifies `RangeMsg` interactions from u32, Merkle, memory and ACE operations. [`InteractionLog`]
//! collects messages across every Eidos AIR and auxiliary column, so the tests do not depend on
//! the current width-neutral packing.

use alloc::vec::Vec;
use core::{borrow::BorrowMut, mem::size_of};

use miden_ace::instruction::{Op, encode_instruction};
use miden_air_definitions::vm::{
    AceCols, ControllerCols, CoreCols, MemoryCols, VmTrace,
    logup::{AceWireMsg, HasherMsg, RangeMsg, StackOverflowMsg},
    trace::{
        MainTrace, RowIndex,
        and8_lookup::{NUM_AND8_LOOKUP_COLS, RANGE_CHECK_LOOKUP_COL},
        chiplets::{
            NUM_ACE_SELECTORS, NUM_MEMORY_SELECTORS,
            ace::{ACE_CHIPLET_NUM_COLS, MAX_EVAL_CIRCUIT_WIRES},
            hasher::{
                CONTROLLER_ROWS_PER_HASHER_OP_FELT, MAX_MERKLE_DEPTH, MERKLE_DEPTH_RANGE_SCALE,
            },
            memory::TRACE_WIDTH as MEMORY_WIDTH,
        },
    },
};
use miden_core::{
    Felt, Word, ZERO,
    advice::AdviceInputs,
    crypto::{
        hash::Eidos,
        merkle::{MerklePath, MerkleStore, SimpleSmt},
    },
    field::{Field, PrimeCharacteristicRing, PrimeField64},
    operations::{Operation, opcodes},
    utils::{Matrix, RowMajorMatrix},
};
use miden_stark::lookup::LookupMessage;
use miden_utils_testing::{stack, stack_inputs_from_ints};

use super::{
    build_trace_from_ops, build_trace_from_ops_with_inputs,
    lookup_harness::{Expectations, InteractionLog},
};

const CONTROLLER_WIDTH: usize = size_of::<ControllerCols<u8>>();
// The Eidos controller overlay follows the top-level chiplet selector.
const CONTROLLER_OFFSET: usize = 1;

/// Two zero inputs (IDs 5, 4) followed by four subtractions (IDs 3 through 0). The first
/// instruction uses the immediately preceding wire twice, so both gaps are zero.
fn ace_trace() -> VmTrace {
    let first = encode_instruction(4, 4, Op::Sub).unwrap();
    let other = encode_instruction(5, 5, Op::Sub).unwrap();
    build_trace_from_ops_with_inputs(
        vec![
            Operation::AdvPopW,
            Operation::Push(Felt::from_u8(4)),
            Operation::MStoreW,
            Operation::Drop,
            Operation::Drop,
            Operation::Drop,
            Operation::Drop,
            Operation::EvalCircuit,
        ],
        stack_inputs_from_ints([0, 0, 0, 0, 0, 2, 4]),
        AdviceInputs::default().with_stack(vec![first, other, other, other].into()),
    )
}

#[test]
fn ace_range_checks_wire_count_and_both_operands() {
    let trace = ace_trace();
    miden_vm_stark::debug::check_constraints(&trace);
    let main = trace.main_trace();
    let start = (0..main.chiplets_height()).find(|&i| main.is_ace_row(i.into())).unwrap();
    let log = InteractionLog::new(&trace);
    let mut expected = Expectations::new(&log);
    expected.remove(
        start,
        &RangeMsg {
            value: Felt::from_u32(MAX_EVAL_CIRCUIT_WIRES - 6),
        },
    );
    for (i, gap) in [0, 2, 3, 4].into_iter().enumerate() {
        let msg = RangeMsg { value: Felt::from_u16(gap) };
        expected.remove(start + 1 + i, &msg).remove(start + 1 + i, &msg);
    }
    log.assert_contains(&expected);

    // Probe the first-row lookup directly, bypassing the processor's allocation limit.
    let (core, mut chiplets, eidos, and8) = main.clone().into_air_matrices();
    let offset = start * chiplets.width() + NUM_ACE_SELECTORS;
    for (wires, value) in
        [(MAX_EVAL_CIRCUIT_WIRES, ZERO), (MAX_EVAL_CIRCUIT_WIRES + 1, Felt::NEG_ONE)]
    {
        let ace: &mut AceCols<Felt> =
            chiplets.values[offset..offset + ACE_CHIPLET_NUM_COLS].borrow_mut();
        ace.id_0 = Felt::from_u32(wires - 1);
        let log = InteractionLog::from_air_matrices(&core, &chiplets, &eidos, &and8);
        let capacity = RangeMsg { value };
        log.assert_contains(Expectations::new(&log).remove(start, &capacity));
        if wires > MAX_EVAL_CIRCUIT_WIRES {
            assert_eq!(log.net_multiplicity(&capacity), -Felt::ONE);
        }
    }
}

#[test]
fn ace_rejects_self_and_forward_references_even_when_wiring_balances() {
    let trace = ace_trace();
    let main = trace.main_trace();
    let store = find_op_row(main, opcodes::MSTOREW);
    let eval = find_op_row(main, opcodes::EVALCIRCUIT);
    for (left, right, target, gap) in [(3, 4, 3, -Felt::ONE), (4, 2, 2, -Felt::TWO)] {
        let (mut core, mut chiplets, eidos, mut and8) = main.clone().into_air_matrices();
        // Change the advice-supplied first instruction throughout the stack and memory.
        let gate = encode_instruction(left, right, Op::Sub).unwrap();
        set_stack_element(&mut core, store - 1, 0, gate);
        set_stack_element(&mut core, store, 1, gate);
        set_stack_element(&mut core, store + 1, 0, gate);
        for (i, row) in chiplets.values.chunks_exact_mut(chiplets.width).enumerate() {
            if main.is_memory_row(i.into()) {
                let mem: &mut MemoryCols<Felt> =
                    row[NUM_MEMORY_SELECTORS..][..MEMORY_WIDTH].borrow_mut();
                if mem.word_addr == Felt::from_u8(4) {
                    mem.values[0] = gate;
                }
            } else if main.is_ace_row(i.into()) {
                let ace: &mut AceCols<Felt> =
                    row[NUM_ACE_SELECTORS..][..ACE_CHIPLET_NUM_COLS].borrow_mut();
                // All values stay zero. Transfer one use of wire 4 to the new operand.
                if ace.s_start == Felt::ONE {
                    ace.read_mut().m_1 -= Felt::ONE;
                }
                if ace.id_0 == Felt::from_u8(3) {
                    ace.id_1 = Felt::from_u32(left);
                    ace.eval_mut().id_2 = Felt::from_u32(right);
                }
                if ace.id_0 == Felt::from_u32(target) {
                    ace.eval_mut().m_0 += Felt::ONE;
                }
            }
        }
        // Retire the old zero gap. The replacement gap has no row in the range table.
        and8.values[RANGE_CHECK_LOOKUP_COL] -= Felt::ONE;
        let log = InteractionLog::from_air_matrices(&core, &chiplets, &eidos, &and8);
        for id in [4, target] {
            let wire = AceWireMsg {
                clk: main.clk(eval),
                ctx: main.ctx(eval),
                id: Felt::from_u32(id),
                v0: ZERO,
                v1: ZERO,
            };
            assert_eq!(log.net_multiplicity(&wire), ZERO);
        }
        assert_eq!(log.net_multiplicity(&RangeMsg { value: gap }), -Felt::ONE);
        super::lookup::assert_trace_constraints_reject(&trace, core, chiplets, eidos, and8);
    }
}

/// Both inputs and outputs of 1 + 255 = 256 contribute a limb pair, including five zeroes.
#[test]
fn u32_stack_op_emits_range_check_removes() {
    let trace = build_trace_from_ops(vec![Operation::U32add], &[1, 255]);
    let log = InteractionLog::new(&trace);
    let row = find_op_row(trace.main_trace(), opcodes::U32ADD);
    let mut expected = Expectations::new(&log);
    for limb in [1, 0, 255, 0, 256, 0, 0, 0] {
        let msg = RangeMsg { value: Felt::from_u16(limb) };
        expected.remove(usize::from(row), &msg);
        assert_eq!(log.net_multiplicity(&msg), ZERO);
    }
    log.assert_contains(&expected);
}

#[test]
fn u32_arithmetic_accepts_boundary_operands() {
    use Operation::*;
    const MAX: u64 = u32::MAX as u64;
    // Check exact unpadded row counts as well as the padded heights against a single no-op.
    let single_op = *build_trace_from_ops(vec![Noop], &[]).trace_len_summary();
    for (op, inputs) in [
        (U32add, [MAX, MAX]),
        (U32sub, [MAX, 0]),
        (U32mul, [MAX, MAX]),
        (U32div, [1, MAX]),
        (U32div, [MAX, 0]),
    ] {
        let trace = build_trace_from_ops(vec![op], &inputs);
        assert_eq!(*trace.trace_len_summary(), single_op, "{op:?}");
        miden_vm_stark::debug::check_constraints(&trace);
    }

    // Carry 2 for ADD3 and product p - 1 for MADD. Dup0 forces a simultaneous overflow pop.
    let with_pop = *build_trace_from_ops(vec![Dup0, Drop], &[MAX; 16]).trace_len_summary();
    for op in [U32add3, U32madd] {
        for (ops, expected) in [(vec![op], single_op), (vec![Dup0, op], with_pop)] {
            let trace = build_trace_from_ops(ops, &[MAX; 16]);
            assert_eq!(*trace.trace_len_summary(), expected, "{op:?}");
            miden_vm_stark::debug::check_constraints(&trace);
        }
    }
}

#[test]
fn ternary_u32_operands_with_and_without_an_overflow_pop() {
    use Operation::*;
    let mut stack = [0; 16];
    stack[..3].copy_from_slice(&[0x0001_0004, 0x0002_0005, 0x0003_0006]);
    stack[14] = 7;
    stack[15] = 8;

    for op in [U32add3, U32madd] {
        for with_pop in [false, true] {
            // Dup2 changes [a, b, c] to [c, a, b, c] and spills 8, leaving 7 at the bottom.
            let (ops, highs) = if with_pop {
                (vec![Dup2, op], [3, 1, 2])
            } else {
                (vec![op], [1, 2, 3])
            };
            let trace = build_trace_from_ops(ops, &stack);
            let main = trace.main_trace();
            let row = find_op_row(main, op.op_code());
            assert_eq!(main.is_non_empty_overflow(row), with_pop);
            assert_eq!([0, 1, 5].map(|i| main.helper_register(i, row)), highs.map(Felt::from_u16));

            if with_pop {
                assert_eq!(main.stack_element(15, row), Felt::from_u8(7));
                assert_eq!(main.stack_element(15, row + 1), Felt::from_u8(8));
                let log = InteractionLog::new(&trace);
                let mut expected = Expectations::new(&log);
                let pop = StackOverflowMsg {
                    clk: main.clk(find_op_row(main, opcodes::DUP2)),
                    val: Felt::from_u8(8),
                    prev: ZERO,
                };
                expected.remove(row.as_usize(), &pop);
                log.assert_contains(&expected);
            }
            super::lookup::assert_global_lookup_balance(&trace);
        }
    }
}

#[test]
fn u32_arithmetic_checks_replacement_words() {
    use Operation::*;
    const B: u64 = 1 << 32;
    const P: u64 = Felt::ORDER_U64;
    let q = ((100 + 2 * u128::from(P)) / 3) as u64;

    // All replacements satisfy the arithmetic equation over the field.
    for (op, inputs, outputs) in [
        // Valid replacements must pass with the updated range counts.
        (U32add, &[B - 1, 2][..], [1, 1]),
        (U32sub, &[3, 1], [1, B - 2]),
        (U32mul, &[1 << 16, 1 << 16], [0, 1]),
        (U32div, &[7, 100], [2, 14]),
        (U32add3, &[2, 3, 4], [9, 0]),
        (U32madd, &[2, 3, 4], [10, 0]),
        // Exactly one input or output is outside the u32 range.
        (U32add, &[P - 1, 1], [0, 0]),
        (U32add, &[0, B], [0, 1]),
        (U32sub, &[B, 1], [1, 1]),
        (U32sub, &[12289, P - 1], [1, B - 12290]),
        (U32mul, &[B, 0], [0, 0]),
        (U32mul, &[1 << 25, B + 1], [1 << 25, 1 << 25]),
        (U32div, &[B, 0], [0, 0]),
        (U32div, &[8, B + 1], [1, 1 << 29]),
        (U32add3, &[B, 0, 0], [0, 1]),
        (U32add3, &[0, B, 0], [0, 1]),
        (U32add3, &[0, 0, B], [0, 1]),
        (U32madd, &[B, 0, 0], [0, 0]),
        (U32madd, &[0, B, 0], [0, 0]),
        (U32madd, &[0, 0, B], [0, 1]),
        (U32div, &[12289, 100], [P - 12189, 1]),
        (U32div, &[3, 100], [0, q]),
    ] {
        // Surround the operation with advice reads so changing the stack words preserves
        // both adjacent transitions and the public stack. Exercise both ternary batches.
        let mut ops = vec![AdvPopW, op, AdvPopW];
        if op == U32madd {
            ops.insert(0, Dup0);
        }
        let advice = AdviceInputs::default().with_stack(vec![Felt::ONE; 8].into());
        let trace = build_trace_from_ops_with_inputs(ops, Default::default(), advice);
        let main = trace.main_trace();
        let row = find_op_row(main, op.op_code());
        let invalid = inputs.iter().chain(&outputs).copied().find(|&x| x >= B);

        // For an out-of-range word, test each lookup separately. First put the whole word
        // in the low limb, then split it at bit 16 so only the high limb is out of range.
        for invalid_high in [0].into_iter().chain(invalid.map(|x| x >> 16)) {
            let (mut core, chiplets, eidos, mut and8) = main.clone().into_air_matrices();
            let mut replace_word = |old: Felt, x: u64| {
                let hi = if x < B { x >> 16 } else { invalid_high };
                let limbs = [x - (hi << 16), hi];
                replace_range_checks(&mut and8, old, limbs);
                limbs.map(Felt::new_unchecked)
            };
            for (i, &x) in inputs.iter().enumerate() {
                let [_, hi] = replace_word(main.stack_element(i, row), x);
                set_stack_element(&mut core, row, i, Felt::new_unchecked(x));
                set_helper_register(&mut core, row, [0, 1, 5][i], hi);
            }
            for (i, x) in outputs.into_iter().enumerate() {
                let [_, hi] = replace_word(main.stack_element(i, row + 1), x);
                set_stack_element(&mut core, row + 1, i, Felt::new_unchecked(x));
                set_helper_register(&mut core, row, i + 2, hi);
            }
            if matches!(op, U32mul | U32madd) {
                let diff = Felt::new_unchecked(B - 1 - outputs[1]);
                set_helper_register(&mut core, row, 4, diff.inverse());
            } else if op == U32div {
                let diff =
                    Felt::new_unchecked(inputs[0]) - Felt::new_unchecked(outputs[0]) - Felt::ONE;
                let old_diff =
                    main.stack_element(0, row) - main.stack_element(0, row + 1) - Felt::ONE;
                let [lo, hi] = replace_word(old_diff, diff.as_canonical_u64());
                set_helper_register(&mut core, row, 4, lo);
                set_helper_register(&mut core, row, 5, hi);
            }

            if let Some(x) = invalid {
                let unmatched = if invalid_high == 0 { x } else { invalid_high };
                let msg = RangeMsg { value: Felt::new_unchecked(unmatched) };
                // A stale count for any valid limb would also cause the trace to fail.
                let (challenges, delta) =
                    super::lookup::lookup_delta(&trace, &core, &chiplets, &eidos, &and8);
                let expected =
                    std::collections::HashMap::from([(msg.encode(&challenges), -Felt::ONE)]);
                assert_eq!(delta, expected, "{op:?} {inputs:?} high={invalid_high}");
            }
            let matrices = [core, chiplets, eidos, and8];
            assert_eq!(
                super::lookup::trace_constraints_hold(&trace, matrices),
                invalid.is_none(),
                "{op:?} {inputs:?} -> {outputs:?}, invalid_high={invalid_high}"
            );
        }
    }
}

/// MPVERIFY at depth 1 and MRUPDATE at the supported maximum depth exercise both opcode gates and
/// both accepted endpoints. Besides checking the request interactions, this verifies that execution
/// replay adds both values to the range-check table with the expected multiplicities.
#[test]
fn merkle_ops_emit_depth_range_checks_at_accepted_boundaries() {
    let mpverify_trace = build_mpverify_trace::<1>(0);
    assert_merkle_depth_range_checks(&mpverify_trace, opcodes::MPVERIFY, 1);

    let mrupdate_trace = build_mrupdate_trace::<MAX_MERKLE_DEPTH>(0);
    assert_merkle_depth_range_checks(&mrupdate_trace, opcodes::MRUPDATE, MAX_MERKLE_DEPTH.into());
}

/// Checks honest helper witnesses at the small and maximum-depth boundaries, including the two
/// largest canonical field representatives and both Merkle opcodes. The five index-witness range
/// requests are intentionally split across three existing Core lookup columns; this test is
/// column-blind and therefore pins their semantic multiset rather than their physical placement.
#[test]
fn merkle_index_helpers_are_constrained_and_range_checked() {
    miden_vm_stark::debug::check_constraints(&build_mpverify_trace::<1>(1));
    miden_vm_stark::debug::check_constraints(&build_mpverify_trace::<MAX_MERKLE_DEPTH>(
        Felt::ORDER_U64 - 2,
    ));
    miden_vm_stark::debug::check_constraints(&build_mpverify_trace::<MAX_MERKLE_DEPTH>(
        Felt::ORDER_U64 - 1,
    ));
    miden_vm_stark::debug::check_constraints(&build_mrupdate_trace::<MAX_MERKLE_DEPTH>(
        Felt::ORDER_U64 - 1,
    ));

    let trace = build_mpverify_trace::<MAX_MERKLE_DEPTH>(0);
    miden_vm_stark::debug::check_constraints(&trace);
    assert_merkle_index_range_checks(&trace, opcodes::MPVERIFY);

    let trace = build_mrupdate_trace::<MAX_MERKLE_DEPTH>(0);
    miden_vm_stark::debug::check_constraints(&trace);
    assert_merkle_index_range_checks(&trace, opcodes::MRUPDATE);

    // A helper-limb mutation is rejected by the gated reconstruction equation (and also leaves an
    // unmatched range request). This mutation touches no controller row.
    let main = trace.main_trace();
    let op_row = find_op_row(main, opcodes::MRUPDATE);
    let (mut core, chiplets, eidos_compression, and8) = main.clone().into_air_matrices();
    let changed = main.helper_register(2, op_row) + Felt::ONE;
    set_helper_register(&mut core, op_row, 2, changed);
    super::lookup::assert_trace_constraints_reject(&trace, core, chiplets, eidos_compression, and8);
}

/// Replaces all 64 controller direction bits by the bits of `index + Q`, while keeping the Core
/// helper bit honest. Equal siblings make the Merkle hash invariant under every left/right swap,
/// so the otherwise-valid controller alias is rejected specifically by the typed Merkle-init bus
/// that binds its derived first bit to helper `b`.
#[test]
fn merkle_init_bus_binds_the_first_direction_bit() {
    const INDEX: u64 = 1_000;

    let trace = build_equal_sibling_mpverify_trace(INDEX);
    miden_vm_stark::debug::check_constraints(&trace);
    let main = trace.main_trace();
    let op_row = find_op_row(main, opcodes::MPVERIFY);
    let helper_addr = main.helper_register(0, op_row);
    let honest_bit = main.helper_register(1, op_row);
    let word = core::array::from_fn(|i| main.stack_element(i, op_row));
    let honest_message =
        HasherMsg::merkle_verify_init(helper_addr, Felt::new_unchecked(INDEX), honest_bit, word);

    let (core, mut chiplets, eidos_compression, and8) = main.clone().into_air_matrices();
    let alias = INDEX + Felt::ORDER_U64;
    set_mpverify_controller_indices(main, &mut chiplets, alias);

    let log = InteractionLog::from_air_matrices(&core, &chiplets, &eidos_compression, &and8);
    assert_eq!(
        log.net_multiplicity(&honest_message),
        -Felt::ONE,
        "the honest Core init must be left unmatched by the aliased controller bit"
    );
    super::lookup::assert_trace_constraints_reject(&trace, core, chiplets, eidos_compression, and8);
}

/// Completes the `index + Q` controller alias with helper values that satisfy
/// `n + b + 2*y = Q - 1` in the field. The required integer lift has `y >= 2^63`, so the emitted
/// `2*y3` request lies outside the 16-bit table and the otherwise-consistent alias is rejected.
#[test]
fn merkle_index_alias_emits_out_of_range_doubled_top_limb() {
    const INDEX: u64 = 1_000;

    let trace = build_equal_sibling_mpverify_trace(INDEX);
    let main = trace.main_trace();
    let op_row = find_op_row(main, opcodes::MPVERIFY);
    let alias = INDEX + Felt::ORDER_U64;
    let alias_bit = alias & 1;
    let alias_y =
        ((u128::from(Felt::ORDER_U64) * 2 - 1 - u128::from(INDEX) - alias_bit as u128) / 2) as u64;
    let limbs = split_u64_into_u16_limbs(alias_y);
    assert!(limbs[3] >= 1 << 15, "alias witness must violate y < 2^63");

    let (mut core, mut chiplets, eidos_compression, and8) = main.clone().into_air_matrices();
    set_mpverify_controller_indices(main, &mut chiplets, alias);
    set_helper_register(&mut core, op_row, 1, Felt::new_unchecked(alias_bit));
    for (i, limb) in limbs.into_iter().enumerate() {
        set_helper_register(&mut core, op_row, i + 2, Felt::from_u16(limb));
    }

    let y = reconstruct_u64_limbs(limbs.map(Felt::from_u16));
    assert_eq!(
        Felt::new_unchecked(INDEX) + Felt::new_unchecked(alias_bit) + y.double(),
        Felt::NEG_ONE,
        "the aliased helper must satisfy the local field equation"
    );

    let doubled_top = Felt::from_u16(limbs[3]).double();
    assert!(doubled_top.as_canonical_u64() >= 1 << 16);
    let message = RangeMsg { value: doubled_top };
    let log = InteractionLog::from_air_matrices(&core, &chiplets, &eidos_compression, &and8);
    let mut expected = Expectations::new(&log);
    expected.remove(usize::from(op_row), &message);
    log.assert_contains(&expected);
    assert_eq!(log.net_multiplicity(&message), -Felt::ONE);

    super::lookup::assert_trace_constraints_reject(&trace, core, chiplets, eidos_compression, and8);
}

/// Mutate a real maximum-depth MPVERIFY row and verify that the forged value drives both the range
/// requests and the hasher return address. The honest tables cannot balance either request.
#[test]
fn forged_merkle_depths_emit_unbalanced_lookup_requests() {
    let trace = build_mpverify_trace::<MAX_MERKLE_DEPTH>(0);

    let main = trace.main_trace();
    let op_row = find_op_row(main, opcodes::MPVERIFY);
    let helper0 = main.helper_register(0, op_row);
    let root = core::array::from_fn(|i| main.stack_element(6 + i, op_row));
    let (honest_core, chip_matrix, eidos_compression_matrix, and8_matrix) =
        main.clone().into_air_matrices();
    let first_unsupported_depth = Felt::new_unchecked(u64::from(MAX_MERKLE_DEPTH) + 1);

    for forged_depth in [ZERO, first_unsupported_depth, Felt::NEG_ONE] {
        let mut forged_core = honest_core.clone();
        set_stack_element(&mut forged_core, op_row, 4, forged_depth);

        let log = InteractionLog::from_air_matrices(
            &forged_core,
            &chip_matrix,
            &eidos_compression_matrix,
            &and8_matrix,
        );
        let scaled_depth = (forged_depth - Felt::ONE) * Felt::from_u16(MERKLE_DEPTH_RANGE_SCALE);
        let messages = [RangeMsg { value: forged_depth }, RangeMsg { value: scaled_depth }];
        let mut exp = Expectations::new(&log);
        for message in &messages {
            exp.remove(usize::from(op_row), message);
        }
        let return_addr = helper0 + forged_depth * CONTROLLER_ROWS_PER_HASHER_OP_FELT - Felt::ONE;
        let return_message = HasherMsg::return_hash(return_addr, root);
        exp.remove(usize::from(op_row), &return_message);
        log.assert_contains(&exp);
        for message in &messages {
            assert_eq!(log.net_multiplicity(message), -Felt::ONE);
        }
        assert_eq!(log.net_multiplicity(&return_message), -Felt::ONE);
    }
}

/// U32DIV checks both operands, both outputs and the remainder bound in three batches.
#[test]
fn u32div_emits_all_range_check_removes() {
    let operations = vec![Operation::U32div, Operation::Drop, Operation::Drop, Operation::U32div];
    let trace = build_trace_from_ops(operations, &[0x0008_000b, 0x003b_0051, 3, 0x0003_0004]);
    let log = InteractionLog::new(&trace);
    let main = trace.main_trace();

    let rows: Vec<RowIndex> = (0..main.core_height())
        .map(RowIndex::from)
        .filter(|&row| main.get_op_code(row) == Felt::from_u8(opcodes::U32DIV))
        .collect();
    assert_eq!(rows.len(), 2, "expected two U32DIV rows");

    // The first division has nonzero limbs for the remainder and its bound. The second has a
    // nonzero high quotient limb. Distinct values in the first row also expose limb swaps.
    let expected_helpers = [[8, 0x3b, 3, 0, 6, 5], [0, 3, 0, 1, 1, 0]];
    let low_limbs = [[0xb, 0x51, 4, 7], [3, 4, 1, 1]];
    let mut expected = Expectations::new(&log);
    for ((row, expected_row), lows) in rows.into_iter().zip(expected_helpers).zip(low_limbs) {
        let helpers: [Felt; 6] = core::array::from_fn(|i| main.helper_register(i, row));
        assert_eq!(helpers, expected_row.map(Felt::new_unchecked));
        for value in helpers.into_iter().chain(lows.map(Felt::from_u16)) {
            expected.remove(usize::from(row), &RangeMsg { value });
        }
    }
    log.assert_contains(&expected);
}

/// Two memory ops (`MStoreW` + `MLoadW`) on the same word address emit 5 `RangeMsg` removes
/// per memory chiplet row: `d0`, `d1` (the 16-bit delta limbs used for sorted-access
/// constraints) and `w0`, `w1`, `4·w1` (the word-address decomposition).
///
/// The address `262148 = 4 · 65537` is word-aligned with `word_index = 65537 = 0x10001`, so
/// `w0 = 1`, `w1 = 1`, `4·w1 = 4` — a non-trivial decomposition that exercises the full
/// five-way range-check batch.
#[test]
fn memory_chiplet_row_emits_range_check_removes() {
    let addr: u64 = 262148;
    let stack_input = stack![addr, 1, 2, 3, 4, addr];

    // MStoreW + 4xDrop + MLoadW, followed by enough Noops to keep the memory-row checks
    // separated from the byte-pair table rows used later in this file.
    let mut operations = vec![
        Operation::MStoreW,
        Operation::Drop,
        Operation::Drop,
        Operation::Drop,
        Operation::Drop,
        Operation::MLoadW,
    ];
    operations.resize(operations.len() + 60, Operation::Noop);
    let trace = build_trace_from_ops(operations, &stack_input);
    let log = InteractionLog::new(&trace);
    let main = trace.main_trace();

    // Collect every memory chiplet row — we expect exactly two for the two memory ops.
    let mut mem_rows: Vec<RowIndex> = Vec::new();
    for row in 0..main.chiplets_height() {
        let idx = RowIndex::from(row);
        if main.is_memory_row(idx) {
            mem_rows.push(idx);
        }
    }
    assert_eq!(mem_rows.len(), 2, "expected exactly two memory chiplet rows");

    let mut exp = Expectations::new(&log);
    let mut requested_values = Vec::with_capacity(5 * mem_rows.len());
    for mem_row in &mem_rows {
        let row = usize::from(*mem_row);
        let mem = main.chiplet_cols(*mem_row).memory_cols();
        for value in [
            mem.d0,
            mem.d1,
            mem.word_addr_lo,
            mem.word_addr_hi,
            mem.word_addr_hi * Felt::from_u8(4),
        ] {
            exp.remove(row, &RangeMsg { value });
            requested_values.push(value);
        }
    }

    log.assert_contains(&exp);
    for value in requested_values {
        assert_eq!(
            log.net_multiplicity(&RangeMsg { value }),
            ZERO,
            "unbalanced memory range-check value {value}"
        );
    }
}

/// Byte-pair rows with nonzero range-check multiplicity emit a `RangeMsg { value: v }` add with
/// runtime multiplicity `m`. This test verifies the table add side of the range-check bus.
///
/// Catches regressions where the byte-pair add-back emitter misreads the multiplicity column or
/// the `value = 256 * a + b` row mapping; bugs that the per-request removes-only tests
/// above cannot detect.
#[test]
fn range_checker_table_emits_per_row_adds() {
    // The table must count every occurrence, including the five zero limbs in 1 + 255.
    let stack = [1, 255];
    let operations = vec![Operation::U32add];
    let trace = build_trace_from_ops(operations, &stack);
    let log = InteractionLog::new(&trace);
    let (_, _, _, and8_matrix) = trace.into_air_matrices();

    let mut nonzero_mult_rows = 0usize;
    let mut exp = Expectations::new(&log);
    for row in 0..and8_matrix.height() {
        let m = and8_matrix.values[row * NUM_AND8_LOOKUP_COLS + RANGE_CHECK_LOOKUP_COL];
        if m != Felt::from_u8(0) {
            nonzero_mult_rows += 1;
            exp.push(row, m, &RangeMsg { value: Felt::from_u32(row as u32) });
        }
    }

    assert!(nonzero_mult_rows > 0, "range-check table side is empty - test is vacuous");
    log.assert_contains(&exp);
}

// HELPERS
// ================================================================================================

fn find_op_row(main: &MainTrace, opcode: u8) -> RowIndex {
    for row in 0..main.core_height() {
        let idx = RowIndex::from(row);
        if main.get_op_code(idx) == Felt::from_u8(opcode) {
            return idx;
        }
    }
    panic!("no row with opcode 0x{opcode:02x} in trace");
}

fn assert_merkle_depth_range_checks(
    trace: &miden_air_definitions::vm::VmTrace,
    opcode: u8,
    expected_depth: u16,
) {
    let log = InteractionLog::new(trace);
    let main = trace.main_trace();
    let op_row = find_op_row(main, opcode);

    let depth = main.stack_element(4, op_row);
    assert_eq!(depth, Felt::from_u16(expected_depth));
    let scaled_depth = (depth - Felt::ONE) * Felt::from_u16(MERKLE_DEPTH_RANGE_SCALE);

    let mut exp = Expectations::new(&log);
    exp.remove(usize::from(op_row), &RangeMsg { value: depth });
    exp.remove(usize::from(op_row), &RangeMsg { value: scaled_depth });
    log.assert_contains(&exp);

    for value in [depth, scaled_depth] {
        assert_eq!(
            log.net_multiplicity(&RangeMsg { value }),
            ZERO,
            "unbalanced Merkle-depth range-check value {value}"
        );
    }
}

fn assert_merkle_index_range_checks(trace: &miden_air_definitions::vm::VmTrace, opcode: u8) {
    let log = InteractionLog::new(trace);
    let main = trace.main_trace();
    let op_row = find_op_row(main, opcode);
    let y_limbs: [Felt; 4] = core::array::from_fn(|i| main.helper_register(i + 2, op_row));
    let requested = [y_limbs[0], y_limbs[1], y_limbs[2], y_limbs[3], y_limbs[3].double()];

    let mut expected = Expectations::new(&log);
    for value in requested {
        expected.remove(usize::from(op_row), &RangeMsg { value });
    }
    log.assert_contains(&expected);

    for value in requested {
        assert_eq!(
            log.net_multiplicity(&RangeMsg { value }),
            ZERO,
            "unbalanced Merkle-index range-check value {value}"
        );
    }
}

fn set_mpverify_controller_indices(
    main: &MainTrace,
    chip_matrix: &mut RowMajorMatrix<Felt>,
    index: u64,
) {
    let rows: Vec<RowIndex> = (0..main.chiplets_height())
        .map(RowIndex::from)
        .filter(|&row| {
            if !main.is_controller_row(row) {
                return false;
            }
            let ctrl = main.chiplet_cols(row).controller_cols();
            ctrl.s0 == Felt::ONE && ctrl.s1 == ZERO && ctrl.s2 == Felt::ONE
        })
        .collect();
    assert_eq!(rows.len(), MAX_MERKLE_DEPTH as usize);

    for (level, row) in rows.into_iter().enumerate() {
        let current = index.checked_shr(level as u32).unwrap_or(0);
        let next = index.checked_shr((level + 1) as u32).unwrap_or(0);
        let ctrl = controller_row_mut(chip_matrix, row);
        ctrl.row_data[0] = Felt::new_unchecked(current % Felt::ORDER_U64);
        ctrl.row_data[1] = Felt::new_unchecked(next % Felt::ORDER_U64);
    }
}

fn controller_row_mut(
    chip_matrix: &mut RowMajorMatrix<Felt>,
    row: RowIndex,
) -> &mut ControllerCols<Felt> {
    let width = chip_matrix.width();
    let start = usize::from(row) * width + CONTROLLER_OFFSET;
    chip_matrix.values[start..start + CONTROLLER_WIDTH].borrow_mut()
}

/// Replace only this word's range checks. Eidos compression contributes to the same table.
/// A limb outside the 16-bit range has no matching row.
fn replace_range_checks(and8: &mut RowMajorMatrix<Felt>, old: Felt, limbs: [u64; 2]) {
    let rows = and8.values.as_chunks_mut::<NUM_AND8_LOOKUP_COLS>().0;
    let old = old.as_canonical_u64();
    for limb in [old & 0xffff, old >> 16] {
        rows[limb as usize][RANGE_CHECK_LOOKUP_COL] -= Felt::ONE;
    }
    for limb in limbs {
        if let Ok(value) = u16::try_from(limb) {
            rows[usize::from(value)][RANGE_CHECK_LOOKUP_COL] += Felt::ONE;
        }
    }
}

fn set_stack_element(
    core_matrix: &mut RowMajorMatrix<Felt>,
    row: RowIndex,
    stack_idx: usize,
    value: Felt,
) {
    let width = core_matrix.width();
    let start = usize::from(row) * width;
    let core_row: &mut CoreCols<Felt> = core_matrix.values[start..start + width].borrow_mut();
    core_row.stack.top[stack_idx] = value;
}

fn set_helper_register(
    core_matrix: &mut RowMajorMatrix<Felt>,
    row: RowIndex,
    helper_idx: usize,
    value: Felt,
) {
    let width = core_matrix.width();
    let start = usize::from(row) * width;
    let core_row: &mut CoreCols<Felt> = core_matrix.values[start..start + width].borrow_mut();
    core_row.decoder.hasher_state[helper_idx + 2] = value;
}

fn split_u64_into_u16_limbs(value: u64) -> [u16; 4] {
    [value as u16, (value >> 16) as u16, (value >> 32) as u16, (value >> 48) as u16]
}

fn reconstruct_u64_limbs(limbs: [Felt; 4]) -> Felt {
    limbs[0]
        + limbs[1] * Felt::from_u64(1_u64 << 16)
        + limbs[2] * Felt::from_u64(1_u64 << 32)
        + limbs[3] * Felt::from_u64(1_u64 << 48)
}

fn build_equal_sibling_mpverify_trace(index: u64) -> miden_air_definitions::vm::VmTrace {
    const DEPTH: usize = MAX_MERKLE_DEPTH as usize;

    let value = test_word(7);
    let mut current = value;
    let mut siblings = Vec::with_capacity(DEPTH);
    for _ in 0..DEPTH {
        siblings.push(current);
        current = Eidos::merge(&[current, current]);
    }

    let path = MerklePath::new(siblings);
    let mut store = MerkleStore::new();
    let root = store.add_merkle_path(index, value, path).unwrap();
    assert_eq!(root, current);

    let mut runtime_stack = Vec::new();
    runtime_stack.extend(word_to_ints(value));
    runtime_stack.push(DEPTH as u64);
    runtime_stack.push(index);
    runtime_stack.extend(word_to_ints(root));
    build_trace_from_ops_with_inputs(
        vec![Operation::MpVerify(ZERO)],
        stack_inputs_from_ints(runtime_stack),
        AdviceInputs::default().with_merkle_store(store),
    )
}

fn build_mpverify_trace<const DEPTH: u8>(index: u64) -> miden_air_definitions::vm::VmTrace {
    let value = test_word(7);
    let tree = SimpleSmt::<DEPTH>::with_leaves([(index, value)]).unwrap();

    let mut runtime_stack = Vec::new();
    runtime_stack.extend(word_to_ints(value));
    runtime_stack.push(DEPTH.into());
    runtime_stack.push(index);
    runtime_stack.extend(word_to_ints(tree.root()));

    build_trace_from_ops_with_inputs(
        vec![Operation::MpVerify(ZERO)],
        stack_inputs_from_ints(runtime_stack),
        AdviceInputs::default().with_merkle_store(MerkleStore::from(&tree)),
    )
}

fn build_mrupdate_trace<const DEPTH: u8>(index: u64) -> miden_air_definitions::vm::VmTrace {
    let old_value = test_word(7);
    let new_value = test_word(11);
    let tree = SimpleSmt::<DEPTH>::with_leaves([(index, old_value)]).unwrap();

    let mut runtime_stack = Vec::new();
    runtime_stack.extend(word_to_ints(old_value));
    runtime_stack.push(DEPTH.into());
    runtime_stack.push(index);
    runtime_stack.extend(word_to_ints(tree.root()));
    runtime_stack.extend(word_to_ints(new_value));

    build_trace_from_ops_with_inputs(
        vec![Operation::MrUpdate],
        stack_inputs_from_ints(runtime_stack),
        AdviceInputs::default().with_merkle_store(MerkleStore::from(&tree)),
    )
}

fn test_word(value: u64) -> Word {
    [Felt::new_unchecked(value), ZERO, ZERO, ZERO].into()
}

fn word_to_ints(word: Word) -> [u64; 4] {
    word.map(|value| value.as_canonical_u64())
}
