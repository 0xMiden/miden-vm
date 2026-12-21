use core::borrow::BorrowMut;

use miden_air_definitions::vm::{
    CoreCols, DeferredCols, VmTrace,
    logup::{DeferredOpMsg, HasherCompressionLinkMsg},
    trace::{MainTrace, and8_lookup::RANGE_CHECK_LOOKUP_COL},
};
use miden_core::{
    Felt, ONE, ZERO,
    deferred::{DEFERRED_AND_INIT_CV, Node, TRUE_DIGEST},
    operations::Operation::{ClearDeferred, Compress, Drop, LogDeferred, Noop, SwapW},
    utils::RowMajorMatrix,
};

use super::super::{
    build_trace_from_ops,
    lookup::{
        assert_global_lookup_balance, assert_global_lookup_balance_rejects,
        assert_trace_constraints_reject,
    },
    lookup_harness::{Expectations, InteractionLog},
};

fn deferred_row_mut(chiplets: &mut RowMajorMatrix<Felt>, row: usize) -> &mut DeferredCols<Felt> {
    let offset = row * chiplets.width;
    chiplets.values[offset + 5..offset + 17].borrow_mut()
}

#[test]
fn deferred_requests_and_direct_compressions() {
    // Save the first root under a zero word, then bring it back as the third statement.
    // The final log consumes the zero word returned by the clear.
    let trace = build_trace_from_ops(
        vec![LogDeferred, SwapW, LogDeferred, SwapW, LogDeferred, ClearDeferred, LogDeferred],
        &[],
    );
    let main = trace.main_trace();
    let log = InteractionLog::new(&trace);
    let mut exp = Expectations::new(&log);
    let a = Node::and(TRUE_DIGEST, TRUE_DIGEST).digest();
    let b = Node::and(a, TRUE_DIGEST).digest();
    let c = Node::and(b, a).digest();
    assert_eq!(trace.precompile_root(), a);
    let operations = [
        (1, TRUE_DIGEST, TRUE_DIGEST, a, ZERO),
        (3, a, TRUE_DIGEST, b, ZERO),
        (5, b, a, c, ZERO),
        (6, c, c, TRUE_DIGEST, ONE),
        (7, TRUE_DIGEST, TRUE_DIGEST, a, ZERO),
    ];
    let mut rows = (0..main.chiplets_height())
        .filter(|&row| main.is_deferred_row(row.into()))
        .rev();
    for (clk, previous, operand, root, is_clear) in operations {
        let row = rows.next().expect("missing deferred row");
        let request = DeferredOpMsg {
            clk: Felt::from_u32(clk as u32),
            is_clear,
            operand: operand.into_elements(),
            root: root.into_elements(),
        };
        exp.remove(clk, &request).add(row, &request);
        if is_clear == ZERO {
            let mut block = [ZERO; 8];
            block[..4].copy_from_slice(previous.as_elements());
            block[4..].copy_from_slice(operand.as_elements());
            exp.add(
                row,
                &HasherCompressionLinkMsg {
                    block,
                    cv_in: DEFERRED_AND_INIT_CV.into_elements(),
                    cv_out: root.into_elements(),
                },
            );
        }
        for helper in 0..6 {
            assert_eq!(main.helper_register(helper, clk.into()), ZERO);
        }
    }
    assert_eq!(rows.next(), None);
    log.assert_contains(&exp);
    assert_global_lookup_balance(&trace);
}

#[test]
fn deferred_rows_reject_inconsistent_witnesses() {
    let trace = build_trace_from_ops(vec![LogDeferred, LogDeferred, ClearDeferred], &[]);
    let main = trace.main_trace();
    let start = (0..main.chiplets_height())
        .find(|&row| main.is_deferred_row(row.into()))
        .unwrap();
    assert_global_lookup_balance(&trace);

    // The first row is a clear, then two log rows, then the zero sentinel.
    type Mutation = fn(&mut DeferredCols<Felt>);
    let mutations: &[(usize, Mutation)] = &[
        (0, |d| d.is_log = ONE), // both flags set
        (0, |d| d.root[0] += ONE),
        (1, |d| d.clk += ONE), // duplicate clock
        (1, |d| d.delta_hi += ONE),
        (1, |d| d.root[0] += ONE), // root consumed by the clear
        (1, |d| d.statement[0] += ONE),
        (2, |d| d.is_log += ONE), // nonbinary flag
        (2, |d| d.is_log = ZERO), // missing operation
        (3, |d| d.clk += ONE),    // makes the oldest gap negative
        (3, |d| d.root[0] += ONE),
        (4, |d| d.is_log = ONE), // operation after padding
    ];
    for &(row, mutate) in mutations {
        let (core, mut chiplets, eidos, and8) = main.clone().into_air_matrices();
        mutate(deferred_row_mut(&mut chiplets, start + row));
        assert_trace_constraints_reject(&trace, core, chiplets, eidos, and8);
    }
}

#[test]
fn deferred_lookups_bind_the_clear_operand_and_the_compression_input() {
    for op in [ClearDeferred, LogDeferred] {
        let trace = build_trace_from_ops(vec![op], &[]);
        let main = trace.main_trace();
        let (mut core, mut chiplets, eidos, and8) = main.clone().into_air_matrices();
        let op_row: &mut CoreCols<Felt> = core.values[core.width..2 * core.width].borrow_mut();
        op_row.stack.top[0] += ONE;
        let bus = if op == LogDeferred {
            // Keep both ends of DeferredOpMsg consistent. Only the Eidos link now disagrees.
            let row = (0..main.chiplets_height())
                .find(|&row| main.is_deferred_row(row.into()))
                .unwrap();
            deferred_row_mut(&mut chiplets, row).statement[0] += ONE;
            "HasherCompressionLink"
        } else {
            "DeferredOp"
        };
        assert_global_lookup_balance_rejects(
            "changed operand",
            &trace,
            &core,
            &chiplets,
            &eidos,
            &and8,
            bus,
        );
    }
}

#[test]
fn reordered_clears_preserve_the_operation_multiset_but_fail_clock_ordering() {
    // Both clears consume TRUE and leave TRUE. Swapping their complete rows preserves every
    // operation message, both roots and the zero initial/final state. Only the gaps change.
    let trace = build_trace_from_ops(vec![ClearDeferred, ClearDeferred], &[]);
    assert_global_lookup_balance(&trace);
    let main = trace.main_trace();
    let start = (0..main.chiplets_height())
        .find(|&row| main.is_deferred_row(row.into()))
        .unwrap();
    let (core, mut chiplets, eidos, and8) = main.clone().into_air_matrices();
    let width = chiplets.width;
    let rows = &mut chiplets.values[start * width..(start + 2) * width];
    rows.rotate_left(width);
    assert_trace_constraints_reject(&trace, core, chiplets, eidos, and8);
}

#[test]
fn final_root_is_bound_even_for_empty_or_cleared_sections() {
    for ops in [vec![Noop], vec![LogDeferred], vec![LogDeferred, ClearDeferred, Drop]] {
        let trace = build_trace_from_ops(ops, &[]);
        let mut root = trace.precompile_root();
        root[0] += ONE;
        let wrong = VmTrace::new_from_parts(
            trace.program_info().clone(),
            trace.public_inputs().stack_inputs(),
            *trace.stack_outputs(),
            root,
            trace.main_trace().clone(),
            *trace.trace_len_summary(),
        );
        let (core, chiplets, eidos, and8) = trace.main_trace().clone().into_air_matrices();
        assert_trace_constraints_reject(&wrong, core, chiplets, eidos, and8);

        // A sentinel or a clear must still return zero when it matches the claimed root.
        let summary = trace.trace_len_summary();
        if trace.precompile_root() == TRUE_DIGEST {
            let (mut core, mut chiplets, eidos, and8) =
                trace.main_trace().clone().into_air_matrices();
            let len = summary.chiplets().deferred_len();
            if len != 0 {
                // The next instruction drops the changed element, leaving the public stack intact.
                let drop_row: &mut CoreCols<Felt> =
                    core.values[3 * core.width..4 * core.width].borrow_mut();
                drop_row.stack.top[0] += ONE;
                assert_global_lookup_balance_rejects(
                    "changed clear result",
                    &trace,
                    &core,
                    &chiplets,
                    &eidos,
                    &and8,
                    "DeferredOp",
                );
            }
            let first = summary.chiplets_rows() - 1 - len;
            deferred_row_mut(&mut chiplets, first).root = root.into_elements();
            assert_trace_constraints_reject(&wrong, core, chiplets, eidos, and8);
        }
    }
}

#[test]
fn padding_clock_may_vary_with_a_valid_oldest_gap() {
    let trace = build_trace_from_ops(vec![Noop, ClearDeferred], &[]);
    let main = trace.main_trace();
    let (core, mut chiplets, eidos, mut and8) = main.clone().into_air_matrices();
    let row = trace.trace_len_summary().chiplets_rows() - 1;
    let sentinel = deferred_row_mut(&mut chiplets, row);
    assert_eq!(sentinel.clk, ZERO);

    // The clear is at clock 2. Moving the padding clock from 0 to 1 changes the
    // low limb of the range-checked gap from 1 to 0.
    sentinel.clk = ONE;
    and8.values[and8.width + RANGE_CHECK_LOOKUP_COL] -= ONE;
    and8.values[RANGE_CHECK_LOOKUP_COL] += ONE;
    let adjusted = VmTrace::new_from_parts(
        trace.program_info().clone(),
        trace.public_inputs().stack_inputs(),
        *trace.stack_outputs(),
        trace.precompile_root(),
        MainTrace::from_parts(
            core.values,
            chiplets.values,
            eidos.values,
            and8.values,
            main.last_program_row(),
        ),
        *trace.trace_len_summary(),
    );
    assert_global_lookup_balance(&adjusted);
}

#[test]
fn controller_and_repeated_folds_share_one_eidos_block() {
    // COMPRESS preserves the zero statement. The clear returns it for the second log.
    let mut stack = [0; 12];
    stack[8..].copy_from_slice(&DEFERRED_AND_INIT_CV.into_elements().map(|v| v.as_canonical_u64()));
    let trace =
        build_trace_from_ops(vec![Compress, LogDeferred, ClearDeferred, LogDeferred], &stack);
    let summary = trace.trace_len_summary();
    assert_eq!(summary.chiplets().deferred_len(), 3);
    // One block for the program and one with multiplicity three for the same packed input.
    assert_eq!(summary.eidos_compression_count(), 2);
    assert_eq!(trace.precompile_root(), Node::and(TRUE_DIGEST, TRUE_DIGEST).digest());
    assert_global_lookup_balance(&trace);
}
