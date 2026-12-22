//! Stack overflow table bus (`BusId::StackOverflowTable`).
//!
//! U32ADD3 and U32MADD batch both limbs of their third operand with any overflow pop.
//! U32DIV checks the two remainder-bound limbs here. It preserves stack depth, as do the
//! MPVERIFY and MRUPDATE rows that check the low three limbs of the Merkle index witness.
//!
//! - **Right shift** (add): when an item is pushed past `stack[15]`, record `(clk, s15, b1)` — the
//!   cycle, spilled value, and link to the previous overflow row.
//! - **Left shift ∧ non-empty overflow** (remove): consume the matching `(b1, s15', b1')` row.
//! - **DYNCALL ∧ non-empty overflow** (remove): DYNCALL is excluded from `left_shift`; it consumes
//!   `(b1, s15', hasher_state[5])` because the caller's post-pop overflow pointer is staged in h5
//!   while `b1'` is reset.

use miden_stark::lookup::{Deg, LookupBatch, LookupColumn, LookupGroup};
use p3_field::Dup;

use super::super::operations::merkle;
use crate::vm::constraints::{
    constants::TWO_POW_16,
    lookup::{
        main_air::{MainBusContext, MainLookupBuilder},
        messages::{RangeMsg, StackOverflowMsg},
    },
    utils::BoolNot,
};

/// Upper bound on fractions this emitter pushes into its column per row.
///
/// The largest batches are a ternary u32 op with a pop and the three Merkle index limbs.
pub(in crate::vm::constraints::lookup) const MAX_INTERACTIONS_PER_ROW: usize = 3;

/// Emit the stack overflow table bus.
pub(in crate::vm::constraints::lookup) fn emit_stack_overflow<LB>(
    builder: &mut LB,
    ctx: &MainBusContext<LB>,
) where
    LB: MainLookupBuilder,
{
    let local = ctx.local;
    let next = ctx.next;
    let op_flags = &ctx.op_flags;

    let clk = local.system.clk;
    let s15 = local.stack.get(15);
    let s15_next = next.stack.get(15);
    let b1 = local.stack.b1;
    let b1_next = next.stack.b1;
    let h5 = local.decoder.hasher_state[5];

    // `op_flags.overflow() = (b0 - 16) * h0`, degree 2. Aliased once so each removal can cheaply
    // duplicate the expression.
    let f_overflow = op_flags.overflow();
    let ternary = op_flags.u32_ternary();
    let f_left_shift_overflow = (op_flags.left_shift() - ternary.dup()) * f_overflow.dup();
    let f_dyncall_overflow = op_flags.dyncall() * f_overflow.dup();
    let pop = || StackOverflowMsg {
        clk: b1.into(),
        val: s15_next.into(),
        prev: b1_next.into(),
    };
    let helpers = local.decoder.user_op_helpers();

    builder.next_column(
        |col| {
            col.group(
                "overflow_interactions",
                |g| {
                    // Right shift: add `(clk, s15, b1)` to the overflow table.
                    g.add(
                        "right_shift",
                        op_flags.right_shift(),
                        || StackOverflowMsg {
                            clk: clk.into(),
                            val: s15.into(),
                            prev: b1.into(),
                        },
                        Deg { v: 5, u: 6 },
                    );

                    g.remove("left_shift", f_left_shift_overflow, pop, Deg { v: 7, u: 8 });

                    // Both ternary gates have degree 5. With a pop the three denominators
                    // bring U to degree 8, so the auxiliary constraint has degree 9.
                    let third_limbs = || {
                        let high = LB::Expr::from(helpers[5]);
                        let low = LB::Expr::from(local.stack.get(2)) - high.clone() * TWO_POW_16;
                        [low, high]
                    };
                    g.batch(
                        "u32_ternary",
                        ternary.dup() * f_overflow.not(),
                        |b| {
                            for value in third_limbs() {
                                b.remove("u32_third_limb", RangeMsg { value }, Deg { v: 5, u: 6 });
                            }
                        },
                        Deg { v: 6, u: 7 },
                    );
                    g.batch(
                        "u32_ternary_with_pop",
                        ternary * f_overflow,
                        |b| {
                            for value in third_limbs() {
                                b.remove("u32_third_limb", RangeMsg { value }, Deg { v: 5, u: 6 });
                            }
                            b.remove("left_shift", pop(), Deg { v: 5, u: 6 });
                        },
                        Deg { v: 7, u: 8 },
                    );

                    g.batch(
                        "u32div_remainder_diff_range",
                        op_flags.u32div(),
                        |b| {
                            for limb in &helpers[4..6] {
                                let value = (*limb).into();
                                b.remove(
                                    "u32div_remainder_diff",
                                    RangeMsg { value },
                                    Deg { v: 4, u: 5 },
                                );
                            }
                        },
                        Deg { v: 5, u: 6 },
                    );

                    // DYNCALL with non-empty overflow: pop `(b1, s15', h5)`. The new overflow
                    // pointer lives in `hasher_state[5]` after a DYNCALL, since
                    // `b1'` is reset by the call.
                    g.remove(
                        "dyncall",
                        f_dyncall_overflow,
                        || StackOverflowMsg {
                            clk: b1.into(),
                            val: s15_next.into(),
                            prev: h5.into(),
                        },
                        Deg { v: 7, u: 8 },
                    );

                    merkle::emit_core_index_limbs::<LB, _>(g, ctx);
                },
                Deg { v: 7, u: 8 },
            );
        },
        Deg { v: 7, u: 8 },
    );
}
