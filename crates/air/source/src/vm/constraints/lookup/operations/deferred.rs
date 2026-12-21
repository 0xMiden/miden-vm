//! Deferred accumulator interactions across Core and Chiplets lookup columns.
//!
//! Each operation binds its clock, operand and resulting root to Core. The reverse-ordered
//! chiplet supplies the previous root from the next row. Logs use that root in a direct Eidos
//! compression, and clears match it against the operand on the stack.

use core::array;

use miden_core::{
    WORD_SIZE, deferred::DEFERRED_AND_INIT_CV, field::PrimeCharacteristicRing, operations::opcodes,
};
use miden_stark::lookup::{Deg, LookupBatch, LookupGroup};

use crate::vm::constraints::lookup::{
    chiplet_air::{ChipletBusContext, ChipletLookupBuilder},
    main_air::{MainBusContext, MainLookupBuilder},
    messages::{DeferredOpMsg, HasherCompressionLinkMsg, RangeMsg},
};

pub(in crate::vm::constraints::lookup) fn emit_core_requests<LB, G>(
    g: &mut G,
    ctx: &MainBusContext<LB>,
) where
    LB: MainLookupBuilder,
    G: LookupGroup<Expr = LB::Expr, ExprEF = LB::ExprEF>,
{
    // Under the combined gate, opcode bit 6 distinguishes the two operations and keeps
    // the message linear even though the gate has degree 7.
    const TAG_BIT: usize = 6;
    const _: () = assert!(opcodes::LOGDEFERRED >> TAG_BIT == 1);
    const _: () = assert!(opcodes::CLEARDEFERRED >> TAG_BIT == 0);

    g.remove(
        "deferred",
        ctx.op_flags.log_deferred() + ctx.op_flags.clear_deferred(),
        || DeferredOpMsg {
            clk: ctx.local.system.clk.into(),
            is_clear: LB::Expr::ONE - ctx.local.decoder.op_bits[TAG_BIT],
            operand: array::from_fn(|i| ctx.local.stack.get(i).into()),
            root: array::from_fn(|i| ctx.next.stack.get(i).into()),
        },
        Deg { v: 7, u: 8 },
    );
}

pub(in crate::vm::constraints::lookup) fn emit_chiplet_responses<LB, G>(
    g: &mut G,
    ctx: &ChipletBusContext<LB>,
) where
    LB: ChipletLookupBuilder,
    G: LookupGroup<Expr = LB::Expr, ExprEF = LB::ExprEF>,
{
    g.add(
        "deferred",
        ctx.chiplet_active.deferred(),
        || {
            let d = ctx.local.deferred_cols();
            // A log consumes its statement. A clear consumes the previous root, which
            // appears on the next row in reverse chronological order.
            let previous = ctx.next.deferred_cols().root;
            DeferredOpMsg {
                clk: d.clk.into(),
                is_clear: d.is_clear.into(),
                operand: array::from_fn(|i| {
                    let old: LB::Expr = previous[i].into();
                    (old - d.statement[i]) * d.is_clear + d.statement[i]
                }),
                root: d.root.map(LB::Expr::from),
            }
        },
        Deg { v: 6, u: 8 },
    );
}

pub(in crate::vm::constraints::lookup) fn emit_clock_checks<LB, G>(
    g: &mut G,
    ctx: &ChipletBusContext<LB>,
) where
    LB: ChipletLookupBuilder,
    G: LookupGroup<Expr = LB::Expr, ExprEF = LB::ExprEF>,
{
    // Between operations both clocks come from Core, so bounding their
    // difference minus one to 32 bits enforces strictly descending clocks.
    // The oldest row uses the same check with a prover-chosen padding clock.
    g.batch(
        "deferred_clock",
        ctx.chiplet_active.deferred(),
        |b| {
            let d = ctx.local.deferred_cols();
            let hi: LB::Expr = d.delta_hi.into();
            let clk: LB::Expr = d.clk.into();
            let lo = clk
                - ctx.next.deferred_cols().clk
                - LB::Expr::ONE
                - hi.clone() * LB::Expr::from_u32(1 << 16);
            b.remove("deferred_delta_hi", RangeMsg { value: hi }, Deg { v: 6, u: 7 });
            b.remove("deferred_delta_lo", RangeMsg { value: lo }, Deg { v: 6, u: 7 });
        },
        Deg { v: 7, u: 8 },
    );
}

pub(in crate::vm::constraints::lookup) fn emit_compression<LB, G>(
    g: &mut G,
    ctx: &ChipletBusContext<LB>,
) where
    LB: ChipletLookupBuilder,
    G: LookupGroup<Expr = LB::Expr, ExprEF = LB::ExprEF>,
{
    // Deferred AND is one packed compression with a fixed chaining word.
    // There is no controller row or address for this request.
    g.add(
        "deferred_compression",
        ctx.chiplet_active.deferred_log.clone(),
        || {
            let d = ctx.local.deferred_cols();
            let previous = ctx.next.deferred_cols().root;
            HasherCompressionLinkMsg {
                block: array::from_fn(|i| {
                    if i < WORD_SIZE {
                        previous[i].into()
                    } else {
                        d.statement[i - WORD_SIZE].into()
                    }
                }),
                cv_in: array::from_fn(|i| LB::Expr::from(DEFERRED_AND_INIT_CV[i])),
                cv_out: d.root.map(LB::Expr::from),
            }
        },
        Deg { v: 6, u: 7 },
    );
}
