//! Packs three bus families onto one main-trace lookup column:
//!
//! - Block-stack table: control-flow block nesting.
//! - u32 and Merkle-depth range-check removes: gated by u32 or Merkle opcodes.
//! - Deferred transcript-state: gated by LOGDEFERRED or CLEARDEFERRED.
//!
//! Soundness of the merge relies on the bus families using distinct `bus_prefix[bus]` bases
//! (so their rationals remain linearly independent in the extension field) and on all
//! interactions being mutually exclusive by opcode.
//!
//! # Structure
//!
//! One [`miden_stark::lookup::LookupBuilder::next_column`] call with one opcode-gated group:
//!
//! - Block-stack table: JOIN/SPLIT/SPAN/DYN, LOOP, DYNCALL, CALL/SYSCALL, two END cases, RESPAN
//!   batch (7 branches, mutually exclusive via decoder opcode flags).
//! - u32 range-check batch: 4 removes gated by `u32_rc_op`.
//! - Merkle range-check batches: depth bounds plus part of the canonical-index witness, gated by
//!   MPVERIFY / MRUPDATE.
//! - Deferred transcript-state batches: 1 remove + 1 add gated by `log_deferred` or
//!   `clear_deferred`.
//!
//! # Mutual exclusivity
//!
//! The main group is sound under simple-group accumulation because all its gates are
//! mutually exclusive decoder-opcode flags. The three bus families live in disjoint
//! opcode sets:
//!
//! - Block-stack: {JOIN, SPLIT, SPAN, DYN, LOOP, DYNCALL, CALL, SYSCALL, END, RESPAN}
//! - u32: {U32SPLIT, U32ASSERT2, U32ADD, U32SUB, U32MUL, U32DIV, U32MOD, U32AND, U32XOR, U32ADD3,
//!   U32MADD, …} — prefix_100 in the opcode encoding.
//! - Merkle: {MPVERIFY, MRUPDATE}.
//! - Deferred-root updates: {LOGDEFERRED, CLEARDEFERRED}.
//!
//! No row can fire two of these simultaneously. The continuation / caller-frame END split
//! inside block-stack is mutually exclusive because the caller-frame restoration selector is
//! asserted boolean on END rows (decoder/mod.rs) — the group's single-reciprocal accumulation is
//! only well-formed under that, and nothing else establishes it. The two END branches also use
//! an explicit entry-kind field in the same relation, so neither can be substituted for the
//! other.

use core::array;

use miden_core::field::PrimeCharacteristicRing;
use miden_stark::lookup::{ColumnActivity, LookupBatch, LookupColumn, LookupGroup};

use super::super::operations::merkle;
use crate::vm::{
    constraints::{
        lookup::{
            main_air::{MainBusContext, MainLookupBuilder},
            messages::{BlockStackMsg, LogDeferredMsg, RangeMsg},
        },
        utils::BoolNot,
    },
    trace::log_deferred::{HELPER_STATE_PREV_RANGE, STACK_STATE_NEW_RANGE},
};

/// Upper bound on fractions this emitter pushes into its column per row.
///
/// The u32 and MRUPDATE batches each emit four fractions. All other branches emit fewer.
pub(in crate::vm::constraints::lookup) const MAX_INTERACTIONS_PER_ROW: usize = 4;

/// Emit the merged block-stack + u32/Merkle-depth range-check + logpre column.
pub(in crate::vm::constraints::lookup) fn emit_block_stack_and_range_logcap<LB>(
    builder: &mut LB,
    ctx: &MainBusContext<LB>,
) where
    LB: MainLookupBuilder,
{
    let local = ctx.local;
    let next = ctx.next;
    let op_flags = &ctx.op_flags;

    let dec = &local.decoder;
    let dec_next = &next.decoder;
    let stk = &local.stack;
    let stk_next = &next.stack;

    // ---- Block-stack captures (from block_stack.rs) ----
    //
    // `dec.hasher_state` holds `[h0..h7]` with `h[4..8]` doubling as the end-block flags
    // (see `end_block_flags()`). DYNCALL reads `h[4]`/`h[5]` as the caller stack depth and
    // caller overflow address; END reads its semantic flags through the typed `EndBlockFlags`
    // overlay.
    let addr = dec.addr;
    let addr_next = dec_next.addr;
    let h4 = dec.hasher_state[4];
    let h5 = dec.hasher_state[5];
    let h1_next = dec_next.hasher_state[1];
    let end_flags = dec.end_block_flags();

    let b0 = stk.b0;
    let b1 = stk.b1;
    let b0_next = stk_next.b0;
    let b1_next = stk_next.b1;

    let sys_ctx = local.system.ctx;
    let sys_ctx_next = next.system.ctx;

    // `fn_hash` is used by caller-frame additions (DYNCALL, CALL, SYSCALL), and `fn_hash_next`
    // is used by caller-frame END removals.
    let fn_hash = local.system.fn_hash;
    let fn_hash_next = next.system.fn_hash;

    // ---- u32 and Merkle-depth range-check + logpre captures (from range_logcap.rs) ----

    let user_helpers = dec.user_op_helpers();
    let f_u32rc = op_flags.u32_rc_op();
    let f_log_deferred = op_flags.log_deferred();

    // u32rc helpers: first 4 of the 6 user_op_helpers.
    let u32rc_helpers: [LB::Var; 4] = array::from_fn(|i| user_helpers[i]);

    // LOGDEFERRED transcript-state add/remove payloads.
    let state_prev: [LB::Var; 4] =
        array::from_fn(|i| user_helpers[HELPER_STATE_PREV_RANGE.start + i]);
    let state_new: [LB::Var; 4] = array::from_fn(|i| stk_next.get(STACK_STATE_NEW_RANGE.start + i));

    builder.next_column(ColumnActivity::Always, |col| {
        // ──────────── Main group: all opcode-gated interactions ────────────
        col.group("main_interactions", |g| {
            // ---- Block-stack relation (Continuation / CallerFrame tagged entries) ----

            // JOIN/SPLIT/SPAN/DYN: continuation push with `is_loop = 0`.
            let f = op_flags.join() + op_flags.split() + op_flags.span() + op_flags.dyn_op();
            g.add("join_split_span_dyn", f, || {
                let block_id = addr_next.into();
                let parent_id = addr.into();
                let is_loop = LB::Expr::ZERO;
                BlockStackMsg::Continuation { block_id, parent_id, is_loop }
            });

            // LOOP: push with `is_loop = 1`. Under do-while semantics LOOP reads no
            // stack input, as it unconditionally enters the loop.
            g.add("loop", op_flags.loop_op(), || {
                let block_id = addr_next.into();
                let parent_id = addr.into();
                let is_loop = LB::Expr::ONE;
                BlockStackMsg::Continuation { block_id, parent_id, is_loop }
            });

            // DYNCALL: caller-frame push with h[4]/h[5] carrying the caller stack depth
            // and overflow address.
            g.add("dyncall", op_flags.dyncall(), || {
                let block_id = addr_next.into();
                let parent_id = addr.into();
                let caller_ctx = sys_ctx.into();
                let caller_stack_depth = h4.into();
                let caller_overflow_addr = h5.into();
                let caller_fn_hash = fn_hash.map(LB::Expr::from);
                BlockStackMsg::CallerFrame {
                    block_id,
                    parent_id,
                    caller_ctx,
                    caller_stack_depth,
                    caller_overflow_addr,
                    caller_fn_hash,
                }
            });

            // CALL/SYSCALL: caller-frame push saving the caller state.
            let f = op_flags.call() + op_flags.syscall();
            g.add("call_syscall", f, || {
                let block_id = addr_next.into();
                let parent_id = addr.into();
                let caller_ctx = sys_ctx.into();
                let caller_stack_depth = b0.into();
                let caller_overflow_addr = b1.into();
                let caller_fn_hash = fn_hash.map(LB::Expr::from);
                BlockStackMsg::CallerFrame {
                    block_id,
                    parent_id,
                    caller_ctx,
                    caller_stack_depth,
                    caller_overflow_addr,
                    caller_fn_hash,
                }
            });

            // END of a continuation: pop with the stored is_loop.
            let restores_caller_frame: LB::Expr = end_flags.restores_caller_frame.into();
            let f = op_flags.end() * restores_caller_frame.not();
            g.remove("end_continuation", f, || {
                let block_id = addr.into();
                let parent_id = addr_next.into();
                let is_loop = end_flags.is_loop.into();
                BlockStackMsg::Continuation { block_id, parent_id, is_loop }
            });

            // END of a caller frame: pop with restored caller state.
            let f = op_flags.end() * restores_caller_frame;
            g.remove("end_caller_frame", f, || {
                let block_id = addr.into();
                let parent_id = addr_next.into();
                let caller_ctx = sys_ctx_next.into();
                let caller_stack_depth = b0_next.into();
                let caller_overflow_addr = b1_next.into();
                let caller_fn_hash = fn_hash_next.map(LB::Expr::from);
                BlockStackMsg::CallerFrame {
                    block_id,
                    parent_id,
                    caller_ctx,
                    caller_stack_depth,
                    caller_overflow_addr,
                    caller_fn_hash,
                }
            });

            // RESPAN: simultaneous push + pop — one batch under the RESPAN flag.
            g.batch("respan", op_flags.respan(), |b| {
                let block_id_add = addr_next.into();
                let parent_id_add = h1_next.into();
                let is_loop_add = LB::Expr::ZERO;
                b.add(
                    "respan_add",
                    BlockStackMsg::Continuation {
                        block_id: block_id_add,
                        parent_id: parent_id_add,
                        is_loop: is_loop_add,
                    },
                );
                let block_id_rem = addr.into();
                let parent_id_rem = h1_next.into();
                let is_loop_rem = LB::Expr::ZERO;
                b.remove(
                    "respan_remove",
                    BlockStackMsg::Continuation {
                        block_id: block_id_rem,
                        parent_id: parent_id_rem,
                        is_loop: is_loop_rem,
                    },
                );
            });

            // ---- u32 range-check removes (BusId::RangeCheck) ----
            // Four simultaneous range-check removals under the u32rc flag. Mutually
            // exclusive with all block-stack branches (u32 ops are disjoint from
            // control-flow ops) and with logpre (disjoint from LOGDEFERRED).
            g.batch("u32_range_check", f_u32rc, move |b| {
                for helper in u32rc_helpers {
                    let value = helper.into();
                    b.remove("u32rc_remove", RangeMsg { value });
                }
            });

            merkle::emit_core_range_checks::<LB, _>(g, ctx);

            // ---- Deferred-root updates (BusId::LogDeferredRoot) ----
            // Mutually exclusive with block-stack and range-check branches.
            // This relation conserves root commitments with multiplicity, not execution
            // order. Together with the initial zero and public final root boundaries,
            // hash chains end at a cleared root or the public final root.
            // Trusted code must prove the exact stack root consumed by each clear;
            // obligations outside those roots still require an external proof. A prover
            // may clear only a subset, so no addition index or clock is needed here.
            g.batch("log_deferred_state", f_log_deferred, move |b| {
                let state_prev_expr = state_prev.map(LB::Expr::from);
                b.remove("logpre_state_remove", LogDeferredMsg { state: state_prev_expr });
                let state_new_expr = state_new.map(LB::Expr::from);
                b.add("logpre_state_add", LogDeferredMsg { state: state_new_expr });
            });

            let root_to_clear: [LB::Var; 4] = array::from_fn(|i| stk.get(i));
            g.batch("clear_deferred_state", op_flags.clear_deferred(), |b| {
                b.remove(
                    "clear_deferred_state_remove",
                    LogDeferredMsg { state: root_to_clear.map(LB::Expr::from) },
                );
                // A constant new root adds no degree to the product of denominators.
                b.add(
                    "clear_deferred_state_add",
                    LogDeferredMsg {
                        state: array::from_fn(|_| LB::Expr::ZERO),
                    },
                );
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use miden_core::{
        Felt,
        field::{Field, PrimeCharacteristicRing, QuadFelt},
        operations::opcodes,
        utils::RowMajorMatrix,
    };
    use miden_stark::lookup::{Challenges, build_lookup_fractions};

    use crate::vm::{
        CoreCols, MidenAir,
        constraints::{
            columns::NUM_CORE_COLS,
            lookup::{BusId, messages::MIDEN_MAX_MESSAGE_WIDTH},
            op_flags::generate_test_row,
        },
        trace::log_deferred::HELPER_STATE_PREV_RANGE,
    };

    fn root_lookup_sum(rows: &[CoreCols<Felt>]) -> QuadFelt {
        let main = RowMajorMatrix::new(
            rows.iter().flat_map(|row| row.as_slice().iter().copied()).collect(),
            NUM_CORE_COLS,
        );
        let challenges = Challenges::<QuadFelt>::new(
            QuadFelt::from_u32(7),
            QuadFelt::from_u32(11),
            MIDEN_MAX_MESSAGE_WIDTH,
            BusId::COUNT,
        );
        let fractions = build_lookup_fractions(&MidenAir::Core, &main, None, &[], &challenges);
        let mut offset = 0;
        let mut sum = QuadFelt::ZERO;
        for (i, &count) in fractions.counts().iter().enumerate() {
            if i % fractions.num_columns() == 0 {
                for &(multiplicity, denominator) in &fractions.fractions()[offset..offset + count] {
                    sum += denominator.inverse() * multiplicity;
                }
            }
            offset += count;
        }
        sum
    }

    #[test]
    fn clear_deferred_consumes_the_root_on_the_stack() {
        let log = generate_test_row(opcodes::LOGDEFERRED.into());
        let mut logged = generate_test_row(opcodes::NOOP.into());
        let mut clear = generate_test_row(opcodes::CLEARDEFERRED.into());
        let mut after = generate_test_row(opcodes::NOOP.into());
        for i in 0..4 {
            let limb = Felt::from_u32(100 + i as u32);
            logged.stack.top[i] = limb;
            clear.stack.top[i] = limb;
            after.stack.top[i] = limb;
            // Clear has no root helper witness. Forging the LOGDEFERRED helper range must not
            // change which root it consumes.
            clear.decoder.hasher_state[2 + HELPER_STATE_PREV_RANGE.start + i] = limb + Felt::ONE;
        }

        // The log starts at zero, and clearing returns to zero, so the root bus telescopes.
        assert_eq!(
            root_lookup_sum(&[log.clone(), logged.clone(), clear.clone(), after.clone()]),
            QuadFelt::ZERO
        );

        for i in 0..4 {
            let mut forged = clear.clone();
            forged.stack.top[i] += Felt::ONE;
            assert_ne!(
                root_lookup_sum(&[log.clone(), logged.clone(), forged, after.clone()]),
                QuadFelt::ZERO,
                "clearing must consume the root on the stack, including limb {i}"
            );
        }
    }

    #[test]
    fn clear_deferred_cannot_discard_a_later_unverified_root() {
        let log_a = generate_test_row(opcodes::LOGDEFERRED.into());
        let mut clear = generate_test_row(opcodes::CLEARDEFERRED.into());
        let mut log_b = generate_test_row(opcodes::LOGDEFERRED.into());
        let mut after = generate_test_row(opcodes::NOOP.into());
        for i in 0..4 {
            let root_a = Felt::from_u32(100 + i as u32);
            let root_b = Felt::from_u32(200 + i as u32);
            clear.stack.top[i] = root_a;
            log_b.stack.top[i] = root_a;
            log_b.decoder.hasher_state[2 + HELPER_STATE_PREV_RANGE.start + i] = root_a;
            after.stack.top[i] = root_b;

            // An unconstrained helper root would let clear consume the later log's output,
            // balancing 0 -> A -> B -> 0 after trusted code verified only A. The clear opcode
            // must consume A from its stack even when a malicious helper claims B.
            clear.decoder.hasher_state[2 + HELPER_STATE_PREV_RANGE.start + i] = root_b;
        }
        assert_ne!(
            root_lookup_sum(&[log_a, clear, log_b, after]),
            QuadFelt::ZERO,
            "a later logged obligation must remain in the final root"
        );
    }
}
