//! Bus-scoped operation flags for the LogUp lookup argument.
//!
//! [`LookupOpFlags`] is a narrower cousin of [`crate::vm::constraints::op_flags::OpFlags`] that
//! carries only the ~32 flags read by emitters in the
//! [`lookup::buses`](crate::vm::constraints::lookup::buses) module. That is enough to gate every
//! interaction without building the ~150-field surface `OpFlags` exposes to the stack,
//! decoder, and chiplet constraint code.
//!
//! There are two construction paths:
//!
//! - [`from_main_cols`](LookupOpFlags::from_main_cols): polynomial, shared by the constraint-path
//!   adapter and the debug builders. Mirrors the relevant parts of
//!   [`OpFlags::new`](crate::vm::constraints::op_flags::OpFlags::new) but skips every prefix
//!   product that would feed only unused flags.
//! - [`from_boolean_row`](LookupOpFlags::from_boolean_row): prover-path override that decodes the
//!   7-bit opcode as a `u8` and flips exactly one flag per row. This avoids Felt arithmetic for
//!   discrete flags.
//!
//! The method-accessor shape mirrors `OpFlags` so the bus emitters read
//! `op_flags.join()` / `op_flags.overflow()` etc. without caring which constructor ran.

use core::array;

use miden_core::{
    Felt,
    field::{Algebra, PrimeCharacteristicRing},
    operations::opcodes,
};

use crate::vm::constraints::{
    decoder::columns::DecoderCols, op_flags::get_op_index, stack::columns::StackCols,
};

// LOOKUP OP FLAGS
// ================================================================================================

/// Subset of [`OpFlags`](crate::vm::constraints::op_flags::OpFlags) consumed by the LogUp bus
/// emitters.
///
/// Parameterised by the expression type `E` so the same struct serves the symbolic constraint
/// path and the concrete-row prover path. Individual opcode flags are mutually exclusive.
/// Composite flags can overlap, e.g. U32ADD3 selects both arithmetic and ternary checks.
pub struct LookupOpFlags<E> {
    // -- Degree-4 individual ops (current row) --------------------------------------------------
    end: E,
    respan: E,
    call: E,
    syscall: E,
    mrupdate: E,
    cryptostream: E,
    u32div: E,

    // -- Degree-5 individual ops ----------------------------------------------------------------
    join: E,
    split: E,
    span: E,
    loop_op: E,
    dyn_op: E,
    dyncall: E,
    push: E,
    compress: E,
    mpverify: E,
    mstream: E,
    pipe: E,
    evalcircuit: E,
    log_deferred: E,
    hornerbase: E,
    hornerext: E,

    // -- Degree-7 individual ops ----------------------------------------------------------------
    clear_deferred: E,
    mload: E,
    mstore: E,
    mloadw: E,
    mstorew: E,
    u32and: E,
    u32xor: E,

    // -- Next-row control flow (degree 4) -------------------------------------------------------
    end_next: E,
    repeat_next: E,
    respan_next: E,
    halt_next: E,

    // -- Composite flags ------------------------------------------------------------------------
    left_shift: E,
    right_shift: E,
    overflow: E,
    u32_rc_op: E,
    u32_arithmetic: E,
    u32_ternary: E,
}

// CONSTRUCTORS
// ================================================================================================

impl<E> LookupOpFlags<E>
where
    E: PrimeCharacteristicRing + Clone,
{
    /// Polynomial constructor used by the constraint-path adapter and the debug builders.
    ///
    /// Mirrors the structure of [`OpFlags::new`](crate::vm::constraints::op_flags::OpFlags::new)
    /// but computes only the prefix products needed for the ~32 bus-consumed flags. The
    /// shared `b32 / b321 / b3210 / b432` prefix tables are still built once up-front so
    /// the per-flag cost is a single multiplication each.
    pub fn from_main_cols<V>(
        decoder: &DecoderCols<V>,
        stack: &StackCols<V>,
        decoder_next: &DecoderCols<V>,
    ) -> Self
    where
        V: Copy,
        E: Algebra<V>,
    {
        // -- Bit selectors: bits[k][0] = 1 - b_k, bits[k][1] = b_k --------------------------
        let bits: [[E; 2]; 7] = array::from_fn(|k| {
            let val = decoder.op_bits[k];
            [E::ONE - val, val.into()]
        });

        // -- Shared prefix product tables (same shape as OpFlags::new) ----------------------
        let b32: [E; 4] = array::from_fn(|i| bits[3][i >> 1].clone() * bits[2][i & 1].clone());
        let b321: [E; 8] = array::from_fn(|i| b32[i >> 1].clone() * bits[1][i & 1].clone());
        let b3210: [E; 16] = array::from_fn(|i| b321[i >> 1].clone() * bits[0][i & 1].clone());
        let b432: [E; 8] = array::from_fn(|i| bits[4][i >> 2].clone() * b32[i & 3].clone());

        // -- Degree-7 subset --------------------------------------------------------------
        // deg-7 flag(op) = b654[op >> 4] * b321[(op >> 1) & 7] * bits[0][op & 1].
        // All bus-consumed deg-7 opcodes have b6=0, so we only need b654[0] (b5=0,b4=0)
        // for CLEARDEFERRED/MLOAD and b654[2] (b5=1,b4=0) for the rest.
        let b654_0 = bits[6][0].clone() * bits[5][0].clone() * bits[4][0].clone();
        let b654_2 = bits[6][0].clone() * bits[5][1].clone() * bits[4][0].clone();
        let deg7 = |b654: &E, op: u8| -> E {
            let op = op as usize;
            b654.clone() * b321[(op >> 1) & 7].clone() * bits[0][op & 1].clone()
        };
        let clear_deferred = deg7(&b654_0, opcodes::CLEARDEFERRED);
        let mload = deg7(&b654_0, opcodes::MLOAD);
        let u32and = deg7(&b654_2, opcodes::U32AND);
        let u32xor = deg7(&b654_2, opcodes::U32XOR);
        let mloadw = deg7(&b654_2, opcodes::MLOADW);
        let mstore = deg7(&b654_2, opcodes::MSTORE);
        let mstorew = deg7(&b654_2, opcodes::MSTOREW);

        // -- Degree-5 subset --------------------------------------------------------------
        let deg5_extra: E = decoder.extra[0].into();
        let deg5 = |op: u8| -> E { deg5_extra.clone() * b3210[get_op_index(op)].clone() };
        let compress = deg5(opcodes::COMPRESS);
        let mpverify = deg5(opcodes::MPVERIFY);
        let pipe = deg5(opcodes::PIPE);
        let mstream = deg5(opcodes::MSTREAM);
        let split = deg5(opcodes::SPLIT);
        let loop_op = deg5(opcodes::LOOP);
        let span = deg5(opcodes::SPAN);
        let join = deg5(opcodes::JOIN);
        let dyn_op = deg5(opcodes::DYN);
        let push = deg5(opcodes::PUSH);
        let dyncall = deg5(opcodes::DYNCALL);
        let evalcircuit = deg5(opcodes::EVALCIRCUIT);
        let log_deferred = deg5(opcodes::LOGDEFERRED);
        let hornerbase = deg5(opcodes::HORNERBASE);
        let hornerext = deg5(opcodes::HORNEREXT);

        // -- Degree-4 subset --------------------------------------------------------------
        let deg4_extra: E = decoder.extra[1].into();
        let deg4 = |op: u8| -> E { b432[get_op_index(op)].clone() * deg4_extra.clone() };
        let end = deg4(opcodes::END);
        let repeat = deg4(opcodes::REPEAT);
        let respan = deg4(opcodes::RESPAN);
        let call = deg4(opcodes::CALL);
        let syscall = deg4(opcodes::SYSCALL);
        let mrupdate = deg4(opcodes::MRUPDATE);
        let cryptostream = deg4(opcodes::CRYPTOSTREAM);

        // -- Next-row control flow (END / REPEAT / RESPAN / HALT) --------------------------
        // prefix = extra[1]' * b4' = b6'*b5'*b4'. Distinguishes among the four deg-4 ops
        // under the `0b0111_xxxx` family via (b3', b2').
        let (end_next, repeat_next, respan_next, halt_next) = {
            let prefix: E = decoder_next.extra[1].into();
            let prefix = prefix * decoder_next.op_bits[4];
            let b3n: E = decoder_next.op_bits[3].into();
            let b2n: E = decoder_next.op_bits[2].into();
            let nb3n = E::ONE - b3n.clone();
            let nb2n = E::ONE - b2n.clone();
            (
                prefix.clone() * nb3n.clone() * nb2n.clone(), // END:    nb3' * nb2'
                prefix.clone() * nb3n * b2n.clone(),          // REPEAT: nb3' * b2'
                prefix.clone() * b3n.clone() * nb2n,          // RESPAN: b3'  * nb2'
                prefix * b3n * b2n,                           // HALT:   b3'  * b2'
            )
        };

        // -- Composite flags --------------------------------------------------------------
        // The decoder constrains extra[0] and extra[1] to prefixes 101 and 11. This leaves
        // a linear selector for 100, so both arithmetic selectors have degree 3.
        let u32_rc_op = bits[6][1].clone() - deg5_extra - deg4_extra;
        let u32_ternary = u32_rc_op.clone() * b32[3].clone();
        let u32_arithmetic = u32_rc_op.clone() * bits[3][0].clone() + u32_ternary.clone();
        let u32div = u32_rc_op.clone() * b321[get_op_index(opcodes::U32DIV)].clone();

        // right_shift (degree 5): prefix_011 + PUSH + U32SPLIT.
        let u32split = u32_rc_op.clone() * b321[get_op_index(opcodes::U32SPLIT)].clone();
        let prefix_01 = bits[6][0].clone() * bits[5][1].clone();
        let prefix_011 = prefix_01.clone() * bits[4][1].clone();
        let right_shift = prefix_011 + push.dup() + u32split;

        // left_shift (degree 5):
        //   prefix_010 + u32_ternary + SPLIT + REPEAT + END*is_loop + DYN.
        //   prefix_010 includes FRIE2F4, which rewrites s0..s14 but still decrements stack depth.
        // DYNCALL intentionally excluded (see OpFlags::left_shift). LOOP is also excluded: under
        // do-while semantics the LOOP op reads no stack input.
        let prefix_010 = prefix_01 * bits[4][0].clone();
        let is_loop = decoder.end_block_flags().is_loop;
        let end_loop = end.clone() * is_loop;
        let left_shift =
            prefix_010 + u32_ternary.clone() + split.clone() + repeat + end_loop + dyn_op.clone();

        // overflow = (b0 - 16) * h0, degree 2 (uses stack columns, not decoder).
        let b0: E = stack.b0.into();
        let overflow = (b0 - E::from_u64(16)) * stack.h0;

        Self {
            end,
            respan,
            call,
            syscall,
            mrupdate,
            cryptostream,
            join,
            split,
            span,
            loop_op,
            dyn_op,
            dyncall,
            push,
            compress,
            mpverify,
            mstream,
            pipe,
            evalcircuit,
            log_deferred,
            hornerbase,
            hornerext,
            u32div,
            clear_deferred,
            mload,
            mstore,
            mloadw,
            mstorew,
            u32and,
            u32xor,
            end_next,
            repeat_next,
            respan_next,
            halt_next,
            left_shift,
            right_shift,
            overflow,
            u32_rc_op,
            u32_arithmetic,
            u32_ternary,
        }
    }
}

// BOOLEAN FAST PATH (PROVER)
// ================================================================================================

impl LookupOpFlags<Felt> {
    /// Constructor used by the prover-path adapter.
    ///
    /// Decodes the 7-bit opcode from `decoder.op_bits` as a `u8` and flips exactly one
    /// (or no) flag instead of building the polynomial products that
    /// [`from_main_cols`](LookupOpFlags::from_main_cols) builds. Semantics match
    /// `from_main_cols` on any valid trace. op_bits are 0/1 by the decoder's boolean
    /// constraint, and the `is_loop` hasher slot that gates `left_shift`'s END term is also 0/1 on
    /// valid traces.
    ///
    /// When `debug_assertions` is on, the output is cross-checked field-by-field against
    /// `from_main_cols` so divergences surface immediately in tests.
    pub fn from_boolean_row(
        decoder: &DecoderCols<Felt>,
        stack: &StackCols<Felt>,
        decoder_next: &DecoderCols<Felt>,
    ) -> Self {
        let opcode = decode_opcode_u8(&decoder.op_bits);
        let opcode_next = decode_opcode_u8(&decoder_next.op_bits);

        let mut f = Self::all_zero();

        // One match statement per row. Inactive degree-7 rows fall through the default arm.
        match opcode {
            opcodes::JOIN => f.join = Felt::ONE,
            opcodes::SPLIT => f.split = Felt::ONE,
            opcodes::SPAN => f.span = Felt::ONE,
            opcodes::LOOP => f.loop_op = Felt::ONE,
            opcodes::DYN => f.dyn_op = Felt::ONE,
            opcodes::DYNCALL => f.dyncall = Felt::ONE,
            opcodes::PUSH => f.push = Felt::ONE,
            opcodes::COMPRESS => f.compress = Felt::ONE,
            opcodes::MPVERIFY => f.mpverify = Felt::ONE,
            opcodes::MSTREAM => f.mstream = Felt::ONE,
            opcodes::PIPE => f.pipe = Felt::ONE,
            opcodes::EVALCIRCUIT => f.evalcircuit = Felt::ONE,
            opcodes::LOGDEFERRED => f.log_deferred = Felt::ONE,
            opcodes::HORNERBASE => f.hornerbase = Felt::ONE,
            opcodes::HORNEREXT => f.hornerext = Felt::ONE,
            opcodes::END => f.end = Felt::ONE,
            opcodes::REPEAT => {},
            opcodes::RESPAN => f.respan = Felt::ONE,
            opcodes::CALL => f.call = Felt::ONE,
            opcodes::SYSCALL => f.syscall = Felt::ONE,
            opcodes::MRUPDATE => f.mrupdate = Felt::ONE,
            opcodes::CRYPTOSTREAM => f.cryptostream = Felt::ONE,
            opcodes::CLEARDEFERRED => f.clear_deferred = Felt::ONE,
            opcodes::MLOAD => f.mload = Felt::ONE,
            opcodes::MSTORE => f.mstore = Felt::ONE,
            opcodes::MLOADW => f.mloadw = Felt::ONE,
            opcodes::MSTOREW => f.mstorew = Felt::ONE,
            opcodes::U32AND => f.u32and = Felt::ONE,
            opcodes::U32XOR => f.u32xor = Felt::ONE,
            opcodes::U32DIV => f.u32div = Felt::ONE,
            _ => {},
        }
        match opcode_next {
            opcodes::END => f.end_next = Felt::ONE,
            opcodes::REPEAT => f.repeat_next = Felt::ONE,
            opcodes::RESPAN => f.respan_next = Felt::ONE,
            opcodes::HALT => f.halt_next = Felt::ONE,
            _ => {},
        }

        // -- Composite flags via integer range tests ------------------------------------
        // u32_rc_op: 1 iff opcode is a degree-6 u32 op (opcodes 64..80).
        f.u32_rc_op = bool_to_felt((64..80).contains(&opcode));
        let ternary = matches!(opcode, opcodes::U32ADD3 | opcodes::U32MADD);
        f.u32_ternary = bool_to_felt(ternary);
        f.u32_arithmetic =
            bool_to_felt((opcodes::U32ADD..opcodes::U32SPLIT).contains(&opcode) || ternary);
        // right_shift: prefix_011 (opcodes 48..64) + PUSH + U32SPLIT.
        f.right_shift = bool_to_felt(
            (48..64).contains(&opcode) || opcode == opcodes::PUSH || opcode == opcodes::U32SPLIT,
        );
        // left_shift: prefix_010 (opcodes 32..48, including FRIE2F4) + U32ADD3/U32MADD
        // + SPLIT/REPEAT/DYN + END*is_loop. DYNCALL and LOOP are excluded; see OpFlags::left_shift.
        let is_end_loop = opcode == opcodes::END && decoder.end_block_flags().is_loop == Felt::ONE;
        f.left_shift = bool_to_felt(
            (32..48).contains(&opcode)
                || ternary
                || matches!(opcode, opcodes::SPLIT | opcodes::REPEAT | opcodes::DYN)
                || is_end_loop,
        );

        // overflow uses non-boolean stack columns, so keep the Felt expression.
        f.overflow = (stack.b0 - Felt::from_u64(16)) * stack.h0;

        // -- Debug parity check -----------------------------------------------------------
        // Cross-check against the polynomial path. `from_main_cols` always produces
        // identical output on valid traces. Mismatches here indicate either (a) a bug in
        // this path or (b) a non-boolean op_bits row, which the decoder constraint
        // would also reject.
        #[cfg(debug_assertions)]
        f.assert_matches_polynomial(decoder, stack, decoder_next);

        f
    }

    fn all_zero() -> Self {
        Self {
            end: Felt::ZERO,
            respan: Felt::ZERO,
            call: Felt::ZERO,
            syscall: Felt::ZERO,
            mrupdate: Felt::ZERO,
            cryptostream: Felt::ZERO,
            join: Felt::ZERO,
            split: Felt::ZERO,
            span: Felt::ZERO,
            loop_op: Felt::ZERO,
            dyn_op: Felt::ZERO,
            dyncall: Felt::ZERO,
            push: Felt::ZERO,
            compress: Felt::ZERO,
            mpverify: Felt::ZERO,
            mstream: Felt::ZERO,
            pipe: Felt::ZERO,
            evalcircuit: Felt::ZERO,
            log_deferred: Felt::ZERO,
            hornerbase: Felt::ZERO,
            hornerext: Felt::ZERO,
            u32div: Felt::ZERO,
            clear_deferred: Felt::ZERO,
            mload: Felt::ZERO,
            mstore: Felt::ZERO,
            mloadw: Felt::ZERO,
            mstorew: Felt::ZERO,
            u32and: Felt::ZERO,
            u32xor: Felt::ZERO,
            end_next: Felt::ZERO,
            repeat_next: Felt::ZERO,
            respan_next: Felt::ZERO,
            halt_next: Felt::ZERO,
            left_shift: Felt::ZERO,
            right_shift: Felt::ZERO,
            overflow: Felt::ZERO,
            u32_rc_op: Felt::ZERO,
            u32_arithmetic: Felt::ZERO,
            u32_ternary: Felt::ZERO,
        }
    }

    #[cfg(debug_assertions)]
    fn assert_matches_polynomial(
        &self,
        decoder: &DecoderCols<Felt>,
        stack: &StackCols<Felt>,
        decoder_next: &DecoderCols<Felt>,
    ) {
        let p = Self::from_main_cols::<Felt>(decoder, stack, decoder_next);
        // The deg-5/7 row flags can appear in out-of-range rows where op_bits aren't
        // strictly boolean (e.g. the padded tail of a trace); only cross-check on
        // genuinely boolean rows so this doesn't fire on harmless padding.
        if !decoder.op_bits.iter().all(|b| *b == Felt::ZERO || *b == Felt::ONE) {
            return;
        }
        macro_rules! check {
            ($($name:ident),* $(,)?) => {
                $(
                    debug_assert_eq!(
                        self.$name, p.$name,
                        concat!("LookupOpFlags parity: ", stringify!($name)),
                    );
                )*
            };
        }
        check!(
            end,
            respan,
            call,
            syscall,
            mrupdate,
            cryptostream,
            join,
            split,
            span,
            loop_op,
            dyn_op,
            dyncall,
            push,
            compress,
            mpverify,
            mstream,
            pipe,
            evalcircuit,
            log_deferred,
            hornerbase,
            hornerext,
            u32div,
            clear_deferred,
            mload,
            mstore,
            mloadw,
            mstorew,
            u32and,
            u32xor,
            end_next,
            repeat_next,
            respan_next,
            halt_next,
            left_shift,
            right_shift,
            overflow,
            u32_rc_op,
            u32_arithmetic,
            u32_ternary,
        );
    }
}

/// Decodes a 7-bit opcode out of boolean op-bit columns. On a valid trace every `op_bits[k]`
/// is in `{0, 1}`; anything else is undefined but also rejected by the decoder's boolean
/// constraints, so this isn't a safety-critical conversion.
#[inline]
fn decode_opcode_u8(op_bits: &[Felt; 7]) -> u8 {
    let mut out = 0u8;
    for (k, bit) in op_bits.iter().enumerate() {
        out |= ((bit.as_canonical_u64() & 1) as u8) << k;
    }
    out
}

#[inline]
fn bool_to_felt(b: bool) -> Felt {
    if b { Felt::ONE } else { Felt::ZERO }
}

// STATE ACCESSORS
// ================================================================================================

macro_rules! accessors {
    ($( $(#[$meta:meta])* $name:ident ),* $(,)?) => {
        impl<E: Clone> LookupOpFlags<E> {
            $(
                $(#[$meta])*
                #[inline(always)]
                pub fn $name(&self) -> E {
                    self.$name.clone()
                }
            )*
        }
    };
}

accessors!(
    // Degree-4 individual ops
    end,
    respan,
    call,
    syscall,
    mrupdate,
    cryptostream,
    u32div,
    // Degree-5 individual ops
    join,
    split,
    span,
    loop_op,
    dyn_op,
    dyncall,
    push,
    compress,
    mpverify,
    mstream,
    pipe,
    evalcircuit,
    log_deferred,
    hornerbase,
    hornerext,
    // Degree-7 individual ops
    clear_deferred,
    mload,
    mstore,
    mloadw,
    mstorew,
    u32and,
    u32xor,
    // Next-row control flow
    end_next,
    repeat_next,
    respan_next,
    halt_next,
    // Composite flags
    left_shift,
    right_shift,
    overflow,
    u32_rc_op,
    u32_arithmetic,
    u32_ternary,
);

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use miden_core::{
        Felt, ONE, ZERO,
        operations::{Operation, opcodes},
    };

    use super::LookupOpFlags;
    use crate::vm::constraints::op_flags::generate_test_row;

    /// Tests `u32_rc_op` flag for u32 operations.
    #[test]
    fn u32_rc_op_flag() {
        // U32 operations that require range checks (degree 6).
        let u32_ops = [
            Operation::U32add,
            Operation::U32sub,
            Operation::U32mul,
            Operation::U32div,
            Operation::U32split,
            Operation::U32assert2(ZERO),
            Operation::U32add3,
            Operation::U32madd,
        ];

        for op in u32_ops {
            let flags = flags_for_opcode(op.op_code().into());
            assert_eq!(flags.u32_rc_op(), ONE, "u32_rc_op should be ONE for {op:?}");
        }

        // Non-u32 operations.
        let non_u32_ops = [
            Operation::Add,
            Operation::Mul,
            Operation::And, // Bitwise AND is degree 7, not u32.
        ];

        for op in non_u32_ops {
            let flags = flags_for_opcode(op.op_code().into());
            assert_eq!(flags.u32_rc_op(), ZERO, "u32_rc_op should be ZERO for {op:?}");
        }
    }

    #[test]
    fn u32_arithmetic_flags_are_exact_for_valid_opcodes() {
        for opcode in valid_opcodes() {
            let flags = flags_for_opcode(opcode);
            let opcode = opcode as u8;
            let ternary = matches!(opcode, opcodes::U32ADD3 | opcodes::U32MADD);
            let binary = matches!(
                opcode,
                opcodes::U32ADD | opcodes::U32SUB | opcodes::U32MUL | opcodes::U32DIV
            );
            assert_eq!(
                flags.u32div(),
                super::bool_to_felt(opcode == opcodes::U32DIV),
                "opcode {opcode}"
            );
            assert_eq!(flags.u32_ternary(), super::bool_to_felt(ternary), "opcode {opcode}");
            assert_eq!(
                flags.u32_arithmetic(),
                super::bool_to_felt(binary || ternary),
                "opcode {opcode}"
            );
        }
    }

    /// Covers the row-disjointness assumption used by the block-hash/op-group merged column.
    #[test]
    fn block_hash_and_op_group_selectors_are_disjoint() {
        let block_hash_ops = [
            opcodes::JOIN,
            opcodes::SPLIT,
            opcodes::LOOP,
            opcodes::DYN,
            opcodes::DYNCALL,
            opcodes::CALL,
            opcodes::SYSCALL,
            opcodes::END,
        ];

        for opcode in block_hash_ops {
            let row = generate_test_row(opcode.into());
            let row_next = generate_test_row(0);
            let flags = LookupOpFlags::from_main_cols(&row.decoder, &row.stack, &row_next.decoder);

            assert_eq!(block_hash_selector(&flags), ONE, "block-hash selector for {opcode}");
            assert_eq!(
                op_group_selector(
                    row.decoder.in_span,
                    row.decoder.group_count,
                    row_next.decoder.group_count,
                    row.decoder.full_batch,
                    row.decoder.batch_size_code,
                ),
                ZERO,
                "op-group selector for block-hash opcode {opcode}",
            );
        }

        let repeat = generate_test_row(opcodes::REPEAT.into());
        let repeat_next = generate_test_row(0);
        let repeat_flags =
            LookupOpFlags::from_main_cols(&repeat.decoder, &repeat.stack, &repeat_next.decoder);
        assert_eq!(block_hash_selector(&repeat_flags), ZERO, "REPEAT adds no block-hash entry");
        assert_eq!(
            op_group_selector(
                repeat.decoder.in_span,
                repeat.decoder.group_count,
                repeat_next.decoder.group_count,
                repeat.decoder.full_batch,
                repeat.decoder.batch_size_code,
            ),
            ZERO,
            "REPEAT is not an op-group selector",
        );

        for opcode in [opcodes::SPAN, opcodes::RESPAN] {
            let mut row = generate_test_row(opcode.into());
            row.decoder.full_batch = ONE;
            row.decoder.batch_size_code = ZERO;
            let row_next = generate_test_row(0);
            let flags = LookupOpFlags::from_main_cols(&row.decoder, &row.stack, &row_next.decoder);

            assert_eq!(block_hash_selector(&flags), ZERO, "block-hash selector for {opcode}");
            assert_eq!(
                op_group_selector(
                    row.decoder.in_span,
                    row.decoder.group_count,
                    row_next.decoder.group_count,
                    row.decoder.full_batch,
                    row.decoder.batch_size_code,
                ),
                ONE,
                "op-group batch selector for {opcode}",
            );
        }

        let mut row = generate_test_row(opcodes::ADD.into());
        row.decoder.in_span = ONE;
        row.decoder.group_count = Felt::new_unchecked(2);
        let mut row_next = generate_test_row(0);
        row_next.decoder.group_count = ONE;
        let flags = LookupOpFlags::from_main_cols(&row.decoder, &row.stack, &row_next.decoder);

        assert_eq!(block_hash_selector(&flags), ZERO, "block-hash selector inside a span");
        assert_eq!(
            op_group_selector(
                row.decoder.in_span,
                row.decoder.group_count,
                row_next.decoder.group_count,
                row.decoder.full_batch,
                row.decoder.batch_size_code,
            ),
            ONE,
            "op-group removal selector inside a span",
        );
    }

    fn block_hash_selector(flags: &LookupOpFlags<Felt>) -> Felt {
        flags.join()
            + flags.split()
            + flags.loop_op()
            + flags.dyn_op()
            + flags.dyncall()
            + flags.call()
            + flags.syscall()
            + flags.end()
    }

    fn op_group_selector(
        in_span: Felt,
        group_count: Felt,
        group_count_next: Felt,
        full_batch: Felt,
        batch_size_code: Felt,
    ) -> Felt {
        let selectors = crate::vm::constraints::decoder::batch::OpBatchSelectors::new(
            full_batch,
            batch_size_code,
        );
        let batch_selector = selectors.groups_8 + selectors.groups_4 + selectors.groups_2;
        let removal_selector = in_span * (group_count - group_count_next);
        batch_selector + removal_selector
    }

    fn flags_for_opcode(opcode: usize) -> LookupOpFlags<Felt> {
        let row = generate_test_row(opcode);
        let row_next = generate_test_row(0);
        LookupOpFlags::from_main_cols(&row.decoder, &row.stack, &row_next.decoder)
    }

    fn valid_opcodes() -> impl Iterator<Item = usize> {
        let degree7 = 0..=63;
        let degree6 = (64..=79).step_by(2);
        let degree5 = 80..=95;
        let degree4 = (96..=127).step_by(4);
        degree7.chain(degree6).chain(degree5).chain(degree4)
    }

    #[test]
    fn boolean_row_matches_polynomial_for_all_valid_opcodes() {
        for opcode in valid_opcodes() {
            let row = generate_test_row(opcode);
            let row_next = generate_test_row(0);
            let polynomial =
                LookupOpFlags::from_main_cols(&row.decoder, &row.stack, &row_next.decoder);
            let boolean =
                LookupOpFlags::from_boolean_row(&row.decoder, &row.stack, &row_next.decoder);

            assert_flags_match(&alloc::format!("opcode {opcode}"), &boolean, &polynomial);
        }

        let mut row = generate_test_row(opcodes::END.into());
        row.decoder.hasher_state[5] = ONE;
        let row_next = generate_test_row(0);
        let polynomial = LookupOpFlags::from_main_cols(&row.decoder, &row.stack, &row_next.decoder);
        let boolean = LookupOpFlags::from_boolean_row(&row.decoder, &row.stack, &row_next.decoder);
        assert_flags_match("loop end", &boolean, &polynomial);
    }

    #[test]
    fn boolean_row_matches_polynomial_for_chiplet_request_ops() {
        type FlagAccessor = fn(&LookupOpFlags<Felt>) -> Felt;
        let cases: [(&str, u8, FlagAccessor); 27] = [
            ("join", opcodes::JOIN, LookupOpFlags::<Felt>::join),
            ("split", opcodes::SPLIT, LookupOpFlags::<Felt>::split),
            ("loop", opcodes::LOOP, LookupOpFlags::<Felt>::loop_op),
            ("span", opcodes::SPAN, LookupOpFlags::<Felt>::span),
            ("call", opcodes::CALL, LookupOpFlags::<Felt>::call),
            ("syscall", opcodes::SYSCALL, LookupOpFlags::<Felt>::syscall),
            ("respan", opcodes::RESPAN, LookupOpFlags::<Felt>::respan),
            ("end", opcodes::END, LookupOpFlags::<Felt>::end),
            ("dyn", opcodes::DYN, LookupOpFlags::<Felt>::dyn_op),
            ("dyncall", opcodes::DYNCALL, LookupOpFlags::<Felt>::dyncall),
            ("compress", opcodes::COMPRESS, LookupOpFlags::<Felt>::compress),
            ("mpverify", opcodes::MPVERIFY, LookupOpFlags::<Felt>::mpverify),
            ("mrupdate", opcodes::MRUPDATE, LookupOpFlags::<Felt>::mrupdate),
            ("mload", opcodes::MLOAD, LookupOpFlags::<Felt>::mload),
            ("mstore", opcodes::MSTORE, LookupOpFlags::<Felt>::mstore),
            ("mloadw", opcodes::MLOADW, LookupOpFlags::<Felt>::mloadw),
            ("mstorew", opcodes::MSTOREW, LookupOpFlags::<Felt>::mstorew),
            ("mstream", opcodes::MSTREAM, LookupOpFlags::<Felt>::mstream),
            ("pipe", opcodes::PIPE, LookupOpFlags::<Felt>::pipe),
            ("cryptostream", opcodes::CRYPTOSTREAM, LookupOpFlags::<Felt>::cryptostream),
            ("hornerbase", opcodes::HORNERBASE, LookupOpFlags::<Felt>::hornerbase),
            ("hornerext", opcodes::HORNEREXT, LookupOpFlags::<Felt>::hornerext),
            ("u32div", opcodes::U32DIV, LookupOpFlags::<Felt>::u32div),
            ("u32and", opcodes::U32AND, LookupOpFlags::<Felt>::u32and),
            ("u32xor", opcodes::U32XOR, LookupOpFlags::<Felt>::u32xor),
            ("evalcircuit", opcodes::EVALCIRCUIT, LookupOpFlags::<Felt>::evalcircuit),
            ("log_deferred", opcodes::LOGDEFERRED, LookupOpFlags::<Felt>::log_deferred),
        ];

        for (name, opcode, get_flag) in cases {
            let row = generate_test_row(opcode.into());
            let row_next = generate_test_row(0);
            let polynomial =
                LookupOpFlags::from_main_cols(&row.decoder, &row.stack, &row_next.decoder);
            let boolean =
                LookupOpFlags::from_boolean_row(&row.decoder, &row.stack, &row_next.decoder);

            assert_eq!(get_flag(&polynomial), ONE, "{name} polynomial flag should be active");
            assert_eq!(get_flag(&boolean), ONE, "{name} boolean flag should be active");
            assert_flags_match(name, &boolean, &polynomial);
        }
    }

    fn assert_flags_match(
        name: &str,
        actual: &LookupOpFlags<Felt>,
        expected: &LookupOpFlags<Felt>,
    ) {
        macro_rules! check {
            ($($field:ident),* $(,)?) => {
                $(
                    assert_eq!(
                        actual.$field,
                        expected.$field,
                        "{}: {} flag mismatch",
                        name,
                        stringify!($field),
                    );
                )*
            };
        }

        check!(
            end,
            respan,
            call,
            syscall,
            mrupdate,
            cryptostream,
            join,
            split,
            span,
            loop_op,
            dyn_op,
            dyncall,
            push,
            compress,
            mpverify,
            mstream,
            pipe,
            evalcircuit,
            log_deferred,
            hornerbase,
            hornerext,
            u32div,
            clear_deferred,
            mload,
            mstore,
            mloadw,
            mstorew,
            u32and,
            u32xor,
            end_next,
            repeat_next,
            respan_next,
            halt_next,
            left_shift,
            right_shift,
            overflow,
            u32_rc_op,
            u32_arithmetic,
            u32_ternary,
        );
    }
}
