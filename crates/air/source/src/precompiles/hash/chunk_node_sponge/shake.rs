//! Binds each SHAKE256 invocation to the frame and the two adjacent byte segments.

use core::array;

use miden_core::{Felt, program::domain::Fips202PrecompileDomain};
use miden_crypto::hash::eidos::EidosDomain;
use miden_precompiles::fips202::SHAKE256_OP;
use miden_stark::{
    air::LiftedAirBuilder,
    lookup::{Deg, LookupBatch, LookupBuilder, LookupColumn, LookupGroup},
};
use p3_field::PrimeCharacteristicRing;

use crate::precompiles::{
    hash::{
        chunk::ChunkChainMsg,
        chunk_node,
        keccak::{
            output,
            sponge::{self, KeccakSpongeMsg},
        },
    },
    logup::frac_col,
    primitives::byte_pair_lut::{BytePairLutMsg, Range16Msg},
    transcript::{
        binding::BindingMsg,
        eidos::{EidosInitMsg, EidosOutMsg},
        initial_cv_from_frame,
    },
    utils::current_main,
};

pub const OUTPUT_OFFSET: usize = chunk_node::NUM_MAIN_COLS;
pub const COL_OFFSET: usize = OUTPUT_OFFSET + output::NUM_MAIN_COLS;
/// On the invocation's first row, the node payload cell carries the Eidos chain head.
pub const EIDOS_HEAD_OFFSET: usize = chunk_node::PAYLOAD[3];
pub const COL_INPUT_REM: usize = 0;
pub const COL_OUTPUT_REM: usize = 1;
pub const COL_DIGEST: usize = 2;
pub const COL_MULT: usize = 6;
pub const COL_ACTIVE: usize = 7;
pub const NUM_MAIN_COLS: usize = 8;
pub const NUM_AUX_COLS: usize = 3;
pub(crate) const COLUMN_SHAPE: [usize; NUM_AUX_COLS] = [3, 3, 3];

/// Segment pointers count 64-bit lanes. Each committed chunk has four lanes.
pub(crate) fn chunks_between<E: p3_field::Algebra<Felt>>(start: E, end: E) -> E {
    (end - start) * Felt::ONE.halve().halve()
}

pub(crate) fn eval_main<AB: LiftedAirBuilder<F = Felt>>(builder: &mut AB) {
    let node: [AB::Var; NUM_MAIN_COLS] = current_main(builder.main(), COL_OFFSET);
    let sponge: [AB::Var; sponge::NUM_MAIN_COLS] = current_main(builder.main(), 0);
    let first: AB::Expr = builder.periodic_values()[sponge::PCOL_FIRST].into();
    let active: AB::Expr = node[COL_ACTIVE].into();
    builder.assert_eq(
        active.clone(),
        first * sponge[sponge::COL_IS_FIRST_BLOCK_OF_INVOCATION] * sponge[sponge::COL_IS_SHAKE],
    );
    let output_start: AB::Expr = sponge[sponge::COL_OUTPUT_PTR].into();
    let input = chunks_between(sponge[sponge::COL_CHUNK_PTR].into(), output_start.clone());
    let output = chunks_between(output_start, sponge[sponge::COL_OUTPUT_END].into());
    for (length, count, remainder) in [
        (sponge::COL_BYTES_LEFT, input, COL_INPUT_REM),
        (sponge::COL_OUTPUT_LEN, output, COL_OUTPUT_REM),
    ] {
        let len: AB::Expr = sponge[length].into();
        // For nonempty segments, len - 1 = 32 * (count - 1) + remainder. The lookups bound
        // count - 1 to 16 bits and remainder to 0..=31. Only len = 0 permits empty = 1,
        // which gives the single padding chunk required for an empty segment.
        let empty =
            (count - AB::Expr::ONE) * AB::Expr::from_u8(32) + node[remainder] + AB::Expr::ONE
                - len.clone();
        builder.assert_zero(active.clone() * empty.clone() * (empty.clone() - AB::Expr::ONE));
        builder.assert_zero(active.clone() * empty * len);
    }
    builder.assert_zero((AB::Expr::ONE - active) * node[COL_MULT]);
}

pub(crate) fn eval_lookups<LB: LookupBuilder<F = Felt>>(builder: &mut LB) {
    let node: [LB::Var; NUM_MAIN_COLS] = current_main(builder.main(), COL_OFFSET);
    let sponge: [LB::Var; sponge::NUM_MAIN_COLS] = current_main(builder.main(), 0);
    let n = |column: usize| -> LB::Expr { node[column].into() };
    let s = |column: usize| -> LB::Expr { sponge[column].into() };
    let act = n(COL_ACTIVE);
    let one = LB::Expr::ONE;
    let input = chunks_between(s(sponge::COL_CHUNK_PTR), s(sponge::COL_OUTPUT_PTR));
    let output = chunks_between(s(sponge::COL_OUTPUT_PTR), s(sponge::COL_OUTPUT_END));
    let packed: [LB::Var; chunk_node::NUM_MAIN_COLS] = current_main(builder.main(), 0);
    let head: LB::Expr = packed[EIDOS_HEAD_OFFSET].into();
    let chunk: LB::Expr = packed[chunk_node::COL_CHUNK_HEAD].into();
    let input_len = s(sponge::COL_BYTES_LEFT);
    let output_len = s(sponge::COL_OUTPUT_LEN);
    let digest = array::from_fn(|i| n(COL_DIGEST + i));
    let degree = Deg { v: 1, u: 1 };
    let triple = Deg { v: 3, u: 3 };

    frac_col!(
        builder,
        "shake-request",
        triple,
        (
            "sponge",
            -act.clone(),
            KeccakSpongeMsg {
                sponge_seq_id: s(sponge::COL_SPONGE_SEQ_ID),
                chunk_ptr: chunk.clone() * LB::Expr::from_u8(4),
                len_bytes: input_len.clone(),
                is_shake: one.clone(),
                output_chunk_ptr: s(sponge::COL_OUTPUT_PTR),
                output_len: output_len.clone(),
                output_end: s(sponge::COL_OUTPUT_END),
            },
            degree
        ),
        (
            "chunks",
            act.clone(),
            ChunkChainMsg {
                chunk_seq_id_head: chunk,
                absorption_id_head: head.clone(),
            },
            degree
        ),
        (
            "frame",
            act.clone(),
            EidosInitMsg {
                compression_id: head.clone(),
                initial_cv: initial_cv_from_frame([
                    LB::Expr::from(Fips202PrecompileDomain::TAG.as_felt()),
                    LB::Expr::from_u32(SHAKE256_OP),
                    input_len,
                    output_len,
                ]),
            },
            degree
        ),
    );
    let rem = |column| {
        BytePairLutMsg::from_xor(
            n(column),
            LB::Expr::from_u8(31) - n(column),
            LB::Expr::from_u8(31),
        )
    };
    frac_col!(
        builder,
        "shake-result",
        triple,
        (
            "output",
            act.clone(),
            EidosOutMsg {
                chain_head_id: head.clone(),
                compression_id: head + input.clone() + output.clone() - one.clone(),
                digest: digest.clone(),
            },
            degree
        ),
        ("truth", -n(COL_MULT), BindingMsg::truth(digest), degree),
        ("output-count", act.clone(), Range16Msg { w: output - one.clone() }, degree),
    );
    frac_col!(
        builder,
        "shake-chunk-counts",
        triple,
        ("input-count", act.clone(), Range16Msg { w: input - one }, degree),
        ("input-remainder", act.clone(), rem(COL_INPUT_REM), degree),
        ("output-remainder", act, rem(COL_OUTPUT_REM), degree),
    );
}
