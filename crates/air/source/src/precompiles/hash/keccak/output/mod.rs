//! Binds each SHAKE256 rate block to its committed, zero-padded output chunks.
//!
//! Rows align with the sponge permutation that supplies their bytes. The padded absorption
//! block starts the output stream; subsequent squeeze blocks continue it until the requested
//! byte count is exhausted. Both bands share the invocation boundaries and state addresses.

use core::array;

use miden_core::{Felt, field::PrimeCharacteristicRing};
use miden_stark::{
    air::{AirBuilder, LiftedAirBuilder},
    lookup::{Deg, LookupBatch, LookupBuilder, LookupColumn, LookupGroup},
};

use crate::precompiles::{
    hash::{
        keccak::sponge,
        memory64::{CHUNK_ADDR_BASE, Memory64Msg},
    },
    logup::frac_col,
    primitives::byte_pair_lut::BytePairLutMsg,
    utils::{current_main, next_main},
};

pub const COL_CHUNK_PTR: usize = 0;
pub const COL_REMAINING: usize = 1;
pub const COL_CHUNK_AVAIL: usize = 2;
pub const COL_BYTES: usize = 3;
/// Holds the low byte of the selected limb on a rate row and the remaining-length inverse
/// on the last row of an output block.
pub const COL_REMAINING_INV: usize = COL_BYTES;
pub const COL_COUNT_BITS: usize = 7;
pub const COL_FULL: usize = 10;
pub const NUM_MAIN_COLS: usize = 11;
pub const NUM_AUX_COLS: usize = 2;
pub(crate) const COLUMN_SHAPE: [usize; NUM_AUX_COLS] = [4, 1];

pub(crate) fn eval_main<AB: LiftedAirBuilder<F = Felt>>(
    builder: &mut AB,
    offset: usize,
    sponge_offset: usize,
) {
    let local: [AB::Var; NUM_MAIN_COLS] = current_main(builder.main(), offset);
    let next: [AB::Var; NUM_MAIN_COLS] = next_main(builder.main(), offset);
    let sponge: [AB::Var; sponge::NUM_MAIN_COLS] = current_main(builder.main(), sponge_offset);
    let p = builder.periodic_values();
    let first: AB::Expr = p[sponge::PCOL_FIRST].into();
    let last: AB::Expr = p[sponge::PCOL_LAST].into();
    let rate: AB::Expr = p[sponge::PCOL_RATE_BLOCK].into();
    let extra: AB::Expr = p[sponge::PCOL_EXTRA].into();
    let act: AB::Expr = sponge[sponge::COL_IS_OUTPUT].into();
    let inv_last: AB::Expr = sponge[sponge::COL_IS_LAST_BLOCK].into();
    let shake: AB::Expr = sponge[sponge::COL_IS_SHAKE].into();
    let pad: AB::Expr = sponge[sponge::COL_IS_PAD_BLOCK].into();
    let remaining: AB::Expr = local[COL_REMAINING].into();
    let avail: AB::Expr = local[COL_CHUNK_AVAIL].into();
    let full: AB::Expr = local[COL_FULL].into();
    let low_count = (0..3).fold(AB::Expr::ZERO, |sum, i| {
        sum + local[COL_COUNT_BITS + i] * AB::Expr::from(Felt::from(1u8 << i))
    });
    let consumed = low_count.clone() + AB::Expr::from(Felt::from(8u8)) * full.clone();

    // Only one of the round's canonical u32 limbs can contain a partial prefix.
    // Count bit two selects the high limb for counts 4..=7 and the low limb otherwise.
    let lo: AB::Expr = sponge[sponge::COL_STATE_OUT_LO].into();
    let hi: AB::Expr = sponge[sponge::COL_STATE_OUT_HI].into();
    let limb = lo.clone() + local[COL_COUNT_BITS + 2] * (hi - lo);
    let bytes = (0..4).fold(AB::Expr::ZERO, |sum, i| {
        sum + local[COL_BYTES + i] * AB::Expr::from(Felt::from(1u32 << (8 * i)))
    });
    builder.assert_zero(act.clone() * rate.clone() * (bytes - limb));

    builder.assert_bool(local[COL_CHUNK_AVAIL]);
    // Select a byte prefix of each rate lane. A short lane exhausts the remaining byte count.
    for &bit in &local[COL_COUNT_BITS..=COL_FULL] {
        builder.assert_bool(bit);
    }
    builder.assert_zero(full.clone() * low_count);
    builder.assert_zero((AB::Expr::ONE - act.clone() * rate.clone()) * consumed.clone());
    builder.assert_zero(consumed.clone() * (AB::Expr::ONE - avail.clone()));
    builder.assert_zero(
        rate.clone() * (AB::Expr::ONE - full) * (remaining.clone() - consumed.clone()),
    );
    // The bounded trace consumes fewer bytes than the field modulus. Starting from the requested
    // length and ending at zero therefore gives an integer byte count without modular wraparound.
    // At the end of an output block, the last-block flag is exactly the zero test.
    let end = act.clone() * last.clone();
    builder.assert_zero(end.clone() * inv_last.clone() * remaining.clone());
    builder.assert_zero(
        end * (remaining.clone() * local[COL_REMAINING_INV] + inv_last.clone() - AB::Expr::ONE),
    );

    let start = first * shake * pad;
    builder.assert_zero(start.clone() * (remaining.clone() - sponge[sponge::COL_OUTPUT_LEN]));
    builder.assert_zero(start * (local[COL_CHUNK_PTR] - sponge[sponge::COL_OUTPUT_PTR]));
    builder.assert_zero(
        act.clone()
            * last.clone()
            * inv_last.clone()
            * (local[COL_CHUNK_PTR] - sponge[sponge::COL_OUTPUT_END]),
    );
    let continues = act.clone() * (AB::Expr::ONE - last.clone() * inv_last.clone());
    builder
        .when_transition()
        .assert_zero(continues * (next[COL_REMAINING] - remaining + consumed));
    builder.when_transition().assert_zero(
        (AB::Expr::ONE - last.clone())
            * (next[COL_CHUNK_PTR]
                - local[COL_CHUNK_PTR]
                - (rate + extra * inv_last.clone()) * avail.clone()),
    );
    builder.when_transition().assert_zero(
        last.clone()
            * act
            * (AB::Expr::ONE - inv_last)
            * (next[COL_CHUNK_PTR] - local[COL_CHUNK_PTR]),
    );
    builder.assert_zero((AB::Expr::ONE - last) * (AB::Expr::ONE - avail) * next[COL_CHUNK_AVAIL]);
}

pub(crate) fn eval_lookups<LB: LookupBuilder<F = Felt>>(
    builder: &mut LB,
    offset: usize,
    sponge_offset: usize,
) {
    let local: [LB::Var; NUM_MAIN_COLS] = current_main(builder.main(), offset);
    let sponge: [LB::Var; sponge::NUM_MAIN_COLS] = current_main(builder.main(), sponge_offset);
    let p = builder.periodic_values();
    let rate: LB::Expr = p[sponge::PCOL_RATE_BLOCK].into();
    let extra: LB::Expr = p[sponge::PCOL_EXTRA].into();
    let act: LB::Expr = sponge[sponge::COL_IS_OUTPUT].into();
    let inv_last: LB::Expr = sponge[sponge::COL_IS_LAST_BLOCK].into();
    let bytes: [LB::Expr; 4] = array::from_fn(|i| local[COL_BYTES + i].into());
    let [b0, b1, high]: [LB::Expr; 3] = array::from_fn(|i| local[COL_COUNT_BITS + i].into());
    let full: LB::Expr = local[COL_FULL].into();
    // The low two count bits select zero to three bytes from the decomposed limb.
    let both = b0.clone() * b1.clone();
    let prefix = (b0 + b1.clone() - both.clone()) * bytes[0].clone()
        + b1 * bytes[1].clone() * LB::Expr::from_u16(256)
        + both * bytes[2].clone() * LB::Expr::from_u32(65536);
    let keep_lo = full.clone() + high.clone();
    let kept_lo = keep_lo.clone() * sponge[sponge::COL_STATE_OUT_LO]
        + (LB::Expr::ONE - keep_lo) * prefix.clone();
    let kept_hi = full * sponge[sponge::COL_STATE_OUT_HI] + high * prefix;
    let linear = Deg { v: 2, u: 1 };
    let degree = Deg { v: 5, u: 4 };
    builder.next_column(
        |column| {
            column.group(
                "output-bytes",
                |group| {
                    group.batch(
                        "bytes",
                        LB::Expr::ONE,
                        |batch| {
                            for byte in &bytes {
                                batch.insert(
                                    "byte",
                                    act.clone() * rate.clone(),
                                    BytePairLutMsg::from_xor(
                                        byte.clone(),
                                        LB::Expr::ZERO,
                                        byte.clone(),
                                    ),
                                    linear,
                                );
                            }
                        },
                        degree,
                    );
                },
                degree,
            );
        },
        degree,
    );
    frac_col!(
        builder,
        "output-chunks",
        Deg { v: 4, u: 4 },
        (
            "chunk-lane",
            act * (rate + extra * inv_last) * local[COL_CHUNK_AVAIL],
            Memory64Msg {
                addr: LB::Expr::from(Felt::new(CHUNK_ADDR_BASE).expect("chunk base fits"))
                    + local[COL_CHUNK_PTR],
                lo: kept_lo,
                hi: kept_hi,
            },
            Deg { v: 4, u: 4 }
        ),
    );
}
