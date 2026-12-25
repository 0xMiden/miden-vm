//! Keccak sponge chiplet.
//!
//! Each 32-row sponge period covers one permutation. The [round chiplet](super::round)
//! reserves 3,200 addresses per permutation for 24 active rounds and one idle period.
//! Multiplying the first sponge row index by 100 gives the permutation's base address.
//!
//! Keccak-256 and SHAKE256 absorb 17 lanes per block. SHA3-512 absorbs nine and carries
//! lanes 9 through 16 unchanged into the permutation.

pub mod message;
pub mod program;

use alloc::{borrow::Cow, vec::Vec};
use core::{array, ops::Range};

pub use message::KeccakSpongeMsg;
use miden_core::{
    Felt,
    field::{Algebra, PrimeCharacteristicRing, QuadFelt},
    utils::RowMajorMatrix,
};
use miden_stark::{
    air::{AirBuilder, BaseAir, LiftedAir, LiftedAirBuilder},
    lookup::{
        ConstraintLookupBuilder, Deg, LookupAir, LookupBatch, LookupBuilder, LookupColumn,
        LookupGroup,
    },
};
use miden_utils_sync::LazyLock;
pub use program::{NUM_PERIODIC_COLS, SPONGE_PERIOD, sponge_program};

use crate::precompiles::{
    hash::memory64::{CHUNK_ADDR_BASE, Memory64Msg},
    logup::{NUM_LOGUP_VALUES, NUM_RANDOMNESS, frac_col},
    primitives::byte_pair_lut::BytePairLutMsg,
    relations::{MAX_MESSAGE_WIDTH, NUM_BUS_IDS},
    utils::{current_main, halves_le, next_main},
};

// MAIN COLUMN LAYOUT
// ================================================================================================
//
// The absorption columns are followed by hash-mode and output-control columns:
//
// - Structural (5):    sponge_seq_id, act, bytes_left, is_first_block_of_invocation, chunk_ptr.
// - Padding state (9): is_zero, is_chunk_avail, pad block, three offset bits, their low-bit
//   product, and two suffix limbs.
// - Squeeze value (2): state_out as u32 lo/hi.
// - Byte lanes (24): chunk, state_prev, state_new, each an 8-byte little-endian decomposition.
//   Their u32 halves are reconstructed linearly where needed.
// - Output control (7): two mode flags, output phase, last block, output start, byte length, and
//   end.
//
// Structural columns.
// --------------------------------------------------------------------

/// Global sponge row index. The node's request identifies the first row of the invocation.
pub const COL_SPONGE_SEQ_ID: usize = 0;
/// Activity can fall at the end of the final invocation. Inactive rows contribute no lookups.
pub const COL_ACT: usize = 1;
/// Starts at the input length in bytes. Each active row whose lane lies in the operation's rate
/// subtracts eight in the field, including during squeezing. On the suffix lane the counter gives
/// the suffix's byte offset.
pub const COL_BYTES_LEFT: usize = 2;
/// One throughout the first block. Its initial state is zero. Each subsequent block
/// starts from the previous permutation's output.
pub const COL_IS_FIRST_BLOCK_OF_INVOCATION: usize = 3;
/// Index of the next 64-bit input lane on the chunk tape. The sponge request sets the
/// starting index. Each consumed lane advances the cursor by one.
pub const COL_CHUNK_PTR: usize = 4;

// Padding state machine columns.
// --------------------------------------------------------------------

/// One after this block's padding lane, throughout squeeze blocks, and on inactive rows.
/// Monotone non-decreasing within each 32-row period.
pub const COL_IS_ZERO: usize = 5;
/// Input availability forms a prefix of each period. Rate rows consume one available lane
/// each. On the padded absorption block, slots 26 through 28 consume any remaining lanes
/// of the final input chunk. When they do, availability stays set across the intervening slots.
pub const COL_IS_CHUNK_AVAIL: usize = 6;
/// One on the padded absorption block; zero elsewhere.
pub const COL_IS_PAD_BLOCK: usize = 7;
/// Three little-endian bits of the suffix byte offset, constant within a period.
pub const OFFSET_BITS_RANGE: Range<usize> = 8..11;
/// Product of the two low offset bits, keeping the mask constraints within degree five.
pub const COL_OFFSET_PRODUCT: usize = 11;
/// Delimited suffix shifted to its byte position, as two u32 limbs on the pad row.
pub const COL_PAD_LO: usize = 12;
pub const COL_PAD_HI: usize = 13;

// Squeeze-value columns.
// --------------------------------------------------------------------

/// Current permutation's output lane, as two u32 halves. The sponge consumes whichever of the
/// two round-output copies are not used by the next permutation or the Keccak digest reader.
/// FIPS 202 output rows share these limbs.
pub const COL_STATE_OUT_LO: usize = 14;
pub const COL_STATE_OUT_HI: usize = 15;

// Byte-decomposed lane columns.
// --------------------------------------------------------------------
//
// The chunk bytes include the delimited suffix on the pad row. Subtracting COL_PAD_LO/HI
// reconstructs the committed input lane; byte-pair lookups verify the state XORs.
pub const CHUNK_BYTES_RANGE: Range<usize> = 16..24;
pub const STATE_PREV_BYTES_RANGE: Range<usize> = 24..32;
pub const STATE_NEW_BYTES_RANGE: Range<usize> = 32..40;

/// One for SHAKE256 and SHA3-512, constant throughout each invocation.
pub const COL_IS_FIPS: usize = 40;
/// One on the padded FIPS 202 absorption block and any subsequent squeeze blocks.
pub const COL_IS_OUTPUT: usize = 41;
/// One on the padded absorption block for Keccak-256 or the final output block for FIPS 202.
pub const COL_IS_LAST_BLOCK: usize = 42;
/// First 64-bit lane of the FIPS 202 output segment.
pub const COL_OUTPUT_PTR: usize = 43;
/// Requested FIPS 202 output length in bytes.
pub const COL_OUTPUT_LEN: usize = 44;
/// Exclusive end of the padded FIPS 202 output segment in 64-bit lanes.
pub const COL_OUTPUT_END: usize = 45;
/// Selects the SHA3-512 rate and suffix within FIPS 202.
pub const COL_IS_SHA3: usize = 46;
pub const NUM_MAIN_COLS: usize = 47;

// AUX / PUBLIC LAYOUT
// ================================================================================================

/// Five lookup columns: two for state/round memory, two for byte operations, and one for
/// the input handshake and chunks. Maximum degree is five.
pub const NUM_AUX_COLS: usize = 5;

// One accumulator combines Memory64, BytePairLut, and KeccakSponge interactions.
// Encoded bus prefixes distinguish the relations under the shared LogUp challenges.

// PERIODIC COLUMN INDICES (re-exported from `program`)
// ================================================================================================

pub use program::{
    COL_CAPACITY as PCOL_CAPACITY, COL_EXTRA as PCOL_EXTRA, COL_FIRST as PCOL_FIRST,
    COL_IDX as PCOL_IDX, COL_LAST as PCOL_LAST, COL_PAD_0X80 as PCOL_PAD_0X80,
    COL_RATE_BLOCK as PCOL_RATE_BLOCK, COL_RATE_TAIL as PCOL_RATE_TAIL,
    COL_RC_ACTIVE as PCOL_RC_ACTIVE, COL_RC_HI as PCOL_RC_HI, COL_RC_LO as PCOL_RC_LO,
    COL_SQUEEZE_ACTIVE as PCOL_SQUEEZE_ACTIVE,
};

// AIR
// ================================================================================================

/// Keccak sponge chiplet AIR. The period-32 program drives one permutation's absorption,
/// capacity passthrough, and padding over the [`Memory64`](crate::precompiles::hash::memory64) bus.
/// Local constraints enforce zero input padding and select the suffix; state XORs are checked
/// against [`BytePairLut`](crate::precompiles::primitives::byte_pair_lut). The per-invocation
/// request is consumed from the
/// [`KeccakSponge`](crate::precompiles::relations::BusId::KeccakSponge) bus.
#[derive(Debug, Default, Clone, Copy)]
pub struct KeccakSpongeAir;

/// The final padding bit in the high byte of the last rate lane.
pub const PAD_CONST_BYTES: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 0x80];

// Each suffix is the byte that follows the message. From its least significant bit, it holds
// the domain separation bits and then the first padding bit.

/// Keccak-256 has no domain separation bits, so its suffix is the first padding bit alone.
pub const KECCAK256_SUFFIX: u8 = 0x01;
/// SHAKE256 appends the domain separation bits 1111.
pub const SHAKE256_SUFFIX: u8 = 0x1f;
/// SHA3-512 appends the domain separation bits 01.
pub const SHA3_512_SUFFIX: u8 = 0x06;

/// For boolean bits and `product = b0 * b1`, returns one-hot offset selectors of degree two.
fn offset_selectors<E: Algebra<Felt>>([b0, b1, b2]: [E; 3], product: E) -> [E; 8] {
    let low = [
        E::ONE - b0.clone() - b1.clone() + product.clone(),
        b0 - product.clone(),
        b1 - product.clone(),
        product,
    ];
    array::from_fn(|i| low[i % 4].clone() * if i < 4 { E::ONE - b2.clone() } else { b2.clone() })
}

// LIFTED AIR
// ================================================================================================

static PERIODIC_COLUMNS: LazyLock<[Vec<Felt>; NUM_PERIODIC_COLS]> = LazyLock::new(sponge_program);

impl BaseAir<Felt> for KeccakSpongeAir {
    fn width(&self) -> usize {
        NUM_MAIN_COLS
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Felt>]> {
        Cow::Borrowed(PERIODIC_COLUMNS.as_slice())
    }
}

impl LiftedAir<Felt, QuadFelt> for KeccakSpongeAir {
    type EvalData<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn max_periodic_length(&self) -> usize {
        SPONGE_PERIOD
    }

    fn num_randomness(&self) -> usize {
        NUM_RANDOMNESS
    }

    fn aux_width(&self) -> usize {
        NUM_AUX_COLS
    }

    fn num_aux_values(&self) -> usize {
        NUM_LOGUP_VALUES
    }

    fn build_aux_trace(
        &self,
        main: &RowMajorMatrix<Felt>,
        _air_inputs: &[Felt],
        _aux_inputs: &[Felt],
        challenges: &[QuadFelt],
    ) -> (RowMajorMatrix<QuadFelt>, Vec<QuadFelt>) {
        miden_stark::lookup::build_logup_aux_trace(&KeccakSpongeAir, main, challenges)
    }

    fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _data: &()) {
        eval_main(builder, 0);

        // Phase 2: LogUp.
        let mut lb = ConstraintLookupBuilder::new(builder, self);
        <Self as LookupAir<_>>::eval(self, &mut lb);
        lb.finish();
    }
}

/// Evaluate this component's base constraints in a main-trace column band.
pub(crate) fn eval_main<AB>(builder: &mut AB, main_col_offset: usize)
where
    AB: LiftedAirBuilder<F = Felt>,
{
    eval_main_inner(builder, main_col_offset, false);
}

/// Evaluate sponge constraints without zero-filling capacity-row chunk cells.
///
/// The composite node/chunk AIR uses these cells for its serialized records.
pub(crate) fn eval_main_with_shared_capacity<AB: LiftedAirBuilder<F = Felt>>(
    builder: &mut AB,
    main_col_offset: usize,
) {
    eval_main_inner(builder, main_col_offset, true);
}

fn eval_main_inner<AB: LiftedAirBuilder<F = Felt>>(
    builder: &mut AB,
    main_col_offset: usize,
    shared_capacity: bool,
) {
    // Phase 1: local row constraints.
    let local: [AB::Var; NUM_MAIN_COLS] = current_main(builder.main(), main_col_offset);
    // Next-row window at row r+1. Cyclic at
    // row N-1 (`when_transition` gates out the wrap explicitly
    // where needed; other transition constraints rely on
    // `p_last`/`p_rate_block` factors making the wrap vacuous).
    let next: [AB::Var; NUM_MAIN_COLS] = next_main(builder.main(), main_col_offset);

    let periodic = builder.periodic_values();
    let p_first: AB::Expr = periodic[PCOL_FIRST].into();
    let p_last: AB::Expr = periodic[PCOL_LAST].into();
    let p_rate_block: AB::Expr = periodic[PCOL_RATE_BLOCK].into();
    let p_rate_tail: AB::Expr = periodic[PCOL_RATE_TAIL].into();
    let p_capacity: AB::Expr = periodic[PCOL_CAPACITY].into();
    let p_extra: AB::Expr = periodic[PCOL_EXTRA].into();
    let p_pad_0x80: AB::Expr = periodic[PCOL_PAD_0X80].into();
    let p_state_lane: AB::Expr = p_rate_block.clone() + p_capacity.clone();

    // Frequently-used local / next-row expressions.
    let act: AB::Expr = local[COL_ACT].into();
    let act_next: AB::Expr = next[COL_ACT].into();
    let sponge_seq_id: AB::Expr = local[COL_SPONGE_SEQ_ID].into();
    let sponge_seq_id_next: AB::Expr = next[COL_SPONGE_SEQ_ID].into();
    let bytes_left: AB::Expr = local[COL_BYTES_LEFT].into();
    let bytes_left_next: AB::Expr = next[COL_BYTES_LEFT].into();
    let chunk_ptr: AB::Expr = local[COL_CHUNK_PTR].into();
    let chunk_ptr_next: AB::Expr = next[COL_CHUNK_PTR].into();
    let is_first_block: AB::Expr = local[COL_IS_FIRST_BLOCK_OF_INVOCATION].into();
    let is_first_block_next: AB::Expr = next[COL_IS_FIRST_BLOCK_OF_INVOCATION].into();
    let fips: AB::Expr = local[COL_IS_FIPS].into();
    let sha3: AB::Expr = local[COL_IS_SHA3].into();
    let squeeze = AB::Expr::from(local[COL_IS_OUTPUT]) - fips.clone() * local[COL_IS_PAD_BLOCK];
    let last_block: AB::Expr = local[COL_IS_LAST_BLOCK].into();
    let is_zero: AB::Expr = local[COL_IS_ZERO].into();
    let is_zero_next: AB::Expr = next[COL_IS_ZERO].into();
    let is_chunk_avail: AB::Expr = local[COL_IS_CHUNK_AVAIL].into();
    let is_chunk_avail_next: AB::Expr = next[COL_IS_CHUNK_AVAIL].into();
    let chunk_bytes: [AB::Var; 8] = array::from_fn(|i| local[CHUNK_BYTES_RANGE.start + i]);
    let state_prev_bytes: [AB::Var; 8] =
        array::from_fn(|i| local[STATE_PREV_BYTES_RANGE.start + i]);
    let state_new_bytes: [AB::Var; 8] = array::from_fn(|i| local[STATE_NEW_BYTES_RANGE.start + i]);
    let [chunk_lo, chunk_hi]: [AB::Expr; 2] = halves_le(&chunk_bytes, 256);
    let chunk_lo = chunk_lo - local[COL_PAD_LO];
    let chunk_hi = chunk_hi - local[COL_PAD_HI];
    let [state_prev_lo, state_prev_hi]: [AB::Expr; 2] = halves_le(&state_prev_bytes, 256);
    let [state_new_lo, state_new_hi]: [AB::Expr; 2] = halves_le(&state_new_bytes, 256);

    let pad_block: AB::Expr = local[COL_IS_PAD_BLOCK].into();
    let bits: [AB::Expr; 3] = array::from_fn(|i| local[OFFSET_BITS_RANGE.start + i].into());
    let product: AB::Expr = local[COL_OFFSET_PRODUCT].into();
    builder.assert_eq(product.clone(), bits[0].clone() * bits[1].clone());
    let selected = offset_selectors(bits.clone(), product.clone());
    let byte_offset = bits[0].clone()
        + AB::Expr::from(Felt::from(2u8)) * bits[1].clone()
        + AB::Expr::from(Felt::from(4u8)) * bits[2].clone();

    // The padded bytes contain only the suffix at and after the selected offset. The two
    // suffix limbs are subtracted for the input read, leaving canonical zero input padding.
    let pad_row = p_rate_block.clone() * (is_zero_next.clone() - is_zero.clone());
    // Keccak-256 sets neither flag, SHAKE256 sets fips and SHA3-512 sets both.
    let suffix = AB::Expr::from_u8(KECCAK256_SUFFIX)
        + AB::Expr::from_u8(SHAKE256_SUFFIX - KECCAK256_SUFFIX) * fips.clone()
        - AB::Expr::from_u8(SHAKE256_SUFFIX - SHA3_512_SUFFIX) * sha3.clone();
    // Linear expansion of 256^(b0 + 2*b1). The witnessed product keeps suffix ties at degree five.
    let shift = AB::Expr::ONE
        + AB::Expr::from(Felt::from(255u8)) * bits[0].clone()
        + AB::Expr::from(Felt::from(65535u32)) * bits[1].clone()
        + AB::Expr::from(Felt::from(16711425u32)) * product;
    builder.assert_eq(
        local[COL_PAD_LO],
        pad_row.clone() * suffix.clone() * (AB::Expr::ONE - bits[2].clone()) * shift.clone(),
    );
    builder
        .assert_eq(local[COL_PAD_HI], pad_row.clone() * suffix.clone() * bits[2].clone() * shift);
    let mut past_suffix = AB::Expr::ZERO;
    for (i, selector) in selected.iter().enumerate() {
        let byte: AB::Expr = chunk_bytes[i].into();
        past_suffix += selector.clone();
        builder.assert_zero(
            pad_row.clone() * (past_suffix.clone() * byte - suffix.clone() * selector.clone()),
        );
    }
    // On the active final-bit padding row, BytePairLut checks chunk_bytes[7] + 128 as a byte
    // and the other seven bytes directly, so the top byte lies in [-128, 127]. Its lower
    // three bytes cannot cancel a nonzero top byte in a zero packed high half, and all
    // magnitudes are below the field modulus. Both zero halves therefore pin every chunk
    // byte to zero, leaving only the fixed 0x80 lookup operand.
    builder.assert_zero(p_pad_0x80.clone() * chunk_lo.clone());
    builder.assert_zero(p_pad_0x80 * chunk_hi.clone());

    // Sponge rows are numbered from zero. Each request supplies its own starting chunk pointer.
    builder.when_first_row().assert_zero(sponge_seq_id.clone());

    // Active rows form a prefix of the trace.
    builder.assert_bool(local[COL_ACT]);
    builder
        .when_transition()
        .assert_zero((AB::Expr::ONE - act.clone()) * act_next.clone());
    // Activity can end only after the last slot of a final block. Since it cannot rise,
    // act - act_next detects the drop without multiplying the two flags.
    builder.when_transition().assert_zero(
        (act.clone() - act_next) * (AB::Expr::ONE - p_last.clone() * last_block.clone()),
    );

    // Exclude the wrap from the last trace row to row zero.
    builder
        .when_transition()
        .assert_zero(sponge_seq_id_next - sponge_seq_id - AB::Expr::ONE);

    // The first-block flag can change only between periods.
    builder.assert_bool(local[COL_IS_FIRST_BLOCK_OF_INVOCATION]);
    builder.assert_zero(
        (AB::Expr::ONE - p_last.clone()) * (is_first_block_next.clone() - is_first_block.clone()),
    );

    // All 17 rate-block slots can consume input lanes, but rate_lane marks only the slots in
    // the operation's rate: all 17 for Keccak-256 and SHAKE256, the first nine for
    // SHA3-512. For example, a 71-byte SHA3-512 input occupies three chunks, or 12 lanes.
    // Slots 0 through 8 absorb the message and the suffix. Slots 9 through 11 consume the
    // zero lanes that complete the third chunk without absorbing them.
    let sha3_capacity = p_rate_tail * sha3.clone();
    let rate_lane = p_rate_block.clone() - sha3_capacity.clone();

    // Only rate lanes advance the byte counter. A new request supplies its own length.
    let enters_new_invocation = p_last.clone() * is_first_block_next.clone();
    builder.assert_zero(
        act.clone()
            * (AB::Expr::ONE - enters_new_invocation.clone())
            * (bytes_left_next - bytes_left.clone() + AB::Expr::from_u8(8) * rate_lane.clone()),
    );
    // SHA3-512 leaves lanes 9..=16 unchanged. On full blocks, clearing availability makes
    // each XOR operand zero. On the padded block, the suffix must occur by lane 8 and
    // subsequent slots may consume only zero padding from the final chunk.
    builder.assert_zero(sha3_capacity.clone() * (is_zero.clone() - pad_block.clone()));
    builder
        .assert_zero(sha3_capacity * (AB::Expr::ONE - pad_block.clone()) * is_chunk_avail.clone());

    // The input tape must end where the FIPS 202 output tape begins.
    builder.assert_zero(
        p_last.clone()
            * fips.clone()
            * pad_block.clone()
            * (chunk_ptr.clone() - local[COL_OUTPUT_PTR]),
    );
    // Each invocation starts at the lane specified by its sponge request. Within it, rate-block
    // rows and the padded absorption block's extra rows consume consecutive input lanes.
    // Across invocations, the Memory64 lookup balances these reads against the chunk tape.
    builder.when_transition().assert_zero(
        (AB::Expr::ONE - enters_new_invocation.clone())
            * (chunk_ptr_next
                - chunk_ptr
                - (p_rate_block.clone() + p_extra.clone() * pad_block.clone())
                    * is_chunk_avail.clone()),
    );

    // Chunk zero-fill on `is_chunk_avail = 0` --------------
    // An unavailable input lane reconstructs as zero. Its padded bytes can still contain
    // the suffix when the message ends at byte zero.
    let zero_fill = if shared_capacity {
        AB::Expr::ONE - p_capacity.clone()
    } else {
        AB::Expr::ONE
    };
    builder.assert_zero(
        zero_fill.clone() * (AB::Expr::ONE - is_chunk_avail.clone()) * chunk_lo.clone(),
    );
    builder.assert_zero(zero_fill * (AB::Expr::ONE - is_chunk_avail.clone()) * chunk_hi.clone());

    // Message lanes come from the tape ----------------------
    // A rate row whose lane carries message bytes must consume a tape
    // lane: every verbatim row, and the pad row unless the pad sits at
    // byte 0. Otherwise such a row would absorb a zero lane while the
    // skipped tape lanes are consumed later, on rows that ignore them.
    builder.assert_zero(
        rate_lane
            * (AB::Expr::ONE - is_zero.clone())
            * bytes_left.clone()
            * (AB::Expr::ONE - is_chunk_avail.clone()),
    );

    // Tape bytes after the message are zero -----------------
    // The chunk encoding zero-pads the last chunk: a lane consumed past
    // the pad is zero. The pad lane's suffix and higher bytes are constrained above.
    let past_pad = (p_rate_block.clone() + p_extra) * is_zero.clone();
    builder.assert_zero(act.clone() * past_pad.clone() * chunk_lo);
    builder.assert_zero(act.clone() * past_pad * chunk_hi);

    // Padding state machine ---------------------------------
    // Binarity.
    builder.assert_bool(local[COL_IS_ZERO]);
    builder.assert_bool(local[COL_IS_CHUNK_AVAIL]);
    builder.assert_bool(local[COL_IS_PAD_BLOCK]);
    for col in OFFSET_BITS_RANGE {
        builder.assert_bool(local[col]);
        builder.assert_zero((AB::Expr::ONE - pad_block.clone()) * local[col]);
    }

    // `is_zero` non-decreasing within period.
    builder.assert_zero(
        (AB::Expr::ONE - p_last.clone()) * is_zero.clone() * (AB::Expr::ONE - is_zero_next),
    );
    // `is_chunk_avail` non-increasing within period.
    builder.assert_zero(
        (AB::Expr::ONE - p_last.clone())
            * (AB::Expr::ONE - is_chunk_avail.clone())
            * is_chunk_avail_next,
    );
    // Active absorption blocks start before padding. Squeeze and inactive blocks start past it.
    builder
        .assert_zero(p_first * (is_zero.clone() + act.clone() - AB::Expr::ONE - squeeze.clone()));
    // Pad-block and offset bits are constant within a period.
    for col in COL_IS_PAD_BLOCK..OFFSET_BITS_RANGE.end {
        builder.assert_zero((AB::Expr::ONE - p_last.clone()) * (next[col] - local[col]));
    }
    // At capacity/slack rows, active blocks are padded or squeezing.
    builder.assert_zero(
        (AB::Expr::ONE - p_rate_block.clone())
            * (pad_block.clone() + squeeze.clone() + AB::Expr::ONE - act.clone() - is_zero.clone()),
    );

    // An invocation can end only at a block selected by the digest/output boundary checks.
    builder.assert_zero(
        act.clone()
            * p_last.clone()
            * is_first_block_next.clone()
            * (AB::Expr::ONE - last_block.clone()),
    );

    builder
        .when_first_row()
        .assert_zero(act.clone() * (AB::Expr::ONE - is_first_block.clone()));
    builder
        .when_last_row()
        .assert_zero(act.clone() * (AB::Expr::ONE - last_block.clone()));
    for col in [COL_IS_FIPS, COL_IS_SHA3, COL_IS_OUTPUT, COL_IS_LAST_BLOCK] {
        builder.assert_bool(local[col]);
        builder.assert_zero((AB::Expr::ONE - act.clone()) * local[col]);
        builder.assert_zero((AB::Expr::ONE - p_last.clone()) * (next[col] - local[col]));
    }
    // The operation is fixed for the whole invocation. SHA3-512 returns eight lanes
    // from the permutation that absorbs the padding.
    builder.assert_zero(sha3.clone() * (AB::Expr::ONE - fips.clone()));
    builder.assert_zero(sha3.clone() * (last_block.clone() - pad_block.clone()));
    let digest_bytes = AB::Expr::from_u32(miden_precompiles::fips202::SHA3_512_DIGEST_BYTES);
    builder.assert_zero(sha3 * (local[COL_OUTPUT_LEN] - digest_bytes));

    // Subtracting the padded absorption phase leaves exactly the squeeze-block flag.
    builder.assert_bool(squeeze.clone());
    builder.assert_zero(squeeze.clone() * (AB::Expr::ONE - fips.clone()));
    builder.assert_zero(squeeze.clone() * is_chunk_avail);
    builder.assert_zero(squeeze.clone() * pad_block.clone());
    builder.assert_zero(is_first_block.clone() * squeeze.clone());
    builder.assert_zero((AB::Expr::ONE - fips.clone()) * (last_block.clone() - pad_block.clone()));
    builder.assert_zero(last_block.clone() * (AB::Expr::ONE - pad_block.clone() - squeeze.clone()));
    // Keccak-256 invocations occupy the first spans on the shared chunk tape.
    builder
        .when_transition()
        .assert_zero(fips * next[COL_ACT] * (AB::Expr::ONE - next[COL_IS_FIPS]));
    // After the padded absorption block, every continuation is a squeeze permutation.
    builder.when_transition().assert_zero(
        act * p_last.clone()
            * (AB::Expr::ONE - last_block.clone())
            * (AB::Expr::from(next[COL_IS_OUTPUT])
                - AB::Expr::from(next[COL_IS_FIPS]) * next[COL_IS_PAD_BLOCK]
                - squeeze
                - pad_block),
    );
    // The output checker selects the final permutation. A new invocation must follow it.
    builder
        .when_transition()
        .assert_zero(p_last * next[COL_ACT] * (is_first_block_next - last_block));
    for col in [COL_IS_FIPS, COL_IS_SHA3, COL_OUTPUT_PTR, COL_OUTPUT_LEN, COL_OUTPUT_END] {
        builder.when_transition().assert_zero(
            next[COL_ACT]
                * (AB::Expr::ONE - enters_new_invocation.clone())
                * (next[col] - local[col]),
        );
    }

    // The suffix lane is the last rate-block row before is_zero rises. There the byte counter
    // equals the suffix's byte offset. The p_rate_block factor of pad_row excludes a possible
    // fall of is_zero at the period boundary.
    builder.assert_zero(pad_row * (byte_offset - bytes_left));

    // state_prev = 0 on first-block state-lane rows ---------
    builder.assert_zero(p_state_lane.clone() * is_first_block.clone() * state_prev_lo.clone());
    builder.assert_zero(p_state_lane * is_first_block * state_prev_hi.clone());

    // State propagation (no BytePairLut request fires) --------
    // Past-pad rate-block XORin rows: `state_new = state_prev`.
    builder.assert_zero(
        p_rate_block.clone() * is_zero.clone() * (state_new_lo.clone() - state_prev_lo.clone()),
    );
    builder.assert_zero(p_rate_block * is_zero * (state_new_hi.clone() - state_prev_hi.clone()));
    // Capacity rows: identity passthrough.
    builder.assert_zero(p_capacity.clone() * (state_new_lo - state_prev_lo));
    builder.assert_zero(p_capacity * (state_new_hi - state_prev_hi));
}

// LOOKUP AIR
// ================================================================================================

/// Lookup insert counts. Linear byte operands permit four-fraction batches at degree five.
pub(crate) const COLUMN_SHAPE: [usize; NUM_AUX_COLS] = [
    3, 3, // Memory64 state/round outputs, rc/final-bit.
    4, 4, // State XOR bytes.
    2, // KeccakSponge request + chunk consume.
];

impl<LB> LookupAir<LB> for KeccakSpongeAir
where
    LB: LookupBuilder<F = Felt>,
{
    fn column_shape(&self) -> &[usize] {
        &COLUMN_SHAPE
    }

    fn max_message_width(&self) -> usize {
        MAX_MESSAGE_WIDTH
    }

    fn num_bus_ids(&self) -> usize {
        NUM_BUS_IDS
    }

    fn eval(&self, builder: &mut LB) {
        eval_lookups(builder, 0);
    }
}

/// Evaluate this component's LogUp columns in a main-trace column band.
pub(crate) fn eval_lookups<LB>(builder: &mut LB, main_col_offset: usize)
where
    LB: LookupBuilder<F = Felt>,
{
    let local: [LB::Var; NUM_MAIN_COLS] = current_main(builder.main(), main_col_offset);
    let periodic = builder.periodic_values();
    let p_first: LB::Expr = periodic[PCOL_FIRST].into();
    let p_rate_block: LB::Expr = periodic[PCOL_RATE_BLOCK].into();
    let p_capacity: LB::Expr = periodic[PCOL_CAPACITY].into();
    let p_rc_active: LB::Expr = periodic[PCOL_RC_ACTIVE].into();
    let p_squeeze_active: LB::Expr = periodic[PCOL_SQUEEZE_ACTIVE].into();
    let p_pad_0x80: LB::Expr = periodic[PCOL_PAD_0X80].into();
    let p_extra: LB::Expr = periodic[PCOL_EXTRA].into();
    let p_idx: LB::Expr = periodic[PCOL_IDX].into();
    let rc_lo: LB::Expr = periodic[PCOL_RC_LO].into();
    let rc_hi: LB::Expr = periodic[PCOL_RC_HI].into();
    let p_state_lane: LB::Expr = p_rate_block.clone() + p_capacity;

    let act: LB::Expr = local[COL_ACT].into();
    let sponge_seq_id: LB::Expr = local[COL_SPONGE_SEQ_ID].into();
    let chunk_ptr: LB::Expr = local[COL_CHUNK_PTR].into();
    let bytes_left: LB::Expr = local[COL_BYTES_LEFT].into();
    let is_first_block: LB::Expr = local[COL_IS_FIRST_BLOCK_OF_INVOCATION].into();
    let is_chunk_avail: LB::Expr = local[COL_IS_CHUNK_AVAIL].into();
    let is_zero: LB::Expr = local[COL_IS_ZERO].into();
    let state_out_lo: LB::Expr = local[COL_STATE_OUT_LO].into();
    let state_out_hi: LB::Expr = local[COL_STATE_OUT_HI].into();
    let chunk_bytes: [LB::Var; 8] = array::from_fn(|i| local[CHUNK_BYTES_RANGE.start + i]);
    let state_prev_bytes: [LB::Var; 8] =
        array::from_fn(|i| local[STATE_PREV_BYTES_RANGE.start + i]);
    let state_new_bytes: [LB::Var; 8] = array::from_fn(|i| local[STATE_NEW_BYTES_RANGE.start + i]);
    let [chunk_lo, chunk_hi]: [LB::Expr; 2] = halves_le(&chunk_bytes, 256);
    let chunk_lo = chunk_lo - local[COL_PAD_LO];
    let chunk_hi = chunk_hi - local[COL_PAD_HI];
    let [state_prev_lo, state_prev_hi]: [LB::Expr; 2] = halves_le(&state_prev_bytes, 256);
    let [state_new_lo, state_new_hi]: [LB::Expr; 2] = halves_le(&state_new_bytes, 256);

    let pad_block: LB::Expr = local[COL_IS_PAD_BLOCK].into();

    // Derived multiplicity signals.
    let is_intra: LB::Expr = LB::Expr::ONE - is_first_block.clone();
    let is_first_row_of_invocation: LB::Expr = p_first * is_first_block;
    let is_absorb: LB::Expr = LB::Expr::ONE - is_zero;

    // Per-row address expressions.
    let hundred_seq = LB::Expr::from(Felt::from(100u8)) * sponge_seq_id.clone();
    let ninety_nine_idx = LB::Expr::from(Felt::from(99u8)) * p_idx.clone();
    let addr_state_lane_prev =
        hundred_seq.clone() - ninety_nine_idx.clone() - LB::Expr::from(Felt::from(128u8));
    let addr_state_lane_new = hundred_seq.clone() - ninety_nine_idx.clone();
    let addr_rc = hundred_seq.clone()
        + LB::Expr::from(Felt::from(28u8)) * p_idx
        + LB::Expr::from(Felt::from(25u8));
    let addr_squeeze = hundred_seq.clone() - ninety_nine_idx + LB::Expr::from(Felt::from(3072u32));
    // Slot 25 revisits the last rate lane to XOR the final padding bit. Subtract the
    // slot offset to recover the permutation base, then select the last lane of the
    // operation's rate.
    let last_rate_block_lane = program::RATE_BLOCK_LEN - 1;
    let sha3_capacity_lanes = program::RATE_BLOCK_LEN - program::SHA3_512_RATE_LANES;
    let addr_final_bit = hundred_seq - LB::Expr::from_u32(100 * program::FINAL_BIT_SLOT as u32)
        + LB::Expr::from_usize(last_rate_block_lane)
        - LB::Expr::from_usize(sha3_capacity_lanes) * local[COL_IS_SHA3];
    let chunk_addr_base =
        Felt::new(CHUNK_ADDR_BASE).expect("CHUNK_ADDR_BASE fits in canonical Goldilocks");
    let addr_chunk = LB::Expr::from(chunk_addr_base) + chunk_ptr.clone();

    // Per-message multiplicity factors, all gated by `act`.
    let mult_prev_perm: LB::Expr = act.clone() * is_intra;
    let mult_new_state: LB::Expr = LB::Expr::ZERO - LB::Expr::from(Felt::from(2u8)) * act.clone();
    let mult_rc: LB::Expr =
        LB::Expr::ZERO - LB::Expr::from(Felt::from(1u8)) * act.clone() * p_rc_active;
    let fips: LB::Expr = local[COL_IS_FIPS].into();
    let last_block: LB::Expr = local[COL_IS_LAST_BLOCK].into();
    // Each round output has multiplicity two. A continuation reads one copy and a Keccak digest
    // reads one copy of its first four lanes. FIPS 202 output bytes use these locally bound limbs.
    let mult_squeeze = (act.clone() + last_block.clone()) * p_state_lane.clone()
        - last_block * (LB::Expr::ONE - fips.clone()) * (p_state_lane.clone() - p_squeeze_active);
    let mult_final_bit_consume: LB::Expr =
        LB::Expr::from(Felt::from(2u8)) * act.clone() * pad_block.clone();
    let mult_final_bit_provide: LB::Expr =
        LB::Expr::ZERO - LB::Expr::from(Felt::from(2u8)) * act.clone() * pad_block.clone();

    let new_state_deg = Deg { v: 2, u: 1 };
    let selected_interaction_deg = Deg { v: 3, u: 1 };
    let squeeze_interaction_deg = Deg { v: 3, u: 1 };
    let chunk_interaction_deg = Deg { v: 4, u: 1 };
    // Direct product batching preserves each original fraction. Group and column hints encode the
    // per-entry multiplicity and denominator degrees listed below.
    let triple_deg = Deg { v: 5, u: 3 };
    let mixed_deg = Deg { v: 5, u: 2 };

    // The centered Memory64 column combines input-state and round-output reads at degree five.
    frac_col!(
        builder,
        "memory64",
        triple_deg,
        (
            "new-state",
            p_state_lane.clone() * mult_new_state.clone(),
            Memory64Msg {
                addr: addr_state_lane_new.clone(),
                lo: state_new_lo.clone(),
                hi: state_new_hi.clone(),
            },
            new_state_deg
        ),
        (
            "prev-perm",
            p_state_lane.clone() * mult_prev_perm.clone(),
            Memory64Msg {
                addr: addr_state_lane_prev.clone(),
                lo: state_prev_lo.clone(),
                hi: state_prev_hi.clone(),
            },
            selected_interaction_deg
        ),
        (
            "squeeze",
            mult_squeeze,
            Memory64Msg {
                addr: addr_squeeze,
                lo: state_out_lo,
                hi: state_out_hi,
            },
            squeeze_interaction_deg
        ),
    );
    // The final padding row consumes the last rate lane and provides its updated value.
    frac_col!(
        builder,
        "memory64",
        triple_deg,
        (
            "rc",
            p_state_lane.clone() * mult_rc.clone(),
            Memory64Msg {
                addr: addr_rc.clone(),
                lo: rc_lo.clone(),
                hi: rc_hi.clone()
            },
            selected_interaction_deg
        ),
        (
            "final-bit-consume",
            p_pad_0x80.clone() * mult_final_bit_consume.clone(),
            Memory64Msg {
                addr: addr_final_bit.clone(),
                lo: state_prev_lo.clone(),
                hi: state_prev_hi.clone(),
            },
            selected_interaction_deg
        ),
        (
            "final-bit-provide",
            p_pad_0x80.clone() * mult_final_bit_provide.clone(),
            Memory64Msg {
                addr: addr_final_bit.clone(),
                lo: state_new_lo.clone(),
                hi: state_new_hi.clone(),
            },
            selected_interaction_deg
        ),
    );

    // Inactive rows are already past absorption and have no pad-block flag.
    let xor_mult = p_rate_block.clone() * is_absorb + p_pad_0x80.clone() * pad_block.clone();
    for begin in [0, 4] {
        let degree = Deg { v: 5, u: 4 };
        builder.next_column(
            |column| {
                column.group(
                    "byte-pair-lut",
                    |group| {
                        group.batch(
                            "bytes",
                            LB::Expr::ONE,
                            |batch| {
                                for (i, &byte) in chunk_bytes.iter().enumerate().skip(begin).take(4)
                                {
                                    let operand = LB::Expr::from(byte)
                                        + p_pad_0x80.clone()
                                            * LB::Expr::from(Felt::from(PAD_CONST_BYTES[i]));
                                    batch.insert(
                                        "xor-state",
                                        xor_mult.clone(),
                                        BytePairLutMsg::from_xor(
                                            state_prev_bytes[i].into(),
                                            operand,
                                            state_new_bytes[i].into(),
                                        ),
                                        Deg { v: 2, u: 1 },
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
    }

    // The request and chunk read share a lookup column. Their bus IDs distinguish them.
    frac_col!(
        builder,
        "ks-and-chunk",
        mixed_deg,
        (
            "ks-request",
            act.clone() * is_first_row_of_invocation.clone(),
            KeccakSpongeMsg {
                sponge_seq_id: sponge_seq_id.clone(),
                chunk_ptr: chunk_ptr.clone(),
                len_bytes: bytes_left.clone(),
                fips_op: fips + local[COL_IS_SHA3],
                output_chunk_ptr: local[COL_OUTPUT_PTR].into(),
                output_len: local[COL_OUTPUT_LEN].into(),
                output_end: local[COL_OUTPUT_END].into(),
            },
            selected_interaction_deg
        ),
        (
            "chunk-consume",
            act.clone()
                * (p_rate_block.clone() + p_extra.clone() * pad_block.clone())
                * is_chunk_avail.clone(),
            Memory64Msg {
                addr: addr_chunk.clone(),
                lo: chunk_lo.clone(),
                hi: chunk_hi.clone()
            },
            chunk_interaction_deg
        ),
    );
}
