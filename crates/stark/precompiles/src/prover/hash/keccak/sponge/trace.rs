//! Trace generation for the Keccak sponge chiplet.
//!
//! Each invocation records a state for every absorption or squeeze permutation and supplies the
//! round and byte lookups for those states. Keccak-256 reads a fixed digest from the final state.
//! SHAKE256 reads the requested output prefix from successive states into its output segment.
//!
//! The Keccak node layer deduplicates its assertions before calling this allocator. Records remain
//! in allocation order, sharing one sponge-row namespace across both hash modes. Trace generation
//! pads unused rows with `act = 0`.

use alloc::vec::Vec;

use miden_core::{Felt, utils::RowMajorMatrix};

use crate::prover::{
    hash::{
        chunk::trace::{ChunkRequires, ChunkSeqId, Invocation as ChunkInvocation},
        keccak::{
            digest::KeccakDigest,
            node::SPONGE_RATE_BYTES,
            reference::{KECCAK_RC, keccak_f1600, keccak_round},
            round::{NUM_ROUNDS, RoundRequires},
            sponge::{
                CHUNK_BYTES_RANGE, COL_ACT, COL_BYTES_LEFT, COL_CHUNK_PTR, COL_IS_CHUNK_AVAIL,
                COL_IS_FIRST_BLOCK_OF_INVOCATION, COL_IS_LAST_BLOCK, COL_IS_OUTPUT,
                COL_IS_PAD_BLOCK, COL_IS_SHAKE, COL_IS_ZERO, COL_OFFSET_PRODUCT, COL_OUTPUT_END,
                COL_OUTPUT_LEN, COL_OUTPUT_PTR, COL_PAD_LO, COL_SPONGE_SEQ_ID, COL_STATE_OUT_LO,
                NUM_MAIN_COLS, OFFSET_BITS_RANGE, SPONGE_PERIOD, STATE_NEW_BYTES_RANGE,
                STATE_PREV_BYTES_RANGE,
                program::{EXTRA_BLOCK_BEGIN, LANE_16_0X80_SLOT, NOP_SLACK_BEGIN, RATE_BLOCK_LEN},
            },
        },
    },
    primitives::byte_pair_lut::{BytePairLutRequires, BytePairOp, require_logic64},
    transcript::eidos::{
        digest::EidosDigest,
        trace::{AbsorptionSpan, EidosRequires},
    },
    utils::split_u64,
};

/// Keccak rate (bytes per absorption block).
const RATE_BYTES: usize = SPONGE_RATE_BYTES as usize;
const _: () = assert!(RATE_BYTES == RATE_BLOCK_LEN * size_of::<u64>());
/// Chunk granularity in bytes (one Eidos message block = 256 bits).
const CHUNK_BYTES: usize = 32;
/// Chunk granularity in lanes.
const CHUNK_LANES: usize = CHUNK_BYTES / 8;
/// Lane index where the trailing `0x80` pad byte lives.
const LANE_16: usize = 16;
/// Trailing-`0x80` constant for the lane-16 mixin: `0x80` placed at
/// byte 7 of lane 16, i.e. the high byte.
const PAD_CONST: u64 = 0x8000_0000_0000_0000;

/// Each full input block takes one permutation. The padded block produces the first block of
/// output and is required even when the requested output is empty.
pub(crate) fn shake256_permutations(input_len: u32, output_len: u32) -> u32 {
    input_len / SPONGE_RATE_BYTES + output_len.div_ceil(SPONGE_RATE_BYTES).max(1)
}

/// Raw input bytes. The selected hash mode determines the delimited suffix and output length.
#[derive(Debug, Clone)]
pub struct Invocation {
    pub input: Vec<u8>,
}

impl Invocation {
    /// Number of absorption blocks, including the final padding block.
    /// Each block is one Keccak permutation = one `SPONGE_PERIOD`-row
    /// period in the sponge trace.
    pub fn num_blocks(&self) -> usize {
        (self.input.len() + RATE_BYTES) / RATE_BYTES
    }

    /// Total chunk lanes the chunk chiplet emits for this invocation,
    /// padded up to 32-byte chunk granularity. Empty input still emits
    /// one canonical zero chunk (4 lanes): the block loop consumes it as
    /// a full garbage-tail since the pad fires at byte 0, so none of it
    /// is absorbed.
    pub fn chunk_lanes(&self) -> usize {
        // max(1, ceil(input.len() / 32)) chunks · 4 lanes each.
        self.input.len().div_ceil(CHUNK_BYTES).max(1) * CHUNK_LANES
    }
}

/// Per-invocation derived layout — `num_blocks` and the last-block
/// pad position. Computed once and threaded through both the
/// permutation oracle and the row-filling loop.
#[derive(Debug, Clone)]
struct InvocationLayout {
    num_blocks: usize,
    /// Slot within the last block where the pad row fires.
    pad_lane_idx: usize,
    /// Byte offset within the pad lane for the selected delimited suffix.
    byte_offset: usize,
    /// Total chunk-tape lanes this invocation's segment occupies.
    chunk_lanes: usize,
}

impl InvocationLayout {
    fn of(inv: &Invocation) -> Self {
        let num_blocks = inv.num_blocks();
        let bytes_in_last_block = inv.input.len() - RATE_BYTES * (num_blocks - 1);
        Self {
            num_blocks,
            pad_lane_idx: bytes_in_last_block / 8,
            byte_offset: bytes_in_last_block % 8,
            chunk_lanes: inv.chunk_lanes(),
        }
    }
}

// REQUIRES ACCUMULATOR
// ================================================================================================

/// Handle to one sponge row — minted only by the sponge accumulator's
/// allocator. Trace cells read the raw sequence number via
/// [`seq`](Self::seq).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpongeSeqId(u32);

impl SpongeSeqId {
    /// The raw sponge row number (trace cells, the `KeccakSponge` bus).
    pub fn seq(self) -> u32 {
        self.0
    }

    /// Mint a handle from a raw row number, bypassing the accumulator —
    /// for bare-chiplet tests that lay rows with no backing sponge
    /// requires.
    #[cfg(test)]
    pub(crate) fn forged(seq: u32) -> Self {
        Self(seq)
    }
}

/// Keccak-256 digest, input commitment, and allocated trace ranges.
#[derive(Debug, Clone)]
pub struct SpongeOutput {
    pub keccak_digest: KeccakDigest,
    pub chunk_content_digest: EidosDigest,
    pub chunk_content_absorption_span: AbsorptionSpan,
    pub chunk_head: ChunkSeqId,
    pub sponge_head: SpongeSeqId,
}

#[derive(Debug, Clone)]
struct BlockSnapshot {
    state_at_block_start: [u64; 25],
    post_xorin: [u64; 25],
    perm_out: [u64; 25],
}

#[derive(Debug, Clone)]
struct SpongeRecord {
    input: Vec<u8>,
    layout: InvocationLayout,
    chunk_head: ChunkSeqId,
    sponge_head: SpongeSeqId,
    blocks: Vec<BlockSnapshot>,
    output_len: Option<u32>,
    output_ptr: u32,
    output_end: u32,
}

/// Pure-allocator streaming accumulator for Keccak sponge
/// invocations. Each [`require`](Self::require) call delegates to the
/// caller-supplied [`ChunkRequires`] to lay the chunk-tape segment,
/// runs the Keccak-f permutations as a trace-gen oracle, allocates a
/// fresh `sponge_seq_id` range, and records the per-block snapshots
/// [`generate_trace_padded_to`] later replays.
///
/// No dedup at this layer — the Keccak-node chiplet above owns the
/// dedup point.
#[derive(Debug, Clone, Default)]
pub struct SpongeRequires {
    invocations: Vec<SpongeRecord>,
    /// Running `sponge_seq_id` allocator = total sponge rows laid so
    /// far, including absorption and squeeze permutations.
    next_sponge_seq: u32,
    pub(crate) outputs: Vec<crate::prover::hash::keccak::output::trace::Invocation>,
}

impl SpongeRequires {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn trace_height(&self) -> Option<usize> {
        (self.total_active_rows() as usize)
            .checked_next_power_of_two()
            .map(|height| height.max(SPONGE_PERIOD))
    }

    /// Records a Keccak-256 invocation and returns its digest and input commitment. Empty input
    /// still commits to one zero chunk. The sponge absorbs only the padding in that case.
    pub fn require(
        &mut self,
        inv: &Invocation,
        chunk_req: &mut ChunkRequires,
        round_req: &mut RoundRequires,
        bpl_req: &mut BytePairLutRequires,
        eidos: &mut EidosRequires,
    ) -> SpongeOutput {
        let chunks = chunk_req.require(&ChunkInvocation { input: inv.input.clone() }, eidos);
        let (sponge_head, keccak_digest) =
            self.require_inner(inv.clone(), chunks.chunk_head, None, round_req, bpl_req);
        SpongeOutput {
            keccak_digest,
            chunk_content_digest: chunks.digest,
            chunk_content_absorption_span: chunks.absorption_span,
            chunk_head: chunks.chunk_head,
            sponge_head,
        }
    }

    pub(crate) fn require_shake(
        &mut self,
        inv: Invocation,
        chunk_head: ChunkSeqId,
        output_len: u32,
        round_req: &mut RoundRequires,
        bpl_req: &mut BytePairLutRequires,
    ) -> SpongeSeqId {
        self.require_inner(inv, chunk_head, Some(output_len), round_req, bpl_req).0
    }

    fn require_inner(
        &mut self,
        inv: Invocation,
        chunk_head: ChunkSeqId,
        output_len: Option<u32>,
        round_req: &mut RoundRequires,
        bpl_req: &mut BytePairLutRequires,
    ) -> (SpongeSeqId, KeccakDigest) {
        let layout = InvocationLayout::of(&inv);
        let suffix = delimited_suffix(output_len);
        let mut blocks = compute_block_snapshots_driving(&inv, &layout, suffix, round_req, bpl_req);
        let keccak_digest =
            KeccakDigest::from_state(&blocks.last().expect("≥1 block per invocation").perm_out);

        let sponge_head = SpongeSeqId(self.next_sponge_seq);
        let mut output_ptr = 0;
        let mut output_end = 0;
        if let Some(output_len) = output_len {
            let total_blocks = shake256_permutations(inv.input.len() as u32, output_len) as usize;
            for _ in layout.num_blocks..total_blocks {
                let state_at_block_start = blocks.last().expect("absorption block").perm_out;
                let mut state = state_at_block_start;
                for &rc in &KECCAK_RC[..NUM_ROUNDS] {
                    round_req.require_round(state);
                    keccak_round(&mut state, rc);
                }
                blocks.push(BlockSnapshot {
                    state_at_block_start,
                    post_xorin: state_at_block_start,
                    perm_out: state,
                });
            }
            // The padded absorption block supplies the first rate block of output.
            let output_blocks = blocks[layout.num_blocks - 1..]
                .iter()
                .map(|block| block.perm_out[..RATE_BLOCK_LEN].try_into().expect("rate lanes"))
                .collect();
            output_ptr = chunk_head.ptr() + layout.chunk_lanes as u32;
            output_end = output_ptr + 4 * miden_precompiles::n_chunks(output_len).get();
            let output = crate::prover::hash::keccak::output::trace::Invocation {
                sponge_head: sponge_head.seq()
                    + (layout.num_blocks as u32 - 1) * SPONGE_PERIOD as u32,
                chunk_ptr: output_ptr,
                output_len,
                blocks: output_blocks,
            };
            output.require_bytes(bpl_req);
            self.outputs.push(output);
        }
        self.next_sponge_seq = self
            .next_sponge_seq
            .checked_add(
                u32::try_from(blocks.len() * SPONGE_PERIOD).expect("sponge rows fit in u32"),
            )
            .expect("sponge namespace exhausted");

        self.invocations.push(SpongeRecord {
            input: inv.input,
            layout,
            chunk_head,
            sponge_head,
            blocks,
            output_len,
            output_ptr,
            output_end,
        });

        (sponge_head, keccak_digest)
    }

    /// Total sponge rows allocated across absorption and squeeze permutations.
    pub fn total_active_rows(&self) -> u32 {
        self.next_sponge_seq
    }
}

/// Compute the Keccak digest of `input` without recording anything —
/// a thin wrapper around the FIPS 202 multi-rate-10*1 pad + Keccak-f
/// sponge construction. Used by `KeccakNodeRequires` to pre-check
/// dedup before calling [`SpongeRequires::require`] (which would
/// otherwise lay sponge rows that the node-layer dedup hit then
/// discards).
pub fn keccak_oracle(input: &[u8]) -> KeccakDigest {
    let inv = Invocation { input: input.to_vec() };
    let layout = InvocationLayout::of(&inv);
    let blocks = compute_block_snapshots(&inv, &layout);
    KeccakDigest::from_state(
        &blocks.last().expect("compute_block_snapshots yields ≥1 block").perm_out,
    )
}

/// Same as [`compute_block_snapshots`] but also drives the supplied
/// `round_req` (24 `require_round` calls per block, threading state
/// through `keccak_round` + `KECCAK_RC`) and `bpl_req` for the per-row
/// `BytePairLut` byte requires the sponge AIR consumes directly:
/// rate-XORin (message bytes with the selected suffix on the pad row) and
/// the lane-16 0x80 Xor on last blocks.
fn compute_block_snapshots_driving(
    inv: &Invocation,
    layout: &InvocationLayout,
    suffix: u64,
    round_req: &mut RoundRequires,
    bpl_req: &mut BytePairLutRequires,
) -> Vec<BlockSnapshot> {
    let mut state = [0u64; 25];
    let mut tape = pack_chunk_tape(inv);

    (0..layout.num_blocks)
        .map(|block_n| {
            let is_pad_block = block_n + 1 == layout.num_blocks;
            let state_at_block_start = state;

            for (k, lane) in state.iter_mut().enumerate().take(RATE_BLOCK_LEN) {
                let chunk_lane = tape.next().unwrap_or(0);
                let is_verbatim = !is_pad_block || k < layout.pad_lane_idx;
                let is_pad_row = is_pad_block && k == layout.pad_lane_idx;
                if is_verbatim {
                    *lane = require_logic64(bpl_req, BytePairOp::Xor, *lane, chunk_lane);
                } else if is_pad_row {
                    let padded = chunk_lane | (suffix * padding_mask(layout.byte_offset));
                    *lane = require_logic64(bpl_req, BytePairOp::Xor, *lane, padded);
                }
                // past-pad: no XOR, no BytePairLut emission.
            }

            let post_xorin = state;
            if is_pad_block {
                state[LANE_16] =
                    require_logic64(bpl_req, BytePairOp::Xor, state[LANE_16], PAD_CONST);
            }

            // 24 round submissions per block, evolving state via the
            // reference round function so the chunk-content Eidos layer
            // sees identical state_ins to what round.generate_trace
            // will replay.
            for &rc in &KECCAK_RC[..NUM_ROUNDS] {
                round_req.require_round(state);
                keccak_round(&mut state, rc);
            }
            let perm_out = state;

            BlockSnapshot {
                state_at_block_start,
                post_xorin,
                perm_out,
            }
        })
        .collect()
}

/// Materialise the per-block state snapshots (state-at-start /
/// post-rate-XORin / post-permutation). Used by
/// [`keccak_oracle`] (digest-only pre-check); the
/// [`SpongeRequires::require`] path uses
/// [`compute_block_snapshots_driving`] instead so it can drive the
/// round / bpl ledgers alongside.
fn compute_block_snapshots(inv: &Invocation, layout: &InvocationLayout) -> Vec<BlockSnapshot> {
    let mut state = [0u64; 25];
    let mut tape = pack_chunk_tape(inv);

    (0..layout.num_blocks)
        .map(|block_n| {
            let is_pad_block = block_n + 1 == layout.num_blocks;
            let state_at_block_start = state;

            for (k, lane) in state.iter_mut().enumerate().take(RATE_BLOCK_LEN) {
                let chunk_lane = tape.next().unwrap_or(0);
                let is_verbatim = !is_pad_block || k < layout.pad_lane_idx;
                let is_pad_row = is_pad_block && k == layout.pad_lane_idx;
                if is_verbatim {
                    *lane ^= chunk_lane;
                } else if is_pad_row {
                    let padded = chunk_lane | padding_mask(layout.byte_offset);
                    *lane ^= padded;
                }
            }

            let post_xorin = state;
            if is_pad_block {
                state[LANE_16] ^= PAD_CONST;
            }
            let perm_out = keccak_f1600(state);
            state = perm_out;
            BlockSnapshot {
                state_at_block_start,
                post_xorin,
                perm_out,
            }
        })
        .collect()
}

// TRACE GENERATION
// ================================================================================================

/// Build the sponge chiplet's main trace from the recorded
/// invocations. Walks records in allocation order, stamping
/// `SPONGE_PERIOD` rows per block; trailing rows up to the next power
/// of two are inactive (`act = 0`). Returns a [`NUM_MAIN_COLS`]-column
/// trace.
///
/// The height is at least `min_height`, rounded up to a power of two.
pub(crate) fn generate_trace_padded_to(
    requires: SpongeRequires,
    min_height: usize,
) -> RowMajorMatrix<Felt> {
    let min_height = min_height
        .checked_next_power_of_two()
        .expect("minimum sponge trace height exceeds the host power-of-two range");
    let height = requires
        .trace_height()
        .expect("sponge trace height exceeds the host power-of-two range")
        .max(min_height);

    let mut trace = Vec::with_capacity(height * NUM_MAIN_COLS);

    // Rate rows keep decrementing the field counter after the last input byte.
    let mut row = 0usize;
    let mut chunk_ptr: u64 = 0;
    let mut bytes_left = Felt::ZERO;
    let eight = Felt::from(8u8);

    for record in &requires.invocations {
        // At each invocation seam, the chain's non-absorb gate goes
        // vacuous (`p_last · is_first_block' = 1`), so `bytes_left`
        // and `chunk_ptr` are free to jump.
        bytes_left = Felt::new(record.input.len() as u64).expect("input.len() < p");
        chunk_ptr = record.chunk_head.ptr() as u64;

        let layout = &record.layout;
        let suffix = delimited_suffix(record.output_len);
        let mut tape = pack_chunk_tape_from_bytes(&record.input, layout.chunk_lanes);
        let mut chunks_consumed_in_inv = 0usize;

        for (block_n, block) in record.blocks.iter().enumerate() {
            let is_pad_block = block_n + 1 == layout.num_blocks;
            let is_squeeze = block_n >= layout.num_blocks;
            let chunks_in_block = if is_squeeze {
                0
            } else if is_pad_block {
                layout.chunk_lanes - chunks_consumed_in_inv
            } else {
                RATE_BLOCK_LEN
            };
            let rate_avail = chunks_in_block.min(RATE_BLOCK_LEN);
            let overshoot = chunks_in_block - rate_avail;

            for slot in 0..SPONGE_PERIOD {
                // Fill a row scratch by column index, then append it to the trace.
                let mut r = [Felt::ZERO; NUM_MAIN_COLS];

                r[COL_SPONGE_SEQ_ID] = Felt::new(row as u64).expect("row index fits");
                r[COL_ACT] = Felt::ONE;
                r[COL_BYTES_LEFT] = bytes_left;
                r[COL_IS_FIRST_BLOCK_OF_INVOCATION] =
                    if block_n == 0 { Felt::ONE } else { Felt::ZERO };
                r[COL_CHUNK_PTR] = Felt::new(chunk_ptr).expect("chunk_ptr fits");
                r[COL_IS_SHAKE] = Felt::from(record.output_len.is_some() as u8);
                r[COL_IS_OUTPUT] =
                    Felt::from((record.output_len.is_some() && (is_pad_block || is_squeeze)) as u8);
                r[COL_IS_LAST_BLOCK] = Felt::from((block_n + 1 == record.blocks.len()) as u8);
                r[COL_OUTPUT_PTR] = Felt::from(record.output_ptr);
                r[COL_OUTPUT_END] = Felt::from(record.output_end);
                r[COL_OUTPUT_LEN] = Felt::from(record.output_len.unwrap_or(0));

                let is_rate_slot = slot < RATE_BLOCK_LEN;
                let is_zero = is_squeeze || (is_pad_block && slot > layout.pad_lane_idx);
                r[COL_IS_ZERO] = Felt::from(is_zero as u8);
                let is_extra_slot = (EXTRA_BLOCK_BEGIN..NOP_SLACK_BEGIN).contains(&slot);
                let consume = (is_rate_slot && slot < rate_avail)
                    || (is_extra_slot && slot - EXTRA_BLOCK_BEGIN < overshoot);
                let avail_end = if overshoot > 0 {
                    EXTRA_BLOCK_BEGIN + overshoot
                } else {
                    rate_avail
                };
                r[COL_IS_CHUNK_AVAIL] = Felt::from((slot < avail_end) as u8);
                r[COL_IS_PAD_BLOCK] = Felt::from(is_pad_block as u8);
                if is_pad_block {
                    for (i, col) in OFFSET_BITS_RANGE.enumerate() {
                        r[col] = Felt::from(((layout.byte_offset >> i) & 1) as u8);
                    }
                    r[COL_OFFSET_PRODUCT] =
                        r[OFFSET_BITS_RANGE.start] * r[OFFSET_BITS_RANGE.start + 1];
                }
                let suffix_mask = if is_pad_block && slot == layout.pad_lane_idx {
                    suffix * padding_mask(layout.byte_offset)
                } else {
                    0
                };
                write_u64(&mut r, COL_PAD_LO, suffix_mask);

                let chunk_lane = if consume { tape.next().unwrap_or(0) } else { 0 };
                write_u64_bytes(&mut r, CHUNK_BYTES_RANGE.start, chunk_lane | suffix_mask);

                fill_state_lane_row(&mut r, slot, block, is_pad_block);

                trace.extend(r);

                if consume {
                    chunk_ptr += 1;
                    chunks_consumed_in_inv += 1;
                }
                if is_rate_slot {
                    bytes_left -= eight;
                }
                row += 1;
            }
        }

        // Sanity: the sponge_seq_id we just stamped past should match
        // the record's allocated range end.
        debug_assert_eq!(
            row,
            (record.sponge_head.seq() + (record.blocks.len() * SPONGE_PERIOD) as u32) as usize
        );
    }

    // Mark inactive rows past padding so byte lookups stay inert while the row counter advances.
    while row < height {
        let mut r = [Felt::ZERO; NUM_MAIN_COLS];
        r[COL_IS_ZERO] = Felt::ONE;
        r[COL_SPONGE_SEQ_ID] = Felt::new(row as u64).expect("row index fits");
        r[COL_BYTES_LEFT] = bytes_left;
        r[COL_CHUNK_PTR] = Felt::new(chunk_ptr).expect("chunk_ptr fits");
        trace.extend(r);
        if row % SPONGE_PERIOD < RATE_BLOCK_LEN {
            bytes_left -= eight;
        }
        row += 1;
    }

    debug_assert_eq!(trace.len(), height * NUM_MAIN_COLS);
    RowMajorMatrix::new(trace, NUM_MAIN_COLS)
}

/// Pack `inv.input` into 64-bit LE lanes, zero-padded up to the
/// invocation's chunk-aligned lane count. Returned as an iterator so
/// callers can consume lanes one at a time without materializing a
/// `Vec<u64>` for the segment.
fn pack_chunk_tape(inv: &Invocation) -> impl Iterator<Item = u64> + '_ {
    pack_chunk_tape_from_bytes(&inv.input, inv.chunk_lanes())
}

/// Same as [`pack_chunk_tape`] but driven by an explicit byte slice +
/// lane count — used by [`generate_trace_padded_to`] which holds the bytes in
/// each [`SpongeRecord`] but rebuilds the iterator per record.
fn pack_chunk_tape_from_bytes(input: &[u8], chunk_lanes: usize) -> impl Iterator<Item = u64> + '_ {
    input
        .chunks(8)
        .map(|c| {
            let mut buf = [0u8; 8];
            buf[..c.len()].copy_from_slice(c);
            u64::from_le_bytes(buf)
        })
        .chain(core::iter::repeat(0u64))
        .take(chunk_lanes)
}

fn fill_state_lane_row(row: &mut [Felt], slot: usize, block: &BlockSnapshot, is_pad_block: bool) {
    if slot < block.perm_out.len() {
        write_u64_bytes(row, STATE_PREV_BYTES_RANGE.start, block.state_at_block_start[slot]);
        write_u64_bytes(row, STATE_NEW_BYTES_RANGE.start, block.post_xorin[slot]);
        write_u64(row, COL_STATE_OUT_LO, block.perm_out[slot]);
    } else if slot == LANE_16_0X80_SLOT {
        // Slot 25 applies the final padding bit to lane 16 after the rate lanes absorb the input.
        let before = block.post_xorin[LANE_16];
        let after = if is_pad_block { before ^ PAD_CONST } else { before };
        write_u64_bytes(row, STATE_PREV_BYTES_RANGE.start, before);
        write_u64_bytes(row, STATE_NEW_BYTES_RANGE.start, after);
    }
}

fn write_u64(row: &mut [Felt], col_lo: usize, value: u64) {
    let [lo, hi] = split_u64(value);
    row[col_lo] = lo;
    row[col_lo + 1] = hi;
}

/// Fill `value`'s 8-byte little-endian representation starting at `bytes_start`.
fn write_u64_bytes(row: &mut [Felt], bytes_start: usize, value: u64) {
    for (i, b) in value.to_le_bytes().into_iter().enumerate() {
        row[bytes_start + i] = Felt::from(b);
    }
}

/// SHAKE256 has an output segment even when its requested length is zero.
fn delimited_suffix(output_len: Option<u32>) -> u64 {
    if output_len.is_some() { 0x1f } else { 0x01 }
}

/// `0x01 << (8·byte_offset)` — places the leading `0x01` pad byte
/// at the pad position; SHAKE multiplies it by its delimited suffix, `0x1f`.
fn padding_mask(byte_offset: usize) -> u64 {
    1u64 << (8 * byte_offset)
}

#[cfg(test)]
mod tests {
    use std::vec;

    use miden_core::utils::Matrix;

    use super::*;

    #[test]
    fn num_blocks_matches_fips_202_rule() {
        // Smallest: empty input still needs one padding block.
        assert_eq!(Invocation { input: vec![] }.num_blocks(), 1);
        // Just-fits cases.
        assert_eq!(Invocation { input: vec![0; 7] }.num_blocks(), 1);
        assert_eq!(Invocation { input: vec![0; 135] }.num_blocks(), 1);
        // 136-byte input needs a trailing pad block (the 0x01 byte
        // can't fit alongside a full rate-block of input).
        assert_eq!(Invocation { input: vec![0; 136] }.num_blocks(), 2);
        assert_eq!(Invocation { input: vec![0; 200] }.num_blocks(), 2);
        assert_eq!(Invocation { input: vec![0; 272] }.num_blocks(), 3);
    }

    #[test]
    fn chunk_lanes_round_up_to_32_byte_granularity() {
        // 0 input bytes → one canonical zero chunk = 4 lanes (consumed
        // as a full garbage-tail; see `chunk_lanes` docs).
        assert_eq!(Invocation { input: vec![] }.chunk_lanes(), 4);
        // Any positive input → at least 4 lanes (one chunk).
        assert_eq!(Invocation { input: vec![0] }.chunk_lanes(), 4);
        assert_eq!(Invocation { input: vec![0; 32] }.chunk_lanes(), 4);
        assert_eq!(Invocation { input: vec![0; 33] }.chunk_lanes(), 8);
        // 200 bytes → 7 chunks = 28 lanes (block 0 consumes 17,
        // block 1 consumes the remaining 11 incl. 3 garbage-tail
        // lanes past the input).
        assert_eq!(Invocation { input: vec![0; 200] }.chunk_lanes(), 28);
    }

    #[test]
    fn padded_height_rounds_the_floor_to_a_power_of_two() {
        let trace = generate_trace_padded_to(SpongeRequires::new(), 33);
        assert_eq!(trace.height(), 64);
    }
}
