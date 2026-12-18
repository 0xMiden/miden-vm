//! Trace generation for the Keccak sponge chiplet.
//!
//! Each invocation records a state for every absorption or squeeze permutation and supplies the
//! round and byte lookups for those states. Keccak-256 reads a fixed digest from the final state.
//! SHAKE256 and SHA3-512 bind the requested bytes to a separate output segment.
//!
//! All three modes share the same sequence of sponge rows. The Keccak node layer handles
//! duplicate Keccak-256 requests before allocating rows.

use alloc::vec::Vec;

use miden_core::{Felt, utils::RowMajorMatrix};
use miden_precompiles::fips202::Fips202Request;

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
                COL_IS_FIPS, COL_IS_FIRST_BLOCK_OF_INVOCATION, COL_IS_LAST_BLOCK, COL_IS_OUTPUT,
                COL_IS_PAD_BLOCK, COL_IS_SHA3, COL_IS_ZERO, COL_OFFSET_PRODUCT, COL_OUTPUT_END,
                COL_OUTPUT_LEN, COL_OUTPUT_PTR, COL_PAD_LO, COL_SPONGE_SEQ_ID, COL_STATE_OUT_LO,
                NUM_MAIN_COLS, OFFSET_BITS_RANGE, SPONGE_PERIOD, STATE_NEW_BYTES_RANGE,
                STATE_PREV_BYTES_RANGE,
                program::{
                    EXTRA_BLOCK_BEGIN, FINAL_BIT_SLOT, NOP_SLACK_BEGIN, RATE_BLOCK_LEN,
                    SHA3_512_RATE_LANES,
                },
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

const SHA3_512_RATE_BYTES: u32 = (SHA3_512_RATE_LANES * size_of::<u64>()) as u32;
const _: () = assert!(SPONGE_RATE_BYTES as usize == RATE_BLOCK_LEN * size_of::<u64>());
/// Chunk granularity in bytes (one Eidos message block = 256 bits).
const CHUNK_BYTES: usize = 32;
/// Chunk granularity in lanes.
const CHUNK_LANES: usize = CHUNK_BYTES / 8;
/// The high bit of the last rate lane terminates the padding.
const PAD_CONST: u64 = 0x8000_0000_0000_0000;

/// Each full input block takes one permutation. The padded block supplies the first output
/// bytes and is required even when SHAKE256 requests zero bytes.
pub(crate) fn fips202_permutations(request: Fips202Request) -> u32 {
    match request {
        Fips202Request::Shake256 { input, output } => {
            input / SPONGE_RATE_BYTES + output.div_ceil(SPONGE_RATE_BYTES).max(1)
        },
        Fips202Request::Sha3_512 { input } => input / SHA3_512_RATE_BYTES + 1,
    }
}

/// Raw input bytes. The selected hash mode determines the delimited suffix and output length.
#[derive(Debug, Clone)]
pub struct Invocation {
    pub input: Vec<u8>,
}

impl Invocation {
    /// Counts 64-bit lanes in the input chunks, including zero padding. An empty input
    /// occupies one zero chunk on the tape but contributes no message bytes to the sponge.
    pub fn chunk_lanes(&self) -> usize {
        // max(1, ceil(input.len() / 32)) chunks · 4 lanes each.
        self.input.len().div_ceil(CHUNK_BYTES).max(1) * CHUNK_LANES
    }
}

/// Absorption layout shared by the permutation computation and the trace writer.
#[derive(Debug, Clone)]
struct InvocationLayout {
    num_blocks: usize,
    rate_lanes: usize,
    suffix: u64,
    /// Lane containing the suffix in the final absorption block.
    pad_lane_idx: usize,
    /// Byte offset within the pad lane for the selected delimited suffix.
    byte_offset: usize,
    /// Total chunk-tape lanes this invocation's segment occupies.
    chunk_lanes: usize,
}

impl InvocationLayout {
    fn of(inv: &Invocation, request: Option<Fips202Request>) -> Self {
        let (rate_lanes, suffix) = match request {
            None => (RATE_BLOCK_LEN, 0x01),
            Some(Fips202Request::Shake256 { .. }) => (RATE_BLOCK_LEN, 0x1f),
            Some(Fips202Request::Sha3_512 { .. }) => (SHA3_512_RATE_LANES, 0x06),
        };
        let rate_bytes = rate_lanes * size_of::<u64>();
        let bytes_in_last_block = inv.input.len() % rate_bytes;
        Self {
            num_blocks: inv.input.len() / rate_bytes + 1,
            rate_lanes,
            suffix,
            pad_lane_idx: bytes_in_last_block / 8,
            byte_offset: bytes_in_last_block % 8,
            chunk_lanes: inv.chunk_lanes(),
        }
    }
}

// REQUIRES ACCUMULATOR
// ================================================================================================

/// Index of the first sponge row allocated to an invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpongeSeqId(u32);

impl SpongeSeqId {
    /// The raw sponge row number (trace cells, the `KeccakSponge` bus).
    pub fn seq(self) -> u32 {
        self.0
    }

    /// Constructs a row index for chiplet tests that bypass the sponge allocator.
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
    request: Option<Fips202Request>,
    output_ptr: u32,
    output_end: u32,
}

/// Allocates one period per permutation and records the states needed to write the trace.
#[derive(Debug, Clone, Default)]
pub struct SpongeRequires {
    invocations: Vec<SpongeRecord>,
    /// First free row after all allocated absorption and squeeze periods.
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

    /// The claim has already reserved adjacent input and output segments at `chunk_head`.
    /// Record the permutations that bind those segments to the requested operation.
    pub(crate) fn require_fips202(
        &mut self,
        inv: Invocation,
        chunk_head: ChunkSeqId,
        request: Fips202Request,
        round_req: &mut RoundRequires,
        bpl_req: &mut BytePairLutRequires,
    ) -> SpongeSeqId {
        self.require_inner(inv, chunk_head, Some(request), round_req, bpl_req).0
    }

    fn require_inner(
        &mut self,
        inv: Invocation,
        chunk_head: ChunkSeqId,
        request: Option<Fips202Request>,
        round_req: &mut RoundRequires,
        bpl_req: &mut BytePairLutRequires,
    ) -> (SpongeSeqId, KeccakDigest) {
        let layout = InvocationLayout::of(&inv, request);
        let mut blocks = compute_block_snapshots_driving(&inv, &layout, round_req, bpl_req);
        let keccak_digest =
            KeccakDigest::from_state(&blocks.last().expect("≥1 block per invocation").perm_out);

        let sponge_head = SpongeSeqId(self.next_sponge_seq);
        let mut output_ptr = 0;
        let mut output_end = 0;
        if let Some(request) = request {
            let output_len = request.output_len();
            let total_blocks = fips202_permutations(request) as usize;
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
            request,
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

/// Computes Keccak-256 without allocating trace rows. The node layer uses the digest to
/// look up an existing claim before calling [`SpongeRequires::require`].
pub fn keccak_oracle(input: &[u8]) -> KeccakDigest {
    let inv = Invocation { input: input.to_vec() };
    let layout = InvocationLayout::of(&inv, None);
    let blocks = compute_block_snapshots(&inv, &layout);
    KeccakDigest::from_state(
        &blocks.last().expect("compute_block_snapshots yields ≥1 block").perm_out,
    )
}

/// Absorbs the input and records the round and byte lookups for each permutation.
/// The final padding bit is a separate XOR even when it shares a lane with the suffix.
fn compute_block_snapshots_driving(
    inv: &Invocation,
    layout: &InvocationLayout,
    round_req: &mut RoundRequires,
    bpl_req: &mut BytePairLutRequires,
) -> Vec<BlockSnapshot> {
    let final_lane = layout.rate_lanes - 1;
    let mut state = [0u64; 25];
    let mut tape = pack_chunk_tape(inv);

    (0..layout.num_blocks)
        .map(|block_n| {
            let is_pad_block = block_n + 1 == layout.num_blocks;
            let state_at_block_start = state;

            for (k, lane) in state.iter_mut().enumerate().take(RATE_BLOCK_LEN) {
                // On full SHA3-512 blocks, slots 9..=16 XOR zero into the state.
                // The next input lane belongs to the next block.
                let chunk_lane = if k < layout.rate_lanes {
                    tape.next().unwrap_or(0)
                } else {
                    0
                };
                let is_verbatim = !is_pad_block || k < layout.pad_lane_idx;
                let is_pad_row = is_pad_block && k == layout.pad_lane_idx;
                if is_verbatim {
                    *lane = require_logic64(bpl_req, BytePairOp::Xor, *lane, chunk_lane);
                } else if is_pad_row {
                    let padded = chunk_lane | (layout.suffix * padding_mask(layout.byte_offset));
                    *lane = require_logic64(bpl_req, BytePairOp::Xor, *lane, padded);
                }
            }

            let post_xorin = state;
            if is_pad_block {
                state[final_lane] =
                    require_logic64(bpl_req, BytePairOp::Xor, state[final_lane], PAD_CONST);
            }

            // The round trace needs the state entering each round, before applying rc.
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

/// Computes the states for [`keccak_oracle`] without recording round or byte lookups.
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
                state[RATE_BLOCK_LEN - 1] ^= PAD_CONST;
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

/// Writes one period per permutation in allocation order. Inactive rows extend the trace
/// to a power of two large enough for the invocations, `min_height` and at least one period.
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
        // The request supplies both counters at the start of each invocation.
        bytes_left = Felt::new(record.input.len() as u64).expect("input.len() < p");
        chunk_ptr = record.chunk_head.ptr() as u64;

        let layout = &record.layout;
        let final_lane = layout.rate_lanes - 1;
        let is_sha3 = matches!(record.request, Some(Fips202Request::Sha3_512 { .. }));
        let output_len = record.request.map_or(0, Fips202Request::output_len);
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
                layout.rate_lanes
            };
            // The padded block can finish the input chunk in any of the 17 reserved
            // slots, including those past the SHA3-512 rate.
            let rate_avail = chunks_in_block.min(RATE_BLOCK_LEN);
            let overshoot = chunks_in_block - rate_avail;

            for slot in 0..SPONGE_PERIOD {
                let mut r = [Felt::ZERO; NUM_MAIN_COLS];

                r[COL_SPONGE_SEQ_ID] = Felt::new(row as u64).expect("row index fits");
                r[COL_ACT] = Felt::ONE;
                r[COL_BYTES_LEFT] = bytes_left;
                r[COL_IS_FIRST_BLOCK_OF_INVOCATION] =
                    if block_n == 0 { Felt::ONE } else { Felt::ZERO };
                r[COL_CHUNK_PTR] = Felt::new(chunk_ptr).expect("chunk_ptr fits");
                r[COL_IS_FIPS] = Felt::from(record.request.is_some() as u8);
                r[COL_IS_SHA3] = Felt::from(is_sha3 as u8);
                r[COL_IS_OUTPUT] =
                    Felt::from((record.request.is_some() && (is_pad_block || is_squeeze)) as u8);
                r[COL_IS_LAST_BLOCK] = Felt::from((block_n + 1 == record.blocks.len()) as u8);
                r[COL_OUTPUT_PTR] = Felt::from(record.output_ptr);
                r[COL_OUTPUT_END] = Felt::from(record.output_end);
                r[COL_OUTPUT_LEN] = Felt::from(output_len);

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
                    layout.suffix * padding_mask(layout.byte_offset)
                } else {
                    0
                };
                write_u64(&mut r, COL_PAD_LO, suffix_mask);

                let chunk_lane = if consume { tape.next().unwrap_or(0) } else { 0 };
                write_u64_bytes(&mut r, CHUNK_BYTES_RANGE.start, chunk_lane | suffix_mask);

                fill_state_lane_row(&mut r, slot, block, is_pad_block, final_lane);

                trace.extend(r);

                if consume {
                    chunk_ptr += 1;
                    chunks_consumed_in_inv += 1;
                }
                if slot < layout.rate_lanes {
                    bytes_left -= eight;
                }
                row += 1;
            }
        }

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

/// Yields little-endian input lanes, including zero padding through the last chunk.
fn pack_chunk_tape(inv: &Invocation) -> impl Iterator<Item = u64> + '_ {
    pack_chunk_tape_from_bytes(&inv.input, inv.chunk_lanes())
}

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

fn fill_state_lane_row(
    row: &mut [Felt],
    slot: usize,
    block: &BlockSnapshot,
    is_pad_block: bool,
    final_lane: usize,
) {
    if slot < block.perm_out.len() {
        write_u64_bytes(row, STATE_PREV_BYTES_RANGE.start, block.state_at_block_start[slot]);
        write_u64_bytes(row, STATE_NEW_BYTES_RANGE.start, block.post_xorin[slot]);
        write_u64(row, COL_STATE_OUT_LO, block.perm_out[slot]);
    } else if slot == FINAL_BIT_SLOT {
        let before = block.post_xorin[final_lane];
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
        for (len, expected) in [(0, 1), (135, 1), (136, 2), (272, 3)] {
            let inv = Invocation { input: vec![0; len] };
            assert_eq!(InvocationLayout::of(&inv, None).num_blocks, expected);
        }
        for (input, expected) in [(0, 1), (71, 1), (72, 2), (144, 3)] {
            let request = Fips202Request::Sha3_512 { input };
            let inv = Invocation { input: vec![0; input as usize] };
            assert_eq!(InvocationLayout::of(&inv, Some(request)).num_blocks, expected);
            assert_eq!(fips202_permutations(request) as usize, expected);
        }
    }

    #[test]
    fn chunk_lanes_round_up_to_32_byte_granularity() {
        assert_eq!(Invocation { input: vec![] }.chunk_lanes(), 4);
        assert_eq!(Invocation { input: vec![0] }.chunk_lanes(), 4);
        assert_eq!(Invocation { input: vec![0; 32] }.chunk_lanes(), 4);
        assert_eq!(Invocation { input: vec![0; 33] }.chunk_lanes(), 8);
        // The first block consumes 17 lanes. The second consumes eight data lanes and
        // three zero lanes to complete the seventh chunk.
        assert_eq!(Invocation { input: vec![0; 200] }.chunk_lanes(), 28);
    }

    #[test]
    fn padded_height_rounds_the_floor_to_a_power_of_two() {
        let trace = generate_trace_padded_to(SpongeRequires::new(), 33);
        assert_eq!(trace.height(), 64);
    }
}
