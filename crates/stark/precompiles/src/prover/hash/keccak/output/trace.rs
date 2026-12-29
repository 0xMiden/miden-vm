//! Witness generation for FIPS 202 output segments.

use alloc::vec::Vec;

use miden_core::{Felt, field::Field, utils::RowMajorMatrix};
use miden_precompiles::n_chunks;

use super::{
    COL_BYTES, COL_CHUNK_AVAIL, COL_CHUNK_PTR, COL_COUNT_BITS, COL_FULL, COL_REMAINING,
    COL_REMAINING_INV, NUM_MAIN_COLS,
};
use crate::prover::{
    hash::keccak::sponge::program::{EXTRA_BLOCK_BEGIN, RATE_BLOCK_LEN, SPONGE_PERIOD},
    primitives::byte_pair_lut::{BytePairLutRequires, BytePairOp},
};

#[derive(Debug, Clone)]
pub struct Invocation {
    pub sponge_head: u32,
    pub chunk_ptr: u32,
    pub output_len: u32,
    pub blocks: Vec<[u64; RATE_BLOCK_LEN]>,
}

impl Invocation {
    pub fn require_bytes(&self, bpl: &mut BytePairLutRequires) {
        let mut remaining = self.output_len;
        for block in &self.blocks {
            for lane in block {
                for byte in selected_limb(*lane, remaining.min(8)).to_le_bytes() {
                    bpl.require(BytePairOp::Xor, byte, 0);
                }
                remaining = remaining.saturating_sub(8);
            }
        }
    }
}

fn selected_limb(lane: u64, take: u32) -> u32 {
    if (4..8).contains(&take) {
        (lane >> 32) as u32
    } else {
        lane as u32
    }
}

/// Fills the output columns of the composite trace on FIPS 202 output blocks.
pub(crate) fn write_trace(
    invocations: Vec<Invocation>,
    trace: &mut RowMajorMatrix<Felt>,
    offset: usize,
) {
    for inv in invocations {
        let mut remaining = inv.output_len;
        let mut chunk_ptr = inv.chunk_ptr;
        let mut lanes_left = n_chunks(inv.output_len).get() as usize * 4;
        for (block_idx, lanes) in inv.blocks.iter().enumerate() {
            let last = block_idx + 1 == inv.blocks.len();
            let rate_avail = lanes_left.min(RATE_BLOCK_LEN);
            let extra_avail = if last { lanes_left - rate_avail } else { 0 };
            // Availability must form a prefix of the period. If the extra rows consume padding
            // lanes, keep the flag set across the intervening slots without advancing the cursor.
            let avail_end = if extra_avail > 0 {
                EXTRA_BLOCK_BEGIN + extra_avail
            } else {
                rate_avail
            };
            for slot in 0..SPONGE_PERIOD {
                let row_idx = inv.sponge_head as usize + SPONGE_PERIOD * block_idx + slot;
                let start = row_idx * trace.width + offset;
                let row = &mut trace.values[start..start + NUM_MAIN_COLS];
                row[COL_CHUNK_PTR] = Felt::from(chunk_ptr);
                row[COL_REMAINING] = Felt::from(remaining);
                if slot == SPONGE_PERIOD - 1 {
                    row[COL_REMAINING_INV] =
                        Felt::from(remaining).try_inverse().unwrap_or(Felt::ZERO);
                }
                row[COL_CHUNK_AVAIL] = Felt::from((slot < avail_end) as u8);
                if let Some(lane) = lanes.get(slot) {
                    let take = remaining.min(8);
                    for (i, byte) in
                        selected_limb(*lane, take).to_le_bytes().into_iter().enumerate()
                    {
                        row[COL_BYTES + i] = Felt::from(byte);
                    }
                    for i in 0..3 {
                        row[COL_COUNT_BITS + i] = Felt::from(((take >> i) & 1) as u8);
                    }
                    row[COL_FULL] = Felt::from((take == 8) as u8);
                    remaining -= take;
                }
                let consume = slot < rate_avail
                    || (EXTRA_BLOCK_BEGIN..EXTRA_BLOCK_BEGIN + extra_avail).contains(&slot);
                if consume {
                    chunk_ptr += 1;
                    lanes_left -= 1;
                }
            }
        }
        debug_assert_eq!(remaining, 0);
        debug_assert_eq!(lanes_left, 0);
    }
}
