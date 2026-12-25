//! Witness generation for the Keccak round chiplet.

use alloc::{vec, vec::Vec};
use core::array;

use miden_core::{Felt, utils::RowMajorMatrix};

use super::*;
use crate::prover::{
    hash::keccak::reference::{KECCAK_RC, keccak_f1600},
    primitives::byte_pair_lut::{BytePairLutRequires, BytePairOp, require_logic64},
};

/// Interleave the per-lane column bands into one `NUM_MAIN_COLS`-wide
/// row-major matrix, each lane's `LANE_WIDTH` cells placed at its band base.
fn interleave_lanes(lane_cells: &[Vec<Felt>; NUM_LANES], height: usize) -> RowMajorMatrix<Felt> {
    use miden_crypto::parallel::*;
    let mut trace = vec![Felt::ZERO; height * NUM_MAIN_COLS];
    // Each task copies enough contiguous rows to amortize scheduling and retain locality.
    const CHUNK_ROWS: usize = 1024;
    trace
        .par_chunks_mut(CHUNK_ROWS * NUM_MAIN_COLS)
        .enumerate()
        .for_each(|(chunk, rows)| {
            for (offset, row) in rows.as_chunks_mut::<NUM_MAIN_COLS>().0.iter_mut().enumerate() {
                let r = chunk * CHUNK_ROWS + offset;
                for (lane, cells) in lane_cells.iter().enumerate() {
                    let base = lane_base(lane);
                    let src = &cells[r * LANE_WIDTH..(r + 1) * LANE_WIDTH];
                    row[base..base + LANE_WIDTH].copy_from_slice(src);
                }
            }
        });
    RowMajorMatrix::new(trace, NUM_MAIN_COLS)
}

// TRACE GENERATION
// ================================================================================================

/// Boundary IP for the chiplet's first row. Sponge addresses `[0, 25)` hold the round-0 lane inputs
/// in natural row-major order, and address 25 holds `RC[0]`. Trace IPs start at 25; address 26 is
/// the reserved slot's IP.
pub const IP_BOUNDARY: u64 = 25;

/// Active Keccak rounds per permutation. The full permutation cycle is one round longer
/// ([`PERM_CYCLE`]); the extra dead round's 128 IPs separate permutation `N`'s outputs from
/// permutation `N + 1`'s round-0 inputs.
pub const NUM_ROUNDS: usize = 24;

/// Rows per perm cycle: 24 active rounds + 1 dead round.
pub const PERM_CYCLE: usize = (NUM_ROUNDS + 1) * ROUND_PERIOD;

/// Compute the operation result used by the memory write and, when present, the rotation.
fn simulate_logic(op: Op, a: u64, b: u64) -> u64 {
    match op {
        Op::Nop | Op::Rol(_) => a,
        Op::Xor | Op::XorRol(_) => a ^ b,
        Op::Andnot => (!a) & b,
    }
}

fn simulate_rotate(op: Op, r: u64) -> u64 {
    match op {
        Op::Rol(s) | Op::XorRol(s) => r.rotate_left(s),
        _ => r,
    }
}

/// Decompose a `u64` into 8 little-endian bytes as `Felt`s.
fn bytes_le(x: u64) -> [Felt; 8] {
    x.to_le_bytes().map(Felt::from)
}

/// Build one row's `LANE_WIDTH` field elements and drive the
/// `BytePairLutRequires` ledger for its byte checks. `spec` is the
/// slot's program entry; `a`, `b` are the (already-read) source operand
/// values; `act` gates whether this row's bus interactions fire.
fn push_row(
    trace: &mut Vec<Felt>,
    bpl_req: &mut BytePairLutRequires,
    ip: u64,
    spec: &Slot,
    a: u64,
    b: u64,
    act: bool,
) {
    let is_andnot = matches!(spec.op, Op::Andnot);
    let logic_active = matches!(spec.op, Op::Xor | Op::Andnot | Op::XorRol(_));
    // Matches the AIR's `is_active = act·(is_xor+is_andnot+is_rol-is_xorrol)`
    // gate exactly: every non-NOP op reads `src_a` once, so `is_active`
    // reduces to `act && reads_a` (NOP is the only op that reads nothing).
    let reads_a = !matches!(spec.op, Op::Nop);
    let b_eff = if logic_active { b } else { 0 };
    // The lookup-facing byte band always stores the canonical XOR relation. ANDNOT is recovered
    // from `(a, b, a xor b)` by an affine identity in the AIR.
    let x = a ^ b_eff;
    if act && reads_a {
        let bpl_op = if is_andnot { BytePairOp::AndNot } else { BytePairOp::Xor };
        require_logic64(bpl_req, bpl_op, a, b_eff);
    }

    let mut mask_xors = [0u8; 2];
    if let Op::Rol(s) | Op::XorRol(s) = spec.op {
        let (shift, _) = program::rol_decompose(s);
        let (index, mask) = program::rotation_mask_parameters(shift);
        for (half, mask_xor) in mask_xors.iter_mut().enumerate() {
            let byte = if mask == 0 {
                0
            } else {
                (x >> (32 * half + 8 * index)) as u8
            };
            *mask_xor = if act {
                bpl_req.require(BytePairOp::Xor, byte, mask)
            } else {
                byte ^ mask
            };
        }
    }

    trace.push(Felt::new(ip).expect("ip fits in canonical Goldilocks"));
    trace.extend(bytes_le(a));
    trace.extend(bytes_le(b_eff));
    trace.extend(bytes_le(x));
    trace.extend(mask_xors.map(Felt::from));
    trace.push(Felt::from(act as u8));
}

// REQUIRES LEDGER
// ================================================================================================

/// Deferred-tracegen ledger for the round chiplet. The sponge records the input state of each
/// Keccak permutation with [`Self::require_permutation`], in permutation order.
/// [`generate_trace`] recomputes the round states and adds the dead 25th round period of each
/// permutation cycle.
///
/// The round chiplet is bus-bound to the sponge at fixed addresses, with `sponge_seq_id` equal to
/// `32 * perm_idx`. A permutation's position in the ledger is therefore its index.
#[derive(Debug, Default, Clone)]
pub struct RoundRequires {
    inputs: Vec<[u64; 25]>,
}

impl RoundRequires {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn trace_height(&self) -> Option<usize> {
        self.trace_height_with_additional_perms(0)
    }

    pub(crate) fn trace_height_with_additional_perms(&self, additional: usize) -> Option<usize> {
        let count = (self.total_perms() as usize).checked_add(additional)?;
        let perms_per_lane = count.max(1).div_ceil(NUM_LANES);
        perms_per_lane
            .checked_mul(PERM_CYCLE)?
            .checked_next_power_of_two()
            .map(|height| height.max(2))
    }

    /// Records the input state of the next permutation and returns its output.
    pub fn require_permutation(&mut self, state: [u64; 25]) -> [u64; 25] {
        self.inputs.push(state);
        keccak_f1600(state)
    }

    /// Returns the number of recorded permutations.
    pub fn total_perms(&self) -> u32 {
        self.inputs.len().try_into().expect("permutation count fits in u32")
    }
}

/// Build the chiplet trace from a [`RoundRequires`] ledger, driving
/// the supplied `bpl_req` accumulator for the byte checks each
/// active row makes.
///
/// Internal `KECCAK_RC` is used; no RC parameter — sponge doesn't
/// supply it. Trace height = `next_pow2(num_perms · PERM_CYCLE)`,
/// minimum one full perm cycle. Inactive rows (each perm's 25th
/// dead round + tail beyond `num_perms`) walk the period-128 program
/// for witness consistency but emit no bus mults (`act = 0`).
pub fn generate_trace(
    requires: RoundRequires,
    bpl_req: &mut BytePairLutRequires,
) -> RowMajorMatrix<Felt> {
    let num_perms = requires.total_perms() as usize;
    let active_rows_per_cycle = NUM_ROUNDS * ROUND_PERIOD;
    // Whole permutations split across lanes in contiguous blocks; the busiest
    // lane sets the height.
    let perms_per_lane = num_perms.max(1).div_ceil(NUM_LANES);
    let height = requires
        .trace_height()
        .expect("keccak-round trace height exceeds the host power-of-two range");
    let program = slots();

    // Memory keyed by absolute IP — each perm owns a fixed address range
    // regardless of which lane and rows hold it, so the memory64 multiset and
    // the sponge consumer see a per-perm layout. Sized to cover every perm's
    // range (lane content reads stay inside it).
    let mem_size = IP_BOUNDARY as usize + NUM_LANES * perms_per_lane * PERM_CYCLE + 1;
    let mut memory = vec![0u64; mem_size];

    for (n, input) in requires.inputs.iter().enumerate() {
        let perm_base = (n * PERM_CYCLE) as u64;
        for (idx, &lane) in input.iter().enumerate() {
            memory[(perm_base + idx as u64) as usize] = lane;
        }
        for r in 0..NUM_ROUNDS {
            memory[(IP_BOUNDARY + perm_base + (r * ROUND_PERIOD) as u64) as usize] = KECCAK_RC[r];
        }
    }

    // Lay each lane into its own band. `array::from_fn` runs lanes in index
    // order, so the BytePairLut requires are driven in perm order
    // (0, 1, 2, …) exactly as a single stream would.
    let lane_cells: [Vec<Felt>; NUM_LANES] = array::from_fn(|lane| {
        let base_perm = lane * perms_per_lane;
        let lane_perms = num_perms.saturating_sub(base_perm).min(perms_per_lane);
        let row_offset = base_perm * PERM_CYCLE;
        let mut cells = Vec::with_capacity(height * LANE_WIDTH);

        for r in 0..height {
            let ip = IP_BOUNDARY + (row_offset + r) as u64;
            let perm_in_lane = r / PERM_CYCLE;
            let row_in_cycle = r % PERM_CYCLE;

            // Beyond this lane's permutations: pure padding. IP keeps
            // incrementing (for the per-lane `ip' = ip + 1` constraint) but
            // the row reads no memory and emits no bus mults (`act = 0`).
            if perm_in_lane >= lane_perms {
                push_row(
                    &mut cells,
                    bpl_req,
                    ip,
                    &Slot {
                        op: Op::Nop,
                        back_a: 0,
                        back_b: 0,
                        dst_mult: 0,
                    },
                    0,
                    0,
                    false,
                );
                continue;
            }

            let spec = program[r % ROUND_PERIOD];
            let act = row_in_cycle < active_rows_per_cycle;

            let reads_a = !matches!(spec.op, Op::Nop);
            let reads_b = matches!(spec.op, Op::Xor | Op::Andnot | Op::XorRol(_));
            let a = if reads_a {
                memory[ip.wrapping_sub(spec.back_a) as usize]
            } else {
                0
            };
            let b = if reads_b {
                memory[ip.wrapping_sub(spec.back_b) as usize]
            } else {
                0
            };
            let r_val = simulate_logic(spec.op, a, b);
            let c_val = simulate_rotate(spec.op, r_val);

            if act && spec.dst_mult > 0 {
                memory[ip as usize] = c_val;
            }

            push_row(&mut cells, bpl_req, ip, &spec, a, b, act);
        }
        cells
    });

    interleave_lanes(&lane_cells, height)
}
