//! Vertical SIMD view from row-major storage whose **physical** row order is bit-reversed
//! relative to the logical quotient-domain row index (same addressing as
//! `Matrix::vertically_packed_row_pair` on natural-order storage, but with `reverse_bits_len`).

use alloc::vec::Vec;

use p3_field::PackedValue;
use p3_matrix::dense::RowMajorMatrixView;
use p3_util::{log2_strict_usize, reverse_bits_len};

pub(super) const MAX_PACKING_WIDTH: usize = 16;

/// Pack current rows at natural indices `rows` and their successors at offset `step`, as in
/// `Matrix::vertically_packed_row_pair`.
pub(super) fn collect_vertically_packed_row_pair_bitrev_into<F: Copy, P: PackedValue<Value = F>>(
    matrix: &RowMajorMatrixView<'_, F>,
    rows: &[usize],
    step: usize,
    out: &mut Vec<P>,
) {
    let values = matrix.values;
    let width = matrix.width;
    let height = values.len() / width;
    let log_h = log2_strict_usize(height);
    debug_assert_eq!(1usize << log_h, height);

    const {
        assert!(P::WIDTH <= MAX_PACKING_WIDTH);
    }
    debug_assert_eq!(rows.len(), P::WIDTH);
    let mut cur_off = [0usize; MAX_PACKING_WIDTH];
    let mut nxt_off = [0usize; MAX_PACKING_WIDTH];
    for (lane, &row) in rows.iter().enumerate() {
        cur_off[lane] = reverse_bits_len(row & (height - 1), log_h) * width;
        nxt_off[lane] = reverse_bits_len((row + step) & (height - 1), log_h) * width;
    }

    out.clear();
    out.reserve(2 * width);
    for c in 0..width {
        out.push(P::from_fn(|lane| values[cur_off[lane] + c]));
    }
    for c in 0..width {
        out.push(P::from_fn(|lane| values[nxt_off[lane] + c]));
    }
}
