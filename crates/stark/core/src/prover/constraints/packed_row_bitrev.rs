//! Vertical SIMD view from row-major storage whose **physical** row order is bit-reversed
//! relative to the logical quotient-domain row index (same addressing as
//! `Matrix::vertically_packed_row_pair` on natural-order storage, but with `reverse_bits_len`).

use alloc::vec::Vec;

use p3_field::PackedValue;
use p3_matrix::dense::RowMajorMatrixView;
use p3_util::{log2_strict_usize, reverse_bits_len};

/// Two logical row blocks: rows `i_start` and `i_start + step` (mod height), packed like
/// `Matrix::vertically_packed_row_pair` for `stride = 1`. Each lane advances both indices
/// by `stride` so each successor stays `step` rows ahead of its own current row.
pub(super) fn collect_vertically_packed_row_pair_bitrev_into<F: Copy, P: PackedValue<Value = F>>(
    matrix: &RowMajorMatrixView<'_, F>,
    i_start: usize,
    stride: usize,
    step: usize,
    out: &mut Vec<P>,
) {
    let values = matrix.values;
    let width = matrix.width;
    let height = values.len() / width;
    let log_h = log2_strict_usize(height);
    debug_assert_eq!(1usize << log_h, height);

    const MAX_WIDTH: usize = 16;
    const {
        assert!(P::WIDTH <= MAX_WIDTH);
    }

    let mut cur_off = [0usize; MAX_WIDTH];
    let mut nxt_off = [0usize; MAX_WIDTH];
    for lane in 0..P::WIDTH {
        cur_off[lane] = reverse_bits_len((i_start + stride * lane) & (height - 1), log_h) * width;
        nxt_off[lane] =
            reverse_bits_len((i_start + step + stride * lane) & (height - 1), log_h) * width;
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
