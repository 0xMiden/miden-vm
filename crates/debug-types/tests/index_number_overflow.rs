//! Regression tests for overflow in the 0-indexed `LineIndex` / `ColumnIndex`
//! to 1-indexed `LineNumber` / `ColumnNumber` conversions.
//!
//! Previously these used `NonZeroU32::new_unchecked(self.0 + 1)`, which panicked
//! in debug and reached `new_unchecked(0)` (undefined behavior) in release when
//! the index was `u32::MAX`. The conversions now saturate, and `Add<u32>` fails
//! loudly instead of wrapping.

use miden_debug_types::{ColumnIndex, ColumnNumber, LineIndex, LineNumber};

#[test]
fn column_index_max_to_number_saturates() {
    // Must not panic (debug) or hit `new_unchecked(0)` (release).
    let number = ColumnIndex::from(u32::MAX).number();
    assert_eq!(number.to_u32(), u32::MAX);
}

#[test]
fn line_index_max_to_number_saturates() {
    let number = LineIndex::from(u32::MAX).number();
    assert_eq!(number.to_u32(), u32::MAX);
}

#[test]
fn from_max_index_for_number_saturates() {
    let column = ColumnNumber::from(ColumnIndex::from(u32::MAX));
    assert_eq!(column.to_u32(), u32::MAX);

    let line = LineNumber::from(LineIndex::from(u32::MAX));
    assert_eq!(line.to_u32(), u32::MAX);
}

#[test]
#[should_panic(expected = "overflow occurred")]
fn column_number_add_overflow_panics() {
    // Adding past `u32::MAX` must fail loudly, not wrap into `new_unchecked(0)`.
    let _ = ColumnNumber::from(ColumnIndex::from(u32::MAX - 1)) + u32::MAX;
}
