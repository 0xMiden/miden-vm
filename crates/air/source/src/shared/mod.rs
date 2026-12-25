pub mod eidos;
pub mod geometry;

use miden_stark::air::{ExtensionBuilder, LiftedAirBuilder, WindowAccess};

/// Pin LogUp fractions whose multiplicities vanish on the last row but whose denominators
/// read the successor. The usual equation reduces to `denominator * fraction = 0`. At a pole
/// that leaves the fraction free, even though the cyclic accumulator still consumes it.
/// A separate pin keeps both equations valid for any following block.
pub(crate) fn pin_inactive_last_row<AB: LiftedAirBuilder, const N: usize>(
    builder: &mut AB,
    columns: [usize; N],
) {
    let aux = builder.permutation();
    let values = columns.map(|i| aux.current_slice()[i]);
    builder.when_last_row().assert_zeros_ext(values);
}
