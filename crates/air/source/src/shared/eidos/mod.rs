//! Shared 32-row Eidos compression arithmetization.
//!
//! Each cycle contains 28 fused G rows and four footer rows. This module owns the compression
//! equations, physical layout, narrow lookup encoding, and witness coordinates. Relation adapters
//! supply their bus namespaces and bind the footer interface to VM controller/AEAD requests or
//! PVM transcript digests.
//!
//! An algebraic fingerprint binds the fused additions to their scheduled message words and
//! initial chaining value. Its accumulator closes independently on every 32-row cycle.

use miden_core::Felt;
use miden_stark::air::LiftedAirBuilder;

pub(crate) mod algebra;
pub(crate) mod constraints;
pub(crate) mod fingerprint;
#[doc(hidden)]
pub mod layout;
pub(crate) mod lookup;
pub(crate) mod model;
pub(crate) mod narrow;
pub(crate) mod periodic;
#[doc(hidden)]
pub mod rotation_lookup;
pub(crate) mod schedule;
pub(crate) mod selectors;
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;
#[doc(hidden)]
pub mod trace;

pub use algebra::{
    cv_storage_coefficient, cv_storage_offset, cv_word_base, footer_cv_word, footer_message_word,
    sum_input_b,
};
pub use constraints::{enforce_core_footer_rows, enforce_fused_rows};
pub use fingerprint::{enforce_register_constraints, fill_aux_register};
pub use lookup::{
    EidosCompressionCols, LookupMultiplicitySign, NarrowLookupConfig, XorExpression,
    emit_narrow_lookup_columns,
};
pub use model::{initial_working_state, low_output};
pub use periodic::get_periodic_column_values;
pub use schedule::{FusedStep, fused_step_at};
pub use selectors::EidosCompressionSelectors;

/// Both adapters start with the same narrow lookup columns and append their own interface
/// columns before the fingerprint register.
pub(crate) fn enforce_aux_constraints<AB: LiftedAirBuilder<F = Felt>>(
    builder: &mut AB,
    register_col: usize,
) {
    enforce_register_constraints(builder, register_col);

    // Slots 30 and 31 are inactive on the final footer. Slot 31 reconstructs the missing
    // rotation from the next row, so its denominator can change across blocks.
    super::pin_inactive_last_row(builder, [lookup::NARROW_BATCH_COLUMNS - 1]);
}
