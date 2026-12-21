pub mod chiplets;
pub mod decoder;

mod rows;
pub use rows::{RowIndex, RowIndexError};

mod main_trace;
pub use main_trace::{MainTrace, MainTraceRow};

// CONSTANTS
// ================================================================================================

/// The minimum length of the execution trace.
pub const MIN_TRACE_LEN: usize = 64;

// MAIN TRACE LAYOUT
// ------------------------------------------------------------------------------------------------

//      system          decoder           stack          chiplets
//    (6 columns)     (23 columns)    (19 columns)    (24 columns)
// ├───────────────┴───────────────┴───────────────┴─────────────────┤

pub const SYS_TRACE_WIDTH: usize = 6;

pub const DECODER_TRACE_WIDTH: usize = 23;

pub const STACK_TRACE_WIDTH: usize = 19;

// Chiplets trace: 24 shared cells, interpreted through each chiplet's row overlay.
// Controller rows occupy column 0 for the top-level selector and columns 1..24 for their payload.
pub const CHIPLETS_WIDTH: usize = 24;

pub mod eidos_compression {
    pub use crate::{
        shared::eidos::{footer_cv_word, footer_message_word},
        vm::constraints::eidos_compression::{
            layout::{
                BLOCK_PERIOD as EIDOS_COMPRESSION_CYCLE_LEN, BYTES_PER_WORD, F_C_CANON_INV_COL,
                F_C_CANON_Z_COL, F_COMPRESSION_CYCLE_ID_COL, F_COMPRESSION_MULTIPLICITY_COL,
                F_HIGH_EVEN_SLOT_BASE, F_HIGH_ODD_SLOT_BASE, F_MODE_COL, F_R_CANON_INV_BASE_COL,
                F_R_CANON_Z_BASE_COL, F_TOP_BIT_SLOT_BASE_COL, FOOTER_ROWS, FOOTER_START,
                FUSED_G_ROWS, G_K2_BASE_COL, NUM_COLS as NUM_EIDOS_COMPRESSION_COLS, NUM_G,
                RowKind, footer_future_w_col, footer_interface_tail_col, footer_r_col,
                footer_xor_slot_col, g_ac_byte_slot_col, g_bd_rot_result_col, g_bd_rot_slot_col,
                g_k3_col, row_kind,
            },
            trace::{
                ByteLookupRecorder, EidosCompressionByteLookup, EidosCompressionFeltRow, TraceMode,
                generate_felt_trace_block, retag_felt_trace_block_cycle_id, write_felt_trace_block,
                write_felt_trace_block_into_zeroed_with_lookups,
            },
        },
    };
}

pub mod and8_lookup {
    pub use crate::vm::constraints::and8_lookup::{
        columns::{
            AND8_LOOKUP_TRACE_HEIGHT, AND8_TABLE_ROWS, BYTE_LOOKUP_COLUMN_COUNT,
            BYTE_LOOKUP_COUNT_LEN, BYTE_PAIR_RELATION_COUNT, BYTE_PAIR_ROWS,
            LOG_AND8_LOOKUP_TRACE_HEIGHT, NUM_AND8_LOOKUP_COLS, RANGE_CHECK_COUNT_OFFSET,
            RANGE_CHECK_LOOKUP_COL, byte_pair_count_index, byte_pair_row,
        },
        eidos::BytePairRelation,
    };
}

pub const TRACE_WIDTH: usize =
    SYS_TRACE_WIDTH + DECODER_TRACE_WIDTH + STACK_TRACE_WIDTH + CHIPLETS_WIDTH;

// AUXILIARY COLUMNS LAYOUT
// ------------------------------------------------------------------------------------------------
//
// The auxiliary trace is the LogUp lookup-argument segment built per-AIR by `CoreAir`'s
// and `ChipletsAir`'s `AuxBuilder` impls: 4 main-trace LogUp columns for Core and 4
// chiplet-trace LogUp columns for Chiplets. See
// [`crate::vm::constraints::lookup::main_air::MainLookupAir`] and
// [`crate::vm::constraints::lookup::chiplet_air::emit_chiplet_lookup_columns`] for the
// per-column contents.

/// Auxiliary width reserved by the combined VM trace layout.
///
/// Each AIR reports its actual LogUp width through `MidenAir::aux_width`; this value is not the
/// sum of the four independent AIR widths.
pub const AUX_TRACE_WIDTH: usize = crate::vm::LOGUP_AUX_TRACE_WIDTH;

/// Number of random challenges used for auxiliary trace constraints.
pub const AUX_TRACE_RAND_CHALLENGES: usize = 2;
