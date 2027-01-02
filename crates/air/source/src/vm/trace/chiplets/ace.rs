use crate::vm::trace::chiplets::Felt;

// --- CONSTANTS ----------------------------------------------------------------------------------

/// Total number of columns making up the ACE chiplet.
pub const ACE_CHIPLET_NUM_COLS: usize = 16;

/// Maximum number of READ and EVAL wires combined in one `eval_circuit` section.
/// The first wire ID and every backward distance must fit in a single 16-bit range check.
pub const MAX_EVAL_CIRCUIT_WIRES: u32 = 1 << 15;

const _: () = assert!(MAX_EVAL_CIRCUIT_WIRES - 1 <= u16::MAX as u32);

/// Offset of the `ID1` wire used when encoding an ACE instruction.
pub const ACE_INSTRUCTION_ID1_OFFSET: Felt = Felt::new_unchecked(1 << 30);

/// Offset of the `ID2` wire used when encoding an ACE instruction.
pub const ACE_INSTRUCTION_ID2_OFFSET: Felt = Felt::new_unchecked(1 << 60);
