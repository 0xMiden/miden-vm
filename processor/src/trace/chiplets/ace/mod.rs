use alloc::collections::BTreeMap;

pub use miden_air_definitions::vm::trace::chiplets::ace::MAX_EVAL_CIRCUIT_WIRES;
use miden_air_definitions::vm::trace::{RowIndex, chiplets::ace::ACE_CHIPLET_NUM_COLS};
use miden_core::{Felt, field::PrimeCharacteristicRing};

use crate::trace::{ChipletTraceFragment, TraceGenerationError, range::RangeChecker};

mod trace;
pub(crate) use trace::CircuitEvaluation;

#[cfg(test)]
mod tests;

pub const PTR_OFFSET_ELEM: Felt = Felt::ONE;
pub const PTR_OFFSET_WORD: Felt = Felt::new_unchecked(4);
const _: () = assert!(MAX_EVAL_CIRCUIT_WIRES - 1 <= miden_ace::instruction::MAX_ID);

/// Maximum number of `eval_circuit` invocations recorded in an execution witness.
///
/// Together with [`MAX_EVAL_CIRCUIT_WIRES`], bounds cumulative ACE work and witness storage
/// during witness collection. Execution without tracing only enforces the per-call wire limit.
pub const MAX_EVAL_CIRCUIT_INVOCATIONS: u32 = 1 << 5;

/// Arithmetic circuit evaluation (ACE) chiplet.
///
/// This is a VM chiplet used to evaluate arithmetic circuits given some input, which is equivalent
/// to evaluating some multi-variate polynomial at a tuple representing the input.
///
/// During the course of the VM execution, we keep track of all calls to the ACE chiplet in an
/// [`CircuitEvaluation`] per call. This is then used to generate the full trace of the ACE chiplet.
#[derive(Debug, Default)]
pub(crate) struct Ace {
    circuit_evaluations: BTreeMap<RowIndex, CircuitEvaluation>,
}

impl Ace {
    /// Gets the total trace length of the ACE chiplet.
    pub(crate) fn trace_len(&self) -> usize {
        self.circuit_evaluations.values().map(CircuitEvaluation::num_rows).sum()
    }

    pub(super) fn append_range_checks(
        &self,
        range: &mut RangeChecker,
    ) -> Result<(), TraceGenerationError> {
        for circuit in self.circuit_evaluations.values() {
            circuit.append_range_checks(range)?;
        }
        Ok(())
    }

    /// Fills the portion of the main trace allocated to the ACE chiplet.
    pub(crate) fn fill_trace(self, trace: &mut ChipletTraceFragment) {
        // make sure fragment dimensions are consistent with the dimensions of this trace
        debug_assert_eq!(self.trace_len(), trace.len(), "inconsistent trace lengths");
        debug_assert_eq!(ACE_CHIPLET_NUM_COLS, trace.width(), "inconsistent trace widths");

        // Row-major scratch: `ACE_CHIPLET_NUM_COLS` contiguous cells per row.
        let mut gen_trace = Felt::zero_vec(self.trace_len() * ACE_CHIPLET_NUM_COLS);

        let mut offset = 0;
        for eval_ctx in self.circuit_evaluations.into_values() {
            eval_ctx.fill(offset, &mut gen_trace);
            offset += eval_ctx.num_rows();
        }

        trace.copy_rows_from(&gen_trace);
    }

    /// Adds an entry resulting from a call to the ACE chiplet.
    pub(crate) fn add_circuit_evaluation(
        &mut self,
        clk: RowIndex,
        circuit_eval: CircuitEvaluation,
    ) {
        self.circuit_evaluations.insert(clk, circuit_eval);
    }
}
