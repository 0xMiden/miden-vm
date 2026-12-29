use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use miden_ace::instruction::{Op, decode_instruction};
use miden_air_definitions::vm::trace::{RowIndex, chiplets::ace::ACE_CHIPLET_NUM_COLS};
use miden_core::{
    Felt, WORD_SIZE, Word,
    field::{PrimeCharacteristicRing, QuadFelt},
};
use p3_maybe_rayon::prelude::*;

use super::Memory;
use crate::{
    AceError, ContextId, MemoryError, ProcessorError, fast::Memory as FastMemory,
    trace::ChipletTraceFragment,
};

mod trace;
use trace::CircuitEvaluation;

#[cfg(test)]
mod tests;

const PTR_OFFSET_ELEM: Felt = Felt::ONE;
pub(crate) const PTR_OFFSET_WORD: Felt = Felt::new_unchecked(4);
const MAX_NUM_ACE_WIRES: u32 = miden_ace::instruction::MAX_ID;

/// Maximum combined number of READ and EVAL wires accepted by one `eval_circuit` operation.
///
/// Bounds host allocation and work before circuit evaluation begins. Both recursive verifier
/// circuits must fit this limit (see `sys/{vm,pvm}/constraints_eval.masm` in the core library).
pub const MAX_EVAL_CIRCUIT_WIRES: u32 = 1 << 15;

/// Maximum number of ACE rows across all contexts in one recorded execution.
///
/// Each pair of input wires costs one row and each gate costs one row. Each row also
/// requires a memory read. Execution without tracing only enforces the per-call wire limit.
pub const MAX_ACE_ROWS: usize = 1 << 20;

/// Recording and replay each start with a fresh budget. All parallel replay fragments
/// share one counter so they cannot independently spend the full budget.
#[derive(Debug, Default)]
pub(crate) struct AceRowBudget(AtomicUsize);

impl AceRowBudget {
    pub(crate) fn used(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    pub(crate) fn charge(&self, rows: usize) -> Result<(), AceError> {
        // Only the row count is shared. No circuit data is published through this counter.
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(rows).filter(|&total| total <= MAX_ACE_ROWS)
            })
            .map(|_| ())
            .map_err(|_| AceError(format!("ACE trace cannot exceed {MAX_ACE_ROWS} rows")))
    }
}

/// Validated operands of one `eval_circuit`. Core replay recovers these from the live stack.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CircuitInvocation {
    ctx: ContextId,
    pub(crate) clk: RowIndex,
    ptr: Felt,
    read_rows: u32,
    eval_rows: u32,
}

impl CircuitInvocation {
    pub(crate) fn new(
        ctx: ContextId,
        ptr: Felt,
        clk: RowIndex,
        num_vars: Felt,
        num_eval: Felt,
    ) -> Result<Self, ProcessorError> {
        let num_vars = num_vars.as_canonical_u64();
        let num_eval = num_eval.as_canonical_u64();

        let num_wires = num_vars.saturating_add(num_eval);
        // Reject oversized circuits before allocating their witness or accessing memory.
        const { assert!(MAX_EVAL_CIRCUIT_WIRES <= MAX_NUM_ACE_WIRES) };
        if num_wires > MAX_EVAL_CIRCUIT_WIRES as u64 {
            return Err(AceError(format!(
                "num of wires cannot exceed {MAX_EVAL_CIRCUIT_WIRES} but was {num_wires}"
            ))
            .into());
        }

        // Ensure vars and instructions are word-aligned and non-empty. Note that variables are
        // quadratic extension field elements while instructions are encoded as base field elements.
        // Hence we can pack 2 variables and 4 instructions per word.
        if !num_vars.is_multiple_of(2) || num_vars == 0 {
            return Err(AceError(format!(
                "num of variables should be word aligned and non-zero but was {num_vars}"
            ))
            .into());
        }
        if !num_eval.is_multiple_of(4) || num_eval == 0 {
            return Err(AceError(format!(
                "num of evaluation gates should be word aligned and non-zero but was {num_eval}"
            ))
            .into());
        }

        // Validate the entire span before scanning it with word-aligned u32 addresses.
        let addr = ptr.as_canonical_u64();
        let start = u32::try_from(addr).map_err(|_| MemoryError::AddressOutOfBounds { addr })?;
        if !start.is_multiple_of(4) {
            return Err(MemoryError::UnalignedWordAccess { addr: start, ctx }.into());
        }
        let last = addr + 2 * num_vars + num_eval - 1;
        if last > u32::MAX as u64 {
            return Err(MemoryError::AddressOutOfBounds { addr: u32::MAX as u64 + 1 }.into());
        }
        Ok(Self {
            ctx,
            ptr,
            clk,
            read_rows: (num_vars / 2) as u32,
            eval_rows: num_eval as u32,
        })
    }

    /// Each ACE row issues exactly one memory read.
    pub(crate) fn num_rows(&self) -> usize {
        (self.read_rows + self.eval_rows) as usize
    }

    /// Execution only needs the values of resolved wires. Trace generation separately
    /// records the nodes and counts how often each wire is used.
    pub(crate) fn check(self, mem: &FastMemory) -> Result<(), AceError> {
        let num_wires = 2 * self.read_rows + self.eval_rows;
        let mut wires = Vec::with_capacity(num_wires as usize);
        let word_count = self.read_rows + self.eval_rows / WORD_SIZE as u32;
        let mut words = mem.read_words(self.ctx, self.ptr.as_canonical_u64() as u32, word_count);
        for word in words.by_ref().take(self.read_rows as usize) {
            wires.extend(input_values(word));
        }
        for word in words {
            for &instruction in word.iter() {
                let gate = evaluate_gate(instruction, |id| {
                    wires.get(wire_index(num_wires, id)?).copied()
                })?;
                wires.push(gate.output);
            }
        }
        debug_assert_eq!(wires.len(), num_wires as usize);
        check_output(wires.last().copied())
    }
}

fn input_values(word: Word) -> [QuadFelt; 2] {
    [QuadFelt::new([word[0], word[1]]), QuadFelt::new([word[2], word[3]])]
}

// Wires are assigned descending IDs. The caller also checks that the wire is resolved.
fn wire_index(num_wires: u32, id: u32) -> Option<usize> {
    num_wires.checked_sub(id + 1).map(|index| index as usize)
}

struct Gate {
    op: Op,
    id_l: u32,
    id_r: u32,
    lhs: QuadFelt,
    rhs: QuadFelt,
    output: QuadFelt,
}

/// Both paths resolve operands in instruction order. Only the trace builder uses the
/// operand IDs and values after computing the output.
#[inline]
fn evaluate_gate(
    instruction: Felt,
    mut read: impl FnMut(u32) -> Option<QuadFelt>,
) -> Result<Gate, AceError> {
    let (id_l, id_r, op) = decode_instruction(instruction)
        .ok_or_else(|| AceError("failed to decode instruction".into()))?;
    let unresolved = || AceError("failed to read from the wiring bus".into());
    let lhs = read(id_l).ok_or_else(unresolved)?;
    let rhs = read(id_r).ok_or_else(unresolved)?;
    let output = match op {
        Op::Sub => lhs - rhs,
        Op::Mul => lhs * rhs,
        Op::Add => lhs + rhs,
    };
    Ok(Gate { op, id_l, id_r, lhs, rhs, output })
}

fn check_output(output: Option<QuadFelt>) -> Result<(), AceError> {
    if output != Some(QuadFelt::ZERO) {
        return Err(AceError("circuit does not evaluate to zero".into()));
    }
    Ok(())
}

/// Snapshot taken by the memory chiplet before any later writes to the same addresses.
#[derive(Debug)]
struct CircuitInputs {
    invocation: CircuitInvocation,
    words: Vec<Word>,
    instructions: Vec<Felt>,
}

impl CircuitInputs {
    fn fill(self, out: &mut [Felt]) -> Result<(), AceError> {
        let CircuitInvocation { ctx, clk, mut ptr, read_rows, eval_rows } = self.invocation;
        let mut evaluation = CircuitEvaluation::new(ctx, clk, read_rows, eval_rows);
        for word in self.words {
            evaluation.do_read(ptr, word);
            ptr += PTR_OFFSET_WORD;
        }
        for instruction in self.instructions {
            evaluation.do_eval(ptr, instruction)?;
            ptr += PTR_OFFSET_ELEM;
        }
        check_output(evaluation.output_value())?;
        evaluation.fill(out);
        Ok(())
    }
}

/// Inputs in clock order, reconstructed only during trace construction.
#[derive(Debug, Default)]
pub(crate) struct Ace {
    circuits: Vec<CircuitInputs>,
}

impl Ace {
    pub(crate) fn trace_len(&self) -> usize {
        self.circuits.iter().map(|c| c.invocation.num_rows()).sum()
    }

    pub(crate) fn read_circuit(
        &mut self,
        invocation: CircuitInvocation,
        memory: &mut Memory,
    ) -> Result<(), MemoryError> {
        let CircuitInvocation { ctx, clk, mut ptr, read_rows, eval_rows } = invocation;
        let mut words = Vec::with_capacity(read_rows as usize);
        for _ in 0..read_rows {
            words.push(memory.read_word(ctx, ptr, clk)?);
            ptr += PTR_OFFSET_WORD;
        }
        let mut instructions = Vec::with_capacity(eval_rows as usize);
        for _ in 0..eval_rows {
            instructions.push(memory.read(ctx, ptr, clk)?);
            ptr += PTR_OFFSET_ELEM;
        }
        self.circuits.push(CircuitInputs { invocation, words, instructions });
        Ok(())
    }

    /// Partition the row-major payload in clock order before evaluating independent circuits.
    pub(crate) fn fill_trace(self, trace: &mut ChipletTraceFragment) -> Result<(), AceError> {
        let mut payload = Felt::zero_vec(self.trace_len() * ACE_CHIPLET_NUM_COLS);
        let mut rest = payload.as_mut_slice();
        let mut jobs = Vec::with_capacity(self.circuits.len());
        for circuit in self.circuits {
            let (rows, tail) =
                rest.split_at_mut(circuit.invocation.num_rows() * ACE_CHIPLET_NUM_COLS);
            jobs.push((circuit, rows));
            rest = tail;
        }
        jobs.into_par_iter().try_for_each(|(circuit, rows)| circuit.fill(rows))?;
        trace.copy_rows_from(&payload);
        Ok(())
    }
}
