use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec::Vec};
use core::borrow::{Borrow, BorrowMut};

use itertools::Itertools;
use miden_air_definitions::vm::{
    AIRS, ChipletsLengths, CoreCols, MIDEN_AIR_COUNT, MidenAir, StackCols, SystemCols,
    TraceLenSummary, VmTrace,
    trace::{
        DECODER_TRACE_WIDTH, MIN_TRACE_LEN, MainTrace, RowIndex, STACK_TRACE_WIDTH,
        SYS_TRACE_WIDTH,
        and8_lookup::{AND8_LOOKUP_TRACE_HEIGHT, NUM_AND8_LOOKUP_COLS},
        decoder::NUM_OP_BITS,
    },
};
use miden_core::{
    Felt, ONE, Word, ZERO,
    field::{PrimeCharacteristicRing, batch_inversion_allow_zeros},
    mast::{ExecutableMastForest, MastForestId, MastNode, SparseMastForest},
    operations::opcodes,
    program::{KernelDescriptor, MIN_STACK_DEPTH},
    utils::Idx,
};
use p3_maybe_rayon::prelude::*;
use tracing::instrument;

use super::{
    chiplets::{self, Chiplets},
    execution_tracer::TraceReplay,
    trace_state::{
        BitwiseOp, BitwiseReplay, BitwiseReplayEntry, CoreTraceFragmentContext, CoreTraceState,
        ExecutionReplay, HasherOp, HasherRequestReplay, KernelReplay, MemoryReadsReplay,
        MemoryWritesReplay, RangeCheckerReplay,
    },
};
use crate::{
    ContextId, Continuation, VmWitness,
    continuation_stack::ContinuationStack,
    trace::{
        TraceGenerationError, VmTraceBudget,
        chiplets::{
            Ace, AceRowBudget, AeadStream, Bitwise, CircuitInvocation, Hasher, KernelRom, Memory,
            ReplayedCompression,
        },
        parallel::{processor::ReplayProcessor, tracer::CoreTraceGenerationTracer},
        range::RangeChecker,
        utils::RowMajorTraceWriter,
    },
};

/// Per-row payload written by the core tracer (system + decoder + stack).
pub const CORE_TRACE_WIDTH: usize = SYS_TRACE_WIDTH + DECODER_TRACE_WIDTH + STACK_TRACE_WIDTH;

/// Physical row width of the core buffer: the per-AIR Core matrix consumed directly by proving.
pub const CORE_STORAGE_WIDTH: usize = CORE_TRACE_WIDTH;

/// [`VmWitness::build_trace`] uses this as a hard cap on trace rows, independent of the memory
/// budget.
///
/// The code checks `core_trace_contexts.len() * fragment_size` before allocation. It checks the
/// same cap again while replaying chiplet activity, and once more against each padded per-AIR
/// height once they're known (see [`validate_heights_within_max_trace_len`]). Row indices are
/// `u32`-backed, so this bound must hold regardless of budget; the actual memory bound is the
/// tiered check in [`VmWitness::build_trace`] using the supplied [`VmTraceBudget`].
const MAX_TRACE_LEN: usize = 1 << 29;

pub(crate) mod core_trace_fragment;

mod processor;
mod tracer;

#[cfg(test)]
mod tests;

// BUILD TRACE
// ================================================================================================

impl VmWitness {
    /// Materializes the VM trace from recorded execution data.
    ///
    /// The caller supplies the relation's proof-memory model and byte limit. The model must
    /// describe the VM AIRs in [`AIRS`] order and match the intended prover configuration. For
    /// the production VM configuration, use
    /// `miden_vm_stark::memory::canonical_budget(limit_bytes)` or
    /// `miden_vm_stark::memory::default_budget()` for the default limit.
    ///
    /// The builder enforces the budget before final padded allocations and applies independent
    /// row-index and raw-buffer limits.
    ///
    /// # Example
    /// ```
    /// use miden_assembly::Assembler;
    /// use miden_processor::{DefaultHost, Processor};
    ///
    /// let program = Assembler::default()
    ///     .assemble_program("program", "begin push.1 drop end")
    ///     .unwrap()
    ///     .unwrap_program();
    /// let mut host = DefaultHost::default();
    ///
    /// let execution_witness =
    ///     Processor::new(&program).record_witness().run_sync(&mut host).unwrap().witness;
    /// let (vm_witness, _) = execution_witness.into_parts();
    /// let trace = vm_witness.build_trace(&miden_vm_stark::memory::default_budget()).unwrap();
    ///
    /// assert_eq!(*trace.program_hash(), program.hash());
    /// ```
    #[instrument(target = "miden::vm::trace", name = "build_vm_trace", level = "trace", skip_all)]
    pub fn build_trace(self, budget: &VmTraceBudget) -> Result<VmTrace, TraceGenerationError> {
        let VmWitness {
            program_info,
            stack_inputs,
            stack_outputs,
            trace,
            precompile_root,
        } = self;

        let TraceReplay {
            core_trace_contexts,
            mast_forest_store,
            range_checker_replay,
            memory_writes,
            bitwise_replay: bitwise,
            kernel_replay,
            hasher_for_chiplet,
            fragment_size,
            max_stack_depth,
        } = trace;

        let max_prover_memory_bytes = budget.limit_bytes();

        // Tier 1: a permissive per-AIR row cap derived from the cheapest AIR's marginal cost, so it
        // never rejects a shape that the exact budget check below would accept. `MAX_TRACE_LEN` is
        // a hard ceiling independent of the budget (row indices are `u32`-backed).
        let max_trace_len = MAX_TRACE_LEN.min(budget.max_any_height());

        // Check the raw core buffer before trace generation; see `max_core_alloc_rows` for why this
        // uses a separate cap from `max_trace_len`.
        //
        // Add one row for the HALT opcode appended after the last fragment.
        let max_core_alloc_len = MAX_TRACE_LEN.min(max_core_alloc_rows(max_prover_memory_bytes));
        let total_core_trace_rows = core_trace_contexts
            .len()
            .checked_mul(fragment_size)
            .and_then(|n| n.checked_add(1))
            .ok_or(TraceGenerationError::TraceLenExceeded(max_core_alloc_len))?;
        if total_core_trace_rows > max_core_alloc_len {
            return Err(TraceGenerationError::TraceLenExceeded(max_core_alloc_len));
        }

        if core_trace_contexts.is_empty() {
            return Err(TraceGenerationError::InvalidReplay(
                "no trace fragments provided in the trace witness",
            ));
        }

        let ReplayedCore {
            mut core_trace_data,
            memory_reads,
            circuits,
            compressions,
        } = generate_core_trace_row_major(
            core_trace_contexts,
            program_info.kernel().clone(),
            fragment_size,
            &mast_forest_store,
            max_stack_depth,
        )?;

        let chiplets = initialize_chiplets(
            program_info.kernel().clone(),
            &memory_reads,
            &circuits,
            memory_writes,
            bitwise,
            kernel_replay,
            hasher_for_chiplet,
            compressions,
            &mast_forest_store,
            max_trace_len,
        )?;

        drop(memory_reads);
        let eidos_compression_trace_len = chiplets.eidos_compression_trace_len();
        let eidos_compression_height = pad_to_trace_length(eidos_compression_trace_len);
        let range_checker =
            initialize_range_checker(range_checker_replay, &chiplets, eidos_compression_height);

        let core_trace_len = core_trace_data.len() / CORE_STORAGE_WIDTH;

        let core_height = pad_to_trace_length(core_trace_len);
        let chiplets_height = pad_to_trace_length(chiplets.trace_len());
        let byte_pair_lookup_rows = AND8_LOOKUP_TRACE_HEIGHT;

        // Exact check against modelled peak prover memory: pad-up can push usage over budget even
        // when the permissive tier-1 row cap above passed.
        debug_assert_eq!(
            AIRS,
            [
                MidenAir::CORE,
                MidenAir::CHIPLETS,
                MidenAir::EIDOS_COMPRESSION,
                MidenAir::AND8_LOOKUP,
            ],
            "heights below must be listed in AIRS order",
        );
        let heights: [usize; MIDEN_AIR_COUNT] =
            [core_height, chiplets_height, eidos_compression_height, byte_pair_lookup_rows];
        validate_heights_within_max_trace_len(&heights)?;
        let estimated_bytes = budget.prover_peak_bytes(&heights).ok_or(
            TraceGenerationError::ProverMemoryExceeded {
                estimated_bytes: u64::MAX,
                budget_bytes: max_prover_memory_bytes,
            },
        )?;
        if estimated_bytes > max_prover_memory_bytes {
            return Err(TraceGenerationError::ProverMemoryExceeded {
                estimated_bytes,
                budget_bytes: max_prover_memory_bytes,
            });
        }

        // The reported bitwise region includes the AEAD stream rows.
        let bitwise_region_start = chiplets.aead_stream_start();
        let trace_len_summary = TraceLenSummary::new(
            core_trace_len,
            ChipletsLengths::from_parts(
                bitwise_region_start.into(),
                chiplets.memory_start() - bitwise_region_start,
                chiplets.ace_start() - chiplets.memory_start(),
                chiplets.kernel_rom_start() - chiplets.ace_start(),
                chiplets.padding_start() - chiplets.kernel_rom_start(),
            ),
            eidos_compression_trace_len,
            byte_pair_lookup_rows,
            heights,
        )
        .expect("trace builder pads every AIR to a power of two that covers its unpadded rows");

        // Each segment is built at its own per-AIR height (no cross-padding to the unified max).
        let (traces, ()) = join(
            || chiplets.into_traces(chiplets_height, eidos_compression_height),
            || pad_core_row_major(&mut core_trace_data, core_height),
        );

        let (chiplets_trace, eidos_compression_trace, mut and8_counts) =
            traces.map_err(crate::ProcessorError::from)?;
        range_checker.write_range_counts(&mut and8_counts);
        let and8_lookup_trace = chiplets::build_and8_lookup_trace(&and8_counts);
        debug_assert_eq!(and8_lookup_trace.len(), byte_pair_lookup_rows * NUM_AND8_LOOKUP_COLS);

        // Create the MainTrace
        let main_trace = {
            let last_program_row = RowIndex::from((core_trace_len as u32).saturating_sub(1));
            MainTrace::from_parts(
                core_trace_data,
                chiplets_trace.trace,
                eidos_compression_trace.trace,
                and8_lookup_trace,
                last_program_row,
            )
        };

        Ok(VmTrace::new_from_parts(
            program_info,
            stack_inputs,
            stack_outputs,
            precompile_root,
            main_trace,
            trace_len_summary,
        ))
    }
}

// HELPERS
// ================================================================================================

/// Pad a logical row count to a valid trace length: next power of two, clamped to `MIN_TRACE_LEN`.
fn pad_to_trace_length(logical_len: usize) -> usize {
    logical_len.next_power_of_two().max(MIN_TRACE_LEN)
}

/// The largest number of core-trace rows that may be allocated for
/// `generate_core_trace_row_major`'s raw buffer while staying within `max_prover_memory_bytes`.
///
/// This prices the buffer at `CORE_STORAGE_WIDTH * size_of::<Felt>()` bytes per row, without
/// proving-time blowup, quotient, or Merkle-tree overhead.
///
/// Its allocation uses `core_trace_contexts.len() * fragment_size`, which can exceed the rows
/// actually written. The generator truncates the logical trace before computing its final padded
/// height. Checking fragment capacity against the full proving-memory row cap would therefore
/// reject some programs whose final padded traces fit the budget.
///
/// The caller also applies the independent `MAX_TRACE_LEN` ceiling. The full proving-memory model
/// is checked separately against the final padded per-AIR heights.
fn max_core_alloc_rows(max_prover_memory_bytes: u64) -> usize {
    let bytes_per_row = (CORE_STORAGE_WIDTH * size_of::<Felt>()) as u64;
    usize::try_from(max_prover_memory_bytes / bytes_per_row).unwrap_or(usize::MAX)
}

/// Rejects any padded per-AIR height above the hard [`MAX_TRACE_LEN`] row cap, independent of the
/// memory budget: row indices are `u32`-backed, so a height must stay well under `2^32` regardless
/// of how permissive the budget is.
fn validate_heights_within_max_trace_len(
    heights: &[usize; MIDEN_AIR_COUNT],
) -> Result<(), TraceGenerationError> {
    if heights.iter().any(|&height| height > MAX_TRACE_LEN) {
        return Err(TraceGenerationError::TraceLenExceeded(MAX_TRACE_LEN));
    }
    Ok(())
}

struct ReplayedCore {
    core_trace_data: Vec<Felt>,
    memory_reads: Vec<MemoryReadsReplay>,
    circuits: Vec<CircuitInvocation>,
    compressions: Vec<Vec<ReplayedCompression>>,
}

/// Generates row-major core trace in parallel from the provided trace fragment contexts.
fn generate_core_trace_row_major(
    core_trace_contexts: Vec<CoreTraceFragmentContext>,
    kernel: KernelDescriptor,
    fragment_size: usize,
    mast_forest_store: &[Arc<SparseMastForest>],
    max_stack_depth: usize,
) -> Result<ReplayedCore, TraceGenerationError> {
    let num_fragments = core_trace_contexts.len();
    let total_allocated_rows = num_fragments * fragment_size;

    let mut core_trace_data = Felt::zero_vec(total_allocated_rows * CORE_STORAGE_WIDTH);

    // Save the first stack top for initialization
    let first_stack_top = if let Some(first_context) = core_trace_contexts.first() {
        first_context.state.stack.stack_top.to_vec()
    } else {
        vec![ZERO; MIN_STACK_DEPTH]
    };

    let writers: Vec<RowMajorTraceWriter<'_, Felt>> = core_trace_data
        .chunks_exact_mut(fragment_size * CORE_STORAGE_WIDTH)
        .map(|chunk| {
            RowMajorTraceWriter::with_stride(chunk, CORE_STORAGE_WIDTH, CORE_STORAGE_WIDTH)
        })
        .collect();

    // Recompute the total from the actual replayed operands before materializing ACE reads.
    let ace_budget = AceRowBudget::default();
    let fragment_results: Result<Vec<_>, TraceGenerationError> = core_trace_contexts
        .into_par_iter()
        .zip(writers.into_par_iter())
        .map(|(trace_state, writer)| {
            let initial_rows = trace_state.replay.controller_rows;
            let (mut processor, mut tracer, mut continuation_stack, mut current_forest) =
                split_trace_fragment_context(
                    trace_state,
                    writer,
                    fragment_size,
                    mast_forest_store,
                    max_stack_depth,
                    &ace_budget,
                )?;

            processor.execute(
                &mut continuation_stack,
                &mut current_forest,
                &kernel,
                &mut tracer,
            )?;

            Ok((
                initial_rows,
                tracer.into_final_state(),
                processor.memory_reads_replay.reads,
                processor.circuits,
            ))
        })
        .collect();
    let fragment_results = fragment_results?;

    let mut stack_rows = Vec::new();
    let mut system_rows = Vec::new();
    let mut total_core_trace_rows = 0;

    // Indexed parallel collection preserves fragment order, including across context switches.
    let mut memory_reads = Vec::with_capacity(num_fragments);
    let mut circuits = Vec::new();
    let mut controller_rows = 0;
    let mut compressions = Vec::new();
    for (initial_rows, final_state, reads, fragment_circuits) in fragment_results {
        if initial_rows != controller_rows {
            return Err(TraceGenerationError::InvalidReplay(
                "inconsistent fragment controller offset",
            ));
        }
        controller_rows = final_state.controller_rows;
        if !final_state.compressions.is_empty() {
            compressions.push(final_state.compressions);
        }
        memory_reads.push(reads);
        for invocation in fragment_circuits {
            if circuits
                .last()
                .is_some_and(|prev: &CircuitInvocation| prev.clk >= invocation.clk)
            {
                return Err(TraceGenerationError::InvalidReplay(
                    "unordered eval_circuit invocations",
                ));
            }
            circuits.push(invocation);
        }
        stack_rows.push(final_state.last_stack_cols);
        system_rows.push(final_state.last_system_cols);
        total_core_trace_rows += final_state.num_rows_written;
    }

    // Fix up stack and system rows
    fixup_stack_and_system_rows(
        &mut core_trace_data,
        fragment_size,
        &stack_rows,
        &system_rows,
        &first_stack_top,
    );
    set_loop_body_multiplicities(&mut core_trace_data, total_core_trace_rows)?;

    // Run batch inversion on stack's H0 helper column, processing each fragment in parallel.
    // This must be done after fixup_stack_and_system_rows since that function overwrites the first
    // row of each fragment with non-inverted values.
    {
        let w = CORE_STORAGE_WIDTH;
        core_trace_data[..total_core_trace_rows * w]
            .par_chunks_mut(fragment_size * w)
            .for_each(|fragment_chunk| {
                let num_rows = fragment_chunk.len() / w;
                let mut h0_vals: Vec<Felt> = (0..num_rows)
                    .map(|r| {
                        let row: &CoreCols<Felt> = fragment_chunk[r * w..(r + 1) * w].borrow();
                        row.stack.h0
                    })
                    .collect();
                batch_inversion_allow_zeros(&mut h0_vals);
                for (r, &val) in h0_vals.iter().enumerate() {
                    let row: &mut CoreCols<Felt> = fragment_chunk[r * w..(r + 1) * w].borrow_mut();
                    row.stack.h0 = val;
                }
            });
    }

    // Truncate the core trace columns to the actual number of rows written.
    core_trace_data.truncate(total_core_trace_rows * CORE_STORAGE_WIDTH);

    push_halt_opcode_row(
        &mut core_trace_data,
        total_core_trace_rows,
        system_rows.last().ok_or(TraceGenerationError::InvalidReplay(
            "no trace fragments provided in the trace witness",
        ))?,
        stack_rows.last().ok_or(TraceGenerationError::InvalidReplay(
            "no trace fragments provided in the trace witness",
        ))?,
    );

    Ok(ReplayedCore {
        core_trace_data,
        memory_reads,
        circuits,
        compressions,
    })
}

/// Fill each LOOP row's `group_count` with the number of loop-body END rows that return to that
/// dynamic loop address.
///
/// The block-hash lookup uses this value as the multiplicity of the LOOP-committed body digest.
/// REPEAT rows intentionally do not add loop-body entries, so the original LOOP row must carry
/// the multiplicity for every iteration of the dynamic loop instance. This is the honest aggregate
/// count; AIR soundness also relies on the decoder/address/block-stack provenance constraints to
/// prevent forged same-key END rows or dynamic-address reuse.
fn set_loop_body_multiplicities(
    core_trace_data: &mut [Felt],
    num_rows: usize,
) -> Result<(), TraceGenerationError> {
    if num_rows < 2 {
        return Ok(());
    }

    let mut loop_body_counts = BTreeMap::<u64, u64>::new();
    let width = CORE_STORAGE_WIDTH;

    for row_idx in 0..num_rows - 1 {
        let row: &CoreCols<Felt> = core_trace_data[row_idx * width..(row_idx + 1) * width].borrow();

        if decode_opcode(&row.decoder.op_bits) != opcodes::END
            || row.decoder.end_block_flags().is_loop_body != ONE
        {
            continue;
        }

        let next: &CoreCols<Felt> =
            core_trace_data[(row_idx + 1) * width..(row_idx + 2) * width].borrow();
        let loop_addr = next.decoder.addr.as_canonical_u64();
        *loop_body_counts.entry(loop_addr).or_insert(0) += 1;
    }

    for row_idx in 0..num_rows - 1 {
        let is_loop = {
            let row: &CoreCols<Felt> =
                core_trace_data[row_idx * width..(row_idx + 1) * width].borrow();
            decode_opcode(&row.decoder.op_bits) == opcodes::LOOP
        };
        if !is_loop {
            continue;
        }

        let loop_addr = {
            let next: &CoreCols<Felt> =
                core_trace_data[(row_idx + 1) * width..(row_idx + 2) * width].borrow();
            next.decoder.addr.as_canonical_u64()
        };
        let body_count = loop_body_counts
            .get(&loop_addr)
            .copied()
            .ok_or(TraceGenerationError::InvalidReplay("dynamic LOOP has no matching body END"))?;

        let row: &mut CoreCols<Felt> =
            core_trace_data[row_idx * width..(row_idx + 1) * width].borrow_mut();
        row.decoder.group_count = Felt::new_unchecked(body_count);
    }

    Ok(())
}

fn decode_opcode(op_bits: &[Felt; NUM_OP_BITS]) -> u8 {
    let mut opcode = 0u8;
    for (idx, bit) in op_bits.iter().enumerate() {
        opcode |= ((bit.as_canonical_u64() & 1) as u8) << idx;
    }
    opcode
}

/// Initializing the first row of each fragment with the appropriate stack and system state.
///
/// This needs to be done as a separate pass after all fragments have been generated, because the
/// system and stack rows write the state at clk `i` to the row at index `i+1`. Hence, the state of
/// the last row of any given fragment cannot be written in parallel, since any given fragment
/// filler doesn't have access to the next fragment's first row.
fn fixup_stack_and_system_rows(
    core_trace_data: &mut [Felt],
    fragment_size: usize,
    stack_rows: &[StackCols<Felt>],
    system_rows: &[SystemCols<Felt>],
    first_stack_top: &[Felt],
) {
    const MIN_STACK_DEPTH_FELT: Felt = Felt::new_unchecked(MIN_STACK_DEPTH as u64);
    let w = CORE_STORAGE_WIDTH;

    {
        let row: &mut CoreCols<Felt> = core_trace_data[..w].borrow_mut();

        // Stack order in the trace is reversed vs `first_stack_top`.
        for (stack_col_idx, &value) in first_stack_top.iter().rev().enumerate() {
            row.stack.top[stack_col_idx] = value;
        }

        row.stack.b0 = MIN_STACK_DEPTH_FELT;
        row.stack.b1 = ZERO;
        row.stack.h0 = ZERO;
    }

    let total_rows = core_trace_data.len() / w;
    let num_fragments = total_rows / fragment_size;

    for frag_idx in 1..num_fragments {
        let row_idx = frag_idx * fragment_size;
        let row_start = row_idx * w;
        let row: &mut CoreCols<Felt> = core_trace_data[row_start..row_start + w].borrow_mut();
        row.system = system_rows[frag_idx - 1].clone();
        row.stack = stack_rows[frag_idx - 1].clone();
    }
}

/// Appends a HALT row (`num_rows_before` is the row count before append).
///
/// This ensures that the trace ends with at least one HALT operation, which is necessary to satisfy
/// the constraints.
fn push_halt_opcode_row(
    core_trace_data: &mut Vec<Felt>,
    num_rows_before: usize,
    last_system_state: &SystemCols<Felt>,
    last_stack_state: &StackCols<Felt>,
) {
    let w = CORE_STORAGE_WIDTH;
    let mut row_data = [ZERO; CORE_STORAGE_WIDTH];

    // Read the previous row's hasher state first half before we take a mutable borrow on
    // `row_data` (propagates the program hash into the HALT padding).
    let prev_hasher_state_first_half: [Felt; 4] = if num_rows_before > 0 {
        let last_row_start = (num_rows_before - 1) * w;
        let prev: &CoreCols<Felt> = core_trace_data[last_row_start..last_row_start + w].borrow();
        let hs = &prev.decoder.hasher_state;
        [hs[0], hs[1], hs[2], hs[3]]
    } else {
        [ZERO; 4]
    };

    {
        let row: &mut CoreCols<Felt> = row_data.as_mut_slice().borrow_mut();

        row.system = last_system_state.clone();
        row.stack = last_stack_state.clone();

        // Pad op_bits columns with HALT opcode bits
        let halt_opcode = opcodes::HALT;
        for (bit_idx, bit) in row.decoder.op_bits.iter_mut().enumerate() {
            *bit = Felt::from_u8((halt_opcode >> bit_idx) & 1);
        }

        // Pad hasher state columns (8 columns)
        // - First 4 columns: copy the last value (to propagate program hash)
        // - Remaining 4 columns: fill with ZEROs
        row.decoder.hasher_state[..4].copy_from_slice(&prev_hasher_state_first_half);

        // Pad op_bit_extra columns (2 columns)
        // - First column: do nothing (pre-filled with ZEROs, HALT doesn't use this)
        // - Second column: fill with ONEs (product of two most significant HALT bits, both are 1)
        row.decoder.extra[1] = ONE;
    }

    core_trace_data.extend_from_slice(&row_data);
}

/// Initializes the range-check multiplicity collector from recorded execution and chiplet requests.
fn initialize_range_checker(
    range_checker_replay: RangeCheckerReplay,
    chiplets: &Chiplets,
    eidos_compression_height: usize,
) -> RangeChecker {
    let mut range_checker = RangeChecker::new();

    // Add all range checks recorded during execution.
    for values in range_checker_replay {
        range_checker.add_range_checks(values.as_ref());
    }

    // Add all hasher- and memory-related range checks.
    chiplets.append_range_checks(&mut range_checker);

    chiplets.append_eidos_compression_range_checks(eidos_compression_height, &mut range_checker);

    range_checker
}

/// Build chiplet state, recovering ACE inputs from memory at each invocation clock.
fn initialize_chiplets(
    kernel: KernelDescriptor,
    memory_reads: &[MemoryReadsReplay],
    circuits: &[CircuitInvocation],
    memory_writes: MemoryWritesReplay,
    bitwise: BitwiseReplay,
    kernel_replay: KernelReplay,
    hasher_for_chiplet: HasherRequestReplay,
    compressions: Vec<Vec<ReplayedCompression>>,
    mast_forest_store: &[Arc<SparseMastForest>],
    max_trace_len: usize,
) -> Result<Chiplets, TraceGenerationError> {
    let non_hasher_trace_len = non_hasher_trace_len(
        &kernel,
        memory_reads,
        circuits,
        &memory_writes,
        &bitwise,
        max_trace_len,
    )?;
    let max_hasher_trace_len = max_trace_len - non_hasher_trace_len;

    let (hasher, (bitwise_chiplets, (memory_and_ace, kernel_rom))) = join(
        || {
            build_hasher_chiplet(
                hasher_for_chiplet.into_ops(),
                compressions.into_iter().flatten(),
                mast_forest_store,
                max_hasher_trace_len,
                max_trace_len,
            )
        },
        || {
            join(
                || build_bitwise_chiplets(bitwise, max_trace_len),
                || {
                    join(
                        || {
                            build_memory_chiplet(
                                memory_writes,
                                memory_reads,
                                circuits,
                                max_trace_len,
                            )
                        },
                        || build_kernel_rom_chiplet(kernel, kernel_replay, max_trace_len),
                    )
                },
            )
        },
    );

    let hasher = hasher?;
    let (bitwise, aead_stream) = bitwise_chiplets?;
    let (memory, ace) = memory_and_ace?;
    let chiplets = Chiplets {
        hasher,
        aead_stream,
        bitwise,
        memory,
        ace,
        kernel_rom: kernel_rom?,
    };
    debug_assert_eq!(
        non_hasher_trace_len,
        chiplets.trace_len() - chiplets.hasher.trace_len(),
        "chiplet preflight length differs from the materialized trace",
    );
    if chiplets.trace_len() > max_trace_len
        || chiplets.eidos_compression_trace_len() > max_trace_len
    {
        return Err(TraceGenerationError::TraceLenExceeded(max_trace_len));
    }
    Ok(chiplets)
}

fn non_hasher_trace_len(
    kernel: &KernelDescriptor,
    memory_reads: &[MemoryReadsReplay],
    circuits: &[CircuitInvocation],
    memory_writes: &MemoryWritesReplay,
    bitwise: &BitwiseReplay,
    max_trace_len: usize,
) -> Result<usize, TraceGenerationError> {
    recorded_chiplet_lengths(
        0,
        kernel,
        memory_reads.iter(),
        memory_writes,
        bitwise,
        circuits.iter().map(CircuitInvocation::num_rows).sum(),
    )
    .and_then(|lengths| lengths.checked_trace_len())
    .filter(|&total| total <= max_trace_len)
    .ok_or(TraceGenerationError::TraceLenExceeded(max_trace_len))
}

pub(super) fn recorded_chiplet_lengths<'a>(
    hasher_rows: usize,
    kernel: &KernelDescriptor,
    mut reads: impl Iterator<Item = &'a MemoryReadsReplay>,
    writes: &MemoryWritesReplay,
    bitwise: &BitwiseReplay,
    ace_rows: usize,
) -> Option<ChipletsLengths> {
    let memory_rows = reads.try_fold(writes.num_accesses()?, |total, replay| {
        total.checked_add(replay.num_accesses()?)
    })?;
    Some(ChipletsLengths::from_parts(
        hasher_rows,
        bitwise.trace_len()?,
        // Each ACE row adds a memory read that is absent from the witness.
        memory_rows.checked_add(ace_rows)?,
        ace_rows,
        kernel.proc_hashes().len(),
    ))
}

/// Checks a Merkle path request from the hasher replay before the hasher chiplet records it.
///
/// The replay can come from a deserialized execution witness, so this returns an error for the
/// inputs that `Hasher::build_merkle_root` and `Hasher::update_merkle_root` assert against: an
/// empty path, or an index that does not fit in the path's depth.
fn check_replayed_merkle_path(path: &[Word], index: Felt) -> Result<(), TraceGenerationError> {
    if path.is_empty() {
        return Err(TraceGenerationError::InvalidReplay("replayed Merkle path is empty"));
    }
    if index.as_canonical_u64().checked_shr(path.len() as u32).unwrap_or(0) != 0 {
        return Err(TraceGenerationError::InvalidReplay(
            "replayed Merkle path index exceeds the path depth",
        ));
    }
    Ok(())
}

/// Replays recorded requests against the witness's sparse forests.
fn build_hasher_chiplet(
    ops: impl IntoIterator<Item = HasherOp>,
    compressions: impl IntoIterator<Item = ReplayedCompression>,
    mast_forest_store: &[Arc<SparseMastForest>],
    max_controller_trace_len: usize,
    max_eidos_compression_trace_len: usize,
) -> Result<Hasher, TraceGenerationError> {
    let mut hasher = Hasher::default();
    let mut ops = ops.into_iter();
    let mut compressions = compressions.into_iter().peekable();
    // Merge by unpadded controller address. XOF requests have no controller row and
    // their order is immaterial to the keyed compression table.
    loop {
        if let Some(compression) = compressions.next_if(|op| match op {
            ReplayedCompression::Packed { addr, .. } => *addr == hasher.next_row_addr(),
            ReplayedCompression::AeadXof { .. } => true,
        }) {
            hasher.record_replayed_compression(compression);
        } else if let Some(hasher_op) = ops.next() {
            match hasher_op {
                HasherOp::HashControlBlock((h1, h2, domain, expected_hash)) => {
                    let _ = hasher.hash_control_block(h1, h2, domain, expected_hash);
                },
                HasherOp::HashBasicBlock((forest_id, node_id, expected_hash)) => {
                    let forest = lookup_mast_forest(mast_forest_store, forest_id)?;
                    let node = forest.get_node_by_id(node_id).ok_or(
                        TraceGenerationError::InvalidReplay("invalid node ID in hasher replay"),
                    )?;
                    let MastNode::Block(block) = node else {
                        return Err(TraceGenerationError::InvalidReplay(
                            "expected basic block node in hasher replay",
                        ));
                    };
                    let _ = hasher.hash_basic_block(block.op_batches(), expected_hash);
                },
                HasherOp::BuildMerkleRoot((value, path, index)) => {
                    check_replayed_merkle_path(&path, index)?;
                    let _ = hasher.build_merkle_root(value, &path, index);
                },
                HasherOp::UpdateMerkleRoot((old_value, new_value, path, index)) => {
                    check_replayed_merkle_path(&path, index)?;
                    hasher.update_merkle_root(old_value, new_value, &path, index);
                },
            }
        } else if compressions.peek().is_some() {
            return Err(TraceGenerationError::InvalidReplay("inconsistent compression address"));
        } else {
            break;
        }
        if hasher.trace_len() > max_controller_trace_len
            || hasher.eidos_compression_trace_len() > max_eidos_compression_trace_len
        {
            return Err(TraceGenerationError::TraceLenExceeded(max_eidos_compression_trace_len));
        }
    }
    Ok(hasher)
}

fn build_bitwise_chiplets(
    bitwise_replay: BitwiseReplay,
    max_trace_len: usize,
) -> Result<(Bitwise, AeadStream), TraceGenerationError> {
    let mut bitwise = Bitwise::default();
    let mut aead_stream = AeadStream::default();
    for entry in bitwise_replay {
        match entry {
            BitwiseReplayEntry::U32(BitwiseOp::U32And, a, b) => {
                bitwise.u32and(a, b)?;
            },
            BitwiseReplayEntry::U32(BitwiseOp::U32Xor, a, b) => {
                bitwise.u32xor(a, b)?;
            },
            BitwiseReplayEntry::AeadStream(entry) => {
                aead_stream.record(*entry)?;
            },
        }
        if bitwise.trace_len() + aead_stream.trace_len() > max_trace_len {
            return Err(TraceGenerationError::TraceLenExceeded(max_trace_len));
        }
    }
    Ok((bitwise, aead_stream))
}

fn build_memory_chiplet(
    memory_writes: MemoryWritesReplay,
    memory_reads: &[MemoryReadsReplay],
    circuits: &[CircuitInvocation],
    max_trace_len: usize,
) -> Result<(Memory, Ace), TraceGenerationError> {
    enum MemoryAccess {
        ReadElement(Felt, ContextId, RowIndex),
        WriteElement(Felt, Felt, ContextId, RowIndex),
        ReadWord(Felt, ContextId, RowIndex),
        WriteWord(Felt, Word, ContextId, RowIndex),
        EvalCircuit(CircuitInvocation),
    }

    impl MemoryAccess {
        fn clk(&self) -> RowIndex {
            match self {
                MemoryAccess::ReadElement(_, _, clk) => *clk,
                MemoryAccess::WriteElement(_, _, _, clk) => *clk,
                MemoryAccess::ReadWord(_, _, clk) => *clk,
                MemoryAccess::WriteWord(_, _, _, clk) => *clk,
                MemoryAccess::EvalCircuit(invocation) => invocation.clk,
            }
        }
    }

    let mut memory = Memory::default();
    let mut ace = Ace::default();
    let elements_written: Box<dyn Iterator<Item = MemoryAccess>> =
        Box::new(memory_writes.iter_elements_written().map(|(element, addr, ctx, clk)| {
            MemoryAccess::WriteElement(*addr, *element, *ctx, *clk)
        }));
    let words_written: Box<dyn Iterator<Item = MemoryAccess>> = Box::new(
        memory_writes
            .iter_words_written()
            .map(|(word, addr, ctx, clk)| MemoryAccess::WriteWord(*addr, *word, *ctx, *clk)),
    );
    let elements_read: Box<dyn Iterator<Item = MemoryAccess>> =
        Box::new(memory_reads.iter().flat_map(|reads| {
            reads
                .iter_read_elements()
                .map(|(_, addr, ctx, clk)| MemoryAccess::ReadElement(addr, ctx, clk))
        }));
    let words_read: Box<dyn Iterator<Item = MemoryAccess>> =
        Box::new(memory_reads.iter().flat_map(|reads| {
            reads
                .iter_read_words()
                .map(|(_, addr, ctx, clk)| MemoryAccess::ReadWord(addr, ctx, clk))
        }));

    let circuit_reads: Box<dyn Iterator<Item = MemoryAccess>> =
        Box::new(circuits.iter().copied().map(MemoryAccess::EvalCircuit));

    [elements_written, words_written, elements_read, words_read, circuit_reads]
        .into_iter()
        .kmerge_by(|a, b| a.clk() < b.clk())
        .try_for_each(|mem_access| {
            match mem_access {
                MemoryAccess::EvalCircuit(invocation) => {
                    ace.read_circuit(invocation, &mut memory)?
                },
                MemoryAccess::ReadElement(addr, ctx, clk) => {
                    memory.read(ctx, addr, clk).map(|_| ())?
                },
                MemoryAccess::WriteElement(addr, element, ctx, clk) => {
                    memory.write(ctx, addr, clk, element)?
                },
                MemoryAccess::ReadWord(addr, ctx, clk) => {
                    memory.read_word(ctx, addr, clk).map(|_| ())?
                },
                MemoryAccess::WriteWord(addr, word, ctx, clk) => {
                    memory.write_word(ctx, addr, clk, word)?
                },
            }
            if memory.trace_len() > max_trace_len {
                return Err(TraceGenerationError::TraceLenExceeded(max_trace_len));
            }
            Ok(())
        })?;

    Ok((memory, ace))
}

fn build_kernel_rom_chiplet(
    kernel: KernelDescriptor,
    kernel_replay: KernelReplay,
    max_trace_len: usize,
) -> Result<KernelRom, TraceGenerationError> {
    let mut kernel_rom = KernelRom::new(kernel);
    for proc_hash in kernel_replay {
        kernel_rom.access_proc(proc_hash)?;
        if kernel_rom.trace_len() > max_trace_len {
            return Err(TraceGenerationError::TraceLenExceeded(max_trace_len));
        }
    }
    Ok(kernel_rom)
}

/// Pads the core trace to `core_height` rows (HALT template, CLK incremented per row).
fn pad_core_row_major(core_trace_data: &mut Vec<Felt>, core_height: usize) {
    let w = CORE_STORAGE_WIDTH;
    let total_program_rows = core_trace_data.len() / w;
    assert!(total_program_rows <= core_height);
    assert!(total_program_rows > 0);

    let num_padding_rows = core_height - total_program_rows;
    if num_padding_rows == 0 {
        return;
    }
    let last_row_start = (total_program_rows - 1) * w;

    // Safety: per our documented safety guarantees, we know that `total_program_rows > 0`,
    // and row `total_program_rows - 1` is initialized.
    let (last_hasher_first_half, last_stack): ([Felt; 4], StackCols<Felt>) = {
        let last: &CoreCols<Felt> = core_trace_data[last_row_start..last_row_start + w].borrow();
        let hs = &last.decoder.hasher_state;
        let last_hasher: [Felt; 4] = [hs[0], hs[1], hs[2], hs[3]];
        (last_hasher, last.stack.clone())
    };

    let mut template_data = [ZERO; CORE_STORAGE_WIDTH];
    {
        let template: &mut CoreCols<Felt> = template_data.as_mut_slice().borrow_mut();

        // Decoder columns
        // ------------------------

        // Pad op_bits columns with HALT opcode bits
        let halt_opcode = opcodes::HALT;
        for (i, bit) in template.decoder.op_bits.iter_mut().enumerate() {
            *bit = Felt::from_u8((halt_opcode >> i) & 1);
        }
        // Pad hasher state columns (8 columns)
        // - First 4 columns: copy the last value (to propagate program hash)
        // - Remaining 4 columns: fill with ZEROs
        template.decoder.hasher_state[..4].copy_from_slice(&last_hasher_first_half);

        // Pad op_bit_extra columns (2 columns)
        // - First column: do nothing (filled with ZEROs, HALT doesn't use this)
        // - Second column: fill with ONEs (product of two most significant HALT bits, both are 1)
        template.decoder.extra[1] = ONE;

        // Stack columns
        // ------------------------

        // Pad stack columns with the last value in each column (analogous to Stack::into_trace())
        template.stack = last_stack;
    }

    // System columns
    // ------------------------

    // Pad CLK trace - fill with index values

    let pad_start = total_program_rows * w;
    core_trace_data.resize(pad_start + num_padding_rows * w, ZERO);
    core_trace_data[pad_start..]
        .par_chunks_mut(w)
        .enumerate()
        .for_each(|(idx, row_buf)| {
            row_buf.copy_from_slice(&template_data);
            let row: &mut CoreCols<Felt> = row_buf.borrow_mut();
            row.system.clk = Felt::from_u32((total_program_rows + idx) as u32);
        });
}

type SplitFragmentContext<'a> = (
    ReplayProcessor,
    CoreTraceGenerationTracer<'a>,
    ContinuationStack<Arc<SparseMastForest>>,
    Arc<SparseMastForest>,
);

/// Uses the provided `CoreTraceFragmentContext` to build and return a `ReplayProcessor` and
/// `CoreTraceGenerationTracer` that can be used to execute the fragment.
///
/// `mast_forest_store` provides the [`SparseMastForest`]s that the indices stored in the fragment
/// (the initial forest index and the `EnterForest` continuations) refer to.
///
/// # Errors
///
/// Returns [`TraceGenerationError::InvalidReplay`] if any [`MastForestId`] referenced by the
/// fragment (either `initial_mast_forest_id` or an `EnterForest` continuation) is out of range of
/// `mast_forest_store`. Because [`CoreTraceFragmentContext`] is attacker-controllable when fed in
/// from outside, we validate these indices rather than indexing-and-panicking.
fn split_trace_fragment_context<'a>(
    fragment_context: CoreTraceFragmentContext,
    writer: RowMajorTraceWriter<'a, Felt>,
    fragment_size: usize,
    mast_forest_store: &[Arc<SparseMastForest>],
    max_stack_depth: usize,
    ace_budget: &'a AceRowBudget,
) -> Result<SplitFragmentContext<'a>, TraceGenerationError> {
    let CoreTraceFragmentContext {
        state: CoreTraceState { system, decoder, stack },
        replay:
            ExecutionReplay {
                block_stack: block_stack_replay,
                execution_context: execution_context_replay,
                stack_overflow: stack_overflow_replay,
                memory_reads: memory_reads_replay,
                advice: advice_replay,
                hasher: hasher_response_replay,
                controller_rows,
                mast_forest_resolution: mast_forest_resolution_replay,
            },
        continuation,
        initial_mast_forest_id,
    } = fragment_context;

    if controller_rows > MAX_TRACE_LEN as u64 {
        return Err(TraceGenerationError::TraceLenExceeded(MAX_TRACE_LEN));
    }
    let translated_continuation =
        translate_snapshot_continuation_stack(continuation, mast_forest_store)?;

    let initial_mast_forest =
        lookup_mast_forest(mast_forest_store, initial_mast_forest_id)?.clone();

    let processor = ReplayProcessor::new(
        system,
        stack,
        stack_overflow_replay,
        execution_context_replay,
        advice_replay,
        memory_reads_replay,
        hasher_response_replay,
        mast_forest_resolution_replay,
        mast_forest_store.to_vec(),
        max_stack_depth,
        fragment_size.into(),
    );
    let tracer = CoreTraceGenerationTracer::new(
        writer,
        decoder,
        controller_rows,
        block_stack_replay,
        ace_budget,
    );

    Ok((processor, tracer, translated_continuation, initial_mast_forest))
}

/// Translates a snapshotted `ContinuationStack<MastForestId>` into one carrying actual
/// [`Arc<SparseMastForest>`] handles, ready to drive `execute_impl`.
///
/// Returns [`TraceGenerationError::InvalidReplay`] if any `EnterForest` continuation carries a
/// [`MastForestId`] that is out of range of `mast_forest_store`.
fn translate_snapshot_continuation_stack(
    snapshot: ContinuationStack<MastForestId>,
    mast_forest_store: &[Arc<SparseMastForest>],
) -> Result<ContinuationStack<Arc<SparseMastForest>>, TraceGenerationError> {
    let mut out: ContinuationStack<Arc<SparseMastForest>> = ContinuationStack::default();
    for cont in snapshot.into_inner() {
        let translated = match cont {
            Continuation::EnterForest {
                forest: id,
                package_debug_info,
                inline_context_depth,
            } => Continuation::EnterForest {
                forest: lookup_mast_forest(mast_forest_store, id)?.clone(),
                package_debug_info,
                inline_context_depth,
            },
            Continuation::StartNode(id) => Continuation::StartNode(id),
            Continuation::FinishJoin(id) => Continuation::FinishJoin(id),
            Continuation::FinishSplit(id) => Continuation::FinishSplit(id),
            Continuation::FinishLoop(node_id) => Continuation::FinishLoop(node_id),
            Continuation::FinishCall(id) => Continuation::FinishCall(id),
            Continuation::FinishDyn(id) => Continuation::FinishDyn(id),
            Continuation::ResumeBasicBlock { node_id, batch_index, op_idx_in_batch } => {
                Continuation::ResumeBasicBlock { node_id, batch_index, op_idx_in_batch }
            },
            Continuation::Respan { node_id, batch_index } => {
                Continuation::Respan { node_id, batch_index }
            },
            Continuation::FinishBasicBlock(id) => Continuation::FinishBasicBlock(id),
        };
        out.push_continuation(translated);
    }
    Ok(out)
}

/// Looks up `id` in `mast_forest_store`, returning [`TraceGenerationError::InvalidReplay`] if it is
/// out of range.
fn lookup_mast_forest(
    mast_forest_store: &[Arc<SparseMastForest>],
    id: MastForestId,
) -> Result<&Arc<SparseMastForest>, TraceGenerationError> {
    mast_forest_store.get(id.to_usize()).ok_or(TraceGenerationError::InvalidReplay(
        "MastForestId out of range of mast_forest_store",
    ))
}
