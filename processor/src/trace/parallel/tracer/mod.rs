use alloc::{collections::VecDeque, sync::Arc, vec::Vec};

use miden_air_definitions::vm::{
    StackCols, SystemCols,
    trace::{
        RowIndex,
        chiplets::hasher::{HasherState, MERKLE_DEPTH_RANGE_SCALE},
    },
};
use miden_core::{
    Felt, ONE, Word, ZERO,
    crypto::merkle::MerklePath,
    mast::{ExecutableMastForest, MastNode, MastNodeExt, MastNodeId, SparseMastForest},
    program::MIN_STACK_DEPTH,
};

use super::{
    super::{
        block_stack::ExecutionContextInfo,
        trace_state::{DecoderState, HasherController, StackState, SystemState},
        utils::{RowMajorTraceWriter, split_u32_into_u16},
    },
    core_trace_fragment::BasicBlockContext,
    processor::ReplayProcessor,
};
use crate::{
    AceError, Continuation, ProcessorError,
    continuation_stack::ContinuationStack,
    trace::{
        chiplets::{AceRowBudget, Bitwise, ReplayedCompression},
        trace_state::{EndBlockFlags, EndBlockStackEntryKind},
    },
    tracer::{OperationHelperRegisters, Tracer, merkle_index_helper_values},
};

mod trace_row;

// TRACER FINAL STATE
// ================================================================================================

/// Hasher requests emitted in execution order. Only Merkle requests still need witness data.
#[derive(Debug)]
pub(in crate::trace::parallel) enum ReplayedHash {
    Compression(ReplayedCompression),
    Control {
        left: Word,
        right: Word,
        domain: Felt,
        digest: Word,
    },
    BasicBlock(Arc<SparseMastForest>, MastNodeId),
    Merkle {
        depth: Felt,
        index: Felt,
        value: Word,
        root: Word,
        update: Option<(Word, Word)>,
    },
}

/// The final state of a [`CoreTraceGenerationTracer`] after trace generation completes.
///
/// Contains the last stack and system trace cols (or zeros if none were written), which are needed
/// to initialize the first row of the next fragment, as well as the number of trace rows that were
/// built.
pub(crate) struct TracerFinalState {
    pub last_stack_cols: StackCols<Felt>,
    pub last_system_cols: SystemCols<Felt>,
    pub num_rows_written: usize,
    pub controller_rows: u64,
    pub(super) hashes: Vec<ReplayedHash>,
    pub bitwise: Bitwise,
    pub(super) kernel_accesses: Vec<Word>,
    pub range_checks: Vec<u16>,
}

// CORE TRACE GENERATION TRACER
// ================================================================================================

/// A tracer implementation for generating a core trace fragment of a predetermined number of rows.
///
/// This tracer is used in conjunction with the [`ReplayProcessor`] to fill in trace rows for a
/// fragment of the execution. Trace rows are written in [`Tracer::finalize_clock_cycle`] after
/// collecting the necessary state in [`Tracer::start_clock_cycle`].
///
/// Clock hooks propagate failures immediately. After successful replay, [`Self::into_final_state`]
/// returns the final state needed to continue building the trace.
#[derive(Debug)]
pub(crate) struct CoreTraceGenerationTracer<'a> {
    /// The writer for the core trace fragment.
    writer: RowMajorTraceWriter<'a, Felt>,
    /// The index of the next row to write in the trace fragment.
    row_write_index: usize,
    ace_budget: &'a AceRowBudget,

    /// The decoder state being replayed, tracking the current and parent block addresses.
    decoder_state: DecoderState,
    /// Advances from the fragment's initial row count as operations claim controller rows.
    controller: HasherController,
    hashes: Vec<ReplayedHash>,
    bitwise: Bitwise,
    kernel_accesses: Vec<Word>,
    range_checks: Vec<u16>,
    /// Ancestor addresses below the two retained in the decoder state.
    block_stack_replay: VecDeque<Felt>,

    /// Buffered stack trace column data from the current clock cycle. Written to the fragment on
    /// the *next* clock cycle (since stack columns are one row behind), and returned via
    /// [`into_final_state`](Self::into_final_state) so the next fragment can continue from this
    /// state.
    stack_cols: Option<StackCols<Felt>>,
    /// Buffered system trace column data from the current clock cycle. Written to the fragment on
    /// the *next* clock cycle (since system columns are one row behind), and returned via
    /// [`into_final_state`](Self::into_final_state) so the next fragment can continue from this
    /// state.
    system_cols: Option<SystemCols<Felt>>,

    /// Execution context info captured at the beginning of a DYNCALL clock cycle (in
    /// [`start_clock_cycle`](Tracer::start_clock_cycle)) to be used when finalizing it.
    ctx_info: Option<ExecutionContextInfo>,
    /// Loop condition captured at the beginning of a `FinishLoop` clock cycle (in
    /// [`start_clock_cycle`](Tracer::start_clock_cycle)). `true` means the loop body will be
    /// re-executed (REPEAT); `false` means the loop is finished (END).
    finish_loop_condition: Option<bool>,
    /// Hash of the called procedure for `Dyn` nodes, captured at the beginning of a DYN clock
    /// cycle (in [`start_clock_cycle`](Tracer::start_clock_cycle)) to be used when finalizing
    /// it.
    dyn_callee_hash: Option<Word>,

    /// The continuation captured at the beginning of the clock cycle (in
    /// [`start_clock_cycle`](Tracer::start_clock_cycle)), describing what is being executed at
    /// this cycle.
    continuation: Option<Continuation<Arc<SparseMastForest>>>,

    /// Whether the node ending in this clock cycle is a body of a LOOP node. This is determined
    /// by peeking at the continuation stack in [`start_clock_cycle`](Tracer::start_clock_cycle)
    /// to check if the next clock-incrementing continuation is a `FinishLoop`.
    ///
    /// This is only relevant for END operations (Finish* continuations).
    is_loop_body: bool,
}

impl<'a> CoreTraceGenerationTracer<'a> {
    pub fn new(
        writer: RowMajorTraceWriter<'a, Felt>,
        decoder_state: DecoderState,
        controller_rows: u64,
        block_stack_replay: VecDeque<Felt>,
        ace_budget: &'a AceRowBudget,
    ) -> Self {
        Self {
            writer,
            row_write_index: 0,
            ace_budget,
            decoder_state,
            controller: HasherController { rows: controller_rows },
            hashes: Vec::new(),
            bitwise: Bitwise::default(),
            kernel_accesses: Vec::new(),
            range_checks: Vec::new(),
            block_stack_replay,
            stack_cols: None,
            system_cols: None,
            ctx_info: None,
            finish_loop_condition: None,
            dyn_callee_hash: None,
            continuation: None,
            is_loop_body: false,
        }
    }

    /// Consumes this tracer and returns the final state of successful trace generation.
    pub fn into_final_state(self) -> TracerFinalState {
        TracerFinalState {
            last_stack_cols: self.stack_cols.unwrap_or(StackCols {
                top: [ZERO; MIN_STACK_DEPTH],
                b0: ZERO,
                b1: ZERO,
                h0: ZERO,
            }),
            last_system_cols: self.system_cols.unwrap_or(SystemCols {
                clk: ZERO,
                ctx: ZERO,
                fn_hash: [ZERO; miden_core::WORD_SIZE],
            }),
            num_rows_written: self.row_write_index,
            controller_rows: self.controller.rows,
            hashes: self.hashes,
            bitwise: self.bitwise,
            kernel_accesses: self.kernel_accesses,
            range_checks: self.range_checks,
        }
    }

    // HELPER METHODS
    // --------------------------------------------------------------------------------------------

    fn record_control_hash(&mut self, node: &impl MastNodeExt, left: Word, right: Word) {
        self.hashes.push(ReplayedHash::Control {
            left,
            right,
            domain: node.domain(),
            digest: node.digest(),
        });
    }

    fn record_merkle_range_checks(&mut self, depth: Felt, index: Felt) {
        // The instruction checks depth in 1..=64 before invoking the tracer.
        let depth = depth.as_canonical_u64() as u16;
        let (_, limbs) = merkle_index_helper_values(index);
        self.range_checks.extend([depth, (depth - 1) * MERKLE_DEPTH_RANGE_SCALE]);
        self.range_checks.extend(limbs);
        // Doubling the top limb enforces that the index helper fits in 63 bits.
        self.range_checks.push(2 * limbs[3]);
    }

    /// Fills a trace row for a `StartNode` continuation based on the type of node being started.
    fn fill_start_row(
        &mut self,
        node_id: MastNodeId,
        processor: &ReplayProcessor,
        current_forest: &Arc<SparseMastForest>,
    ) -> Result<(), ProcessorError> {
        let node = get_node_in_forest(current_forest, node_id)?;
        // A basic block reserves all batches at START. RESPAN only moves the decoder.
        let count = match node {
            MastNode::Block(block) => block.num_op_batches() as u64,
            _ => 1,
        };
        self.decoder_state
            .replay_node_start(self.controller.reserve(count), &mut self.block_stack_replay);

        match node {
            MastNode::Block(basic_block_node) => {
                self.hashes.push(ReplayedHash::BasicBlock(current_forest.clone(), node_id));
                self.fill_basic_block_start_trace_row(
                    &processor.system,
                    &processor.stack,
                    basic_block_node,
                )?;
            },
            MastNode::Join(join_node) => {
                self.fill_join_start_trace_row(
                    &processor.system,
                    &processor.stack,
                    join_node,
                    current_forest,
                )?;
            },
            MastNode::Split(split_node) => {
                self.fill_split_start_trace_row(
                    &processor.system,
                    &processor.stack,
                    split_node,
                    current_forest,
                )?;
            },
            MastNode::Loop(loop_node) => {
                self.fill_loop_start_trace_row(
                    &processor.system,
                    &processor.stack,
                    loop_node,
                    current_forest,
                )?;
            },
            MastNode::Call(call_node) => {
                self.fill_call_start_trace_row(
                    &processor.system,
                    &processor.stack,
                    call_node,
                    current_forest,
                )?;
            },
            MastNode::Dyn(dyn_node) => {
                self.record_control_hash(dyn_node, Word::default(), Word::default());
                let callee_hash = self.dyn_callee_hash.take().ok_or(ProcessorError::Internal(
                    "dyn callee hash not stored at start of clock cycle",
                ))?;

                if dyn_node.is_dyncall() {
                    let ctx_info = self.ctx_info.take().ok_or(ProcessorError::Internal(
                        "execution context info not stored at start of clock cycle for DYNCALL node",
                    ))?;

                    self.fill_dyncall_start_trace_row(
                        &processor.system,
                        &processor.stack,
                        callee_hash,
                        ctx_info,
                    );
                } else {
                    self.fill_dyn_start_trace_row(&processor.system, &processor.stack, callee_hash);
                }
            },
            MastNode::External(_) => {
                unreachable!("The Tracer contract guarantees that external nodes do not occur here")
            },
        }

        Ok(())
    }

    /// Returns the execution context info for a DYNCALL node, or `None` if the continuation does
    /// not represent a `StartNode` for a DYNCALL. The state of the processor is expected to be at
    /// the beginning of the DYNCALL execution (i.e., during `start_clock_cycle()`).
    ///
    /// Recall that DYNCALL drops the top stack element, which represents the memory address where
    /// the callee hash is stored. The execution context info is captured *after* the top stack
    /// element has been dropped, as per the semantics of DYNCALL.
    fn get_execution_context_for_dyncall(
        &self,
        current_forest: &Arc<SparseMastForest>,
        continuation: &Continuation<Arc<SparseMastForest>>,
        processor: &ReplayProcessor,
    ) -> Result<Option<ExecutionContextInfo>, ProcessorError> {
        let Continuation::StartNode(node_id) = &continuation else {
            return Ok(None);
        };

        let Some(node) = current_forest.get_node_by_id(*node_id) else {
            return Err(ProcessorError::Internal("invalid node ID stored in continuation"));
        };

        let MastNode::Dyn(dyn_node) = node else {
            return Ok(None);
        };

        if !dyn_node.is_dyncall() {
            return Ok(None);
        }

        let (stack_depth_after_drop, overflow_addr_after_drop) =
            if processor.stack.stack_depth() > MIN_STACK_DEPTH {
                // Stack is above minimum depth, so peek at the overflow replay for the post-pop
                // overflow address.
                let (_, overflow_addr_after_drop) = processor
                .stack_overflow_replay
                .peek_replay_pop_overflow()
                .ok_or(ProcessorError::Internal(
                    "stack depth is above minimum, but no corresponding overflow pop in the replay",
                ))?;
                let stack_depth_after_drop = processor.stack.stack_depth() - 1;

                (stack_depth_after_drop as u32, *overflow_addr_after_drop)
            } else {
                // Stack is at minimum depth already, so the overflow address is ZERO and the depth
                // remains the same after the drop.
                (processor.stack.stack_depth() as u32, ZERO)
            };

        Ok(Some(ExecutionContextInfo::new(
            processor.system.ctx,
            processor.system.fn_hash,
            stack_depth_after_drop,
            overflow_addr_after_drop,
        )))
    }

    /// Returns the loop condition sitting on top of the stack for a `FinishLoop` continuation, or
    /// `None` if the continuation is not a `FinishLoop`.
    ///
    /// The loop condition is `true` if the top of the stack equals ONE (meaning the loop body
    /// should be re-executed), and `false` otherwise (meaning the loop is finished).
    fn get_finish_loop_condition(
        &self,
        continuation: &Continuation<Arc<SparseMastForest>>,
        processor: &ReplayProcessor,
    ) -> Option<bool> {
        if let Continuation::FinishLoop(_) = &continuation {
            let condition = processor.stack.get(0);
            return Some(condition == ONE);
        }

        None
    }

    /// Returns the `EndBlockFlags` for an END operation based on the continuation type and state
    /// captured in `start_clock_cycle`.
    fn compute_end_block_flags(
        &self,
        continuation: &Continuation<Arc<SparseMastForest>>,
        current_forest: &Arc<SparseMastForest>,
    ) -> Result<EndBlockFlags, ProcessorError> {
        let is_loop_body = self.is_loop_body;

        match continuation {
            Continuation::FinishLoop(_) => {
                // The Loop node itself is ending. With do-while semantics every loop is entered, so
                // the `is_loop` flag is unconditionally true here.
                Ok(EndBlockFlags::new(is_loop_body, EndBlockStackEntryKind::LoopContinuation))
            },
            Continuation::FinishCall(node_id) => {
                let node = get_node_in_forest(current_forest, *node_id)?;
                let MastNode::Call(_) = node else {
                    return Err(ProcessorError::Internal(
                        "expected call node in FinishCall continuation",
                    ));
                };
                Ok(EndBlockFlags::new(is_loop_body, EndBlockStackEntryKind::CallerFrame))
            },
            Continuation::FinishDyn(node_id) => {
                let node = get_node_in_forest(current_forest, *node_id)?;
                let MastNode::Dyn(dyn_node) = node else {
                    return Err(ProcessorError::Internal(
                        "expected dyn node in FinishDyn continuation",
                    ));
                };
                let entry_kind = if dyn_node.is_dyncall() {
                    EndBlockStackEntryKind::CallerFrame
                } else {
                    EndBlockStackEntryKind::Continuation
                };
                Ok(EndBlockFlags::new(is_loop_body, entry_kind))
            },
            Continuation::FinishJoin(_)
            | Continuation::FinishSplit(_)
            | Continuation::FinishBasicBlock(_) => {
                Ok(EndBlockFlags::new(is_loop_body, EndBlockStackEntryKind::Continuation))
            },
            _ => Err(ProcessorError::Internal(
                "compute_end_block_flags called for non-END continuation",
            )),
        }
    }

    /// Returns the callee hash for a `Dyn` node, or `None` if the continuation is not a
    /// `StartNode` for a `Dyn` node.
    ///
    /// The callee hash is read from the memory reads replay, as `Dyn` nodes read the procedure
    /// hash (as a word) from memory.
    fn get_dyn_callee_hash(
        &self,
        continuation: &Continuation<Arc<SparseMastForest>>,
        processor: &ReplayProcessor,
        current_forest: &Arc<SparseMastForest>,
    ) -> Result<Option<Word>, ProcessorError> {
        if let Continuation::StartNode(node_id) = continuation {
            let Some(node) = current_forest.get_node_by_id(*node_id) else {
                return Err(ProcessorError::Internal("invalid node ID stored in continuation"));
            };

            if let MastNode::Dyn(_) = node {
                let word_read = processor.memory_reads_replay.words_read.front().copied().ok_or(
                    ProcessorError::Internal(
                        "dyn node reads the procedure hash (word) from memory",
                    ),
                )?;
                return Ok(Some(word_read));
            }
        }

        Ok(None)
    }
}

// TRACER IMPLEMENTATION
// ================================================================================================

impl Tracer for CoreTraceGenerationTracer<'_> {
    type Processor = ReplayProcessor;
    type Forest = Arc<SparseMastForest>;

    fn start_clock_cycle(
        &mut self,
        processor: &ReplayProcessor,
        continuation: Continuation<Arc<SparseMastForest>>,
        continuation_stack: &ContinuationStack<Arc<SparseMastForest>>,
        current_forest: &Arc<SparseMastForest>,
    ) -> Result<(), ProcessorError> {
        // If this is a DYNCALL node, store execution context info needed when writing the trace
        // row in finalize_clock_cycle.
        self.ctx_info =
            self.get_execution_context_for_dyncall(current_forest, &continuation, processor)?;
        self.finish_loop_condition = self.get_finish_loop_condition(&continuation, processor);
        self.dyn_callee_hash =
            self.get_dyn_callee_hash(&continuation, processor, current_forest)?;

        // For END operations, determine if the ending node is a body of a LOOP by checking
        // whether the next clock-incrementing continuation is a FinishLoop.
        self.is_loop_body = matches!(
            continuation_stack.iter_continuations_for_next_clock().last(),
            Some(Continuation::FinishLoop(_))
        );

        // Store state for finalizing the clock cycle later.
        self.continuation = Some(continuation);

        Ok(())
    }

    fn finalize_clock_cycle(
        &mut self,
        processor: &ReplayProcessor,
        op_helper_registers: OperationHelperRegisters,
        current_forest: &Arc<SparseMastForest>,
    ) -> Result<(), ProcessorError> {
        use crate::Continuation::*;

        let continuation = self
            .continuation
            .as_ref()
            .ok_or(ProcessorError::Internal("continuation not stored at start of clock cycle"))?;

        match continuation {
            StartNode(node_id) => {
                self.fill_start_row(*node_id, processor, current_forest)?;
            },
            FinishJoin(node_id) => {
                let node = get_node_in_forest(current_forest, *node_id)?;
                let flags = self.compute_end_block_flags(continuation, current_forest)?;
                self.fill_end_trace_row(
                    &processor.system,
                    &processor.stack,
                    node.digest(),
                    flags.to_hasher_state_second_word(),
                )?;
            },
            FinishSplit(node_id) => {
                let node = get_node_in_forest(current_forest, *node_id)?;
                let flags = self.compute_end_block_flags(continuation, current_forest)?;
                self.fill_end_trace_row(
                    &processor.system,
                    &processor.stack,
                    node.digest(),
                    flags.to_hasher_state_second_word(),
                )?;
            },
            FinishLoop(node_id) => {
                let loop_condition = self.finish_loop_condition.take().ok_or(
                    ProcessorError::Internal(
                        "loop condition not stored at start of clock cycle for FinishLoop continuation",
                    ),
                )?;

                if loop_condition {
                    // Loop body is about to be re-executed, so fill in a REPEAT row.
                    let MastNode::Loop(loop_node) = get_node_in_forest(current_forest, *node_id)?
                    else {
                        return Err(ProcessorError::Internal(
                            "expected loop node in FinishLoop continuation",
                        ));
                    };
                    let current_addr = self.decoder_state.current_addr;

                    self.fill_loop_repeat_trace_row(
                        &processor.system,
                        &processor.stack,
                        loop_node,
                        current_forest,
                        current_addr,
                    )?;
                } else {
                    // Loop is finished, so fill in an END row.
                    let node = get_node_in_forest(current_forest, *node_id)?;
                    let flags = self.compute_end_block_flags(continuation, current_forest)?;
                    self.fill_end_trace_row(
                        &processor.system,
                        &processor.stack,
                        node.digest(),
                        flags.to_hasher_state_second_word(),
                    )?;
                }
            },
            FinishCall(node_id) => {
                let node = get_node_in_forest(current_forest, *node_id)?;
                let flags = self.compute_end_block_flags(continuation, current_forest)?;
                self.fill_end_trace_row(
                    &processor.system,
                    &processor.stack,
                    node.digest(),
                    flags.to_hasher_state_second_word(),
                )?;
            },
            FinishDyn(node_id) => {
                let node = get_node_in_forest(current_forest, *node_id)?;
                let flags = self.compute_end_block_flags(continuation, current_forest)?;
                self.fill_end_trace_row(
                    &processor.system,
                    &processor.stack,
                    node.digest(),
                    flags.to_hasher_state_second_word(),
                )?;
            },
            ResumeBasicBlock { node_id, batch_index, op_idx_in_batch } => {
                let MastNode::Block(basic_block_node) =
                    get_node_in_forest(current_forest, *node_id)?
                else {
                    return Err(ProcessorError::Internal(
                        "expected basic block node in ResumeBasicBlock continuation",
                    ));
                };

                let mut basic_block_context =
                    BasicBlockContext::new_at_op(basic_block_node, *batch_index, *op_idx_in_batch)?;
                let current_batch = basic_block_node
                    .op_batches()
                    .get(*batch_index)
                    .ok_or(ProcessorError::Internal("batch index out of bounds"))?;
                let operation = *current_batch
                    .ops()
                    .get(*op_idx_in_batch)
                    .ok_or(ProcessorError::Internal("op index in batch out of bounds"))?;
                let (_, op_idx_in_group) = current_batch
                    .op_idx_in_batch_to_group(*op_idx_in_batch)
                    .ok_or(ProcessorError::Internal("invalid op index in batch"))?;

                self.fill_operation_trace_row(
                    &processor.system,
                    &processor.stack,
                    operation,
                    op_idx_in_group,
                    op_helper_registers.to_user_op_helpers(),
                    &mut basic_block_context,
                );
            },
            Respan { node_id, batch_index } => {
                let MastNode::Block(basic_block_node) =
                    get_node_in_forest(current_forest, *node_id)?
                else {
                    return Err(ProcessorError::Internal(
                        "expected basic block node in Respan continuation",
                    ));
                };

                let mut basic_block_context =
                    BasicBlockContext::new_at_batch_start(basic_block_node, *batch_index)?;
                let current_batch = basic_block_node
                    .op_batches()
                    .get(*batch_index)
                    .ok_or(ProcessorError::Internal("batch index out of bounds"))?;

                self.fill_respan_trace_row(
                    &processor.system,
                    &processor.stack,
                    current_batch,
                    &mut basic_block_context,
                )?;
            },
            FinishBasicBlock(node_id) => {
                let MastNode::Block(basic_block_node) =
                    get_node_in_forest(current_forest, *node_id)?
                else {
                    return Err(ProcessorError::Internal(
                        "expected basic block node in FinishBasicBlock continuation",
                    ));
                };

                let flags = self.compute_end_block_flags(continuation, current_forest)?;
                self.fill_basic_block_end_trace_row(
                    &processor.system,
                    &processor.stack,
                    basic_block_node,
                    flags.to_hasher_state_second_word(),
                )?;
            },
            EnterForest { .. } => {
                unreachable!(
                    "Tracer contract guarantees that EnterForest continuations do not occur here"
                )
            },
        }

        Ok(())
    }

    fn record_hasher_compress(&mut self, input: HasherState, cv: Word) -> Felt {
        let addr = self.controller.reserve(1);
        self.hashes.push(ReplayedHash::Compression(ReplayedCompression::Packed {
            addr,
            input,
            cv,
        }));
        addr
    }

    fn record_hasher_aead_xof(&mut self, clk: RowIndex, input: HasherState) {
        self.hashes
            .push(ReplayedHash::Compression(ReplayedCompression::AeadXof { clk, input }));
    }

    fn record_merkle_path(
        &mut self,
        _: Option<MerklePath>,
        depth: Felt,
        index: Felt,
        value: Word,
        root: Word,
        update: Option<(Word, Word)>,
    ) -> Felt {
        self.record_merkle_range_checks(depth, index);
        self.hashes.push(ReplayedHash::Merkle { depth, index, value, root, update });
        self.controller.reserve_merkle_path(depth, update.is_some())
    }

    fn record_kernel_proc_access(&mut self, proc_hash: Word) {
        self.kernel_accesses.push(proc_hash);
    }

    fn record_circuit(&mut self, num_rows: usize) -> Result<(), AceError> {
        self.ace_budget.charge(num_rows)
    }

    fn record_u32and(&mut self, a: u32, b: u32) {
        self.bitwise.u32and(a, b);
    }

    fn record_u32xor(&mut self, a: u32, b: u32) {
        self.bitwise.u32xor(a, b);
    }

    fn record_u32_range_checks(&mut self, lo: Felt, hi: Felt) {
        let (t1, t0) = split_u32_into_u16(lo.as_canonical_u64());
        let (t3, t2) = split_u32_into_u16(hi.as_canonical_u64());
        self.range_checks.extend([t0, t1, t2, t3]);
    }

    fn record_u32div_range_checks(
        &mut self,
        quotient: Felt,
        remainder: Felt,
        remainder_diff: Felt,
    ) {
        self.record_u32_range_checks(quotient, remainder);
        let (d1, d0) = split_u32_into_u16(remainder_diff.as_canonical_u64());
        self.range_checks.extend([d0, d1]);
    }
}

// HELPER FUNCTIONS
// ================================================================================================

/// Returns a reference to the node with the given ID from the forest, or an error if not found.
fn get_node_in_forest<F>(forest: &F, node_id: MastNodeId) -> Result<&MastNode, ProcessorError>
where
    F: ExecutableMastForest + ?Sized,
{
    forest
        .get_node_by_id(node_id)
        .ok_or(ProcessorError::Internal("invalid node ID stored in continuation"))
}

/// Returns the digest of the node with the given ID from the forest, or an error if not found.
///
/// Prefer this over [`get_node_in_forest`] when only the digest is needed: on a
/// [`miden_core::mast::SparseMastForest`], digest-only entries are reachable through this path
/// but not through [`get_node_in_forest`].
fn get_digest_in_forest<F>(forest: &F, node_id: MastNodeId) -> Result<Word, ProcessorError>
where
    F: ExecutableMastForest + ?Sized,
{
    forest
        .get_digest_by_id(node_id)
        .ok_or(ProcessorError::Internal("invalid node ID stored in continuation"))
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloc::vec;

    use miden_core::mast::DynNodeBuilder;

    use super::*;
    use crate::{
        ContextId,
        trace::{
            parallel::CORE_TRACE_WIDTH,
            trace_state::{
                AdviceReplay, ExecutionContextReplay, MastForestResolutionReplay,
                MemoryReadsReplay, StackOverflowReplay, StackState, SystemState,
            },
            utils::RowMajorTraceWriter,
        },
    };

    /// Ensures that `get_execution_context_for_dyncall()` correctly populates the
    /// `parent_next_overflow_addr` field of the execution context info when the stack is at
    /// MIN_STACK_DEPTH with a non-empty overflow table replay.
    ///
    /// Scenario: the stack is at MIN_STACK_DEPTH (16), but the `StackOverflowReplay` contains a
    /// pending overflow pop (representing a future pop that will occur as the stack grows beyond
    /// the minimum depth) with a non-zero overflow address. This simulates a state where the
    /// overflow table replay is non-empty, even though the stack is currently at minimum depth. In
    /// this case, `get_execution_context_for_dyncall()` should return execution context info with
    /// `parent_next_overflow_addr` equal to the stack's `last_overflow_addr` (which is ZERO),
    /// rather than peeking at the replay queue and returning the post-pop overflow address from the
    /// future/unrelated overflow pop (which is non-zero).
    #[test]
    fn get_execution_context_for_dyncall_at_min_stack_depth_with_overflow_entries() {
        // Build a MastForest with a single DYNCALL node.
        let mut forest = miden_core::mast::MastForest::new();
        let dyncall_node_id = DynNodeBuilder::new_dyncall().add_to_forest(&mut forest).unwrap();
        // Build a sparse forest containing only the visited dyncall node (matching what the
        // execution tracer would produce for this fragment).
        let mut sparse_builder = miden_core::mast::SparseMastForestBuilder::new(Arc::new(forest));
        sparse_builder.record_visit(dyncall_node_id, miden_core::mast::VisitKind::FullVisit);
        let forest = Arc::new(sparse_builder.finalize());

        let continuation = Continuation::StartNode(dyncall_node_id);

        // Create a stack of depth 16 (and hence `last_overflow_addr == ZERO`).
        let stack = StackState::new([ZERO; MIN_STACK_DEPTH], MIN_STACK_DEPTH, ZERO);

        // Place an entry in the overflow replay queue that corresponds to a future pop (once the
        // stack will have grown beyond the minimum depth).
        let overflow_addr_of_future_pop = Felt::new_unchecked(42);
        let mut stack_overflow_replay = StackOverflowReplay::new();
        stack_overflow_replay
            .record_pop_overflow(Felt::new_unchecked(99), overflow_addr_of_future_pop);

        let system = SystemState {
            clk: 0u32.into(),
            ctx: ContextId::root(),
            fn_hash: Word::default(),
            deferred_root: Word::default(),
        };

        let processor = ReplayProcessor::new(
            system,
            stack,
            stack_overflow_replay,
            ExecutionContextReplay::default(),
            AdviceReplay::default(),
            MemoryReadsReplay::default(),
            Default::default(),
            MastForestResolutionReplay::default(),
            vec![forest.clone()],
            crate::ExecutionOptions::DEFAULT_MAX_STACK_DEPTH,
            1u32.into(),
        );

        let mut buffer = vec![ZERO; CORE_TRACE_WIDTH];
        let writer = RowMajorTraceWriter::new(&mut buffer, CORE_TRACE_WIDTH);

        let ace_budget = AceRowBudget::default();
        let tracer = CoreTraceGenerationTracer::new(
            writer,
            DecoderState { current_addr: ZERO, parent_addr: ZERO },
            0,
            VecDeque::new(),
            &ace_budget,
        );

        // Call the method under test.
        let ctx_info = tracer
            .get_execution_context_for_dyncall(&forest, &continuation, &processor)
            .expect("replay should not fail")
            .expect("should return Some for a DYNCALL StartNode continuation");

        // check for bug: When the stack is at MIN_STACK_DEPTH with a non-empty overflow table
        // replay queue, parent_next_overflow_addr should reflect the current overflow state of
        // ZERO; NOT the non-zero overflow address from the future pop in the replay queue (which
        // would indicate an incorrect peek at the replay queue).
        assert_eq!(
            ctx_info.parent_next_overflow_addr, ZERO,
            "parent_next_overflow_addr should be ZERO, reflecting the current overflow state of the stack, \
            and should not reflect the non-zero overflow address from the future pop in the replay queue"
        );
    }
}
