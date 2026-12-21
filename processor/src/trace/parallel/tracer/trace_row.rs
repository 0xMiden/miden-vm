//! Module which concerns itself with all the trace row building logic.

use alloc::sync::Arc;

use miden_air_definitions::vm::{
    CoreCols, DecoderCols, StackCols, SystemCols,
    trace::{
        chiplets::hasher::CONTROLLER_ROWS_PER_HASHER_OP_FELT,
        decoder::{NUM_OP_BATCH_ENCODING_COLS, NUM_USER_OP_HELPERS},
    },
};
use miden_core::{
    Felt, ONE, Word, ZERO,
    mast::{
        BasicBlockNode, CallNode, JoinNode, LoopNode, MastNodeExt, OpBatch, SparseMastForest,
        SplitNode,
    },
    operations::{Operation, opcodes},
    program::MIN_STACK_DEPTH,
};

use super::{ExecutionContextInfo, StackState, SystemState, get_digest_in_forest};
use crate::{
    ProcessorError,
    trace::parallel::{core_trace_fragment::BasicBlockContext, tracer::CoreTraceGenerationTracer},
};

// DECODER ROW
// ================================================================================================

/// The data necessary to build the decoder part of a trace row.
#[derive(Debug)]
struct DecoderRow {
    /// The address field to write into trace
    pub addr: Felt,
    /// The operation code for start operations
    pub opcode: u8,
    /// The two child hashes for start operations (first hash, second hash)
    pub hasher_state: (Word, Word),
    /// Whether this row is an operation within a basic block
    pub in_basic_block: bool,
    /// Remaining operation groups for basic-block decoding. LOOP multiplicity is filled after
    /// trace rows are assembled.
    pub group_count: Felt,
    /// The index of the operation within its operation group, or 0 if this is not a row containing
    /// an operation in a basic block.
    pub op_index: Felt,
    /// The two-column encoding of the number of groups in the current operation batch.
    pub op_batch_encoding: [Felt; NUM_OP_BATCH_ENCODING_COLS],
}

impl DecoderRow {
    /// Creates a new `DecoderRow` for control flow operations (JOIN/SPLIT start or end).
    ///
    /// Control flow operations do not occur within basic blocks, so the relevant fields are set
    /// to their default values.
    pub fn new_control_flow(opcode: u8, hasher_state: (Word, Word), addr: Felt) -> Self {
        Self {
            opcode,
            hasher_state,
            addr,
            in_basic_block: false,
            group_count: ZERO,
            op_index: ZERO,
            op_batch_encoding: [ZERO; NUM_OP_BATCH_ENCODING_COLS],
        }
    }

    /// Creates a new `DecoderRow` for the start of a new batch in a basic block.
    ///
    /// This corresponds either to the SPAN or RESPAN operations.
    pub fn new_basic_block_batch(
        start_op: BasicBlockStartOperation,
        op_batch: &OpBatch,
        addr: Felt,
        group_count: Felt,
    ) -> Result<Self, ProcessorError> {
        let opcode = match start_op {
            BasicBlockStartOperation::Span => opcodes::SPAN,
            BasicBlockStartOperation::Respan => opcodes::RESPAN,
        };

        let hasher_state = (
            op_batch.groups()[0..4].try_into().expect("slice with incorrect length"),
            op_batch.groups()[4..8].try_into().expect("slice with incorrect length"),
        );

        Ok(Self {
            opcode,
            hasher_state,
            addr,
            in_basic_block: false,
            group_count,
            op_index: ZERO,
            op_batch_encoding: get_op_batch_encoding(group_count)?,
        })
    }

    /// Creates a new `DecoderRow` for an operation within a basic block.
    pub fn new_operation(
        operation: Operation,
        current_addr: Felt,
        parent_addr: Felt,
        op_idx_in_group: usize,
        basic_block_ctx: &BasicBlockContext,
        user_op_helpers: [Felt; NUM_USER_OP_HELPERS],
    ) -> Self {
        let hasher_state: (Word, Word) = {
            let word1 = [
                basic_block_ctx.current_op_group,
                parent_addr,
                user_op_helpers[0],
                user_op_helpers[1],
            ];
            let word2 =
                [user_op_helpers[2], user_op_helpers[3], user_op_helpers[4], user_op_helpers[5]];

            (word1.into(), word2.into())
        };

        Self {
            opcode: operation.op_code(),
            hasher_state,
            addr: current_addr,
            in_basic_block: true,
            group_count: basic_block_ctx.group_count_in_block,
            op_index: Felt::from_u32(op_idx_in_group as u32),
            op_batch_encoding: [ZERO; NUM_OP_BATCH_ENCODING_COLS],
        }
    }
}

/// Enum representing the type of operation that starts a basic block.
#[derive(Debug)]
enum BasicBlockStartOperation {
    Span,
    Respan,
}

// BASIC BLOCK TRACE ROW METHODS
// ================================================================================================

impl<'a> CoreTraceGenerationTracer<'a> {
    /// Fills a trace row for SPAN start operation to the main trace fragment.
    ///
    /// This method creates a trace row that corresponds to the SPAN operation that starts
    /// a basic block execution.
    pub fn fill_basic_block_start_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        basic_block_node: &BasicBlockNode,
    ) -> Result<(), ProcessorError> {
        let group_count_for_block = Felt::from_u32(basic_block_node.num_op_groups() as u32);
        let first_op_batch = basic_block_node
            .op_batches()
            .first()
            .ok_or(ProcessorError::Internal("basic block should have at least one op batch"))?;

        let decoder_row = DecoderRow::new_basic_block_batch(
            BasicBlockStartOperation::Span,
            first_op_batch,
            self.decoder_state.parent_addr,
            group_count_for_block,
        )?;
        self.fill_trace_row(system, stack, decoder_row);
        Ok(())
    }

    /// Fills a trace row for SPAN end operation to the main trace fragment.
    ///
    /// This method creates a trace row that corresponds to the END operation that completes
    /// a basic block execution.
    pub fn fill_basic_block_end_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        basic_block_node: &BasicBlockNode,
        hasher_state_second_word: Word,
    ) -> Result<(), ProcessorError> {
        let ended_node_addr = self.decoder_state.replay_node_end(&mut self.block_stack_replay)?;

        let decoder_row = DecoderRow::new_control_flow(
            opcodes::END,
            (basic_block_node.digest(), hasher_state_second_word),
            ended_node_addr,
        );

        self.fill_trace_row(system, stack, decoder_row);
        Ok(())
    }

    // RESPAN
    // -------------------------------------------------------------------------------------------

    /// Processes a RESPAN operation that starts processing of a new operation batch within
    /// the same basic block.
    ///
    /// This method updates the processor state and adds a corresponding trace row
    /// to the main trace fragment.
    pub fn fill_respan_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        op_batch: &OpBatch,
        basic_block_context: &mut BasicBlockContext,
    ) -> Result<(), ProcessorError> {
        // Add RESPAN trace row
        {
            let decoder_row = DecoderRow::new_basic_block_batch(
                BasicBlockStartOperation::Respan,
                op_batch,
                self.decoder_state.current_addr,
                basic_block_context.group_count_in_block,
            )?;
            self.fill_trace_row(system, stack, decoder_row);
        }

        // Update block address for the upcoming block
        self.decoder_state.current_addr += CONTROLLER_ROWS_PER_HASHER_OP_FELT;

        // Update basic block context
        basic_block_context.group_count_in_block -= ONE;
        basic_block_context.current_op_group = op_batch.groups()[0];

        Ok(())
    }

    /// Writes a trace row for an operation within a basic block.
    ///
    /// This must be called *after* the operation has been executed and the
    /// stack has been updated.
    pub fn fill_operation_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        operation: Operation,
        op_idx_in_group: usize,
        user_op_helpers: [Felt; NUM_USER_OP_HELPERS],
        basic_block_context: &mut BasicBlockContext,
    ) {
        // update operations left to be executed in the group
        basic_block_context.remove_operation_from_current_op_group();

        // Add trace row
        let decoder_row = DecoderRow::new_operation(
            operation,
            self.decoder_state.current_addr,
            self.decoder_state.parent_addr,
            op_idx_in_group,
            basic_block_context,
            user_op_helpers,
        );
        self.fill_trace_row(system, stack, decoder_row);
    }
}

// CONTROL FLOW TRACE ROW METHODS
// ================================================================================================

impl<'a> CoreTraceGenerationTracer<'a> {
    // CALL operations
    // -------------------------------------------------------------------------------------------

    /// Fills a trace row for the start of a CALL/SYSCALL operation.
    pub fn fill_call_start_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        call_node: &CallNode,
        current_forest: &Arc<SparseMastForest>,
    ) -> Result<(), ProcessorError> {
        // For CALL/SYSCALL operations, the hasher state in start operations contains the callee
        // hash in the first half, and zeros in the second half (since CALL only has one
        // child)
        let callee_hash: Word = get_digest_in_forest(current_forest, call_node.callee())?;
        let zero_hash = Word::default();

        self.record_control_hash(call_node, callee_hash, zero_hash);
        let decoder_row = DecoderRow::new_control_flow(
            if call_node.is_syscall() {
                opcodes::SYSCALL
            } else {
                opcodes::CALL
            },
            (callee_hash, zero_hash),
            self.decoder_state.parent_addr,
        );

        self.fill_trace_row(system, stack, decoder_row);
        Ok(())
    }

    // DYN operations
    // -------------------------------------------------------------------------------------------

    /// Fills a trace row for the start of a DYN operation.
    pub fn fill_dyn_start_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        callee_hash: Word,
    ) {
        let decoder_row = DecoderRow::new_control_flow(
            opcodes::DYN,
            (callee_hash, Word::default()),
            self.decoder_state.parent_addr,
        );
        self.fill_trace_row(system, stack, decoder_row)
    }

    /// Fills a trace row for the start of a DYNCALL operation.
    ///
    /// The decoder hasher trace columns are populated with the callee hash, as well as the stack
    /// helper registers (specifically their state after shifting the stack left). We need to store
    /// those in the decoder trace so that the block stack table can access them (since in the next
    /// row, we start a new context, and hence the stack registers are reset to their default
    /// values).
    pub fn fill_dyncall_start_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        callee_hash: Word,
        ctx_info: ExecutionContextInfo,
    ) {
        let second_hasher_state: Word = [
            Felt::from_u32(ctx_info.parent_stack_depth),
            ctx_info.parent_next_overflow_addr,
            ZERO,
            ZERO,
        ]
        .into();

        let decoder_row = DecoderRow::new_control_flow(
            opcodes::DYNCALL,
            (callee_hash, second_hasher_state),
            self.decoder_state.parent_addr,
        );
        self.fill_trace_row(system, stack, decoder_row)
    }

    // JOIN operations
    // -------------------------------------------------------------------------------------------

    /// Fills a trace row for starting a JOIN operation to the main trace fragment.
    pub fn fill_join_start_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        join_node: &JoinNode,
        current_forest: &Arc<SparseMastForest>,
    ) -> Result<(), ProcessorError> {
        // Get the child hashes for the hasher state
        let child1_hash: Word = get_digest_in_forest(current_forest, join_node.first())?;
        let child2_hash: Word = get_digest_in_forest(current_forest, join_node.second())?;

        self.record_control_hash(join_node, child1_hash, child2_hash);
        let decoder_row = DecoderRow::new_control_flow(
            opcodes::JOIN,
            (child1_hash, child2_hash),
            self.decoder_state.parent_addr,
        );

        self.fill_trace_row(system, stack, decoder_row);
        Ok(())
    }

    // LOOP operations
    // -------------------------------------------------------------------------------------------

    /// Fills a trace row for the start of a LOOP operation.
    pub fn fill_loop_start_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        loop_node: &LoopNode,
        current_forest: &Arc<SparseMastForest>,
    ) -> Result<(), ProcessorError> {
        // For LOOP operations, the hasher state in start operations contains the loop body hash in
        // the first half.
        let body_hash: Word = get_digest_in_forest(current_forest, loop_node.body())?;
        let zero_hash = Word::default();

        self.record_control_hash(loop_node, body_hash, zero_hash);
        let decoder_row = DecoderRow::new_control_flow(
            opcodes::LOOP,
            (body_hash, zero_hash),
            self.decoder_state.parent_addr,
        );

        self.fill_trace_row(system, stack, decoder_row);
        Ok(())
    }

    /// Fills a trace row for the start of a REPEAT operation.
    pub fn fill_loop_repeat_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        loop_node: &LoopNode,
        current_forest: &Arc<SparseMastForest>,
        current_addr: Felt,
    ) -> Result<(), ProcessorError> {
        // For REPEAT operations, the hasher state in start operations contains the loop body hash
        // in the first half.
        let body_hash: Word = get_digest_in_forest(current_forest, loop_node.body())?;

        let decoder_row = DecoderRow::new_control_flow(
            opcodes::REPEAT,
            // We set hasher[4] (is_loop_body) to 1
            (body_hash, [ONE, ZERO, ZERO, ZERO].into()),
            current_addr,
        );

        self.fill_trace_row(system, stack, decoder_row);
        Ok(())
    }

    // SPLIT operations
    // -------------------------------------------------------------------------------------------

    /// Fills a trace row for the start of a SPLIT operation.
    pub fn fill_split_start_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        split_node: &SplitNode,
        current_forest: &Arc<SparseMastForest>,
    ) -> Result<(), ProcessorError> {
        // Get the child hashes for the hasher state
        let on_true_hash: Word = get_digest_in_forest(current_forest, split_node.on_true())?;
        let on_false_hash: Word = get_digest_in_forest(current_forest, split_node.on_false())?;

        self.record_control_hash(split_node, on_true_hash, on_false_hash);
        let decoder_row = DecoderRow::new_control_flow(
            opcodes::SPLIT,
            (on_true_hash, on_false_hash),
            self.decoder_state.parent_addr,
        );

        self.fill_trace_row(system, stack, decoder_row);
        Ok(())
    }

    /// Fills a trace row for the end of a control block.
    ///
    /// This method also updates the decoder state by popping the block from the stack.
    pub fn fill_end_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        node_digest: Word,
        hasher_state_second_word: Word,
    ) -> Result<(), ProcessorError> {
        // Pop the block from stack and use its info for END operations
        let ended_node_addr = self.decoder_state.replay_node_end(&mut self.block_stack_replay)?;

        let decoder_row = DecoderRow::new_control_flow(
            opcodes::END,
            (node_digest, hasher_state_second_word),
            ended_node_addr,
        );

        self.fill_trace_row(system, stack, decoder_row);
        Ok(())
    }
}

// HELPER METHODS
// ================================================================================================

impl<'a> CoreTraceGenerationTracer<'a> {
    /// Fills a trace row for a control flow operation (JOIN/SPLIT start or end) to the main trace
    /// fragment.
    ///
    /// This is a shared implementation that handles the common trace row generation logic
    /// for both JOIN and SPLIT operations. The operation-specific details are provided
    /// through the `config` parameter.
    fn fill_trace_row(
        &mut self,
        system: &SystemState,
        stack: &StackState,
        decoder_row: DecoderRow,
    ) {
        let mut row = CoreCols::<Felt>::default();
        if let Some(system) = &self.system_cols {
            row.system = system.clone();
        }
        if let Some(stack) = &self.stack_cols {
            row.stack = stack.clone();
        }
        Self::write_decoder(&mut row.decoder, &decoder_row);

        self.writer.write_row(self.row_write_index, row.as_slice());

        // Store the buffer for the next call
        self.system_cols = Some(Self::build_system_cols(system));
        self.stack_cols = Some(Self::build_stack_cols(stack));

        // Increment the row write index
        self.row_write_index += 1;
    }

    fn write_decoder(decoder: &mut DecoderCols<Felt>, decoder_row: &DecoderRow) {
        // Block address
        decoder.addr = decoder_row.addr;

        // Decompose operation into bits
        let opcode = decoder_row.opcode;
        for (i, bit) in decoder.op_bits.iter_mut().enumerate() {
            *bit = Felt::from_u8((opcode >> i) & 1);
        }

        // Hasher state
        let (first_hash, second_hash) = decoder_row.hasher_state;
        decoder.hasher_state[0] = first_hash[0];
        decoder.hasher_state[1] = first_hash[1];
        decoder.hasher_state[2] = first_hash[2];
        decoder.hasher_state[3] = first_hash[3];
        decoder.hasher_state[4] = second_hash[0];
        decoder.hasher_state[5] = second_hash[1];
        decoder.hasher_state[6] = second_hash[2];
        decoder.hasher_state[7] = second_hash[3];

        // Remaining decoder trace columns (identical for all control flow operations)
        decoder.op_index = decoder_row.op_index;
        decoder.group_count = decoder_row.group_count;
        decoder.in_span = if decoder_row.in_basic_block { ONE } else { ZERO };

        let [full_batch, batch_size_code] = decoder_row.op_batch_encoding;
        decoder.full_batch = full_batch;
        decoder.batch_size_code = batch_size_code;

        // Extra bit columns
        let bit6 = Felt::from_u8((opcode >> 6) & 1);
        let bit5 = Felt::from_u8((opcode >> 5) & 1);
        let bit4 = Felt::from_u8((opcode >> 4) & 1);
        decoder.extra[0] = bit6 * (ONE - bit5) * bit4;
        decoder.extra[1] = bit6 * bit5;
    }

    fn build_system_cols(system: &SystemState) -> SystemCols<Felt> {
        SystemCols {
            clk: (system.clk + 1).into(),
            ctx: system.ctx.into(),
            fn_hash: *system.fn_hash,
        }
    }

    fn build_stack_cols(stack: &StackState) -> StackCols<Felt> {
        let mut top = [ZERO; MIN_STACK_DEPTH];
        for (i, slot) in top.iter_mut().enumerate() {
            *slot = stack.get(i);
        }

        // H0 will be inverted using batch inversion later.
        StackCols {
            top,
            b0: Felt::new_unchecked(stack.stack_depth() as u64),
            b1: stack.overflow_addr(),
            h0: stack.overflow_helper(),
        }
    }
}

// HELPERS
// ===============================================================================================

/// Returns the operation-batch encoding for the specified group count.
fn get_op_batch_encoding(
    num_groups_left: Felt,
) -> Result<[Felt; NUM_OP_BATCH_ENCODING_COLS], ProcessorError> {
    use miden_air_definitions::vm::trace::decoder::{
        OP_BATCH_1_GROUPS, OP_BATCH_2_GROUPS, OP_BATCH_4_GROUPS, OP_BATCH_8_GROUPS,
    };
    use miden_core::mast::OP_BATCH_SIZE;

    let num_groups = core::cmp::min(num_groups_left.as_canonical_u64() as usize, OP_BATCH_SIZE);
    match num_groups {
        8 => Ok(OP_BATCH_8_GROUPS),
        4 => Ok(OP_BATCH_4_GROUPS),
        2 => Ok(OP_BATCH_2_GROUPS),
        1 => Ok(OP_BATCH_1_GROUPS),
        _ => Err(ProcessorError::Internal(
            "invalid number of groups in a batch, must be 1, 2, 4, or 8",
        )),
    }
}
