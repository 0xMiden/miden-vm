use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};
use core::ops::ControlFlow;

use miden_air_definitions::vm::trace::RowIndex;
use miden_core::{
    Felt, WORD_SIZE, Word, ZERO,
    crypto::merkle::MerklePath,
    deferred::{DeferredError, Digest, PrecompileError, TRUE_DIGEST},
    field::PrimeField64,
    mast::SparseMastForest,
    program::{KernelDescriptor, MIN_STACK_DEPTH},
    utils::range,
};
use miden_mast_package::debug_info::DebugSourceNodeId;

use super::super::trace_state::{
    AdviceReplay, ExecutionContextReplay, MastForestResolutionReplay, MemoryReadsReplay,
    StackOverflowReplay, StackState, SystemState,
};
use crate::{
    AceError, BreakReason, ContextId, Continuation, MemoryError, ProcessorError, Stopper,
    continuation_stack::ContinuationStack,
    errors::OperationError,
    execution::{
        InternalBreakReason, ResolvedMastForest, execute_impl_noop_host, finish_emit_op_execution,
        finish_load_mast_forest_from_dyn_start, finish_load_mast_forest_from_external,
    },
    host::default::NoopHost,
    processor::{HasherInterface, MemoryInterface, Processor, StackInterface, SystemInterface},
    trace::{
        TraceGenerationError,
        chiplets::{AeadStreamInvocation, CircuitInvocation},
    },
    tracer::Tracer,
};

// REPLAY PROCESSOR
// ================================================================================================

/// A processor implementation used with [`CoreTraceGenerationTracer`] in
/// [`VmWitness::build_trace`](crate::VmWitness::build_trace). It replays an execution fragment for
/// a predetermined number of clock cycles.
///
/// This processor uses various "replay" structures to provide the necessary state during execution,
/// such as stack overflows, memory reads, advice provider values, hasher responses, execution
/// contexts, and MAST forest resolutions. The processor executes until it reaches the specified
/// maximum clock cycle, at which point it stops execution (due to the [`ReplayStopper`]).
///
/// The replay structures and initial system and stack state are built by the
/// [`crate::trace::execution_tracer::ExecutionTracer`] in conjunction with
/// [`crate::Processor::record_witness`].
#[derive(Debug)]
pub(crate) struct ReplayProcessor {
    pub system: SystemState,
    pub stack: StackState,
    pub stack_overflow_replay: StackOverflowReplay,
    pub execution_context_replay: ExecutionContextReplay,
    pub advice_replay: AdviceReplay,
    pub(super) memory_reads_replay: MemoryReadsReplay,
    pub(super) memory_accesses: Vec<MemoryAccess>,
    pub merkle_update_roots: VecDeque<Word>,
    pub mast_forest_resolution_replay: MastForestResolutionReplay,

    /// Per-fragment view of the trace replay's `mast_forest_store`. Used to resolve `usize`
    /// indices recorded in the replays back to [`Arc<SparseMastForest>`] handles
    /// during execution.
    pub mast_forest_store: Vec<Arc<SparseMastForest>>,

    /// The maximum number of field elements allowed on the operand stack in an active execution
    /// context.
    pub max_stack_depth: usize,

    /// The maximum clock cycle at which this processor should stop execution.
    pub maximum_clock: RowIndex,
}

impl ReplayProcessor {
    /// Creates a new instance of the [`ReplayProcessor`].
    ///
    /// The parameters are expected to be built by the
    /// [`crate::trace::execution_tracer::ExecutionTracer`] when used in conjunction with
    /// [`crate::Processor::record_witness`].
    pub fn new(
        initial_system: SystemState,
        initial_stack: StackState,
        stack_overflow_replay: StackOverflowReplay,
        execution_context_replay: ExecutionContextReplay,
        advice_replay: AdviceReplay,
        memory_reads_replay: MemoryReadsReplay,
        merkle_update_roots: VecDeque<Word>,
        mast_forest_resolution_replay: MastForestResolutionReplay,
        mast_forest_store: Vec<Arc<SparseMastForest>>,
        max_stack_depth: usize,
        num_clocks_to_execute: RowIndex,
    ) -> Self {
        let maximum_clock = initial_system.clk + num_clocks_to_execute.as_usize();

        Self {
            system: initial_system,
            stack: initial_stack,
            stack_overflow_replay,
            execution_context_replay,
            advice_replay,
            memory_reads_replay,
            memory_accesses: Vec::new(),
            merkle_update_roots,
            mast_forest_resolution_replay,
            mast_forest_store,
            max_stack_depth,
            maximum_clock,
        }
    }

    /// Replays the fragment, distinguishing malformed replay data from processor failures.
    pub fn execute<T>(
        &mut self,
        continuation_stack: &mut ContinuationStack<Arc<SparseMastForest>>,
        current_forest: &mut Arc<SparseMastForest>,
        kernel: &KernelDescriptor,
        tracer: &mut T,
    ) -> Result<(), TraceGenerationError>
    where
        T: Tracer<Processor = Self, Forest = Arc<SparseMastForest>>,
    {
        let host = &mut NoopHost;
        let stopper = &ReplayStopper;
        let mut package_debug_info = None;
        let mut inline_call_contexts = Vec::new();

        while let ControlFlow::Break(internal_break_reason) = execute_impl_noop_host(
            self,
            continuation_stack,
            current_forest,
            kernel,
            host,
            tracer,
            stopper,
            &mut package_debug_info,
            &mut inline_call_contexts,
        ) {
            let flow = match internal_break_reason {
                InternalBreakReason::User(break_reason) => ControlFlow::Break(break_reason),
                InternalBreakReason::Emit { op_idx, continuation, source_node_id } => {
                    // Host events already ran while recording the witness. Only finish the clock.
                    finish_emit_op_execution(
                        continuation,
                        source_node_id,
                        op_idx,
                        self,
                        continuation_stack,
                        current_forest,
                        tracer,
                        stopper,
                    )
                },
                InternalBreakReason::LoadMastForestFromDyn { source_node_id, .. } => {
                    let (root_id, new_forest_id) =
                        self.mast_forest_resolution_replay.replay_resolution()?;
                    let forest =
                        super::lookup_mast_forest(&self.mast_forest_store, new_forest_id)?.clone();
                    finish_load_mast_forest_from_dyn_start(
                        ResolvedMastForest {
                            root_id,
                            forest,
                            package_debug_info: None,
                            source_node_id: None,
                        },
                        source_node_id,
                        self,
                        current_forest,
                        &mut package_debug_info,
                        &inline_call_contexts,
                        continuation_stack,
                        tracer,
                        stopper,
                        host,
                    )
                },
                InternalBreakReason::LoadMastForestFromExternal { external_node_id, .. } => {
                    let (root_id, new_forest_id) =
                        self.mast_forest_resolution_replay.replay_resolution()?;
                    let forest =
                        super::lookup_mast_forest(&self.mast_forest_store, new_forest_id)?.clone();
                    finish_load_mast_forest_from_external(
                        ResolvedMastForest {
                            root_id,
                            forest,
                            package_debug_info: None,
                            source_node_id: None,
                        },
                        None,
                        (external_node_id, None),
                        current_forest,
                        &mut package_debug_info,
                        &mut inline_call_contexts,
                        continuation_stack,
                        tracer,
                        host,
                    )
                },
            };
            match flow {
                ControlFlow::Continue(()) => {},
                ControlFlow::Break(BreakReason::Err(error)) => {
                    return Err(error.into_kind().into());
                },
                ControlFlow::Break(BreakReason::ClockHook { error, .. }) => {
                    return Err(error.into());
                },
                // Reaching the fragment's stopping clock is successful replay.
                ControlFlow::Break(BreakReason::Stopped(_)) => return Ok(()),
            }
        }
        Ok(())
    }
}

impl SystemInterface for ReplayProcessor {
    fn caller_hash(&self) -> Word {
        self.system.fn_hash
    }

    fn clock(&self) -> RowIndex {
        self.system.clk
    }

    fn ctx(&self) -> ContextId {
        self.system.ctx
    }

    fn deferred_root(&self) -> Word {
        self.system.deferred_root
    }

    fn set_caller_hash(&mut self, caller_hash: Word) {
        self.system.fn_hash = caller_hash;
    }

    fn set_ctx(&mut self, ctx: ContextId) {
        self.system.ctx = ctx;
    }

    fn increment_clock(&mut self) {
        self.system.clk += 1_u32;
    }

    fn log_deferred_statement(
        &mut self,
        _statement_digest: Digest,
        expected_new_root: Word,
    ) -> Result<(), PrecompileError> {
        self.system.deferred_root = expected_new_root;
        Ok(())
    }

    fn clear_deferred(&mut self, expected_previous_root: Word) -> Result<(), PrecompileError> {
        let actual = self.system.deferred_root;
        if actual != expected_previous_root {
            return Err(PrecompileError::from(DeferredError::InvalidDeferredRootReset {
                expected: expected_previous_root,
                actual,
            }));
        }
        self.system.deferred_root = TRUE_DIGEST;
        Ok(())
    }

    fn save_call_state(&mut self) {
        // no-op for the replay processor: the system call state was already recorded by the
        // tracer into `execution_context_replay` during the original execution.
    }

    fn restore_call_state(&mut self) -> Result<(), OperationError> {
        let ctx_info = self.execution_context_replay.replay_execution_context()?;
        self.system.ctx = ctx_info.parent_ctx;
        self.system.fn_hash = ctx_info.parent_fn_hash;
        Ok(())
    }
}

#[inline(always)]
fn stack_word_start_idx(stack_len: usize, start_idx: usize) -> usize {
    stack_len - start_idx - WORD_SIZE
}

impl StackInterface for ReplayProcessor {
    fn top(&self) -> &[Felt] {
        &self.stack.stack_top
    }

    fn get(&self, idx: usize) -> Felt {
        debug_assert!(idx < MIN_STACK_DEPTH);
        self.stack.stack_top[MIN_STACK_DEPTH - idx - 1]
    }

    fn get_mut(&mut self, idx: usize) -> &mut Felt {
        debug_assert!(idx < MIN_STACK_DEPTH);

        &mut self.stack.stack_top[MIN_STACK_DEPTH - idx - 1]
    }

    fn get_word(&self, start_idx: usize) -> Word {
        debug_assert!(start_idx + WORD_SIZE <= MIN_STACK_DEPTH);

        let word_start_idx = stack_word_start_idx(MIN_STACK_DEPTH, start_idx);
        let mut result: [Felt; WORD_SIZE] =
            self.top()[range(word_start_idx, WORD_SIZE)].try_into().unwrap();
        // Reverse so top of stack (idx 0) goes to word[0]
        result.reverse();
        result.into()
    }

    fn depth(&self) -> u32 {
        (MIN_STACK_DEPTH + self.stack.num_overflow_elements_in_current_ctx()) as u32
    }

    fn set(&mut self, idx: usize, element: Felt) {
        *self.get_mut(idx) = element;
    }

    fn set_word(&mut self, start_idx: usize, word: &Word) {
        debug_assert!(start_idx + WORD_SIZE <= MIN_STACK_DEPTH);
        let word_start_idx = stack_word_start_idx(MIN_STACK_DEPTH, start_idx);

        // Reverse so word[0] ends up at the top of stack (highest internal index)
        let mut source: [Felt; WORD_SIZE] = (*word).into();
        source.reverse();

        let word_on_stack = &mut self.stack.stack_top[range(word_start_idx, WORD_SIZE)];
        word_on_stack.copy_from_slice(&source);
    }

    fn swap(&mut self, idx1: usize, idx2: usize) {
        let a = self.get(idx1);
        let b = self.get(idx2);
        self.set(idx1, b);
        self.set(idx2, a);
    }

    fn swapw_nth(&mut self, n: usize) {
        // For example, for n=3, the stack words and variables look like:
        //    3     2     1     0
        // | ... | ... | ... | ... |
        // ^                 ^
        // nth_word       top_word
        let (rest_of_stack, top_word) =
            self.stack.stack_top.split_at_mut(MIN_STACK_DEPTH - WORD_SIZE);
        let (_, nth_word) = rest_of_stack.split_at_mut(rest_of_stack.len() - n * WORD_SIZE);

        nth_word[0..WORD_SIZE].swap_with_slice(&mut top_word[0..WORD_SIZE]);
    }

    fn rotate_left(&mut self, n: usize) {
        let rotation_bot_index = MIN_STACK_DEPTH - n;
        let new_stack_top_element = self.stack.stack_top[rotation_bot_index];

        // shift the top n elements down by 1, starting from the bottom of the rotation.
        for i in 0..n - 1 {
            self.stack.stack_top[rotation_bot_index + i] =
                self.stack.stack_top[rotation_bot_index + i + 1];
        }

        // Set the top element (which comes from the bottom of the rotation).
        self.set(0, new_stack_top_element);
    }

    fn rotate_right(&mut self, n: usize) {
        let rotation_bot_index = MIN_STACK_DEPTH - n;
        let new_stack_bot_element = self.stack.stack_top[MIN_STACK_DEPTH - 1];

        // shift the top n elements up by 1, starting from the top of the rotation.
        for i in 1..n {
            self.stack.stack_top[MIN_STACK_DEPTH - i] =
                self.stack.stack_top[MIN_STACK_DEPTH - i - 1];
        }

        // Set the bot element (which comes from the top of the rotation).
        self.stack.stack_top[rotation_bot_index] = new_stack_bot_element;
    }

    fn increment_size(&mut self) -> Result<(), ProcessorError> {
        const SENTINEL_VALUE: Felt = Felt::new_unchecked(Felt::ORDER_U64 - 1);

        let depth = self.depth() as usize + 1;
        let max = self.max_stack_depth;
        if depth > max {
            return Err(ProcessorError::StackDepthLimitExceeded { depth, max });
        }

        // push the last element on the overflow table
        {
            let last_element = self.get(MIN_STACK_DEPTH - 1);
            self.stack
                .push_overflow(last_element, self.clock(), &mut self.stack_overflow_replay);
        }

        // Shift all other elements down
        for write_idx in (1..MIN_STACK_DEPTH).rev() {
            let read_idx = write_idx - 1;
            self.set(write_idx, self.get(read_idx));
        }

        // Set the top element to SENTINEL_VALUE to help in debugging. Per the method docs, this
        // value will be overwritten
        self.set(0, SENTINEL_VALUE);

        Ok(())
    }

    fn decrement_size(&mut self) -> Result<(), OperationError> {
        // Shift all other elements up
        for write_idx in 0..(MIN_STACK_DEPTH - 1) {
            let read_idx = write_idx + 1;
            self.set(write_idx, self.get(read_idx));
        }

        // Pop the last element from the overflow table
        if let Some(last_element) = self.stack.pop_overflow(&mut self.stack_overflow_replay)? {
            // Write the last element to the bottom of the stack
            self.set(MIN_STACK_DEPTH - 1, last_element);
        } else {
            // If overflow table is empty, set the bottom element to zero
            self.set(MIN_STACK_DEPTH - 1, ZERO);
        }

        Ok(())
    }

    fn start_context(&mut self) {
        self.stack.start_context();
    }

    fn restore_context(&mut self) -> Result<(), OperationError> {
        self.stack.restore_context(&mut self.stack_overflow_replay)
    }
}

/// Operations emitted in execution order by a single fragment. Reads carry the values
/// consumed by the core so the memory chiplet can check them against preceding writes.
#[derive(Debug)]
pub(super) enum MemoryAccess {
    ReadElement(Felt, Felt, ContextId, RowIndex),
    WriteElement(Felt, Felt, ContextId, RowIndex),
    ReadWord(Felt, Word, ContextId, RowIndex),
    WriteWord(Felt, Word, ContextId, RowIndex),
    EvalCircuit(CircuitInvocation),
    // Keep the 16 keystream lanes out of ordinary memory access records.
    AeadStream(Box<AeadStreamInvocation>),
}

impl MemoryInterface for ReplayProcessor {
    fn read_element(&mut self, ctx: ContextId, addr: Felt) -> Result<Felt, MemoryError> {
        let value = self.memory_reads_replay.elements_read.pop_front().ok_or_else(|| {
            MemoryError::MemoryReadFailed("memory elements replay is empty".into())
        })?;
        self.memory_accesses
            .push(MemoryAccess::ReadElement(addr, value, ctx, self.system.clk));
        Ok(value)
    }

    fn read_word(
        &mut self,
        ctx: ContextId,
        addr: Felt,
        clk: RowIndex,
    ) -> Result<Word, MemoryError> {
        let word =
            self.memory_reads_replay.words_read.pop_front().ok_or_else(|| {
                MemoryError::MemoryReadFailed("memory words replay is empty".into())
            })?;
        self.memory_accesses.push(MemoryAccess::ReadWord(addr, word, ctx, clk));
        Ok(word)
    }

    fn write_element(
        &mut self,
        ctx: ContextId,
        addr: Felt,
        value: Felt,
    ) -> Result<(), MemoryError> {
        self.memory_accesses
            .push(MemoryAccess::WriteElement(addr, value, ctx, self.system.clk));
        Ok(())
    }

    fn write_word(
        &mut self,
        ctx: ContextId,
        addr: Felt,
        clk: RowIndex,
        word: Word,
    ) -> Result<(), MemoryError> {
        self.memory_accesses.push(MemoryAccess::WriteWord(addr, word, ctx, clk));
        Ok(())
    }

    fn aead_stream(&mut self, invocation: AeadStreamInvocation) -> Result<(), MemoryError> {
        self.memory_accesses.push(MemoryAccess::AeadStream(Box::new(invocation)));
        Ok(())
    }
}

// The ordered hasher pass checks the paths and roots while emitting their trace rows.
impl HasherInterface for ReplayProcessor {
    fn verify_merkle_root(
        &mut self,
        _: Word,
        _: Word,
        _: Option<&MerklePath>,
        _: Felt,
        _: impl FnOnce() -> OperationError,
    ) -> Result<(), OperationError> {
        Ok(())
    }

    fn update_merkle_root(
        &mut self,
        _: Word,
        _: Word,
        _: Word,
        _: Option<&MerklePath>,
        _: Felt,
        _: impl FnOnce() -> OperationError,
    ) -> Result<Word, OperationError> {
        self.merkle_update_roots
            .pop_front()
            .ok_or(OperationError::Internal("missing Merkle update root"))
    }
}

impl Processor for ReplayProcessor {
    type System = Self;
    type Stack = Self;
    type AdviceProvider = AdviceReplay;
    type Memory = Self;
    type Hasher = Self;

    fn stack(&self) -> &Self::Stack {
        self
    }

    fn stack_mut(&mut self) -> &mut Self::Stack {
        self
    }

    fn system(&self) -> &Self::System {
        self
    }

    fn system_mut(&mut self) -> &mut Self::System {
        self
    }

    fn advice_provider(&self) -> &Self::AdviceProvider {
        &self.advice_replay
    }

    fn advice_provider_mut(&mut self) -> &mut Self::AdviceProvider {
        &mut self.advice_replay
    }

    fn memory_mut(&mut self) -> &mut Self::Memory {
        self
    }

    fn hasher(&mut self) -> &mut Self::Hasher {
        self
    }

    fn eval_circuit(&mut self, invocation: CircuitInvocation) -> Result<(), AceError> {
        self.memory_accesses.push(MemoryAccess::EvalCircuit(invocation));
        Ok(())
    }
}

// REPLAY STOPPER
// ================================================================================================

/// A stopper implementation used with the [`ReplayProcessor`] to stop execution when the end of the
/// fragment is reached.
#[derive(Debug)]
pub(crate) struct ReplayStopper;

impl Stopper for ReplayStopper {
    type Processor = ReplayProcessor;
    type Forest = Arc<SparseMastForest>;

    fn should_stop(
        &self,
        processor: &ReplayProcessor,
        _continuation_stack: &ContinuationStack<Arc<SparseMastForest>>,
        continuation_after_stop: impl FnOnce() -> Option<(
            Continuation<Arc<SparseMastForest>>,
            Option<DebugSourceNodeId>,
        )>,
    ) -> ControlFlow<BreakReason<Arc<SparseMastForest>>> {
        if processor.system().clock() >= processor.maximum_clock {
            ControlFlow::Break(BreakReason::Stopped(continuation_after_stop()))
        } else {
            ControlFlow::Continue(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::trace_state::{
        AdviceReplay, ExecutionContextReplay, MastForestResolutionReplay, MemoryReadsReplay,
        StackOverflowReplay, StackState, SystemState,
    };

    fn build_replay_processor() -> ReplayProcessor {
        let system = SystemState {
            clk: 0_u32.into(),
            ctx: ContextId::root(),
            fn_hash: Word::default(),
            deferred_root: Word::default(),
        };
        let stack = StackState::new([ZERO; MIN_STACK_DEPTH], MIN_STACK_DEPTH, ZERO);

        ReplayProcessor::new(
            system,
            stack,
            StackOverflowReplay::default(),
            ExecutionContextReplay::default(),
            AdviceReplay::default(),
            MemoryReadsReplay::default(),
            VecDeque::new(),
            MastForestResolutionReplay::default(),
            Vec::new(),
            MIN_STACK_DEPTH,
            1_u32.into(),
        )
    }

    #[test]
    fn stack_set_word_allows_max_start_idx() {
        let mut processor = build_replay_processor();
        let start_idx = MIN_STACK_DEPTH - WORD_SIZE;
        let word = Word::from([
            Felt::new_unchecked(1),
            Felt::new_unchecked(2),
            Felt::new_unchecked(3),
            Felt::new_unchecked(4),
        ]);

        processor.set_word(start_idx, &word);

        assert_eq!(processor.get_word(start_idx), word);
    }

    #[test]
    fn native_clear_deferred_checks_expected_previous_root() {
        let mut processor = build_replay_processor();
        let root = Word::new([1, 2, 3, 4].map(Felt::from_u32));
        processor.system.deferred_root = root;

        // Exercise the independent replay check without the opcode's context check.
        assert!(matches!(
            processor.clear_deferred(TRUE_DIGEST),
            Err(PrecompileError::Other(
                DeferredError::InvalidDeferredRootReset { expected, actual }
            )) if expected == TRUE_DIGEST && actual == root
        ));
        assert_eq!(processor.system.deferred_root, root);
        processor.clear_deferred(root).unwrap();
        assert_eq!(processor.system.deferred_root, TRUE_DIGEST);
    }
}
