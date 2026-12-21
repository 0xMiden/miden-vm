use alloc::{format, string::ToString};

use miden_core::{
    deferred::{Digest, TRUE_DIGEST},
    program::{ExecutionClaim, ProgramInfo, StackInputs, StackOutputs},
    serde::{
        BudgetedReader, ByteReader, ByteWriter, Deserializable, DeserializationError, Serializable,
        SliceReader,
    },
};

use crate::{ExecutionOutput, advice::AdviceProvider};

pub(crate) mod utils;
use utils::ChipletTraceFragment;

pub mod chiplets;
pub(crate) mod execution_tracer;

mod block_stack;
mod errors;
mod parallel;
mod range;
mod stack;
mod trace_state;

#[cfg(test)]
mod tests;

// RE-EXPORTS
// ================================================================================================

pub use errors::TraceGenerationError;
pub(crate) use execution_tracer::TraceReplay;
pub use miden_air_definitions::vm::{
    ChipletsLengths, TraceLenSummary, TraceLenSummaryError, VmTrace,
    trace::{MIN_TRACE_LEN, RowIndex},
};
pub use miden_core::deferred::PrecompileWitness;
pub use parallel::CORE_TRACE_WIDTH;

/// The VM relation's trace-building memory model and caller-selected byte limit.
pub type VmTraceBudget =
    miden_stark::memory::ProvingBudget<{ miden_air_definitions::vm::MIDEN_AIR_COUNT }>;

/// Complete in-memory witness produced by a traced program execution.
///
/// The processor constructs its VM witness and optional singleton precompile witness from the same
/// execution output, so they retain the same deferred root. The aggregate may contain private and
/// potentially large prover data. Its binary form is trusted replay data: sparse MAST node and
/// digest maps inside the trace replay are not checked against a source `MastForest` commitment;
/// see <https://github.com/0xMiden/miden-vm/issues/3303>.
#[derive(Debug)]
pub struct ExecutionWitness {
    vm: VmWitness,
    precompile: Option<PrecompileWitness>,
}

impl ExecutionWitness {
    pub(crate) fn from_execution(
        program_info: ProgramInfo,
        stack_inputs: StackInputs,
        execution_output: ExecutionOutput,
        trace: TraceReplay,
    ) -> (Self, AdviceProvider) {
        let ExecutionOutput {
            stack: stack_outputs,
            advice,
            memory: _,
            precompile_root,
            precompile_witness: precompile,
        } = execution_output;
        let vm = VmWitness {
            program_info,
            stack_inputs,
            stack_outputs,
            trace,
            precompile_root,
        };

        (Self { vm, precompile }, advice)
    }

    /// Returns the public claim associated with this witness.
    pub fn claim(&self) -> ExecutionClaim {
        self.vm.claim()
    }

    /// Returns whether this witness contains precompile work.
    pub const fn has_precompiles(&self) -> bool {
        self.precompile.is_some()
    }

    /// Consumes this witness and returns its supported low-level proving components.
    ///
    /// The [`VmWitness`] can materialize a VM trace with [`VmWitness::build_trace`]. The optional
    /// [`PrecompileWitness`] is present only when execution authenticated deferred precompile work.
    pub fn into_parts(self) -> (VmWitness, Option<PrecompileWitness>) {
        (self.vm, self.precompile)
    }

    /// Decodes one execution witness from a potentially adversarial byte slice.
    ///
    /// The reader applies an input-proportional limit to byte consumption and collection
    /// preallocation, checks available sparse node hashes, and rejects trailing bytes.
    /// They do not prove that the sparse MAST replay is a subset of a particular source forest
    /// because the witness wire does not carry such a proof.
    ///
    /// Use [`Self::read_from_bytes_trusted`] for bytes retained inside a trusted prover system.
    #[track_caller]
    pub fn read_from_bytes(bytes: &[u8]) -> Result<Self, DeserializationError> {
        let budget = bytes.len().saturating_mul(EXECUTION_WITNESS_BYTE_READ_BUDGET_MULTIPLIER);
        let mut reader = BudgetedReader::new(SliceReader::new(bytes), budget);
        let witness = <Self as Deserializable>::read_from(&mut reader)?;

        if reader.has_more_bytes() {
            return Err(DeserializationError::InvalidValue(
                "extra bytes after execution witness payload".into(),
            ));
        }
        Ok(witness)
    }

    /// Decodes execution witness bytes retained inside a trusted prover system.
    ///
    /// This preserves the original permissive byte-slice behavior. It trusts sparse MAST replay
    /// hashes, accepts trailing bytes, and uses a replay-sized byte budget. Use
    /// [`Self::read_from_bytes`] for bytes received across a trust boundary.
    #[track_caller]
    pub fn read_from_bytes_trusted(bytes: &[u8]) -> Result<Self, DeserializationError> {
        let budget = bytes.len().saturating_mul(EXECUTION_WITNESS_BYTE_READ_BUDGET_MULTIPLIER);
        let mut reader = BudgetedReader::new(SliceReader::new(bytes), budget);
        Self::read_from_inner(&mut reader)
    }
}

/// Covers nested replay length checks while keeping untrusted work proportional to input size.
const EXECUTION_WITNESS_BYTE_READ_BUDGET_MULTIPLIER: usize = 4;

/// Current wire format version for [`ExecutionWitness`] serialization.
///
/// The version is written as the first byte of every serialized witness. Deserialization only
/// accepts this exact value; older formats are intentionally unsupported.
const EXECUTION_WITNESS_WIRE_VERSION: u8 = 3;

impl Serializable for ExecutionWitness {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        EXECUTION_WITNESS_WIRE_VERSION.write_into(target);
        self.vm.write_into(target);
        match &self.precompile {
            Some(precompile) => {
                target.write_u8(1);
                precompile.write_into(target);
            },
            None => target.write_u8(0),
        }
    }
}

impl Deserializable for ExecutionWitness {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let witness = Self::read_from_inner(source)?;
        for forest in &witness.vm.trace.mast_forest_store {
            forest
                .validate()
                .map_err(|error| DeserializationError::InvalidValue(error.to_string()))?;
        }
        Ok(witness)
    }

    fn read_from_bytes(bytes: &[u8]) -> Result<Self, DeserializationError> {
        ExecutionWitness::read_from_bytes(bytes)
    }
}

impl ExecutionWitness {
    fn read_from_inner<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let version = u8::read_from(source)?;
        if version != EXECUTION_WITNESS_WIRE_VERSION {
            return Err(DeserializationError::InvalidValue(format!(
                "unsupported execution witness wire version {version} (expected \
                 {EXECUTION_WITNESS_WIRE_VERSION})"
            )));
        }
        let vm = VmWitness::read_from(source)?;
        let precompile = match source.read_u8()? {
            0 => {
                if vm.precompile_root != TRUE_DIGEST {
                    return Err(DeserializationError::InvalidValue(
                        "VM witness claims deferred work but no precompile witness is present"
                            .into(),
                    ));
                }
                None
            },
            1 => {
                let witness = PrecompileWitness::read_from(source)?;
                if vm.precompile_root == TRUE_DIGEST {
                    return Err(DeserializationError::InvalidValue(
                        "VM witness carries a precompile witness for an empty deferred root".into(),
                    ));
                }
                Some(witness)
            },
            tag => {
                return Err(DeserializationError::InvalidValue(format!(
                    "invalid precompile witness option tag {tag}"
                )));
            },
        };
        Ok(Self { vm, precompile })
    }
}

/// Witness required to materialize and prove a VM execution trace.
///
/// This potentially large value contains private replay data and is consumed by trace-building and
/// proving operations. Its binary form is trusted replay data: sparse MAST node and digest maps
/// inside the trace replay are not checked against a source `MastForest` commitment; see
/// <https://github.com/0xMiden/miden-vm/issues/3303>.
///
/// Its direct [`Serializable`] encoding is an unversioned implementation detail. Use the
/// versioned [`ExecutionWitness`] envelope for transport or persistence.
#[derive(Debug)]
pub struct VmWitness {
    program_info: ProgramInfo,
    stack_inputs: StackInputs,
    stack_outputs: StackOutputs,
    trace: TraceReplay,
    precompile_root: Digest,
}

impl VmWitness {
    /// Returns the public claim associated with this witness.
    pub fn claim(&self) -> ExecutionClaim {
        ExecutionClaim::from_program_info(
            self.program_info.clone(),
            self.stack_inputs,
            self.stack_outputs,
        )
    }

    /// Returns whether this witness authenticates deferred precompile work.
    pub fn has_precompiles(&self) -> bool {
        self.precompile_root != TRUE_DIGEST
    }

    /// Returns the deferred root authenticated by the replayed VM execution.
    pub fn precompile_root(&self) -> Digest {
        self.precompile_root
    }

    /// Returns the replay data captured during execution.
    #[cfg(any(test, feature = "testing"))]
    #[cfg_attr(all(feature = "testing", not(test)), expect(dead_code))]
    fn trace_replay(&self) -> &TraceReplay {
        &self.trace
    }

    // Kept for tests that force invalid replay data without widening the public API.
    #[cfg(any(test, feature = "testing"))]
    #[cfg_attr(all(feature = "testing", not(test)), expect(dead_code))]
    fn trace_replay_mut(&mut self) -> &mut TraceReplay {
        &mut self.trace
    }
}

impl Serializable for VmWitness {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        self.program_info.write_into(target);
        self.stack_inputs.write_into(target);
        self.stack_outputs.write_into(target);
        self.trace.write_into(target);
        self.precompile_root.write_into(target);
    }
}

impl Deserializable for VmWitness {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        Ok(Self {
            program_info: ProgramInfo::read_from(source)?,
            stack_inputs: StackInputs::read_from(source)?,
            stack_outputs: StackOutputs::read_from(source)?,
            trace: TraceReplay::read_from(source)?,
            precompile_root: Digest::read_from(source)?,
        })
    }
}

#[cfg(test)]
mod wire_tests {
    use miden_assembly::Assembler;
    use miden_core::{
        Felt,
        deferred::TRUE_DIGEST,
        mast::{BasicBlockNodeBuilder, JoinNodeBuilder, MastForest, MastNodeId},
        operations::Operation,
        program::{Program, StackInputs},
        serde::Serializable,
    };
    use rstest::rstest;

    use super::{
        TraceGenerationError,
        trace_state::{AeadStreamReplayEntry, BitwiseOp, BitwiseReplayEntry},
    };
    use crate::{DefaultHost, ExecutionWitness, Processor, ProcessorError};

    fn execution_witness(source: &str) -> ExecutionWitness {
        let program = Assembler::default()
            .assemble_program("program", source)
            .expect("program should compile")
            .unwrap_program();
        let mut host = DefaultHost::default();
        Processor::new(&program)
            .record_witness()
            .run_sync(&mut host)
            .map(|output| output.witness)
            .expect("execution should produce a witness")
    }

    fn deferred_witness() -> ExecutionWitness {
        execution_witness("begin log_deferred end")
    }

    fn deferred_witness_bytes() -> alloc::vec::Vec<u8> {
        deferred_witness().to_bytes()
    }

    #[test]
    fn witness_reports_precompile_state() {
        let plain = execution_witness("begin push.1 drop end");
        assert!(!plain.has_precompiles());

        let deferred = execution_witness("begin log_deferred end");
        assert!(deferred.has_precompiles());
    }

    fn aead_stream_witness() -> ExecutionWitness {
        let mut mast_forest = MastForest::new();
        let basic_block_id = BasicBlockNodeBuilder::new(vec![Operation::CryptoStream])
            .add_to_forest(&mut mast_forest)
            .unwrap();
        mast_forest.make_root(basic_block_id);
        let program = Program::new(mast_forest.into(), basic_block_id);

        let stack = [
            1, 2, 3, 4, // K_CTR
            0, // counter
            0, // src_ptr
            8, // dst_ptr
            1, // remaining
            0, 0, 0, 0, 0, 0, 0, 0, // tail
        ]
        .map(Felt::new_unchecked);
        let mut host = DefaultHost::default();
        Processor::new(&program)
            .with_stack_inputs(StackInputs::new(&stack).unwrap())
            .record_witness()
            .run_sync(&mut host)
            .map(|output| output.witness)
            .expect("AEAD stream execution should produce a witness")
    }

    #[test]
    fn witness_wire_rejects_unsupported_version() {
        let mut bytes = deferred_witness_bytes();
        assert!(ExecutionWitness::read_from_bytes(&bytes).is_ok());
        assert_eq!(bytes[0], 3);

        for version in 0..=u8::MAX {
            if version == super::EXECUTION_WITNESS_WIRE_VERSION {
                continue;
            }
            bytes[0] = version;
            let err = ExecutionWitness::read_from_bytes(&bytes)
                .expect_err("unsupported witness format must be rejected");
            assert!(format!("{err:?}").contains("unsupported execution witness wire version"));
        }
    }

    #[test]
    fn witness_wire_rejects_trailing_bytes() {
        let mut bytes = deferred_witness_bytes();
        bytes.push(0);

        let err = ExecutionWitness::read_from_bytes(&bytes)
            .expect_err("witness payload with trailing bytes should be rejected");
        assert!(
            format!("{err:?}").contains("extra bytes after execution witness payload"),
            "unexpected error: {err:?}"
        );

        assert!(
            ExecutionWitness::read_from_bytes_trusted(&bytes).is_ok(),
            "the explicit trusted reader should preserve the old permissive behavior"
        );
    }

    #[test]
    fn witness_reader_checks_sparse_hashes_and_preserves_trusted_path() {
        use miden_core::{Word, mast::SparseMastForest, serde::ByteReader};

        let mut witness = execution_witness("begin push.1 drop end");
        let forest = &mut witness.vm.trace.mast_forest_store[0];
        let mut sparse_bytes = forest.to_bytes();
        let mut reader = std::io::Cursor::new(sparse_bytes.as_slice());
        let root_count = reader.read_usize().unwrap();
        for _ in 0..root_count {
            reader.read_u32().unwrap();
        }
        assert!(reader.read_usize().unwrap() > 0);
        reader.read_u32().unwrap();
        reader.read_u8().unwrap();
        let hash_offset = reader.position() as usize;
        sparse_bytes[hash_offset..hash_offset + Word::SERIALIZED_SIZE]
            .copy_from_slice(&Word::default().to_bytes());
        *forest = alloc::sync::Arc::new(
            SparseMastForest::read_from_bytes_trusted(&sparse_bytes).unwrap(),
        );

        let bytes = witness.to_bytes();
        assert!(ExecutionWitness::read_from_bytes(&bytes).is_err());
        assert!(
            <ExecutionWitness as super::Deserializable>::read_from(&mut std::io::Cursor::new(
                &bytes
            ),)
            .is_err()
        );
        assert!(ExecutionWitness::read_from_bytes_trusted(&bytes).is_ok());
    }

    #[test]
    fn witness_wire_accepts_large_minimally_encoded_continuation_stack() {
        let mut witness = deferred_witness();
        let continuation = &mut witness
            .vm
            .trace_replay_mut()
            .core_trace_contexts
            .first_mut()
            .expect("witness should contain a trace fragment")
            .continuation;
        for _ in 0..4096 {
            continuation.push_start_node(MastNodeId::from(0));
        }

        let bytes = witness.to_bytes();
        let restored = ExecutionWitness::read_from_bytes(&bytes)
            .expect("valid witness should fit its input-proportional allocation budget");

        assert_eq!(restored.to_bytes(), bytes);
    }

    #[test]
    fn memory_replay_checks_reads_against_writes_across_fragments() {
        let program = Assembler::default()
            .assemble_program(
                "memory",
                "begin push.7 mem_store.0 mem_load.0 drop
                   push.9 mem_store.0 padw mem_loadw_be.0 dropw end",
            )
            .unwrap()
            .unwrap_program();
        let options = crate::ExecutionOptions::default().with_core_trace_fragment_size(1).unwrap();
        let halted = Processor::new(&program)
            .with_options(options)
            .record_witness()
            .start()
            .unwrap()
            .run_to_completion_sync(&mut DefaultHost::default())
            .unwrap();
        let estimated = halted.trace_len_upper_bound().unwrap().chiplets();
        // The assembler also initializes the frame pointer with a store.
        assert_eq!(estimated.memory_chiplet_len(), 5);
        let bytes = halted.finish().unwrap().witness.to_bytes();
        let restore = || ExecutionWitness::read_from_bytes(&bytes).unwrap().into_parts().0;
        let budget = miden_vm_stark::memory::default_budget();
        let trace = restore().build_trace(&budget).unwrap();
        assert_eq!(estimated, trace.trace_len_summary().chiplets());
        miden_vm_stark::debug::check_constraints(&trace);

        let rejects = |vm: crate::VmWitness, reason| {
            let error = vm.build_trace(&budget).unwrap_err();
            assert!(
                matches!(error, TraceGenerationError::InvalidReplay(msg) if msg == reason),
                "{error}"
            );
        };
        let mut vm = restore();
        *vm.trace
            .core_trace_contexts
            .iter_mut()
            .find_map(|c| c.replay.memory_reads.elements_read.front_mut())
            .unwrap() = Felt::from_u32(9);
        rejects(vm, "memory element replay mismatch");

        let mut vm = restore();
        vm.trace
            .core_trace_contexts
            .iter_mut()
            .find_map(|c| c.replay.memory_reads.words_read.front_mut())
            .unwrap()[0] = Felt::from_u32(7);
        rejects(vm, "memory word replay mismatch");

        let mut vm = restore();
        vm.trace.core_trace_contexts[0]
            .replay
            .memory_reads
            .elements_read
            .push_back(Felt::from_u32(7));
        rejects(vm, "unused memory reads in fragment");

        let mut vm = restore();
        vm.trace.core_trace_contexts[1].state.system.clk = 0_u32.into();
        rejects(vm, "inconsistent fragment clock");
    }

    #[test]
    fn ace_reconstructs_reads_at_each_clock_after_witness_round_trip() {
        // The first circuit checks x - y = 0. The second checks x - x = 0 with different
        // inputs at the same addresses. Both instructions and inputs are overwritten again.
        let xy = 5 + (4_u64 << 30);
        let xx = 5 + (5_u64 << 30);
        let source = format!(
            "begin
            push.7 mem_store.0 push.7 mem_store.2
            push.{xy}.{xy}.{xy}.{xy}.4 mem_storew_be dropw
            push.4.2.0 eval_circuit drop drop drop
            push.9 mem_store.0
            push.{xx}.{xx}.{xx}.{xx}.4 mem_storew_be dropw
            push.4.2.0 eval_circuit drop drop drop
            push.11 mem_store.0 push.0 mem_store.7
        end"
        );
        let program =
            Assembler::default().assemble_program("ace", source).unwrap().unwrap_program();
        let options = crate::ExecutionOptions::default().with_core_trace_fragment_size(8).unwrap();
        let halted = Processor::new(&program)
            .with_options(options)
            .record_witness()
            .start()
            .unwrap()
            .run_to_completion_sync(&mut DefaultHost::default())
            .unwrap();
        let estimated = halted.trace_len_upper_bound().unwrap().chiplets();
        assert_eq!(estimated.ace_chiplet_len(), 10);
        let witness = halted.finish().unwrap().witness;
        assert!(
            witness
                .vm
                .trace
                .core_trace_contexts
                .iter()
                .all(|fragment| fragment.replay.memory_reads.is_empty())
        );
        let bytes = witness.to_bytes();
        let (vm, _) = ExecutionWitness::read_from_bytes(&bytes).unwrap().into_parts();
        let trace = vm.build_trace(&miden_vm_stark::memory::default_budget()).unwrap();
        assert_eq!(estimated, trace.trace_len_summary().chiplets());
        let start = estimated.hash_chiplet_len()
            + estimated.bitwise_chiplet_len()
            + estimated.memory_chiplet_len();
        for (row, x) in [(start, 7), (start + 5, 9)] {
            let read = trace.main_trace().chiplet_cols(row.into()).ace_cols();
            assert_eq!(read.v_0.0, Felt::from_u32(x));
        }
        miden_vm_stark::debug::check_constraints(&trace);
    }

    #[rstest]
    #[case::nonzero(5 + (4_u64 << 30), "circuit does not evaluate to zero")]
    #[case::unresolved(0, "failed to read from the wiring bus")]
    #[case::invalid_opcode(3_u64 << 60, "failed to decode instruction")]
    #[case::out_of_range(1_u64 << 29, "failed to read from the wiring bus")]
    fn ace_rejects_invalid_circuits_in_execution_and_replay(
        #[case] gate: u64,
        #[case] message: &str,
    ) {
        let program = Assembler::default()
            .assemble_program("ace", "begin push.1 mem_store.0 push.4 mem_storew_be dropw push.4.2.0 eval_circuit drop drop drop end")
            .unwrap()
            .unwrap_program();
        let inputs = |gate| StackInputs::new(&[Felt::new_unchecked(gate); 4]).unwrap();
        let mut host = DefaultHost::default();
        let invalid = || Processor::new(&program).with_stack_inputs(inputs(gate));
        let error = invalid().execute().run_sync(&mut host).unwrap_err();
        assert!(matches!(error.kind(), ProcessorError::Ace(e) if e.0 == message));
        let error = invalid().record_witness().run_sync(&mut host).unwrap_err();
        assert!(matches!(error.kind(), ProcessorError::Ace(e) if e.0 == message));

        // Record a valid x - x circuit, then corrupt the word that the first fragment
        // writes to memory. Trace construction must check the reconstructed circuit.
        let valid = 5 + (5_u64 << 30);
        let mut witness = Processor::new(&program)
            .with_stack_inputs(inputs(valid))
            .record_witness()
            .run_sync(&mut host)
            .unwrap()
            .witness;
        let stack = &mut witness.vm.trace.core_trace_contexts[0].state.stack;
        stack.stack_top[12..].fill(Felt::new_unchecked(gate));
        let error = witness
            .into_parts()
            .0
            .build_trace(&miden_vm_stark::memory::default_budget())
            .unwrap_err();
        assert!(
            matches!(error, TraceGenerationError::Replay(ProcessorError::Ace(e)) if e.0 == message)
        );
    }

    #[test]
    fn compression_replay_crosses_fragments_and_memoized_blocks() {
        // Visit the same multi-batch block twice to interleave memoized controller rows,
        // RESPAN and both kinds of packed compression across fragment boundaries.
        let mut forest = MastForest::new();
        let mut ops = vec![Operation::Compress; 80];
        ops.push(Operation::LogDeferred);
        let block = BasicBlockNodeBuilder::new(ops).add_to_forest(&mut forest).unwrap();
        let root = JoinNodeBuilder::new([block, block]).add_to_forest(&mut forest).unwrap();
        forest.make_root(root);
        let program = Program::new(forest.into(), root);
        let options = crate::ExecutionOptions::default().with_core_trace_fragment_size(8).unwrap();
        let witness = Processor::new(&program)
            .with_options(options)
            .record_witness()
            .run_sync(&mut DefaultHost::default())
            .unwrap()
            .witness;
        let bytes = witness.to_bytes();
        let (vm, _) = ExecutionWitness::read_from_bytes(&bytes).unwrap().into_parts();
        let budget = miden_vm_stark::memory::default_budget();
        let trace = vm.build_trace(&budget).unwrap();
        assert_eq!(trace.stack_outputs(), witness.claim().stack_outputs());
        miden_vm_stark::debug::check_constraints(&trace);

        let (mut vm, _) = witness.into_parts();
        vm.trace.core_trace_contexts[1].replay.controller_rows += 1;
        assert!(matches!(
            vm.build_trace(&budget),
            Err(TraceGenerationError::InvalidReplay("inconsistent fragment controller offset"))
        ));
    }

    #[test]
    fn aead_stream_witness_round_trip_builds_valid_trace() {
        let witness = aead_stream_witness();
        let bytes = witness.to_bytes();
        let claim = witness.claim();
        let restored =
            ExecutionWitness::read_from_bytes(&bytes).expect("witness should round trip");
        assert_eq!(restored.claim(), claim);
        assert_eq!(restored.to_bytes(), bytes);
        let (restored_vm, restored_precompile) = restored.into_parts();
        assert!(restored_precompile.is_none());
        let restored_trace = restored_vm
            .build_trace(&miden_vm_stark::memory::default_budget())
            .expect("restored trace should build");

        assert_eq!(restored_trace.stack_outputs(), claim.stack_outputs());
        miden_vm_stark::debug::check_constraints(&restored_trace);
    }

    #[test]
    fn replay_rejects_inconsistent_duplicate_aead_reads() {
        let (mut vm, _) = aead_stream_witness().into_parts();
        vm.trace.core_trace_contexts[0].replay.memory_reads.words_read[1][0] = Felt::from_u32(1);
        let error = vm.build_trace(&miden_vm_stark::memory::default_budget()).unwrap_err();
        assert!(format!("{error}").contains("inconsistent AEAD source reads"), "{error}");
    }

    #[rstest]
    #[case::keystream_not_u32(
        |entry: &mut AeadStreamReplayEntry, lane: usize| {
            entry.keystream[lane] = Felt::new_unchecked(1 << 32);
        },
        "operation expected u32 values"
    )]
    #[case::ciphertext_not_u32(
        |entry: &mut AeadStreamReplayEntry, lane: usize| {
            entry.ciphertext[lane] = Felt::new_unchecked(1 << 32);
        },
        "operation expected u32 values"
    )]
    #[case::ciphertext_mismatch(
        |entry: &mut AeadStreamReplayEntry, lane: usize| {
            entry.ciphertext[lane] =
                Felt::new_unchecked(entry.ciphertext[lane].as_canonical_u64() ^ 1);
        },
        "AEAD stream ciphertext does not match plaintext XOR keystream"
    )]
    fn build_trace_rejects_inconsistent_aead_stream_replay(
        #[case] tamper: fn(&mut AeadStreamReplayEntry, usize),
        #[case] expected_error: &str,
        #[values(0, 7)] lane: usize,
    ) {
        let mut witness = aead_stream_witness();
        let replay = &mut witness.vm.trace_replay_mut().bitwise_replay;
        let mut tampered = false;
        for entry in core::mem::take(replay) {
            match entry {
                BitwiseReplayEntry::AeadStream(mut entry) => {
                    if !tampered {
                        tamper(&mut entry, lane);
                        tampered = true;
                    }
                    replay.record_aead_stream(*entry);
                },
                BitwiseReplayEntry::U32(BitwiseOp::U32And, a, b) => replay.record_u32and(a, b),
                BitwiseReplayEntry::U32(BitwiseOp::U32Xor, a, b) => replay.record_u32xor(a, b),
            }
        }
        assert!(tampered, "the witness should contain an AEAD stream entry");

        let witness = ExecutionWitness::read_from_bytes(&witness.to_bytes())
            .expect("the wire reader accepts Felt-valued replay lanes");
        let (vm_witness, _) = witness.into_parts();
        let Err(error) = vm_witness.build_trace(&miden_vm_stark::memory::default_budget()) else {
            panic!("invalid AEAD stream replay must return an error");
        };
        assert!(matches!(error, TraceGenerationError::Replay(ProcessorError::Operation(_))));
        assert!(format!("{error}").contains(expected_error), "unexpected error: {error}");
    }

    #[test]
    fn witness_wire_rejects_precompile_witness_with_true_root() {
        let bytes = deferred_witness_bytes();
        let restored = ExecutionWitness::read_from_bytes(&bytes).expect("witness round trip");
        let (vm, precompile) = restored.into_parts();
        let precompile = precompile.expect("deferred execution should carry a precompile witness");
        assert_ne!(vm.precompile_root, TRUE_DIGEST);

        // A carried witness with an explicitly empty VM-side root is not a valid transport shape.
        let tampered = ExecutionWitness {
            vm: crate::VmWitness { precompile_root: TRUE_DIGEST, ..vm },
            precompile: Some(precompile),
        };
        let err = ExecutionWitness::read_from_bytes(&tampered.to_bytes())
            .expect_err("tampered witness should be rejected");
        assert!(
            format!("{err:?}")
                .contains("VM witness carries a precompile witness for an empty deferred root"),
            "unexpected error: {err:?}"
        );

        // Sanity: the untampered wire still round-trips.
        assert!(ExecutionWitness::read_from_bytes(&bytes).is_ok());
    }

    #[test]
    fn witness_wire_rejects_missing_precompile_witness() {
        let bytes = deferred_witness_bytes();
        let restored = ExecutionWitness::read_from_bytes(&bytes).expect("witness round trip");
        let (vm, precompile) = restored.into_parts();
        assert!(precompile.is_some(), "deferred execution should carry a precompile witness");

        // Drop only the precompile witness while the VM side still claims deferred work: the
        // wire must not validate as a complete execution.
        let stripped = ExecutionWitness { vm, precompile: None };
        let err = ExecutionWitness::read_from_bytes(&stripped.to_bytes())
            .expect_err("witness without its precompile half should be rejected");
        assert!(
            format!("{err:?}")
                .contains("VM witness claims deferred work but no precompile witness is present"),
            "unexpected error: {err:?}"
        );
    }
}
