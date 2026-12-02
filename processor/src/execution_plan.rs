//! Typed execution requests and resumable execution for the processor engine.
//!
//! Execution modes select the VM recorder and the output produced after successful execution.

use alloc::sync::Arc;
use core::ops::ControlFlow;

use miden_core::mast::MastForest;

use self::private::ExecutionMode;
use miden_core::advice::AdviceInputs;
use crate::advice::AdviceProvider;
use miden_core::program::ExecutionClaim;
use crate::ExecutionError;
use crate::ExecutionOptions;
use crate::ExecutionOutput;
use crate::ExecutionWitness;
use crate::FastProcessor;
use crate::Host;
use miden_core::program::KernelDescriptor;
use crate::PackageSourceDebugContext;
use crate::ProcessorState;
use miden_core::program::Program;
use miden_core::program::ProgramInfo;
use crate::ResumeContext;
use miden_core::program::StackInputs;
use miden_core::program::StackOutputs;
use crate::SyncHost;
use miden_core::Word;
use crate::errors::MapExecErrNoCtx;
use crate::fast::NoopTracer;
use crate::fast::ResumeOutcome;
use crate::trace::execution_tracer::ExecutionTracer;
use crate::tracer::Tracer;

/// Program-bound configuration before selecting an execution mode.
///
/// Configuration setters retain raw inputs. Advice is validated against the final execution
/// options when execution is prepared, run, or started, independently of setter order.
pub struct Processor<'p> {
    program: &'p Program,
    inputs: ExecutionInputs,
    source_context: Option<PackageSourceDebugContext<'p>>,
}

struct ExecutionInputs {
    stack_inputs: StackInputs,
    advice_inputs: AdviceInputs,
    options: ExecutionOptions,
}

impl<'p> Processor<'p> {
    /// Binds a program with empty inputs and default execution options.
    pub fn new(program: &'p Program) -> Self {
        Self {
            program,
            inputs: ExecutionInputs {
                stack_inputs: StackInputs::default(),
                advice_inputs: AdviceInputs::default(),
                options: ExecutionOptions::default(),
            },
            source_context: None,
        }
    }

    pub fn with_stack_inputs(mut self, inputs: StackInputs) -> Self {
        self.inputs.stack_inputs = inputs;
        self
    }

    pub fn with_advice(mut self, advice: AdviceInputs) -> Self {
        self.inputs.advice_inputs = advice;
        self
    }

    pub fn with_options(mut self, options: ExecutionOptions) -> Self {
        self.inputs.options = options;
        self
    }

    /// Supplies package debug information and its optional exact entrypoint occurrence together.
    /// An explicit occurrence is checked against this program before invoking the host.
    pub fn with_source_context<'s>(
        self,
        source_context: Option<PackageSourceDebugContext<'s>>,
    ) -> Processor<'s>
    where
        'p: 's,
    {
        Processor {
            program: self.program,
            inputs: self.inputs,
            source_context,
        }
    }

    /// Selects ordinary execution without replay recording. The plan produces an
    /// [`ExecutionOutput`].
    pub fn execute(self) -> ExecutionPlan<'p, Execute> {
        self.with_mode(Execute)
    }

    /// Selects compact witness recording. The plan produces a [`WitnessOutput`] with the claim
    /// and final advice.
    pub fn record_witness(self) -> ExecutionPlan<'p, RecordWitness> {
        self.with_mode(RecordWitness)
    }

    fn with_mode<M: ExecutionMode>(self, mode: M) -> ExecutionPlan<'p, M> {
        ExecutionPlan {
            processor: ProcessorSource::Inputs(self.inputs),
            program: self.program,
            source_context: self.source_context,
            mode,
        }
    }
}

// Keep an initialized machine inline so entering the shared pipeline adds no heap allocation.
#[allow(clippy::large_enum_variant)]
enum ProcessorSource {
    Inputs(ExecutionInputs),
    Initialized(FastProcessor),
}

impl ProcessorSource {
    fn into_processor(self) -> Result<FastProcessor, ExecutionError> {
        match self {
            Self::Inputs(inputs) => FastProcessor::new_with_options(
                inputs.stack_inputs,
                inputs.advice_inputs,
                inputs.options,
            )
            .map_exec_err_no_ctx(),
            Self::Initialized(processor) => Ok(processor),
        }
    }
}

/// A program and processor configuration bound to one execution mode.
///
/// Running or starting consumes this value. Continuing an execution requires the returned session,
/// which retains the recorder selected for this mode.
pub struct ExecutionPlan<'p, M: ExecutionMode> {
    processor: ProcessorSource,
    program: &'p Program,
    source_context: Option<PackageSourceDebugContext<'p>>,
    mode: M,
}

impl<'p, M: ExecutionMode> ExecutionPlan<'p, M> {
    /// Binds a test fixture's initialized machine before its first cycle.
    #[cfg(test)]
    pub(crate) fn from_processor(
        processor: FastProcessor,
        program: &'p Program,
        mode: M,
    ) -> Result<Self, ExecutionError> {
        if u32::from(processor.state().clock()) != 0 {
            return Err(ExecutionError::Internal("an execution plan requires a fresh processor"));
        }
        Ok(Self {
            processor: ProcessorSource::Initialized(processor),
            program,
            source_context: None,
            mode,
        })
    }

    /// Initializes the VM and validates the initial advice against the configured options.
    ///
    /// Use this to report initialization failures early or to keep initialization outside a
    /// timed run. A subsequent preparation, run, or start reuses the initialized machine.
    /// Program advice, source context, and recorder setup happen when execution runs or starts.
    /// Host callbacks occur during execution.
    pub fn prepare(mut self) -> Result<Self, ExecutionError> {
        self.processor = ProcessorSource::Initialized(self.processor.into_processor()?);
        Ok(self)
    }

    /// Runs to completion with a synchronous host.
    ///
    /// A host that only implements [`Host`] must use [`Self::run`].
    ///
    /// ```compile_fail
    /// use miden_processor::{Host, Processor, Program};
    ///
    /// fn run(program: &Program, host: &mut impl Host) {
    ///     let _ = Processor::new(program).execute().run_sync(host);
    /// }
    /// ```
    pub fn run_sync(self, host: &mut impl SyncHost) -> Result<M::Output, ExecutionError> {
        let processor = self.processor.into_processor()?;
        let stack_inputs = processor.initial_stack_inputs();
        let mut recorder = self.mode.recorder(&processor);
        let output = processor.run_with_tracer_sync(
            self.program,
            self.source_context,
            host,
            &mut recorder,
        )?;
        Ok(self
            .mode
            .prepare_output(|| self.program.to_info(), stack_inputs, output, recorder))
    }

    /// Awaits host callbacks, then prepares the mode's output on the calling thread.
    pub async fn run(self, host: &mut impl Host) -> Result<M::Output, ExecutionError> {
        let processor = self.processor.into_processor()?;
        let stack_inputs = processor.initial_stack_inputs();
        let mut recorder = self.mode.recorder(&processor);
        let output = processor
            .run_with_tracer(self.program, self.source_context, host, &mut recorder)
            .await?;
        Ok(self
            .mode
            .prepare_output(|| self.program.to_info(), stack_inputs, output, recorder))
    }

    /// Starts a session without invoking the host. The recorder is retained across pauses.
    pub fn start(self) -> Result<ExecutionSession<M>, ExecutionError> {
        let mut processor = self.processor.into_processor()?;
        let context = processor.start_context(self.program, self.source_context)?;
        let program_hash = self.program.hash();
        let stack_inputs = processor.initial_stack_inputs();
        let recorder = self.mode.recorder(&processor);
        Ok(ExecutionSession {
            mode: self.mode,
            processor,
            program_hash,
            stack_inputs,
            recorder,
            state: SessionState::Ready(context),
        })
    }
}

/// Ordinary execution without replay recording.
///
/// This mode returns the final processor output.
#[derive(Debug, Clone, Copy)]
pub struct Execute;

/// Execution producing a portable replay witness and final advice.
#[derive(Debug, Clone, Copy)]
pub struct RecordWitness;

/// A portable replay witness with its claim and final advice from the same execution.
#[derive(Debug)]
pub struct WitnessOutput {
    pub claim: ExecutionClaim,
    pub witness: ExecutionWitness,
    pub advice: AdviceProvider,
}

/// Reports progress; the session retains the state required to obtain [`HaltedExecution`].
#[derive(Debug)]
pub enum StepStatus {
    Running,
    Finished,
}

impl StepStatus {
    pub fn is_finished(&self) -> bool {
        matches!(self, Self::Finished)
    }
}

enum SessionState {
    Ready(ResumeContext),
    Busy,
    Finished {
        stack: StackOutputs,
        kernel: KernelDescriptor,
    },
    Failed,
}

/// A resumable execution retaining its continuation context and recorder.
///
/// The session owns the VM context prepared at startup. Dropping an in-flight async step or drive
/// leaves the session busy and prevents further execution. The VM state remains inspectable.
///
/// Only a [`HaltedExecution`] can export the selected artifact with `finish`.
///
/// ```compile_fail
/// use miden_processor::{ExecutionSession, RecordWitness};
///
/// fn finish(session: ExecutionSession<RecordWitness>) {
///     let _ = session.finish();
/// }
/// ```
pub struct ExecutionSession<M: ExecutionMode> {
    mode: M,
    processor: FastProcessor,
    program_hash: Word,
    stack_inputs: StackInputs,
    recorder: M::Recorder,
    state: SessionState,
}

impl<M: ExecutionMode> ExecutionSession<M> {
    /// Returns the VM state for inspection, including after termination, failure, or cancellation.
    pub fn state(&self) -> ProcessorState<'_> {
        self.processor.state()
    }

    /// Drives one step. A halted session returns [`StepStatus::Finished`] without invoking the
    /// host.
    pub fn step_sync(&mut self, host: &mut impl SyncHost) -> Result<StepStatus, ExecutionError> {
        let Some(context) = self.before_step()? else {
            return Ok(StepStatus::Finished);
        };
        let result = self.processor.step_with_tracer_sync(host, context, &mut self.recorder);
        self.after_step(result)
    }

    /// Drives one step with an asynchronous host. See [`Self::step_sync`] for halt behavior.
    pub async fn step(&mut self, host: &mut impl Host) -> Result<StepStatus, ExecutionError> {
        let Some(context) = self.before_step()? else {
            return Ok(StepStatus::Finished);
        };
        let result = self.processor.step_with_tracer(host, context, &mut self.recorder).await;
        self.after_step(result)
    }

    fn before_step(&mut self) -> Result<Option<ResumeContext>, ExecutionError> {
        match core::mem::replace(&mut self.state, SessionState::Busy) {
            SessionState::Ready(context) => Ok(Some(context)),
            finished @ SessionState::Finished { .. } => {
                self.state = finished;
                Ok(None)
            },
            SessionState::Busy | SessionState::Failed => {
                self.state = SessionState::Failed;
                Err(ExecutionError::Internal(
                    "execution session failed or a previous step was cancelled",
                ))
            },
        }
    }

    fn after_step(
        &mut self,
        result: Result<ResumeOutcome, ExecutionError>,
    ) -> Result<StepStatus, ExecutionError> {
        match result {
            Ok(ResumeOutcome::Suspended(context)) => {
                self.state = SessionState::Ready(context);
                Ok(StepStatus::Running)
            },
            Ok(ResumeOutcome::Halted { stack, kernel }) => {
                self.state = SessionState::Finished { stack, kernel };
                Ok(StepStatus::Finished)
            },
            Err(error) => {
                self.state = SessionState::Failed;
                Err(error)
            },
        }
    }

    /// Runs the remaining execution and prepares the mode's output.
    pub fn run_sync(self, host: &mut impl SyncHost) -> Result<M::Output, ExecutionError> {
        self.run_to_completion_sync(host)?.finish()
    }

    /// Awaits host callbacks, then prepares the mode's output on the calling thread.
    pub async fn run(self, host: &mut impl Host) -> Result<M::Output, ExecutionError> {
        self.run_to_completion(host).await?.finish()
    }

    /// Runs the remaining VM execution, leaving the session available for inspection or completion.
    pub fn run_until_halt_sync(&mut self, host: &mut impl SyncHost) -> Result<(), ExecutionError> {
        if let Some(context) = self.before_step()? {
            let result = self.processor.drive_to_halt_sync(host, context, &mut self.recorder);
            self.after_step(result)?;
        }
        Ok(())
    }

    /// Awaits the remaining VM execution, leaving the session available for inspection or
    /// completion.
    pub async fn run_until_halt(&mut self, host: &mut impl Host) -> Result<(), ExecutionError> {
        if let Some(context) = self.before_step()? {
            let result = self.processor.drive_to_halt(host, context, &mut self.recorder).await;
            self.after_step(result)?;
        }
        Ok(())
    }

    pub fn run_to_completion_sync(
        mut self,
        host: &mut impl SyncHost,
    ) -> Result<HaltedExecution<M>, ExecutionError> {
        self.run_until_halt_sync(host)?;
        let ControlFlow::Break(completed) = self.try_complete() else {
            unreachable!("successful run completed the session")
        };
        Ok(completed)
    }

    pub async fn run_to_completion(
        mut self,
        host: &mut impl Host,
    ) -> Result<HaltedExecution<M>, ExecutionError> {
        self.run_until_halt(host).await?;
        let ControlFlow::Break(completed) = self.try_complete() else {
            unreachable!("successful run completed the session")
        };
        Ok(completed)
    }

    /// Returns `Break` with a completion token after successful termination, or `Continue` with
    /// the session when it has not completed successfully.
    pub fn try_complete(self) -> ControlFlow<HaltedExecution<M>, Self> {
        let SessionState::Finished { stack, kernel } = self.state else {
            return ControlFlow::Continue(self);
        };
        ControlFlow::Break(HaltedExecution {
            mode: self.mode,
            processor: self.processor,
            program_info: ProgramInfo::new(self.program_hash, kernel),
            stack_inputs: self.stack_inputs,
            stack,
            recorder: self.recorder,
        })
    }
}

/// Successfully terminated execution whose output may now be prepared.
///
/// The constructor is private. Only successful VM termination yields a completion value.
///
/// ```compile_fail,E0451
/// use miden_processor::{Execute, FastProcessor, HaltedExecution};
///
/// fn replace_machine(
///     halted: HaltedExecution<Execute>,
///     processor: FastProcessor,
/// ) -> HaltedExecution<Execute> {
///     HaltedExecution { processor, ..halted }
/// }
/// ```
pub struct HaltedExecution<M: ExecutionMode> {
    mode: M,
    processor: FastProcessor,
    program_info: ProgramInfo,
    stack_inputs: StackInputs,
    stack: StackOutputs,
    recorder: M::Recorder,
}

impl<M: ExecutionMode> HaltedExecution<M> {
    /// Returns the halted VM state before output packaging consumes the processor.
    pub fn state(&self) -> ProcessorState<'_> {
        self.processor.state()
    }

    /// Exports the execution outputs and prepares the selected artifact.
    ///
    /// Precompile witness export enforces the configured limits.
    pub fn finish(self) -> Result<M::Output, ExecutionError> {
        let output = self.processor.into_execution_output(self.stack)?;
        Ok(self
            .mode
            .prepare_output(|| self.program_info, self.stack_inputs, output, self.recorder))
    }
}

impl HaltedExecution<RecordWitness> {
    /// Reports trace rows and padded heights from live recording metadata.
    ///
    /// Core rows include HALT. Chiplet counts include controller alignment, AEAD expansion
    /// and the mandatory padding row. Only the Eidos compression rows and their padded height
    /// are upper bounds, since trace construction deduplicates compression requests.
    /// Returns `None` if a row count or padded height exceeds `usize`.
    pub fn trace_len_upper_bound(&self) -> Option<crate::trace::TraceLenSummary> {
        self.recorder
            .trace_len_upper_bound(self.state().clock(), self.program_info.kernel())
    }
}

mod private {
    use super::*;

    pub trait ExecutionMode: Sized {
        type Output;
        // This sealed driver deliberately keeps the VM tracer contract internal.
        #[allow(private_bounds)]
        type Recorder: Tracer<Processor = FastProcessor, Forest = Arc<MastForest>>;

        fn recorder(&self, processor: &FastProcessor) -> Self::Recorder;

        fn prepare_output(
            self,
            program_info: impl FnOnce() -> ProgramInfo,
            stack_inputs: StackInputs,
            output: ExecutionOutput,
            recorder: Self::Recorder,
        ) -> Self::Output;
    }

    impl ExecutionMode for Execute {
        type Output = ExecutionOutput;
        type Recorder = NoopTracer;
        fn recorder(&self, _: &FastProcessor) -> Self::Recorder {
            NoopTracer
        }
        fn prepare_output(
            self,
            _: impl FnOnce() -> ProgramInfo,
            _: StackInputs,
            output: ExecutionOutput,
            _: NoopTracer,
        ) -> ExecutionOutput {
            output
        }
    }

    impl ExecutionMode for RecordWitness {
        type Output = WitnessOutput;
        type Recorder = ExecutionTracer;
        fn recorder(&self, processor: &FastProcessor) -> Self::Recorder {
            processor.new_tracer()
        }
        fn prepare_output(
            self,
            program_info: impl FnOnce() -> ProgramInfo,
            stack_inputs: StackInputs,
            output: ExecutionOutput,
            recorder: ExecutionTracer,
        ) -> WitnessOutput {
            let (witness, advice) = ExecutionWitness::from_execution(
                program_info(),
                stack_inputs,
                output,
                recorder.into_trace_replay(),
            );
            let claim = witness.claim();
            WitnessOutput { claim, witness, advice }
        }
    }
}
