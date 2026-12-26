#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

mod prover;

// EXPORTS
// ================================================================================================
pub use miden_core::{
    Word,
    advice::AdviceInputs,
    deferred::{PrecompileLimits, PrecompileWitness},
    program::{ExecutionClaim, InputError, Program, ProgramInfo, StackInputs, StackOutputs},
    proof::{
        CompleteProof, ExecutionProof, HashFunction, PrecompileProof, PrecompileStatus, StarkProof,
        VmProof,
    },
    serde::DeserializationError,
};
pub use miden_precompiles_stark::{
    default_params as default_precompile_params, prover::PrecompileProvingError,
};
pub use miden_processor::{
    ExecutionError, ExecutionOptions, ExecutionOutput, ExecutionWitness, FutureMaybeSend, Host,
    ProcessorError, SyncHost, TraceGenerationError, VmWitness,
};
pub use miden_stark::{
    ProofMode, ProtocolParams,
    grinding::{FoldingGrinding, GrindingSchedule},
};
pub use miden_vm_stark::{
    default_params as default_vm_params, prover::ProvingError as VmProvingError,
    zk_params as zk_vm_params,
};
pub use prover::{Prover, ProverError};

#[cfg(all(test, feature = "std"))]
mod block_stack_entry_kind_repro;
#[cfg(all(test, feature = "std"))]
mod ctx_continuation_end_soundness_repro;
#[cfg(all(test, feature = "std"))]
mod dyncall_bottom_slot_soundness_repro;
#[cfg(all(test, feature = "std"))]
mod dyncall_end_relabel_repro;
#[cfg(all(test, feature = "std"))]
mod dyncall_saved_frame_soundness_repro;
#[cfg(all(test, feature = "std"))]
mod first_row_repeat_soundness_repro;
#[cfg(all(test, feature = "std"))]
mod mrupdate_sibling_level_soundness_repro;
#[cfg(all(test, feature = "std"))]
mod overflow_pointer_soundness_repro;
#[cfg(all(test, feature = "std"))]
mod repeat_loop_schema_soundness_repro;
#[cfg(all(test, feature = "std"))]
mod repro_harness;
#[cfg(all(test, feature = "std"))]
mod span_entry_soundness_repro;
