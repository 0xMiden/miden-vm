//! Portable-witness lowering, trace construction, and proving for the precompile relation.

use alloc::vec::Vec;

#[cfg(feature = "testing")]
pub use deferred::session::testing;
pub use deferred::session::{SessionInputError, WitnessLocation};
use miden_core::deferred::{PrecompileLimits, PrecompileWitness};
pub use miden_core::proof::{HashFunction, PrecompileProof, StarkProof};
use miden_precompiles::default_verification_precompile_limits;
use miden_stark::{ProtocolParams, pcs::PcsParams};

pub(crate) mod ec;
pub(crate) mod hash;
#[cfg(test)]
pub(crate) mod logup;
pub(crate) mod math;
pub(crate) mod primitives;
pub(crate) mod relations;
pub(crate) mod session;
#[cfg(test)]
pub(crate) mod stark_config;
pub(crate) mod transcript;
pub(crate) mod uint;
pub(crate) mod utils;

/// Default maximum modelled peak memory, in bytes, used by [`PrecompileProvingOptions`].
pub const DEFAULT_MAX_PRECOMPILE_PROVER_MEMORY_BYTES: u64 = 64 << 30;

/// Settings shared by batched and execution-bound precompile proofs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrecompileProvingOptions {
    /// Clear protocol used for trace admission, preprocessing and proving.
    pub protocol: ProtocolParams,
    /// Logical work limits applied independently to each witness, including repetitions.
    pub verification_limits: PrecompileLimits,
    /// Maximum modelled peak memory for the batch, in bytes.
    ///
    /// The prover reserves memory before preparing each witness, constructing the Session,
    /// and recording each new node or aggregate fold. Shared nodes are recorded once. The final
    /// check uses actual padded chiplet heights before trace allocation. The estimate excludes
    /// caller-owned inputs and concurrent proofs and does not bound process RSS.
    pub max_prover_memory_bytes: u64,
}

impl Default for PrecompileProvingOptions {
    fn default() -> Self {
        Self {
            protocol: crate::default_params(),
            verification_limits: default_verification_precompile_limits(),
            max_prover_memory_bytes: DEFAULT_MAX_PRECOMPILE_PROVER_MEMORY_BYTES,
        }
    }
}

impl PrecompileProvingOptions {
    /// Proves a batch in one STARK, preserving input order and repeated roots.
    ///
    /// Empty batches and batches exceeding [`miden_core::deferred::MAX_PRECOMPILE_ROOTS`] are
    /// rejected before preparation. Every witness is prepared under its own verification limits
    /// before a private Session shares computations across the batch.
    pub fn prove_batch(
        &self,
        witnesses: Vec<PrecompileWitness>,
        hash_fn: HashFunction,
    ) -> Result<PrecompileProof, PrecompileProvingError> {
        deferred::session::prove(deferred::session::standalone_batch(witnesses), hash_fn, self)
    }

    /// Proves one witness after binding its prepared root to the execution-established root.
    pub fn prove_for_root(
        &self,
        witness: PrecompileWitness,
        expected_root: miden_core::Word,
        hash_fn: HashFunction,
    ) -> Result<PrecompileProof, PrecompileProvingError> {
        deferred::session::prove(core::iter::once((witness, Some(expected_root))), hash_fn, self)
    }
}

/// Proves a batch with the default [protocol and limits](PrecompileProvingOptions).
pub fn prove_precompiles(
    witnesses: Vec<PrecompileWitness>,
    hash_fn: HashFunction,
) -> Result<PrecompileProof, PrecompileProvingError> {
    PrecompileProvingOptions::default().prove_batch(witnesses, hash_fn)
}

/// Check the ordinary precompile protocol and trusted preprocessing selection.
pub fn validate_params(
    protocol: &ProtocolParams,
    hash: HashFunction,
) -> Result<PcsParams, PrecompileProvingError> {
    use miden_air::precompiles::{policy::LOG_BLOWUP, protocol::eidos_preprocessed_commitment};

    let pcs = protocol.validate::<miden_core::Felt>()?;
    if protocol.mode.is_blinded()
        || eidos_preprocessed_commitment(protocol.log_blowup).is_none()
        || (hash != HashFunction::Eidos && protocol.log_blowup != LOG_BLOWUP)
    {
        return Err(PrecompileProvingError::UnsupportedProtocol);
    }
    Ok(pcs)
}

/// Errors produced while importing and proving portable precompile claims.
#[derive(Debug, thiserror::Error)]
pub enum PrecompileProvingError {
    #[error(transparent)]
    Parameters(#[from] miden_stark::pcs::PcsParamsError),
    #[error("unsupported precompile STARK protocol or trusted setup")]
    UnsupportedProtocol,
    #[error(transparent)]
    Input(#[from] SessionInputError),
    /// The requested batch exceeds the shared proof-root capacity, before witness preparation.
    #[error("precompile batch contains {witnesses} witnesses, maximum is {max}")]
    BatchTooLarge { witnesses: usize, max: usize },
    /// The prover memory estimate exceeded the host height range or the byte model's `u64` range.
    #[error("precompile prover memory estimate overflowed")]
    MemoryEstimateOverflow,
    /// A preparation, Session recording, or trace-proving memory estimate exceeds the budget.
    ///
    /// A preparation or recording rejection reports the running reservation at the rejected step,
    /// a lower bound on the batch requirement. A trace-proving rejection reports the full modelled
    /// peak for the recorded Session.
    #[error(
        "estimated precompile prover memory of {estimated_bytes} bytes exceeds the budget of \
         {budget_bytes} bytes"
    )]
    MemoryBudgetExceeded { estimated_bytes: u64, budget_bytes: u64 },
    #[error(transparent)]
    Prove(#[from] ProveError),
}

/// Errors produced by serialized precompile STARK proof generation.
#[derive(Debug, thiserror::Error)]
pub enum ProveError {
    /// The chiplet stack declares preprocessed columns, but no preprocessed
    /// bundle was produced. This should not happen for the full session AIR set.
    #[error("chiplet stack declares preprocessed columns, but no preprocessed bundle was built")]
    MissingPreprocessed,
    /// The preprocessed bundle did not match the declared AIR columns/config.
    #[error(transparent)]
    Preprocessed(#[from] miden_stark::PreprocessedValidationError),
    /// The lifted STARK prover rejected the instance.
    #[error(transparent)]
    Prover(#[from] miden_stark::ProverError),
    /// Failed to serialize the STARK proof data into the core proof envelope.
    #[error("failed to serialize STARK proof: {0}")]
    Serialization(#[from] wincode::error::WriteError),
}

pub(crate) mod deferred;

#[cfg(test)]
mod tests;
