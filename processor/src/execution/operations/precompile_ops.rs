//! Operations that log and clear the rolling precompile accumulator.

use miden_core::deferred::TRUE_DIGEST;

use crate::{
    ProcessorError, Word,
    errors::OperationError,
    processor::{Processor, StackInterface, SystemInterface},
    tracer::{OperationHelperRegisters, Tracer},
};

// LOG DEFERRED OPERATION
// ================================================================================================

/// Folds a precomputed statement digest into the rolling deferred root.
///
/// Replaces the top word with the digest of `AND(previous_root, statement)`. The deferred
/// chiplet verifies that digest through a direct Eidos compression lookup.
#[inline(always)]
pub(super) fn op_log_deferred<P: Processor, T: Tracer>(
    processor: &mut P,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, ProcessorError> {
    let statement_digest: Word = processor.stack().get_word(0);
    let root = processor.system_mut().log_deferred_statement(statement_digest)?;
    processor.stack_mut().set_word(0, &root);
    tracer.record_log_deferred(processor.system().clock(), statement_digest, root);
    Ok(OperationHelperRegisters::Empty)
}

/// Clears the accumulator identified by the top stack word and replaces it with `TRUE_DIGEST`.
///
/// # Security
///
/// Only a trusted kernel epilogue should execute this operation, after recursively verifying
/// the exact root on the stack and enforcing the application's proof acceptance policy.
/// The application must prevent untrusted code from reaching an unchecked clear, directly or
/// through kernel dispatch. Root context alone does not establish prior settlement.
/// See the kernel settlement guide's rules for safe clearing:
/// `docs/src/design/stack/precompiles.md#rules-for-safe-clearing`.
#[inline(always)]
pub(super) fn op_clear_deferred<P: Processor, T: Tracer>(
    processor: &mut P,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, ProcessorError> {
    let ctx = processor.system().ctx();
    if !ctx.is_root() {
        return Err(OperationError::ClearDeferredOutsideRootContext { ctx }.into());
    }

    let previous_root = processor.stack().get_word(0);
    processor.system_mut().clear_deferred(previous_root)?;
    processor.stack_mut().set_word(0, &TRUE_DIGEST);
    tracer.record_clear_deferred(processor.system().clock());
    Ok(OperationHelperRegisters::Empty)
}
