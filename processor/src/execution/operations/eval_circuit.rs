use crate::{
    ProcessorError,
    processor::{Processor, StackInterface, SystemInterface},
    trace::chiplets::CircuitInvocation,
    tracer::Tracer,
};

/// Checks that the evaluation of an arithmetic circuit is equal to zero.
///
/// The encoded circuit defines the relation being checked. Callers relying on a specific circuit
/// must authenticate its encoding.
///
/// The inputs are composed of:
///
/// 1. a pointer to the memory region containing the arithmetic circuit description, which itself is
///    arranged as:
///
///    a. `Read` section:
///       1. Inputs to the circuit which are elements in the quadratic extension field,
///       2. Constants of the circuit which are elements in the quadratic extension field,
///
///    b. `Eval` section, which contains the encodings of the evaluation gates of the circuit,
///    where each gate is encoded as a single base field element.
/// 2. the number of quadratic extension field elements read in the `READ` section,
/// 3. the number of field elements, one base field element per gate, in the `EVAL` section,
///
/// Stack transition:
/// [ptr, num_read, num_eval, ...] -> [ptr, num_read, num_eval, ...]
#[inline(always)]
pub(super) fn op_eval_circuit<P, T>(processor: &mut P, tracer: &mut T) -> Result<(), ProcessorError>
where
    P: Processor,
    T: Tracer<Processor = P>,
{
    let num_eval = processor.stack().get(2);
    let num_read = processor.stack().get(1);
    let ptr = processor.stack().get(0);
    let ctx = processor.system().ctx();
    let clk = processor.system().clock();

    let invocation = CircuitInvocation::new(ctx, ptr, clk, num_read, num_eval)?;
    tracer.record_circuit(invocation.num_rows())?;
    processor.eval_circuit(invocation)?;
    Ok(())
}
