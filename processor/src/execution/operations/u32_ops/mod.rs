use alloc::vec::Vec;

use miden_core::{Felt, ZERO, operations::Operation};
use paste::paste;

use crate::{
    ProcessorError,
    operation::OperationError,
    processor::{Processor, StackInterface},
    tracer::{OperationHelperRegisters, Tracer},
};

#[cfg(test)]
mod tests;

// CONSTANTS
// ================================================================================================

const U32_MAX: u64 = u32::MAX as u64;

// HELPER MACROS
// ================================================================================================

/// Attach the diagnostic only to a failed operand check. In particular, division by zero
/// must retain its own error even when the division carries an operand error code.
#[cold]
pub(super) fn with_operand_error(op: &Operation, err: OperationError) -> OperationError {
    match (op.u32_error_code(), err) {
        (Some(err_code), OperationError::NotU32Values { values }) => {
            OperationError::U32AssertionFailed {
                err_code,
                err_msg: None,
                invalid_values: values,
            }
        },
        (_, err) => err,
    }
}

macro_rules! require_u32_operands {
    ($processor:expr, [$($idx:expr),*]) => {{
        let mut invalid_values = Vec::new();

        paste!{
            $(
                let [<operand_ $idx>] = $processor.stack().get($idx);
                if [<operand_ $idx>].as_canonical_u64() > U32_MAX {
                    invalid_values.push([<operand_ $idx>]);
                }
            )*

            if !invalid_values.is_empty() {
                return Err(OperationError::NotU32Values { values: invalid_values });
            }
            // Return tuple of operands based on indices
            ($([<operand_ $idx>]),*)
        }
    }};
}

// U32 OPERATIONS
// ================================================================================================

/// Removes and splits the top element of the stack into two 32-bit values, and pushes them onto
/// the stack.
///
/// Input: [value, ...] where value is a field element
/// Output: [lo, hi, ...] where lo is on top (primary result is the u32 value)
#[inline(always)]
pub(super) fn op_u32split<P, T>(
    processor: &mut P,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, ProcessorError>
where
    P: Processor,
    T: Tracer<Processor = P>,
{
    let (top_hi, top_lo) = {
        let top = processor.stack().get(0);
        split_element(top)
    };
    tracer.record_u32_range_checks(&[top_lo, top_hi]);

    processor.stack_mut().increment_size()?;
    processor.stack_mut().set(0, top_lo);

    processor.stack_mut().set(1, top_hi);

    Ok(OperationHelperRegisters::U32Split { lo: top_lo, hi: top_hi })
}

/// Adds the top two elements of the stack and pushes the result onto the stack.
///
/// Input: [a, b, ...] where a is on top
/// Output: [sum, carry, ...] where sum is on top
#[inline(always)]
pub(super) fn op_u32add<P: Processor, T: Tracer>(
    processor: &mut P,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, OperationError> {
    let (a, b) = require_u32_operands!(processor, [0, 1]);
    let result = Felt::new_unchecked(a.as_canonical_u64() + b.as_canonical_u64());
    let (carry, sum) = split_element(result);
    let words = [a, b, sum, carry];
    tracer.record_u32_range_checks(&words);

    processor.stack_mut().set(0, sum);
    processor.stack_mut().set(1, carry);

    Ok(OperationHelperRegisters::U32Add(words))
}

/// Pops three elements off the stack, adds them, splits the result into low and high 32-bit
/// values, and pushes these values back onto the stack.
///
/// Input: [a, b, c, ...] where a is on top
/// Output: [sum, carry, ...] where sum is on top
///
/// The size of the stack is decremented by 1.
#[inline(always)]
pub(super) fn op_u32add3<P, T>(
    processor: &mut P,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, OperationError>
where
    P: Processor,
    T: Tracer<Processor = P>,
{
    let (a, b, c) = require_u32_operands!(processor, [0, 1, 2]);
    let result =
        Felt::new_unchecked(a.as_canonical_u64() + b.as_canonical_u64() + c.as_canonical_u64());
    let (carry, sum) = split_element(result);
    let words = [a, b, sum, carry, c];
    tracer.record_u32_range_checks(&words);

    // write sum to the new top of the stack, and carry after
    processor.stack_mut().decrement_size()?;
    processor.stack_mut().set(0, sum);
    processor.stack_mut().set(1, carry);

    Ok(OperationHelperRegisters::U32Add3(words))
}

/// Pops two elements off the stack, subtracts the top element from the second element, and
/// pushes the result as well as a flag indicating whether there was underflow back onto the
/// stack.
///
/// Input: [b, a, ...] where b (subtrahend) is on top
/// Output: [borrow, diff, ...] where borrow is on top, computes a - b
#[inline(always)]
pub(super) fn op_u32sub<P: Processor, T: Tracer>(
    processor: &mut P,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, OperationError> {
    let (b, a) = require_u32_operands!(processor, [0, 1]);

    let result = a.as_canonical_u64().wrapping_sub(b.as_canonical_u64());
    let borrow = Felt::new_unchecked(result >> 63);
    let diff = Felt::new_unchecked(result & u32::MAX as u64);

    let words = [b, a, borrow, diff];
    tracer.record_u32_range_checks(&words);

    processor.stack_mut().set(0, borrow);
    processor.stack_mut().set(1, diff);

    Ok(OperationHelperRegisters::U32Sub(words))
}

/// Pops two elements off the stack, multiplies them, splits the result into low and high
/// 32-bit values, and pushes these values back onto the stack.
///
/// Input: [a, b, ...] where a is on top
/// Output: [lo, hi, ...] where lo is on top
#[inline(always)]
pub(super) fn op_u32mul<P: Processor, T: Tracer>(
    processor: &mut P,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, OperationError> {
    let (a, b) = require_u32_operands!(processor, [0, 1]);

    let result = Felt::new_unchecked(a.as_canonical_u64() * b.as_canonical_u64());
    let (hi, lo) = split_element(result);
    let words = [a, b, lo, hi];
    tracer.record_u32_range_checks(&words);

    processor.stack_mut().set(0, lo);
    processor.stack_mut().set(1, hi);

    Ok(OperationHelperRegisters::U32Mul(words))
}

/// Pops three elements off the stack, multiplies the first two and adds the third element to
/// the result, splits the result into low and high 32-bit values, and pushes these values
/// back onto the stack.
///
/// Input: [a, b, c, ...] where a is on top
/// Output: [lo, hi, ...] where lo is on top, computes a * b + c
#[inline(always)]
pub(super) fn op_u32madd<P, T>(
    processor: &mut P,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, OperationError>
where
    P: Processor,
    T: Tracer<Processor = P>,
{
    let (a, b, c) = require_u32_operands!(processor, [0, 1, 2]);

    let result =
        Felt::new_unchecked(a.as_canonical_u64() * b.as_canonical_u64() + c.as_canonical_u64());
    let (hi, lo) = split_element(result);
    let words = [a, b, lo, hi, c];
    tracer.record_u32_range_checks(&words);

    // write lo to the new top of the stack, and hi after
    processor.stack_mut().decrement_size()?;
    processor.stack_mut().set(0, lo);
    processor.stack_mut().set(1, hi);

    Ok(OperationHelperRegisters::U32Madd(words))
}

/// Pops two elements off the stack, divides the second element by the top element, and pushes
/// the remainder and the quotient back onto the stack.
///
/// Input: [b, a, ...] where b (divisor) is on top, a (dividend) is below
/// Output: [remainder, quotient, ...] where remainder is on top, computes a / b
///
/// # Errors
/// Returns an error if either operand is not a u32 value or the divisor is zero.
#[inline(always)]
pub(super) fn op_u32div<P: Processor, T: Tracer>(
    processor: &mut P,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, OperationError> {
    let (divisor, dividend) = require_u32_operands!(processor, [0, 1]);
    let denominator = divisor.as_canonical_u64();
    let numerator = dividend.as_canonical_u64();
    if denominator == 0 {
        return Err(OperationError::DivideByZero);
    }

    let quotient = numerator / denominator;
    let remainder = numerator - quotient * denominator;
    let remainder_diff = Felt::new_unchecked(denominator - remainder - 1);
    let quotient = Felt::new_unchecked(quotient);
    let remainder = Felt::new_unchecked(remainder);
    let words = [divisor, dividend, remainder, quotient, remainder_diff];
    tracer.record_u32_range_checks(&words);

    processor.stack_mut().set(0, remainder);
    processor.stack_mut().set(1, quotient);

    Ok(OperationHelperRegisters::U32Div(words))
}

/// Pops two elements off the stack, computes their bitwise AND, and pushes the result back
/// onto the stack.
///
/// Input: [a, b, ...] where a is on top
/// Output: [result, ...] where result = a AND b
#[inline(always)]
pub(super) fn op_u32and<P, T>(
    processor: &mut P,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, OperationError>
where
    P: Processor,
    T: Tracer<Processor = P>,
{
    let (a, b) = require_u32_operands!(processor, [0, 1]);
    tracer.record_u32and(a, b);

    let result = a.as_canonical_u64() & b.as_canonical_u64();

    // Update stack
    processor.stack_mut().decrement_size()?;
    processor.stack_mut().set(0, Felt::new_unchecked(result));
    Ok(OperationHelperRegisters::Empty)
}

/// Pops two elements off the stack, computes their bitwise XOR, and pushes the result back onto
/// the stack.
///
/// Input: [a, b, ...] where a is on top
/// Output: [result, ...] where result = a XOR b
#[inline(always)]
pub(super) fn op_u32xor<P, T>(
    processor: &mut P,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, OperationError>
where
    P: Processor,
    T: Tracer<Processor = P>,
{
    let (a, b) = require_u32_operands!(processor, [0, 1]);
    tracer.record_u32xor(a, b);

    let result = a.as_canonical_u64() ^ b.as_canonical_u64();

    // Update stack
    processor.stack_mut().decrement_size()?;
    processor.stack_mut().set(0, Felt::new_unchecked(result));
    Ok(OperationHelperRegisters::Empty)
}

/// Pops top two element off the stack, splits them into low and high 32-bit values, checks if
/// the high values are equal to 0; if they are, puts the original elements back onto the
/// stack; if they are not, returns an error.
#[inline(always)]
pub(super) fn op_u32assert2<P: Processor, T: Tracer>(
    processor: &mut P,
    err_code: Felt,
    tracer: &mut T,
) -> Result<OperationHelperRegisters, OperationError> {
    let first = processor.stack().get(0);
    let second = processor.stack().get(1);

    let first_invalid = first.as_canonical_u64() > U32_MAX;
    let second_invalid = second.as_canonical_u64() > U32_MAX;

    if first_invalid || second_invalid {
        let mut invalid_values = Vec::with_capacity(2);
        if first_invalid {
            invalid_values.push(first);
        }
        if second_invalid {
            invalid_values.push(second);
        }

        if err_code != ZERO {
            // A custom error code was provided: surface it as a U32AssertionFailed so
            // callers get both the error context *and* the offending values for
            // richer diagnostics (addresses bobbinth's review suggestion).
            return Err(OperationError::U32AssertionFailed {
                err_code,
                err_msg: None,
                invalid_values,
            });
        }

        // No custom error code: report the specific out-of-range values so
        // the diagnostic layer can name them (matches historical behaviour and
        // what u32assert / u32not / u32assertw expect when they internally
        // lower to U32assert2(ZERO)).
        return Err(OperationError::NotU32Values { values: invalid_values });
    }

    tracer.record_u32_range_checks(&[first, second]);

    // Stack remains unchanged for assert operations

    Ok(OperationHelperRegisters::U32Assert2 { first, second })
}

// HELPER FUNCTIONS
// ================================================================================================

/// Splits an element into two field elements containing 32-bit integer values
#[inline(always)]
fn split_element(value: Felt) -> (Felt, Felt) {
    let value = value.as_canonical_u64();
    let lo = (value as u32) as u64;
    let hi = value >> 32;
    (Felt::new_unchecked(hi), Felt::new_unchecked(lo))
}
