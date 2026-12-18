//! SHAKE256 and SHA3-512 advice for the core library's deferred FIPS 202 wrappers.

use alloc::{vec, vec::Vec};

use miden_core::{Felt, events::EventName, utils::bytes_to_packed_u32_elements};
use miden_precompiles::{
    fips202::{MAX_SEGMENT_BYTES, SHA3_512_DIGEST_BYTES, sha3_512, shake256},
    n_chunks,
};
use miden_processor::{
    ProcessorState,
    advice::{AdviceMutation, AdviceStack},
    event::EventError,
};

use super::packed_memory::read_memory_packed_u32;

// EVENT NAMES
// =================================================================================================

/// Requests a SHAKE256 output prefix for a packed memory input.
pub const SHAKE256_EVENT_NAME: EventName =
    EventName::new("miden::precompiles::hashes::fips202::shake256");

/// Requests the SHA3-512 digest of a packed memory input.
pub const SHA3_512_EVENT_NAME: EventName =
    EventName::new("miden::precompiles::hashes::fips202::sha3_512");

// EVENT HANDLERS
// =================================================================================================

pub(crate) fn handle_shake256(
    process: &ProcessorState<'_>,
) -> Result<Vec<AdviceMutation>, EventError> {
    let ptr = process.get_stack_item(1).as_canonical_u64();
    let input = segment_len(process, "SHAKE256", 2)?;
    let output = segment_len(process, "SHAKE256", 3)?;
    let output_felts = check_buffer(process, "SHAKE256", ptr, input, output)?;
    let message = read_memory_packed_u32(process, ptr, input as usize)?;
    let mut limbs = bytes_to_packed_u32_elements(&shake256(&message, output as usize));
    limbs.resize(output_felts as usize, Felt::ZERO);
    let mut advice = AdviceStack::new();
    advice.append_for_adv_pipe(&limbs);
    Ok(vec![AdviceMutation::extend_advice_stack(advice)])
}

pub(crate) fn handle_sha3_512(
    process: &ProcessorState<'_>,
) -> Result<Vec<AdviceMutation>, EventError> {
    let ptr = process.get_stack_item(1).as_canonical_u64();
    let input = segment_len(process, "SHA3-512", 2)?;
    check_buffer(process, "SHA3-512", ptr, input, SHA3_512_DIGEST_BYTES)?;
    let message = read_memory_packed_u32(process, ptr, input as usize)?;
    let mut advice = AdviceStack::new();
    advice.append_for_adv_pipe(&bytes_to_packed_u32_elements(&sha3_512(&message)));
    Ok(vec![AdviceMutation::extend_advice_stack(advice)])
}

// BUFFER VALIDATION
// =================================================================================================

fn segment_len(
    process: &ProcessorState<'_>,
    function: &'static str,
    index: usize,
) -> Result<u32, Fips202Error> {
    let bytes = process.get_stack_item(index).as_canonical_u64();
    u32::try_from(bytes)
        .ok()
        .filter(|&n| n <= MAX_SEGMENT_BYTES)
        .ok_or(Fips202Error::Length { function, bytes })
}

/// Checks the work limit in bytes and the exclusive end of the padded buffer in felts.
/// Returns the number of output felts to supply as advice.
fn check_buffer(
    process: &ProcessorState<'_>,
    function: &'static str,
    ptr: u64,
    input: u32,
    output: u32,
) -> Result<u32, Fips202Error> {
    let limit = process.execution_options().max_hash_len_bytes();
    if (input + output) as usize > limit {
        return Err(Fips202Error::WorkLimit { function, input, output, limit });
    }
    let output_felts = n_chunks(output).get() * 8;
    let total_felts = n_chunks(input).get() * 8 + output_felts;
    if ptr > u64::from(u32::MAX - total_felts) {
        return Err(Fips202Error::Address { function, ptr, total_felts });
    }
    Ok(output_felts)
}

// ERRORS
// =================================================================================================

#[derive(Debug, thiserror::Error)]
enum Fips202Error {
    #[error("{function} segment length {bytes} exceeds {MAX_SEGMENT_BYTES} bytes")]
    Length { function: &'static str, bytes: u64 },
    #[error(
        "{function} hash work limit of {limit} bytes exceeded (input: {input} B, output: {output} B)"
    )]
    WorkLimit {
        function: &'static str,
        input: u32,
        output: u32,
        limit: usize,
    },
    #[error(
        "{function} exclusive buffer end exceeds u32::MAX (start: {ptr}, padded length: {total_felts} felts)"
    )]
    Address {
        function: &'static str,
        ptr: u64,
        total_felts: u32,
    },
}
