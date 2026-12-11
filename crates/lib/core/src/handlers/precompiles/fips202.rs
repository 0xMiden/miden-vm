//! SHAKE256 advice for the core library's deferred hash wrapper.

use alloc::{vec, vec::Vec};

use miden_core::{Felt, events::EventName, utils::bytes_to_packed_u32_elements};
use miden_precompiles::{
    fips202::{MAX_SEGMENT_BYTES, shake256},
    n_chunks,
};
use miden_processor::{
    ProcessorState,
    advice::{AdviceMutation, AdviceStack},
    event::EventError,
};

use super::packed_memory::read_memory_packed_u32;

/// Requests a SHAKE256 output prefix for a packed memory input.
pub const SHAKE256_EVENT_NAME: EventName =
    EventName::new("miden::precompiles::hashes::fips202::shake256");

pub(crate) fn handle_shake256(
    process: &ProcessorState<'_>,
) -> Result<Vec<AdviceMutation>, EventError> {
    let ptr = process.get_stack_item(1).as_canonical_u64();
    let len = |index| {
        let bytes = process.get_stack_item(index).as_canonical_u64();
        u32::try_from(bytes)
            .ok()
            .filter(|&n| n <= MAX_SEGMENT_BYTES)
            .ok_or(ShakeError::Length { bytes })
    };
    let input = len(2)?;
    let output = len(3)?;
    if (input + output) as usize > process.execution_options().max_hash_len_bytes() {
        return Err(ShakeError::WorkLimit.into());
    }
    let output_felts = n_chunks(output).get() * 8;
    let total_felts = n_chunks(input).get() * 8 + output_felts;
    if ptr > u64::from(u32::MAX - total_felts) {
        return Err(ShakeError::Address.into());
    }
    let message = read_memory_packed_u32(process, ptr, input as usize)?;
    let mut limbs = bytes_to_packed_u32_elements(&shake256(&message, output as usize));
    limbs.resize(output_felts as usize, Felt::ZERO);
    let mut advice = AdviceStack::new();
    advice.append_for_adv_pipe(&limbs);
    Ok(vec![AdviceMutation::extend_advice_stack(advice)])
}

#[derive(Debug, thiserror::Error)]
enum ShakeError {
    #[error("SHAKE256 segment length {bytes} exceeds {MAX_SEGMENT_BYTES} bytes")]
    Length { bytes: u64 },
    #[error("SHAKE256 input and output exceed the configured hash work limit")]
    WorkLimit,
    #[error("SHAKE256 input and output buffer exceeds the u32 memory address space")]
    Address,
}
