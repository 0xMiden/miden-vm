//! Merkle openings for the recursive security estimator.

use alloc::{vec, vec::Vec};

use miden_air::profiles::FINITE_PROFILES;
use miden_core::{Felt, events::EventName};
use miden_processor::{ProcessorState, advice::AdviceMutation, event::EventError};

/// Requests a profile for the two packed proof parameters and the shape index below them.
pub const OPEN_PROFILE_EVENT_NAME: EventName =
    EventName::new("miden::core::stark::security::open_profile");

pub(crate) fn handle_open_profile(
    process: &ProcessorState,
) -> Result<Vec<AdviceMutation>, EventError> {
    let words = core::array::from_fn(|i| process.get_stack_item(i + 1).as_canonical_u64());
    let shape = u8::try_from(process.get_stack_item(3).as_canonical_u64())?;
    let (rank, inner_nodes) = FINITE_PROFILES.open(shape, words)?;
    Ok(vec![
        AdviceMutation::extend_advice_stack_with([Felt::from(rank)]),
        AdviceMutation::ExtendMerkleStore { inner_nodes },
    ])
}
