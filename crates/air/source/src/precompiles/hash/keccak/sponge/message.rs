//! Sponge requests for Keccak-256 and FIPS 202 claims.

use miden_core::field::Algebra;
use miden_stark::lookup::{Challenges, LookupMessage};

use crate::precompiles::relations::BusId;

/// The sponge consumes this request on the first row of an invocation on [`BusId::KeccakSponge`].
///
/// Each 32-byte chunk occupies four 64-bit lanes. An empty segment uses one zero chunk.
/// FIPS 202 requests place the output immediately after the padded input. The Keccak-256
/// node reads its digest directly from the final permutation and sets the output fields to zero.
#[derive(Debug, Clone)]
pub struct KeccakSpongeMsg<E> {
    /// Index of the first sponge row.
    pub sponge_seq_id: E,
    /// Lane index of the first input chunk.
    pub chunk_ptr: E,
    /// Input length in bytes before padding.
    pub len_bytes: E,
    /// Operation code, as returned by [`SpongeOp::code`](super::SpongeOp::code).
    pub op: E,
    /// Lane index of the first FIPS 202 output chunk.
    pub output_chunk_ptr: E,
    /// Number of FIPS 202 output bytes requested.
    pub output_len: E,
    /// Index of the first lane past the padded FIPS 202 output.
    pub output_end: E,
}

impl<E, EF> LookupMessage<E, EF> for KeccakSpongeMsg<E>
where
    E: Algebra<E>,
    EF: Algebra<E>,
{
    fn encode(&self, challenges: &Challenges<EF>) -> EF {
        challenges.encode(
            BusId::KeccakSponge as usize,
            [
                self.sponge_seq_id.clone(),
                self.chunk_ptr.clone(),
                self.len_bytes.clone(),
                self.op.clone(),
                self.output_chunk_ptr.clone(),
                self.output_len.clone(),
                self.output_end.clone(),
            ],
        )
    }
}
