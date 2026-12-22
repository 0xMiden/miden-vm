//! SHAKE256 assertions over packed input and output bytes.

use alloc::{vec, vec::Vec};

use miden_core::{
    deferred::{
        DataChunk, DeferredContext, EidosFrame, Node, NodeType, Payload, Precompile,
        PrecompileError, WorkItem,
    },
    program::domain::Fips202PrecompileDomain,
};
use miden_crypto::hash::eidos::{DomainTag, EidosDomain};
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

use crate::{HASH_WORK, chunks_to_bytes_exact, n_chunks};

/// Each input or output segment holds at most 2^16 independently addressed 32-byte chunks.
pub const MAX_SEGMENT_BYTES: u32 = 32 * (1 << 16);
/// Operation identifier in the FIPS 202 claim frame.
pub const SHAKE256_OP: u32 = 1;

/// A data node committing to separately padded SHAKE256 input and output segments.
pub struct Shake256Precompile;

impl Precompile for Shake256Precompile {
    fn name(&self) -> &'static str {
        "shake256"
    }

    fn domain(&self) -> DomainTag {
        Fips202PrecompileDomain::TAG
    }

    fn decode(&self, [op, input, output]: [u32; 3]) -> Option<NodeType> {
        shake256_lengths([op, input, output]).map(|_| NodeType::Data)
    }

    fn validate_payload(&self, [_, input, output]: [u32; 3], payload: &Payload) -> bool {
        let count = n_chunks(input).get() + n_chunks(output).get();
        payload.as_data().is_ok_and(|chunks| chunks.len() == count as usize)
    }

    fn work(&self, [_, input, output]: [u32; 3], _: &Payload) -> Result<WorkItem, PrecompileError> {
        Ok(WorkItem::new(
            HASH_WORK,
            input.checked_add(output).ok_or(PrecompileError::InvalidNode)?,
        ))
    }

    fn evaluate(
        &self,
        [_, input, output]: [u32; 3],
        payload: &Payload,
        _: &mut DeferredContext<'_>,
    ) -> Result<Node, PrecompileError> {
        let (message, expected) = decode_shake256(input, output, payload.as_data()?)?;
        if shake256(&message, expected.len()) != expected {
            return Err(PrecompileError::AssertionFailed);
        }
        Ok(Node::TRUE)
    }
}

fn shake256_lengths([op, input, output]: [u32; 3]) -> Option<(u32, u32)> {
    (op == SHAKE256_OP && input <= MAX_SEGMENT_BYTES && output <= MAX_SEGMENT_BYTES)
        .then_some((input, output))
}

/// Encodes the unpadded input and output byte lengths in a SHAKE256 claim frame.
/// The precompile accepts lengths up to [`MAX_SEGMENT_BYTES`] per segment.
pub fn shake256_frame(input: u32, output: u32) -> EidosFrame {
    EidosFrame::for_domain(Fips202PrecompileDomain, [SHAKE256_OP, input, output])
}

/// Returns the input and requested output lengths of a supported SHAKE256 claim.
pub fn shake256_frame_lengths(frame: EidosFrame) -> Option<(u32, u32)> {
    if frame.domain() != Fips202PrecompileDomain::TAG {
        return None;
    }
    shake256_lengths(frame.params())
}

/// Returns the supplied input and claimed output as bytes. Each segment has its own zero padding
/// to a 32-byte chunk boundary. An empty segment occupies one all-zero chunk.
///
/// Returns [`PrecompileError::InvalidNode`] for an unsupported length, an incorrect chunk count,
/// a limb outside the u32 range, or nonzero padding. To verify the claim, compare the returned
/// output with the same number of bytes from [`shake256`].
pub fn decode_shake256(
    input: u32,
    output: u32,
    chunks: &[DataChunk],
) -> Result<(Vec<u8>, Vec<u8>), PrecompileError> {
    shake256_lengths([SHAKE256_OP, input, output]).ok_or(PrecompileError::InvalidNode)?;
    let input_chunks = n_chunks(input).get() as usize;
    let (message, expected) =
        chunks.split_at_checked(input_chunks).ok_or(PrecompileError::InvalidNode)?;
    Ok((
        chunks_to_bytes_exact(message, input_chunks, input as usize)?,
        chunks_to_bytes_exact(expected, n_chunks(output).get() as usize, output as usize)?,
    ))
}

/// Returns the requested byte prefix of SHAKE256(input).
pub fn shake256(input: &[u8], output_bytes: usize) -> Vec<u8> {
    let mut state = Shake256::default();
    state.update(input);
    let mut output = vec![0; output_bytes];
    state.finalize_xof().read(&mut output);
    output
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;

    use miden_core::{
        Felt,
        deferred::{PrecompileWitness, PrecompileWitnessEntry},
    };

    use super::*;
    use crate::{default_verification_precompile_limits, registry};

    fn claim(params: [u32; 3], chunks: Vec<[Felt; 8]>) -> PrecompileWitness {
        PrecompileWitness::from_entries(vec![PrecompileWitnessEntry::Data {
            frame: EidosFrame::new(Fips202PrecompileDomain::TAG, params),
            chunks,
        }])
        .unwrap()
    }

    #[test]
    fn shake256_frame_limits_each_segment_independently() {
        let max = MAX_SEGMENT_BYTES;
        for (input, output) in [(max, 0), (0, max), (max, max)] {
            let frame = shake256_frame(input, output);
            assert_eq!(shake256_frame_lengths(frame), Some((input, output)));
        }
        for (input, output) in [(max + 1, 0), (0, max + 1)] {
            let frame = shake256_frame(input, output);
            assert_eq!(shake256_frame_lengths(frame), None, "input={input}, output={output}");
        }
    }

    #[test]
    fn shake256_validates_lengths_padding_and_digest() {
        let registry = Arc::new(registry());
        let limits = default_verification_precompile_limits();
        let zero = [Felt::ZERO; 8];
        let input = [0x12];
        let digest = shake256(&input, 1);
        let mut message = zero;
        message[0] = Felt::from_u32(input[0] as u32);
        let mut output = zero;
        output[0] = Felt::from_u32(digest[0] as u32);
        let params = [1, 1, 1];
        let evaluate =
            |data| claim(params, data).prepare(Arc::clone(&registry), &limits).unwrap().evaluate();
        evaluate(vec![message, output]).unwrap();
        let mut wrong = output;
        wrong[0] = Felt::from_u32((digest[0] ^ 1) as u32);
        assert!(matches!(
            evaluate(vec![message, wrong]).unwrap_err().root(),
            PrecompileError::AssertionFailed
        ));
        let mut padded = message;
        padded[0] += Felt::from_u32(256);
        let mut wide = output;
        wide[0] += Felt::new_unchecked(1 << 32);
        for malformed in [vec![padded, output], vec![message, wide]] {
            assert!(matches!(
                evaluate(malformed).unwrap_err().root(),
                PrecompileError::InvalidNode
            ));
        }
        for (params, data) in [
            (params, vec![message]),
            (params, vec![message, output, zero]),
            ([2, 1, 1], vec![message, output]),
            ([1, 0, MAX_SEGMENT_BYTES + 1], vec![zero, zero]),
        ] {
            assert!(claim(params, data).prepare(Arc::clone(&registry), &limits).is_err());
        }
        claim([1, 0, 0], vec![zero, zero])
            .prepare(registry, &limits)
            .unwrap()
            .evaluate()
            .unwrap();
    }
}
