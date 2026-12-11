//! SHAKE256 assertions over packed input and output bytes.

use alloc::{vec, vec::Vec};

use miden_core::{
    deferred::{DeferredContext, Node, NodeType, Payload, Precompile, PrecompileError, WorkItem},
    program::domain::Fips202PrecompileDomain,
};
use miden_crypto::hash::eidos::{DomainTag, EidosDomain};
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

use crate::{HASH_WORK, chunks_to_bytes_exact, n_chunks};

/// Each segment is indexed by a zero-based 16-bit chunk index in the PQ-PVM frame.
pub const MAX_SEGMENT_BYTES: u32 = 32 * (1 << 16);
const SHAKE256_OP: u32 = 1;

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
        (op == SHAKE256_OP && input <= MAX_SEGMENT_BYTES && output <= MAX_SEGMENT_BYTES)
            .then_some(NodeType::Data)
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
        let input_chunks = n_chunks(input).get() as usize;
        let (message, expected) = payload
            .as_data()?
            .split_at_checked(input_chunks)
            .ok_or(PrecompileError::InvalidNode)?;
        let message = chunks_to_bytes_exact(message, input_chunks, input as usize)?;
        let expected =
            chunks_to_bytes_exact(expected, n_chunks(output).get() as usize, output as usize)?;
        if shake256(&message, expected.len()) != expected {
            return Err(PrecompileError::AssertionFailed);
        }
        Ok(Node::TRUE)
    }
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
        deferred::{EidosFrame, PrecompileWitness, PrecompileWitnessEntry},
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
