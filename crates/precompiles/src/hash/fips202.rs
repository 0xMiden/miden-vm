//! FIPS 202 assertions over packed input and output bytes: SHAKE256 prefixes and SHA3-512 digests.

use alloc::{vec, vec::Vec};

use miden_core::{
    deferred::{
        DataChunk, DeferredContext, EidosFrame, Node, NodeType, Payload, Precompile,
        PrecompileError, WorkItem,
    },
    program::domain::Fips202PrecompileDomain,
};
use miden_crypto::hash::eidos::{DomainTag, EidosDomain};
use sha3::{Digest, Sha3_512};
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

use crate::{HASH_WORK, chunks_to_bytes_exact, n_chunks};

// CONSTANTS
// =================================================================================================

/// Each input or output segment holds at most 2^16 independently addressed 32-byte chunks.
pub const MAX_SEGMENT_BYTES: u32 = 32 * (1 << 16);
/// The operation of a SHAKE256 claim, in the first frame parameter.
pub const SHAKE256_OP: u32 = 1;
/// The operation of a SHA3-512 claim, in the first frame parameter.
pub const SHA3_512_OP: u32 = 2;
/// Length of a SHA3-512 digest in bytes.
pub const SHA3_512_DIGEST_BYTES: u32 = 64;

// FIPS 202 PRECOMPILE
// =================================================================================================

/// Verifies a SHAKE256 prefix or a SHA3-512 digest.
///
/// The frame specifies the operation and both byte lengths. The payload holds the input
/// followed by the claimed output, each independently padded to a whole number of 32-byte
/// chunks. An empty segment occupies one zero chunk.
pub struct Fips202Precompile;

impl Precompile for Fips202Precompile {
    fn name(&self) -> &'static str {
        "fips202"
    }

    fn domain(&self) -> DomainTag {
        Fips202PrecompileDomain::TAG
    }

    fn decode(&self, params: [u32; 3]) -> Option<NodeType> {
        Fips202Request::from_params(params).map(|_| NodeType::Data)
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
        params: [u32; 3],
        payload: &Payload,
        _: &mut DeferredContext<'_>,
    ) -> Result<Node, PrecompileError> {
        let request = Fips202Request::from_params(params).ok_or(PrecompileError::InvalidNode)?;
        request.verify(payload.as_data()?)?;
        Ok(Node::TRUE)
    }
}

// CLAIM ENCODING AND DECODING
// =================================================================================================

/// The operation and segment lengths authenticated by a FIPS 202 claim.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Fips202Request {
    /// A SHAKE256 output prefix. Both lengths count bytes before padding.
    Shake256 { input: u32, output: u32 },
    /// SHA3-512 with the input length in bytes before padding.
    Sha3_512 { input: u32 },
}

impl Fips202Request {
    /// Decodes a supported frame, checking the domain and both byte lengths.
    pub fn from_frame(frame: EidosFrame) -> Option<Self> {
        if frame.domain() != Fips202PrecompileDomain::TAG {
            return None;
        }
        Self::from_params(frame.params())
    }

    /// Encodes the operation and unpadded byte lengths in the claim frame.
    pub fn frame(self) -> EidosFrame {
        match self {
            Self::Shake256 { input, output } => shake256_frame(input, output),
            Self::Sha3_512 { input } => EidosFrame::for_domain(
                Fips202PrecompileDomain,
                [SHA3_512_OP, input, SHA3_512_DIGEST_BYTES],
            ),
        }
    }

    /// Number of input bytes before chunk padding.
    pub fn input_len(self) -> u32 {
        match self {
            Self::Shake256 { input, .. } | Self::Sha3_512 { input } => input,
        }
    }

    /// Number of output bytes before chunk padding.
    pub fn output_len(self) -> u32 {
        match self {
            Self::Shake256 { output, .. } => output,
            Self::Sha3_512 { .. } => SHA3_512_DIGEST_BYTES,
        }
    }

    /// Verifies the claimed output and returns the unpadded input bytes.
    ///
    /// Returns [`PrecompileError::InvalidNode`] for invalid lengths, chunk counts, limbs or
    /// padding, and [`PrecompileError::AssertionFailed`] if the output differs from the hash.
    pub fn verify(self, chunks: &[DataChunk]) -> Result<Vec<u8>, PrecompileError> {
        let (message, expected) = decode_segments(self.input_len(), self.output_len(), chunks)?;
        let matches = match self {
            Self::Shake256 { .. } => shake256(&message, expected.len()) == expected,
            Self::Sha3_512 { .. } => sha3_512(&message).as_slice() == expected,
        };
        matches.then_some(message).ok_or(PrecompileError::AssertionFailed)
    }

    fn from_params([op, input, output]: [u32; 3]) -> Option<Self> {
        if input > MAX_SEGMENT_BYTES || output > MAX_SEGMENT_BYTES {
            return None;
        }
        match (op, output) {
            (SHAKE256_OP, _) => Some(Self::Shake256 { input, output }),
            (SHA3_512_OP, SHA3_512_DIGEST_BYTES) => Some(Self::Sha3_512 { input }),
            _ => None,
        }
    }
}

/// Encodes the unpadded input and output byte lengths in a SHAKE256 claim frame.
/// The precompile accepts lengths up to [`MAX_SEGMENT_BYTES`] per segment.
pub fn shake256_frame(input: u32, output: u32) -> EidosFrame {
    EidosFrame::for_domain(Fips202PrecompileDomain, [SHAKE256_OP, input, output])
}

/// Returns the input and requested output lengths of a supported SHAKE256 claim.
pub fn shake256_frame_lengths(frame: EidosFrame) -> Option<(u32, u32)> {
    match Fips202Request::from_frame(frame)? {
        Fips202Request::Shake256 { input, output } => Some((input, output)),
        Fips202Request::Sha3_512 { .. } => None,
    }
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
    decode_segments(input, output, chunks)
}

fn decode_segments(
    input: u32,
    output: u32,
    chunks: &[DataChunk],
) -> Result<(Vec<u8>, Vec<u8>), PrecompileError> {
    if input > MAX_SEGMENT_BYTES || output > MAX_SEGMENT_BYTES {
        return Err(PrecompileError::InvalidNode);
    }
    let input_chunks = n_chunks(input).get() as usize;
    let (message, expected) =
        chunks.split_at_checked(input_chunks).ok_or(PrecompileError::InvalidNode)?;
    Ok((
        chunks_to_bytes_exact(message, input_chunks, input as usize)?,
        chunks_to_bytes_exact(expected, n_chunks(output).get() as usize, output as usize)?,
    ))
}

// HASH FUNCTIONS
// =================================================================================================

/// Returns the requested byte prefix of SHAKE256(input).
pub fn shake256(input: &[u8], output_bytes: usize) -> Vec<u8> {
    let mut state = Shake256::default();
    state.update(input);
    let mut output = vec![0; output_bytes];
    state.finalize_xof().read(&mut output);
    output
}

/// Returns SHA3-512(input).
pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    Sha3_512::digest(input).into()
}

// TESTS
// =================================================================================================

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;

    use miden_core::{
        Felt,
        deferred::{PrecompileWitness, PrecompileWitnessEntry},
    };

    use super::*;
    use crate::{default_verification_precompile_limits, registry};

    /// The segment limit written out, so that a change to `MAX_SEGMENT_BYTES` fails these tests.
    const SEGMENT_LIMIT: u32 = 2_097_152;

    fn claim(params: [u32; 3], chunks: Vec<[Felt; 8]>) -> PrecompileWitness {
        PrecompileWitness::from_entries(vec![PrecompileWitnessEntry::Data {
            frame: EidosFrame::new(Fips202PrecompileDomain::TAG, params),
            chunks,
        }])
        .unwrap()
    }

    #[test]
    fn shake256_frame_limits_each_segment_independently() {
        let max = SEGMENT_LIMIT;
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
            ([1, 0, SEGMENT_LIMIT + 1], vec![zero, zero]),
        ] {
            assert!(claim(params, data).prepare(Arc::clone(&registry), &limits).is_err());
        }
        claim([1, 0, 0], vec![zero, zero])
            .prepare(registry, &limits)
            .unwrap()
            .evaluate()
            .unwrap();
    }

    #[test]
    fn sha3_512_checks_the_input_bound_and_digest_length() {
        let registry = registry();
        for input in [0, 33, 64, SEGMENT_LIMIT] {
            let request = Fips202Request::Sha3_512 { input };
            assert_eq!(Fips202Request::from_frame(request.frame()), Some(request));
        }
        for params in [[2, SEGMENT_LIMIT + 1, 64], [2, 64, 63], [2, 64, 65], [3, 64, 64]] {
            let frame = EidosFrame::for_domain(Fips202PrecompileDomain, params);
            let err = registry.decode_precompile_frame(frame).expect_err("invalid frame");
            assert!(matches!(err.root(), PrecompileError::InvalidNode), "{params:?}: {err:?}");
        }
    }

    #[test]
    fn sha3_512_verifies_the_digest() {
        let registry = Arc::new(registry());
        let limits = default_verification_precompile_limits();
        let input: Vec<u8> = (0..64).collect();
        // hashlib.sha3_512(bytes(range(64))).hexdigest()
        let digest = miden_crypto::utils::hex_to_bytes::<64>(concat!(
            "0xcb29601efbee71f4dfbb7f1c2bdaeafdb212df6ae35f8bb1ee6c0a245b99f3f3",
            "5a82957567a30cfb01ae28b94c7223a62c5c786e8624b8faddcb913e3ab2ce71",
        ))
        .unwrap();
        let evaluate = |output: &[u8]| {
            let node = Node::chunks_from_bytes(&[input.as_slice(), output].concat());
            claim([2, 64, 64], node.payload().as_chunks().to_vec())
                .prepare(Arc::clone(&registry), &limits)
                .unwrap()
                .evaluate()
        };
        evaluate(&digest).unwrap();
        let prefix = shake256(&input, 64);
        assert!(matches!(
            evaluate(&prefix).unwrap_err().root(),
            PrecompileError::AssertionFailed
        ));
    }
}
