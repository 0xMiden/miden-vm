//! Each STARK starts with the two little-endian parameter words used by the recursive
//! verifier. The body contains the layout byte, original trace heights and transcript.

use miden_core::proof::{MAX_STARK_PROOF_BYTES, StarkProof};

use super::{ProofLayout, StarkParameterError, StarkParameters};
use crate::{grinding::GrindingSchedule, pcs::PcsParams};

/// A proof's declared parameters and a borrowed view of its serialized STARK body.
pub struct ProofHeader<'a> {
    pub parameters: StarkParameters,
    pub layout: ProofLayout,
    /// Original log heights in AIR order, before any repetition for blinding.
    pub log_trace_heights: &'a [u8],
    /// The serialized STARK body, starting at the layout byte.
    pub body: &'a [u8],
}

impl<'a> ProofHeader<'a> {
    /// Checks the parameter encoding and vector lengths before allocating the transcript.
    /// The parameters remain unauthenticated until the STARK verifies.
    ///
    /// # Errors
    ///
    /// Rejects malformed parameters, an incorrect AIR count, truncated or trailing data
    /// and proofs exceeding the byte limit.
    pub fn read(proof: &'a StarkProof, num_airs: usize) -> Result<Self, HeaderError> {
        Self::parse(proof.bytes(), num_airs)
    }

    fn parse(bytes: &'a [u8], num_airs: usize) -> Result<Self, HeaderError> {
        use HeaderError::InvalidEncoding;
        check_proof_size(bytes.len())?;
        let (params, tail) = bytes.split_first_chunk::<8>().ok_or(InvalidEncoding)?;
        let (folds, body) = tail.split_first_chunk::<8>().ok_or(InvalidEncoding)?;
        let parameters = StarkParameters::from_words([*params, *folds].map(u64::from_le_bytes))?;
        let (&tag, tail) = body.split_first().ok_or(HeaderError::InvalidLayout)?;
        let layout = ProofLayout::try_from(tag).map_err(|_| HeaderError::InvalidLayout)?;
        let (log_trace_heights, tail) = read_vector(tail, 1)?;
        if log_trace_heights.len() != num_airs {
            return Err(InvalidEncoding);
        }
        // All three commitment schemes encode a field element in 8 bytes and a digest in 32.
        let (_elements, tail) = read_vector(tail, 8)?;
        let (_commitments, tail) = read_vector(tail, 32)?;
        if !tail.is_empty() {
            return Err(HeaderError::TrailingBytes);
        }
        Ok(Self {
            parameters,
            layout,
            log_trace_heights,
            body,
        })
    }
}

/// Adds the parameter header to a serialized STARK body.
///
/// Supply the PCS parameters and grinding schedule used to generate the proof. Verification
/// checks them against the transcript.
///
/// # Errors
///
/// Rejects unsupported parameters, a mismatched layout, a second header and proofs that
/// would exceed the byte limit after encoding.
pub fn encode_proof_parameters(
    proof: StarkProof,
    params: &PcsParams,
    grinding: &GrindingSchedule,
) -> Result<StarkProof, HeaderError> {
    let (mut bytes, hash) = proof.into_parts();
    check_proof_size(bytes.len() + HEADER_LEN)?;
    let layout = if params.mode().is_blinded() {
        ProofLayout::Blinded
    } else {
        ProofLayout::Ordinary
    };
    if bytes.first() != Some(&u8::from(layout)) {
        return Err(HeaderError::InvalidLayout);
    }
    let words = StarkParameters::from_pcs(params, grinding)?.words();
    bytes.splice(..0, words.into_iter().flat_map(u64::to_le_bytes));
    Ok(StarkProof::new(bytes, hash))
}

/// Errors when reading or writing a STARK proof header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    #[error(transparent)]
    InvalidParameters(#[from] StarkParameterError),
    #[error("unsupported STARK proof parameters")]
    Unsupported,
    #[error("STARK proof of {size} bytes exceeds the limit of {max} bytes")]
    ProofTooLarge { size: usize, max: usize },
    #[error("missing or unsupported STARK proof layout")]
    InvalidLayout,
    #[error("invalid STARK proof framing")]
    InvalidEncoding,
    #[error("trailing bytes after STARK proof")]
    TrailingBytes,
}

const HEADER_LEN: usize = size_of::<[u64; 2]>();

fn check_proof_size(size: usize) -> Result<(), HeaderError> {
    if size > MAX_STARK_PROOF_BYTES {
        return Err(HeaderError::ProofTooLarge { size, max: MAX_STARK_PROOF_BYTES });
    }
    Ok(())
}

// Wincode prefixes each vector with its element count as a little-endian u64.
fn read_vector(bytes: &[u8], width: usize) -> Result<(&[u8], &[u8]), HeaderError> {
    use HeaderError::InvalidEncoding;
    let (count, rest) = bytes.split_first_chunk::<8>().ok_or(InvalidEncoding)?;
    let count = usize::try_from(u64::from_le_bytes(*count)).map_err(|_| InvalidEncoding)?;
    rest.split_at_checked(count.checked_mul(width).ok_or(InvalidEncoding)?)
        .ok_or(InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use miden_core::proof::HashFunction;

    use super::*;
    use crate::grinding::{FoldingGrinding, PcsGrinding};

    fn preset() -> PcsParams {
        PcsParams::new(3, 2, 7, 27).unwrap()
    }

    fn proof(folding: FoldingGrinding) -> (StarkParameters, Vec<u8>) {
        let pcs = PcsGrinding::new(4, folding, 31).unwrap();
        let schedule = GrindingSchedule::new(1, 2, 3, pcs).unwrap();
        let params = StarkParameters::new(6, 150, schedule).unwrap();
        let mut bytes = vec![0; 26];
        bytes[1] = 1; // One AIR height followed by two empty transcript vectors.
        bytes[9] = 16;
        let proof = StarkProof::new(bytes, HashFunction::Eidos);
        let (pcs, grinding) = params.resolve(ProofLayout::Ordinary);
        let encoded = encode_proof_parameters(proof, &pcs, &grinding).unwrap();
        (params, encoded.into_parts().0)
    }

    #[test]
    fn encoding_requires_an_unprefixed_body_with_the_selected_layout() {
        let (params, encoded) = proof(FoldingGrinding::uniform(0));
        let (pcs, grinding) = params.resolve(ProofLayout::Ordinary);
        let mut blinded = encoded[HEADER_LEN..].to_vec();
        blinded[0] = ProofLayout::Blinded.into();
        for bytes in [encoded, blinded, Vec::new()] {
            let proof = StarkProof::new(bytes, HashFunction::Eidos);
            assert!(matches!(
                encode_proof_parameters(proof, &pcs, &grinding),
                Err(HeaderError::InvalidLayout)
            ));
        }
    }

    #[test]
    fn proof_size_includes_the_parameter_header() {
        // Seven heights leave a whole number of eight-byte elements at the byte limit.
        let mut bytes = Vec::with_capacity(MAX_STARK_PROOF_BYTES);
        bytes.push(ProofLayout::Ordinary.into());
        bytes.extend(7u64.to_le_bytes());
        bytes.extend([16; 7]);
        let elements = (MAX_STARK_PROOF_BYTES - HEADER_LEN - bytes.len() - 16) / 8;
        bytes.extend((elements as u64).to_le_bytes());
        bytes.resize(bytes.len() + elements * 8, 0);
        bytes.extend(0u64.to_le_bytes());
        let body = StarkProof::new(bytes, HashFunction::Eidos);
        let proof = encode_proof_parameters(body, &preset(), &GrindingSchedule::NONE).unwrap();
        assert_eq!(proof.bytes().len(), MAX_STARK_PROOF_BYTES);
        ProofHeader::read(&proof, 7).unwrap();
        drop(proof);

        let size = MAX_STARK_PROOF_BYTES + 1;
        let body = StarkProof::new(vec![0; size - HEADER_LEN], HashFunction::Eidos);
        assert_eq!(
            encode_proof_parameters(body, &preset(), &GrindingSchedule::NONE).err(),
            Some(HeaderError::ProofTooLarge { size, max: MAX_STARK_PROOF_BYTES })
        );
    }

    #[test]
    fn parameter_words_precede_the_layout_in_little_endian_order() {
        let (_, bytes) = proof(FoldingGrinding::uniform(4));
        assert_eq!(&bytes[..8], &[6, 150, 0, 1, 2, 3, 4, 0]);
        assert_eq!(&bytes[8..16], &(4u64 | (31 << 55)).to_le_bytes());
        assert_eq!(bytes[16], 0);
    }

    #[test]
    fn header_preserves_the_fold_declaration() {
        for folding in [
            FoldingGrinding::uniform(31),
            FoldingGrinding::per_round(&[]).unwrap(),
            FoldingGrinding::per_round(&[1, 0, 31, 0, 4, 5, 0, 7, 8, 9, 0]).unwrap(),
        ] {
            let (params, bytes) = proof(folding);
            let header = ProofHeader::parse(&bytes, 1).unwrap();
            assert_eq!(header.parameters, params);
            assert_eq!(header.log_trace_heights, [16]);
            assert_eq!(header.layout, ProofLayout::Ordinary);
            assert_eq!(header.body, &bytes[16..]);
        }
    }

    #[test]
    fn both_layouts_require_the_two_parameter_words_at_offset_zero() {
        let (_, mut bytes) = proof(FoldingGrinding::uniform(0));
        for layout in [ProofLayout::Ordinary, ProofLayout::Blinded] {
            bytes[HEADER_LEN] = layout.into();
            let header = ProofHeader::parse(&bytes, 1).unwrap();
            assert_eq!(header.layout, layout);
            let mut tagged = vec![0x80];
            tagged.extend_from_slice(&bytes);
            for input in [header.body, &tagged] {
                assert!(matches!(
                    ProofHeader::parse(input, 1),
                    Err(HeaderError::InvalidParameters(_))
                ));
            }
        }
    }

    #[test]
    fn unsupported_parameters_are_rejected_before_reading_the_body() {
        use StarkParameterError::{InvalidEncoding, LogBlowup, QueryCount};

        let (_, bytes) = proof(FoldingGrinding::uniform(4));
        // Omit the body so parsing it first would report a missing layout.
        for (i, value, error) in [
            (0, 2, LogBlowup(2)),
            (0, 7, LogBlowup(7)),
            (1, 6, QueryCount(6)),
            (1, 151, QueryCount(151)),
            (2, 1, QueryCount(150 + 256)),
            (3, 32, InvalidEncoding),
            (7, 13, InvalidEncoding),
        ] {
            let mut header = bytes[..HEADER_LEN].to_vec();
            header[i] = value;
            assert_eq!(ProofHeader::parse(&header, 1).err(), Some(error.into()));
        }
    }

    #[test]
    fn proof_header_requires_one_height_per_expected_air() {
        let (_, bytes) = proof(FoldingGrinding::uniform(4));
        ProofHeader::parse(&bytes, 1).unwrap();
        for expected in [0, 2] {
            assert!(matches!(
                ProofHeader::parse(&bytes, expected),
                Err(HeaderError::InvalidEncoding)
            ));
        }
    }

    #[test]
    fn header_rejects_noncanonical_words_and_malformed_lengths() {
        let (_, bytes) = proof(FoldingGrinding::uniform(4));
        for len in 0..bytes.len() {
            assert!(ProofHeader::parse(&bytes[..len], 1).is_err());
        }
        for (i, value) in [(8, 32), (15, 0x80), (16, 1), (26, 255), (34, 255)] {
            let mut bad = bytes.clone();
            bad[i] = value;
            assert!(ProofHeader::parse(&bad, 1).is_err(), "byte {i} = {value}");
        }
        for offset in [17, 26, 34] {
            let mut bad = bytes.clone();
            bad[offset..offset + 8].fill(255);
            assert!(ProofHeader::parse(&bad, 1).is_err());
        }
        let mut extra = bytes;
        extra.push(0);
        assert!(matches!(ProofHeader::parse(&extra, 1), Err(HeaderError::TrailingBytes)));
    }
}
