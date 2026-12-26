//! Versioned Miden wire format. Keep the two transcript streams in their original wincode
//! format. Read and bound the variable lengths before asking serde to allocate either vector.

use alloc::vec::Vec;
use core::num::NonZeroU32;

use miden_core::{Felt, proof::MAX_STARK_PROOF_BYTES};
use miden_serde_utils::deserialize_schema_exact;
use p3_symmetric::Hash;
use serde::{Serialize, de::DeserializeOwned};
use serde_wincode::{SerdeCompat, wincode};

use super::{StarkProofData, TranscriptData};
use crate::{
    ProofMode, ProtocolParams, VerifierLimits,
    grinding::{FoldingGrinding, GrindingSchedule},
    pcs::PcsParamsError,
};

// Legacy payloads started with a layout (0 or 2). Never interpret one as a version.
const VERSION: u8 = 4;
const HEADER_LEN: usize = 15;
const EXPLICIT: u8 = 0x80;
const COMMITMENT_BYTES: usize = 32;

// The in-memory size used to recheck limits must agree with the fixed Miden wire widths.
const _: () = {
    assert!(size_of::<Felt>() == 8);
    assert!(size_of::<Hash<Felt, u8, 32>>() == COMMITMENT_BYTES);
    assert!(size_of::<Hash<Felt, u64, 4>>() == COMMITMENT_BYTES);
};

/// Commitments supported by the Miden proof codec. Both digest representations
/// have a fixed 32-byte encoding with no per-commitment length or padding.
pub trait WireCommitment: sealed::Sealed + Serialize + DeserializeOwned {}

mod sealed {
    use super::{Felt, Hash};

    pub trait Sealed {}
    impl Sealed for Hash<Felt, u8, 32> {}
    impl Sealed for Hash<Felt, u64, 4> {}
}

impl WireCommitment for Hash<Felt, u8, 32> {}
impl WireCommitment for Hash<Felt, u64, 4> {}

#[derive(Debug, thiserror::Error)]
pub enum ProofDecodingError {
    #[error("unsupported STARK proof version {0}")]
    Version(u8),
    #[error("invalid STARK proof header")]
    InvalidHeader,
    #[error("invalid STARK proof length or trace count")]
    InvalidLength,
    #[error(transparent)]
    Parameters(#[from] PcsParamsError),
    #[error(transparent)]
    Transcript(#[from] wincode::error::ReadError),
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8], ProofDecodingError> {
    let (bytes, rest) = input.split_at_checked(len).ok_or(ProofDecodingError::InvalidLength)?;
    *input = rest;
    Ok(bytes)
}

fn count(input: &mut &[u8]) -> Result<usize, ProofDecodingError> {
    let n = u64::from_le_bytes(take(input, 8)?.try_into().unwrap());
    n.try_into().map_err(|_| ProofDecodingError::InvalidLength)
}

/// Unauthenticated parameters and the still-unallocated body of a Miden STARK proof.
#[derive(Debug)]
pub struct ProofHeader<'a> {
    params: ProtocolParams,
    body: &'a [u8],
}

impl<'a> ProofHeader<'a> {
    /// Read the fixed prefix, at most 63 explicit difficulties and optional masking values.
    pub fn read(bytes: &'a [u8]) -> Result<Self, ProofDecodingError> {
        if bytes.len() > MAX_STARK_PROOF_BYTES {
            return Err(ProofDecodingError::InvalidLength);
        }
        let (&version, mut body) = bytes.split_first().ok_or(ProofDecodingError::InvalidLength)?;
        if version != VERSION {
            return Err(ProofDecodingError::Version(version));
        }
        let fields = take(&mut body, HEADER_LEN - 1)?;
        let folding = match fields[13] {
            bits @ 0..=31 => FoldingGrinding::uniform(bits),
            tag @ EXPLICIT..=0xbf => {
                FoldingGrinding::per_round(take(&mut body, usize::from(tag - EXPLICIT))?)?
            },
            _ => return Err(ProofDecodingError::InvalidHeader),
        };
        let mode = match fields[0] {
            0 => ProofMode::Clear,
            2 => {
                let extra = u32::from_le_bytes(take(&mut body, 4)?.try_into().unwrap());
                ProofMode::Blinded {
                    extra_final_coefficients: NonZeroU32::new(extra)
                        .ok_or(ProofDecodingError::InvalidHeader)?,
                    salt_width: take(&mut body, 1)?[0],
                }
            },
            _ => return Err(ProofDecodingError::InvalidHeader),
        };
        let params = ProtocolParams {
            mode,
            log_blowup: fields[1],
            log_folding_arity: fields[2],
            log_final_degree: fields[3],
            num_queries: u32::from_le_bytes(fields[4..8].try_into().unwrap()),
            grinding: GrindingSchedule {
                auxiliary: fields[8],
                composition: fields[9],
                ood: fields[10],
                deep: fields[11],
                query: fields[12],
                folding,
            },
        };
        Ok(Self { params, body })
    }

    /// Candidate protocol, for selecting a policy and trusted preprocessing commitment.
    pub fn params(&self) -> &ProtocolParams {
        &self.params
    }

    /// Decode the body only after applying the verifier's limits and trusted AIR count.
    /// All Miden backends encode field elements in 8 bytes and commitments in 32.
    pub fn decode<C: WireCommitment>(
        self,
        limits: &VerifierLimits,
        num_traces: usize,
    ) -> Result<StarkProofData<Felt, C>, ProofDecodingError> {
        let mut input = self.body;
        limits.check_size(input.len() + self.params.header_size())?;
        limits.check::<Felt>(&self.params)?;
        if !(1..=256).contains(&num_traces) || count(&mut input)? != num_traces {
            return Err(ProofDecodingError::InvalidLength);
        }
        let heights = take(&mut input, num_traces)?;
        let transcript_bytes = input;
        for width in [size_of::<Felt>(), COMMITMENT_BYTES] {
            let len =
                count(&mut input)?.checked_mul(width).ok_or(ProofDecodingError::InvalidLength)?;
            take(&mut input, len)?;
        }
        if !input.is_empty() {
            return Err(wincode::error::ReadError::TrailingBytes.into());
        }
        let config = wincode::config::Configuration::default()
            .with_preallocation_size_limit::<MAX_STARK_PROOF_BYTES>();
        let transcript = deserialize_schema_exact::<SerdeCompat<TranscriptData<Felt, C>>, _>(
            transcript_bytes,
            config,
        )?;
        Ok(StarkProofData {
            params: self.params,
            log_trace_heights: heights.to_vec(),
            transcript,
        })
    }
}

impl ProtocolParams {
    pub(super) fn header_size(&self) -> usize {
        HEADER_LEN
            + self.grinding.folding.per_round_bits().unwrap_or_default().len()
            + if self.mode.is_blinded() { 5 } else { 0 }
    }
}

impl<C: WireCommitment> StarkProofData<Felt, C> {
    /// Serialize a Miden proof using the versioned inner format.
    pub fn to_bytes(&self) -> Result<Vec<u8>, wincode::error::WriteError> {
        let mut bytes = Vec::with_capacity(self.size_in_bytes());
        let params = &self.params;
        bytes.extend([
            VERSION,
            params.mode.layout_tag(),
            params.log_blowup,
            params.log_folding_arity,
            params.log_final_degree,
        ]);
        bytes.extend(params.num_queries.to_le_bytes());
        let g = params.grinding;
        bytes.extend([g.auxiliary, g.composition, g.ood, g.deep, g.query]);
        if let Some(entries) = g.folding.per_round_bits() {
            bytes.push(EXPLICIT | entries.len() as u8);
            bytes.extend_from_slice(entries);
        } else {
            bytes.push(g.folding.uniform_bits().unwrap() as u8);
        }
        if let ProofMode::Blinded { extra_final_coefficients, salt_width } = params.mode {
            bytes.extend(extra_final_coefficients.get().to_le_bytes());
            bytes.push(salt_width);
        }
        bytes.extend((self.num_traces() as u64).to_le_bytes());
        bytes.extend_from_slice(&self.log_trace_heights);
        <SerdeCompat<TranscriptData<Felt, C>> as wincode::config::Serialize<_>>::serialize_into(
            &mut bytes,
            &self.transcript,
            wincode::config::Configuration::default(),
        )?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::NativeLimits;

    fn proof<C>(
        folding: FoldingGrinding,
        mode: ProofMode,
        commitment: C,
    ) -> StarkProofData<Felt, C> {
        StarkProofData {
            params: ProtocolParams {
                log_blowup: 4,
                log_folding_arity: 2,
                log_final_degree: 7,
                num_queries: 29,
                mode,
                grinding: GrindingSchedule {
                    auxiliary: 1,
                    composition: 2,
                    ood: 3,
                    deep: 4,
                    query: 5,
                    folding,
                },
            },
            log_trace_heights: vec![6, 16],
            transcript: TranscriptData::new(vec![Felt::new_unchecked(42)], vec![commitment]),
        }
    }

    #[test]
    fn versioned_encoding_preserves_every_schedule_and_mode() {
        check_encoding(Hash::<Felt, u8, 32>::from([1; 32]));
        check_encoding(Hash::<Felt, u64, 4>::from([1, 2, 3, 4]));
    }

    fn check_encoding<C: WireCommitment + Copy + core::fmt::Debug + PartialEq>(commitment: C) {
        let blinded = ProofMode::Blinded {
            extra_final_coefficients: NonZeroU32::new(16).unwrap(),
            salt_width: 4,
        };
        for mode in [ProofMode::Clear, blinded] {
            for folding in [
                FoldingGrinding::uniform(0),
                FoldingGrinding::per_round(&[]).unwrap(),
                FoldingGrinding::per_round(&[7, 0, 0]).unwrap(),
                FoldingGrinding::per_round(&[31; 63]).unwrap(),
            ] {
                let original = proof(folding, mode, commitment);
                let bytes = original.to_bytes().unwrap();
                // Three u64 counts, two heights, one field element and one 32-byte digest.
                assert_eq!(bytes.len(), original.params().header_size() + 3 * 8 + 2 + 8 + 32);
                assert_eq!(bytes.len(), original.size_in_bytes());
                let decoded = ProofHeader::read(&bytes)
                    .unwrap()
                    .decode::<C>(&VerifierLimits::Native(NativeLimits::default()), 2)
                    .unwrap();
                assert_eq!(decoded.params(), original.params());
                assert_eq!(decoded.transcript.commitments(), &[commitment]);
                assert_eq!(decoded.to_bytes().unwrap(), bytes);
            }
        }
    }

    #[test]
    fn malformed_proof_lengths_tags_and_limits_fail_closed() {
        type Proof = StarkProofData<Felt, Hash<Felt, u8, 32>>;
        let proof: Proof = proof(FoldingGrinding::uniform(4), ProofMode::Clear, [1; 32].into());
        let mut bytes = proof.to_bytes().unwrap();
        let decode = |bytes: &[u8], limits: NativeLimits| -> Result<Proof, _> {
            ProofHeader::read(bytes)?.decode(&VerifierLimits::Native(limits), 2)
        };
        for prefix in 0..bytes.len() {
            assert!(decode(&bytes[..prefix], NativeLimits::default()).is_err());
        }
        for (index, value) in [(0, 0), (0, 2), (0, 3), (1, 1), (9, 32), (14, 32), (14, 0xc0)] {
            let mut invalid = bytes.clone();
            invalid[index] = value;
            assert!(decode(&invalid, NativeLimits::default()).is_err());
        }
        for offset in [HEADER_LEN, HEADER_LEN + 10, HEADER_LEN + 26] {
            let mut invalid = bytes.clone();
            invalid[offset..offset + 8].fill(0xff);
            assert!(decode(&invalid, NativeLimits::default()).is_err());
        }
        for bounds in [
            NativeLimits {
                max_proof_bytes: bytes.len() - 1,
                ..Default::default()
            },
            NativeLimits {
                max_num_queries: 28,
                ..Default::default()
            },
            NativeLimits {
                max_grinding_bits: 4,
                ..Default::default()
            },
            NativeLimits { max_log_blowup: 3, ..Default::default() },
        ] {
            assert!(decode(&bytes, bounds).is_err());
        }
        bytes.push(0);
        assert!(decode(&bytes, NativeLimits::default()).is_err());
    }
}
