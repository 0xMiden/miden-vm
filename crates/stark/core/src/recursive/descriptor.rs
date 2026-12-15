use miden_core::{Felt, Word, program::domain::SECURITY_DESCRIPTOR, proof::HashFunction};
use miden_crypto::hash::eidos::Eidos;

use super::advice::check_protocol;
use crate::security::{
    CHALLENGE_FIELD_BITS, COLLISION_RESISTANCE, LookupShape, ProofSecurityParameters,
    ProtocolParams,
};

/// Security inputs committed by the MVM and PVM recursive verifiers.
///
/// Construct this from the security parameters returned by successful native verification.
/// Conversion checks that the protocol and shape can be represented by the recursive verifier.
/// It cannot authenticate independently constructed parameters or identify the verified claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityDescriptor {
    params: ProtocolParams,
    num_composed_constraints: u32,
    max_constraint_degree: u32,
    num_deep_terms: u32,
    lookup: LookupShape,
    num_lookup_boundary_terms: u32,
    log_max_height: u32,
    layout: ProofLayout,
}

/// Wire tags used by the recursive verifier for ordinary and rate-slack proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProofLayout {
    Ordinary = 0,
    Blinded = 2,
}

impl SecurityDescriptor {
    /// Number of felts in the version 2 descriptor, including all padding.
    pub const NUM_ELEMENTS: usize = 32;

    /// Encodes the descriptor in MASM memory order. The first three Eidos blocks contain
    /// the transcript parameters followed by zeros. The last block contains the additional
    /// AIR, lookup and proof metadata used by the estimators.
    pub fn to_elements(&self) -> [Felt; Self::NUM_ELEMENTS] {
        let mut elements = [Felt::ZERO; Self::NUM_ELEMENTS];
        let (prefix, metadata) = elements.split_at_mut(24);
        // The supported uniform schedule occupies 12 felts, or 16 with blinded rate slack.
        for (i, value) in self.params.to_elements().enumerate() {
            prefix[i] = value;
        }
        metadata.copy_from_slice(
            &[
                self.num_composed_constraints,
                self.max_constraint_degree,
                self.num_deep_terms,
                self.lookup.max_message_width,
                self.num_lookup_boundary_terms,
                self.lookup.fractions_per_row,
                self.log_max_height,
                self.layout as u32,
            ]
            .map(Felt::from_u32),
        );
        elements
    }

    /// Computes the domain-separated Eidos digest used as the descriptor's advice-map key.
    pub fn commitment(&self) -> Word {
        Eidos::hash_elements_in_domain(&self.to_elements(), SECURITY_DESCRIPTOR)
    }
}

/// A native verifier configuration or shape unsupported by the recursive descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SecurityDescriptorError {
    #[error("recursive verification requires Eidos, got {0:?}")]
    UnsupportedHashFunction(HashFunction),
    #[error("unsupported recursive PCS parameters or grinding schedule")]
    UnsupportedProtocol,
    #[error("unsupported recursive proof layout or FRI degree slack")]
    UnsupportedLayout,
    #[error("unsupported recursive instance or AIR shape")]
    UnsupportedShape,
}

impl TryFrom<&ProofSecurityParameters> for SecurityDescriptor {
    type Error = SecurityDescriptorError;

    fn try_from(proof: &ProofSecurityParameters) -> Result<Self, Self::Error> {
        if proof.hash_fn != HashFunction::Eidos {
            return Err(Self::Error::UnsupportedHashFunction(proof.hash_fn));
        }
        let params = proof.protocol_params;
        check_protocol(&params).map_err(|_| Self::Error::UnsupportedProtocol)?;

        let instance = proof.instance_shape;
        let log_max_height = instance.log_max_height;
        let air = proof.air_shape;
        // These assumptions are implicit in the recursive estimators and omitted on the wire.
        // Blinded quotient evaluation needs one more bit of two-adicity than the LDE.
        let max_height = 29 - u32::from(proof.blinded);
        if !(6..=max_height).contains(&log_max_height)
            || instance.field_bits != CHALLENGE_FIELD_BITS
            || instance.collision_resistance != COLLISION_RESISTANCE
            || proof.num_ood_points != 2
            || air.max_combo != 2
            || !(1..=8).contains(&air.num_quotient_chunks)
        {
            return Err(Self::Error::UnsupportedShape);
        }

        // Fold-four leaves 64 or 128 ordinary coefficients at every supported height, so
        // the 1/8 extension is exact. Check the transcript fraction as well as the effective
        // count: equivalent fractions such as 2/16 would bind a different transcript.
        let layout = match (proof.blinded, params.rate_slack, proof.fri_degree_slack) {
            (false, (0, 1), 0) => ProofLayout::Ordinary,
            (true, (1, 8), slack) if slack == (1_u64 << log_max_height) / 8 => ProofLayout::Blinded,
            _ => return Err(Self::Error::UnsupportedLayout),
        };

        Ok(Self {
            params,
            num_composed_constraints: air.num_composed_constraints,
            max_constraint_degree: air.max_constraint_degree,
            // The estimator adds the mask term exactly once based on the layout.
            num_deep_terms: air.num_deep_terms.ok_or(Self::Error::UnsupportedShape)?,
            lookup: air.lookup.ok_or(Self::Error::UnsupportedShape)?,
            num_lookup_boundary_terms: proof.num_lookup_boundary_terms,
            log_max_height,
            layout,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        grinding::{FoldingGrinding, GrindingSchedule, PcsGrinding},
        pcs::PcsParams,
        security::{AirShape, InstanceShape, fri_degree_slack, protocol_params},
    };

    fn parameters(blinded: bool, height: u32) -> ProofSecurityParameters {
        let pcs = PcsParams::new(3, 2, 7, 29).unwrap();
        let pcs = if blinded {
            pcs.with_rate_slack(1, 8).unwrap()
        } else {
            pcs
        };
        let grinding = GrindingSchedule::from_pcs(
            PcsGrinding::new(12, FoldingGrinding::uniform(4), 16).unwrap(),
        );
        ProofSecurityParameters {
            blinded,
            protocol_params: protocol_params(&pcs, &grinding),
            fri_degree_slack: fri_degree_slack(&pcs, height),
            instance_shape: InstanceShape {
                log_max_height: height,
                field_bits: CHALLENGE_FIELD_BITS,
                collision_resistance: COLLISION_RESISTANCE,
            },
            hash_fn: HashFunction::Eidos,
            air_shape: AirShape {
                num_composed_constraints: 512,
                max_constraint_degree: 9,
                num_quotient_chunks: 8,
                max_combo: 2,
                num_deep_terms: Some(300),
                lookup: Some(LookupShape {
                    max_message_width: 16,
                    fractions_per_row: 73,
                }),
            },
            num_ood_points: 2,
            num_lookup_boundary_terms: 3,
        }
    }

    #[test]
    fn descriptor_binds_the_unadjusted_air_shape_and_exact_slack_at_every_height() {
        for (blinded, max_height, slack, layout) in [(false, 29, 0, 0), (true, 28, 0x0108, 2)] {
            for height in 6..=max_height {
                let proof = parameters(blinded, height);
                let descriptor = SecurityDescriptor::try_from(&proof).unwrap();
                let mut expected = [0; 32];
                expected[..8].copy_from_slice(&[29, 16, 12, 4, 3, 7, 4, 0]);
                expected[12] = slack;
                expected[24..].copy_from_slice(&[512, 9, 300, 16, 3, 73, height, layout]);
                let elements = expected.map(Felt::from_u32);
                assert_eq!(descriptor.to_elements(), elements);
                assert_eq!(
                    descriptor.commitment(),
                    Eidos::hash_elements_in_domain(&elements, SECURITY_DESCRIPTOR)
                );
            }
        }
    }

    #[test]
    fn descriptor_rejects_incompatible_native_parameters() {
        use SecurityDescriptorError::*;

        let base = parameters(true, 16);
        let check = |proof, error| assert_eq!(SecurityDescriptor::try_from(&proof), Err(error));
        let mut proof = base;
        proof.hash_fn = HashFunction::Keccak;
        check(proof, UnsupportedHashFunction(HashFunction::Keccak));
        let mut proof = base;
        proof.protocol_params.rate_slack = (2, 16);
        check(proof, UnsupportedLayout);
        check(ProofSecurityParameters { blinded: false, ..base }, UnsupportedLayout);
        check(ProofSecurityParameters { fri_degree_slack: 0, ..base }, UnsupportedLayout);
        // Even schedules that fit in the record require an explicit-schedule verifier.
        for entries in [&[][..], &[4; 11], &[4; 12]] {
            let mut proof = base;
            proof.protocol_params.folding_grinding = FoldingGrinding::per_round(entries).unwrap();
            check(proof, UnsupportedProtocol);
        }
        let mut proof = base;
        proof.protocol_params.query_pow_bits = 32;
        check(proof, UnsupportedProtocol);
        let mut proof = base;
        proof.instance_shape.log_max_height = u32::MAX;
        check(proof, UnsupportedShape);
        let mut proof = base;
        proof.air_shape.lookup = None;
        check(proof, UnsupportedShape);
        let mut proof = base;
        proof.air_shape.num_deep_terms = None;
        check(proof, UnsupportedShape);
    }
}
