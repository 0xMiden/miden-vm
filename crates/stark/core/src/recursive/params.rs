//! Canonical verifier memory order shared with `miden::core::stark::types`.

use miden_core::{Felt, Word, program::domain::SECURITY_DESCRIPTOR, proof::HashFunction};
use miden_crypto::hash::eidos::Eidos;

use super::advice::{AdviceError, validate_recursive_geometry};
use crate::{
    ProtocolParams, VerifierLimits,
    security::{CHALLENGE_FIELD_BITS, COLLISION_RESISTANCE, ProofSecurityParameters},
};

impl ProtocolParams {
    /// Size of the parameter prefix in each recursive proof stream, in felts.
    pub const RECURSIVE_ELEMENTS: usize = 24;

    /// Encodes one scalar per felt, including the entire declared folding schedule.
    /// The mode tag selects the only allowed blinding parameters for that mode.
    ///
    /// # Errors
    ///
    /// Returns [`AdviceError::UnsupportedGrinding`] for schedules longer than eleven entries
    /// or [`AdviceError::UnsupportedParameters`] for other unsupported settings. Schedule
    /// coverage is checked separately once the proof's capacity is known.
    pub fn to_recursive_elements(&self) -> Result<[Felt; Self::RECURSIVE_ELEMENTS], AdviceError> {
        validate_recursive_geometry(self)?;
        self.validate::<Felt>().map_err(|_| AdviceError::UnsupportedParameters)?;

        let g = &self.grinding;
        let explicit = g.folding.per_round_bits();
        let entries = explicit.unwrap_or_default();
        let mut fields = [Felt::ZERO; Self::RECURSIVE_ELEMENTS];
        fields[..4].copy_from_slice(&self.geometry_words().map(Felt::from_u32));
        fields[4..12].copy_from_slice(
            &[
                g.auxiliary,
                g.composition,
                g.ood,
                g.deep,
                g.query,
                g.folding.uniform_bits().unwrap_or(0) as u8,
                u8::from(explicit.is_some()),
                entries.len() as u8,
            ]
            .map(Felt::from_u8),
        );
        for (slot, &bits) in fields[12..23].iter_mut().zip(entries) {
            *slot = Felt::from_u8(bits);
        }
        fields[23] = Felt::from_u8(self.mode.layout_tag());
        Ok(fields)
    }
}

impl ProofSecurityParameters {
    /// Number of felts in the five-block recursive security record.
    pub const RECURSIVE_ELEMENTS: usize = 40;

    /// Encodes the protocol, instance, AIR and lookup parameters in verifier memory order.
    /// The DEEP count is the raw count. Estimators add the blinded mask term themselves.
    ///
    /// # Errors
    ///
    /// Rejects protocols outside the recursive limits, non-Eidos commitments and shapes
    /// outside the recursive estimator's arithmetic envelope.
    pub fn to_recursive_elements(&self) -> Result<[Felt; Self::RECURSIVE_ELEMENTS], AdviceError> {
        let protocol = &self.protocol_params;
        let mut fields = [Felt::ZERO; Self::RECURSIVE_ELEMENTS];
        fields[..ProtocolParams::RECURSIVE_ELEMENTS]
            .copy_from_slice(&protocol.to_recursive_elements()?);
        if self.hash_fn != HashFunction::Eidos {
            return Err(AdviceError::UnsupportedHashFunction);
        }
        let invalid = AdviceError::UnsupportedSecurityShape;
        let instance = self.instance_shape;
        let height = u8::try_from(instance.log_max_height).map_err(|_| invalid)?;
        VerifierLimits::Recursive
            .check_capacity(protocol, height)
            .map_err(|_| invalid)?;
        let rounds = protocol.num_rounds(instance.log_max_height).ok_or(invalid)?;
        protocol.grinding.folding.validate_rounds(rounds).map_err(|_| invalid)?;

        let air = self.air_shape;
        let deep_terms = air.num_deep_terms.ok_or(invalid)?;
        let lookup = air.lookup.ok_or(invalid)?;
        let coefficient = lookup
            .max_message_width
            .checked_add(2)
            .and_then(|width| width.checked_mul(lookup.fractions_per_row));
        // Keep these bounds in sync with stark/security.masm.
        if height < 6
            || instance.field_bits != CHALLENGE_FIELD_BITS
            || instance.collision_resistance != COLLISION_RESISTANCE
            || self.num_ood_points != 2
            || self.num_lookup_boundary_terms > 4096
            || !(1..=8192).contains(&air.num_composed_constraints)
            || air.max_constraint_degree > 9
            // Match the compiler's quotient geometry, which the OOD estimate uses.
            || air.num_quotient_chunks != air.max_constraint_degree.saturating_sub(1).max(1).next_power_of_two()
            || air.max_combo != 2
            || !(1..=8192).contains(&deep_terms)
            || !matches!(coefficient, Some(257..=65536))
        {
            return Err(invalid);
        }

        fields[24..].copy_from_slice(
            &[
                protocol.mode.extra_final_coefficients(),
                u32::from(protocol.mode.salt_width()),
                instance.log_max_height,
                self.hash_fn as u32,
                instance.field_bits as u32,
                instance.collision_resistance,
                self.num_ood_points,
                self.num_lookup_boundary_terms,
                air.num_composed_constraints,
                air.max_constraint_degree,
                air.num_quotient_chunks,
                air.max_combo,
                deep_terms,
                lookup.max_message_width,
                lookup.fractions_per_row,
                0,
            ]
            .map(Felt::from_u32),
        );
        Ok(fields)
    }

    /// Returns the Eidos advice-map key under which recursive verification publishes the
    /// security record. A commitment alone does not establish that a proof was verified.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::to_recursive_elements`].
    pub fn recursive_commitment(&self) -> Result<Word, AdviceError> {
        Ok(Eidos::hash_elements_in_domain(
            &self.to_recursive_elements()?,
            SECURITY_DESCRIPTOR,
        ))
    }
}
