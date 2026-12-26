//! Protocol settings bound into the STARK transcript.

use crate::{
    ProofMode,
    grinding::GrindingSchedule,
    pcs::{PcsParams, PcsParamsError},
};

/// Protocol choices shared by transcript binding, verification and security estimation.
///
/// The relation, hash function and commitment alignment come from trusted configuration.
/// Capacity depends on the traces and is returned by [`crate::VerifierInstance::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolParams {
    /// Log2 of the LDE blowup factor.
    pub log_blowup: u8,
    /// Log2 of the fixed FRI folding arity.
    pub log_folding_arity: u8,
    /// Log2 of the ordinary final polynomial coefficient cap.
    pub log_final_degree: u8,
    /// Proof mode, including the extra coefficient count and salt width for blinded proofs.
    pub mode: ProofMode,
    /// Number of FRI query repetitions.
    pub num_queries: u32,
    /// Complete schedule, including any unused explicit FRI entries.
    pub grinding: GrindingSchedule,
}

impl ProtocolParams {
    /// Collect the protocol choices used by the PCS and STARK.
    pub fn from_pcs(pcs: &PcsParams, grinding: &GrindingSchedule) -> Self {
        Self {
            log_blowup: pcs.log_blowup(),
            log_folding_arity: pcs.log_folding_arity(),
            log_final_degree: pcs.log_final_degree(),
            mode: pcs.mode(),
            num_queries: pcs.num_queries,
            grinding: *grinding,
        }
    }

    /// Check the protocol before computing budgets, selecting setup or deriving challenges.
    /// Domain-dependent requirements (including explicit schedule coverage) are checked
    /// once the encoded heights are known.
    pub fn validate<F: p3_field::TwoAdicField>(&self) -> Result<PcsParams, PcsParamsError> {
        self.grinding.validate_field::<F>()?;
        let pcs = PcsParams::new(
            self.log_blowup,
            self.log_folding_arity,
            self.log_final_degree,
            self.num_queries as usize,
        )?
        .with_mode(self.mode)?;
        if usize::from(self.log_blowup) >= F::TWO_ADICITY.min(usize::BITS as usize)
            || usize::from(self.log_final_degree) >= usize::BITS as usize
        {
            return Err(PcsParamsError::InvalidGeometry);
        }
        Ok(pcs)
    }

    /// Encodes the protocol parameters in Fiat-Shamir order for every challenger.
    ///
    /// The twelve-felt header binds the PCS geometry and grinding settings. An explicit
    /// schedule sets the uniform difficulty to zero and appends all configured entries,
    /// including unused rounds. Its flag distinguishes an empty schedule from uniform grinding.
    ///
    /// Ordinary proofs end after the schedule. Blinded proofs append the extra coefficient
    /// count at the full cap and the private salt width, then pad to an eight-felt Eidos block.
    pub(crate) fn transcript_words(&self) -> impl Iterator<Item = u32> + '_ {
        use miden_crypto::hash::eidos::BLOCK_LEN;

        let explicit = self.grinding.folding.per_round_bits();
        let entries = explicit.unwrap_or_default();
        let header = [
            self.num_queries,
            u32::from(self.grinding.query),
            u32::from(self.grinding.deep),
            self.grinding.folding.uniform_bits().unwrap_or(0) as u32,
            u32::from(self.log_blowup),
            u32::from(self.log_final_degree),
            1 << self.log_folding_arity,
            u32::from(explicit.is_some()),
            u32::from(self.grinding.auxiliary),
            u32::from(self.grinding.composition),
            u32::from(self.grinding.ood),
            entries.len() as u32,
        ];
        // With one slot left in the current block, the salt width starts a new block.
        let mut suffix = [0; BLOCK_LEN + 1];
        let suffix_len =
            if let ProofMode::Blinded { extra_final_coefficients, salt_width } = self.mode {
                suffix[0] = extra_final_coefficients.get();
                suffix[1] = u32::from(salt_width);
                let prefix_len = header.len() + entries.len();
                (prefix_len + 2).next_multiple_of(BLOCK_LEN) - prefix_len
            } else {
                0
            };
        header
            .into_iter()
            .chain(entries.iter().copied().map(u32::from))
            .chain(suffix.into_iter().take(suffix_len))
    }
}

/// Accepted proof choices. Applications accepting variable parameters must also
/// require a security level for each verified STARK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierLimits {
    /// Accept only this protocol, including unused grinding entries.
    Exact(ProtocolParams),
    /// Use the geometry, schedule and capacity bounds supported by MASM.
    Recursive,
    /// Apply caller-supplied native resource bounds.
    Native(NativeLimits),
}

/// Upper bounds for native verification, in addition to field, AIR and setup constraints.
/// Defaults cover the deployed presets and the recursive range, with up to 63 explicit folds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeLimits {
    pub max_proof_bytes: usize,
    pub max_num_queries: u32,
    pub max_log_lde_height: u8,
    pub max_log_blowup: u8,
    pub max_log_folding_arity: u8,
    pub max_log_final_degree: u8,
    pub max_grinding_bits: u8,
    pub max_grinding_entries: u8,
    pub max_extra_final_coefficients: u32,
    pub max_salt_width: u8,
}

impl Default for NativeLimits {
    fn default() -> Self {
        Self {
            max_proof_bytes: miden_core::proof::MAX_STARK_PROOF_BYTES,
            max_num_queries: 150,
            max_log_lde_height: 32,
            max_log_blowup: 6,
            max_log_folding_arity: 3,
            max_log_final_degree: 7,
            max_grinding_bits: 31,
            max_grinding_entries: 63,
            max_extra_final_coefficients: 16,
            max_salt_width: 4,
        }
    }
}

impl VerifierLimits {
    /// Check protocol fields before precomputation or decoding the body.
    pub fn check<F: p3_field::TwoAdicField>(
        &self,
        params: &ProtocolParams,
    ) -> Result<PcsParams, PcsParamsError> {
        let pcs = params.validate::<F>()?;
        let allowed = match self {
            Self::Exact(expected) => params == expected,
            Self::Recursive => {
                crate::recursive::advice::validate_recursive_geometry(params).is_ok()
            },
            Self::Native(bounds) => {
                let extra = match params.mode {
                    ProofMode::Clear => 0,
                    ProofMode::Blinded { extra_final_coefficients, .. } => {
                        extra_final_coefficients.get()
                    },
                };
                params.grinding.check_max_bits(bounds.max_grinding_bits.into())?;
                params.num_queries <= bounds.max_num_queries
                    && params.log_blowup <= bounds.max_log_blowup
                    && params.log_folding_arity <= bounds.max_log_folding_arity
                    && params.log_final_degree <= bounds.max_log_final_degree
                    && params.grinding.folding.per_round_bits().unwrap_or_default().len()
                        <= usize::from(bounds.max_grinding_entries)
                    && extra <= bounds.max_extra_final_coefficients
                    && params.mode.salt_width() <= bounds.max_salt_width
            },
        };
        allowed.then_some(pcs).ok_or(PcsParamsError::OutsideLimits)
    }

    pub(crate) fn check_size(&self, bytes: usize) -> Result<(), PcsParamsError> {
        if let Self::Native(bounds) = self
            && bytes > bounds.max_proof_bytes
        {
            return Err(PcsParamsError::OutsideLimits);
        }
        Ok(())
    }

    pub(crate) fn check_capacity(
        &self,
        params: &ProtocolParams,
        log_capacity: u8,
    ) -> Result<(), PcsParamsError> {
        let max_lde = match self {
            Self::Exact(_) => return Ok(()),
            Self::Recursive if params.mode.is_blinded() && log_capacity > 28 => {
                return Err(PcsParamsError::OutsideLimits);
            },
            Self::Recursive => 32,
            Self::Native(bounds) => bounds.max_log_lde_height,
        };
        if log_capacity.checked_add(params.log_blowup).is_none_or(|lde| lde > max_lde) {
            return Err(PcsParamsError::OutsideLimits);
        }
        Ok(())
    }
}
