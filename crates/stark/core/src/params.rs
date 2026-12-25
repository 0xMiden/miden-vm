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
