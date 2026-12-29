//! STARK parameters shared by the proof header and recursive verifier advice.

use core::num::NonZeroU32;

use super::ProofLayout;
use crate::{
    ProofMode,
    grinding::{FoldingGrinding, GrindingSchedule, PcsGrinding},
    pcs::PcsParams,
};

/// Blowup, query count and grinding schedule for one STARK.
///
/// VM and precompile proofs can use different selections. The proof layout determines
/// the remaining PCS settings, including the FRI remainder bound and the blinding mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StarkParameters {
    log_blowup: u8,
    num_queries: u16,
    grinding: GrindingSchedule,
}

impl StarkParameters {
    /// Selects a log blowup from 3 to 6, a query count from 7 to 150 and a grinding schedule.
    ///
    /// An explicit schedule must cover every FRI fold. The PCS checks coverage once the
    /// trace height is known.
    ///
    /// # Errors
    ///
    /// Rejects values outside these ranges and explicit schedules with more than eleven entries.
    pub fn new(
        log_blowup: u8,
        num_queries: usize,
        grinding: GrindingSchedule,
    ) -> Result<Self, StarkParameterError> {
        if !LOG_BLOWUPS.contains(&log_blowup) {
            return Err(StarkParameterError::LogBlowup(log_blowup));
        }
        if !QUERY_COUNTS.contains(&num_queries) {
            return Err(StarkParameterError::QueryCount(num_queries));
        }
        if let Some(entries) = grinding.pcs().folding().per_round_bits()
            && entries.len() > FOLD_SLOTS
        {
            return Err(StarkParameterError::UnsupportedGrinding {
                provided: entries.len(),
                max: FOLD_SLOTS,
            });
        }
        Ok(Self {
            log_blowup,
            num_queries: num_queries as u16,
            grinding,
        })
    }

    /// Returns the PCS parameters and grinding schedule for this proof layout.
    ///
    /// Both layouts use four-way folds. Blinding extends the ordinary 128-coefficient
    /// remainder cap to 144 and adds four salt elements to each private leaf.
    pub fn resolve(self, layout: ProofLayout) -> (PcsParams, GrindingSchedule) {
        let pcs = PcsParams::new(
            self.log_blowup,
            LOG_FOLDING_ARITY,
            LOG_FINAL_DEGREE,
            self.num_queries.into(),
        )
        .expect("the header requires a positive blowup and query count");
        let pcs = match layout {
            ProofLayout::Ordinary => pcs,
            ProofLayout::Blinded => {
                pcs.with_mode(BLINDED_MODE).expect("valid blinded remainder cap")
            },
        };
        (pcs, self.grinding)
    }

    pub(crate) fn from_pcs(
        params: &PcsParams,
        grinding: &GrindingSchedule,
    ) -> Result<Self, StarkParameterError> {
        // The verifier recovers these settings from the layout alone.
        if params.log_folding_arity() != LOG_FOLDING_ARITY
            || params.log_final_degree() != LOG_FINAL_DEGREE
            || !matches!(params.mode(), ProofMode::Clear | BLINDED_MODE)
        {
            return Err(StarkParameterError::UnsupportedGeometry);
        }
        Self::new(params.log_blowup(), params.num_queries(), *grinding)
    }
}

/// Why a parameter selection or its two-word encoding is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StarkParameterError {
    #[error("log blowup {0} is outside the supported range of 3 to 6")]
    LogBlowup(u8),
    #[error("query count {0} is outside the supported range of 7 to 150")]
    QueryCount(usize),
    #[error(
        "FRI grinding schedule has {provided} entries, but the proof header holds at most {max}"
    )]
    UnsupportedGrinding { provided: usize, max: usize },
    #[error("unsupported FRI parameters or blinding mode")]
    UnsupportedGeometry,
    #[error("invalid encoding of the grinding schedule")]
    InvalidEncoding,
}

/// Log blowups supported by the proof header and recursive verifiers.
pub const LOG_BLOWUPS: core::ops::RangeInclusive<u8> = 3..=6;
/// Base-two logarithm of the FRI folding arity shared by both proof layouts.
pub const LOG_FOLDING_ARITY: u8 = 2;
/// Base-two logarithm of the ordinary FRI remainder bound.
const LOG_FINAL_DEGREE: u8 = 7;
/// Query counts supported by the proof header and recursive verifiers.
pub(crate) const QUERY_COUNTS: core::ops::RangeInclusive<usize> = 7..=150;
const BLINDED_MODE: ProofMode = ProofMode::Blinded {
    extra_final_coefficients: NonZeroU32::new(16).unwrap(),
    salt_width: 4,
};

// PARAMETER WORDS
// ================================================================================================

// The header and recursive advice reserve eleven slots. At blowup 8, the largest trace
// needs (29 - 7) / 2 folds of arity four.
const FOLD_SLOTS: usize = 11;
const SLOT_BITS: usize = 5;

impl StarkParameters {
    /// Encodes the selection in the two words shared by the proof header and recursive advice.
    pub(crate) fn words(self) -> [u64; 2] {
        let grinding = self.grinding;
        let pcs = grinding.pcs();
        let (tag, folds) = match pcs.folding().per_round_bits() {
            Some(entries) => {
                let folds = entries
                    .iter()
                    .rev()
                    .fold(0u64, |acc, &bits| (acc << SLOT_BITS) | u64::from(bits));
                (entries.len() as u8 + 1, folds)
            },
            None => (0, pcs.folding().uniform_bits().expect("uniform schedule") as u64),
        };
        let [queries_lo, queries_hi] = self.num_queries.to_le_bytes();
        let stark_params = u64::from_le_bytes([
            self.log_blowup,
            queries_lo,
            queries_hi,
            grinding.auxiliary() as u8,
            grinding.composition() as u8,
            grinding.ood() as u8,
            pcs.deep() as u8,
            tag,
        ]);
        let fri_grinding = folds | ((pcs.query() as u64) << (FOLD_SLOTS * SLOT_BITS));
        [stark_params, fri_grinding]
    }

    pub(crate) fn from_words([params, folds]: [u64; 2]) -> Result<Self, StarkParameterError> {
        let [b, lo, hi, aux, composition, ood, deep, tag] = params.to_le_bytes();
        let query = (folds >> (FOLD_SLOTS * SLOT_BITS)) as u8;
        let entries: [u8; FOLD_SLOTS] =
            core::array::from_fn(|i| ((folds >> (SLOT_BITS * i)) & ((1 << SLOT_BITS) - 1)) as u8);
        let invalid = |_| StarkParameterError::InvalidEncoding;
        let (folding, used) = if tag == 0 {
            (FoldingGrinding::uniform(entries[0]), 1)
        } else {
            let used = usize::from(tag - 1);
            let bits = entries.get(..used).ok_or(StarkParameterError::InvalidEncoding)?;
            (FoldingGrinding::per_round(bits).map_err(invalid)?, used)
        };
        // The query difficulty is the last slot. All unused fold slots and higher bits are zero.
        if folds >> ((FOLD_SLOTS + 1) * SLOT_BITS) != 0 || entries[used..].iter().any(|&v| v != 0) {
            return Err(StarkParameterError::InvalidEncoding);
        }
        let pcs = PcsGrinding::new(deep, folding, query).map_err(invalid)?;
        let grinding = GrindingSchedule::new(aux, composition, ood, pcs).map_err(invalid)?;
        Self::new(b, u16::from_le_bytes([lo, hi]).into(), grinding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::params::blinded_mode;

    #[test]
    fn selection_rejects_fixed_settings_the_verifier_cannot_recover() {
        let ordinary = PcsParams::new(3, 2, 7, 27).unwrap();
        for preset in [
            PcsParams::new(3, 1, 7, 27).unwrap(),
            PcsParams::new(3, 2, 6, 27).unwrap(),
            ordinary.with_mode(blinded_mode(15, 4)).unwrap(),
            ordinary.with_mode(blinded_mode(16, 2)).unwrap(),
        ] {
            assert_eq!(
                StarkParameters::from_pcs(&preset, &GrindingSchedule::NONE).unwrap_err(),
                StarkParameterError::UnsupportedGeometry
            );
        }
    }
}
