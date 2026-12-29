//! Proof-of-work difficulties for the verifier challenges.
//!
//! A STARK configuration owns a [`GrindingSchedule`] and passes its [`PcsGrinding`] to the PCS.
//!
//! Configured difficulties are in `0..=31`. At difficulty zero the prover writes a zero witness,
//! which the verifier requires and the challenger does not absorb.

use core::fmt;

use crate::pcs::PcsParamsError;

/// Largest supported difficulty. A 31-bit challenge mask fits a `usize` on 32- and 64-bit targets.
pub(crate) const MAX_GRINDING_BITS: u8 = 31;

/// Largest number of entries in an explicit FRI schedule. A domain whose size fits in a `u64`
/// needs at most 63 binary folds.
const MAX_FOLDING_ROUNDS: usize = 63;

// GRINDING SCHEDULE
// ================================================================================================

/// Proof-of-work difficulty before each verifier challenge.
///
/// The STARK grinds before the auxiliary challenges (including the LogUp challenges), before the
/// constraint-composition challenges `alpha` and `beta`, and before the OOD point. The PCS part
/// covers the DEEP challenges, each FRI fold, and query sampling.
/// [`protocol_challenger`](crate::config::protocol_challenger) binds the complete schedule to the
/// Miden transcript.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrindingSchedule {
    auxiliary: u8,
    composition: u8,
    ood: u8,
    pcs: PcsGrinding,
}

impl GrindingSchedule {
    /// No grinding before any challenge.
    pub const NONE: Self = Self::from_pcs(PcsGrinding::NONE);

    /// Creates a schedule from the auxiliary, composition, and OOD difficulties and the PCS
    /// schedule.
    ///
    /// # Errors
    ///
    /// Returns [`PcsParamsError::InvalidGrindingBits`] if a difficulty exceeds 31.
    pub fn new(
        auxiliary: u8,
        composition: u8,
        ood: u8,
        pcs: PcsGrinding,
    ) -> Result<Self, PcsParamsError> {
        check_bits([auxiliary, composition, ood])?;
        Ok(Self { auxiliary, composition, ood, pcs })
    }

    /// Creates a schedule that grinds only before the PCS challenges.
    pub const fn from_pcs(pcs: PcsGrinding) -> Self {
        Self {
            auxiliary: 0,
            composition: 0,
            ood: 0,
            pcs,
        }
    }

    /// Difficulty before the auxiliary challenges, including the LogUp challenges.
    pub fn auxiliary(&self) -> usize {
        usize::from(self.auxiliary)
    }

    /// Difficulty before the constraint-composition challenges `alpha` and `beta`.
    pub fn composition(&self) -> usize {
        usize::from(self.composition)
    }

    /// Difficulty before the OOD point.
    pub fn ood(&self) -> usize {
        usize::from(self.ood)
    }

    /// Difficulties before the PCS challenges.
    pub fn pcs(&self) -> &PcsGrinding {
        &self.pcs
    }

    /// Checks every configured difficulty against the base field's grinding limit.
    ///
    /// The limit is `F::bits() - 1`, because sampling `d` bits from one base-field element
    /// requires `2^d < |F|`. Since every difficulty is at most `MAX_GRINDING_BITS`, fields of 32 or
    /// more bits accept every schedule.
    pub(crate) fn validate_field<F: p3_field::Field>(&self) -> Result<(), PcsParamsError> {
        self.validate_field_bits(F::bits())
    }

    /// [`Self::validate_field`] for a base field with `field_bits` bits.
    fn validate_field_bits(&self, field_bits: usize) -> Result<(), PcsParamsError> {
        let max = field_bits - 1;
        if max >= usize::from(MAX_GRINDING_BITS) {
            return Ok(());
        }
        let pcs = &self.pcs;
        check_max(
            [self.auxiliary, self.composition, self.ood, pcs.deep, pcs.query]
                .into_iter()
                .chain(pcs.folding.difficulties().iter().copied()),
            max,
        )
    }
}

// PCS GRINDING
// ================================================================================================

/// Proof-of-work difficulty before the PCS challenges.
///
/// The PCS grinds once before its two DEEP challenges, once before each FRI folding challenge, and
/// once before sampling query positions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PcsGrinding {
    deep: u8,
    folding: FoldingGrinding,
    query: u8,
}

impl PcsGrinding {
    /// No grinding before any PCS challenge.
    pub const NONE: Self = Self {
        deep: 0,
        folding: FoldingGrinding::uniform(0),
        query: 0,
    };

    /// Creates a PCS schedule.
    ///
    /// # Errors
    ///
    /// Returns [`PcsParamsError::InvalidGrindingBits`] if the DEEP, query, or uniform folding
    /// difficulty exceeds 31.
    pub fn new(deep: u8, folding: FoldingGrinding, query: u8) -> Result<Self, PcsParamsError> {
        check_bits([deep, query].into_iter().chain(folding.difficulties().iter().copied()))?;
        Ok(Self { deep, folding, query })
    }

    /// Difficulty before the DEEP challenges.
    pub fn deep(&self) -> usize {
        usize::from(self.deep)
    }

    /// Difficulties before the FRI folding challenges.
    pub fn folding(&self) -> &FoldingGrinding {
        &self.folding
    }

    /// Difficulty before sampling query positions.
    pub fn query(&self) -> usize {
        usize::from(self.query)
    }
}

// FRI FOLDING GRINDING
// ================================================================================================

/// Proof-of-work difficulty before each FRI folding challenge, numbered from the first fold.
///
/// A uniform schedule uses one difficulty for every fold. An explicit schedule lists up to 63
/// difficulties and must cover every fold of a proof.
/// [`protocol_challenger`](crate::config::protocol_challenger) binds even the unused suffix. Only
/// active folds contribute to the security estimate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FoldingGrinding(Folds);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Folds {
    Uniform(u8),
    // Entries past `len` stay zero, so equality compares only the configured entries.
    PerRound { len: u8, bits: [u8; MAX_FOLDING_ROUNDS] },
}

impl FoldingGrinding {
    /// One difficulty for every fold.
    ///
    /// This constructor accepts any `u8`. [`PcsGrinding::new`] rejects a difficulty above 31.
    pub const fn uniform(bits: u8) -> Self {
        Self(Folds::Uniform(bits))
    }

    /// An explicit difficulty for each fold, starting with the first.
    ///
    /// # Errors
    ///
    /// - [`PcsParamsError::GrindingScheduleTooLong`] if there are more than 63 entries.
    /// - [`PcsParamsError::InvalidGrindingBits`] if an entry exceeds 31.
    pub fn per_round(bits: &[u8]) -> Result<Self, PcsParamsError> {
        if bits.len() > MAX_FOLDING_ROUNDS {
            return Err(PcsParamsError::GrindingScheduleTooLong(MAX_FOLDING_ROUNDS));
        }
        check_bits(bits.iter().copied())?;
        let mut stored = [0; MAX_FOLDING_ROUNDS];
        stored[..bits.len()].copy_from_slice(bits);
        Ok(Self(Folds::PerRound { len: bits.len() as u8, bits: stored }))
    }

    /// Returns the difficulty for a zero-based fold index. A uniform schedule covers every index.
    /// An explicit schedule returns `None` past its last entry.
    pub fn bits(&self, round: usize) -> Option<usize> {
        match &self.0 {
            Folds::Uniform(bits) => Some(usize::from(*bits)),
            Folds::PerRound { .. } => self.difficulties().get(round).copied().map(usize::from),
        }
    }

    /// Returns the difficulty of a uniform schedule.
    pub fn uniform_bits(&self) -> Option<usize> {
        match self.0 {
            Folds::Uniform(bits) => Some(usize::from(bits)),
            Folds::PerRound { .. } => None,
        }
    }

    /// Returns the entries of an explicit schedule.
    pub fn per_round_bits(&self) -> Option<&[u8]> {
        match self.0 {
            Folds::Uniform(_) => None,
            Folds::PerRound { .. } => Some(self.difficulties()),
        }
    }

    /// The uniform difficulty, or the configured entries of an explicit schedule.
    fn difficulties(&self) -> &[u8] {
        match &self.0 {
            Folds::Uniform(bits) => core::slice::from_ref(bits),
            Folds::PerRound { len, bits } => &bits[..usize::from(*len)],
        }
    }

    pub(crate) fn validate_rounds(&self, required: usize) -> Result<(), PcsParamsError> {
        match self.per_round_bits() {
            Some(bits) if bits.len() < required => {
                Err(PcsParamsError::GrindingScheduleTooShort { provided: bits.len(), required })
            },
            _ => Ok(()),
        }
    }
}

impl Default for FoldingGrinding {
    fn default() -> Self {
        Self::uniform(0)
    }
}

impl fmt::Debug for FoldingGrinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Folds::Uniform(bits) => f.debug_tuple("Uniform").field(&bits).finish(),
            Folds::PerRound { .. } => {
                f.debug_tuple("PerRound").field(&self.difficulties()).finish()
            },
        }
    }
}

// HELPERS
// ================================================================================================

fn check_bits(bits: impl IntoIterator<Item = u8>) -> Result<(), PcsParamsError> {
    check_max(bits, usize::from(MAX_GRINDING_BITS))
}

fn check_max(bits: impl IntoIterator<Item = u8>, max: usize) -> Result<(), PcsParamsError> {
    match bits.into_iter().map(usize::from).find(|&bits| bits > max) {
        Some(bits) => Err(PcsParamsError::InvalidGrindingBits { bits, max }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invalid<T>(result: Result<T, PcsParamsError>) -> bool {
        matches!(result, Err(PcsParamsError::InvalidGrindingBits { bits: 32, max: 31 }))
    }

    #[test]
    fn rejects_out_of_range_difficulties() {
        assert!(invalid(PcsGrinding::new(32, FoldingGrinding::uniform(0), 0)));
        assert!(invalid(PcsGrinding::new(0, FoldingGrinding::uniform(32), 0)));
        assert!(invalid(PcsGrinding::new(0, FoldingGrinding::uniform(0), 32)));
        assert!(invalid(FoldingGrinding::per_round(&[0, 32])));
        for outer in [[32, 0, 0], [0, 32, 0], [0, 0, 32]] {
            let [auxiliary, composition, ood] = outer;
            assert!(invalid(GrindingSchedule::new(auxiliary, composition, ood, PcsGrinding::NONE)));
        }
        let longest = FoldingGrinding::per_round(&[31; MAX_FOLDING_ROUNDS]).unwrap();
        let schedule =
            GrindingSchedule::new(31, 31, 31, PcsGrinding::new(31, longest, 31).unwrap());
        assert!(schedule.is_ok());
        assert!(matches!(
            FoldingGrinding::per_round(&[0; MAX_FOLDING_ROUNDS + 1]),
            Err(PcsParamsError::GrindingScheduleTooLong(MAX_FOLDING_ROUNDS))
        ));
    }

    #[test]
    fn grinding_difficulty_fits_the_base_field() {
        // A 31-bit field such as Mersenne-31, BabyBear or KoalaBear supports difficulties up to 30.
        let schedule = |bits| GrindingSchedule::new(0, bits, 0, PcsGrinding::NONE).unwrap();
        assert!(schedule(30).validate_field_bits(31).is_ok());
        assert!(matches!(
            schedule(31).validate_field_bits(31),
            Err(PcsParamsError::InvalidGrindingBits { bits: 31, max: 30 })
        ));
        assert!(schedule(31).validate_field::<miden_core::Felt>().is_ok());
    }

    #[test]
    fn explicit_schedules_preserve_trailing_zeros() {
        let short = FoldingGrinding::per_round(&[3]).unwrap();
        let padded = FoldingGrinding::per_round(&[3, 0]).unwrap();
        assert_ne!(short, padded);
        assert_eq!(alloc::format!("{padded:?}"), "PerRound([3, 0])");
    }
}
