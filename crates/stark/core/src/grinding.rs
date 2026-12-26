//! Proof-of-work difficulties for the verifier challenges.
//!
//! The STARK and PCS share one [`GrindingSchedule`].
//!
//! Configured difficulties are in `0..=31`. At difficulty zero the prover writes a zero witness,
//! which the verifier requires. Both sides absorb the difficulty and witness before the challenge.

use core::fmt;

use p3_challenger::CanObserve;
use p3_field::Field;

use crate::{pcs::PcsParamsError, transcript::observe_words};

/// Largest supported difficulty. A 31-bit challenge mask fits a `usize` on 32- and 64-bit targets.
const MAX_GRINDING_BITS: u8 = 31;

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
/// Each round binds its difficulty immediately before grinding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrindingSchedule {
    /// Before auxiliary challenges, including LogUp.
    pub auxiliary: u8,
    /// Before folding constraints and accumulating AIRs.
    pub composition: u8,
    /// Before sampling the out-of-domain point.
    pub ood: u8,
    /// Before batching DEEP openings.
    pub deep: u8,
    /// Before each FRI fold.
    pub folding: FoldingGrinding,
    /// Before sampling query positions.
    pub query: u8,
}

impl GrindingSchedule {
    /// No grinding before any challenge.
    pub const NONE: Self = Self {
        auxiliary: 0,
        composition: 0,
        ood: 0,
        deep: 0,
        folding: FoldingGrinding::uniform(0),
        query: 0,
    };

    /// Validates every difficulty, including unused entries of an explicit schedule.
    ///
    /// Sampling `d` bits from a field element requires `2^d < |F|`. The implementation
    /// additionally caps the difficulty at 31 so the mask fits on 32-bit hosts.
    pub fn validate_field<F: Field>(&self) -> Result<(), PcsParamsError> {
        self.validate_field_bits(F::bits())
    }

    fn validate_field_bits(&self, field_bits: usize) -> Result<(), PcsParamsError> {
        self.check_max_bits((field_bits - 1).min(usize::from(MAX_GRINDING_BITS)))
    }

    pub(crate) fn check_max_bits(&self, max: usize) -> Result<(), PcsParamsError> {
        check_max(
            [self.auxiliary, self.composition, self.ood, self.deep, self.query]
                .into_iter()
                .chain(self.folding.difficulties().iter().copied()),
            max,
        )
    }
}

// FRI FOLDING GRINDING
// ================================================================================================

/// Proof-of-work difficulty before each FRI folding challenge, numbered from the first fold.
///
/// A uniform schedule uses one difficulty for every fold. An explicit schedule lists up to 63
/// difficulties and must cover every fold of a proof.
/// The transcript binds the unused suffix after the FRI remainder. Only active folds
/// contribute to the security estimate.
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
    /// The STARK checks the difficulty with [`GrindingSchedule::validate_field`].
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
        check_max(bits.iter().copied(), usize::from(MAX_GRINDING_BITS))?;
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

    /// Complete the declaration after the FRI remainder and before query grinding.
    /// Active explicit entries were already observed, one at each fold.
    pub(crate) fn observe_declaration<F: Field>(
        &self,
        rounds: usize,
        channel: &mut impl CanObserve<F>,
    ) {
        match &self.0 {
            Folds::Uniform(bits) => observe_words(channel, [0, u32::from(*bits)]),
            Folds::PerRound { len, bits } => {
                let unused = &bits[rounds..usize::from(*len)];
                observe_words(
                    channel,
                    [1, u32::from(*len)].into_iter().chain(unused.iter().copied().map(u32::from)),
                );
            },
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
        assert!(invalid(FoldingGrinding::per_round(&[0, 32])));
        for site in 0..6 {
            let mut bits = [0; 6];
            bits[site] = 32;
            let [auxiliary, composition, ood, deep, fold, query] = bits;
            let schedule = GrindingSchedule {
                auxiliary,
                composition,
                ood,
                deep,
                folding: FoldingGrinding::uniform(fold),
                query,
            };
            assert!(invalid(schedule.validate_field::<miden_core::Felt>()));
        }
        let schedule = GrindingSchedule {
            auxiliary: 31,
            composition: 31,
            ood: 31,
            deep: 31,
            folding: FoldingGrinding::per_round(&[31; MAX_FOLDING_ROUNDS]).unwrap(),
            query: 31,
        };
        schedule.validate_field::<miden_core::Felt>().unwrap();
        assert!(matches!(
            FoldingGrinding::per_round(&[0; MAX_FOLDING_ROUNDS + 1]),
            Err(PcsParamsError::GrindingScheduleTooLong(MAX_FOLDING_ROUNDS))
        ));
    }

    #[test]
    fn grinding_difficulty_fits_the_base_field() {
        // A 31-bit field such as Mersenne-31, BabyBear or KoalaBear supports difficulties up to 30.
        let schedule = |bits| GrindingSchedule {
            composition: bits,
            ..GrindingSchedule::NONE
        };
        assert!(schedule(30).validate_field_bits(31).is_ok());
        assert!(matches!(
            schedule(31).validate_field_bits(31),
            Err(PcsParamsError::InvalidGrindingBits { bits: 31, max: 30 })
        ));
        assert!(schedule(31).validate_field::<miden_core::Felt>().is_ok());
    }

    #[test]
    fn declaration_binds_only_the_mode_length_and_unused_entries() {
        use miden_core::Felt;

        #[derive(Default)]
        struct Recorder(alloc::vec::Vec<Felt>);
        impl CanObserve<Felt> for Recorder {
            fn observe(&mut self, value: Felt) {
                self.0.push(value);
            }
        }
        for (folding, rounds, expected) in [
            (FoldingGrinding::uniform(0), 0, &[0, 0][..]),
            (FoldingGrinding::uniform(3), 2, &[0, 3]),
            (FoldingGrinding::per_round(&[]).unwrap(), 0, &[1, 0]),
            (FoldingGrinding::per_round(&[3, 0]).unwrap(), 0, &[1, 2, 3, 0]),
            (FoldingGrinding::per_round(&[3, 0]).unwrap(), 1, &[1, 2, 0]),
            (FoldingGrinding::per_round(&[3, 0]).unwrap(), 2, &[1, 2]),
        ] {
            let mut recorder = Recorder::default();
            folding.observe_declaration(rounds, &mut recorder);
            assert!(recorder.0.into_iter().eq(expected.iter().copied().map(Felt::new_unchecked)));
        }
    }

    #[test]
    fn explicit_schedules_preserve_trailing_zeros() {
        let short = FoldingGrinding::per_round(&[3]).unwrap();
        let padded = FoldingGrinding::per_round(&[3, 0]).unwrap();
        assert_ne!(short, padded);
        assert_eq!(alloc::format!("{padded:?}"), "PerRound([3, 0])");
    }
}
