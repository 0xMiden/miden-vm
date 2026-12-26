//! Transcript channels for Fiat-Shamir protocols with raw field/commitment storage.
//!
//! This module provides:
//! - [`ProverTranscript`] and [`ProverChannel`] for prover-side recording.
//! - [`VerifierTranscript`] and [`VerifierChannel`] for verifier-side reading.

mod channel;
mod data;
mod prover;
mod verifier;

// Public API re-exports.
pub use channel::{Channel, TranscriptChallenger};
pub use data::TranscriptData;
use p3_challenger::CanObserve;
use p3_field::Field;
pub use prover::{ProverChannel, ProverTranscript};
pub use verifier::{TranscriptError, VerifierChannel, VerifierTranscript};

/// A u32 occupies one element in Goldilocks. Smaller prime fields need fixed-width
/// limbs so distinct counts and masking parameters cannot alias under reduction.
pub(crate) fn observe_words<F: Field>(
    challenger: &mut impl CanObserve<F>,
    words: impl IntoIterator<Item = u32>,
) {
    let bits = (F::PrimeSubfield::bits() - 1).min(32);
    let mask = u32::MAX >> (32 - bits);
    for word in words {
        for shift in (0..32).step_by(bits) {
            challenger.observe(F::from_u32((word >> shift) & mask));
        }
    }
}

#[cfg(test)]
mod tests {
    use p3_challenger::{CanObserve, CanSample, GrindingChallenger};
    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::testing::configs::goldilocks_poseidon2::{Commitment, Felt, test_challenger};

    #[test]
    fn zero_difficulty_binds_two_zeros_without_a_pow_draw() {
        let challenger = test_challenger();
        let mut prover = ProverTranscript::<Felt, Commitment, _>::new(challenger.clone());
        assert_eq!(prover.grind(0), Felt::ZERO);
        let mut expected = challenger.clone();
        expected.observe_slice(&[Felt::ZERO; 2]);
        let expected: Felt = expected.sample();
        assert_eq!(Channel::sample(&mut prover), expected);
        let (_, data) = prover.finalize();
        assert_eq!(data.as_slices().0, &[Felt::ZERO]);
        let mut verifier = VerifierTranscript::from_data(challenger.clone(), &data);
        assert_eq!(verifier.grind(0), Ok(Felt::ZERO));
        assert_eq!(Channel::sample(&mut verifier), expected);
        let bad = TranscriptData::new(alloc::vec![Felt::ONE], alloc::vec![]);
        assert_eq!(
            VerifierTranscript::<_, Commitment, _>::from_data(challenger, &bad).grind(0),
            Err(TranscriptError::InvalidGrinding)
        );
    }

    #[test]
    fn zero_is_also_a_valid_nonce_when_it_satisfies_nonzero_difficulty() {
        // Find a deterministic challenge state in which nonce zero meets one bit of work.
        let challenger = (0..64)
            .find_map(|seed| {
                let mut challenger = test_challenger();
                challenger.observe(Felt::from_u64(seed));
                let mut candidate = challenger.clone();
                candidate.observe(Felt::ONE);
                candidate.check_witness(1, Felt::ZERO).then_some(challenger)
            })
            .expect("a seeded state accepts zero at one-bit difficulty");
        let data = TranscriptData::new(alloc::vec![Felt::ZERO], alloc::vec![]);
        let mut verifier = VerifierTranscript::<_, Commitment, _>::from_data(challenger, &data);
        assert_eq!(verifier.grind(1), Ok(Felt::ZERO));
    }
}
