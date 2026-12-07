//! Test fixtures and FRI vector generation.

pub mod configs;
pub mod fri_vectors;
pub mod params;

#[cfg(test)]
mod test_external_assertions;
#[cfg(test)]
mod test_multi_aux_alignment;
#[cfg(test)]
mod test_per_air_degree;
#[cfg(test)]
mod test_preprocessed;
#[cfg(test)]
mod test_tiny_air;

use p3_field::{ExtensionField, TwoAdicField};

use crate::pcs::PcsParams;
pub use crate::{
    domain::{Coset, LiftedDomain},
    pcs::fri::fold::FriFold,
};

// =============================================================================
// Domain fixtures
// =============================================================================

/// Build the canonical [`LiftedDomain`] for `(log_trace_height, log_blowup)`,
/// panicking on out-of-range parameters.
///
/// Test fixtures choose their own sizes, so an invalid pair indicates a programming error.
pub fn canonical_domain<F: TwoAdicField>(log_trace_height: u8, log_blowup: u8) -> LiftedDomain<F> {
    LiftedDomain::try_canonical(log_trace_height, log_blowup)
        .expect("canonical domain parameters out of range")
}

/// Number of FRI folding rounds the verifier expects for a codeword on `domain` under `params`.
pub fn fri_num_rounds<F: TwoAdicField>(params: &PcsParams, domain: &LiftedDomain<F>) -> usize {
    params.fri.num_rounds(domain)
}

/// Number of coefficients of the final FRI polynomial the verifier expects for a codeword on
/// `domain` under `params`.
pub fn fri_final_poly_degree<F: TwoAdicField>(
    params: &PcsParams,
    domain: &LiftedDomain<F>,
) -> usize {
    params.fri.final_poly_degree(domain)
}

/// Samples an OOD point and the next field element through the verifier's channel.
pub fn sample_ood_point_and_next<F, EF, C, Ch>(domain: &LiftedDomain<F>, challenger: Ch) -> (EF, F)
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    C: Clone,
    Ch: crate::transcript::TranscriptChallenger<F, C>,
{
    use crate::transcript::Channel;

    let mut channel = crate::transcript::VerifierTranscript::<F, C, Ch>::new(challenger, &[], &[]);
    let z = domain.sample_ood_point(&mut channel);
    (z, channel.sample())
}
