//! Per-proof entropy and the provisional native trace sizing rule.

use alloc::vec::Vec;
use core::alloc::Layout;

use p3_field::{BasedVectorSpace, ExtensionField, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use rand::{
    CryptoRng,
    distr::{Distribution, StandardUniform},
};

use super::ProverError;
use crate::{StarkConfig, pcs::PcsParams};

/// Proving input that borrows the public configuration and the prover's private RNG.
pub struct ZkConfig<'a, F, SC> {
    config: &'a SC,
    rng: &'a mut dyn CryptoRng,
    sample: fn(&mut dyn CryptoRng) -> F,
}

impl<'a, F, SC> ZkConfig<'a, F, SC>
where
    StandardUniform: Distribution<F>,
{
    pub(crate) fn new(config: &'a SC, rng: &'a mut dyn CryptoRng) -> Self {
        Self {
            config,
            rng,
            sample: |rng| StandardUniform.sample(rng),
        }
    }
}

/// Configuration accepted by the one-shot prover.
pub trait ProvingConfig<'a, F, SC>: sealed::Input<'a, F, SC> {}

impl<'a, F, SC> ProvingConfig<'a, F, SC> for &'a SC {}
impl<'a, F, SC> ProvingConfig<'a, F, SC> for ZkConfig<'a, F, SC> {}

mod sealed {
    use super::*;

    pub trait Input<'a, F, SC> {
        fn prepare<EF>(self) -> Result<(&'a SC, Option<Blinding<'a, F>>), ProverError>
        where
            F: TwoAdicField,
            EF: ExtensionField<F>,
            SC: StarkConfig<F, EF>;
    }

    impl<'a, F, SC> Input<'a, F, SC> for &'a SC {
        fn prepare<EF>(self) -> Result<(&'a SC, Option<Blinding<'a, F>>), ProverError> {
            Ok((self, None))
        }
    }

    impl<'a, F, SC> Input<'a, F, SC> for ZkConfig<'a, F, SC> {
        fn prepare<EF>(self) -> Result<(&'a SC, Option<Blinding<'a, F>>), ProverError>
        where
            F: TwoAdicField,
            EF: ExtensionField<F>,
            SC: StarkConfig<F, EF>,
        {
            let h = mask_coefficients(self.config.pcs(), EF::DIMENSION)
                .ok_or(ProverError::BlindingCapacity)?;
            Ok((self.config, Some(Blinding { h, rng: self.rng, sample: self.sample })))
        }
    }
}

/// Power-of-two mask budget per private base-field column for the STARK opening schedule.
pub(crate) fn mask_coefficients(params: &PcsParams, extension_degree: usize) -> Option<usize> {
    // The quotient at each PCS query can depend on the current and successor trace values.
    let query_conditions = params.num_queries().checked_mul(2)?;
    // The quotients at z and zω can depend on trace values at z, zω, and zω².
    let ood_conditions = extension_degree.checked_mul(3)?;
    query_conditions.checked_add(ood_conditions)?.checked_next_power_of_two()
}

pub struct Blinding<'a, F> {
    pub(super) h: usize,
    rng: &'a mut dyn CryptoRng,
    sample: fn(&mut dyn CryptoRng) -> F,
}

impl<F: TwoAdicField> Blinding<'_, F> {
    pub(super) fn draw(&mut self) -> F {
        (self.sample)(self.rng)
    }

    pub(super) fn draw_extension<EF: BasedVectorSpace<F>>(&mut self) -> EF {
        EF::from_basis_coefficients_fn(|_| self.draw())
    }
}

/// Compute coefficient capacity using the proposed K = 2m convention. The mask
/// has room if h <= m. The independent degree condition ensures the quotient
/// of this AIR fits on a complete grid of 2Dm points.
pub(crate) fn blinded_trace_height(
    n: usize,
    log_quotient_degree: u8,
    h: usize,
    max_height: usize,
) -> Option<usize> {
    if !n.is_power_of_two() || n < 2 || !h.is_power_of_two() {
        return None;
    }
    let d = 1usize.checked_shl(log_quotient_degree.into())?;
    let tail = d.checked_add(1)?.checked_mul(h - 1)?.checked_add(1)?;
    let mut m = n.max(h);
    loop {
        let capacity = m.checked_mul(2)?;
        if capacity > max_height {
            return None;
        }
        let delta = tail.checked_add(m / n)?;
        if delta <= m {
            return Some(capacity);
        }
        m = capacity;
    }
}

#[cfg(test)]
pub(super) fn test_blinding<F: TwoAdicField>(h: usize, rng: &mut dyn CryptoRng) -> Blinding<'_, F>
where
    StandardUniform: Distribution<F>,
{
    Blinding {
        h,
        rng,
        sample: |rng| StandardUniform.sample(rng),
    }
}

pub(super) fn matrix_size<F>(height: usize, width: usize) -> Result<usize, ProverError> {
    height
        .checked_mul(width)
        .filter(|&len| Layout::array::<F>(len).is_ok())
        .ok_or(ProverError::MatrixSize { height, width })
}

pub(super) fn salt_matrix<F, EF, SC>(
    config: &SC,
    height: usize,
    blinding: &mut Blinding<'_, F>,
) -> Result<RowMajorMatrix<F>, ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let width = config.blinding_salt_width();
    debug_assert!(width > 0);
    let len = matrix_size::<F>(height, width)?;
    let values: Vec<_> = (0..len).map(|_| blinding.draw()).collect();
    Ok(RowMajorMatrix::new(values, width))
}

#[cfg(test)]
mod tests {
    use super::{PcsParams, blinded_trace_height, mask_coefficients};

    #[test]
    fn mask_budget_follows_query_count() {
        for (queries, expected) in [(2, 16), (27, 64), (29, 64), (30, 128)] {
            let params = PcsParams::new(3, 2, 2, queries).unwrap();
            assert_eq!(mask_coefficients(&params, 2), Some(expected));
        }
    }

    #[test]
    fn mask_budget_overflow_is_rejected() {
        let params = PcsParams::new(3, 2, 2, 29).unwrap();
        for extension_degree in [usize::MAX, usize::MAX / 3, usize::MAX / 4] {
            assert_eq!(mask_coefficients(&params, extension_degree), None);
        }

        #[cfg(target_pointer_width = "32")]
        for queries in [usize::MAX, usize::MAX / 2, usize::MAX / 2 - 3] {
            let params = PcsParams::new(3, 2, 2, queries).unwrap();
            assert_eq!(mask_coefficients(&params, 2), None);
        }
    }

    #[test]
    fn quotient_degree_can_require_more_room_than_the_trace_mask() {
        // Four mask draws fit in 16 rows. A degree-eight quotient factor requires
        // 32 rows and therefore 64 coefficient slots under the provisional convention.
        assert_eq!(blinded_trace_height(16, 3, 4, 64), Some(64));
        assert_eq!(blinded_trace_height(16, 3, 4, 32), None);
        assert_eq!(blinded_trace_height(16, 0, 4, 32), Some(32));
        assert_eq!(blinded_trace_height(16, 0, 3, 64), None);
    }
}
