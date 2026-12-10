//! Private prover randomness for polynomial masks and LMCS leaf salts.

use chacha20::ChaCha12Rng;
use p3_field::{ExtensionField, PrimeField64, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use rand::{
    CryptoRng, SeedableRng,
    distr::{Distribution, StandardUniform},
};

use super::ProverError;
use crate::StarkConfig;

/// Capture the field sampler at the blinded entry point so ordinary proving
/// remains generic over fields without a random sampling implementation.
pub(super) struct Blinding<'a, F> {
    rng: &'a mut dyn CryptoRng,
    sample: fn(&mut dyn CryptoRng) -> F,
    /// Number of independent mask coefficients per private base-field column.
    pub h: usize,
}

impl<'a, F: PrimeField64> Blinding<'a, F>
where
    StandardUniform: Distribution<F>,
{
    pub(super) fn new(rng: &'a mut dyn CryptoRng, h: usize) -> Self {
        Self {
            rng,
            sample: |rng| StandardUniform.sample(rng),
            h,
        }
    }
}

impl<F: TwoAdicField> Blinding<'_, F> {
    pub(super) fn draw(&mut self) -> F {
        (self.sample)(self.rng)
    }

    pub(super) fn draw_extension<EF: ExtensionField<F>>(&mut self) -> EF {
        EF::from_basis_coefficients_fn(|_| self.draw())
    }
}

/// Each tree gets a fresh key. Separate streams keep rejection sampling in
/// one chunk independent of every other chunk and of worker scheduling.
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
    let len = height
        .checked_mul(width)
        .filter(|&n| n > 0)
        .ok_or(ProverError::BlindingCapacity)?;
    core::alloc::Layout::array::<F>(len).map_err(|_| ProverError::BlindingCapacity)?;
    let mut values = F::zero_vec(len);
    let mut key = [0; 32];
    blinding.rng.fill_bytes(&mut key);
    let sample = blinding.sample;
    values.par_chunks_mut(4096).enumerate().for_each(|(index, chunk)| {
        let mut stream = ChaCha12Rng::from_seed(key);
        stream.set_stream(index as u64);
        for value in chunk {
            *value = sample(&mut stream);
        }
    });
    Ok(RowMajorMatrix::new(values, width))
}

#[cfg(test)]
mod tests;
