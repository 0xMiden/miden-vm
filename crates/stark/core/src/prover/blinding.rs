//! Per-proof entropy and native trace sizing.

use alloc::vec::Vec;
use core::alloc::Layout;

use chacha20::ChaCha12Rng;
use p3_field::{BasedVectorSpace, ExtensionField, PrimeField64, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use rand::{
    CryptoRng, Rng, RngExt, SeedableRng,
    distr::{Distribution, StandardUniform},
};

use super::ProverError;
use crate::StarkConfig;

/// Proving input that borrows the public configuration and the prover's private RNG.
pub struct ZkConfig<'a, F, SC> {
    config: &'a SC,
    randomness: PrivateRandomness<'a, F>,
}

struct PrivateRandomness<'a, F> {
    rng: &'a mut dyn CryptoRng,
    sample: fn(&mut dyn CryptoRng) -> F,
    fill_salt_chunk: fn(&mut ChaCha12Rng, &mut [F]),
}

impl<'a, F: PrimeField64> PrivateRandomness<'a, F>
where
    StandardUniform: Distribution<F>,
{
    fn new(rng: &'a mut dyn CryptoRng) -> Self {
        Self {
            rng,
            sample: |rng| StandardUniform.sample(rng),
            fill_salt_chunk,
        }
    }
}

impl<'a, F: PrimeField64, SC> ZkConfig<'a, F, SC>
where
    StandardUniform: Distribution<F>,
{
    pub(crate) fn new(config: &'a SC, rng: &'a mut dyn CryptoRng) -> Self {
        Self {
            config,
            randomness: PrivateRandomness::new(rng),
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
            let h = self
                .config
                .pcs()
                .mask_coefficients(EF::DIMENSION)
                .ok_or(ProverError::BlindingCapacity)?;
            Ok((
                self.config,
                Some(Blinding {
                    h,
                    randomness: self.randomness,
                    tails: Vec::new(),
                }),
            ))
        }
    }
}

pub struct Blinding<'a, F> {
    pub(super) h: usize,
    /// Coefficients above each native interpolation prefix, in private commitment order.
    pub(super) tails: Vec<Vec<F>>,
    randomness: PrivateRandomness<'a, F>,
}

impl<F: TwoAdicField> Blinding<'_, F> {
    pub(super) fn draw(&mut self) -> F {
        (self.randomness.sample)(self.randomness.rng)
    }

    pub(super) fn draw_extension<EF: BasedVectorSpace<F>>(&mut self) -> EF {
        EF::from_basis_coefficients_fn(|_| self.draw())
    }
}

/// Choose the smallest native domain whose masked columns and quotient fit after lifting.
/// A constraint with at most d+1 ordinary factors and at most d+2 factors including transitions
/// has quotient degree at most dm + (d+1)(h-1) + m/n. The VM compiler checks this envelope.
/// Lower-degree AIRs have the gap to the global chunk count, but still need their own grid.
/// Zero slack uses the generic doubled domain, with twice as many slots as repeated rows.
pub(crate) fn blinded_trace_height(
    n: usize,
    log_quotient_degree: u8,
    h: usize,
    max_height: usize,
    max_log_quotient_degree: u8,
    slack: (u8, u8),
) -> Option<usize> {
    if !n.is_power_of_two() || n < 2 || h == 0 {
        return None;
    }
    let d = 1usize.checked_shl(log_quotient_degree.into())?;
    let chunks = 1usize.checked_shl(max_log_quotient_degree.into())?;
    let tail = d.checked_add(1)?.checked_mul(h - 1)?.checked_add(1)?;
    let mut m = n.max(h.checked_next_power_of_two()?);
    while m <= max_height {
        let delta = tail.checked_add(m / n)?;
        if slack.0 == 0 {
            if delta <= m {
                return m.checked_mul(2).filter(|&capacity| capacity <= max_height);
            }
        } else {
            let room = (m as u128 * u128::from(slack.0) / u128::from(slack.1)) as usize;
            if h <= room && delta <= m && (d < chunks || delta <= room) {
                return Some(m);
            }
        }
        m = m.checked_mul(2)?;
    }
    None
}

#[cfg(test)]
pub(super) fn test_blinding<F: PrimeField64>(h: usize, rng: &mut dyn CryptoRng) -> Blinding<'_, F>
where
    StandardUniform: Distribution<F>,
{
    Blinding {
        tails: Vec::new(),
        h,
        randomness: PrivateRandomness::new(rng),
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
    let _span = tracing::trace_span!(target: "miden::vm::prove", "generate private leaf salts", height, width).entered();
    let len = matrix_size::<F>(height, width)?;
    let mut values = F::zero_vec(len);
    blinding.randomness.fill_tree_salts(&mut values);
    Ok(RowMajorMatrix::new(values, width))
}

// 512 KiB of Goldilocks elements per stream.
const SALT_CHUNK_LEN: usize = 1 << 16;

impl<F: Send> PrivateRandomness<'_, F> {
    fn fill_tree_salts(&mut self, salts: &mut [F]) {
        // A fresh private key per tree allows every tree to start its stream IDs at zero.
        let mut key = [0; 32];
        self.rng.fill_bytes(&mut key);
        let fill = self.fill_salt_chunk;
        salts.par_chunks_mut(SALT_CHUNK_LEN).enumerate().for_each(|(index, chunk)| {
            let mut rng = ChaCha12Rng::from_seed(key);
            // Physical chunk indices are unique under this key, regardless of scheduling.
            rng.set_stream(index as u64);
            fill(&mut rng, chunk);
        });
    }
}

fn fill_salt_chunk<F: PrimeField64>(rng: &mut impl Rng, salts: &mut [F]) {
    let mut words = [0u64; 512];
    let mut filled = 0;
    // Draw only as many bits as the field needs, then reject noncanonical candidates.
    let mask = u64::MAX >> (F::ORDER_U64 - 1).leading_zeros();
    while filled < salts.len() {
        let count = words.len().min(salts.len() - filled);
        rng.fill(&mut words[..count]);
        for &word in &words[..count] {
            if let Some(salt) = F::from_canonical_checked(word & mask) {
                salts[filled] = salt;
                filled += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests;
