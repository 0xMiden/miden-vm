//! PCS parameters.

use thiserror::Error;

use crate::{
    domain::LiftedDomain,
    pcs::{
        deep::DeepParams,
        fri::{FriParams, fold::FriFold},
    },
};

/// Errors from invalid PCS parameter combinations.
#[derive(Clone, Debug, Error)]
pub enum PcsParamsError {
    #[error("invalid folding arity: log_arity {0} (must be 1, 2, or 3)")]
    InvalidFoldingArity(u8),
    #[error("log_blowup must be > 0")]
    ZeroBlowup,
    #[error("num_queries must be > 0")]
    ZeroQueries,
    #[error(
        "cannot fold from 2^{log_trace_height} to at most 2^{log_final_degree} coefficients \
         with full folds of arity 2^{log_folding_arity}"
    )]
    FoldingExceedsDegree {
        log_trace_height: u8,
        log_folding_arity: u8,
        log_final_degree: u8,
    },
}

/// Complete PCS parameters combining DEEP and FRI parameters.
///
/// Proving, verification, and proof parsing check the geometry against the proof's trace height.
/// Full folds must reach the remainder cap while keeping the coefficient bound at least one.
/// Use [`Self::supports_every_trace_height`] to check this condition for all heights.
#[derive(Clone, Copy, Debug)]
pub struct PcsParams {
    /// Log₂ of the LDE blowup factor (LDE domain size / trace size).
    ///
    /// Higher values increase soundness per query but also proof size and prover time
    /// (LDE over a larger domain). Typical values: 2-4 (blowup factors of 4-16).
    pub(crate) log_blowup: u8,
    /// DEEP quotient parameters.
    pub(crate) deep: DeepParams,
    /// FRI protocol parameters.
    pub(crate) fri: FriParams,
    /// Number of query repetitions.
    pub(crate) num_queries: usize,
    /// Grinding bits before query index sampling.
    pub(crate) query_pow_bits: usize,
}

impl PcsParams {
    /// Create validated PCS parameters.
    ///
    /// # Errors
    ///
    /// - [`PcsParamsError::InvalidFoldingArity`] if `log_folding_arity` is not 1, 2, or 3.
    /// - [`PcsParamsError::ZeroBlowup`] if `log_blowup` is 0.
    /// - [`PcsParamsError::ZeroQueries`] if `num_queries` is 0.
    ///
    /// Domain construction checks that the LDE size fits the field's two-adicity.
    pub fn new(
        log_blowup: u8,
        log_folding_arity: u8,
        log_final_degree: u8,
        folding_pow_bits: usize,
        deep_pow_bits: usize,
        num_queries: usize,
        query_pow_bits: usize,
    ) -> Result<Self, PcsParamsError> {
        let fold = FriFold::new(log_folding_arity)
            .ok_or(PcsParamsError::InvalidFoldingArity(log_folding_arity))?;
        if log_blowup == 0 {
            return Err(PcsParamsError::ZeroBlowup);
        }
        if num_queries == 0 {
            return Err(PcsParamsError::ZeroQueries);
        }

        Ok(Self {
            log_blowup,
            deep: DeepParams { deep_pow_bits },
            fri: FriParams { fold, log_final_degree, folding_pow_bits },
            num_queries,
            query_pow_bits,
        })
    }

    /// Returns whether full folds reach the remainder cap at every trace height.
    ///
    /// This holds exactly when `log_final_degree >= log_folding_arity - 1`. Otherwise some trace
    /// heights fail proof validation with [`PcsParamsError::FoldingExceedsDegree`].
    pub fn supports_every_trace_height(&self) -> bool {
        // `FriFold` admits only log arities 1 to 3, so the subtraction cannot underflow.
        self.fri.log_final_degree >= self.fri.fold.log_arity() - 1
    }

    /// Checks that full FRI folds respect the coefficient bound at this trace height.
    pub(crate) fn validate_domain<F: p3_field::TwoAdicField>(
        &self,
        domain: &LiftedDomain<F>,
    ) -> Result<(), PcsParamsError> {
        self.fri.try_num_rounds(domain).map(|_| ())
    }

    /// Log₂ of the blowup factor.
    #[inline]
    pub fn log_blowup(&self) -> u8 {
        self.log_blowup
    }

    /// Number of query repetitions.
    #[inline]
    pub fn num_queries(&self) -> usize {
        self.num_queries
    }

    /// Grinding bits before query index sampling.
    #[inline]
    pub fn query_pow_bits(&self) -> usize {
        self.query_pow_bits
    }

    /// Grinding bits before DEEP challenge sampling.
    #[inline]
    pub fn deep_pow_bits(&self) -> usize {
        self.deep.deep_pow_bits
    }

    /// Grinding bits before each FRI folding round.
    #[inline]
    pub fn folding_pow_bits(&self) -> usize {
        self.fri.folding_pow_bits
    }

    /// Log₂ of the FRI folding arity.
    #[inline]
    pub fn log_folding_arity(&self) -> u8 {
        self.fri.fold.log_arity()
    }

    /// Log₂ of the maximum number of final polynomial coefficients.
    #[inline]
    pub fn log_final_degree(&self) -> u8 {
        self.fri.log_final_degree
    }
}

#[cfg(test)]
mod tests {
    use miden_core::Felt;

    use super::*;

    #[test]
    fn fold_budget_is_checked_at_each_trace_height() {
        let params = PcsParams::new(1, 3, 0, 0, 0, 1, 0).unwrap();
        // Arity-eight folds consume three bits of the coefficient bound per round.
        for (log_height, valid) in [(6, true), (7, false), (8, false), (9, true)] {
            let domain = LiftedDomain::<Felt>::try_canonical(log_height, 1).unwrap();
            let result = params.validate_domain(&domain);
            if valid {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(PcsParamsError::FoldingExceedsDegree { .. })),
                    "log height {log_height}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn supports_every_trace_height_at_the_remainder_boundary() {
        assert!(!PcsParams::new(1, 3, 0, 0, 0, 1, 0).unwrap().supports_every_trace_height());
        assert!(PcsParams::new(1, 3, 2, 0, 0, 1, 0).unwrap().supports_every_trace_height());
        assert!(PcsParams::new(3, 2, 1, 0, 0, 1, 0).unwrap().supports_every_trace_height());
        assert!(!PcsParams::new(3, 2, 0, 0, 0, 1, 0).unwrap().supports_every_trace_height());
        assert!(PcsParams::new(1, 3, u8::MAX, 0, 0, 1, 0).unwrap().supports_every_trace_height());
    }
}
