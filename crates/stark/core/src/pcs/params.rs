//! PCS parameters.

use thiserror::Error;

use crate::pcs::{
    deep::DeepParams,
    fri::{FriParams, fold::FriFold},
};

/// Errors from invalid PCS parameter combinations.
#[derive(Clone, Debug, Error)]
pub enum PcsParamsError {
    #[error("invalid folding arity: log_arity {0} (must be 1, 2, or 3)")]
    InvalidFoldingArity(u8),
    #[error("log_blowup must be > 0")]
    ZeroBlowup,
    #[error("rate slack must be less than one and leave room for a full-arity final fold")]
    InvalidRateSlack,
    #[error("num_queries must be > 0")]
    ZeroQueries,
    #[error(
        "log_final_degree + log_blowup must be at least log_folding_arity - 1 \
         (got {log_final_degree} + {log_blowup} < {min_target})"
    )]
    FinalDegreeUnreachable {
        log_final_degree: u8,
        log_blowup: u8,
        min_target: u8,
    },
}

/// Complete PCS parameters combining DEEP and FRI parameters.
///
/// Constructed via [`PcsParams::new`], which validates all parameters.
/// Internal sub-parameters are accessible to crate-internal code only.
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
    /// - [`PcsParamsError::FinalDegreeUnreachable`] if the final target domain is too small to be
    ///   reachable by fixed-arity FRI folding for all valid domains.
    ///
    /// Field-relative bound checking (`log_final_degree + log_blowup ≤ F::TWO_ADICITY`)
    /// is deferred to `TwoAdicSubgroup::new` at the point a
    /// concrete domain is constructed; `PcsParams` itself is field-agnostic.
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

        let min_target = fold.log_arity() - 1;
        if log_final_degree.saturating_add(log_blowup) < min_target {
            return Err(PcsParamsError::FinalDegreeUnreachable {
                log_final_degree,
                log_blowup,
                min_target,
            });
        }

        Ok(Self {
            log_blowup,
            deep: DeepParams { deep_pow_bits },
            fri: FriParams {
                fold,
                log_final_degree,
                folding_pow_bits,
                rate_slack: (0, 1),
            },
            num_queries,
            query_pow_bits,
        })
    }

    /// Permit a relative increase in the coefficient bound on the same evaluation grid.
    ///
    /// The terminal coefficient count rounds up after folding. Restricting the slack to
    /// less than one keeps a double-length interpolation prefix sufficient at every height.
    ///
    /// # Errors
    /// Returns [`PcsParamsError::InvalidRateSlack`] for an invalid fraction or if folding
    /// can consume more bits than the ordinary coefficient count has before adding slack.
    pub fn with_rate_slack(
        mut self,
        numerator: u8,
        denominator: u8,
    ) -> Result<Self, PcsParamsError> {
        if numerator >= denominator
            || (numerator != 0 && self.log_final_degree() < self.log_folding_arity() - 1)
        {
            return Err(PcsParamsError::InvalidRateSlack);
        }
        self.fri.rate_slack = if numerator == 0 {
            (0, 1)
        } else {
            (numerator, denominator)
        };
        Ok(self)
    }

    /// Relative degree slack as a numerator and denominator, before FRI rounding.
    pub fn rate_slack(&self) -> (u8, u8) {
        self.fri.rate_slack
    }

    /// Number of initial coefficients admitted by the terminal FRI polynomial.
    /// Returns `None` if the LDE or coefficient count cannot be represented.
    pub fn coefficient_bound(&self, log_rows: u8) -> Option<usize> {
        let domain_size = 1usize.checked_shl(u32::from(log_rows) + u32::from(self.log_blowup))?;
        let log_fold = self.fri.rounds(log_rows) * usize::from(self.log_folding_arity());
        let stride = 1usize.checked_shl(log_fold as u32)?;
        let count = self.fri.final_len(log_rows).checked_mul(stride)?;
        (count <= domain_size).then_some(count)
    }

    /// Random coefficients per private base-field column for two trace openings.
    /// Each query needs the current and successor rows. Quotient openings at z and zω
    /// also need zω², for three extension-field points in total.
    pub fn mask_coefficients(&self, extension_degree: usize) -> Option<usize> {
        self.num_queries.checked_mul(2)?.checked_add(extension_degree.checked_mul(3)?)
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

    /// Log₂ of the final polynomial degree bound.
    #[inline]
    pub fn log_final_degree(&self) -> u8 {
        self.fri.log_final_degree
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_budget_follows_query_count() {
        for (queries, expected) in [(2, 10), (27, 60), (28, 62), (29, 64), (30, 66)] {
            let params = PcsParams::new(3, 2, 2, 0, 0, queries, 0).unwrap();
            assert_eq!(params.mask_coefficients(2), Some(expected));
        }
    }

    #[test]
    fn mask_budget_overflow_is_rejected() {
        for queries in [usize::MAX, usize::MAX / 2, usize::MAX / 2 - 2] {
            let params = PcsParams::new(3, 2, 2, 0, 0, queries, 0).unwrap();
            assert_eq!(params.mask_coefficients(2), None);
        }
    }

    #[test]
    fn coefficient_bound_rounds_at_the_terminal_polynomial() {
        let ordinary = PcsParams::new(3, 2, 7, 0, 0, 28, 0).unwrap();
        assert_eq!(ordinary.rate_slack(), (0, 1));
        assert_eq!(ordinary.coefficient_bound(17), Some(1 << 17));
        let params = ordinary.with_rate_slack(5, 64).unwrap();
        assert_eq!(params.coefficient_bound(16), Some(69 * 1024));
        assert_eq!(params.coefficient_bound(17), Some(138 * 1024));
        assert_eq!(params.coefficient_bound(5), Some(35));
        assert_eq!(params.coefficient_bound(u8::MAX), None);
        assert!(ordinary.with_rate_slack(1, 0).is_err());
        assert!(ordinary.with_rate_slack(1, 1).is_err());
        assert!(PcsParams::new(1, 3, 1, 0, 0, 2, 0).unwrap().with_rate_slack(1, 2).is_err());
    }

    #[test]
    fn rejects_final_target_too_small_for_fixed_arity_folding() {
        let err = PcsParams::new(1, 3, 0, 0, 0, 1, 0).unwrap_err();
        assert!(matches!(
            err,
            PcsParamsError::FinalDegreeUnreachable {
                log_final_degree: 0,
                log_blowup: 1,
                min_target: 2,
            }
        ));
    }

    #[test]
    fn accepts_minimum_universally_reachable_final_target() {
        let params = PcsParams::new(1, 3, 1, 0, 0, 1, 0)
            .expect("final target log size equals log_folding_arity - 1");
        assert_eq!(params.log_blowup(), 1);
        assert_eq!(params.log_folding_arity(), 3);
        assert_eq!(params.log_final_degree(), 1);
    }
}
