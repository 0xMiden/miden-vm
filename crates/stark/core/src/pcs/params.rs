//! PCS parameters.

use thiserror::Error;

use crate::{
    domain::LiftedDomain,
    grinding::PcsGrinding,
    pcs::fri::{FriParams, fold::FriFold},
};

/// Invalid PCS parameters or challenge grinding settings.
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
    #[error("num_queries {0} exceeds u32::MAX")]
    TooManyQueries(usize),
    #[error("grinding difficulty {bits} exceeds the supported maximum {max}")]
    InvalidGrindingBits { bits: usize, max: usize },
    #[error("FRI grinding schedule has {provided} entries, but this proof requires {required}")]
    GrindingScheduleTooShort { provided: usize, required: usize },
    #[error("FRI grinding schedule cannot contain more than {0} entries")]
    GrindingScheduleTooLong(usize),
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

/// Geometry of the PCS: the LDE blowup, the FRI folding arity and remainder cap, and the number of
/// queries.
///
/// Proving, verification, and proof parsing check the geometry against the proof's trace height.
/// Full folds must reach the remainder cap while keeping the coefficient bound at least one.
/// Use [`Self::supports_every_trace_height`] to check this condition for all heights.
/// The separate [`PcsGrinding`] supplies the difficulty of each fold.
#[derive(Clone, Copy, Debug)]
pub struct PcsParams {
    /// Log₂ of the LDE blowup factor (LDE domain size / trace size).
    ///
    /// Higher values increase soundness per query but also proof size and prover time
    /// (LDE over a larger domain). Typical values: 2-4 (blowup factors of 4-16).
    pub(crate) log_blowup: u8,
    /// FRI protocol parameters.
    pub(crate) fri: FriParams,
    /// Number of query repetitions.
    pub(crate) num_queries: u32,
}

impl PcsParams {
    /// Create validated PCS parameters.
    ///
    /// # Errors
    ///
    /// - [`PcsParamsError::InvalidFoldingArity`] if `log_folding_arity` is not 1, 2, or 3.
    /// - [`PcsParamsError::ZeroBlowup`] if `log_blowup` is 0.
    /// - [`PcsParamsError::ZeroQueries`] if `num_queries` is 0.
    /// - [`PcsParamsError::TooManyQueries`] if the query count does not fit in a `u32`.
    ///
    /// Domain construction checks that the LDE size fits the field's two-adicity.
    pub fn new(
        log_blowup: u8,
        log_folding_arity: u8,
        log_final_degree: u8,
        num_queries: usize,
    ) -> Result<Self, PcsParamsError> {
        let fold = FriFold::new(log_folding_arity)
            .ok_or(PcsParamsError::InvalidFoldingArity(log_folding_arity))?;
        if log_blowup == 0 {
            return Err(PcsParamsError::ZeroBlowup);
        }
        if num_queries == 0 {
            return Err(PcsParamsError::ZeroQueries);
        }
        let num_queries =
            u32::try_from(num_queries).map_err(|_| PcsParamsError::TooManyQueries(num_queries))?;
        Ok(Self {
            log_blowup,
            fri: FriParams {
                fold,
                log_final_degree,
                rate_slack: (0, 1),
            },
            num_queries,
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

    /// Checks this proof's trace height and the PCS grinding schedule.
    ///
    /// The domain determines the number of full folds. An explicit FRI schedule must cover
    /// those folds.
    pub(crate) fn validate_domain<F: p3_field::TwoAdicField>(
        self,
        domain: &LiftedDomain<F>,
        grinding: &PcsGrinding,
    ) -> Result<(), PcsParamsError> {
        let rounds = self.fri.try_num_rounds(domain.log_trace_height())?;
        grinding.folding().validate_rounds(rounds)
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
        if numerator >= denominator || (numerator != 0 && !self.supports_every_trace_height()) {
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
        let log_fold =
            self.fri.try_num_rounds(log_rows).ok()? * usize::from(self.log_folding_arity());
        let stride = 1usize.checked_shl(log_fold as u32)?;
        let count = self
            .fri
            .terminal_coefficients(usize::from(log_rows) - log_fold)?
            .checked_mul(stride)?;
        (count <= domain_size).then_some(count)
    }

    /// Random coefficients per private base-field column for two trace openings.
    /// Each query needs the current and successor rows. Quotient openings at z and zω
    /// also need zω², for three extension-field points in total.
    pub fn mask_coefficients(&self, extension_degree: usize) -> Option<usize> {
        self.num_queries().checked_mul(2)?.checked_add(extension_degree.checked_mul(3)?)
    }

    /// Log₂ of the blowup factor.
    #[inline]
    pub fn log_blowup(&self) -> u8 {
        self.log_blowup
    }

    /// Number of query repetitions.
    #[inline]
    pub fn num_queries(&self) -> usize {
        self.num_queries as usize
    }

    /// Log₂ of the FRI folding arity.
    #[inline]
    pub fn log_folding_arity(&self) -> u8 {
        self.fri.fold.log_arity()
    }

    /// Log₂ of the ordinary terminal coefficient cap, before applying rate slack.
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
    fn mask_budget_follows_query_count() {
        for (queries, expected) in [(2, 10), (27, 60), (28, 62), (29, 64), (30, 66)] {
            let params = PcsParams::new(3, 2, 2, queries).unwrap();
            assert_eq!(params.mask_coefficients(2), Some(expected));
        }
    }

    #[test]
    fn mask_budget_overflow_is_rejected() {
        let params = PcsParams::new(3, 2, 2, 29).unwrap();
        assert_eq!(params.mask_coefficients(usize::MAX), None);
        assert_eq!(params.mask_coefficients(usize::MAX / 3), None);
    }

    #[test]
    fn coefficient_bound_rounds_at_the_terminal_polynomial() {
        let ordinary = PcsParams::new(3, 2, 7, 28).unwrap();
        assert_eq!(ordinary.rate_slack(), (0, 1));
        assert_eq!(ordinary.coefficient_bound(17), Some(1 << 17));
        let params = ordinary.with_rate_slack(5, 64).unwrap();
        assert_eq!(params.coefficient_bound(16), Some(69 * 1024));
        assert_eq!(params.coefficient_bound(17), Some(138 * 1024));
        assert_eq!(params.coefficient_bound(5), Some(35));
        assert_eq!(params.coefficient_bound(u8::MAX), None);
        assert!(ordinary.with_rate_slack(1, 0).is_err());
        assert!(ordinary.with_rate_slack(1, 1).is_err());
        assert!(PcsParams::new(1, 3, 1, 2).unwrap().with_rate_slack(1, 2).is_err());
    }

    #[test]
    fn query_count_fits_the_security_report() {
        assert_eq!(
            PcsParams::new(3, 2, 7, u32::MAX as usize).unwrap().num_queries(),
            u32::MAX as usize
        );
        if let Some(too_many) = (u32::MAX as usize).checked_add(1) {
            assert!(matches!(
                PcsParams::new(3, 2, 7, too_many),
                Err(PcsParamsError::TooManyQueries(n)) if n == too_many
            ));
        }
    }

    #[test]
    fn fold_budget_is_checked_at_each_trace_height() {
        let params = PcsParams::new(1, 3, 0, 1).unwrap();
        let grinding = PcsGrinding::NONE;
        // Arity-eight folds consume three bits of the coefficient bound per round.
        for (log_height, valid) in [(6, true), (7, false), (8, false), (9, true)] {
            let domain = LiftedDomain::<Felt>::try_canonical(log_height, 1).unwrap();
            let result = params.validate_domain(&domain, &grinding);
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
        assert!(!PcsParams::new(1, 3, 0, 1).unwrap().supports_every_trace_height());
        assert!(PcsParams::new(1, 3, 2, 1).unwrap().supports_every_trace_height());
        assert!(PcsParams::new(3, 2, 1, 1).unwrap().supports_every_trace_height());
        assert!(!PcsParams::new(3, 2, 0, 1).unwrap().supports_every_trace_height());
        assert!(PcsParams::new(1, 3, u8::MAX, 1).unwrap().supports_every_trace_height());
    }
}
