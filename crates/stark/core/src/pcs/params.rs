//! PCS parameters.

use thiserror::Error;

use crate::{
    domain::LiftedDomain,
    grinding::GrindingSchedule,
    pcs::fri::{FriParams, fold::FriFold},
};

/// Invalid PCS parameters or challenge grinding settings.
#[derive(Clone, Debug, Error)]
pub enum PcsParamsError {
    #[error("invalid folding arity: log_arity {0} (must be 1, 2, or 3)")]
    InvalidFoldingArity(u8),
    #[error("log_blowup must be > 0")]
    ZeroBlowup,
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
/// The separate [`GrindingSchedule`] supplies the difficulty of each fold.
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
            fri: FriParams { fold, log_final_degree },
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

    /// Checks this proof's trace height and grinding schedule.
    ///
    /// The domain determines the number of full folds. An explicit FRI schedule must cover
    /// those folds, and all configured difficulties must fit the base field's grinding limit.
    pub(crate) fn validate_domain<F: p3_field::TwoAdicField>(
        self,
        domain: &LiftedDomain<F>,
        grinding: &GrindingSchedule,
    ) -> Result<(), PcsParamsError> {
        let rounds = self.fri.try_num_rounds(domain)?;
        grinding.pcs().folding().validate_rounds(rounds)?;
        grinding.validate_field::<F>()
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
        let grinding = GrindingSchedule::NONE;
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
