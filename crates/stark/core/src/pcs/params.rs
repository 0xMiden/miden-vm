//! PCS parameters.

use core::num::NonZeroU32;

use thiserror::Error;

use crate::{domain::LiftedDomain, grinding::GrindingSchedule, pcs::fri::FriParams};

/// How the prover commits private traces and how much room FRI reserves for masking.
///
/// The proof layout tag identifies the variant. For blinded proofs the transcript
/// also binds the exact coefficient count and the private leaf salt width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofMode {
    /// Commit the original traces and use the ordinary FRI remainder bound.
    Clear,
    /// Commit repeated, masked traces and extend the FRI remainder bound.
    Blinded {
        /// Extra coefficients at the ordinary cap `C = 2^log_final_degree`. For an ordinary
        /// terminal length `t`, FRI accepts `t + ceil(t * extra_final_coefficients / C)`
        /// coefficients without changing the evaluation grid or fold schedule.
        extra_final_coefficients: NonZeroU32,
        /// Independent base-field elements appended to each private commitment leaf.
        /// Zero disables leaf salting while retaining polynomial masking.
        salt_width: u8,
    },
}

impl ProofMode {
    /// Mode byte shared by the Miden proof header and recursive advice.
    pub const fn layout_tag(self) -> u8 {
        match self {
            Self::Clear => 0,
            Self::Blinded { .. } => 2,
        }
    }

    pub const fn is_blinded(self) -> bool {
        matches!(self, Self::Blinded { .. })
    }

    /// Additional coefficients at the full ordinary remainder cap.
    pub(crate) const fn extra_final_coefficients(self) -> u32 {
        match self {
            Self::Clear => 0,
            Self::Blinded { extra_final_coefficients, .. } => extra_final_coefficients.get(),
        }
    }

    /// Number of salt elements per private leaf. Public tables are always unsalted.
    pub const fn salt_width(self) -> u8 {
        match self {
            Self::Clear => 0,
            Self::Blinded { salt_width, .. } => salt_width,
        }
    }
}

/// Invalid PCS parameters or challenge grinding settings.
#[derive(Clone, Debug, Error)]
pub enum PcsParamsError {
    #[error("protocol geometry exceeds the field or host limits")]
    InvalidGeometry,
    #[error("protocol parameters exceed the verifier limits")]
    OutsideLimits,
    #[error("invalid folding arity: log_arity {0} (must be 1, 2, or 3)")]
    InvalidFoldingArity(u8),
    #[error("log_blowup must be > 0")]
    ZeroBlowup,
    #[error("extra coefficients must be below the ordinary cap and allow a full-arity final fold")]
    InvalidExtraFinalCoefficients,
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

/// PCS parameters specify the proof mode, LDE blowup, FRI folding arity, remainder cap
/// and number of queries.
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
    /// Create validated PCS parameters in [clear mode](ProofMode::Clear).
    /// Use [`Self::with_mode`] to configure blinded proofs.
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
        let num_queries =
            u32::try_from(num_queries).map_err(|_| PcsParamsError::TooManyQueries(num_queries))?;
        Self::new_with_mode(
            log_blowup,
            log_folding_arity,
            log_final_degree,
            num_queries,
            ProofMode::Clear,
        )
    }

    pub(crate) fn new_with_mode(
        log_blowup: u8,
        log_folding_arity: u8,
        log_final_degree: u8,
        num_queries: u32,
        mode: ProofMode,
    ) -> Result<Self, PcsParamsError> {
        let fri = FriParams::new(log_folding_arity, log_final_degree, mode)?;
        if log_blowup == 0 {
            return Err(PcsParamsError::ZeroBlowup);
        }
        if num_queries == 0 {
            return Err(PcsParamsError::ZeroQueries);
        }
        Ok(Self { log_blowup, fri, num_queries })
    }

    /// Returns whether full folds reach the remainder cap at every trace height.
    ///
    /// This holds exactly when `log_final_degree >= log_folding_arity - 1`. Otherwise some trace
    /// heights fail proof validation with [`PcsParamsError::FoldingExceedsDegree`].
    pub fn supports_every_trace_height(&self) -> bool {
        self.fri.supports_every_trace_height()
    }

    /// Checks this proof's trace height and the PCS grinding schedule.
    ///
    /// The domain determines the number of full folds. An explicit FRI schedule must cover
    /// those folds.
    pub(crate) fn validate_domain<F: p3_field::TwoAdicField>(
        self,
        domain: &LiftedDomain<F>,
        grinding: &GrindingSchedule,
    ) -> Result<(), PcsParamsError> {
        let rounds = self.fri.try_num_rounds(domain.log_trace_height())?;
        grinding.folding.validate_rounds(rounds)
    }

    /// Select a proof mode for this PCS geometry.
    ///
    /// # Errors
    /// Returns [`PcsParamsError::InvalidExtraFinalCoefficients`] for blinded proofs if the
    /// extra count reaches the ordinary cap or full folds cannot reach it at every trace height.
    pub fn with_mode(mut self, mode: ProofMode) -> Result<Self, PcsParamsError> {
        self.fri = FriParams::new(self.log_folding_arity(), self.log_final_degree(), mode)?;
        Ok(self)
    }

    /// The configured proof mode, before any rounding at the terminal length.
    pub const fn mode(&self) -> ProofMode {
        self.fri.mode
    }

    /// Number of initial coefficients admitted by the terminal FRI polynomial.
    /// Returns `None` if the LDE or coefficient count cannot be represented.
    pub fn coefficient_bound(&self, log_rows: u8) -> Option<usize> {
        let domain_size = 1usize.checked_shl(u32::from(log_rows) + u32::from(self.log_blowup))?;
        let count = self.fri.coefficient_bound(log_rows)?;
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

    /// Log₂ of the ordinary terminal coefficient cap, before extra coefficients.
    #[inline]
    pub fn log_final_degree(&self) -> u8 {
        self.fri.log_final_degree
    }
}

#[cfg(test)]
mod tests {
    use miden_core::Felt;

    use super::*;
    use crate::testing::params::blinded_mode;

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
        assert_eq!(ordinary.mode(), ProofMode::Clear);
        assert_eq!(ordinary.coefficient_bound(17), Some(1 << 17));
        let params = ordinary.with_mode(blinded_mode(10, 4)).unwrap();
        assert_eq!(params.coefficient_bound(16), Some(69 * 1024));
        assert_eq!(params.coefficient_bound(17), Some(138 * 1024));
        assert_eq!(params.coefficient_bound(5), Some(35));
        assert_eq!(params.coefficient_bound(u8::MAX), None);

        // Odd counts round up when the last fold halves the cap.
        let odd = ordinary.with_mode(blinded_mode(9, 4)).unwrap();
        assert_eq!(odd.coefficient_bound(16), Some(69 * 1024));
        assert_eq!(odd.coefficient_bound(17), Some(137 * 1024));
        assert_eq!(odd.with_mode(ProofMode::Clear).unwrap().coefficient_bound(16), Some(1 << 16));
    }

    #[test]
    fn extra_final_coefficients_respect_the_ordinary_cap() {
        let ordinary = PcsParams::new(3, 2, 7, 28).unwrap();
        assert!(ordinary.with_mode(blinded_mode(127, 4)).is_ok());
        assert!(ordinary.with_mode(blinded_mode(128, 4)).is_err());
        assert!(PcsParams::new(1, 3, 1, 2).unwrap().with_mode(blinded_mode(1, 4)).is_err());

        // The cap itself need not fit a machine word. A positive request still rounds up.
        let huge = PcsParams::new(3, 2, u8::MAX, 1)
            .unwrap()
            .with_mode(blinded_mode(u32::MAX, 4))
            .unwrap();
        assert_eq!(huge.coefficient_bound(7), Some(129));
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
