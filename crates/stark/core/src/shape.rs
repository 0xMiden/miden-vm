//! Canonical geometry shared by the prover, verifier and witness memory budget.

use alloc::vec::Vec;
use core::num::NonZeroU32;

use p3_field::{ExtensionField, TwoAdicField};

use crate::{
    DomainError, ProofMode, ShapeError, TraceShape,
    air::{LiftedAir, log2_strict_u8},
    domain::{Coset, EvaluationDomain, LiftedDomain, log_quotient_degree},
    order::CommitmentOrder,
    pcs::PcsParams,
};

/// Inputs to masked sizing that do not depend on the witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Masking {
    pub h: usize,
    log_final_degree: u8,
    extra_final_coefficients: NonZeroU32,
    max_rows: usize,
}

impl Masking {
    pub fn new<F: TwoAdicField, EF: ExtensionField<F>>(params: &PcsParams) -> Option<Self> {
        let ProofMode::Blinded { extra_final_coefficients, .. } = params.mode() else {
            return None;
        };
        // Reserve the root for the odd half of the doubled quotient domain.
        let log_max = F::TWO_ADICITY
            .min(usize::BITS as usize - 1)
            .checked_sub(usize::from(params.log_blowup()) + 1)?;
        Some(Self {
            h: params.mask_coefficients(EF::DIMENSION)?,
            log_final_degree: params.log_final_degree(),
            extra_final_coefficients,
            max_rows: 1 << log_max,
        })
    }

    /// Return the smallest repeated height m and the unrounded quotient tail length.
    /// The AIR contract bounds a masked numerator by (D+1)(m+h-1) + m/n.
    /// Division removes m degrees. Smaller AIRs can use the next global chunk,
    /// while a maximal-degree AIR must fit the overflow in the extra coefficients.
    pub fn size(self, n: usize, log_d: u8, max_log_d: u8) -> Option<(usize, usize)> {
        if !n.is_power_of_two() || n < 2 {
            return None;
        }
        let d = 1usize.checked_shl(log_d.into())?;
        let base = (d + 1).checked_mul(self.h - 1)?.checked_add(1)?;
        let mut m = n;
        while m <= self.max_rows {
            let tail = base.checked_add(m / n)?;
            // Round down at each AIR's height. Lifting multiplies the tail by the
            // height ratio, so only the final FRI polynomial may round up.
            let room = (m as u128 * u128::from(self.extra_final_coefficients.get()))
                .checked_shr(u32::from(self.log_final_degree))? as usize;
            // Full-degree scratch needs at most m/2 current/next pairs.
            let limit = if log_d == max_log_d { room.min(m / 2) } else { m };
            if self.h <= room && tail <= limit {
                return Some((m, tail));
            }
            m = m.checked_mul(2)?;
        }
        None
    }
}

pub(crate) struct AirDomain<F: TwoAdicField> {
    /// Private commitment domain at encoded height `m`.
    pub domain: LiftedDomain<F>,
    /// Log₂ of the repetition factor `m/n` for the original `n` rows.
    pub log_repeat: u8,
    pub log_degree: u8,
    /// Additional evaluations required beyond the ordinary quotient grid.
    pub samples: usize,
}

impl<F: TwoAdicField> AirDomain<F> {
    /// Selectors and preprocessed rows use the original height. Projecting the encoded
    /// domain composes the lifts from the common height `L` as `(L/m) · (m/n) = L/n`.
    pub(crate) fn original_domain(&self) -> LiftedDomain<F> {
        self.domain.project_rows(self.log_repeat)
    }

    /// At full blowup the native quotient grid exhausts the committed LDE.
    pub(crate) fn needs_scratch(&self) -> bool {
        self.samples > 0 && self.log_degree == self.domain.log_blowup()
    }
}

pub(crate) struct ProofShape<F: TwoAdicField> {
    /// Original row heights in statement order, independent of private trace repetition.
    pub trace_shape: TraceShape,
    /// Checked geometry used by PCS proving, verification and structured replay.
    pub pcs: PcsParams,
    pub commitment_order: CommitmentOrder,
    /// Native domains in private commitment order.
    pub airs: Vec<AirDomain<F>>,
    pub reconstruction: EvaluationDomain<F>,
    /// Exclusive coefficient bound after lifting into the common domain.
    pub degree_bound: usize,
}

impl<F: TwoAdicField> ProofShape<F> {
    pub fn new<EF: ExtensionField<F>, A: LiftedAir<F, EF>>(
        params: &PcsParams,
        airs: &[A],
        trace_shape: TraceShape,
        blinded: bool,
    ) -> Result<Self, ShapeError> {
        let blowup = params.log_blowup();
        // Infer per-AIR quotient degrees. The default `constraint_degree` runs symbolic
        // evaluation and may panic if the AIR is invalid. The AIR is trusted (see
        // `crate::air::debug::assert_multi_air_valid` for the structural check).
        let degrees: Vec<_> = airs.iter().map(log_quotient_degree::<F, EF, A>).collect();
        let max_degree = *degrees.iter().max().expect("validated nonempty AIR list");
        if max_degree > blowup {
            return Err(DomainError::ConstraintDegreeTooHigh {
                log_quotient: max_degree,
                log_blowup: blowup,
            }
            .into());
        }
        if blinded != params.mode().is_blinded() {
            return Err(ShapeError::UnsupportedBlinding);
        }
        let mut encoded_heights = trace_shape.log_heights().to_vec();
        let mut tails = alloc::vec![0; airs.len()];
        if blinded {
            let mask = Masking::new::<F, EF>(params).ok_or(ShapeError::BlindingCapacity)?;
            for (i, log) in encoded_heights.iter_mut().enumerate() {
                let (m, tail) = mask
                    .size(trace_shape.height(i), degrees[i], max_degree)
                    .ok_or(ShapeError::BlindingCapacity)?;
                *log = log2_strict_u8(m);
                tails[i] = tail;
            }
        }
        let commitment_order = trace_shape.commitment_order(&encoded_heights);
        let &last =
            commitment_order.instance_indices().last().expect("validated nonempty AIR list");
        let log_rows = encoded_heights[last as usize];
        let domain = LiftedDomain::try_canonical(log_rows, blowup)?;
        // Pair the max LDE domain with the constraint degree for the constraint layer.
        let reconstruction = domain.evaluation_domain(max_degree);
        let mut degree_bound = reconstruction.size();
        let mut native = Vec::with_capacity(airs.len());
        for &index in commitment_order.instance_indices() {
            let i = index as usize;
            let log_degree = degrees[i];
            let tail = tails[i];
            if log_degree == max_degree && tail != 0 {
                // X -> X^(L/m) multiplies the highest index, not the coefficient count.
                let overflow = 1 + ((tail - 1) << (log_rows - encoded_heights[i]));
                degree_bound = degree_bound.max(reconstruction.size() + overflow);
            }
            native.push(AirDomain {
                domain: domain.try_sub_domain(encoded_heights[i])?,
                log_repeat: encoded_heights[i] - trace_shape.log_heights()[i],
                log_degree,
                samples: if tail == 0 { 0 } else { tail.next_power_of_two() },
            });
        }
        Ok(Self {
            pcs: *params,
            trace_shape,
            commitment_order,
            airs: native,
            reconstruction,
            degree_bound,
        })
    }
}

#[cfg(test)]
mod tests {
    use miden_core::{Felt, field::QuadFelt};

    use super::Masking;
    use crate::{pcs::PcsParams, testing::params::blinded_mode};

    #[test]
    fn masking_chooses_the_smallest_feasible_height() {
        let mask = Masking {
            h: 64,
            log_final_degree: 7,
            extra_final_coefficients: core::num::NonZeroU32::new(16).unwrap(),
            max_rows: 1 << 28,
        };
        assert_eq!(mask.size(1 << 16, 3, 3), Some((1 << 16, 569)));
        assert_eq!(mask.size(16, 3, 3), Some((1 << 14, 1592)));
        assert_eq!(mask.size(8, 3, 3), None);
        assert_eq!(mask.size(256, 1, 3), Some((512, 192)));
        assert!(mask.size(1 << 28, 3, 3).is_some());
        assert_eq!(mask.size(1 << 29, 3, 3), None);

        // At 64 rows the 10-coefficient mask has only floor(64 * 19 / 128) = 9 slots.
        let pcs = PcsParams::new(3, 2, 7, 2).unwrap().with_mode(blinded_mode(19, 4)).unwrap();
        let mask = Masking::new::<Felt, QuadFelt>(&pcs).unwrap();
        assert_eq!(mask.size(64, 0, 1), Some((128, 21)));
    }

    #[test]
    fn vm_blinded_capacity_matches_the_largest_original_height() {
        // The recursive VM derives capacity from original heights, including its fixed And8 AIR.
        const AND8_ROWS: usize = 1 << 16;
        for queries in 7..=150 {
            let pcs = PcsParams::new(3, 2, 7, queries)
                .unwrap()
                .with_mode(blinded_mode(16, 4))
                .unwrap();
            let mask = Masking::new::<Felt, QuadFelt>(&pcs).unwrap();
            for log_rows in 6..=28 {
                let rows = 1 << log_rows;
                for log_degree in 0..=pcs.log_blowup() {
                    for max_degree in log_degree..=pcs.log_blowup() {
                        let (padded, _) = mask.size(rows, log_degree, max_degree).unwrap();
                        assert!(
                            (rows..=rows.max(AND8_ROWS)).contains(&padded),
                            "padded {rows} to {padded} with {queries} queries, \
                             log degree {log_degree}/{max_degree}"
                        );
                    }
                }
            }
        }
    }
}
