//! [`TraceShape`] validates the original heights in
//! [`MultiAir::airs`](crate::air::MultiAir::airs) order. Once the encoded heights are known,
//! [`CommitmentOrder`] maps private commitment positions to AIRs. [`PreprocessedOrder`]
//! depends only on the fixed table declarations.

extern crate alloc;

use alloc::vec::Vec;

use p3_challenger::CanObserve;
use p3_field::Field;
use thiserror::Error;

use crate::air::{LiftedAir, log2_strict_u8};

// ============================================================================
// Trace heights and commitment order
// ============================================================================

/// Validated original log trace heights in instance order, before any masking or repetition.
///
/// Each entry corresponds to the AIR at the same index in
/// [`MultiAir::airs`](crate::air::MultiAir::airs). The shape is independent of the PCS parameters
/// and private commitment order.
#[derive(Debug, PartialEq, Eq)]
pub struct TraceShape {
    log_heights: Vec<u8>,
}

impl TraceShape {
    /// Build from raw (non-log) trace heights in instance order, validated
    /// against `airs`.
    ///
    /// Validates that every height is a power of two and at least 2, that the
    /// log-height fits in `u8` and within the host's `usize` width, that the
    /// highest instance index fits in `u8`, and (via [`Self::from_log_heights`])
    /// that the heights match the AIRs.
    pub(crate) fn from_trace_heights<F, EF, A>(
        airs: &[A],
        trace_heights: &[usize],
    ) -> Result<Self, ShapeError>
    where
        F: Field,
        A: LiftedAir<F, EF>,
    {
        if trace_heights.is_empty() {
            return Err(ShapeError::Empty);
        }
        if trace_heights.len() > u8::MAX as usize + 1 {
            return Err(ShapeError::TooManyInstances { count: trace_heights.len() });
        }
        let log_heights: Vec<u8> = trace_heights
            .iter()
            .map(|&h| {
                if !h.is_power_of_two() {
                    return Err(ShapeError::InvalidTraceHeight { height: h });
                }
                Ok(log2_strict_u8(h))
            })
            .collect::<Result<_, _>>()?;
        Self::from_log_heights::<F, EF, A>(airs, log_heights)
    }

    /// Validate original log₂ heights against the supplied AIRs in instance order.
    ///
    /// # Errors
    ///
    /// Returns [`ShapeError`] if the count differs from the AIR count or lies outside 1..=256,
    /// a height is below two rows or exceeds the host's `usize` range, or a height conflicts
    /// with an AIR's periodic columns or fixed preprocessed table.
    pub fn from_log_heights<F, EF, A>(airs: &[A], log_heights: Vec<u8>) -> Result<Self, ShapeError>
    where
        F: Field,
        A: LiftedAir<F, EF>,
    {
        if log_heights.is_empty() {
            return Err(ShapeError::Empty);
        }
        if log_heights.len() > u8::MAX as usize + 1 {
            return Err(ShapeError::TooManyInstances { count: log_heights.len() });
        }
        let max_log = (usize::BITS - 1) as u8;
        for (idx, &h) in log_heights.iter().enumerate() {
            if h == 0 {
                return Err(ShapeError::TraceHeightTooSmall { air: idx });
            }
            if h > max_log {
                return Err(ShapeError::LogTraceHeightTooLarge { log_h: h, max: max_log });
            }
        }
        if airs.len() != log_heights.len() {
            return Err(ShapeError::TraceCountMismatch {
                airs: airs.len(),
                heights: log_heights.len(),
            });
        }
        for (idx, (air, &log_h)) in airs.iter().zip(log_heights.iter()).enumerate() {
            let trace_height = 1usize << log_h as usize;
            match (air.preprocessed_width(), air.log_preprocessed_height()) {
                (0, None) => {},
                (1.., Some(log_preprocessed_height)) => {
                    if log_h != log_preprocessed_height {
                        return Err(ShapeError::PreprocessedHeightMismatch {
                            air: idx,
                            log_trace_height: log_h,
                            log_preprocessed_height,
                        });
                    }
                },
                (width, log_height) => {
                    return Err(ShapeError::InvalidPreprocessedDimensions {
                        air: idx,
                        width,
                        log_height,
                    });
                },
            }
            let max_period = air.max_periodic_length();
            if trace_height < max_period {
                return Err(ShapeError::TraceHeightBelowPeriod {
                    air: idx,
                    trace_height,
                    max_period,
                });
            }
        }
        Ok(Self { log_heights })
    }

    /// Number of AIR instances in the statement.
    pub fn num_airs(&self) -> usize {
        self.log_heights.len()
    }

    /// Original log₂ row counts in instance order.
    pub fn log_heights(&self) -> &[u8] {
        &self.log_heights
    }

    /// Original row count for an AIR in instance order.
    ///
    /// # Panics
    ///
    /// Panics if `air` is outside `0..self.num_airs()`.
    pub fn height(&self, air: usize) -> usize {
        1 << self.log_heights[air]
    }

    /// Bind the count and original log heights after the statement in both proof layouts.
    pub(crate) fn observe<F: Field, C: CanObserve<F>>(&self, challenger: &mut C) {
        challenger.observe(F::from_usize(self.num_airs()));
        for &log_height in self.log_heights() {
            challenger.observe(F::from_u8(log_height));
        }
    }

    pub(crate) fn into_log_heights(self) -> Vec<u8> {
        self.log_heights
    }

    /// Sort once after sizing. Repetition can tie AIRs with different original heights.
    /// The AIR index breaks these ties.
    pub(crate) fn commitment_order(&self, encoded_log_heights: &[u8]) -> CommitmentOrder {
        debug_assert_eq!(self.num_airs(), encoded_log_heights.len());
        // Cast each index individually so the 256-instance case includes index 255.
        let mut instance_indices: Vec<u8> = (0..self.num_airs()).map(|i| i as u8).collect();
        instance_indices.sort_unstable_by_key(|&i| (encoded_log_heights[i as usize], i));
        CommitmentOrder { instance_indices }
    }
}

/// Permutation from proof positions to AIR instances, ordered by encoded height and AIR index.
/// For ordinary commitments the encoded height equals the original trace height.
#[derive(Clone, Debug)]
pub(crate) struct CommitmentOrder {
    /// `instance_indices[j]` is the AIR at proof position `j`.
    instance_indices: Vec<u8>,
}

/// The three indices used to evaluate an AIR's constraints.
pub(crate) struct AirPosition {
    pub(crate) air: usize,
    pub(crate) private: usize,
    pub(crate) setup: Option<usize>,
}

impl CommitmentOrder {
    /// Number of AIR instances.
    fn len(&self) -> usize {
        self.instance_indices.len()
    }

    /// Instance indices in proof order: `instance_indices()[j]` is the
    /// instance index of the AIR at proof position `j`.
    pub(crate) fn instance_indices(&self) -> &[u8] {
        &self.instance_indices
    }

    pub(crate) fn positions<'a>(
        &'a self,
        setup: &'a PreprocessedOrder,
    ) -> impl Iterator<Item = AirPosition> + 'a {
        self.instance_indices.iter().enumerate().map(|(private, &air)| {
            let air = air as usize;
            AirPosition { air, private, setup: setup.slot(air) }
        })
    }

    /// Reorder instance-order data to proof order, cloning.
    ///
    /// Returns a `Vec` of length [`Self::len`] where position `j` holds
    /// `instance_data[instance_indices()[j]]`.
    #[cfg(test)]
    pub(crate) fn to_proof_order<T: Clone>(&self, instance_data: &[T]) -> Vec<T> {
        debug_assert_eq!(instance_data.len(), self.len());
        self.instance_indices
            .iter()
            .map(|&i| instance_data[i as usize].clone())
            .collect()
    }

    /// Permute `data` in place from instance order to proof order.
    ///
    /// After the call, `data[j] == data_original[instance_indices()[j]]`.
    /// Swapping owned matrices avoids cloning their row buffers.
    pub(crate) fn reorder_to_proof_in_place<T>(&self, data: &mut [T]) {
        assert_eq!(data.len(), self.len());
        let n = self.len();
        let perm = &self.instance_indices;
        let mut visited = alloc::vec![false; n];
        // Cycle decomposition: each cycle of the permutation is rotated in
        // place via swaps along the cycle.
        for start in 0..n {
            if visited[start] {
                continue;
            }
            visited[start] = true;
            let mut current = start;
            loop {
                let next = perm[current] as usize;
                if next == start {
                    break;
                }
                data.swap(current, next);
                visited[next] = true;
                current = next;
            }
        }
    }
}

/// Fixed preprocessed tables in ascending (declared log height, AIR index) order.
/// Setup and statement evaluation derive both directions from the same AIR declarations.
pub(crate) struct PreprocessedOrder {
    tables: Vec<(u8, usize)>,
    slot_by_air: Vec<Option<usize>>,
}

impl PreprocessedOrder {
    pub(crate) fn new<F: Field, EF, A: LiftedAir<F, EF>>(airs: &[A]) -> Self {
        let mut tables: Vec<_> = airs
            .iter()
            .enumerate()
            .filter_map(|(i, air)| air.log_preprocessed_height().map(|log_h| (log_h, i)))
            .collect();
        tables.sort_unstable();
        let mut slot_by_air = alloc::vec![None; airs.len()];
        for (slot, &(_, air)) in tables.iter().enumerate() {
            slot_by_air[air] = Some(slot);
        }
        Self { tables, slot_by_air }
    }

    pub(crate) fn tables(&self) -> &[(u8, usize)] {
        &self.tables
    }

    pub(crate) fn slot(&self, air: usize) -> Option<usize> {
        self.slot_by_air[air]
    }
}

// ============================================================================
// Errors
// ============================================================================

/// Errors from parsing or validating proof shape metadata (the
/// caller-order `&[u8]` of log trace heights carried on the proof).
#[derive(Debug, Error)]
pub enum ShapeError {
    #[error(transparent)]
    Domain(#[from] crate::DomainError),
    #[error("the masked AIR does not fit the available polynomial domain")]
    BlindingCapacity,
    #[error("invalid proof layout tag {0}")]
    InvalidLayout(u8),
    #[error("the configuration does not accept blinded proofs")]
    UnsupportedBlinding,
    #[error("no instances provided")]
    Empty,
    #[error("trace height {height} is not a power of two")]
    InvalidTraceHeight { height: usize },
    #[error("AIR {air}: trace height must be at least 2 rows")]
    TraceHeightTooSmall { air: usize },
    #[error("log trace height {log_h} exceeds {max} (would overflow usize on this target)")]
    LogTraceHeightTooLarge { log_h: u8, max: u8 },
    #[error("more than 256 instances ({count}) — exceeds the u8 caller-index limit")]
    TooManyInstances { count: usize },
    #[error("airs().len() = {airs} does not match log trace heights length {heights}")]
    TraceCountMismatch { airs: usize, heights: usize },
    #[error("AIR {air}: invalid preprocessed dimensions: width {width}, log height {log_height:?}")]
    InvalidPreprocessedDimensions {
        air: usize,
        width: usize,
        log_height: Option<u8>,
    },
    #[error(
        "AIR {air}: log trace height {log_trace_height} does not match log preprocessed height \
         {log_preprocessed_height}"
    )]
    PreprocessedHeightMismatch {
        air: usize,
        log_trace_height: u8,
        log_preprocessed_height: u8,
    },
    #[error(
        "AIR {air}: trace height = {trace_height} is less than max periodic column \
         length {max_period}"
    )]
    TraceHeightBelowPeriod {
        air: usize,
        trace_height: usize,
        max_period: usize,
    },
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use p3_goldilocks::Goldilocks;
    use p3_matrix::dense::RowMajorMatrix;

    use super::*;
    use crate::air::{BaseAir, LiftedAirBuilder};

    type TF = Goldilocks;

    /// Minimal AIR with no periodic columns, for shape and ordering tests.
    #[derive(Clone, Default)]
    struct OrderTestAir {
        preprocessed_width: usize,
        log_preprocessed_height: Option<u8>,
    }

    impl BaseAir<TF> for OrderTestAir {
        fn width(&self) -> usize {
            1
        }
        fn preprocessed_width(&self) -> usize {
            self.preprocessed_width
        }
    }

    impl LiftedAir<TF, TF> for OrderTestAir {
        type EvalData<B: p3_field::Algebra<TF>, E: p3_field::Algebra<B>> = ();
        fn log_preprocessed_height(&self) -> Option<u8> {
            self.log_preprocessed_height
        }

        fn num_randomness(&self) -> usize {
            0
        }
        fn aux_width(&self) -> usize {
            1
        }
        fn num_aux_values(&self) -> usize {
            0
        }
        fn build_aux_trace(
            &self,
            _main: &RowMajorMatrix<TF>,
            _air_inputs: &[TF],
            _aux_inputs: &[TF],
            _challenges: &[TF],
        ) -> (RowMajorMatrix<TF>, Vec<TF>) {
            // Unused: these tests only exercise the height permutation.
            (RowMajorMatrix::new(Vec::new(), 1), Vec::new())
        }
        fn eval<AB: LiftedAirBuilder<F = TF>>(&self, _builder: &mut AB, _data: &()) {}
    }

    fn airs(n: usize) -> Vec<OrderTestAir> {
        vec![OrderTestAir::default(); n]
    }

    fn ordinary_order(heights: &[usize]) -> CommitmentOrder {
        let original =
            TraceShape::from_trace_heights::<TF, TF, _>(&airs(heights.len()), heights).unwrap();
        original.commitment_order(original.log_heights())
    }

    #[test]
    fn rejects_invalid_preprocessed_dimensions() {
        for (width, log_height) in [(1, None), (0, Some(2))] {
            let air = OrderTestAir {
                preprocessed_width: width,
                log_preprocessed_height: log_height,
            };
            assert!(matches!(
                TraceShape::from_log_heights::<TF, TF, _>(&[air], vec![2]),
                Err(ShapeError::InvalidPreprocessedDimensions { air: 0, .. })
            ));
        }
    }

    #[test]
    fn checks_preprocessed_height_in_instance_order() {
        for (log_trace_height, log_preprocessed_height) in [(1, 2), (3, 2), (2, 0), (2, u8::MAX)] {
            let airs = [
                OrderTestAir::default(),
                OrderTestAir {
                    preprocessed_width: 1,
                    log_preprocessed_height: Some(log_preprocessed_height),
                },
            ];
            assert!(matches!(
                TraceShape::from_trace_heights::<TF, TF, _>(&airs, &[4, 1usize << log_trace_height]),
                Err(ShapeError::PreprocessedHeightMismatch {
                    air: 1,
                    log_trace_height: actual_trace,
                    log_preprocessed_height: actual_preprocessed,
                }) if actual_trace == log_trace_height && actual_preprocessed == log_preprocessed_height
            ));
        }
    }

    #[test]
    fn commitment_order_canonical_ordering() {
        // Instance order: heights [8, 2, 8, 4]. Sort by (log_h, idx) →
        // [1 (log=1), 3 (log=2), 0 (log=3), 2 (log=3)].
        let order = ordinary_order(&[8, 2, 8, 4]);
        assert_eq!(order.instance_indices(), &[1, 3, 0, 2]);
        assert_eq!(order.to_proof_order(&[3, 1, 3, 2]), [1, 2, 3, 3]);
    }

    #[test]
    fn encoded_height_ties_use_air_index_and_preserve_setup_order() {
        let logs = [10, 8, 12, 16];
        let airs = logs.map(|h| OrderTestAir {
            preprocessed_width: 1,
            log_preprocessed_height: Some(h),
        });
        let heights = TraceShape::from_log_heights::<TF, TF, _>(&airs, logs.to_vec()).unwrap();
        assert_eq!(heights.num_airs(), 4);
        assert_eq!(heights.height(1), 256);
        let setup = PreprocessedOrder::new::<TF, TF, _>(&airs);
        assert_eq!(setup.tables(), &[(8, 1), (10, 0), (12, 2), (16, 3)]);
        let order = heights.commitment_order(&[13, 13, 12, 16]);
        assert_eq!(order.instance_indices(), &[2, 0, 1, 3]);
        assert_eq!(order.to_proof_order(heights.log_heights()), [12, 10, 8, 16]);
        let slots: Vec<_> = order.positions(&setup).map(|p| p.setup).collect();
        assert_eq!(slots, [Some(2), Some(1), Some(0), Some(3)]);
    }

    #[test]
    fn commitment_order_roundtrip() {
        let order = ordinary_order(&[8, 2, 8, 4]);
        let instance_data = vec!["a", "b", "c", "d"];
        let proof_data = order.to_proof_order(&instance_data);
        assert_eq!(proof_data, vec!["b", "d", "a", "c"]);
        let setup = PreprocessedOrder::new::<TF, TF, _>(&airs(instance_data.len()));
        for position in order.positions(&setup) {
            assert_eq!(proof_data[position.private], instance_data[position.air]);
            assert_eq!(position.setup, None);
        }
    }

    #[test]
    fn commitment_order_reorder_in_place_matches_clone() {
        // Mix of singletons and longer cycles in the permutation, plus
        // ties broken by instance index.
        let cases: &[&[usize]] = &[
            &[8, 2, 8, 4],
            &[2, 4, 8, 16],    // already sorted (identity permutation)
            &[16, 8, 4, 2],    // reverse-sorted
            &[4, 4, 4, 4],     // all equal (identity by tiebreak)
            &[8, 2, 4, 16, 4], // mixed
        ];
        for &heights in cases {
            let order = ordinary_order(heights);
            let instance_data: Vec<usize> = (0..heights.len()).collect();
            let expected = order.to_proof_order(&instance_data);
            let mut data = instance_data;
            order.reorder_to_proof_in_place(&mut data);
            assert_eq!(data, expected, "in-place mismatch for heights {heights:?}");
        }
    }

    #[test]
    fn commitment_order_accepts_max_instances() {
        // The boundary n == 256 (= u8::MAX + 1) is the largest accepted count;
        // index construction must not wrap `256 as u8` to an empty range.
        const N: usize = 256;
        let order = ordinary_order(&[2; N]);
        assert_eq!(order.instance_indices().len(), N);
        let mut seen = order.instance_indices().to_vec();
        seen.sort_unstable();
        assert!(seen.iter().copied().eq(0..=u8::MAX), "indices must be a permutation of 0..=255");
    }
}
