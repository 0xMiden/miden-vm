//! Validated runtime inputs for trusted multi-AIR definitions: [`Statement`]
//! holds per-proof caller inputs, and [`ProverStatement`] adds per-AIR main
//! traces.

use alloc::vec::Vec;
use core::marker::PhantomData;

use p3_challenger::CanObserve;
use p3_field::{ExtensionField, Field, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use thiserror::Error;

use crate::{
    TraceShape,
    air::{BaseAir, LiftedAir, MultiAir, ReductionError, log2_strict_u8},
    domain::{DomainError, LiftedDomain},
    order::PreprocessedOrder,
};

// ============================================================================
// Statement
// ============================================================================

/// Validated per-proof inputs over a [`MultiAir`]: `air_inputs` and `aux_inputs`.
///
/// Holding one guarantees the caller-input length checks in [`Statement::new`] passed.
/// The `MultiAir` itself is trusted application code; run
/// [`crate::air::debug::assert_multi_air_valid`] in tests/setup to check structural
/// invariants such as non-empty `airs()` and periodic-column shape.
pub struct Statement<F, EF, MA>
where
    F: Field,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
{
    multi_air: MA,
    preprocessed_order: PreprocessedOrder,
    air_inputs: Vec<Vec<F>>,
    aux_inputs: Vec<F>,
    _ef: PhantomData<EF>,
}

impl<F, EF, MA> Statement<F, EF, MA>
where
    F: Field,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
{
    /// Construct a [`Statement`] from `(AIR instance index, public inputs)` entries.
    ///
    /// Entries may appear in any order. Only AIRs with no public inputs may be omitted.
    /// Duplicate indices, indices outside `multi_air.airs()`, and entries whose lengths
    /// differ from the AIR's declaration are rejected.
    ///
    /// This assumes `multi_air` satisfies the structural contract checked by
    /// [`crate::air::debug::assert_multi_air_valid`]; malformed AIR definitions (for
    /// example an empty [`MultiAir::airs`] collection) may panic.
    pub fn new(
        multi_air: MA,
        air_inputs: Vec<(usize, Vec<F>)>,
        aux_inputs: Vec<F>,
    ) -> Result<Self, InstanceError> {
        let airs = multi_air.airs();
        assert!(!airs.is_empty(), "a MultiAir must carry at least one AIR");
        let mut inputs: Vec<_> = (0..airs.len()).map(|_| None).collect();
        for (air_index, values) in air_inputs {
            let slot = inputs.get_mut(air_index).ok_or(InstanceError::InvalidPublicInputs)?;
            if slot.is_some() {
                return Err(InstanceError::InvalidPublicInputs);
            }
            *slot = Some(values);
        }
        let air_inputs = inputs
            .into_iter()
            .zip(airs)
            .map(|(values, air)| {
                let values = values.unwrap_or_default();
                let expected = air.num_public_values();
                if values.len() != expected {
                    return Err(InstanceError::PublicValuesLengthMismatch {
                        expected,
                        actual: values.len(),
                    });
                }
                Ok(values)
            })
            .collect::<Result<_, _>>()?;
        let max = multi_air.max_aux_inputs();
        if aux_inputs.len() > max {
            return Err(InstanceError::AuxInputsTooLong { actual: aux_inputs.len(), max });
        }
        Ok(Self {
            preprocessed_order: PreprocessedOrder::new::<F, EF, _>(airs),
            multi_air,
            air_inputs,
            aux_inputs,
            _ef: PhantomData,
        })
    }

    pub(crate) fn multi_air(&self) -> &MA {
        &self.multi_air
    }

    pub(crate) fn preprocessed_order(&self) -> &PreprocessedOrder {
        &self.preprocessed_order
    }

    pub fn airs(&self) -> &[MA::Air] {
        self.multi_air.airs()
    }

    /// Public inputs for every AIR in instance order, including empty slices for omitted AIRs.
    pub fn air_inputs(&self) -> &[Vec<F>] {
        &self.air_inputs
    }

    pub(crate) fn aux_inputs(&self) -> &[F] {
        &self.aux_inputs
    }

    /// Evaluate cross-AIR assertions via [`MultiAir::eval_external`].
    ///
    /// Build `shape` against [`Self::airs`] in the same order as `aux_values`.
    pub fn eval_external(
        &self,
        challenges: &[EF],
        aux_values: &[&[EF]],
        shape: &TraceShape,
    ) -> Result<Vec<EF>, ReductionError> {
        self.multi_air.eval_external(
            challenges,
            &self.air_inputs,
            &self.aux_inputs,
            aux_values,
            shape,
        )
    }

    /// Bind the public inputs and original trace shape to the Fiat-Shamir challenger.
    ///
    /// Build `shape` against [`Self::airs`] in instance order. [`MultiAir::observe`] binds the
    /// public inputs first. Its default encoding absorbs the total public-input count,
    /// flattened public inputs, [`MultiAir::max_aux_inputs`], the auxiliary input count
    /// and the auxiliary inputs.
    ///
    /// After the hook returns, this method always absorbs the AIR count and each original
    /// log₂ height in instance order, including for blinded proofs.
    ///
    /// # Examples
    ///
    /// ```
    /// use miden_crypto::Felt;
    /// use miden_stark::{
    ///     TraceShape,
    ///     air::{BaseAir, LiftedAir, LiftedAirBuilder, MultiAir, Statement},
    /// };
    /// use p3_challenger::CanObserve;
    /// use p3_matrix::{Matrix, dense::RowMajorMatrix};
    ///
    /// #[derive(Clone)]
    /// struct ExampleAir;
    ///
    /// impl BaseAir<Felt> for ExampleAir {
    ///     fn width(&self) -> usize {
    ///         1
    ///     }
    ///
    ///     fn num_public_values(&self) -> usize {
    ///         2
    ///     }
    /// }
    ///
    /// impl LiftedAir<Felt, Felt> for ExampleAir {
    ///     type EvalData<B: p3_field::Algebra<Felt>, E: p3_field::Algebra<B>> = ();
    ///
    ///     fn num_randomness(&self) -> usize {
    ///         0
    ///     }
    ///
    ///     fn aux_width(&self) -> usize {
    ///         1
    ///     }
    ///
    ///     fn num_aux_values(&self) -> usize {
    ///         0
    ///     }
    ///
    ///     fn build_aux_trace(
    ///         &self,
    ///         main: &RowMajorMatrix<Felt>,
    ///         _air_inputs: &[Felt],
    ///         _aux_inputs: &[Felt],
    ///         _challenges: &[Felt],
    ///     ) -> (RowMajorMatrix<Felt>, Vec<Felt>) {
    ///         (RowMajorMatrix::new(vec![Felt::ZERO; main.height()], 1), Vec::new())
    ///     }
    ///
    ///     fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, _builder: &mut AB, _data: &()) {}
    /// }
    ///
    /// struct ExampleMultiAir {
    ///     airs: [ExampleAir; 1],
    /// }
    ///
    /// impl MultiAir<Felt, Felt> for ExampleMultiAir {
    ///     type Air = ExampleAir;
    ///
    ///     fn airs(&self) -> &[Self::Air] {
    ///         &self.airs
    ///     }
    ///
    ///     fn max_aux_inputs(&self) -> usize {
    ///         3
    ///     }
    /// }
    ///
    /// #[derive(Default)]
    /// struct RecordingChallenger(Vec<Felt>);
    ///
    /// impl CanObserve<Felt> for RecordingChallenger {
    ///     fn observe(&mut self, value: Felt) {
    ///         self.0.push(value);
    ///     }
    /// }
    ///
    /// let statement = Statement::<Felt, Felt, _>::new(
    ///     ExampleMultiAir { airs: [ExampleAir] },
    ///     vec![(0, vec![Felt::new_unchecked(10), Felt::new_unchecked(11)])],
    ///     vec![Felt::new_unchecked(20), Felt::new_unchecked(21)],
    /// )
    /// .unwrap();
    ///
    /// let mut challenger = RecordingChallenger::default();
    /// let shape = TraceShape::from_log_heights::<Felt, Felt, _>(statement.airs(), vec![3]).unwrap();
    /// statement.observe(&mut challenger, &shape);
    ///
    /// assert_eq!(
    ///     challenger.0,
    ///     vec![
    ///         Felt::new_unchecked(2),
    ///         Felt::new_unchecked(10),
    ///         Felt::new_unchecked(11),
    ///         Felt::new_unchecked(3),
    ///         Felt::new_unchecked(2),
    ///         Felt::new_unchecked(20),
    ///         Felt::new_unchecked(21),
    ///         Felt::new_unchecked(1), // AIR count
    ///         Felt::new_unchecked(3), // log₂ of the original height
    ///     ],
    /// );
    /// ```
    pub fn observe<C: CanObserve<F>>(&self, challenger: &mut C, shape: &TraceShape) {
        self.multi_air.observe(challenger, &self.air_inputs, &self.aux_inputs, shape);
        shape.observe::<F, _>(challenger);
    }
}

// ============================================================================
// ProverStatement
// ============================================================================

/// A [`Statement`] plus per-AIR main traces.
///
/// Holding one guarantees the trace-shape checks in [`ProverStatement::new`] passed.
pub struct ProverStatement<F, EF, MA>
where
    F: Field,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
{
    statement: Statement<F, EF, MA>,
    traces: Vec<RowMajorMatrix<F>>,
}

impl<F, EF, MA> ProverStatement<F, EF, MA>
where
    F: Field,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
{
    /// Construct a [`ProverStatement`], validating each trace's count, height, and
    /// width against its AIR.
    ///
    /// This assumes the underlying [`MultiAir`] satisfies the structural contract
    /// checked by [`crate::air::debug::assert_multi_air_valid`].
    pub fn new(
        statement: Statement<F, EF, MA>,
        traces: Vec<RowMajorMatrix<F>>,
    ) -> Result<Self, InstanceError> {
        // CommitmentOrder stores instance indices as u8, so it can represent 256
        // instances: indices 0 through u8::MAX.
        let max_instances = u8::MAX as usize + 1;
        if traces.len() > max_instances {
            return Err(InstanceError::TooManyInstances { count: traces.len() });
        }
        let airs = statement.airs();
        if airs.len() != traces.len() {
            return Err(InstanceError::TraceCountMismatch {
                airs: airs.len(),
                traces: traces.len(),
            });
        }
        for (idx, trace) in traces.iter().enumerate() {
            let width = trace.width();
            if width == 0 || !trace.values.len().is_multiple_of(width) {
                return Err(InstanceError::InvalidTraceMatrix {
                    air: idx,
                    width,
                    elements: trace.values.len(),
                });
            }
            let h = trace.height();
            if h < 2 {
                return Err(InstanceError::TraceHeightTooSmall { air: idx, height: h });
            }
            if !h.is_power_of_two() {
                return Err(InstanceError::TraceHeightNotPowerOfTwo { air: idx, height: h });
            }
        }
        for (idx, (air, trace)) in airs.iter().zip(traces.iter()).enumerate() {
            let trace_height = trace.height();
            let max_period = air.max_periodic_length();
            if trace_height < max_period {
                return Err(InstanceError::TraceHeightBelowPeriod {
                    air: idx,
                    trace_height,
                    max_period,
                });
            }
            if trace.width() != air.width() {
                return Err(InstanceError::TraceWidthMismatch {
                    air: idx,
                    expected: air.width(),
                    actual: trace.width(),
                });
            }
        }
        Ok(Self { statement, traces })
    }

    pub fn statement(&self) -> &Statement<F, EF, MA> {
        &self.statement
    }

    pub fn traces(&self) -> &[RowMajorMatrix<F>] {
        &self.traces
    }

    /// Split this value into the verifier-side statement and owned main traces.
    pub(crate) fn into_parts(self) -> (Statement<F, EF, MA>, Vec<RowMajorMatrix<F>>) {
        (self.statement, self.traces)
    }
}

impl<F, EF, MA> ProverStatement<F, EF, MA>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
{
    /// Checks that the field supports the tallest trace's LDE at `log_blowup` and that the
    /// number of rows fits in a `usize`.
    ///
    /// Call this before building preprocessed data to reject an oversized trace before extending
    /// the fixed tables.
    pub fn check_lde_domain(&self, log_blowup: u8) -> Result<(), DomainError> {
        let log_max_height = self
            .traces
            .iter()
            .map(|trace| log2_strict_u8(trace.height()))
            .max()
            .unwrap_or(0);
        LiftedDomain::<F>::checked_log_lde_order(log_max_height, log_blowup).map(|_| ())
    }
}

// ============================================================================
// InstanceError
// ============================================================================

/// Errors from constructing a [`Statement`] / [`ProverStatement`] — the runtime
/// trust boundary on caller-supplied inputs.
#[derive(Debug, Error)]
pub enum InstanceError {
    #[error("expected {expected} public inputs, but got {actual}")]
    PublicValuesLengthMismatch { expected: usize, actual: usize },

    #[error("invalid public inputs")]
    InvalidPublicInputs,

    #[error("aux_inputs().len() = {actual} exceeds max_aux_inputs() = {max}")]
    AuxInputsTooLong { actual: usize, max: usize },

    #[error("airs().len() = {airs} does not match traces().len() = {traces}")]
    TraceCountMismatch { airs: usize, traces: usize },

    #[error(
        "too many instances ({count}); the per-proof limit is {max} = u8::MAX + 1",
        max = u8::MAX as usize + 1
    )]
    TooManyInstances { count: usize },

    #[error("AIR {air}: matrix width {width} does not divide its {elements} elements into rows")]
    InvalidTraceMatrix {
        air: usize,
        width: usize,
        elements: usize,
    },

    #[error("AIR {air}: trace width = {actual}, but air.width() = {expected}")]
    TraceWidthMismatch {
        air: usize,
        expected: usize,
        actual: usize,
    },

    #[error("AIR {air}: trace height = {height} is too small; expected at least 2 rows")]
    TraceHeightTooSmall { air: usize, height: usize },

    #[error("AIR {air}: trace height = {height} is not a power of two")]
    TraceHeightNotPowerOfTwo { air: usize, height: usize },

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
