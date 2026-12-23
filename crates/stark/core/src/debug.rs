//! Debug helpers for lifted AIRs.
//!
//! Two flavours of helpers live here:
//!
//! - **Structural assertion** ([`assert_prover_setup`]) — a panic-based check over
//!   [`crate::air::debug::assert_multi_air_valid`]. Call it from tests / setup; the prover and
//!   verifier hot paths trust the AIR's structural contract.
//! - **Constraint checker** ([`check_constraints`]) — evaluates AIR constraints row-by-row on
//!   concrete trace values and panics on the first nonzero constraint. It derives deterministic
//!   debug challenges; it does not replay the prover transcript.

extern crate alloc;

use alloc::{vec, vec::Vec};

use p3_challenger::{CanObserve, CanSample};
use p3_field::{ExtensionField, Field};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::{
    TraceShape,
    air::{
        AirBuilder, BaseAir, ExtensionBuilder, LiftedAir, MultiAir, PermutationAirBuilder,
        ProverStatement, RowWindow, debug::assert_multi_air_valid,
    },
};

// ============================================================================
// Structural assertions (over crate::air::debug)
// ============================================================================

/// Assert the AIR's structural contract via [`assert_multi_air_valid`].
///
/// Only the *trusted* structural contract is asserted here. The AIR ↔ PCS
/// compatibility bound (`log_quotient_degree <= log_blowup`) is a validated
/// runtime input — prover and verifier surface it as
/// [`DomainError::ConstraintDegreeTooHigh`](crate::DomainError) — so it is not
/// re-checked here.
///
/// The preprocessed bundle's shape (tree presence, per-trace width, per-AIR
/// height) is validated at [`prove`](crate::prove)
/// construction time, so it is not re-checked here.
pub fn assert_prover_setup<F, EF, MA>(prover_statement: &ProverStatement<F, EF, MA>)
where
    F: Field,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
{
    assert_multi_air_valid::<F, EF, MA>(prover_statement.statement().multi_air());
}

// ============================================================================
// Public API
// ============================================================================

/// Evaluate AIR constraints against concrete trace values and panic on failure.
///
/// Base-field constraints are checked before auxiliary-trace construction, whose builders may
/// assume valid selectors. The full constraint check then uses the constructed auxiliary traces.
/// Each AIR sees its own public-input slice from the [`ProverStatement`].
///
/// Uses [`LiftedAir::prepare`], [`LiftedAir::eval`], and
/// [`LiftedAir::build_aux_trace_with_preprocessed`], matching the prover's entry points. Each
/// preprocessed trace is shared by the auxiliary builder and both constraint-checking passes.
///
/// Derives auxiliary-trace challenges from the supplied challenger using only
/// statement-owned data plus the instance count and log trace heights. This is
/// a local constraint debugger: it intentionally skips protocol commitments
/// (including any preprocessed setup commitment), so sampled challenges need
/// not match a full proof transcript produced by
/// [`prove`](crate::prove).
///
/// # Panics
///
/// - If trace dimensions don't match their AIR
/// - If any constraint evaluates to nonzero on any row
pub fn check_constraints<F, EF, MA, Ch>(
    prover_statement: &ProverStatement<F, EF, MA>,
    mut challenger: Ch,
) where
    F: Field,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    Ch: CanObserve<F> + CanSample<F>,
{
    let statement = prover_statement.statement();
    let airs = statement.airs();
    let traces = prover_statement.traces();
    let air_inputs = statement.air_inputs();
    let aux_inputs = statement.aux_inputs();
    assert!(!airs.is_empty(), "no instances provided");
    assert_eq!(airs.len(), traces.len(), "airs and traces counts must match");

    // Seed deterministic debug challenges from statement/height observations only.
    // Do not observe setup/trace commitments or replay the prover transcript here.
    let trace_heights: Vec<usize> = traces.iter().map(Matrix::height).collect();
    let shape = TraceShape::from_trace_heights::<F, EF, _>(airs, &trace_heights)
        .expect("trace heights must satisfy the AIR contracts");
    statement.observe(&mut challenger, &shape);
    let max_num_randomness = airs.iter().map(LiftedAir::num_randomness).max().unwrap_or(0);
    let challenges: Vec<EF> = (0..max_num_randomness)
        .map(|_| EF::from_basis_coefficients_fn(|_| challenger.sample()))
        .collect();

    let mut aux_traces = Vec::with_capacity(airs.len());
    let mut aux_values_per_air = Vec::with_capacity(airs.len());
    let preprocessed: Vec<_> = airs.iter().map(BaseAir::preprocessed_trace).collect();
    for (i, (air, main)) in airs.iter().zip(traces.iter()).enumerate() {
        let num_randomness = air.num_randomness();
        // Auxiliary builders may assume selectors are boolean. Check base-field constraints
        // first so malformed witnesses fail an AIR constraint before reaching those assumptions.
        check_single_trace(
            air,
            main,
            preprocessed[i].as_ref(),
            None,
            &vec![EF::ZERO; air.num_aux_values()],
            &air_inputs[i],
            &challenges,
            i,
        );
        let (aux_trace, aux_values) = air.build_aux_trace_with_preprocessed(
            main,
            preprocessed[i].as_ref(),
            &air_inputs[i],
            aux_inputs,
            &challenges[..num_randomness],
        );
        aux_traces.push(aux_trace);
        aux_values_per_air.push(aux_values);
    }

    // On the native traces the joint numerator at X = 1 is a direct row sum.
    if let Some(correction) = statement
        .first_row_correction(&challenges)
        .expect("first-row correction failed during check_constraints")
    {
        let balance = aux_traces.iter().fold(correction, |sum, trace| sum + trace.values[0]);
        assert_eq!(balance, EF::ZERO, "joint first-row balance is non-zero");
    }

    // Mirror the verifier's external-assertion check: the cross-AIR
    // interactions must hold for these aux values and public inputs. Each
    // assertion is a concrete value, so a zero-check is exact.
    let aux_views: Vec<&[EF]> = aux_values_per_air.iter().map(Vec::as_slice).collect();
    let assertions = statement
        .eval_external(&challenges, &aux_views, &shape)
        .expect("eval_external failed during check_constraints");
    for (k, assertion) in assertions.iter().enumerate() {
        assert_eq!(*assertion, EF::ZERO, "external assertion {k} is non-zero");
    }

    for (i, ((air, main), (aux_trace, aux_values))) in airs
        .iter()
        .zip(traces.iter())
        .zip(aux_traces.iter().zip(aux_values_per_air.iter()))
        .enumerate()
    {
        // `check_builder_shape` validates row-window widths per row, but aux trace
        // height is invisible to a single row window — check it here so a short aux
        // trace fails cleanly rather than via an opaque row-slice panic.
        assert_eq!(
            aux_trace.height(),
            main.height(),
            "instance {i}: aux trace height mismatch: expected {}, got {}",
            main.height(),
            aux_trace.height()
        );

        check_single_trace(
            air,
            main,
            preprocessed[i].as_ref(),
            Some(aux_trace),
            aux_values,
            &air_inputs[i],
            &challenges,
            i,
        );
    }
}

/// Check constraints row by row, or only base-field constraints when no auxiliary trace is
/// supplied.
#[allow(clippy::too_many_arguments)]
fn check_single_trace<F, EF, A>(
    air: &A,
    main: &RowMajorMatrix<F>,
    preprocessed: Option<&RowMajorMatrix<F>>,
    aux_trace: Option<&RowMajorMatrix<EF>>,
    aux_values: &[EF],
    public_values: &[F],
    challenges: &[EF],
    instance_index: usize,
) where
    F: Field,
    EF: ExtensionField<F>,
    A: LiftedAir<F, EF>,
{
    let height = main.height();

    // Setup height must match the main trace; row-window validation checks its width.
    if let Some(preproc) = preprocessed {
        assert_eq!(
            preproc.height(),
            height,
            "instance {instance_index}: preprocessed trace height mismatch: expected {height}, got {}",
            preproc.height()
        );
    }

    let periodic_matrix = air.periodic_columns_matrix();
    let dummy_aux_row = vec![EF::ZERO; air.aux_width()];
    let challenges = &challenges[..air.num_randomness()];
    let data = air.prepare(crate::air::EvalInputs { public_values, challenges, aux_values });
    for row in 0..height {
        let next_row = (row + 1) % height;

        // Main trace rows.
        let main_current = main.row_slice(row).unwrap();
        let main_next = main.row_slice(next_row).unwrap();

        // Aux trace rows.
        let aux_current = aux_trace.map(|trace| trace.row_slice(row).unwrap());
        let aux_next = aux_trace.map(|trace| trace.row_slice(next_row).unwrap());

        // Periodic values for this row via modulo indexing into the periodic table.
        let periodic_row = periodic_matrix.as_ref().map(|m| m.row_slice(row % m.height()).unwrap());
        let periodic_values: &[F] = periodic_row.as_deref().unwrap_or(&[]);

        // Preprocessed rows (empty window when the AIR declares none).
        let preprocessed_current = preprocessed.map(|m| m.row_slice(row).unwrap());
        let preprocessed_next = preprocessed.map(|m| m.row_slice(next_row).unwrap());

        let mut builder = DebugConstraintBuilder {
            main: RowWindow::from_two_rows(&main_current, &main_next),
            preprocessed: RowWindow::from_two_rows(
                preprocessed_current.as_deref().unwrap_or(&[]),
                preprocessed_next.as_deref().unwrap_or(&[]),
            ),
            permutation: RowWindow::from_two_rows(
                aux_current.as_deref().unwrap_or(&dummy_aux_row),
                aux_next.as_deref().unwrap_or(&dummy_aux_row),
            ),
            randomness: challenges,
            public_values,
            periodic_values,
            permutation_values: aux_values,
            is_first_row: F::from_bool(row == 0),
            is_last_row: F::from_bool(row == height - 1),
            is_transition: F::from_bool(row != height - 1),
            instance_index,
            row_index: row,
            check_extension_constraints: aux_trace.is_some(),
        };

        #[cfg(debug_assertions)]
        crate::air::debug::check_builder_shape(air, &builder);

        air.eval(&mut builder, &data);
    }
}

// ============================================================================
// DebugConstraintBuilder
// ============================================================================

/// Lightweight constraint builder that checks constraints against concrete trace values.
///
/// Checks base-field constraints and, once the auxiliary trace is available, extension-field
/// constraints. Panics immediately on a nonzero constraint.
/// Uses base field `F` for the main trace and extension field `EF` for the auxiliary
/// (permutation) trace, matching the actual field layout of lifted STARK traces.
struct DebugConstraintBuilder<'a, F: Field, EF: ExtensionField<F>> {
    main: RowWindow<'a, F>,
    preprocessed: RowWindow<'a, F>,
    permutation: RowWindow<'a, EF>,
    randomness: &'a [EF],
    public_values: &'a [F],
    periodic_values: &'a [F],
    permutation_values: &'a [EF],
    is_first_row: F,
    is_last_row: F,
    is_transition: F,
    instance_index: usize,
    row_index: usize,
    check_extension_constraints: bool,
}

impl<'a, F, EF> AirBuilder for DebugConstraintBuilder<'a, F, EF>
where
    F: Field,
    EF: ExtensionField<F>,
{
    type F = F;
    type Expr = F;
    type Var = F;
    type PreprocessedWindow = RowWindow<'a, F>;
    type MainWindow = RowWindow<'a, F>;
    type PublicVar = F;
    type PeriodicVar = F;

    fn main(&self) -> Self::MainWindow {
        self.main
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.preprocessed
    }

    fn is_first_row(&self) -> Self::Expr {
        self.is_first_row
    }

    fn is_last_row(&self) -> Self::Expr {
        self.is_last_row
    }

    fn is_transition(&self) -> Self::Expr {
        self.is_transition
    }

    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        assert_eq!(
            x.into(),
            F::ZERO,
            "constraint not satisfied at instance {}, row {}",
            self.instance_index,
            self.row_index
        );
    }

    fn public_values(&self) -> &[Self::PublicVar] {
        self.public_values
    }

    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        self.periodic_values
    }
}

impl<F, EF> ExtensionBuilder for DebugConstraintBuilder<'_, F, EF>
where
    F: Field,
    EF: ExtensionField<F>,
{
    type EF = EF;
    type ExprEF = EF;
    type VarEF = EF;

    fn assert_zero_ext<I>(&mut self, x: I)
    where
        I: Into<Self::ExprEF>,
    {
        if self.check_extension_constraints {
            assert_eq!(
                x.into(),
                EF::ZERO,
                "ext constraint not satisfied at instance {}, row {}",
                self.instance_index,
                self.row_index
            );
        }
    }
}

impl<'a, F, EF> PermutationAirBuilder for DebugConstraintBuilder<'a, F, EF>
where
    F: Field,
    EF: ExtensionField<F>,
{
    type MP = RowWindow<'a, EF>;
    type RandomVar = EF;
    type PermutationVar = EF;

    fn permutation(&self) -> Self::MP {
        self.permutation
    }

    fn permutation_randomness(&self) -> &[Self::RandomVar] {
        self.randomness
    }

    fn permutation_values(&self) -> &[Self::PermutationVar] {
        self.permutation_values
    }
}
