//! Tests cross-AIR assertions from `eval_external`: aux values committed to the
//! transcript are tied to public `aux_inputs` by extension-field assertion
//! expressions checked outside the per-row AIR constraints.

use alloc::{vec, vec::Vec};

use p3_field::{Algebra, PrimeCharacteristicRing};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::{
    TraceShape, VerifierInstance,
    air::{
        AirBuilder, BaseAir, ExtensionBuilder, FirstRowCorrection, LiftedAir, LiftedAirBuilder,
        MultiAir, ProverStatement, ReductionError, Statement, WindowAccess,
    },
    testing::configs::goldilocks_poseidon2::{
        Felt, QuadFelt, generate_pow4_trace, test_challenger, test_config,
    },
};

// ---------------------------------------------------------------------------
// ExternalAir: a power-of-4 main trace plus a single constant aux column equal
// to `challenge + input`. The committed aux value is that constant, bound to
// the aux column's last row by AIR constraints; `eval_external` then ties it to
// `aux_inputs[0]` shifted by the challenge.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ExternalAir {
    input: Felt,
}

impl BaseAir<Felt> for ExternalAir {
    fn width(&self) -> usize {
        1
    }

    fn num_public_values(&self) -> usize {
        1 // [start]
    }
}

impl LiftedAir<Felt, QuadFelt> for ExternalAir {
    type EvalData<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn num_randomness(&self) -> usize {
        1
    }

    fn aux_width(&self) -> usize {
        1
    }

    fn num_aux_values(&self) -> usize {
        1
    }

    fn build_aux_trace(
        &self,
        main: &RowMajorMatrix<Felt>,
        _air_inputs: &[Felt],
        _aux_inputs: &[Felt],
        challenges: &[QuadFelt],
    ) -> (RowMajorMatrix<QuadFelt>, Vec<QuadFelt>) {
        // One constant column: challenge + input.
        let value = QuadFelt::from(self.input) + challenges[0];
        let values = vec![value; main.height()];
        (RowMajorMatrix::new(values, 1), vec![value])
    }

    fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _data: &()) {
        let start = builder.public_values()[0];

        let main = builder.main();
        let (local, next) = (main.current_slice(), main.next_slice());

        // Main trace: power-of-4 chain anchored at the public start value.
        builder.when_first_row().assert_eq(local[0], start);
        let main_pow4: AB::Expr = local[0].into().exp_power_of_2(2);
        builder.when_transition().assert_eq(next[0], main_pow4);

        // Aux column is constant and exposes its value as the committed aux value
        // on the last row — the value `eval_external` reasons about.
        let aux = builder.permutation();
        let aux_local = aux.current_slice();
        let aux_next = aux.next_slice();
        let aux_value: AB::PermutationVar = builder.permutation_values()[0].clone();

        builder
            .when_transition()
            .assert_eq_ext::<AB::ExprEF, AB::ExprEF>(aux_next[0].into(), aux_local[0].into());
        builder
            .when_last_row()
            .assert_eq_ext::<AB::ExprEF, AB::ExprEF>(aux_local[0].into(), aux_value.into());
    }
}

// ---------------------------------------------------------------------------
// ExternalMultiAir: the cross-AIR `eval_external` reduction over `aux_inputs`.
// ---------------------------------------------------------------------------

struct ExternalMultiAir {
    airs: Vec<ExternalAir>,
}

impl MultiAir<Felt, QuadFelt> for ExternalMultiAir {
    type Air = ExternalAir;

    fn airs(&self) -> &[Self::Air] {
        &self.airs
    }

    fn max_aux_inputs(&self) -> usize {
        2
    }

    fn first_row_balance(&self) -> Option<FirstRowCorrection<Felt, QuadFelt>> {
        // Each AIR adds the same challenge to its unshifted constant.
        Some(|challenges, inputs| {
            let sum = *inputs.get(1).ok_or("missing first-row sum")?;
            Ok(-QuadFelt::from(sum) - challenges[0].double())
        })
    }

    fn eval_external(
        &self,
        challenges: &[QuadFelt],
        _air_inputs: &[Vec<Felt>],
        aux_inputs: &[Felt],
        aux_values: &[&[QuadFelt]],
        _shape: &TraceShape,
    ) -> Result<Vec<QuadFelt>, ReductionError> {
        let aux = aux_values.first().ok_or("expected aux values for the instance")?;
        let input = *aux_inputs.first().ok_or("missing external input")?;

        // The committed aux value must equal `challenge + input`.
        Ok(vec![aux[0] - challenges[0] - QuadFelt::from(input)])
    }
}

fn external_prover_statement(
    input: Felt,
    aux_inputs: Vec<Felt>,
) -> ProverStatement<Felt, QuadFelt, ExternalMultiAir> {
    // The shorter AIR commits first and has a different auxiliary value. The external
    // assertion must still receive the taller AIR's value in slot zero.
    let start = Felt::from_u64(2);
    let statement = Statement::new(
        ExternalMultiAir {
            airs: vec![ExternalAir { input }, ExternalAir { input: input + Felt::ONE }],
        },
        vec![(0, vec![start]), (1, vec![start])],
        aux_inputs,
    )
    .expect("statement inputs valid");
    let traces = vec![generate_pow4_trace(start, 16), generate_pow4_trace(start, 8)];
    ProverStatement::new(statement, traces).expect("trace shape valid")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn correct_first_row_balance_still_requires_the_external_assertion() {
    let config = test_config();
    let input = Felt::from_u64(42);
    let valid_sum = input.double() + Felt::ONE;
    // A correct joint sum does not discharge the independent assertion for AIR zero.
    let wrong = external_prover_statement(input, vec![input + Felt::ONE, valid_sum]);
    assert!(matches!(
        crate::prove(&config, wrong, None, test_challenger()),
        Err(crate::ProverError::ExternalAssertionFailed { .. })
    ));
}

#[test]
fn missing_correction_input_cannot_disable_the_first_row_balance() {
    let input = Felt::from_u64(42);
    let missing = external_prover_statement(input, vec![input]);
    assert!(matches!(
        crate::prove(&test_config(), missing, None, test_challenger()),
        Err(crate::ProverError::Reduction(_))
    ));
}

#[test]
fn first_row_balance_counts_each_air_once_at_unequal_heights() {
    let input = Felt::from_u64(42);
    let sum = input.double() + Felt::ONE;
    let config = test_config();
    let valid = external_prover_statement(input, vec![input, sum]);
    crate::debug::check_constraints(&valid, test_challenger());
    let (output, statement) = crate::prove(&config, valid, None, test_challenger()).unwrap();
    let digest = VerifierInstance::new(&config, &statement, None)
        .unwrap()
        .verify(&output.proof, test_challenger())
        .unwrap();
    assert_eq!(output.digest, digest);

    let wrong = external_prover_statement(input, vec![input, sum + Felt::ONE]);
    assert!(matches!(
        crate::prove(&config, wrong, None, test_challenger()),
        Err(crate::ProverError::FirstRowBalanceFailed)
    ));
}

#[test]
#[should_panic(expected = "joint first-row balance is non-zero")]
fn debug_checks_first_row_balance() {
    let input = Felt::from_u64(42);
    let wrong = external_prover_statement(input, vec![input, input.double()]);
    crate::debug::check_constraints(&wrong, test_challenger());
}

#[test]
fn missing_external_input_fails_proving() {
    let config = test_config();
    // The prover checks the external assertions before committing the auxiliary trace.
    let broken = external_prover_statement(Felt::from_u64(42), vec![]);

    let err = crate::prove(&config, broken, None, test_challenger())
        .err()
        .expect("missing external input should fail proving");
    assert!(
        matches!(err, crate::ProverError::Reduction(_)),
        "expected Reduction, got {err:?}"
    );
}
