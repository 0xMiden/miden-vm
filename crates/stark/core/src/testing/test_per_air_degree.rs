//! End-to-end prove+verify tests for the per-AIR quotient-degree optimization.
//!
//! Exercises the branch in the prover loop where an AIR's native quotient degree
//! `D_j` is strictly less than the global `D_max`, so the prover divides on the
//! native domain and lifts the resulting coefficients into the batch accumulator.

extern crate alloc;

use alloc::{borrow::Cow, vec, vec::Vec};

use p3_field::{Algebra, PrimeCharacteristicRing};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::{
    air::{
        AirBuilder, BaseAir, ExtensionBuilder, LiftedAir, LiftedAirBuilder, MultiAir,
        ProverStatement, Statement, WindowAccess,
    },
    domain::log_quotient_degree,
    proof::StarkProof,
    testing::{
        configs::goldilocks_poseidon2::{Felt, QuadFelt, prove_and_verify_statement, test_config},
        params::blinded_mode,
    },
};

// ---------------------------------------------------------------------------
// PowerAir: single-column AIR with `next[0] = local[0]^power`.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct PowerAir {
    power: u64,
}

impl BaseAir<Felt> for PowerAir {
    fn width(&self) -> usize {
        1
    }
}

impl LiftedAir<Felt, QuadFelt> for PowerAir {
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
        // Trivial aux: a single constant-challenge column.
        (
            RowMajorMatrix::new(vec![challenges[0]; main.height()], 1),
            vec![main.values[0].into()],
        )
    }

    fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _data: &()) {
        let main = builder.main();
        let (local, next) = (main.current_slice().to_vec(), main.next_slice().to_vec());

        let x: AB::Expr = local[0].into();
        let current: AB::ExprEF = x.clone().into();
        let x_power: AB::Expr = match self.power {
            2 => x.clone() * x,
            5 => x.clone().exp_power_of_2(2) * x,
            9 => x.clone().exp_power_of_2(3) * x,
            _ => unreachable!("tests only use power in {{2, 5, 9}}"),
        };
        builder.when_transition().assert_eq(next[0].into(), x_power);
        let initial: AB::ExprEF = builder.permutation_values()[0].clone().into();
        builder.when_first_row().assert_eq_ext(current, initial);

        // Trivial aux: aux_local == challenge (extension-field identity, degree 1).
        let aux = builder.permutation();
        let aux_local = aux.current_slice().to_vec();
        let challenge = builder.permutation_randomness()[0];
        let aux_expr: AB::ExprEF = aux_local[0].into();
        let challenge_expr: AB::ExprEF = challenge.into();
        builder.assert_eq_ext(aux_expr, challenge_expr);
    }
}

// ---------------------------------------------------------------------------
// PeriodicPowerAir
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct PeriodicPowerAir {
    power: u64,
}

impl BaseAir<Felt> for PeriodicPowerAir {
    fn width(&self) -> usize {
        1
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Felt>]> {
        // Period 2: entries [1, 0] repeat across the trace.
        Cow::Owned(vec![vec![Felt::ONE, Felt::ZERO]])
    }
}

impl LiftedAir<Felt, QuadFelt> for PeriodicPowerAir {
    type EvalData<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn num_randomness(&self) -> usize {
        1
    }

    fn aux_width(&self) -> usize {
        1
    }

    fn num_aux_values(&self) -> usize {
        0
    }

    fn build_aux_trace(
        &self,
        main: &RowMajorMatrix<Felt>,
        _air_inputs: &[Felt],
        _aux_inputs: &[Felt],
        challenges: &[QuadFelt],
    ) -> (RowMajorMatrix<QuadFelt>, Vec<QuadFelt>) {
        // Trivial aux: a single constant-challenge column.
        (RowMajorMatrix::new(vec![challenges[0]; main.height()], 1), vec![])
    }

    fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _data: &()) {
        let main = builder.main();
        let (local, next) = (main.current_slice().to_vec(), main.next_slice().to_vec());
        let periodic = builder.periodic_values().to_vec();

        let x: AB::Expr = local[0].into();
        let x_power: AB::Expr = match self.power {
            3 => x.clone().exp_power_of_2(1) * x,
            5 => x.clone().exp_power_of_2(2) * x,
            _ => unreachable!("periodic test uses power in {{3, 5}}"),
        };
        builder.when_transition().assert_eq(next[0].into(), x_power);

        // Periodic column starts at 1 on the first trace row.
        let p: AB::Expr = periodic[0].into();
        builder.when_first_row().assert_one(p);

        // Trivial aux: aux_local == challenge.
        let aux = builder.permutation();
        let aux_local = aux.current_slice().to_vec();
        let challenge = builder.permutation_randomness()[0];
        let aux_expr: AB::ExprEF = aux_local[0].into();
        let challenge_expr: AB::ExprEF = challenge.into();
        builder.assert_eq_ext(aux_expr, challenge_expr);
    }
}

// ---------------------------------------------------------------------------
// MultiAir: trivial constant-challenge aux column for each trace.
// ---------------------------------------------------------------------------

struct TwoTraceMultiAir<A> {
    airs: Vec<A>,
}

impl<A> TwoTraceMultiAir<A> {
    fn new(airs: Vec<A>) -> Self {
        Self { airs }
    }
}

impl<A> MultiAir<Felt, QuadFelt> for TwoTraceMultiAir<A>
where
    A: LiftedAir<Felt, QuadFelt>,
{
    type Air = A;

    fn airs(&self) -> &[Self::Air] {
        &self.airs
    }
}

// ---------------------------------------------------------------------------
// Trace generator for `next = local^power`.
// ---------------------------------------------------------------------------

fn generate_pow_trace(power: u64, start: Felt, height: usize) -> RowMajorMatrix<Felt> {
    let mut data = Vec::with_capacity(height);
    let mut cur = start;
    for _ in 0..height {
        data.push(cur);
        cur = cur.exp_u64(power);
    }
    RowMajorMatrix::new(data, 1)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn quadratic_air_uses_one_quotient_chunk() {
    assert_eq!(log_quotient_degree::<Felt, QuadFelt, _>(&PowerAir { power: 2 }), 0);
}

#[test]
fn one_chunk_quadratic_quotient_proves() {
    let air = PowerAir { power: 2 };
    let trace = generate_pow_trace(2, Felt::from_u64(7), 16);

    let statement =
        Statement::new(TwoTraceMultiAir::new(vec![air]), Vec::new(), Vec::new()).unwrap();
    let prover_statement = ProverStatement::new(statement, vec![trace]).unwrap();
    prove_and_verify_statement(prover_statement);
}

fn run_mixed_degree_case(low_power: u64, low_height: usize, high_power: u64, high_height: usize) {
    let low = PowerAir { power: low_power };
    let high = PowerAir { power: high_power };

    let t_low = generate_pow_trace(low_power, Felt::from_u64(7), low_height);
    let t_high = generate_pow_trace(high_power, Felt::from_u64(11), high_height);

    let statement =
        Statement::new(TwoTraceMultiAir::new(vec![low, high]), Vec::new(), Vec::new()).unwrap();
    let prover_statement = ProverStatement::new(statement, vec![t_low, t_high]).unwrap();
    prove_and_verify_statement(prover_statement);
}

#[test]
fn mixed_degrees_at_equal_heights() {
    run_mixed_degree_case(5, 16, 9, 16);
}

#[test]
fn low_degree_on_taller_trace() {
    run_mixed_degree_case(2, 64, 9, 16);
}

#[test]
fn high_degree_on_taller_trace() {
    run_mixed_degree_case(2, 16, 9, 64);
}

#[test]
fn mixed_degrees_with_periodic_columns() {
    let low = PeriodicPowerAir { power: 3 };
    let high = PeriodicPowerAir { power: 5 };

    let t_low = generate_pow_trace(3, Felt::from_u64(7), 16);
    let t_high = generate_pow_trace(5, Felt::from_u64(11), 16);

    let statement =
        Statement::new(TwoTraceMultiAir::new(vec![low, high]), Vec::new(), Vec::new()).unwrap();
    let prover_statement = ProverStatement::new(statement, vec![t_low, t_high]).unwrap();
    prove_and_verify_statement(prover_statement);
}

/// At a cap of 16, four extras scale exactly to a half-length remainder while five round up.
fn blinded_params() -> [crate::ProtocolParams; 2] {
    [4, 5].map(|extra| crate::ProtocolParams {
        log_final_degree: 4,
        mode: blinded_mode(extra, 4),
        ..crate::testing::params::test_params()
    })
}

#[test]
fn original_domains_match_direct_lifting_in_commitment_order() {
    use crate::{TraceShape, shape::ProofShape};

    // Repetition moves the first AIR past the second, which is itself repeated
    // and lifted to the larger common domain.
    let airs = [PowerAir { power: 9 }, PowerAir { power: 2 }];
    let [blinded, _] = blinded_params();
    for (params, masked, logs) in
        [(crate::testing::params::test_params(), false, [3, 4]), (blinded, true, [4, 3])]
    {
        let heights = TraceShape::from_log_heights::<Felt, QuadFelt, _>(&airs, vec![3, 4]).unwrap();
        let shape = ProofShape::<Felt>::new::<QuadFelt, _>(
            &params.validate::<Felt>().unwrap(),
            &airs,
            heights,
            masked,
        )
        .unwrap();
        let common = shape.reconstruction.lifted();
        for (air, log_n) in shape.airs.iter().zip(logs) {
            assert_eq!(air.original_domain(), common.try_sub_domain(log_n).unwrap());
        }
    }
}

#[test]
fn blinded_mixed_height_proof_verifies_and_replays() {
    use rand::{SeedableRng, rngs::StdRng};

    use crate::VerifierInstance;

    let make_witness = || {
        let airs = TwoTraceMultiAir::new(vec![PowerAir { power: 9 }, PowerAir { power: 2 }]);
        let statement = Statement::new(airs, vec![], vec![]).unwrap();
        ProverStatement::new(
            statement,
            vec![
                generate_pow_trace(9, Felt::from_u64(7), 8),
                generate_pow_trace(2, Felt::from_u64(11), 16),
            ],
        )
        .unwrap()
    };
    let config = test_config();
    for params in blinded_params() {
        let run = |seed| {
            let mut rng = StdRng::seed_from_u64(seed);
            let (output, statement) =
                crate::prove_zk(&config, &params, make_witness(), None, &mut rng).unwrap();
            assert_eq!(output.proof.log_trace_heights(), &[3, 4]);
            let verifier = VerifierInstance::new(&config, &statement, None).unwrap();
            let (digest, verified) =
                verifier.verify(&output.proof, &crate::testing::params::test_limits()).unwrap();
            assert_eq!(verified.protocol().mode, params.mode);
            assert!(verified.log_capacity() > 4);
            assert_eq!(digest, output.digest);
            let (proof, replay) = StarkProof::from_data(
                &verifier,
                &output.proof,
                &crate::testing::params::test_limits(),
            )
            .unwrap();
            assert_eq!(digest, replay);
            assert_eq!(proof.air_order(), vec![1, 0]);
            assert_eq!(
                proof.all_aux_values,
                vec![vec![QuadFelt::from_u8(11)], vec![QuadFelt::from_u8(7)]]
            );
            let mut relabeled = output.proof;
            // The second AIR still fits in the same encoded height. The original height
            // must remain bound even when the private commitment order is unchanged.
            relabeled.log_trace_heights[1] = 5;
            assert!(verifier.verify(&relabeled, &crate::testing::params::test_limits()).is_err());
            relabeled.log_trace_heights[1] = 4;
            relabeled.params.mode = crate::ProofMode::Clear;
            assert!(verifier.verify(&relabeled, &crate::testing::params::test_limits()).is_err());
            proof.main_commit
        };

        assert_ne!(run(3), run(4));
    }
}

#[test]
fn blinded_prover_rejects_invalid_traces_at_both_quotient_degrees() {
    use rand::{SeedableRng, rngs::StdRng};

    use crate::{ProverError, VerifierError};

    let config = test_config();
    for params in blinded_params() {
        let prove = |corrupt: usize| {
            let airs = TwoTraceMultiAir::new(vec![PowerAir { power: 9 }, PowerAir { power: 2 }]);
            let statement = Statement::new(airs, vec![], vec![]).unwrap();
            let mut traces = vec![
                generate_pow_trace(9, Felt::from_u64(7), 64),
                generate_pow_trace(2, Felt::from_u64(11), 16),
            ];
            traces[corrupt].values[1] += Felt::ONE;
            crate::prove_zk(
                &config,
                &params,
                ProverStatement::new(statement, traces).unwrap(),
                None,
                &mut StdRng::seed_from_u64(3),
            )
        };

        assert!(matches!(prove(0), Err(ProverError::QuotientDegreeTooHigh { .. })));
        // The quadratic AIR's interpolant fits below the eight-chunk aggregate bound even
        // for an invalid trace. Only the quotient identity exposes the mismatch.
        assert!(matches!(
            prove(1),
            Err(ProverError::SelfVerification(VerifierError::ConstraintMismatch))
        ));
    }
}

#[test]
fn ordinary_rejects_changed_heights_and_blinded_layout() {
    use crate::VerifierInstance;

    let config = test_config();
    let relation = TwoTraceMultiAir::new(vec![PowerAir { power: 2 }, PowerAir { power: 9 }]);
    let statement = Statement::new(relation, vec![], vec![]).unwrap();
    let witness = ProverStatement::new(
        statement,
        vec![
            generate_pow_trace(2, Felt::from_u64(7), 8),
            generate_pow_trace(9, Felt::from_u64(11), 16),
        ],
    )
    .unwrap();
    let (output, statement) =
        crate::prove(&config, &crate::testing::params::test_params(), witness, None).unwrap();
    let verifier = VerifierInstance::new(&config, &statement, None).unwrap();
    let (digest, verified) =
        verifier.verify(&output.proof, &crate::testing::params::test_limits()).unwrap();
    assert_eq!(verified.log_capacity(), 4);
    let smaller = crate::VerifierLimits::Native(crate::NativeLimits {
        max_proof_bytes: output.proof.size_in_bytes() - 1,
        ..Default::default()
    });
    for err in [
        verifier.verify(&output.proof, &smaller).err().unwrap(),
        StarkProof::from_data(&verifier, &output.proof, &smaller).err().unwrap(),
    ] {
        assert!(matches!(
            err,
            crate::VerifierError::Parameters(crate::pcs::PcsParamsError::OutsideLimits)
        ));
    }
    let (_, replay) =
        StarkProof::from_data(&verifier, &output.proof, &crate::testing::params::test_limits())
            .unwrap();
    assert_eq!(digest, replay);
    let mut malformed = output.proof;
    // Change only the derived commitment order, then only the derived capacity.
    for logs in [[4, 3], [3, 5]] {
        malformed.log_trace_heights.copy_from_slice(&logs);
        assert!(verifier.verify(&malformed, &crate::testing::params::test_limits()).is_err());
    }
    malformed.log_trace_heights.copy_from_slice(&[3, 4]);
    malformed.params.mode = blinded_mode(1, 4);
    assert!(
        StarkProof::from_data(&verifier, &malformed, &crate::testing::params::test_limits())
            .is_err()
    );
}
