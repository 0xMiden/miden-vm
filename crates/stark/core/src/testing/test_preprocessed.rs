//! End-to-end tests for preprocessed traces on the stark-instance API.
//!
//! These exercise the real preprocessed path: the commitment is observed
//! first, the tree is opened via the PCS, and the per-AIR window is fed to the
//! constraint folders. Preprocessed content is served through
//! [`BaseAir::preprocessed_trace`]; the prover bundles it via
//! [`Preprocessed::build`] + [`prove`](crate::prove), and the verifier receives
//! the commitment via [`VerifierInstance::new`] and native table heights from the AIRs.

use alloc::{sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};

use p3_field::{Algebra, Field, PackedValue, PrimeCharacteristicRing};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::{
    Preprocessed, PreprocessedValidationError, ShapeError, VerifierError, VerifierInstance,
    air::{
        AirBuilder, BaseAir, ExtensionBuilder, LiftedAir, LiftedAirBuilder, MultiAir,
        ProverStatement, Statement, WindowAccess, log2_strict_u8,
    },
    check_constraints,
    proof::{StarkDigest, StarkOutput, StarkProof},
    testing::{
        configs::goldilocks_poseidon2::{
            Commitment, Felt, Lmcs, PackedFelt, PackedQuadFelt, QuadFelt, TestConfig,
            test_challenger, test_config,
        },
        params::{TEST_PCS_PARAMS, blinded_mode},
    },
};

// ---------------------------------------------------------------------------
// AIR fixtures
// ---------------------------------------------------------------------------

/// AIR with a preprocessed column carrying the row index `0, 1, 2, …`, served
/// by value through [`BaseAir::preprocessed_trace`].
///
/// Constraints (gated so symbolic degree ≥ 2): first row `main[0] ==
/// preprocessed[0]`; transition `Δmain == Δpreprocessed` (uses the
/// preprocessed window non-trivially); first row `aux[0] == challenge`.
#[derive(Clone, Debug)]
struct RowCounterAir {
    preprocessed: RowMajorMatrix<Felt>,
    declared_width: usize,
    declared_log_height: Option<u8>,
    transition_power: u64,
}

impl RowCounterAir {
    fn new(preprocessed: RowMajorMatrix<Felt>) -> Self {
        Self {
            declared_width: preprocessed.width(),
            declared_log_height: Some(log2_strict_u8(preprocessed.height())),
            preprocessed,
            transition_power: 1,
        }
    }
}

impl BaseAir<Felt> for RowCounterAir {
    fn width(&self) -> usize {
        1
    }
    fn num_public_values(&self) -> usize {
        0
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Felt>> {
        Some(self.preprocessed.clone())
    }
    fn preprocessed_width(&self) -> usize {
        self.declared_width
    }
}

impl LiftedAir<Felt, QuadFelt> for RowCounterAir {
    type EvalData<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn log_preprocessed_height(&self) -> Option<u8> {
        self.declared_log_height
    }

    fn aux_width(&self) -> usize {
        1
    }
    fn num_randomness(&self) -> usize {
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
        build_aux(main.height(), challenges)
    }

    fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _data: &()) {
        let main = builder.main();
        let local_main: AB::Expr = main.current_slice()[0].into();
        let next_main: AB::Expr = main.next_slice()[0].into();

        let preproc = builder.preprocessed();
        let local_preproc: AB::Expr = preproc.current_slice()[0].into();
        let next_preproc: AB::Expr = preproc.next_slice()[0].into();

        let aux = builder.permutation();
        let aux_local: AB::ExprEF = aux.current_slice()[0].into();
        let challenge: AB::ExprEF = builder.permutation_randomness()[0].into();

        builder.when_first_row().assert_eq(local_main.clone(), local_preproc.clone());
        let delta = (next_main - local_main) - (next_preproc - local_preproc);
        builder.when_transition().assert_zero(delta.exp_u64(self.transition_power));
        builder.when_first_row().assert_eq_ext(aux_local, challenge);
    }
}

/// AIR with no preprocessed columns. Transition `next == local²`.
#[derive(Clone, Copy, Debug)]
struct ConstantAir;

impl BaseAir<Felt> for ConstantAir {
    fn width(&self) -> usize {
        1
    }
    fn num_public_values(&self) -> usize {
        0
    }
}

impl LiftedAir<Felt, QuadFelt> for ConstantAir {
    type EvalData<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn aux_width(&self) -> usize {
        1
    }
    fn num_randomness(&self) -> usize {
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
        build_aux(main.height(), challenges)
    }

    fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _data: &()) {
        let main = builder.main();
        let local: AB::Expr = main.current_slice()[0].into();
        let next: AB::Expr = main.next_slice()[0].into();

        let aux = builder.permutation();
        let aux_local: AB::ExprEF = aux.current_slice()[0].into();
        let challenge: AB::ExprEF = builder.permutation_randomness()[0].into();

        builder.when_transition().assert_eq(next, local.clone() * local);
        builder.when_first_row().assert_eq_ext(aux_local, challenge);
    }
}

/// Heterogeneous AIR for mixed-instance tests.
#[derive(Clone, Debug)]
enum MixedAir {
    Constant(ConstantAir),
    RowCounter(RowCounterAir),
}

impl BaseAir<Felt> for MixedAir {
    fn width(&self) -> usize {
        1
    }
    fn num_public_values(&self) -> usize {
        0
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Felt>> {
        match self {
            Self::Constant(_) => None,
            Self::RowCounter(a) => a.preprocessed_trace(),
        }
    }
    fn preprocessed_width(&self) -> usize {
        match self {
            Self::Constant(_) => 0,
            Self::RowCounter(a) => a.preprocessed_width(),
        }
    }
}

impl LiftedAir<Felt, QuadFelt> for MixedAir {
    type EvalData<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn log_preprocessed_height(&self) -> Option<u8> {
        match self {
            Self::Constant(a) => a.log_preprocessed_height(),
            Self::RowCounter(a) => a.log_preprocessed_height(),
        }
    }

    fn aux_width(&self) -> usize {
        1
    }
    fn num_randomness(&self) -> usize {
        1
    }
    fn num_aux_values(&self) -> usize {
        0
    }

    fn build_aux_trace(
        &self,
        main: &RowMajorMatrix<Felt>,
        air_inputs: &[Felt],
        aux_inputs: &[Felt],
        challenges: &[QuadFelt],
    ) -> (RowMajorMatrix<QuadFelt>, Vec<QuadFelt>) {
        match self {
            Self::Constant(a) => a.build_aux_trace(main, air_inputs, aux_inputs, challenges),
            Self::RowCounter(a) => a.build_aux_trace(main, air_inputs, aux_inputs, challenges),
        }
    }

    fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _data: &()) {
        match self {
            Self::Constant(a) => a.eval(builder, &()),
            Self::RowCounter(a) => a.eval(builder, &()),
        }
    }
}

// ---------------------------------------------------------------------------
// MultiAir + helpers
// ---------------------------------------------------------------------------

/// Minimal [`MultiAir`] over a homogeneous AIR list.
#[derive(Clone, Debug)]
struct PreprocMultiAir<A> {
    airs: Vec<A>,
}

impl<A: LiftedAir<Felt, QuadFelt>> MultiAir<Felt, QuadFelt> for PreprocMultiAir<A> {
    type Air = A;

    fn airs(&self) -> &[A] {
        &self.airs
    }
}

fn row_index_trace(height: usize) -> RowMajorMatrix<Felt> {
    RowMajorMatrix::new((0..height).map(|r| Felt::from_u64(r as u64)).collect(), 1)
}

fn shifted_row_index_trace(height: usize) -> RowMajorMatrix<Felt> {
    RowMajorMatrix::new((0..height).map(|r| Felt::from_u64((r + 1) as u64)).collect(), 1)
}

/// Trace satisfying [`ConstantAir`]'s `next == local²` transition.
fn squaring_trace(height: usize) -> RowMajorMatrix<Felt> {
    let mut values = Vec::with_capacity(height);
    let mut current = Felt::from_u64(2);
    for _ in 0..height {
        values.push(current);
        current = current * current;
    }
    RowMajorMatrix::new(values, 1)
}

/// Constant aux trace `[challenge; height]`, matching every fixture AIR.
fn build_aux(height: usize, challenges: &[QuadFelt]) -> (RowMajorMatrix<QuadFelt>, Vec<QuadFelt>) {
    (RowMajorMatrix::new(vec![challenges[0]; height], 1), Vec::new())
}

/// Build a prover statement with fixed public inputs for the fixture AIRs.
fn prover_statement<A: LiftedAir<Felt, QuadFelt>>(
    airs: Vec<A>,
    traces: Vec<RowMajorMatrix<Felt>>,
) -> ProverStatement<Felt, QuadFelt, PreprocMultiAir<A>> {
    let inputs = airs
        .iter()
        .enumerate()
        .filter(|(_, air)| air.num_public_values() != 0)
        .map(|(i, air)| (i, vec![Felt::from_usize(i + 3); air.num_public_values()]))
        .collect();
    let statement = Statement::new(PreprocMultiAir { airs }, inputs, vec![]).expect("statement");
    ProverStatement::new(statement, traces).expect("prover statement")
}

fn row_counter_statement(
    traces: Vec<RowMajorMatrix<Felt>>,
) -> ProverStatement<Felt, QuadFelt, PreprocMultiAir<RowCounterAir>> {
    let airs = traces.iter().cloned().map(RowCounterAir::new).collect();
    prover_statement(airs, traces)
}

type TestOutput = StarkOutput<Felt, Commitment, StarkDigest<Felt, QuadFelt, TestConfig>>;
type TestPreprocessed = Preprocessed<Felt, Lmcs>;

fn prove_with_preprocessed<MA>(
    config: &TestConfig,
    ps: ProverStatement<Felt, QuadFelt, MA>,
) -> (TestOutput, TestPreprocessed, Statement<Felt, QuadFelt, MA>)
where
    MA: MultiAir<Felt, QuadFelt>,
    <MA::Air as LiftedAir<Felt, QuadFelt>>::EvalData<PackedFelt, PackedQuadFelt>: Sync,
{
    let preprocessed =
        Preprocessed::build(ps.statement().multi_air(), config, TEST_PCS_PARAMS.log_blowup())
            .expect("has preprocessed");
    let (output, statement) =
        crate::prove(config, &crate::testing::params::test_params(), ps, Some(&preprocessed))
            .expect("prove succeeds");
    (output, preprocessed, statement)
}

fn verify_and_reparse<MA>(
    config: &TestConfig,
    statement: &Statement<Felt, QuadFelt, MA>,
    output: &TestOutput,
    preprocessed: &TestPreprocessed,
) -> (u8, StarkProof<QuadFelt, Lmcs>)
where
    MA: MultiAir<Felt, QuadFelt>,
{
    let verifier_instance =
        VerifierInstance::new(config, statement, Some(preprocessed.commitment()))
            .expect("valid preprocessed setup");
    let (digest, verified) = verifier_instance
        .verify(&output.proof, &crate::testing::params::test_limits())
        .expect("verify succeeds");
    assert_eq!(output.digest, digest);

    let (parsed, reparse_digest) = StarkProof::from_data(
        &verifier_instance,
        &output.proof,
        &crate::testing::params::test_limits(),
    )
    .expect("preprocessed transcript re-parse should succeed");
    assert_eq!(output.digest, reparse_digest);
    (verified.log_capacity(), parsed)
}

fn prove_verify_reparse<MA>(ps: ProverStatement<Felt, QuadFelt, MA>)
where
    MA: MultiAir<Felt, QuadFelt>,
    <MA::Air as LiftedAir<Felt, QuadFelt>>::EvalData<PackedFelt, PackedQuadFelt>: Sync,
{
    let config = test_config();
    let (output, preprocessed, statement) = prove_with_preprocessed(&config, ps);
    verify_and_reparse(&config, &statement, &output, &preprocessed);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn single_air_with_preprocessed() {
    let height = 8;
    let ps = row_counter_statement(vec![row_index_trace(height)]);
    let config = test_config();
    let (output, preprocessed, statement) = prove_with_preprocessed(&config, ps);
    verify_and_reparse(&config, &statement, &output, &preprocessed);

    let missing_commitment = VerifierInstance::new(&config, &statement, None);
    assert!(
        matches!(
            missing_commitment,
            Err(PreprocessedValidationError::PresenceMismatch { expected: true, actual: false })
        ),
        "preprocessed statements require a commitment",
    );
}

#[test]
fn mixed_airs_preprocessed_at_index_1() {
    let height = 8;
    let ps = prover_statement(
        vec![
            MixedAir::Constant(ConstantAir),
            MixedAir::RowCounter(RowCounterAir::new(row_index_trace(height))),
        ],
        vec![squaring_trace(height), row_index_trace(height)],
    );

    prove_verify_reparse(ps);
}

#[test]
fn rejects_width_mismatch() {
    let height = 8;
    let mut air = RowCounterAir::new(row_index_trace(height));
    air.declared_width = 2;
    let ps = prover_statement(vec![air], vec![row_index_trace(height)]);
    let config = test_config();

    let preprocessed =
        Preprocessed::build(ps.statement().multi_air(), &config, TEST_PCS_PARAMS.log_blowup())
            .expect("has preprocessed");
    let result =
        crate::prove(&config, &crate::testing::params::test_params(), ps, Some(&preprocessed));
    assert!(
        matches!(
            result,
            Err(crate::ProverError::Preprocessed(PreprocessedValidationError::WidthMismatch {
                expected: 2,
                actual: 1,
                ..
            }))
        ),
        "expected WidthMismatch {{ expected: 2, actual: 1 }}",
    );
}

#[test]
fn rejects_height_mismatch() {
    // Preprocessed matrix height (4) differs from the main trace height (8).
    let ps =
        prover_statement(vec![RowCounterAir::new(row_index_trace(4))], vec![row_index_trace(8)]);
    let config = test_config();

    let preprocessed =
        Preprocessed::build(ps.statement().multi_air(), &config, TEST_PCS_PARAMS.log_blowup())
            .expect("has preprocessed");
    let result =
        crate::prove(&config, &crate::testing::params::test_params(), ps, Some(&preprocessed));
    assert!(
        matches!(
            result,
            Err(crate::ProverError::Preprocessed(PreprocessedValidationError::Shape(
                ShapeError::PreprocessedHeightMismatch {
                    air: 0,
                    log_trace_height: 3,
                    log_preprocessed_height: 2,
                }
            )))
        ),
        "main trace height must match the AIR's fixed preprocessing height",
    );
}

#[test]
fn rejects_setup_with_different_preprocessed_height() {
    let config = test_config();
    let multi_air = PreprocMultiAir {
        airs: vec![RowCounterAir::new(row_index_trace(4))],
    };
    let setup = Preprocessed::build(&multi_air, &config, TEST_PCS_PARAMS.log_blowup())
        .expect("has preprocessed");
    let ps = row_counter_statement(vec![row_index_trace(8)]);
    assert!(matches!(
        crate::prove(&config, &crate::testing::params::test_params(), ps, Some(&setup)),
        Err(crate::ProverError::Preprocessed(PreprocessedValidationError::HeightMismatch {
            air: 0,
            main: 8,
            preprocessed: 4
        }))
    ));
}

#[test]
fn rejects_log_blowup_mismatch() {
    let height = 8;
    let ps = row_counter_statement(vec![row_index_trace(height)]);
    let build_config = test_config();
    let preprocessed = Preprocessed::build(
        ps.statement().multi_air(),
        &build_config,
        TEST_PCS_PARAMS.log_blowup(),
    )
    .expect("has preprocessed");

    let params = crate::ProtocolParams {
        log_blowup: 2,
        ..crate::testing::params::test_params()
    };
    let result = crate::prove(&build_config, &params, ps, Some(&preprocessed));
    assert!(
        matches!(
            result,
            Err(crate::ProverError::Preprocessed(
                PreprocessedValidationError::LdeHeightMismatch {
                    log_blowup: 2,
                    expected: 32,
                    actual: 64,
                    ..
                }
            ))
        ),
        "expected LdeHeightMismatch for setup built with a different log_blowup",
    );
}

#[test]
fn rejects_reassigned_preprocessed_tables() {
    let config = test_config();
    let intended = row_counter_statement(vec![row_index_trace(4), row_index_trace(8)]);
    let intended_setup = Preprocessed::build(
        intended.statement().multi_air(),
        &config,
        TEST_PCS_PARAMS.log_blowup(),
    )
    .expect("has preprocessed");
    let reassigned = row_counter_statement(vec![row_index_trace(8), row_index_trace(4)]);
    let (output, reassigned_setup, statement) = prove_with_preprocessed(&config, reassigned);

    // Sorting by height gives the same committed tree, although the AIR owners differ.
    assert_eq!(intended_setup.commitment(), reassigned_setup.commitment());
    verify_and_reparse(&config, &statement, &output, &reassigned_setup);

    let verifier =
        VerifierInstance::new(&config, intended.statement(), Some(intended_setup.commitment()))
            .expect("valid intended setup");
    for result in [
        verifier
            .verify(&output.proof, &crate::testing::params::test_limits())
            .map(|_| ()),
        StarkProof::from_data(&verifier, &output.proof, &crate::testing::params::test_limits())
            .map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(VerifierError::Shape(ShapeError::PreprocessedHeightMismatch {
                air: 0,
                log_trace_height: 3,
                log_preprocessed_height: 2,
            }))
        ));
    }
}

#[test]
fn rejects_reassigned_equal_height_preprocessed_tables() {
    let config = test_config();
    let tables = [row_index_trace(4), shifted_row_index_trace(4)];
    let intended = row_counter_statement(tables.to_vec());
    let intended_setup = Preprocessed::build(
        intended.statement().multi_air(),
        &config,
        TEST_PCS_PARAMS.log_blowup(),
    )
    .expect("has preprocessed");
    let reassigned = row_counter_statement(tables.into_iter().rev().collect());
    let (output, reassigned_setup, statement) = prove_with_preprocessed(&config, reassigned);

    // Equal heights preserve AIR-index order, so exchanging table contents changes the root.
    assert_ne!(intended_setup.commitment(), reassigned_setup.commitment());
    verify_and_reparse(&config, &statement, &output, &reassigned_setup);

    let verifier =
        VerifierInstance::new(&config, intended.statement(), Some(intended_setup.commitment()))
            .expect("valid intended setup");
    assert!(matches!(
        verifier.verify(&output.proof, &crate::testing::params::test_limits()),
        Err(VerifierError::Pcs(_))
    ));
}

#[test]
#[should_panic(expected = "preprocessed matrix height for AIR 0 differs from its declaration")]
fn setup_rejects_incorrect_declared_height() {
    let mut air = RowCounterAir::new(row_index_trace(4));
    air.declared_log_height = Some(3);
    Preprocessed::build(
        &PreprocMultiAir { airs: vec![air] },
        &test_config(),
        TEST_PCS_PARAMS.log_blowup(),
    );
}

/// Concurrent first calls share one bundle, which equals a direct build. Another log blowup and
/// another multi-AIR type each get their own bundle, and an oversized blowup returns `DomainError`.
#[cfg(feature = "std")]
#[test]
fn preprocessed_cache_shares_one_bundle_per_log_blowup() {
    use crate::{DomainError, prover::PreprocessedCache};

    static CACHE: PreprocessedCache = PreprocessedCache::new();
    let statement = row_counter_statement(vec![row_index_trace(8)]);
    let multi_air = statement.statement().multi_air();
    let config = test_config();

    let shared = std::thread::scope(|scope| {
        let handles = core::array::from_fn::<_, 4, _>(|_| {
            scope.spawn(|| {
                CACHE
                    .get(multi_air, &config, TEST_PCS_PARAMS.log_blowup())
                    .unwrap()
                    .expect("has preprocessed")
            })
        });
        let setups = handles.map(|handle| handle.join().unwrap());
        assert!(setups.iter().all(|setup| Arc::ptr_eq(setup, &setups[0])));
        setups[0].clone()
    });
    let direct = Preprocessed::build(multi_air, &config, TEST_PCS_PARAMS.log_blowup())
        .expect("has preprocessed");
    assert_eq!(shared.commitment(), direct.commitment());

    let larger_blowup = TEST_PCS_PARAMS.log_blowup() + 1;
    let larger = CACHE.get(multi_air, &config, larger_blowup).unwrap().expect("has preprocessed");
    assert!(!Arc::ptr_eq(&shared, &larger));
    assert_ne!(shared.commitment(), larger.commitment());
    let larger_direct =
        Preprocessed::build(multi_air, &config, larger_blowup).expect("has preprocessed");
    assert_eq!(larger.commitment(), larger_direct.commitment());

    let mixed_airs = vec![MixedAir::RowCounter(RowCounterAir::new(shifted_row_index_trace(8)))];
    let mixed = PreprocMultiAir { airs: mixed_airs };
    let mixed_setup = CACHE
        .get(&mixed, &config, TEST_PCS_PARAMS.log_blowup())
        .unwrap()
        .expect("has preprocessed");
    let mixed_direct = Preprocessed::build(&mixed, &config, TEST_PCS_PARAMS.log_blowup())
        .expect("has preprocessed");
    assert_eq!(mixed_setup.commitment(), mixed_direct.commitment());
    assert_ne!(mixed_setup.commitment(), shared.commitment());

    let tables = row_counter_statement(vec![row_index_trace(4), row_index_trace(8)]);
    let bound = <Felt as p3_field::TwoAdicField>::TWO_ADICITY.min((usize::BITS - 1) as usize);
    assert_eq!(
        CACHE.get(tables.statement().multi_air(), &config, bound as u8 - 1).err(),
        Some(DomainError::LdeOrderTooLarge { log_lde_order: bound + 2, bound })
    );
}

#[test]
fn reuses_setup_with_equal_table_heights_and_variable_main_height() {
    let config = test_config();
    let airs = vec![
        MixedAir::Constant(ConstantAir),
        MixedAir::RowCounter(RowCounterAir::new(row_index_trace(4))),
        MixedAir::RowCounter(RowCounterAir::new(shifted_row_index_trace(4))),
    ];
    let multi_air = PreprocMultiAir { airs };
    let setup = Preprocessed::build(&multi_air, &config, TEST_PCS_PARAMS.log_blowup())
        .expect("has preprocessed");
    for height in [2, 4, 8] {
        let ps = prover_statement(
            multi_air.airs.clone(),
            vec![squaring_trace(height), row_index_trace(4), shifted_row_index_trace(4)],
        );
        let (output, statement) =
            crate::prove(&config, &crate::testing::params::test_params(), ps, Some(&setup))
                .expect("prove succeeds");
        verify_and_reparse(&config, &statement, &output, &setup);
    }
}

#[test]
fn blinding_changes_private_order_but_reuses_fixed_tables() {
    use rand::{SeedableRng, rngs::StdRng};

    let witness = || row_counter_statement(vec![row_index_trace(16), shifted_row_index_trace(8)]);
    let config = test_config();
    let (ordinary, setup, statement) = prove_with_preprocessed(&config, witness());
    let (_, parsed) = verify_and_reparse(&config, &statement, &ordinary, &setup);
    assert_eq!(parsed.air_order(), [1, 0]);

    // Repetition puts AIR 0 first in the private tree. AIR 1 still owns setup slot 0.
    for (width, wrong_width) in [(0, 4), (2, 4), (4, 0), (u8::MAX, 2)] {
        let params = crate::ProtocolParams {
            mode: blinded_mode(1, width),
            ..crate::testing::params::test_params()
        };
        let (blinded, statement) = crate::prove_zk(
            &config,
            &params,
            witness(),
            Some(&setup),
            &mut StdRng::seed_from_u64(12),
        )
        .unwrap();
        let (_, parsed) = verify_and_reparse(&config, &statement, &blinded, &setup);
        assert_eq!(parsed.air_order(), [0, 1]);
        assert_eq!(statement.preprocessed_order().tables(), &[(3, 1), (4, 0)]);

        // The salt width is bound both by the transcript and the leaf layout.
        let mut blinded = blinded;
        blinded.proof.params.mode = blinded_mode(1, wrong_width);
        let verifier =
            VerifierInstance::new(&config, &statement, Some(setup.commitment())).unwrap();
        assert!(verifier.verify(&blinded.proof, &crate::testing::params::test_limits()).is_err());
    }
}

#[test]
fn rejects_wrong_trusted_preprocessed_commitment() {
    let height = 8;
    let ps = row_counter_statement(vec![row_index_trace(height)]);
    let config = test_config();
    let (output, _preprocessed, statement) = prove_with_preprocessed(&config, ps);

    let wrong_air = PreprocMultiAir {
        airs: vec![RowCounterAir::new(shifted_row_index_trace(height))],
    };
    let wrong_preprocessed = Preprocessed::build(&wrong_air, &config, TEST_PCS_PARAMS.log_blowup())
        .expect("has preprocessed");
    let verifier_instance =
        VerifierInstance::new(&config, &statement, Some(wrong_preprocessed.commitment()))
            .expect("presence is valid");

    assert!(
        verifier_instance
            .verify(&output.proof, &crate::testing::params::test_limits())
            .is_err(),
        "verification must reject a proof checked against the wrong preprocessed commitment",
    );
}

#[test]
fn preprocessed_with_short_nonlinear_air() {
    // The two-row squaring trace has a nonzero quotient. On wide SIMD targets this
    // checks that a partial pack writes its output, including without preprocessed columns.
    let ps = prover_statement(
        vec![
            MixedAir::Constant(ConstantAir),
            MixedAir::RowCounter(RowCounterAir::new(row_index_trace(8))),
        ],
        vec![squaring_trace(2), row_index_trace(8)],
    );

    prove_verify_reparse(ps);
}

#[test]
fn preprocessed_shorter_than_max_trace() {
    // The tallest AIR (ConstantAir, height 8) has no preprocessed columns, so the
    // tallest preprocessed trace (RowCounter, height 4) sits below the max trace
    // height. The PCS virtually lifts the shorter preprocessed tree.
    let ps = prover_statement(
        vec![
            MixedAir::Constant(ConstantAir),
            MixedAir::RowCounter(RowCounterAir::new(row_index_trace(4))),
        ],
        vec![squaring_trace(8), row_index_trace(4)],
    );

    prove_verify_reparse(ps);
}

#[test]
fn preprocessed_much_shorter_than_max_trace() {
    // Larger lift ratio: the preprocessed tree (height 2) is folded by 4 at query
    // time against a max trace height of 8.
    let ps = prover_statement(
        vec![
            MixedAir::Constant(ConstantAir),
            MixedAir::RowCounter(RowCounterAir::new(row_index_trace(2))),
        ],
        vec![squaring_trace(8), row_index_trace(2)],
    );

    prove_verify_reparse(ps);
}

#[test]
fn preprocessed_multiple_heights_below_max() {
    // Two preprocessed AIRs at heights 2 and 4 (so the preprocessed tree lifts
    // internally to 4), under a taller non-preprocessed AIR at height 8. Exercises
    // both within-tree lifting and the global query fold.
    let ps = prover_statement(
        vec![
            MixedAir::Constant(ConstantAir),
            MixedAir::RowCounter(RowCounterAir::new(row_index_trace(4))),
            MixedAir::RowCounter(RowCounterAir::new(row_index_trace(2))),
        ],
        vec![squaring_trace(8), row_index_trace(4), row_index_trace(2)],
    );

    prove_verify_reparse(ps);
}

/// Record auxiliary-builder and evaluator calls during proving and constraint checks.
#[derive(Clone, Debug)]
struct CountedAir {
    inner: MixedAir,
    materializations: Arc<AtomicUsize>,
    aux_calls: Arc<AtomicUsize>,
    borrowed_address: Arc<AtomicUsize>,
    preparations: Arc<AtomicUsize>,
    prepared_evaluations: Arc<AtomicUsize>,
    max_batch_evaluations: Arc<AtomicUsize>,
}

impl CountedAir {
    fn new(inner: MixedAir) -> Self {
        Self {
            inner,
            materializations: Arc::new(AtomicUsize::new(0)),
            aux_calls: Arc::new(AtomicUsize::new(0)),
            borrowed_address: Arc::new(AtomicUsize::new(0)),
            preparations: Arc::new(AtomicUsize::new(0)),
            prepared_evaluations: Arc::new(AtomicUsize::new(0)),
            max_batch_evaluations: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[derive(Default)]
struct CountedEvalData<E> {
    value: E,
    evaluations: AtomicUsize,
}

impl BaseAir<Felt> for CountedAir {
    fn num_public_values(&self) -> usize {
        1
    }
    fn width(&self) -> usize {
        self.inner.width()
    }
    fn preprocessed_width(&self) -> usize {
        self.inner.preprocessed_width()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Felt>> {
        self.materializations.fetch_add(1, Ordering::Relaxed);
        self.inner.preprocessed_trace()
    }
}

impl LiftedAir<Felt, QuadFelt> for CountedAir {
    type EvalData<B: Algebra<Felt>, E: Algebra<B>> = CountedEvalData<E>;

    fn log_preprocessed_height(&self) -> Option<u8> {
        self.inner.log_preprocessed_height()
    }

    fn aux_width(&self) -> usize {
        self.inner.aux_width()
    }
    fn num_randomness(&self) -> usize {
        self.inner.num_randomness()
    }
    fn num_aux_values(&self) -> usize {
        1
    }
    fn build_aux_trace(
        &self,
        _main: &RowMajorMatrix<Felt>,
        _air_inputs: &[Felt],
        _aux_inputs: &[Felt],
        _challenges: &[QuadFelt],
    ) -> (RowMajorMatrix<QuadFelt>, Vec<QuadFelt>) {
        panic!("use the auxiliary builder that accepts the preprocessed trace")
    }
    fn build_aux_trace_with_preprocessed(
        &self,
        main: &RowMajorMatrix<Felt>,
        preprocessed: Option<&RowMajorMatrix<Felt>>,
        air_inputs: &[Felt],
        aux_inputs: &[Felt],
        challenges: &[QuadFelt],
    ) -> (RowMajorMatrix<QuadFelt>, Vec<QuadFelt>) {
        assert_eq!(preprocessed.is_some(), self.preprocessed_width() > 0);
        if let Some(trace) = preprocessed {
            assert_eq!(trace.height(), main.height());
            assert_eq!(trace.width(), self.preprocessed_width());
        }
        self.borrowed_address.store(
            preprocessed.map_or(0, |trace| trace.values.as_ptr() as usize),
            Ordering::Relaxed,
        );
        self.aux_calls.fetch_add(1, Ordering::Relaxed);
        let (trace, _) = self.inner.build_aux_trace(main, air_inputs, aux_inputs, challenges);
        (trace, vec![challenges[0].double() + QuadFelt::from_usize(main.height())])
    }
    fn prepare<B: Algebra<Felt>, E: Algebra<B>>(
        &self,
        inputs: crate::air::EvalInputs<'_, B, E>,
    ) -> Self::EvalData<B, E> {
        self.preparations.fetch_add(1, Ordering::Relaxed);
        CountedEvalData {
            value: inputs.challenges[0].square()
                + inputs.aux_values[0].clone() * inputs.public_values[0].clone(),
            evaluations: AtomicUsize::new(0),
        }
    }

    fn eval<AB: LiftedAirBuilder<F = Felt>>(
        &self,
        builder: &mut AB,
        data: &Self::EvalData<AB::Expr, AB::ExprEF>,
    ) {
        self.prepared_evaluations.fetch_add(1, Ordering::Relaxed);
        let count = data.evaluations.fetch_add(1, Ordering::Relaxed) + 1;
        self.max_batch_evaluations.fetch_max(count, Ordering::Relaxed);
        let challenge: AB::ExprEF = builder.permutation_randomness()[0].into();
        let public: AB::Expr = builder.public_values()[0].into();
        let aux: AB::ExprEF = builder.permutation_values()[0].clone().into();
        // Compare cached inputs with the builder's values independently of preparation.
        builder.assert_eq_ext(data.value.clone(), challenge.square() + aux * public);
        self.inner.eval(builder, &());
    }
}

#[test]
fn prover_reuses_setup_and_evaluation_data() {
    // Include a missing table and different heights in an instance order unlike proof order.
    // The largest trace spans multiple parallel row batches.
    let airs: Vec<_> = [
        MixedAir::Constant(ConstantAir),
        MixedAir::RowCounter(RowCounterAir::new(row_index_trace(4))),
        MixedAir::RowCounter(RowCounterAir::new(row_index_trace(2))),
    ]
    .into_iter()
    .map(CountedAir::new)
    .collect();
    let make_statement = || {
        prover_statement(
            airs.clone(),
            vec![squaring_trace(1024), row_index_trace(4), row_index_trace(2)],
        )
    };
    let config = test_config();
    let first = make_statement();
    let preprocessed =
        Preprocessed::build(first.statement().multi_air(), &config, TEST_PCS_PARAMS.log_blowup())
            .expect("has preprocessed");
    let original_addresses: Vec<_> = preprocessed
        .raw_traces()
        .iter()
        .map(|trace| trace.as_ref().map_or(0, |trace| trace.values.as_ptr() as usize))
        .collect();
    for ps in [first, make_statement()] {
        let (output, statement) =
            crate::prove(&config, &crate::testing::params::test_params(), ps, Some(&preprocessed))
                .expect("prove");
        verify_and_reparse(&config, &statement, &output, &preprocessed);
        for (air, &address) in airs.iter().zip(&original_addresses) {
            assert_eq!(
                air.borrowed_address.load(Ordering::Relaxed),
                address,
                "reuse the original allocation in instance order, including absent slots"
            );
        }
    }
    for (air, height) in airs.iter().zip([1024usize, 4, 2]) {
        assert_eq!(air.materializations.load(Ordering::Relaxed), 1, "generate only during setup");
        assert_eq!(air.aux_calls.load(Ordering::Relaxed), 2, "both proofs build auxiliary traces");
        let quotient_rows = height << crate::log_quotient_degree(air);
        let packed_rows = quotient_rows.div_ceil(<Felt as Field>::Packing::WIDTH);
        assert_eq!(
            air.max_batch_evaluations.load(Ordering::Relaxed),
            packed_rows,
            "all packed rows must share one prepared value",
        );
    }
}

#[test]
fn constraint_checker_uses_prover_hooks() {
    for (inner, main) in [
        (MixedAir::Constant(ConstantAir), squaring_trace(4)),
        (MixedAir::RowCounter(RowCounterAir::new(row_index_trace(4))), row_index_trace(4)),
    ] {
        let height = main.height();
        let air = CountedAir::new(inner);
        let statement = prover_statement(vec![air.clone()], vec![main]);
        check_constraints(&statement, test_challenger());

        assert_eq!(air.materializations.load(Ordering::Relaxed), 1, "reuse one setup trace");
        assert_eq!(air.aux_calls.load(Ordering::Relaxed), 1, "use the cached setup hook");
        assert_eq!(air.preparations.load(Ordering::Relaxed), 2, "prepare once per checking pass");
        assert_eq!(
            air.prepared_evaluations.load(Ordering::Relaxed),
            2 * height,
            "both the base and full passes must use the prepared evaluator",
        );
    }
}

#[test]
fn blinded_selected_cosets_use_projected_preprocessed_rows() {
    use rand::{SeedableRng, rngs::StdRng};

    use crate::grinding::GrindingSchedule;

    // Exercise a committed subcoset and a separate compact scratch pair.
    for (transition_power, log_d) in [(3, 1), (9, 3)] {
        let trace = row_index_trace(8);
        let air = RowCounterAir {
            transition_power,
            ..RowCounterAir::new(trace.clone())
        };
        let air = CountedAir::new(MixedAir::RowCounter(air));
        assert_eq!(crate::log_quotient_degree(&air), log_d);
        let witness = prover_statement(vec![air.clone()], vec![trace]);
        let config = test_config();
        let mut params = crate::testing::params::test_params();
        params.mode = blinded_mode(1, 4);
        params.grinding = GrindingSchedule {
            auxiliary: 1,
            composition: 2,
            ood: 3,
            ..GrindingSchedule::NONE
        };
        let setup = Preprocessed::build(
            witness.statement().multi_air(),
            &config,
            TEST_PCS_PARAMS.log_blowup(),
        )
        .unwrap();
        let (output, statement) = crate::prove_zk(
            &config,
            &params,
            witness,
            Some(&setup),
            &mut StdRng::seed_from_u64(12),
        )
        .unwrap();
        let (log_capacity, _) = verify_and_reparse(&config, &statement, &output, &setup);
        assert!(log_capacity > output.proof.log_trace_heights()[0]);

        let mut output = output;
        output.proof.params.grinding = GrindingSchedule::NONE;
        let verifier =
            VerifierInstance::new(&config, &statement, Some(setup.commitment())).unwrap();
        assert!(verifier.verify(&output.proof, &crate::testing::params::test_limits()).is_err());

        // This single AIR fills the proof domain. A shared preparation sees all
        // native packs plus the additional packs used to recover the masked tail.
        let native_rows = 1usize << (log_capacity + log_d);
        let native_packs = native_rows.div_ceil(<Felt as Field>::Packing::WIDTH);
        assert!(air.max_batch_evaluations.load(Ordering::Relaxed) > native_packs);
    }
}

#[test]
fn blinded_proof_requires_blinded_mode() {
    use rand::{SeedableRng, rngs::StdRng};

    let witness = row_counter_statement(vec![row_index_trace(32)]);
    let config = test_config();
    let setup =
        Preprocessed::build(witness.statement().multi_air(), &config, TEST_PCS_PARAMS.log_blowup())
            .unwrap();
    let mut rng = StdRng::seed_from_u64(12);
    let result = crate::prove_zk(
        &config,
        &crate::testing::params::test_params(),
        witness,
        Some(&setup),
        &mut rng,
    );
    assert!(matches!(
        result,
        Err(crate::ProverError::Shape(ShapeError::UnsupportedBlinding)),
    ));
}
