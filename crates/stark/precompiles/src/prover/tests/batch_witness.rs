use alloc::{collections::BTreeMap, sync::Arc, vec, vec::Vec};

use miden_air::precompiles::{ChipletMultiAir, policy::precompile_pcs_params};
use miden_core::{
    Felt,
    deferred::{
        DeferredError, Digest, MAX_PRECOMPILE_ROOTS, Node, Precompile, PrecompileError,
        PrecompileLimitError, PrecompileWitness, PrecompileWitnessEntry, PreparationError,
        PreparedWitness, TRUE_DIGEST, WorkLimit, fold_deferred_root,
    },
    field::QuadFelt,
    proof::HashFunction,
};
use miden_crypto::hash::eidos::{DomainTag, DomainVersion, EidosFrame, namespace};
use miden_precompiles::{
    CURVE_WORK, CurveId, CurvePrecompile, HASH_WORK, Keccak256Precompile, MSM_WORK, UINT_WORK,
    UintDomain, UintPrecompile,
};
use miden_stark::memory;
use proptest::prelude::*;

use crate::{
    prover::{
        PrecompileProvingError, SessionInputError, WitnessLocation,
        deferred::{
            capacity,
            capacity::{IMPORT_BYTES_PER_NODE, SESSION_BYTES},
            session::{import_witnesses, import_witnesses_with_roots, session_from_witnesses},
        },
        hash::keccak::sponge::trace::keccak_oracle,
    },
    verifier::verify_deferred,
};

/// Raw committed test graphs, with no runtime evaluator. The shared fixture also supports the
/// pre-existing arithmetic/MSM cases, and permits false claims to reach the importer boundary.
#[derive(Debug)]
pub(super) struct WitnessFixture {
    nodes: BTreeMap<Digest, Node>,
    root: Digest,
}

impl WitnessFixture {
    pub(super) fn new() -> Self {
        Self {
            nodes: UintPrecompile
                .init()
                .into_iter()
                .chain(CurvePrecompile.init())
                .map(|node| (node.digest(), node))
                .collect(),
            root: TRUE_DIGEST,
        }
    }

    pub(super) fn register(&mut self, node: Node) -> Result<Digest, DeferredError> {
        let digest = node.digest();
        if self.nodes.get(&digest).is_some_and(|previous| *previous != node) {
            return Err(DeferredError::ConflictingNode);
        }
        self.nodes.insert(digest, node);
        Ok(digest)
    }

    pub(super) fn log_statement(&mut self, claim: Digest) -> Result<Digest, DeferredError> {
        self.root = self.register(Node::and(self.root, claim))?;
        Ok(self.root)
    }

    pub(super) fn root(&self) -> Digest {
        self.root
    }

    pub(super) fn get_node(&self, digest: &Digest) -> Option<&Node> {
        self.nodes.get(digest)
    }

    pub(super) fn witness(&self) -> PrecompileWitness {
        self.open(self.root)
    }

    fn open(&self, root: Digest) -> PrecompileWitness {
        let mut indices = BTreeMap::from([(TRUE_DIGEST, 0u32)]);
        let mut entries = Vec::new();
        let mut work = vec![(root, false)];
        while let Some((digest, emit)) = work.pop() {
            if indices.contains_key(&digest) {
                continue;
            }
            let node = &self.nodes[&digest];
            let frame = node.frame().expect("non-TRUE nodes carry a frame");
            let children = if let Ok((lhs, rhs)) = node.payload().as_join() {
                vec![(lhs, rhs)]
            } else {
                node.payload().as_pair_list().unwrap_or_default()
            };
            if !emit {
                work.push((digest, true));
                for &(lhs, rhs) in children.iter().rev() {
                    work.push((rhs, false));
                    work.push((lhs, false));
                }
                continue;
            }
            let entry = if let Ok(chunks) = node.payload().as_data() {
                PrecompileWitnessEntry::Data { frame, chunks: chunks.to_vec() }
            } else if let Ok((lhs, rhs)) = node.payload().as_join() {
                PrecompileWitnessEntry::Join {
                    frame,
                    lhs: indices[&lhs],
                    rhs: indices[&rhs],
                }
            } else {
                PrecompileWitnessEntry::PairList {
                    frame,
                    pairs: children.iter().map(|(lhs, rhs)| (indices[lhs], indices[rhs])).collect(),
                }
            };
            entries.push(entry);
            indices.insert(digest, entries.len() as u32);
        }
        PrecompileWitness::from_entries(entries).unwrap()
    }
}

fn prepare(witness: PrecompileWitness) -> PreparedWitness {
    witness
        .prepare(
            Arc::new(miden_precompiles::registry()),
            &miden_precompiles::default_verification_precompile_limits(),
        )
        .unwrap()
}

fn uint(fixture: &mut WitnessFixture, domain: UintDomain, value: u32) -> Digest {
    fixture
        .register(UintPrecompile::value_node(domain, [value, 0, 0, 0, 0, 0, 0, 0]))
        .unwrap()
}

fn uint_eq(fixture: &mut WitnessFixture, a: Digest, b: Digest) -> Digest {
    fixture
        .register(Node::join(UintPrecompile::op_frame(UintPrecompile::EQ_OP_ID), a, b).unwrap())
        .unwrap()
}

fn keccak(fixture: &mut WitnessFixture, input: &[u8]) -> Digest {
    let preimage = fixture.register(Node::chunks_from_bytes(input)).unwrap();
    let expected = fixture
        .register(Node::chunks(vec![keccak_oracle(input).to_u32s().map(Felt::from_u32)]).unwrap())
        .unwrap();
    fixture
        .register(Keccak256Precompile::assert_node(input.len() as u32, preimage, expected))
        .unwrap()
}

fn shared_witnesses() -> (PrecompileWitness, PrecompileWitness) {
    let mut fixture = WitnessFixture::new();
    let value = uint(&mut fixture, UintDomain::U256, 17);
    let eq = uint_eq(&mut fixture, value, value);
    let hash = keccak(&mut fixture, b"shared prefix");
    let shared = fixture.register(Node::and(eq, hash)).unwrap();
    fixture.log_statement(shared).unwrap();
    let a = fixture.witness();
    fixture.log_statement(eq).unwrap();
    (a, fixture.witness())
}

#[test]
fn preparation_reports_exact_canonical_work_classes() {
    let mut fixture = WitnessFixture::new();

    let value = uint(&mut fixture, UintDomain::U256, 17);
    let value_eq = uint_eq(&mut fixture, value, value);
    fixture.log_statement(value_eq).unwrap();
    let hash = keccak(&mut fixture, b"abc");
    fixture.log_statement(hash).unwrap();

    let generator = fixture.register(CurvePrecompile::generator_node(CurveId::Secp256k1)).unwrap();
    let zero = uint(&mut fixture, UintDomain::K1Scalar, 0);
    let msm = fixture
        .register(
            Node::try_pair_list(CurvePrecompile::msm_frame(2), vec![(generator, zero); 2]).unwrap(),
        )
        .unwrap();
    let identity = fixture.register(CurvePrecompile::identity_node(CurveId::Secp256k1)).unwrap();
    let curve_eq = fixture
        .register(
            Node::join(CurvePrecompile::op_frame(CurvePrecompile::EQ_OP_ID), msm, identity)
                .unwrap(),
        )
        .unwrap();
    fixture.log_statement(curve_eq).unwrap();

    let prepared = prepare(fixture.witness());
    let work = prepared.work();
    assert_eq!(work.class(&UINT_WORK).unwrap().count(), 5);
    assert_eq!(work.class(&UINT_WORK).unwrap().total_size(), 5);
    assert_eq!(work.class(&CURVE_WORK).unwrap().count(), 3);
    assert_eq!(work.class(&CURVE_WORK).unwrap().total_size(), 3);
    assert_eq!(work.class(&HASH_WORK).unwrap().count(), 1);
    assert_eq!(work.class(&HASH_WORK).unwrap().total_size(), 3);
    assert_eq!(work.class(&HASH_WORK).unwrap().max_size(), 3);
    assert_eq!(work.class(&MSM_WORK).unwrap().count(), 1);
    assert_eq!(work.class(&MSM_WORK).unwrap().total_size(), 2);
    assert_eq!(work.class(&MSM_WORK).unwrap().max_size(), 2);
}

#[test]
fn preparation_computes_root_before_evaluation() {
    let (a, b) = shared_witnesses();
    for witness in [a, b] {
        let prepared = prepare(witness);
        prepared.evaluate().unwrap();
    }
    let mut fixture = WitnessFixture::new();
    let one = uint(&mut fixture, UintDomain::U256, 1);
    let two = uint(&mut fixture, UintDomain::U256, 2);
    let false_eq = uint_eq(&mut fixture, one, two);
    let chunks = fixture.register(Node::chunks_from_bytes(b"abc")).unwrap();
    let false_hash = fixture.register(Keccak256Precompile::assert_node(3, chunks, chunks)).unwrap();
    for root in [false_eq, false_hash, chunks] {
        let prepared = prepare(fixture.open(root));
        assert_eq!(prepared.root(), root);
        let error = prepared.evaluate().unwrap_err();
        assert!(matches!(error.root(), PrecompileError::AssertionFailed));
    }
}

#[test]
fn ordered_repeated_batches_prove_and_verify() {
    let (a, b) = shared_witnesses();
    for inputs in [vec![a.clone(), b.clone(), a.clone()], vec![b.clone(), a.clone(), a.clone()]] {
        let roots: Vec<_> = inputs.iter().map(|witness| prepare(witness.clone()).root()).collect();
        let root = roots.iter().copied().reduce(fold_deferred_root).unwrap();
        let proof = crate::prover::prove_precompiles(inputs, HashFunction::Blake3_256).unwrap();
        assert_eq!(proof.roots, roots);
        verify_deferred(&proof.proof, root).unwrap();
        assert!(verify_deferred(&proof.proof, TRUE_DIGEST).is_err());
    }
    let a_root = prepare(a).root();
    let b_root = prepare(b).root();
    assert_ne!(fold_deferred_root(a_root, b_root), fold_deferred_root(b_root, a_root));
}

#[test]
fn shared_subgraphs_keep_local_indices_and_binding_uses() {
    let (a, b) = shared_witnesses();
    // The same uint assertion is an internal child in A and a later statement in B. It also
    // appears as a direct transcript root here, covering roots already used as operands.
    let mut fixture = WitnessFixture::new();
    let value = uint(&mut fixture, UintDomain::U256, 17);
    let eq = uint_eq(&mut fixture, value, value);
    let root = fixture.open(eq);
    session_from_witnesses(vec![a.clone(), b, a, root]).unwrap().finish().check();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn randomized_shared_arithmetic_preserves_assertion_uses(
        (seed_values, op_picks, shared_picks) in (
            proptest::collection::vec(1u32..32, 4),
            proptest::collection::vec(any::<u32>(), 12),
            proptest::collection::vec(any::<u32>(), 12),
        ),
    ) {
        // The construction choices are reduced modulo the evolving
        // table lengths at use time, so every prefix of any generated
        // sequence is valid and shrinking stays inside the valid space.
        let mut fixture = WitnessFixture::new();
        let mut values: Vec<_> = seed_values
            .iter()
            .map(|&value| (uint(&mut fixture, UintDomain::U256, value), value))
            .collect();
        let mut assertions = vec![TRUE_DIGEST];
        let mut inputs = Vec::new();
        let mut expected_roots = Vec::new();
        for step in 0..12 {
            let (lhs, a) = values[op_picks[step] as usize % values.len()];
            let (rhs, b) = values[(op_picks[step] >> 16) as usize % values.len()];
            // Small additions keep the independent u32 oracle exact while reusing prior nodes.
            let sum = fixture
                .register(
                    Node::join(UintPrecompile::op_frame(UintPrecompile::ADD_OP_ID), lhs, rhs)
                        .unwrap(),
                )
                .unwrap();
            let expected = uint(&mut fixture, UintDomain::U256, a + b);
            let eq = uint_eq(&mut fixture, sum, expected);
            let shared = assertions[shared_picks[step] as usize % assertions.len()];
            let assertion = fixture.register(Node::and(eq, shared)).unwrap();
            fixture.log_statement(assertion).unwrap();
            values.push((sum, a + b));
            assertions.push(assertion);
            if step % 4 == 3 {
                inputs.push(fixture.witness());
                expected_roots.push(fixture.root());
            }
        }
        inputs.insert(1, inputs[2].clone());
        expected_roots.insert(1, expected_roots[2]);
        // A non-palindromic tail: the previous inputs[0] tail made the root
        // sequence a palindrome, so order-sensitive root bookkeeping bugs
        // were invisible to the roots assertion below.
        inputs.push(inputs[1].clone());
        expected_roots.push(expected_roots[1]);
        // The importer must preserve each witness's commitment root in
        // input order — bind its root bookkeeping to the witnesses' own
        // commitments before the traces are even built.
        let imported = session_from_witnesses(inputs).unwrap();
        prop_assert_eq!(imported.roots(), &expected_roots);
        imported.finish().check();
    }
}

#[test]
fn exponentially_shared_graph_is_imported_without_expansion() {
    let mut fixture = WitnessFixture::new();
    let mut root = TRUE_DIGEST;
    for _ in 0..2048 {
        root = fixture.register(Node::and(root, root)).unwrap();
    }
    let witness = fixture.open(root);
    let traces = session_from_witnesses(vec![witness.clone(), witness]).unwrap().finish();
    traces.check();
}

#[test]
fn malformed_semantics_are_located_before_session_operations() {
    let mut fixture = WitnessFixture::new();
    let one = uint(&mut fixture, UintDomain::U256, 1);
    let two = uint(&mut fixture, UintDomain::U256, 2);
    let field_one = uint(&mut fixture, UintDomain::K1Base, 1);
    let false_eq = uint_eq(&mut fixture, one, two);
    let wrong_domain = fixture
        .register(
            Node::join(UintPrecompile::op_frame(UintPrecompile::ADD_OP_ID), one, field_one)
                .unwrap(),
        )
        .unwrap();
    let bad_limb = fixture
        .register(
            Node::value(
                UintPrecompile::value_frame(UintDomain::U256),
                [Felt::new_unchecked(u32::MAX as u64 + 1); 8],
            )
            .unwrap(),
        )
        .unwrap();
    let long_uint = fixture
        .register(
            Node::try_data(UintPrecompile::value_frame(UintDomain::U256), vec![[Felt::ZERO; 8]; 2])
                .unwrap(),
        )
        .unwrap();
    let unknown = fixture
        .register(
            Node::value(
                EidosFrame::new(
                    DomainTag::new(
                        namespace::MIDEN_ECOSYSTEM,
                        u16::MAX,
                        DomainVersion::numbered(77),
                    ),
                    [0; 3],
                ),
                [Felt::ZERO; 8],
            )
            .unwrap(),
        )
        .unwrap();
    let wrong_shape = fixture
        .register(
            Node::value(UintPrecompile::op_frame(UintPrecompile::ADD_OP_ID), [Felt::ZERO; 8])
                .unwrap(),
        )
        .unwrap();
    let off_curve = fixture
        .register(CurvePrecompile::affine_node_from_digests(
            CurveId::Secp256k1,
            field_one,
            field_one,
        ))
        .unwrap();
    let modulus = fixture
        .register(
            Node::value(
                UintPrecompile::value_frame(UintDomain::K1Base),
                miden_precompiles::K1Base::MODULUS.map(Felt::from_u32),
            )
            .unwrap(),
        )
        .unwrap();
    let above_modulus = fixture
        .register(
            Node::value(
                UintPrecompile::value_frame(UintDomain::K1Base),
                [Felt::from_u32(u32::MAX); 8],
            )
            .unwrap(),
        )
        .unwrap();
    let curve = CurveId::Secp256k1;
    let incomplete_infinity = fixture
        .register(CurvePrecompile::affine_node_from_digests(curve, TRUE_DIGEST, field_one))
        .unwrap();
    let wrong_coordinate_domain = fixture
        .register(CurvePrecompile::affine_node_from_digests(curve, one, one))
        .unwrap();
    let generator = fixture.register(CurvePrecompile::generator_node(curve)).unwrap();
    let identity = fixture.register(CurvePrecompile::identity_node(curve)).unwrap();
    let false_point_eq = fixture
        .register(
            Node::join(CurvePrecompile::op_frame(CurvePrecompile::EQ_OP_ID), generator, identity)
                .unwrap(),
        )
        .unwrap();
    let wrong_scalar_domain = fixture
        .register(
            Node::try_pair_list(CurvePrecompile::msm_frame(1), vec![(generator, field_one)])
                .unwrap(),
        )
        .unwrap();
    let chunks = fixture.register(Node::chunks_from_bytes(b"abc")).unwrap();
    let false_hash = fixture.register(Keccak256Precompile::assert_node(3, chunks, chunks)).unwrap();
    // All remain structurally valid: hash length and byte packing are importer semantics.
    let short_hash_input =
        fixture.register(Keccak256Precompile::assert_node(33, chunks, chunks)).unwrap();
    let nonzero_hash_padding =
        fixture.register(Keccak256Precompile::assert_node(2, chunks, chunks)).unwrap();
    let wide_chunks = fixture
        .register(Node::chunks(vec![[Felt::new(u32::MAX as u64 + 1).unwrap(); 8]]).unwrap())
        .unwrap();
    let wide_hash_limb = fixture
        .register(Keccak256Precompile::assert_node(32, wide_chunks, chunks))
        .unwrap();
    let long_chunks = fixture.register(Node::chunks_from_bytes(&[0; 64])).unwrap();
    let long_hash_output = fixture
        .register(Keccak256Precompile::assert_node(3, chunks, long_chunks))
        .unwrap();
    let (valid, _) = shared_witnesses();
    for root in [
        false_eq,
        wrong_domain,
        off_curve,
        false_hash,
        incomplete_infinity,
        wrong_coordinate_domain,
        false_point_eq,
        wrong_scalar_domain,
    ] {
        let error = session_from_witnesses(vec![valid.clone(), fixture.open(root)]).err().unwrap();
        assert!(
            matches!(
                error,
                PrecompileProvingError::Input(SessionInputError::Invalid {
                    location: WitnessLocation::Entry { witness: 1, .. },
                    ..
                })
            ),
            "{error}"
        );
    }
    for root in [unknown, wrong_shape, long_uint] {
        let error = session_from_witnesses(vec![valid.clone(), fixture.open(root)]).err().unwrap();
        assert!(
            matches!(
                error,
                PrecompileProvingError::Input(SessionInputError::Preparation { witness: 1, .. })
            ),
            "{error}"
        );
    }
    for (root, expected_reason) in [
        (bad_limb, "invalid uint value for its domain"),
        (modulus, "invalid uint value for its domain"),
        (above_modulus, "invalid uint value for its domain"),
        (short_hash_input, "malformed hash input chunks"),
        (nonzero_hash_padding, "malformed hash input chunks"),
        (wide_hash_limb, "malformed hash input chunks"),
        (long_hash_output, "malformed expected hash chunks"),
    ] {
        let error = session_from_witnesses(vec![valid.clone(), fixture.open(root)]).err().unwrap();
        assert!(
            matches!(
                error,
                PrecompileProvingError::Input(SessionInputError::Invalid {
                    location: WitnessLocation::Entry { witness: 1, .. },
                    reason,
                }) if reason == expected_reason
            ),
            "{error}"
        );
    }
    let hash = keccak(&mut fixture, b"abc");
    for root in [one, chunks, hash] {
        let error = session_from_witnesses(vec![fixture.open(root)]).err().unwrap();
        assert!(
            matches!(
                error,
                PrecompileProvingError::Input(SessionInputError::Invalid {
                    location: WitnessLocation::Root { witness: 0 },
                    ..
                })
            ),
            "{error}"
        );
    }
}

#[test]
fn logical_limits_apply_independently_to_repeated_inputs() {
    let (a, _) = shared_witnesses();
    assert!(matches!(
        session_from_witnesses(Vec::new()),
        Err(PrecompileProvingError::Input(SessionInputError::Empty))
    ));
    let elements = prepare(a.clone()).work().elements();
    let limits =
        miden_precompiles::default_verification_precompile_limits().with_max_elements(elements);
    assert!(import_witnesses(vec![a.clone()], &limits).is_ok());
    assert!(import_witnesses(vec![a; MAX_PRECOMPILE_ROOTS], &limits).is_ok());
    let malformed = PrecompileWitness::from_entries(vec![]).unwrap();
    assert!(matches!(
        crate::prover::prove_precompiles(
            vec![malformed; MAX_PRECOMPILE_ROOTS + 1],
            HashFunction::Blake3_256
        ),
        Err(PrecompileProvingError::BatchTooLarge { witnesses: 129, max: 128 })
    ));

    let too_small = limits.with_max_elements(elements - 1);
    assert!(matches!(
        import_witnesses(vec![shared_witnesses().0], &too_small),
        Err(PrecompileProvingError::Input(SessionInputError::Preparation { witness: 0, .. }))
    ));
}

#[test]
fn preparation_and_root_binding_precede_semantic_import() {
    let mut fixture = WitnessFixture::new();
    let one = uint(&mut fixture, UintDomain::U256, 1);
    let two = uint(&mut fixture, UintDomain::U256, 2);
    let false_claim = uint_eq(&mut fixture, one, two);
    let false_witness = fixture.open(false_claim);
    let (valid, _) = shared_witnesses();
    let limits = miden_precompiles::default_verification_precompile_limits();
    let limited = limits
        .clone()
        .with_max_elements(prepare(false_witness.clone()).work().elements());
    for (second, policy) in [
        (PrecompileWitness::from_entries(vec![]).unwrap(), &limits),
        (valid.clone(), &limited),
    ] {
        let error = import_witnesses(vec![false_witness.clone(), second], policy).err().unwrap();
        assert!(matches!(
            error,
            PrecompileProvingError::Input(SessionInputError::Preparation { witness: 1, .. })
        ));
    }
    let error = import_witnesses_with_roots(
        vec![false_witness, valid],
        &limits,
        Some(&[false_claim, TRUE_DIGEST]),
        crate::prover::DEFAULT_MAX_PRECOMPILE_PROVER_MEMORY_BYTES,
    )
    .err()
    .unwrap();
    assert!(matches!(
        error,
        PrecompileProvingError::Input(SessionInputError::RootMismatch { witness: 1, .. })
    ));
}

#[test]
fn capacity_is_checked_before_preparing_a_witness() {
    // This nonempty witness would fail preparation. A zero capacity must reject it before
    // preparation allocates the hydrated graph, index map, and traversal scratch.
    let witness = PrecompileWitness::from_entries(vec![PrecompileWitnessEntry::Join {
        frame: miden_core::deferred::DEFERRED_AND_FRAME,
        lhs: 1,
        rhs: 0,
    }])
    .unwrap();
    let error =
        crate::prover::prove_precompiles_with_budget(vec![witness], HashFunction::Blake3_256, 0)
            .unwrap_err();
    assert!(matches!(error, PrecompileProvingError::MemoryBudgetExceeded { .. }), "{error}");
}

/// Returns the running reservation reported by an early capacity rejection.
fn reserved_at_rejection(error: PrecompileProvingError) -> u64 {
    match error {
        PrecompileProvingError::MemoryBudgetExceeded { estimated_bytes, .. } => estimated_bytes,
        error => panic!("expected a capacity rejection, got {error}"),
    }
}

/// Preparation, Session creation, and every node's fixed recording allowance, excluding
/// variable hash and MSM demand.
fn fixed_import_bytes(witness: &PrecompileWitness) -> u64 {
    capacity::preparation_bytes(witness).unwrap()
        + SESSION_BYTES
        + witness.entries().len() as u64 * IMPORT_BYTES_PER_NODE
}

#[test]
fn preparation_capacity_counts_repeated_inputs_before_a_later_invalid_witness() {
    let witness = PrecompileWitness::from_entries(vec![PrecompileWitnessEntry::Join {
        frame: miden_core::deferred::DEFERRED_AND_FRAME,
        lhs: 0,
        rhs: 0,
    }])
    .unwrap();
    // Every repetition is prepared and retained, so a budget for two copies must reject the
    // third before the invalid final witness is reached.
    let prepared = capacity::preparation_bytes(&witness).unwrap();
    let mut witnesses = vec![witness; MAX_PRECOMPILE_ROOTS - 1];
    witnesses.push(PrecompileWitness::from_entries(vec![]).unwrap());
    let error = crate::prover::prove_precompiles_with_budget(
        witnesses,
        HashFunction::Blake3_256,
        2 * prepared,
    )
    .unwrap_err();
    assert_eq!(reserved_at_rejection(error), 3 * prepared);
}

#[test]
fn import_capacity_is_checked_before_semantic_evaluation() {
    let mut fixture = WitnessFixture::new();
    let one = uint(&mut fixture, UintDomain::U256, 1);
    let two = uint(&mut fixture, UintDomain::U256, 2);
    let false_claim = uint_eq(&mut fixture, one, two);
    let witness = fixture.open(false_claim);
    // Both values fit. Recording the false equality must be rejected before evaluating it.
    let budget = fixed_import_bytes(&witness) - IMPORT_BYTES_PER_NODE;
    let error = crate::prover::prove_precompiles_with_budget(
        vec![witness],
        HashFunction::Blake3_256,
        budget,
    )
    .unwrap_err();
    assert_eq!(reserved_at_rejection(error), budget + IMPORT_BYTES_PER_NODE);
}

#[test]
fn import_capacity_reserves_hash_expansion_before_evaluation() {
    let mut fixture = WitnessFixture::new();
    let input = fixture.register(Node::chunks_from_bytes(&vec![0; 64 * 1024])).unwrap();
    let expected = fixture.register(Node::chunks_from_bytes(&[0; 32])).unwrap();
    let claim = fixture
        .register(Keccak256Precompile::assert_node(64 * 1024, input, expected))
        .unwrap();
    let witness = fixture.open(claim);
    // Every fixed allowance fits, but recording this hash's input would exceed the budget. It
    // must be rejected before evaluating the deliberately false assertion and recording its
    // permutations.
    let budget = fixed_import_bytes(&witness);
    let error = crate::prover::prove_precompiles_with_budget(
        vec![witness],
        HashFunction::Blake3_256,
        budget,
    )
    .unwrap_err();
    assert!(reserved_at_rejection(error) > budget);
}

#[test]
fn import_capacity_reserves_fips202_permutations_before_evaluation() {
    use miden_precompiles::fips202::Fips202Request::{Sha3_512, Shake256};

    // At 72 bytes SHA3-512 needs a second permutation for padding. SHAKE256 still needs
    // one. Each permutation costs 136 * 192 bytes, regardless of the hash's rate.
    for (request, extra, reason) in [
        (Sha3_512 { input: 71 }, 26_112, "false SHA3-512 assertion"),
        (Sha3_512 { input: 72 }, 52_224, "false SHA3-512 assertion"),
        (Shake256 { input: 72, output: 64 }, 26_112, "false SHAKE256 assertion"),
    ] {
        let mut fixture = WitnessFixture::new();
        // Three chunks hold the input. Two zero chunks claim a false digest.
        let claim = Node::try_data(request.frame(), [[Felt::ZERO; 8]; 5]).unwrap();
        let root = fixture.register(claim).unwrap();
        let witness = fixture.open(root);
        let total = fixed_import_bytes(&witness) + extra;
        let error_at = |budget| {
            crate::prover::prove_precompiles_with_budget(
                vec![witness.clone()],
                HashFunction::Blake3_256,
                budget,
            )
            .unwrap_err()
        };
        assert_eq!(reserved_at_rejection(error_at(total - 1)), total, "{request:?}");
        match error_at(total) {
            PrecompileProvingError::Input(SessionInputError::Invalid {
                reason: actual, ..
            }) => {
                assert_eq!(actual, reason, "{request:?}");
            },
            error => panic!("{request:?}: expected {reason}, got {error}"),
        }
    }
}

#[test]
fn import_capacity_reserves_msm_expansion_before_evaluation() {
    let mut fixture = WitnessFixture::new();
    let generator = fixture.register(CurvePrecompile::generator_node(CurveId::Secp256k1)).unwrap();
    // A base-field scalar passes preparation, but is invalid for MSM import. Capacity must be
    // reserved before lowering a potentially large pair list, including repeated terms.
    let scalar = uint(&mut fixture, UintDomain::K1Base, 1);
    let msm = fixture
        .register(
            Node::try_pair_list(CurvePrecompile::msm_frame(32), vec![(generator, scalar); 32])
                .unwrap(),
        )
        .unwrap();
    let witness = fixture.open(msm);
    let budget = fixed_import_bytes(&witness);
    let error = crate::prover::prove_precompiles_with_budget(
        vec![witness],
        HashFunction::Blake3_256,
        budget,
    )
    .unwrap_err();
    assert!(reserved_at_rejection(error) > budget);
}

#[test]
fn preparation_errors_still_precede_import_capacity_errors() {
    let mut fixture = WitnessFixture::new();
    let one = uint(&mut fixture, UintDomain::U256, 1);
    let two = uint(&mut fixture, UintDomain::U256, 2);
    let false_claim = uint_eq(&mut fixture, one, two);
    let limits = miden_precompiles::default_verification_precompile_limits();
    // Each budget admits exactly the prepared graphs, but cannot reserve a Session. A later
    // preparation/root-binding failure must still be reported before attempting import.
    let prepared = |witnesses: &[PrecompileWitness]| -> u64 {
        witnesses
            .iter()
            .map(|witness| capacity::preparation_bytes(witness).unwrap())
            .sum()
    };
    let witnesses =
        vec![fixture.open(false_claim), PrecompileWitness::from_entries(vec![]).unwrap()];
    let budget = prepared(&witnesses);
    let error = crate::prover::deferred::session::prove(
        witnesses,
        HashFunction::Blake3_256,
        &limits,
        None,
        budget,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        PrecompileProvingError::Input(SessionInputError::Preparation { witness: 1, .. })
    ));
    let witnesses = vec![fixture.open(false_claim), fixture.open(false_claim)];
    let budget = prepared(&witnesses);
    let error = crate::prover::deferred::session::prove(
        witnesses,
        HashFunction::Blake3_256,
        &limits,
        Some(&[false_claim, TRUE_DIGEST]),
        budget,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        PrecompileProvingError::Input(SessionInputError::RootMismatch { witness: 1, .. })
    ));
}

#[test]
fn import_capacity_accumulates_across_independent_witnesses() {
    let mut fixture = WitnessFixture::new();
    let witnesses: Vec<_> = [1, 2]
        .map(|value| {
            let value = uint(&mut fixture, UintDomain::U256, value);
            let claim = uint_eq(&mut fixture, value, value);
            fixture.open(claim)
        })
        .into();
    let limits = miden_precompiles::default_verification_precompile_limits();
    // Each witness records two unshared nodes. The budget fits both prepared graphs and one
    // witness's nodes, so the second witness's nodes must add to the first witness's reservation.
    let prepared: u64 = witnesses
        .iter()
        .map(|witness| capacity::preparation_bytes(witness).unwrap())
        .sum();
    let budget = prepared + SESSION_BYTES + 2 * IMPORT_BYTES_PER_NODE;
    for witness in &witnesses {
        import_witnesses_with_roots(vec![witness.clone()], &limits, None, budget).unwrap();
    }
    let error = import_witnesses_with_roots(witnesses, &limits, None, budget).err().unwrap();
    assert_eq!(reserved_at_rejection(error), budget + IMPORT_BYTES_PER_NODE);
}

#[test]
fn import_capacity_reuses_shared_nodes_but_charges_aggregate_folds() {
    let witness = PrecompileWitness::from_entries(vec![PrecompileWitnessEntry::Join {
        frame: miden_core::deferred::DEFERRED_AND_FRAME,
        lhs: 0,
        rhs: 0,
    }])
    .unwrap();
    let limits = miden_precompiles::default_verification_precompile_limits();
    // Every repetition is prepared, but its AND node is recorded once. Each later root records
    // an aggregate fold, so the batch needs one node allowance per witness.
    let roots = MAX_PRECOMPILE_ROOTS as u64;
    let required = SESSION_BYTES
        + roots * (capacity::preparation_bytes(&witness).unwrap() + IMPORT_BYTES_PER_NODE);
    let witnesses = vec![witness; MAX_PRECOMPILE_ROOTS];
    let imported = import_witnesses_with_roots(witnesses.clone(), &limits, None, required).unwrap();
    assert_eq!(imported.roots().len(), MAX_PRECOMPILE_ROOTS);
    imported.finish().check();
    let error = import_witnesses_with_roots(witnesses, &limits, None, required - 1)
        .err()
        .unwrap();
    assert_eq!(reserved_at_rejection(error), required);
}

#[test]
fn import_reservations_fit_the_trace_estimate_of_admitted_batches() {
    // Reservations overestimate Session allocation, but must not reject an admitted batch whose
    // modelled proving peak fits the same budget. These batches use the densest admitted uint
    // lowering and the 32-term joint MSM ladder, whose trace cost per reserved byte is lowest.
    let limits = miden_precompiles::default_verification_precompile_limits();
    let uint_chain = |start: u32| {
        let mut fixture = WitnessFixture::new();
        let step = uint(&mut fixture, UintDomain::U256, start + 1);
        let mut acc = uint(&mut fixture, UintDomain::U256, start);
        // Two values, these multiplications, and the final equality use the whole uint limit.
        for _ in 0..4_093 {
            acc = fixture
                .register(
                    Node::join(UintPrecompile::op_frame(UintPrecompile::MUL_OP_ID), acc, step)
                        .unwrap(),
                )
                .unwrap();
        }
        let claim = uint_eq(&mut fixture, acc, acc);
        fixture.open(claim)
    };
    let msms = |witness: u8| {
        let curve = CurveId::Ed25519;
        let mut fixture = WitnessFixture::new();
        let add = CurvePrecompile::op_frame(CurvePrecompile::ADD_OP_ID);
        let eq = CurvePrecompile::op_frame(CurvePrecompile::EQ_OP_ID);
        let generator = fixture.register(CurvePrecompile::generator_node(curve)).unwrap();
        // Distinct bases per witness keep wNAF tables and ladders unshared across the batch.
        let mut base = generator;
        let mut bases = Vec::new();
        for _ in 0..32 * (usize::from(witness) + 1) {
            base = fixture.register(Node::join(add, base, generator).unwrap()).unwrap();
            bases.push(base);
        }
        // Eight full-width MSMs use the whole per-witness MSM term limit.
        for msm in 0..8u8 {
            let pairs: Vec<_> = bases[bases.len() - 32..]
                .iter()
                .zip(0u8..)
                .map(|(&base, term)| {
                    let mut limbs = keccak_oracle(&[witness, msm, term]).to_u32s();
                    limbs[7] &= 0x0fff_ffff;
                    let scalar = fixture
                        .register(UintPrecompile::value_node(curve.scalar_domain(), limbs))
                        .unwrap();
                    (base, scalar)
                })
                .collect();
            let msm = fixture
                .register(Node::try_pair_list(CurvePrecompile::msm_frame(32), pairs).unwrap())
                .unwrap();
            let claim = fixture.register(Node::join(eq, msm, msm).unwrap()).unwrap();
            fixture.log_statement(claim).unwrap();
        }
        fixture.witness()
    };
    let batches: [Vec<PrecompileWitness>; 2] =
        [(0..4).map(|w| uint_chain(10 * w + 7)).collect(), (0..4).map(msms).collect()];
    for witnesses in batches {
        let heights = import_witnesses_with_roots(witnesses.clone(), &limits, None, u64::MAX)
            .unwrap()
            .trace_heights()
            .unwrap();
        let peak = memory::prover_peak_bytes::<Felt, QuadFelt, _>(
            &ChipletMultiAir::new(),
            &heights,
            &precompile_pcs_params(),
        )
        .unwrap();
        import_witnesses_with_roots(witnesses, &limits, None, peak).unwrap();
    }
}

#[test]
fn distinct_hash_claims_count_shared_payload_demand() {
    let mut fixture = WitnessFixture::new();
    // These lengths share one zero-padded input chunk but commit to distinct hash claims.
    for length in [1, 7, 31] {
        let hash = keccak(&mut fixture, &[0; 32][..length]);
        fixture.log_statement(hash).unwrap();
    }
    let witness = fixture.witness();
    let demand = 1u64 + 7 + 31;
    let rejected = miden_precompiles::default_verification_precompile_limits().with_class(
        HASH_WORK,
        WorkLimit {
            max_count: u64::MAX,
            max_total_size: demand - 1,
            max_size: u32::MAX,
        },
    );
    let mut entries = witness.entries().to_vec();
    entries.push(PrecompileWitnessEntry::Data {
        frame: EidosFrame::new(
            DomainTag::new(namespace::MIDEN_ECOSYSTEM, u16::MAX, DomainVersion::numbered(77)),
            [0; 3],
        ),
        chunks: vec![[Felt::ZERO; 8]],
    });
    let later_invalid = PrecompileWitness::from_entries(entries).unwrap();
    assert!(matches!(
        import_witnesses(vec![later_invalid], &rejected),
        Err(PrecompileProvingError::Input(SessionInputError::Preparation {
            witness: 0,
            source: PreparationError::Precompile(PrecompileError::Limit(
                PrecompileLimitError::TotalSize { class, .. }
            )),
        })) if class == HASH_WORK
    ));
    let admitted = miden_precompiles::default_verification_precompile_limits().with_class(
        HASH_WORK,
        WorkLimit {
            max_count: u64::MAX,
            max_total_size: demand,
            max_size: u32::MAX,
        },
    );
    import_witnesses(vec![witness], &admitted).unwrap().finish().check();
}

#[test]
fn default_hash_limits_bound_individual_input_and_shared_class_totals() {
    use PrecompileLimitError::{Count, ItemSize, TotalSize};
    use miden_crypto::hash::sha2::Sha512;
    use miden_precompiles::Sha512Precompile;

    for (count, bytes, expected_error) in [
        (2, 128 * 1024, None),
        (
            3,
            128 * 1024,
            Some(TotalSize {
                class: HASH_WORK,
                actual: 384 * 1024,
                max: 256 * 1024,
            }),
        ),
        (
            1,
            128 * 1024 + 1,
            Some(ItemSize {
                class: HASH_WORK,
                actual: 128 * 1024 + 1,
                max: 128 * 1024,
            }),
        ),
        (256, 4, None),
        (257, 4, Some(Count { class: HASH_WORK, actual: 257, max: 256 })),
    ] {
        let mut fixture = WitnessFixture::new();
        for index in 0..count {
            let mut input = vec![0; bytes];
            input[..4].copy_from_slice(&(index as u32).to_le_bytes());
            // Keccak and SHA-512 share one budget despite their different proving relations.
            let claim = if index % 2 == 0 {
                keccak(&mut fixture, &input)
            } else {
                let preimage = fixture.register(Node::chunks_from_bytes(&input)).unwrap();
                let digest: [u8; 64] = Sha512::hash(&input).into();
                let expected = fixture.register(Node::chunks_from_bytes(&digest)).unwrap();
                fixture
                    .register(Sha512Precompile::assert_node(bytes as u32, preimage, expected))
                    .unwrap()
            };
            fixture.log_statement(claim).unwrap();
        }
        let witness = fixture.witness();
        let result = witness.clone().prepare(
            Arc::new(miden_precompiles::registry()),
            &miden_precompiles::default_verification_precompile_limits(),
        );
        match expected_error {
            None => {
                let prepared = result.unwrap();
                let work = prepared.work().class(&HASH_WORK).unwrap();
                assert_eq!(work.count(), count as u64);
                assert_eq!(work.total_size(), (count * bytes) as u64);
            },
            Some(expected) => {
                assert!(
                    matches!(
                        result,
                        Err(PreparationError::Precompile(PrecompileError::Limit(actual)))
                            if actual == expected
                    ),
                    "unexpected admission result for {count} hashes of {bytes} bytes",
                );
                if matches!(expected, ItemSize { .. }) {
                    // Raising only the item allowance admits this supported input, independently
                    // for every repeated witness, while preserving the class total allowance.
                    let limits = miden_precompiles::default_verification_precompile_limits()
                        .with_class(
                            HASH_WORK,
                            WorkLimit {
                                max_count: 256,
                                max_total_size: 256 * 1024,
                                max_size: bytes as u32,
                            },
                        );
                    import_witnesses(vec![witness.clone(), witness], &limits).unwrap();
                    let second = keccak(&mut fixture, &vec![1; bytes]);
                    fixture.log_statement(second).unwrap();
                    assert!(matches!(
                        fixture.witness().prepare(Arc::new(miden_precompiles::registry()), &limits),
                        Err(PreparationError::Precompile(PrecompileError::Limit(TotalSize {
                            class,
                            actual,
                            max: 262_144,
                        }))) if class == HASH_WORK && actual == 2 * bytes as u64
                    ));
                }
            },
        }
    }
}

#[test]
fn default_msm_limits_charge_zero_scalars_and_repeated_bases() {
    use PrecompileLimitError::{Count, ItemSize, TotalSize};

    for (count, terms, expected_error) in [
        (64, 4, None),
        (65, 4, Some(Count { class: MSM_WORK, actual: 65, max: 64 })),
        (8, 32, None),
        (9, 32, Some(TotalSize { class: MSM_WORK, actual: 288, max: 256 })),
        (1, 33, Some(ItemSize { class: MSM_WORK, actual: 33, max: 32 })),
    ] {
        let mut fixture = WitnessFixture::new();
        let generator =
            fixture.register(CurvePrecompile::generator_node(CurveId::Secp256k1)).unwrap();
        let zero = uint(&mut fixture, UintDomain::K1Scalar, 0);
        let one = uint(&mut fixture, UintDomain::K1Scalar, 1);
        let mut current = generator;
        for _ in 0..count {
            // Nested declarations stay distinct while zero terms and repeated bases preserve
            // the generator as the result, keeping each subsequent MSM base valid.
            let mut pairs = vec![(current, zero); terms];
            pairs[terms - 1] = (current, one);
            current = fixture
                .register(
                    Node::try_pair_list(CurvePrecompile::msm_frame(terms as u32), pairs).unwrap(),
                )
                .unwrap();
        }
        let result = fixture.open(current).prepare(
            Arc::new(miden_precompiles::registry()),
            &miden_precompiles::default_verification_precompile_limits(),
        );
        match expected_error {
            None => {
                let prepared = result.unwrap();
                let work = prepared.work().class(&MSM_WORK).unwrap();
                assert_eq!(work.count(), count as u64);
                assert_eq!(work.total_size(), (count * terms) as u64);
            },
            Some(expected) => assert!(
                matches!(
                    result,
                    Err(PreparationError::Precompile(PrecompileError::Limit(actual)))
                        if actual == expected
                ),
                "unexpected admission result for {count} MSMs of {terms} terms",
            ),
        }
    }
}

#[test]
fn msm_payload_shape_and_declared_arity_are_prepared_before_import() {
    use miden_precompiles::CurveId;

    let mut fixture = WitnessFixture::new();
    let scalar = uint(&mut fixture, UintDomain::K1Scalar, 1);
    let generator = fixture.register(CurvePrecompile::generator_node(CurveId::Secp256k1)).unwrap();
    let msm = fixture
        .register(
            Node::try_pair_list(CurvePrecompile::msm_frame(1), vec![(generator, scalar)]).unwrap(),
        )
        .unwrap();
    let eq = fixture
        .register(
            Node::join(CurvePrecompile::op_frame(CurvePrecompile::EQ_OP_ID), msm, generator)
                .unwrap(),
        )
        .unwrap();
    fixture.log_statement(eq).unwrap();
    let valid = fixture.witness();
    let entries = valid.entries().to_vec();
    let changed = entries
        .iter()
        .position(|entry| matches!(entry, PrecompileWitnessEntry::PairList { .. }))
        .unwrap();
    let PrecompileWitnessEntry::PairList { frame, pairs } = &entries[changed] else {
        unreachable!()
    };
    let (lhs, rhs) = pairs[0];
    for malformed_entry in [
        // A one-pair MSM and Join hash the same payload, but only PairList is admissible.
        PrecompileWitnessEntry::Join { frame: *frame, lhs, rhs },
        // The declared number of pairs is part of the Eidos frame and must match the payload.
        PrecompileWitnessEntry::PairList {
            frame: CurvePrecompile::msm_frame(2),
            pairs: pairs.clone(),
        },
    ] {
        let mut malformed_entries = entries.clone();
        malformed_entries[changed] = malformed_entry;
        let malformed = PrecompileWitness::from_entries(malformed_entries).unwrap();
        let error = session_from_witnesses(vec![valid.clone(), malformed]).err().unwrap();
        assert!(matches!(
            error,
            PrecompileProvingError::Input(SessionInputError::Preparation { witness: 1, .. })
        ));
    }
}

#[test]
fn msm_limits_are_per_node_and_per_witness() {
    use miden_precompiles::CurveId;

    let mut fixture = WitnessFixture::new();
    let generator = fixture.register(CurvePrecompile::generator_node(CurveId::Secp256k1)).unwrap();
    let zero = uint(&mut fixture, UintDomain::K1Scalar, 0);
    let mut inputs = Vec::new();
    for count in [1, 2, 4_097] {
        let msm = fixture
            .register(
                Node::try_pair_list(
                    CurvePrecompile::msm_frame(u32::try_from(count).expect("count fits u32")),
                    vec![(generator, zero); count],
                )
                .unwrap(),
            )
            .unwrap();
        let identity =
            fixture.register(CurvePrecompile::identity_node(CurveId::Secp256k1)).unwrap();
        let eq = fixture
            .register(
                Node::join(CurvePrecompile::op_frame(CurvePrecompile::EQ_OP_ID), msm, identity)
                    .unwrap(),
            )
            .unwrap();
        inputs.push(fixture.open(eq));
        if count <= 2 {
            fixture.log_statement(eq).unwrap();
        }
    }
    let per_claim = miden_precompiles::default_verification_precompile_limits().with_class(
        MSM_WORK,
        WorkLimit {
            max_count: u64::MAX,
            max_total_size: u64::MAX,
            max_size: 1,
        },
    );
    assert!(matches!(
        import_witnesses(vec![inputs[1].clone()], &per_claim),
        Err(PrecompileProvingError::Input(SessionInputError::Preparation {
            witness: 0,
            source: PreparationError::Precompile(PrecompileError::Limit(
                PrecompileLimitError::ItemSize { class, .. }
            )),
        })) if class == MSM_WORK
    ));
    let per_witness = miden_precompiles::default_verification_precompile_limits().with_class(
        MSM_WORK,
        WorkLimit {
            max_count: u64::MAX,
            max_total_size: 2,
            max_size: 2,
        },
    );
    assert!(matches!(
        import_witnesses(vec![fixture.witness()], &per_witness),
        Err(PrecompileProvingError::Input(SessionInputError::Preparation {
            witness: 0,
            source: PreparationError::Precompile(PrecompileError::Limit(
                PrecompileLimitError::TotalSize { class, .. }
            )),
        })) if class == MSM_WORK
    ));
    let above_old_ceiling = inputs.pop().unwrap();
    import_witnesses(
        vec![above_old_ceiling],
        &per_witness.clone().with_class(
            MSM_WORK,
            WorkLimit {
                max_count: 1,
                max_total_size: 4_097,
                max_size: 4_097,
            },
        ),
    )
    .unwrap();
    // Distinct and repeated witnesses are admitted independently even though their combined MSM
    // term count exceeds the per-witness total.
    import_witnesses(inputs.clone(), &per_witness).unwrap().finish().check();
    import_witnesses(vec![inputs[1].clone(), inputs[1].clone()], &per_witness)
        .unwrap()
        .finish()
        .check();
}
