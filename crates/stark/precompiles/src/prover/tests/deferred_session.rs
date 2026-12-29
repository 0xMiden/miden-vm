use alloc::{vec, vec::Vec};

use miden_core::{
    Felt,
    crypto::hash::{Keccak256, Sha256},
    deferred::{DEFERRED_AND_FRAME, Node, PrecompileWitness, TRUE_DIGEST},
    serde::{ByteWriter, Deserializable, Serializable},
};
use miden_crypto::hash::sha2::Sha512;
use miden_precompiles::{
    CurveId, CurvePoint, CurvePrecompile, Keccak256Precompile, MSM_WORK, Sha256Precompile,
    Sha512Precompile, UintDomain, UintPrecompile,
};

use crate::prover::{
    deferred::session::{import_witnesses, session_from_witnesses},
    math::{U256, from_hex, to_limbs32},
    session::SessionTraces,
    tests::batch_witness::WitnessFixture,
    transcript::eval::{COL_ACT, COL_IS_AND, COL_OUT_MULT},
};

fn state() -> WitnessFixture {
    WitnessFixture::new()
}

fn limbs(value: u32) -> [u32; 8] {
    let mut limbs = [0; 8];
    limbs[0] = value;
    limbs
}

#[test]
fn deferred_session_binds_full_sha512_digests_in_a_mixed_hash_session() {
    let mut state = state();
    // [1] and [1,0] share raw zero-padded CHUNKS but have different lengths/digests. Repeating
    // [1] exercises multiplicities, and 112 bytes requires a second SHA padding block.
    for input in [vec![1], vec![1, 0], vec![1], vec![0xa5; 112]] {
        let preimage = state.register(Node::chunks_from_bytes(&input)).unwrap();
        let expected = state
            .register(Node::chunks_from_bytes(Sha512::hash(&input).as_bytes()))
            .unwrap();
        let assertion = state
            .register(Sha512Precompile::assert_node(input.len() as u32, preimage, expected))
            .unwrap();
        state.log_statement(assertion).unwrap();
    }
    // Keccak must remain able to reuse the raw Eidos span without sharing SHA's block IDs.
    let preimage = state.register(Node::chunks_from_bytes(&[1])).unwrap();
    let expected = state
        .register(Node::chunks_from_bytes(Keccak256::hash(&[1]).as_bytes()))
        .unwrap();
    let assertion =
        state.register(Keccak256Precompile::assert_node(1, preimage, expected)).unwrap();
    state.log_statement(assertion).unwrap();
    // SHA-256 reuses the same raw span on its own chiplet.
    register_sha256_assertion(&mut state, &[1]);

    let imported = session_from_witnesses(vec![state.witness()])
        .expect("SHA-512 assertions must lower with their exact 64-byte expected digest");
    imported.finish().check();
}

fn register_sha256_assertion(state: &mut WitnessFixture, message: &[u8]) {
    let preimage = state.register(Node::chunks_from_bytes(message)).unwrap();
    let expected = state
        .register(Node::chunks_from_bytes(Sha256::hash(message).as_bytes()))
        .unwrap();
    let assertion = state
        .register(Sha256Precompile::assert_node(message.len() as u32, preimage, expected))
        .unwrap();
    state.log_statement(assertion).unwrap();
}

#[test]
fn deferred_session_proves_sha256_at_padding_boundaries_and_multiple_blocks() {
    let mut state = state();
    // 55 bytes is the longest single-block message; 56 and 63 push the length into a second
    // block; 64, 119 and 120 straddle the next block boundaries; 1000 bytes spans sixteen blocks.
    for len in [0usize, 55, 56, 63, 64, 119, 120, 1000] {
        let message: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        register_sha256_assertion(&mut state, &message);
    }
    check_wire_session(state);
}

#[test]
fn deferred_session_rejects_false_sha256_assertion() {
    let mut state = state();
    let message = b"abc";
    let preimage = state.register(Node::chunks_from_bytes(message)).unwrap();
    let mut wrong = <[u8; 32]>::from(Sha256::hash(message));
    wrong[0] ^= 1;
    let expected = state.register(Node::chunks_from_bytes(&wrong)).unwrap();
    let assertion = state.register(Sha256Precompile::assert_node(3, preimage, expected)).unwrap();
    state.log_statement(assertion).unwrap();

    let error = session_from_witnesses(vec![state.witness()]).err().unwrap();
    assert!(
        matches!(
            error,
            crate::prover::PrecompileProvingError::Input(
                crate::prover::SessionInputError::Invalid { reason: "false SHA-256 assertion", .. }
            )
        ),
        "deferred evaluation must reject a false SHA-256 claim: {error}"
    );
}

#[test]
fn deferred_session_rejects_false_and_malformed_sha3_512_claims() {
    use miden_precompiles::fips202::{Fips202Request, shake256};

    let frame = Fips202Request::Sha3_512 { input: 64 }.frame();
    let input: Vec<u8> = (0..64).collect();
    // hashlib.sha3_512(bytes(range(64))).hexdigest()
    let digest = miden_crypto::utils::hex_to_bytes::<64>(concat!(
        "0xcb29601efbee71f4dfbb7f1c2bdaeafdb212df6ae35f8bb1ee6c0a245b99f3f3",
        "5a82957567a30cfb01ae28b94c7223a62c5c786e8624b8faddcb913e3ab2ce71",
    ))
    .unwrap();
    let claim = |digest: &[u8]| {
        let node = Node::chunks_from_bytes(&[input.as_slice(), digest].concat());
        Node::try_data(frame, node.payload().as_chunks()).unwrap()
    };
    let valid = claim(&digest);
    let mut chunks = valid.payload().as_chunks().to_vec();
    session_from_witnesses(vec![hash_witness(valid)]).expect("the true digest is accepted");

    // Both operations admit these lengths. Check the operation and each digest chunk separately.
    assert_invalid_hash_claim(claim(&shake256(&input, 64)), "false SHA3-512 assertion");
    for byte in [0, 63] {
        let mut wrong = digest;
        wrong[byte] ^= 1;
        assert_invalid_hash_claim(claim(&wrong), "false SHA3-512 assertion");
    }

    // Truncating this limb to a u32 would recover the correct digest.
    chunks[3][7] += Felt::new_unchecked(1 << 32);
    assert_invalid_hash_claim(
        Node::try_data(frame, chunks).unwrap(),
        "malformed SHA3-512 assertion",
    );
}

#[test]
fn deferred_session_rejects_nonzero_sha3_512_input_padding() {
    use miden_precompiles::fips202::{Fips202Request, sha3_512};

    let input = [0x42; 71];
    let frame = Fips202Request::Sha3_512 { input: 71 }.frame();
    let mut payload = input.to_vec();
    payload.resize(96, 0);
    payload.extend(sha3_512(&input));
    let claim = |bytes: &[u8]| {
        let data = Node::chunks_from_bytes(bytes);
        Node::try_data(frame, data.payload().as_chunks()).unwrap()
    };
    session_from_witnesses(vec![hash_witness(claim(&payload))]).expect("zero padding is valid");

    payload[71] = 1;
    assert_invalid_hash_claim(claim(&payload), "malformed SHA3-512 assertion");
}

#[test]
fn deferred_session_shares_one_sha3_512_claim_between_two_and_nodes() {
    use miden_air_definitions::precompiles::hash::chunk_node_sponge::fips202;
    use miden_precompiles::fips202::{Fips202Request, sha3_512, shake256};

    use crate::prover::hash::keccak::sponge;

    let input = [0x5c; 64];
    let mut state = state();
    let mut register = |request: Fips202Request, output: &[u8]| {
        let segments = [Node::chunks_from_bytes(&input), Node::chunks_from_bytes(output)];
        let chunks =
            [segments[0].payload().as_chunks(), segments[1].payload().as_chunks()].concat();
        state
            .register(Node::try_data(request.frame(), chunks.as_slice()).unwrap())
            .unwrap()
    };
    let sha3 = register(Fips202Request::Sha3_512 { input: 64 }, &sha3_512(&input));
    let shake = register(Fips202Request::Shake256 { input: 64, output: 64 }, &shake256(&input, 64));
    // The root is AND(AND(AND(TRUE, sha3), shake), sha3).
    for claim in [sha3, shake, sha3] {
        state.log_statement(claim).unwrap();
    }
    let traces = session_from_witnesses(vec![state.witness()]).unwrap().finish();
    traces.check();

    // Each 64-byte claim takes one permutation, which is one 32-row period. The shared SHA3-512
    // claim therefore occupies one period, and its first row counts both consumers.
    let main = traces.mains()[0];
    let first_rows: Vec<_> = main
        .values
        .chunks_exact(main.width)
        .step_by(sponge::SPONGE_PERIOD)
        .filter(|row| row[sponge::COL_ACT] == Felt::ONE)
        .collect();
    assert_eq!(first_rows.len(), 2);
    let is_sha3_512 = |row: &[Felt]| row[sponge::COL_IS_SHA3_512] == Felt::ONE;
    assert_eq!(first_rows.iter().filter(|row| is_sha3_512(row)).count(), 1);
    for row in first_rows {
        let consumers = if is_sha3_512(row) { 2 } else { 1 };
        assert_eq!(row[fips202::COL_OFFSET + fips202::COL_MULT], Felt::from_u8(consumers));
    }
}

#[test]
fn deferred_session_rejects_false_and_malformed_shake256_claims() {
    use miden_precompiles::fips202::{shake256, shake256_frame};

    // An empty input and a one-byte output each occupy a full chunk.
    let input = [Felt::ZERO; 8];
    let mut output = [Felt::ZERO; 8];
    let byte = shake256(&[], 1)[0];
    output[0] = Felt::from(byte);
    let mut wrong_byte = output;
    wrong_byte[0] = Felt::from(byte ^ 1);
    let mut nonzero_padding = output;
    nonzero_padding[1] = Felt::ONE;

    for (output, expected_reason) in [
        (wrong_byte, "false SHAKE256 assertion"),
        (nonzero_padding, "malformed SHAKE256 assertion"),
    ] {
        let claim = Node::try_data(shake256_frame(0, 1), [input, output]).unwrap();
        assert_invalid_hash_claim(claim, expected_reason);
    }
}

fn hash_witness(claim: Node) -> PrecompileWitness {
    let mut state = state();
    let root = state.register(claim).unwrap();
    state.log_statement(root).unwrap();
    state.witness()
}

fn assert_invalid_hash_claim(claim: Node, expected_reason: &str) {
    let error = session_from_witnesses(vec![hash_witness(claim)]).err().unwrap();
    assert!(
        matches!(
            &error,
            crate::prover::PrecompileProvingError::Input(
                crate::prover::SessionInputError::Invalid { reason, .. }
            ) if *reason == expected_reason
        ),
        "expected {expected_reason}: {error}"
    );
}

#[test]
fn deferred_session_lowers_shared_uint_dag_from_wire() {
    let mut state = state();
    let zero = state
        .register(UintPrecompile::value_node(UintDomain::U256, limbs(0)))
        .expect("zero must register");
    let mut current = zero;
    // Only 24 operation nodes, but an uncached traversal expands over 16 million leaves.
    // Every expression evaluates to zero while retaining a distinct structural digest.
    for depth in 0..24 {
        let op = [UintPrecompile::ADD_OP_ID, UintPrecompile::SUB_OP_ID, UintPrecompile::MUL_OP_ID]
            [depth % 3];
        let node = Node::join(UintPrecompile::op_frame(op), current, current).unwrap();
        current = state.register(node).expect("shared uint expression must register");
    }
    let eq = Node::join(UintPrecompile::op_frame(UintPrecompile::EQ_OP_ID), current, zero).unwrap();
    let eq = state.register(eq).expect("equality must register");
    state.log_statement(eq).unwrap();
    state.log_statement(eq).unwrap();
    check_wire_session(state);
}

#[test]
fn deferred_session_lowers_shared_ec_dag_from_wire() {
    let mut state = state();
    let identity = state
        .register(CurvePrecompile::identity_node(CurveId::Secp256k1))
        .expect("identity must register");
    let mut current = identity;
    for depth in 0..24 {
        let op = [CurvePrecompile::ADD_OP_ID, CurvePrecompile::SUB_OP_ID][depth % 2];
        let node = Node::join(CurvePrecompile::op_frame(op), current, current).unwrap();
        current = state.register(node).expect("shared EC expression must register");
    }
    let eq = Node::join(CurvePrecompile::op_frame(CurvePrecompile::EQ_OP_ID), current, identity)
        .unwrap();
    let eq = state.register(eq).expect("equality must register");
    state.log_statement(eq).unwrap();
    state.log_statement(eq).unwrap();
    check_wire_session(state);
}

#[test]
fn deferred_session_lowers_exponential_and_dag_from_raw_wire() {
    for depth in [1_u32, 2, 4, 64] {
        // Start from untrusted bytes, not an in-memory state or private wire fields.
        let mut bytes = Vec::new();
        bytes.write_u8(PrecompileWitness::WIRE_VERSION);
        bytes.write_usize(depth as usize);
        for previous_index in 0..depth {
            bytes.write_u8(1); // Join entry
            DEFERRED_AND_FRAME.as_word().write_into(&mut bytes);
            bytes.write_u32(previous_index);
            bytes.write_u32(previous_index);
        }
        let witness = PrecompileWitness::read_from_bytes(&bytes).unwrap();
        assert_eq!(witness.to_bytes(), bytes);
        let traces = session_from_witnesses(vec![witness]).unwrap().finish();
        traces.check();
        let eval = traces.mains()[4];
        let rows = eval.values.chunks_exact(eval.width).collect::<Vec<_>>();
        assert_eq!(rows.iter().filter(|row| row[COL_ACT] == Felt::ONE).count(), depth as usize + 1);
        assert_eq!(rows.iter().filter(|row| row[COL_IS_AND] == Felt::ONE).count(), depth as usize);
        assert_eq!(rows[0][COL_OUT_MULT], Felt::ZERO);
        for row in rows.iter().skip(1).filter(|row| row[COL_ACT] == Felt::ONE) {
            assert_eq!(row[COL_OUT_MULT], Felt::from_u32(2));
        }
    }
}

fn check_wire_session(state: WitnessFixture) -> SessionTraces {
    let witness = state.witness();
    let witness =
        PrecompileWitness::read_from_bytes(&witness.to_bytes()).expect("witness must decode");
    let prepared = witness
        .clone()
        .prepare(
            alloc::sync::Arc::new(miden_precompiles::registry()),
            &miden_precompiles::default_verification_precompile_limits(),
        )
        .unwrap();
    assert_eq!(prepared.root(), state.root());
    let traces = session_from_witnesses(vec![witness]).expect("shared DAG must lower").finish();
    traces.check();
    traces
}

#[test]
fn deferred_session_lowers_uint_equality_assertion() {
    let mut state = state();
    let one = UintPrecompile::value_node(UintDomain::U256, limbs(1));
    let two = UintPrecompile::value_node(UintDomain::U256, limbs(2));
    let three = UintPrecompile::value_node(UintDomain::U256, limbs(3));

    state.register(one.clone()).expect("one must register");
    state.register(two.clone()).expect("two must register");
    state.register(three.clone()).expect("three must register");

    let sum =
        Node::join(UintPrecompile::op_frame(UintPrecompile::ADD_OP_ID), one.digest(), two.digest())
            .expect("frame is uint-owned");
    let sum = state.register(sum).expect("sum must register");
    let eq = Node::join(UintPrecompile::op_frame(UintPrecompile::EQ_OP_ID), three.digest(), sum)
        .expect("frame is uint-owned");
    let eq = state.register(eq).expect("equality must register");
    state.log_statement(eq).expect("equality must log");

    session_from_witnesses(vec![state.witness()])
        .expect("uint equality should lower into a session");
}

#[test]
fn deferred_session_lowers_curve_equality_assertion() {
    let mut state = state();
    let curve = CurveId::Secp256k1;
    let generator = CurvePrecompile::generator_node(curve);
    let identity = CurvePrecompile::identity_node(curve);

    state.register(identity.clone()).expect("identity must register");
    state.register(generator.clone()).expect("generator must register");

    let sum = Node::join(
        CurvePrecompile::op_frame(CurvePrecompile::ADD_OP_ID),
        identity.digest(),
        generator.digest(),
    )
    .expect("frame is curve-owned");
    let sum = state.register(sum).expect("sum must register");
    let eq =
        Node::join(CurvePrecompile::op_frame(CurvePrecompile::EQ_OP_ID), generator.digest(), sum)
            .expect("frame is curve-owned");
    let eq = state.register(eq).expect("equality must register");
    state.log_statement(eq).expect("equality must log");

    session_from_witnesses(vec![state.witness()])
        .expect("curve equality should lower into a session");
}

fn register_curve_equality(state: &mut WitnessFixture, lhs: Node, rhs: Node) {
    let lhs = state.register(lhs).expect("lhs must register");
    let rhs = state.register(rhs).expect("rhs must register");
    let eq = Node::join(CurvePrecompile::op_frame(CurvePrecompile::EQ_OP_ID), lhs, rhs)
        .expect("frame is curve-owned");
    let eq = state.register(eq).expect("equality must register");
    state.log_statement(eq).expect("equality must log");
}

fn curve_msm_node(pairs: Vec<(Node, Node)>) -> Node {
    let n_pairs = u32::try_from(pairs.len()).expect("test MSM pair count fits in u32");
    let pairs = pairs.into_iter().map(|(point, scalar)| (point.digest(), scalar.digest()));
    let pairs = pairs.collect::<Vec<_>>();
    Node::try_pair_list(CurvePrecompile::msm_frame(n_pairs), pairs).expect("frame is curve-owned")
}

#[test]
fn deferred_session_lowers_nested_one_term_msm() {
    let mut state = state();
    let curve = CurveId::Secp256k1;
    let generator = CurvePrecompile::generator_node(curve);
    let one = UintPrecompile::value_node(curve.scalar_domain(), limbs(1));
    state.register(generator.clone()).expect("generator must register");
    state.register(one.clone()).expect("scalar must register");

    let inner = curve_msm_node(vec![(generator.clone(), one.clone())]);
    state.register(inner.clone()).expect("inner MSM must register");
    let outer = curve_msm_node(vec![(inner, one)]);
    state.register(outer.clone()).expect("outer MSM must register");
    register_curve_equality(&mut state, outer, generator);

    let imported =
        session_from_witnesses(vec![state.witness()]).expect("nested MSM claims should lower");
    imported.finish().check();
}

#[test]
fn deferred_session_reuses_identical_msm_claim_in_trace() {
    let mut state = state();
    let curve = CurveId::Secp256k1;
    let generator = CurvePrecompile::generator_node(curve);
    let one = UintPrecompile::value_node(curve.scalar_domain(), limbs(1));
    state.register(generator.clone()).expect("generator must register");
    state.register(one.clone()).expect("scalar must register");

    let msm = curve_msm_node(vec![(generator, one)]);
    register_curve_equality(&mut state, msm.clone(), msm);

    let imported =
        session_from_witnesses(vec![state.witness()]).expect("repeated MSM claim should lower");
    imported.finish().check();
}

fn register_affine_curve_value(
    state: &mut WitnessFixture,
    curve: CurveId,
    point: CurvePoint,
) -> Node {
    let CurvePoint::Affine { x, y } = point else {
        panic!("expected affine point");
    };
    let x = UintPrecompile::value_node(curve.base_domain(), x);
    let y = UintPrecompile::value_node(curve.base_domain(), y);
    state.register(x.clone()).expect("x coordinate must register");
    state.register(y.clone()).expect("y coordinate must register");
    let point = CurvePrecompile::affine_node_from_digests(curve, x.digest(), y.digest());
    state.register(point.clone()).expect("point must register");
    point
}

#[test]
fn deferred_session_proves_ed25519_msm_with_mixed_torsion() {
    let mut state = state();
    let curve = CurveId::Ed25519;
    // (486662/3, 0) is the short-Weierstrass image of the order-two point. The
    // prime subgroup order l must preserve it: [l](B+T)=T, rather than the identity.
    let torsion = curve
        .point_from_affine(
            to_limbs32(from_hex(
                "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad2451",
            )),
            limbs(0),
        )
        .unwrap();
    let mixed = curve.add(curve.generator(), torsion).unwrap();
    let mixed = register_affine_curve_value(&mut state, curve, mixed);
    let torsion = register_affine_curve_value(&mut state, curve, torsion);
    let subgroup_order = UintPrecompile::value_node(
        UintDomain::Ed25519Order,
        to_limbs32(from_hex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed")),
    );
    state.register(subgroup_order.clone()).unwrap();
    let msm = curve_msm_node(vec![(mixed.clone(), subgroup_order)]);
    state.register(msm.clone()).unwrap();
    register_curve_equality(&mut state, msm, torsion);

    // [8l-1]P+P=0 also exercises scalar reduction modulo the full order and the
    // group-law exceptional cases reached by a mixed-torsion MSM ladder.
    let order_minus_one = UintPrecompile::value_node(
        UintDomain::Ed25519Order,
        to_limbs32(from_hex("80000000000000000000000000000000a6f7cef517bce6b2c09318d2e7ae9f67")),
    );
    state.register(order_minus_one.clone()).unwrap();
    let negative = curve_msm_node(vec![(mixed.clone(), order_minus_one)]);
    state.register(negative.clone()).unwrap();
    let sum = Node::join(
        CurvePrecompile::op_frame(CurvePrecompile::ADD_OP_ID),
        negative.digest(),
        mixed.digest(),
    )
    .unwrap();
    register_curve_equality(&mut state, sum, CurvePrecompile::identity_node(curve));

    let imported = session_from_witnesses(vec![state.witness()])
        .expect("Ed25519 MSMs must lower under the full group order");
    imported.finish().check();
}

#[test]
fn deferred_session_lowers_zero_scalar_msm() {
    // 0·P = 𝒪: a single zero-scalar term registers and lowers to a session
    // whose resolved value is the point at infinity.
    let mut state = state();
    let curve = CurveId::Secp256k1;
    let generator = CurvePrecompile::generator_node(curve);
    let zero = UintPrecompile::value_node(curve.scalar_domain(), limbs(0));
    state.register(generator.clone()).expect("generator must register");
    state.register(zero.clone()).expect("zero scalar must register");

    let msm = curve_msm_node(vec![(generator, zero)]);
    register_curve_equality(&mut state, msm.clone(), msm);

    session_from_witnesses(vec![state.witness()]).expect("zero-scalar MSM should lower");
}

#[test]
fn deferred_session_lowers_duplicate_base_msm() {
    // a·P + b·P = (a + b)·P: two terms naming the same generator lower
    // (via the term-preserving fallback path) into one session.
    let mut state = state();
    let curve = CurveId::Secp256k1;
    let generator = CurvePrecompile::generator_node(curve);
    let two = UintPrecompile::value_node(curve.scalar_domain(), limbs(2));
    let three = UintPrecompile::value_node(curve.scalar_domain(), limbs(3));
    state.register(generator.clone()).expect("generator must register");
    state.register(two.clone()).expect("scalar must register");
    state.register(three.clone()).expect("scalar must register");

    let msm = curve_msm_node(vec![(generator.clone(), two), (generator, three)]);
    register_curve_equality(&mut state, msm.clone(), msm);

    session_from_witnesses(vec![state.witness()]).expect("duplicate-base MSM should lower");
}

#[test]
fn deferred_session_lowers_mixed_zero_and_nonzero_msm() {
    let mut state = state();
    let curve = CurveId::Secp256k1;
    let generator = CurvePrecompile::generator_node(curve);
    let two_g = register_affine_curve_value(
        &mut state,
        curve,
        curve
            .mul_scalar(curve.generator(), limbs(2))
            .expect("valid scalar multiplication"),
    );
    let zero = UintPrecompile::value_node(curve.scalar_domain(), limbs(0));
    let three = UintPrecompile::value_node(curve.scalar_domain(), limbs(3));
    state.register(generator.clone()).expect("generator must register");
    state.register(zero.clone()).expect("zero scalar must register");
    state.register(three.clone()).expect("scalar must register");

    let msm = curve_msm_node(vec![(generator, zero), (two_g, three)]);
    register_curve_equality(&mut state, msm.clone(), msm);

    session_from_witnesses(vec![state.witness()]).expect("mixed zero/nonzero MSM should lower");
}

#[test]
fn deferred_session_lowers_all_zero_msm_with_multiple_terms() {
    let mut state = state();
    let curve = CurveId::Secp256k1;
    let generator = CurvePrecompile::generator_node(curve);
    let two_g = register_affine_curve_value(
        &mut state,
        curve,
        curve
            .mul_scalar(curve.generator(), limbs(2))
            .expect("valid scalar multiplication"),
    );
    let zero = UintPrecompile::value_node(curve.scalar_domain(), limbs(0));
    state.register(generator.clone()).expect("generator must register");
    state.register(zero.clone()).expect("zero scalar must register");

    let msm = curve_msm_node(vec![(generator, zero.clone()), (two_g, zero)]);
    register_curve_equality(&mut state, msm.clone(), msm);

    session_from_witnesses(vec![state.witness()]).expect("all-zero MSM should lower");
}

#[test]
fn deferred_session_lowers_repeated_base_coefficients_that_cancel() {
    // A repeated base whose scalars sum to the curve order mod n cancels to
    // the identity: k·P + (n − k)·P = n·P = 𝒪.
    let mut state = state();
    let curve = CurveId::Secp256k1;
    let generator = CurvePrecompile::generator_node(curve);
    let k = limbs(7);
    let order = from_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
    let n_minus_k = to_limbs32(order - U256::from(7u64));
    let k_node = UintPrecompile::value_node(curve.scalar_domain(), k);
    let n_minus_k_node = UintPrecompile::value_node(curve.scalar_domain(), n_minus_k);
    state.register(generator.clone()).expect("generator must register");
    state.register(k_node.clone()).expect("scalar must register");
    state.register(n_minus_k_node.clone()).expect("scalar must register");

    let msm = curve_msm_node(vec![(generator.clone(), k_node), (generator, n_minus_k_node)]);
    register_curve_equality(&mut state, msm.clone(), msm);

    session_from_witnesses(vec![state.witness()])
        .expect("cancelling repeated-base MSM should lower");
}

#[test]
fn deferred_session_lowers_structurally_different_nodes_at_the_same_canonical_point() {
    // `G` and `identity + G` are structurally different DAG nodes that both
    // evaluate to the generator — the same repeated-canonical-base path as
    // `deferred_session_lowers_duplicate_base_msm`, reached structurally.
    let mut state = state();
    let curve = CurveId::Secp256k1;
    let generator = CurvePrecompile::generator_node(curve);
    let identity = CurvePrecompile::identity_node(curve);
    state.register(generator.clone()).expect("generator must register");
    state.register(identity.clone()).expect("identity must register");
    let generator_via_add = Node::join(
        CurvePrecompile::op_frame(CurvePrecompile::ADD_OP_ID),
        identity.digest(),
        generator.digest(),
    )
    .expect("frame is curve-owned");
    let generator_via_add =
        state.register(generator_via_add).expect("identity + generator must register");

    let two = UintPrecompile::value_node(curve.scalar_domain(), limbs(2));
    let three = UintPrecompile::value_node(curve.scalar_domain(), limbs(3));
    state.register(two.clone()).expect("scalar must register");
    state.register(three.clone()).expect("scalar must register");

    let pairs = vec![(generator.digest(), two.digest()), (generator_via_add, three.digest())];
    let msm =
        Node::try_pair_list(CurvePrecompile::msm_frame(2), pairs).expect("frame is curve-owned");
    register_curve_equality(&mut state, msm.clone(), msm);

    session_from_witnesses(vec![state.witness()])
        .expect("MSM over structurally different same-point nodes should lower");
}

#[test]
fn deferred_session_inputs_reject_identity_base_msm() {
    let mut state = state();
    let curve = CurveId::Secp256k1;
    let identity = CurvePrecompile::identity_node(curve);
    let generator = CurvePrecompile::generator_node(curve);
    let one = UintPrecompile::value_node(curve.scalar_domain(), limbs(17));
    let two = UintPrecompile::value_node(curve.scalar_domain(), limbs(2));
    state.register(identity.clone()).expect("identity must register");
    state.register(generator.clone()).expect("generator must register");
    state.register(one.clone()).expect("scalar must register");
    state.register(two.clone()).expect("scalar must register");

    let msm = curve_msm_node(vec![(identity, one), (generator, two)]);
    let root = state.register(msm).unwrap();
    state.log_statement(root).unwrap();
    let error = session_from_witnesses(vec![state.witness()]).err().unwrap();
    assert!(matches!(
        error,
        crate::prover::PrecompileProvingError::Input(crate::prover::SessionInputError::Invalid {
            reason: "MSM identity bases are unsupported",
            ..
        })
    ));
}

#[test]
fn deferred_session_lowers_large_msm_without_panicking() {
    let mut state = state();
    let curve = CurveId::Secp256k1;
    let one = UintPrecompile::value_node(curve.scalar_domain(), limbs(1));
    state.register(one.clone()).expect("scalar must register");

    let pairs = (1..=17)
        .map(|scalar| {
            let point = curve
                .mul_scalar(curve.generator(), limbs(scalar))
                .expect("generator multiple must be valid");
            (register_affine_curve_value(&mut state, curve, point), one.clone())
        })
        .collect::<Vec<_>>();
    let msm = curve_msm_node(pairs);
    register_curve_equality(&mut state, msm.clone(), msm);

    session_from_witnesses(vec![state.witness()]).expect("large MSM should lower");
}

fn run_on_small_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(f)
        .expect("thread spawn must succeed")
        .join()
        .expect("thread must not panic");
}

#[test]
fn translate_truthy_deep_and_spine_does_not_stackoverflow() {
    run_on_small_stack(|| {
        let mut state = WitnessFixture::new();
        for _ in 0..512 {
            state.log_statement(TRUE_DIGEST).unwrap();
        }
        session_from_witnesses(vec![state.witness()])
            .expect("deep AND spine must lower without stack overflow");
    });
}

#[test]
fn translate_uint_deep_add_chain_does_not_stackoverflow() {
    run_on_small_stack(|| {
        let mut state = state();
        let curve = CurveId::Secp256k1;
        let one = UintPrecompile::value_node(curve.scalar_domain(), limbs(1));
        state.register(one.clone()).expect("scalar leaf must register");
        let mut current = one.clone();
        for _ in 0..512 {
            let next = Node::join(
                UintPrecompile::op_frame(UintPrecompile::ADD_OP_ID),
                current.digest(),
                one.digest(),
            )
            .expect("add node must construct");
            state.register(next.clone()).expect("add node must register");
            current = next;
        }
        let generator = CurvePrecompile::generator_node(curve);
        state.register(generator.clone()).expect("generator must register");
        let msm = curve_msm_node(vec![(generator, current)]);
        state.register(msm.clone()).expect("MSM must register");
        register_curve_equality(&mut state, msm.clone(), msm);
        session_from_witnesses(vec![state.witness()])
            .expect("deep uint add chain must lower without stack overflow");
    });
}

#[test]
fn translate_ec_deep_nested_msm_does_not_stackoverflow() {
    run_on_small_stack(|| {
        let mut state = state();
        let curve = CurveId::Secp256k1;
        let scalar2 = UintPrecompile::value_node(curve.scalar_domain(), limbs(2));
        state.register(scalar2.clone()).expect("scalar must register");
        let generator = CurvePrecompile::generator_node(curve);
        state.register(generator.clone()).expect("generator must register");
        let mut current = curve_msm_node(vec![(generator, scalar2.clone())]);
        state.register(current.clone()).expect("first MSM must register");
        for _ in 1..512 {
            let next = curve_msm_node(vec![(current.clone(), scalar2.clone())]);
            state.register(next.clone()).expect("nested MSM must register");
            current = next;
        }
        register_curve_equality(&mut state, current.clone(), current);
        // This tests stack safety beyond the default admission workload, not policy calibration.
        let limits = miden_precompiles::default_verification_precompile_limits().with_class(
            MSM_WORK,
            miden_core::deferred::WorkLimit {
                max_count: 512,
                max_total_size: 512,
                max_size: 1,
            },
        );
        import_witnesses(vec![state.witness()], &limits)
            .expect("deep nested MSM must lower without stack overflow");
    });
}

#[test]
fn deferred_session_proves_p256_msm_and_equality() {
    let mut state = state();
    let curve = CurveId::P256;
    let generator = CurvePrecompile::generator_node(curve);
    let three_g = register_affine_curve_value(
        &mut state,
        curve,
        curve.mul_scalar(curve.generator(), limbs(3)).unwrap(),
    );
    let two = UintPrecompile::value_node(UintDomain::P256Scalar, limbs(2));
    let n_minus_one =
        UintPrecompile::value_node(UintDomain::P256Scalar, UintDomain::P256Scalar.minus_one());
    state.register(two.clone()).unwrap();
    state.register(n_minus_one.clone()).unwrap();
    // 2·(3G) + (n−1)·G = 5G.
    let msm = curve_msm_node(vec![(three_g, two), (generator, n_minus_one)]);
    state.register(msm.clone()).unwrap();
    let five_g = register_affine_curve_value(
        &mut state,
        curve,
        curve.mul_scalar(curve.generator(), limbs(5)).unwrap(),
    );
    register_curve_equality(&mut state, msm, five_g);

    let imported = session_from_witnesses(vec![state.witness()])
        .expect("P-256 MSMs must lower through the non-GLV path");
    imported.finish().check();
}
