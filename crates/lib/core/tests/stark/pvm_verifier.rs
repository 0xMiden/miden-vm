//! End-to-end verification of a real PVM proof inside MASM.

use std::sync::Arc;

use miden_air::precompiles::{
    ChipletAir, NUM_CHIPLETS,
    policy::{precompile_grinding, precompile_pcs_params},
};
use miden_assembly::{Assembler, Linkage};
use miden_core::{
    Felt, Word,
    advice::{AdviceInputs, AdviceStack},
    crypto::hash::Keccak256,
    deferred::{
        DEFERRED_AND_FRAME, DeferredState, Node, PrecompileWitness, PrecompileWitnessEntry,
        TRUE_DIGEST, deferred_chunks_frame, fold_deferred_root,
    },
    field::QuadFelt,
    program::proof_request_key,
    proof::{HashFunction, PrecompileProof, StarkProof},
    serde::Deserializable,
    utils::bytes_to_packed_u32_elements,
};
use miden_core_lib::{
    CoreLibrary,
    dsa::{ecdsa_p256_sha256, eddsa_25519_sha512},
};
use miden_crypto::dsa::eddsa_25519_sha512::SigningKey as Ed25519SigningKey;
use miden_precompiles::{
    Keccak256Precompile, Sha256Precompile, Sha512Precompile, default_verification_precompile_limits,
};
use miden_precompiles_stark::{
    prover::{PrecompileProvingError, prove_precompiles, testing},
    recursive::{PvmRecursiveVerifierInputs, PvmRecursiveVerifierInputsError},
    verifier::verify_deferred,
};
use miden_processor::{
    DefaultHost, ExecutionError, Processor, ProcessorError, StackInputs, operation::OperationError,
};
use miden_stark::{
    air::LiftedAir,
    grinding::GrindingSchedule,
    pcs::PcsParams,
    recursive::advice::{RECURSIVE_LOG_BLOWUPS, packed_proof_parameters},
};

use super::{
    grinding::{self, GrindingSite},
    verifier_stack::{CALLER_WORD, VERIFIER_RETURN, VerifierStack},
};
use crate::{
    helpers::{masm_push_word, masm_store_felts},
    support::{
        ecdsa::valid_fixture,
        security::{at_log_blowup, logup_grinding, nonuniform_grinding},
    },
};

/// The proof stream starts with the two proof-parameter felts.
const PROOF_PARAMETER_COUNT: usize = 2;

/// A Keccak-only proof still pays every chiplet's fixed verifier cost, which bounds its recursive
/// trace at 2^19 rows. Tightening this to 2^18 is tracked in
/// <https://github.com/0xMiden/miden-vm/issues/3863>.
#[test]
fn pvm_keccak_only_recursive_verifier_cost_is_bounded() {
    const SOURCE: &str = "
        use miden::core::sys
        use miden::core::sys::pvm
        begin
            dupw
            procref.pvm::verify_proof
            exec.sys::build_proof_request_key
            adv.push_mapval dropw
            exec.pvm::verify_proof
            exec.sys::truncate_stack
        end
    ";

    let proof = prove_keccak_claim(&[0x61; 32]);
    let inputs = PvmRecursiveVerifierInputs::for_request(pvm_verify_proof_root(), &proof)
        .expect("host adapter must parse the proof");
    let initial_stack: [u64; 4] = inputs.claim_commitment().into();
    let mut test = build_test!(SOURCE, initial_stack);
    test.advice_inputs = inputs.advice().clone();
    let trace = test.build_trace().expect("Keccak-only PVM proof must verify");
    let summary = trace.trace_len_summary();
    eprintln!("Keccak-only PVM recursive trace: {summary:?}");
    assert!(
        summary.padded_trace_len() <= 1 << 19,
        "the fixed SHA programs must not force Keccak-only recursion past 2^19 rows"
    );
    super::deep_queries::check_pvm_queries(&test, &proof);
}

#[test]
fn pvm_verifies_sha512_and_mixed_hash_claims() {
    use miden_crypto::hash::sha2::Sha512;

    for mixed in [false, true] {
        let mut state = DeferredState::new(
            Arc::new(miden_precompiles::registry()),
            miden_precompiles::default_execution_precompile_limits(),
        )
        .unwrap();
        // 112 bytes requires two SHA-512 padding blocks; Keccak still needs only one.
        let input = [0xa5; 112];
        let preimage = state.register(Node::chunks_from_bytes(&input)).unwrap();
        let expected = state
            .register(Node::chunks_from_bytes(Sha512::hash(&input).as_bytes()))
            .unwrap();
        let assertion =
            state.register(Sha512Precompile::assert_node(112, preimage, expected)).unwrap();
        state.log_statement(assertion).unwrap();
        if mixed {
            let expected = state
                .register(Node::chunks_from_bytes(Keccak256::hash(&input).as_bytes()))
                .unwrap();
            let assertion = state
                .register(Keccak256Precompile::assert_node(112, preimage, expected))
                .unwrap();
            state.log_statement(assertion).unwrap();
        }
        let witness = state
            .into_witness(&default_verification_precompile_limits())
            .unwrap()
            .expect("the state logs hash claims");
        let proof = prove_precompiles(vec![witness], HashFunction::Eidos).unwrap();
        let inputs =
            PvmRecursiveVerifierInputs::for_request(pvm_verify_proof_root(), &proof).unwrap();
        assert_pvm_verifies(&proof.proof, &inputs);
    }
}

#[test]
fn pvm_verifies_sha256_claims() {
    use miden_crypto::hash::sha2::Sha256;

    let mut state = DeferredState::new(
        Arc::new(miden_precompiles::registry()),
        miden_precompiles::default_execution_precompile_limits(),
    )
    .unwrap();
    // 56 bytes pushes the length field into a second SHA-256 padding block.
    let input = [0x5a; 56];
    let preimage = state.register(Node::chunks_from_bytes(&input)).unwrap();
    let expected = state
        .register(Node::chunks_from_bytes(Sha256::hash(&input).as_bytes()))
        .unwrap();
    let assertion = state.register(Sha256Precompile::assert_node(56, preimage, expected)).unwrap();
    state.log_statement(assertion).unwrap();
    let witness = state
        .into_witness(&default_verification_precompile_limits())
        .unwrap()
        .expect("the state logs a hash claim");
    let proof = prove_precompiles(vec![witness], HashFunction::Eidos).unwrap();
    let inputs = PvmRecursiveVerifierInputs::for_request(pvm_verify_proof_root(), &proof).unwrap();
    assert_pvm_verifies(&proof.proof, &inputs);
}

#[test]
fn pvm_verifies_ml_dsa_44_when_the_caller_logs_the_returned_root() {
    use miden_core_lib::dsa::ml_dsa::{ParameterSet, PreparedPublicKey};

    let (public_key, signature) = include_bytes!("../crypto/ml_dsa/ml_dsa_44.bin").split_at(1312);
    let key = PreparedPublicKey::new(ParameterSet::MlDsa44, public_key).unwrap();
    let message = Word::from([1u32, 2, 3, 4]);
    let advice = key.encode_signature(message, signature).unwrap();
    let source = "
        begin
            exec.::miden::core::crypto::dsa::ml_dsa_44::verify_with_root
            dupw
            exec.::miden::core::precompiles::log_deferred
        end";
    let mut test = build_test!(source);
    test.stack_inputs =
        StackInputs::new(Word::words_as_elements(&[key.to_commitment(), message])).unwrap();
    test.advice_inputs = AdviceInputs::default().with_stack(advice.into());
    let (output, _) = test.execute_for_output().unwrap();

    assert_returned_root_settles(output);
}

#[test]
fn pvm_verifies_ml_kem_512_when_the_caller_logs_the_returned_root() {
    use miden_core_lib::kem::ml_kem::PreparedEncapsulationKey;
    use miden_crypto::kem::ml_kem::{DecapsulationKey, ParameterSet, Suite};

    let set = ParameterSet::MlKem512;
    let recipient = DecapsulationKey::from_seed(set, Suite::Fips, &[0x42; 64]);
    let ek = recipient.encapsulation_key().to_bytes();
    let key = PreparedEncapsulationKey::new(set, Suite::Fips, &ek).unwrap();
    let (_, _, advice) = key.encapsulate_internal(&[0x17; 32]);
    // Discard the shared secret and ciphertext commitment. Return the root and log a copy.
    let source = "
        begin
            exec.::miden::core::crypto::kem::ml_kem_512::encapsulate_with_root
            dropw dropw dropw dupw
            exec.::miden::core::precompiles::log_deferred
        end";
    let mut test = build_test!(source);
    test.stack_inputs = StackInputs::new(key.to_commitment().as_elements()).unwrap();
    test.advice_inputs = AdviceInputs::default().with_stack(advice.elements().collect());
    let (output, _) = test.execute_for_output().unwrap();
    assert_returned_root_settles(output);
}

fn assert_returned_root_settles(output: miden_processor::ExecutionOutput) {
    let returned_root = output.stack.get_word(0).unwrap();
    assert_ne!(returned_root, TRUE_DIGEST);
    let expected_root = fold_deferred_root(TRUE_DIGEST, returned_root);
    assert_eq!(output.precompile_root(), expected_root);
    let witness = output.precompile_witness.expect("the caller logged the returned root");
    let proof = prove_precompiles(vec![witness], HashFunction::Eidos).unwrap();
    assert_eq!(proof.roots, [expected_root]);
    let inputs = PvmRecursiveVerifierInputs::for_request(pvm_verify_proof_root(), &proof).unwrap();
    assert_eq!(inputs.claim_commitment(), expected_root);
    assert_pvm_verifies(&proof.proof, &inputs);
}

/// One PVM proof of a core-library execution that exercises every deferred precompile: ECDSA
/// secp256k1 verification (Keccak and a secp256k1 MSM), Ed25519 verification (SHA-512 and an
/// Ed25519 MSM), ECDSA P-256 verification (SHA-256 and a P-256 MSM), SHA-256 at its
/// padding boundaries, SHA3-512 on a full rate block and SHAKE256 with multiple absorption and
/// output blocks.
#[test]
fn pvm_verifies_a_session_mixing_every_precompile() {
    const SHA256_LENGTHS: [usize; 6] = [0, 55, 56, 64, 120, 1000];
    // Each message gets its own zero-initialized buffer, so every final chunk is zero-padded.
    const SHA256_BUFFER_BASE: u32 = 1 << 12;
    const SHA256_BUFFER_STRIDE: u32 = 1 << 8;
    const SHA3_512_BUFFER: u32 = 1 << 13;
    const SHAKE256_BUFFER: u32 = 1 << 14;
    const SHAKE256_OUTPUT_BYTES: u32 = 272;

    let core_lib = CoreLibrary::default();
    let k256 = valid_fixture();
    let ed25519_key = Ed25519SigningKey::read_from_bytes(&[0xed; 32]).unwrap();
    let p256_key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();

    let mut sha256_calls = String::new();
    for (index, len) in SHA256_LENGTHS.into_iter().enumerate() {
        let message: Vec<u8> =
            (0..len).map(|i| (i as u8).wrapping_mul(29).wrapping_add(3)).collect();
        let ptr = SHA256_BUFFER_BASE + SHA256_BUFFER_STRIDE * index as u32;
        sha256_calls.push_str(&format!(
            "{stores}\n            push.{ptr} push.{len} push.{ptr}\n            \
             exec.::miden::core::precompiles::hashes::sha256::hash_bytes_mem\n            ",
            stores = masm_store_felts(&bytes_to_packed_u32_elements(&message), ptr),
        ));
    }
    let shake_input = [0xa3; 137];
    let source = format!(
        "
        begin
            {message}
            {k256_commitment}
            exec.::miden::core::crypto::dsa::ecdsa_k256_keccak::verify
            {message}
            {ed25519_commitment}
            exec.::miden::core::crypto::dsa::eddsa_25519_sha512::verify
            {message}
            {p256_commitment}
            exec.::miden::core::crypto::dsa::ecdsa_p256_sha256::verify
            {sha256_calls}
            push.72.{SHA3_512_BUFFER}
            exec.::miden::core::precompiles::hashes::fips202::sha3_512_with_root
            exec.::miden::core::precompiles::log_deferred
            {shake_stores}
            push.{SHAKE256_OUTPUT_BYTES}.{shake_input_len}.{SHAKE256_BUFFER}
            exec.::miden::core::precompiles::hashes::fips202::shake256_with_root
            exec.::miden::core::precompiles::log_deferred
        end
        ",
        message = masm_push_word(&k256.message),
        k256_commitment = masm_push_word(&k256.public_key_commitment),
        ed25519_commitment =
            masm_push_word(&eddsa_25519_sha512::public_key_commitment(&ed25519_key.public_key())),
        p256_commitment =
            masm_push_word(&ecdsa_p256_sha256::public_key_commitment(p256_key.verifying_key())),
        shake_input_len = shake_input.len(),
        shake_stores =
            masm_store_felts(&bytes_to_packed_u32_elements(&shake_input), SHAKE256_BUFFER),
    );
    let program = Assembler::default()
        .with_package(core_lib.package(), Linkage::Dynamic)
        .unwrap()
        .assemble_program("pvm_mixed_session", source)
        .unwrap()
        .unwrap_program();
    let mut advice = AdviceStack::new();
    advice.append_elements(k256.advice);
    advice.append_elements(eddsa_25519_sha512::sign(&ed25519_key, k256.message));
    advice.append_elements(ecdsa_p256_sha256::sign(&p256_key, k256.message));
    let mut host = DefaultHost::default().with_library(&core_lib).unwrap();
    let output = Processor::new(&program)
        .with_advice(AdviceInputs::default().with_stack(advice))
        .execute()
        .run_sync(&mut host)
        .expect("the mixed execution must succeed");
    assert!(output.advice.stack().is_empty(), "the execution must consume its advice");

    let proof = prove_precompiles(
        vec![output.precompile_witness.clone().expect("the execution logs deferred claims")],
        HashFunction::Eidos,
    )
    .expect("the mixed session must be provable");
    assert_eq!(proof.roots, [output.precompile_root()], "the proof must cover the execution");
    let inputs = PvmRecursiveVerifierInputs::for_request(pvm_verify_proof_root(), &proof).unwrap();
    assert_pvm_verifies(&proof.proof, &inputs);
}

/// `pvm::verify_proof` accepts a native proof that grinds before every challenge with an explicit
/// fold schedule, which has a zero entry and later entries below earlier ones. The descriptor it
/// returns carries that schedule, both estimators grade it as the native estimator does, and the
/// claim, shape, and header checks reject tampering as they do for the preset.
#[test]
fn pvm_verifies_grinding_before_every_challenge() {
    let grinding = nonuniform_grinding();
    let proof = prove_keccak_claim_with_grinding(&[0x61; 32], grinding);
    let inputs = PvmRecursiveVerifierInputs::for_request_with_parameters(
        pvm_verify_proof_root(),
        &proof,
        precompile_pcs_params(),
        grinding,
    )
    .expect("host adapter must parse the proof");
    assert_pvm_verifies_with(&inputs, precompile_pcs_params(), &grinding);
    assert_pvm_rejects_tampering(&inputs);
}

/// `pvm::verify_proof` accepts a native proof at each supported log blowup.
/// The descriptor it returns carries the proof's log blowup, and both estimators grade it as the
/// native estimator does.
///
/// The proof is bound to its log blowup: the verifier and the host adapter both reject it under
/// every other accepted log blowup.
#[rstest::rstest]
fn pvm_verifies_proofs_at_every_log_blowup(#[values(3, 4, 5, 6)] log_blowup: u8) {
    let params = at_log_blowup(precompile_pcs_params(), log_blowup);
    let grinding = precompile_grinding();
    let proof = prove_keccak_claim_with_parameters(&[0x61; 32], params, grinding);
    let inputs_at = |params: PcsParams| {
        PvmRecursiveVerifierInputs::for_request_with_parameters(
            pvm_verify_proof_root(),
            &proof,
            params,
            grinding,
        )
    };
    let inputs = inputs_at(params).expect("host adapter must parse the proof");
    let native = assert_pvm_verifies_with(&inputs, params, &grinding);
    assert_eq!(native.protocol_params.log_blowup, u32::from(log_blowup));

    for other in RECURSIVE_LOG_BLOWUPS.filter(|other| *other != log_blowup) {
        let other_params = at_log_blowup(params, other);
        let felts = packed_proof_parameters(&other_params, &grinding)
            .expect("the parameters fit the recursive verifier");
        let mut advice = inputs.advice().clone();
        mutate_proof_stream(&inputs, &mut advice, |stream| {
            stream[..PROOF_PARAMETER_COUNT].copy_from_slice(&felts);
        });
        assert_pvm_rejects(&advice, inputs.claim_commitment());
        assert!(
            inputs_at(other_params).is_err(),
            "the host adapter parsed a log blowup {log_blowup} proof at log blowup {other}"
        );
    }
}

/// LogUp grinding lifts the Keccak proof, whose lookup round binds at height 16, from 97 to 100
/// conjectured bits. The runner requires both MASM estimates to match the native one.
#[test]
fn pvm_reaches_100_conjectured_bits_with_logup_grinding() {
    for (logup_bits, expected_level) in [(0, 97), (3, 100)] {
        let grinding = logup_grinding(logup_bits);
        let proof = prove_keccak_claim_with_grinding(&[0x61; 32], grinding);
        let inputs = PvmRecursiveVerifierInputs::for_request_with_parameters(
            pvm_verify_proof_root(),
            &proof,
            precompile_pcs_params(),
            grinding,
        )
        .unwrap();
        assert_eq!(pvm_log_max_height(&inputs), 16);
        let native = assert_pvm_verifies_with(&inputs, precompile_pcs_params(), &grinding);
        assert_eq!(
            native.conjectured_security_level(),
            expected_level,
            "LogUp grinding bits: {logup_bits}"
        );
    }
}

/// `pvm::verify_proof` checks each grinding witness immediately before its challenge: before the
/// auxiliary, composition, OOD, and DEEP challenges, before each fold at that fold's difficulty,
/// and before the query positions. Where the difficulty is zero, which the preset uses at the
/// first three sites, the witness must be zero.
#[test]
fn pvm_checks_each_grinding_witness_before_its_challenge() {
    let proof = prove_keccak_claim(&[0x61; 32]);
    let preset = PvmRecursiveVerifierInputs::for_request(pvm_verify_proof_root(), &proof)
        .expect("host adapter must parse the proof");
    let sites: Vec<_> = pvm_grinding_sites(&preset, &precompile_grinding())
        .into_iter()
        .filter(|site| !site.fold)
        .collect();
    assert_eq!(
        sites.iter().filter(|site| site.difficulty == 0).count(),
        3,
        "the preset grinds only in the PCS"
    );
    grinding::assert_grinding_witnesses_are_checked(&stream_values(&preset), &sites, |stream| {
        verify_pvm_stream(&preset, stream)
    });

    let schedule = nonuniform_grinding();
    let proof = prove_keccak_claim_with_grinding(&[0x61; 32], schedule);
    let inputs = PvmRecursiveVerifierInputs::for_request_with_parameters(
        pvm_verify_proof_root(),
        &proof,
        precompile_pcs_params(),
        schedule,
    )
    .expect("host adapter must parse the proof");
    let sites = pvm_grinding_sites(&inputs, &schedule);
    assert!(sites.iter().any(|site| site.fold && site.difficulty == 0));
    grinding::assert_grinding_witnesses_are_checked(&stream_values(&inputs), &sites, |stream| {
        verify_pvm_stream(&inputs, stream)
    });
}

/// The grinding witnesses of a PVM proof stream, whose payload starts after
/// `[stark_params, fri_grinding]` and the chiplet heights.
fn pvm_grinding_sites(
    inputs: &PvmRecursiveVerifierInputs,
    schedule: &GrindingSchedule,
) -> Vec<GrindingSite> {
    let aux_values: usize = ChipletAir::all()
        .iter()
        .map(<ChipletAir as LiftedAir<Felt, QuadFelt>>::num_aux_values)
        .sum();
    let stream = stream_values(inputs);
    let main_offset = PROOF_PARAMETER_COUNT + NUM_CHIPLETS;
    let heights = stream[PROOF_PARAMETER_COUNT..main_offset].iter().map(|&h| h as u8).collect();
    let challenger = super::pvm_public_inputs::statement_challenger(
        precompile_pcs_params(),
        *schedule,
        inputs.claim_commitment(),
        heights,
    );
    grinding::grinding_sites(
        &stream,
        challenger,
        main_offset,
        2 * aux_values,
        pvm_log_max_height(inputs) as usize,
        precompile_pcs_params(),
        schedule,
    )
}

fn stream_values(inputs: &PvmRecursiveVerifierInputs) -> Vec<u64> {
    proof_stream(inputs).iter().map(Felt::as_canonical_u64).collect()
}

fn verify_pvm_stream(
    inputs: &PvmRecursiveVerifierInputs,
    changed: Vec<u64>,
) -> Result<(), ExecutionError> {
    let mut advice = inputs.advice().clone();
    mutate_proof_stream(inputs, &mut advice, |stream| {
        *stream = changed.iter().map(|&value| Felt::new_unchecked(value)).collect();
    });
    run_pvm_verifier_with_advice(&advice, inputs.claim_commitment()).map(|_| ())
}

#[test]
fn pvm_verifies_distinct_orders_and_rejects_tampering() {
    let verifier_root = pvm_verify_proof_root();
    let short_proof = prove_keccak_claim(b"PVM MASM verifier end-to-end fixture");
    let short = PvmRecursiveVerifierInputs::for_request(verifier_root, &short_proof)
        .expect("host adapter must parse the short proof");

    let mut suffixed_bytes = short_proof.proof.bytes().to_vec();
    suffixed_bytes.push(0xaa);
    let suffixed_proof = PrecompileProof {
        proof: StarkProof::new(suffixed_bytes, HashFunction::Eidos),
        roots: short_proof.roots,
    };
    assert!(
        matches!(
            PvmRecursiveVerifierInputs::for_request(verifier_root, &suffixed_proof),
            Err(PvmRecursiveVerifierInputsError::ProofDeserialization(_)),
        ),
        "the host adapter must reject trailing proof bytes"
    );

    let long_message = vec![0xa5; 4096];
    let long_proof = prove_keccak_claim(&long_message);
    let long = PvmRecursiveVerifierInputs::for_request(verifier_root, &long_proof)
        .expect("host adapter must parse the long proof");

    assert_ne!(
        pvm_proof_order(&short),
        pvm_proof_order(&long),
        "fixtures must exercise distinct proof orders",
    );
    assert_pvm_verifies(&short_proof.proof, &short);
    assert_pvm_verifies(&long_proof.proof, &long);
    assert_pvm_rejects_tampering(&short);
}

fn assert_pvm_rejects_tampering(inputs: &PvmRecursiveVerifierInputs) {
    let verifier_root = pvm_verify_proof_root();
    let mut wrong_claim_elements: [u64; 4] = inputs.claim_commitment().into();
    wrong_claim_elements[0] ^= 1;
    let wrong_claim_commitment =
        Word::try_from(wrong_claim_elements).expect("mutated claim is canonical");
    let (stack, mut map, store) = inputs.advice().clone().into_parts();
    let request_key = proof_request_key(verifier_root, inputs.claim_commitment());
    let proof_stream = map
        .remove(&request_key)
        .expect("PVM request package must contain its proof stream");
    map.insert(proof_request_key(verifier_root, wrong_claim_commitment), proof_stream);
    let wrong_claim_advice = AdviceInputs::new(stack, map, store);
    assert_pvm_rejects(&wrong_claim_advice, wrong_claim_commitment);

    // The twelve heights are the sole carrier of proof order into the OOD scatter table, the sigma
    // scatter, and fold staging. Chiplet 3's height is verifier-fixed (its stream slot must equal
    // a constant, so forging it fails a shape check rather than exercising order binding); every
    // other chiplet's height is advice-supplied and must be transcript-bound.
    const FIXED_CHIPLET: usize = 3;

    let honest_order = pvm_proof_order(inputs);
    let mut reordering_forgeries = 0usize;
    for chiplet in (0..NUM_CHIPLETS).filter(|&chiplet| chiplet != FIXED_CHIPLET) {
        let mut wrong_shape = inputs.advice().clone();
        mutate_proof_stream(inputs, &mut wrong_shape, |stream| {
            stream[PROOF_PARAMETER_COUNT + chiplet] += Felt::ONE;
        });

        let mut forged_heights: Vec<Felt> = self::proof_stream(inputs)
            [PROOF_PARAMETER_COUNT..PROOF_PARAMETER_COUNT + NUM_CHIPLETS]
            .to_vec();
        forged_heights[chiplet] += Felt::ONE;
        let mut forged_order: Vec<usize> = (0..NUM_CHIPLETS).collect();
        forged_order.sort_by_key(|&i| (forged_heights[i].as_canonical_u64(), i));
        if forged_order != honest_order {
            reordering_forgeries += 1;
        }

        assert_pvm_rejects(&wrong_shape, inputs.claim_commitment());
    }
    assert!(
        reordering_forgeries > 0,
        "no forged height moved the proof order, so this fixture cannot cover order binding"
    );

    for index in 0..PROOF_PARAMETER_COUNT {
        let mut wrong_params = inputs.advice().clone();
        mutate_proof_stream(inputs, &mut wrong_params, |stream| {
            stream[index] += Felt::ONE;
        });
        assert_pvm_rejects(&wrong_params, inputs.claim_commitment());
    }

    let (stack, mut map, store) = inputs.advice().clone().into_parts();
    let (circuit_key, circuit_values) = map
        .iter()
        .filter(|(key, _)| **key != request_key)
        .max_by_key(|(_, values)| values.len())
        .map(|(key, values)| (*key, values.to_vec()))
        .expect("adapter must include the selected ACE stream");
    let stream_blocks: usize = include_str!("../../asm/sys/pvm/constraints_eval.masm")
        .lines()
        .find_map(|line| line.trim().strip_prefix("const ACE_STREAM_BLOCKS = ")?.parse().ok())
        .expect("the generated PVM evaluator declares its stream length");
    assert_eq!(
        circuit_values.len(),
        8 * stream_blocks,
        "the largest content-addressed value must be the ACE instruction stream"
    );
    let mut circuit_stream = circuit_values;
    circuit_stream[0] = Felt::from_u8((circuit_stream[0].as_canonical_u64() == 0) as u8);
    map.insert(circuit_key, circuit_stream);
    let corrupt_circuit = AdviceInputs::new(stack, map, store);
    assert_pvm_rejects(&corrupt_circuit, inputs.claim_commitment());
}

/// A test session checks the memory budget at the parameters it will prove with. The fixture fits
/// the budget at the preset, and at log blowup 20 one column of the 2^16-row BytePairLut table
/// alone has 2^36 field elements, more than the 2^33 that fit in the budget.
#[test]
fn pvm_test_session_checks_the_memory_budget_at_its_parameters() {
    let witnesses = || vec![keccak_claim_witness(&[0x61; 32])];
    let limits = default_verification_precompile_limits();
    assert!(testing::import(witnesses(), &limits).is_ok(), "the fixture fits at the preset");

    let params = at_log_blowup(precompile_pcs_params(), 20);
    let imported =
        testing::import_with_parameters(witnesses(), &limits, params, precompile_grinding());
    assert!(matches!(imported, Err(PrecompileProvingError::MemoryBudgetExceeded { .. })));
}

pub(super) fn prove_keccak_claim(input: &[u8]) -> PrecompileProof {
    prove_precompiles(vec![keccak_claim_witness(input)], HashFunction::Eidos)
        .expect("fixture must produce a PVM STARK proof")
}

/// Proves the claim of [`prove_keccak_claim`] with `grinding` in place of the preset schedule.
fn prove_keccak_claim_with_grinding(input: &[u8], grinding: GrindingSchedule) -> PrecompileProof {
    prove_keccak_claim_with_parameters(input, precompile_pcs_params(), grinding)
}

/// Proves the claim of [`prove_keccak_claim`] with `params` and `grinding` in place of the preset.
fn prove_keccak_claim_with_parameters(
    input: &[u8],
    params: PcsParams,
    grinding: GrindingSchedule,
) -> PrecompileProof {
    testing::import_with_parameters(
        vec![keccak_claim_witness(input)],
        &default_verification_precompile_limits(),
        params,
        grinding,
    )
    .expect("the fixture must fit the verification limits")
    .build_trace()
    .prove()
    .expect("fixture must produce a PVM STARK proof")
}

/// The portable witness for the claim that `input` hashes to its Keccak-256 digest.
fn keccak_claim_witness(input: &[u8]) -> PrecompileWitness {
    let input_node = Node::chunks_from_bytes(input);
    let digest_bytes: [u8; 32] = Keccak256::hash(input).into();
    let digest_chunk = core::array::from_fn(|i| {
        Felt::from_u32(u32::from_le_bytes(
            digest_bytes[4 * i..4 * i + 4].try_into().expect("one u32 limb"),
        ))
    });
    let assertion = Keccak256Precompile::assert_node(
        u32::try_from(input.len()).expect("fixture length fits u32"),
        input_node.digest(),
        Node::chunks([digest_chunk]).unwrap().digest(),
    );
    PrecompileWitness::from_entries(vec![
        PrecompileWitnessEntry::Data {
            frame: deferred_chunks_frame(
                u32::try_from(input_node.payload().as_data().unwrap().len())
                    .expect("fixture chunk count fits u32"),
            ),
            chunks: input_node.payload().as_data().unwrap().to_vec(),
        },
        PrecompileWitnessEntry::Data {
            frame: deferred_chunks_frame(1),
            chunks: vec![digest_chunk],
        },
        PrecompileWitnessEntry::Join {
            frame: assertion.frame().expect("assertion nodes carry a frame"),
            lhs: 1,
            rhs: 2,
        },
        PrecompileWitnessEntry::Join {
            frame: DEFERRED_AND_FRAME,
            lhs: 0,
            rhs: 3,
        },
    ])
    .expect("Keccak fixture has a canonical portable graph")
}

fn run_pvm_verifier_with_advice(
    advice: &AdviceInputs,
    claim_commitment: Word,
) -> Result<VerifierStack, ExecutionError> {
    let request_key = proof_request_key(pvm_verify_proof_root(), claim_commitment);
    assert!(
        advice.map().contains_key(&request_key),
        "test advice must contain the proof stream for the supplied claim"
    );
    let source = format!(
        "
        use miden::core::sys
        use miden::core::sys::pvm

        const VERIFIER_RETURN = event(\"{VERIFIER_RETURN}\")

        begin
            dupw
            procref.pvm::verify_proof
            exec.sys::build_proof_request_key
            adv.push_mapval dropw
            exec.pvm::verify_proof
            # => [security_descriptor(12), ...]
            trace.VERIFIER_RETURN
            exec.sys::truncate_stack
        end
    "
    );
    let claim_elements: [u64; 4] = claim_commitment.into();
    let mut initial_stack = claim_elements.to_vec();
    initial_stack.extend(CALLER_WORD);
    let verifier_stack = VerifierStack::default();
    let mut test = build_test!(source, initial_stack)
        .with_trace_handler(VERIFIER_RETURN, verifier_stack.clone());
    test.advice_inputs = advice.clone();
    test.execute_for_output()?;
    Ok(verifier_stack)
}

#[track_caller]
fn assert_pvm_verifies(proof: &StarkProof, inputs: &PvmRecursiveVerifierInputs) {
    let parameters = verify_deferred(proof, inputs.claim_commitment())
        .expect("native PVM verifier rejected a valid proof");
    check_pvm_descriptor(inputs, &parameters);
}

fn check_pvm_descriptor(
    inputs: &PvmRecursiveVerifierInputs,
    parameters: &miden_stark::security::ProofSecurityParameters,
) {
    let verifier_stack = run_pvm_verifier_with_advice(inputs.advice(), inputs.claim_commitment())
        .expect("PVM MASM verifier rejected a valid proof");
    let descriptor = super::security::descriptor(parameters);
    verifier_stack.assert_outputs_and_caller(&descriptor);
    super::security::assert_estimates_match_native(&descriptor, parameters);
}

/// Runs `pvm::verify_proof` on a proof made with `params` and `grinding`, then checks the returned
/// descriptor and both estimates of it against the native estimator. Returns the native security
/// parameters.
#[track_caller]
fn assert_pvm_verifies_with(
    inputs: &PvmRecursiveVerifierInputs,
    params: PcsParams,
    grinding: &GrindingSchedule,
) -> miden_stark::security::ProofSecurityParameters {
    use miden_precompiles_stark::setup::security;

    let log_max_height = pvm_log_max_height(inputs);
    let native = security::proof_security_parameters(
        &params,
        grinding,
        log_max_height as u32,
        miden_air::vm::security::COMMITMENT_ALIGNMENT,
        HashFunction::Eidos,
    );
    check_pvm_descriptor(inputs, &native);
    native
}

/// The largest log trace height among the chiplet heights after `[stark_params, fri_grinding]`.
fn pvm_log_max_height(inputs: &PvmRecursiveVerifierInputs) -> u64 {
    proof_stream(inputs)[PROOF_PARAMETER_COUNT..PROOF_PARAMETER_COUNT + NUM_CHIPLETS]
        .iter()
        .map(Felt::as_canonical_u64)
        .max()
        .expect("the PVM relation has chiplet AIRs")
}

#[track_caller]
fn assert_pvm_rejects(advice: &AdviceInputs, claim_commitment: Word) {
    let error = run_pvm_verifier_with_advice(advice, claim_commitment)
        .expect_err("PVM MASM verifier accepted an invalid proof");
    assert!(
        matches!(error.kind(), ProcessorError::Operation(OperationError::FailedAssertion { .. })),
        "expected the PVM verifier to fail an assertion, got {error:?}",
    );
}

/// The chiplet instances in committed-trace order: ascending log height, instance index breaking
/// ties.
fn pvm_proof_order(inputs: &PvmRecursiveVerifierInputs) -> Vec<usize> {
    let heights =
        &proof_stream(inputs)[PROOF_PARAMETER_COUNT..PROOF_PARAMETER_COUNT + NUM_CHIPLETS];
    let mut proof_order: Vec<usize> = (0..NUM_CHIPLETS).collect();
    proof_order.sort_by_key(|&i| (heights[i].as_canonical_u64(), i));
    proof_order
}

fn pvm_verify_proof_root() -> Word {
    CoreLibrary::default().pvm_recursive_verifier_root()
}

fn proof_stream(inputs: &PvmRecursiveVerifierInputs) -> &[Felt] {
    inputs
        .advice()
        .map()
        .get(&proof_request_key(pvm_verify_proof_root(), inputs.claim_commitment()))
        .expect("PVM request package must contain its proof stream")
}

fn mutate_proof_stream(
    inputs: &PvmRecursiveVerifierInputs,
    advice: &mut AdviceInputs,
    mutate: impl FnOnce(&mut Vec<Felt>),
) {
    let key = proof_request_key(pvm_verify_proof_root(), inputs.claim_commitment());
    let (stack, mut map, store) = core::mem::take(advice).into_parts();
    let mut stream = map
        .remove(&key)
        .expect("PVM request package must contain its proof stream")
        .to_vec();
    mutate(&mut stream);
    map.insert(key, stream);
    *advice = AdviceInputs::new(stack, map, store);
}
