use std::{collections::BTreeMap, sync::Arc};

use miden_core::{
    Felt, Word,
    deferred::{Node, PrecompileWitnessEntry, TRUE_DIGEST, fold_deferred_root},
    mast::error_code_from_msg,
    program::domain::Fips202PrecompileDomain,
};
use miden_core_lib::dsa::ml_dsa::{ParameterSet, PreparedPublicKey};
use miden_crypto::{
    dsa::ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, PublicKey, Signature, SigningKey},
    hash::eidos::EidosDomain,
};
use miden_precompiles::fips202::{decode_shake256, shake256, shake256_frame};
use miden_processor::{ExecutionError, ExecutionOutput, ProcessorError, operation::OperationError};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

use crate::helpers::{
    assert_exported_manual_root, assert_precompile_witness_round_trips, masm_push_word,
};

// Each fixture concatenates the raw FIPS 204 public key and signature. OpenSSL 3.6.3 signed
// the little-endian word [1, 2, 3, 4] with empty context, seed 00..1f and deterministic signing.
fn signed_word() -> Word {
    Word::from([1u32, 2, 3, 4])
}

fn run(
    module: &str,
    proc: &str,
    key: Word,
    message: Word,
    advice: &[Felt],
) -> Result<ExecutionOutput, ExecutionError> {
    let msg = masm_push_word(&message);
    let pk = masm_push_word(&key);
    let source = format!(
        "begin {msg} {pk} exec.::miden::core::crypto::dsa::{module}::{proc} exec.::miden::core::sys::truncate_stack end"
    );
    let stack = advice.iter().map(Felt::as_canonical_u64).collect::<Vec<_>>();
    build_test!(&source, &[], &stack).execute_for_output().map(|(output, _)| output)
}

#[test]
fn ml_dsa_rust_signatures_settle_end_to_end() {
    check_rust_signer::<MlDsa44>(ParameterSet::MlDsa44, "ml_dsa_44");
    check_rust_signer::<MlDsa65>(ParameterSet::MlDsa65, "ml_dsa_65");
    check_rust_signer::<MlDsa87>(ParameterSet::MlDsa87, "ml_dsa_87");
}

fn check_rust_signer<P: MlDsaParams>(set: ParameterSet, module: &str) {
    let mut rng = ChaCha20Rng::from_seed([0x61; 32]);
    let signing_key = SigningKey::<P>::with_rng(&mut rng);
    let public_key_bytes = signing_key.public_key().to_bytes();
    let restored = SigningKey::<P>::from_seed(signing_key.as_seed());
    assert_eq!(restored.public_key().to_bytes(), public_key_bytes);

    // Exercise all eight bytes of the word elements through signing and MASM framing.
    let message = Word::new([Felt::ONE, -Felt::ONE, Felt::from_u32(u32::MAX), -Felt::from_u32(2)]);
    let signature_bytes = restored.sign_with_rng(message, &mut rng).unwrap().to_bytes();
    let public_key = PublicKey::<P>::from_bytes(&public_key_bytes).unwrap();
    let signature = Signature::<P>::from_bytes(&signature_bytes).unwrap();
    assert!(public_key.verify(message, &signature));
    assert!(!public_key.verify(signed_word(), &signature));

    let prepared = PreparedPublicKey::new(set, &public_key_bytes).unwrap();
    let advice = prepared.encode_signature(message, &signature_bytes).unwrap();
    assert_signature_settles(module, prepared.to_commitment(), message, &advice);
}

fn assert_signature_settles(module: &str, key: Word, message: Word, advice: &[Felt]) {
    use miden_core::proof::{HashFunction, PrecompileStatus};
    use miden_core_lib::CoreLibrary;
    use miden_processor::{DefaultHost, Processor};
    use miden_prover::Prover;
    use miden_verifier::{ExecutionProof, Verifier};

    let inputs: Vec<_> = key.iter().chain(message.iter()).map(Felt::as_canonical_u64).collect();
    let source = format!("begin exec.::miden::core::crypto::dsa::{module}::verify end");
    let stack: Vec<_> = advice.iter().map(Felt::as_canonical_u64).collect();
    let test = build_test!(&source, &inputs, &stack);
    let (program, ..) = test.compile().unwrap();
    let mut host = DefaultHost::default().with_library(&CoreLibrary::default()).unwrap();
    let output = Processor::new(&program)
        .with_stack_inputs(test.stack_inputs)
        .with_advice(test.advice_inputs)
        .record_witness()
        .run_sync(&mut host)
        .unwrap();
    let prover = Prover::new().with_hash_fn(HashFunction::Eidos);
    let bytes = prover.prove(output.witness).unwrap().to_bytes();
    let deferred = ExecutionProof::read_from_bytes(&bytes).unwrap();
    let verifier = Verifier::new();
    let outcome = verifier.verify(&output.claim, &deferred).unwrap();
    let root = outcome
        .outstanding_precompile_root()
        .expect("ML-DSA must defer its SHAKE256 calls");
    let PrecompileStatus::Deferred(witness) = deferred.precompile() else {
        panic!("expected the signature's SHAKE256 witness");
    };
    let settlement = prover.prove_precompiles(vec![witness.clone()]).unwrap();
    assert_eq!(settlement.roots, [root]);
    let complete = deferred.complete(settlement).unwrap();
    assert!(verifier.verify(&output.claim, &complete).unwrap().is_complete());
}

#[test]
fn ml_dsa_word_verifiers_export_only_three_shake256_claims() {
    for (set, module, pk_bytes, seed_len, w1_len, vector) in [
        (
            ParameterSet::MlDsa44,
            "ml_dsa_44",
            1312,
            32,
            768,
            &include_bytes!("ml_dsa/ml_dsa_44.bin")[..],
        ),
        (
            ParameterSet::MlDsa65,
            "ml_dsa_65",
            1952,
            48,
            768,
            &include_bytes!("ml_dsa/ml_dsa_65.bin")[..],
        ),
        (
            ParameterSet::MlDsa87,
            "ml_dsa_87",
            2592,
            64,
            1024,
            &include_bytes!("ml_dsa/ml_dsa_87.bin")[..],
        ),
    ] {
        let (pk, sig) = vector.split_at(pk_bytes);
        let key = PreparedPublicKey::new(set, pk).unwrap();
        let advice = key.encode_signature(signed_word(), sig).expect("OpenSSL signature verifies");
        let logged = run(module, "verify", key.to_commitment(), signed_word(), &advice).unwrap();
        assert!(logged.advice.stack().is_empty());
        assert_precompile_witness_round_trips(&logged);
        let manual = run(
            module,
            "verify_with_root adv.export_deferred_witness",
            key.to_commitment(),
            signed_word(),
            &advice,
        )
        .unwrap();
        let witness = assert_exported_manual_root(&manual, 0);
        let returned_root = manual.stack.get_word(0).unwrap();
        assert_eq!(logged.precompile_root(), fold_deferred_root(TRUE_DIGEST, returned_root));
        let mut hashes = BTreeMap::new();
        for entry in witness.entries() {
            match entry {
                PrecompileWitnessEntry::Data { frame, chunks } => {
                    assert_eq!(frame.domain(), Fips202PrecompileDomain::TAG);
                    let [op, input, output] = frame.params();
                    assert_eq!(op, 1);
                    let (message, digest) = decode_shake256(input, output, chunks).unwrap();
                    let leaf = Node::try_data(*frame, chunks.as_slice()).unwrap().digest();
                    let previous = hashes.insert(input as usize, (message, digest, leaf));
                    assert!(previous.is_none());
                },
                PrecompileWitnessEntry::Join { .. } => (),
                _ => panic!("unexpected signature witness entry"),
            }
        }
        assert_eq!(hashes.len(), 3);
        let word: Vec<_> = [1u64, 2, 3, 4].into_iter().flat_map(u64::to_le_bytes).collect();
        let input = [shake256(pk, 64), vec![0, 0], word].concat();
        // Witness traversal order is independent of the signature's left-associated claim tree.
        let (message_input, mu, message_leaf) = &hashes[&98];
        assert_eq!(message_input, &input);
        assert_eq!(mu, &shake256(&input, 64));
        let (seed, stream, sampler_leaf) = &hashes[&seed_len];
        assert_eq!(seed, &sig[..seed_len]);
        assert_eq!(stream, &shake256(seed, 272));
        let (commitment_input, challenge, commitment_leaf) = &hashes[&(64 + w1_len)];
        assert!(commitment_input.starts_with(mu));
        assert_eq!(challenge, seed);
        let expected_root =
            Node::and(Node::and(*message_leaf, *sampler_leaf).digest(), *commitment_leaf).digest();
        assert_eq!(returned_root, expected_root);

        if set == ParameterSet::MlDsa44 {
            assert_appends_to_previous_root(key.to_commitment(), &advice, expected_root);
            use miden_precompiles_stark::prover::{HashFunction, prove_precompiles};
            let settlement = prove_precompiles(vec![witness.clone()], HashFunction::Eidos).unwrap();
            assert_eq!(settlement.roots, [expected_root]);
            miden_precompiles_stark::verifier::verify_deferred(&settlement.proof, expected_root)
                .unwrap();
        }
        for graph in [witness, logged.precompile_witness.unwrap()] {
            graph
                .prepare(
                    Arc::new(miden_precompiles::registry()),
                    &miden_precompiles::default_verification_precompile_limits(),
                )
                .unwrap()
                .evaluate()
                .unwrap();
        }
    }
}

fn assert_appends_to_previous_root(key: Word, advice: &[Felt], expected_root: Word) {
    // Log an empty SHAKE256 call before the signature. Its input and output each
    // occupy one zero-padded chunk, and its obligation survives the signature call.
    let frame = shake256_frame(0, 0);
    let prefix = Node::try_data(frame, [[Felt::ZERO; 8]; 2]).unwrap().digest();
    let source = format!(
        "begin push.0.0.128 exec.::miden::core::precompiles::hashes::fips202::shake256_with_root
        exec.::miden::core::precompiles::log_deferred {} {}
        exec.::miden::core::crypto::dsa::ml_dsa_44::verify exec.::miden::core::sys::truncate_stack end",
        masm_push_word(&signed_word()), masm_push_word(&key),
    );
    let stack: Vec<_> = advice.iter().map(Felt::as_canonical_u64).collect();
    let (composed, _) = build_test!(&source, &[], &stack).execute_for_output().unwrap();
    assert_eq!(
        composed.precompile_root(),
        fold_deferred_root(fold_deferred_root(TRUE_DIGEST, prefix), expected_root)
    );
}

#[test]
fn ml_dsa_rejects_nonzero_hint_padding() {
    const ROWS: usize = 4;
    const OMEGA: usize = 80;
    let (pk, sig) = include_bytes!("ml_dsa/ml_dsa_44.bin").split_at(1312);
    let key = PreparedPublicKey::new(ParameterSet::MlDsa44, pk).unwrap();
    assert!(Signature::<MlDsa44>::from_bytes(sig).is_some());
    assert!(key.encode_signature(signed_word(), sig).is_some());

    // The last row's end offset points to the first unused hint byte.
    let mut sig = sig.to_vec();
    let hints = sig.last_chunk_mut::<{ OMEGA + ROWS }>().unwrap();
    let used = hints[OMEGA + ROWS - 1] as usize;
    assert!(used < OMEGA);
    hints[used] = 1;
    assert!(Signature::<MlDsa44>::from_bytes(&sig).is_none());
    assert!(key.encode_signature(signed_word(), &sig).is_none());
}

#[test]
fn ml_dsa_rejects_changed_message_key_and_advice() {
    let (pk, sig) = include_bytes!("ml_dsa/ml_dsa_44.bin").split_at(1312);
    let key = PreparedPublicKey::new(ParameterSet::MlDsa44, pk).unwrap();
    let message = signed_word();
    let advice = key.encode_signature(message, sig).unwrap();
    let mut wrong_message = message;
    wrong_message[0] += Felt::ONE;
    assert!(key.encode_signature(wrong_message, sig).is_none());
    let reject = |pk, msg, stack: &[Felt], reason| {
        let err = run("ml_dsa_44", "verify", pk, msg, stack).expect_err(reason);
        assert!(
            matches!(
                err.kind(),
                ProcessorError::Operation(
                    OperationError::FailedAssertion { err_code, .. }
                    | OperationError::U32AssertionFailed { err_code, .. }
                ) if *err_code == error_code_from_msg(reason)
            ),
            "{reason}: {err:?}"
        );
    };
    reject(
        key.to_commitment(),
        wrong_message,
        &advice,
        "ML-DSA challenge seed is not the hash of the commitment",
    );
    reject(
        Word::default(),
        message,
        &advice,
        "ML-DSA prepared key does not match the public key",
    );

    // ML-DSA-44 has four response polynomials and four matrix rows. Each row in advice
    // contains five prepared-key polynomials followed by four row-witness polynomials.
    const N: usize = 256;
    const POINT: usize = (64 + 32) / 4;
    const RESPONSE: usize = POINT + 4;
    const ROWS: usize = RESPONSE + 4 * 2 * N;
    const FIRST_Y: usize = ROWS + 5 * N;
    const HINTS: usize = ROWS + 4 * (5 + 4) * N;
    assert_ne!(advice[HINTS], Felt::ZERO);
    for (index, value, reason) in [
        (
            POINT,
            advice[POINT] + Felt::ONE,
            "ML-DSA evaluation point does not match the transcript",
        ),
        (RESPONSE, -Felt::ONE, "ML-DSA value is not a u32"),
        (
            RESPONSE + N,
            advice[RESPONSE + N] + Felt::ONE,
            "ML-DSA response is out of bounds",
        ),
        (FIRST_Y, advice[FIRST_Y] + Felt::ONE, "ML-DSA row identity does not hold"),
        (HINTS, Felt::from_u32(81), "ML-DSA hints are not valid"),
        (HINTS + 1, Felt::from_u32(1024), "ML-DSA hints are not valid"),
    ] {
        let mut changed = advice.clone();
        changed[index] = value;
        reject(key.to_commitment(), message, &changed, reason);
    }
}

#[test]
fn ml_dsa_sampler_rejects_each_non_u32_input_limb() {
    use crate::helpers::InputError::Assertion;

    let source = "use {STREAM} from test::ml_dsa_core
        begin
            push.STREAM repeat.3 adv_push dup.1 mem_store add.1 end drop
            push.217.3 exec.::test::ml_dsa_core::begin_challenge
        end";
    let wide = 1u64 << 32;
    // The low sign limb enters field addition. The high sign and candidate limbs enter u32 ops.
    for index in 0..3 {
        let mut limbs = [0; 3];
        limbs[index] = wide;
        let test = build_test!(source, &[], &limbs).with_module(
            "test::ml_dsa_core",
            include_str!("../../asm/crypto/dsa/ml_dsa/common.masm"),
        );
        Assertion("ML-DSA value is not a u32").check(test.execute().unwrap_err());
    }
}

#[test]
fn ml_dsa_sampler_accepts_the_last_byte_of_its_second_block() {
    use miden_core::utils::bytes_to_packed_u32_elements;
    use miden_processor::ContextId;

    for tau in [39usize, 49, 60] {
        for missing in [0, 1] {
            // All candidates before the suffix exceed the first position. Each suffix byte
            // selects its own position. With one fewer candidate, the last position is unfilled.
            let mut stream = [255u8; 272];
            stream[..8].fill(0);
            let start = stream.len() - tau + missing;
            for (i, byte) in stream[start..].iter_mut().enumerate() {
                *byte = (256 - tau + i) as u8;
            }
            let limbs: Vec<_> = bytes_to_packed_u32_elements(&stream)
                .iter()
                .map(Felt::as_canonical_u64)
                .collect();
            let source = format!(
                "use {{STREAM}} from test::ml_dsa_core
                begin push.STREAM repeat.68 adv_push dup.1 mem_store add.1 end drop
                push.{}.68 exec.::test::ml_dsa_core::begin_challenge swap drop end",
                256 - tau
            );
            let (out, _) = build_test!(&source, &[], &limbs)
                .with_module(
                    "test::ml_dsa_core",
                    include_str!("../../asm/crypto/dsa/ml_dsa/common.masm"),
                )
                .execute_for_output()
                .unwrap();
            assert_eq!(out.stack.get_element(0), Some(Felt::from_u32(missing as u32)));
            for position in (256 - tau)..(256 - missing) {
                let coefficient = out
                    .memory
                    .read_element(ContextId::root(), Felt::from_u32(position as u32))
                    .unwrap();
                assert_eq!(coefficient, Felt::ONE);
            }
        }
    }
}
