//! ML-KEM encapsulation in the core library (`miden::core::crypto::kem`), checked against native
//! encapsulation and decapsulation in `miden-crypto`.
//!
//! The native comparison runs each entry with twelve caller values below the public key and
//! an unrelated claim already logged. The entry must preserve those values and account for
//! the incoming deferred root.

use std::sync::Arc;

use miden_core::{
    Felt, Word,
    advice::AdviceStack,
    deferred::{EidosFrame, Node, PrecompileWitnessEntry, TRUE_DIGEST, fold_deferred_root},
    field::{ExtensionField, Field, PrimeCharacteristicRing, QuadFelt},
    mast::error_code_from_msg,
    program::domain::Fips202PrecompileDomain,
    utils::bytes_to_packed_u32_elements,
};
use miden_core_lib::kem::ml_kem::{
    EncapsulationAdvice, PreparedEncapsulationKey, ciphertext_commitment,
};
use miden_crypto::{
    hash::eidos::{
        Eidos, EidosDomain,
        domains::{
            ML_KEM_EIDOS_PUBLIC_KEY, ML_KEM_PREPARED_KEY, ML_KEM_PUBLIC_KEY, ML_KEM_ROW_CHALLENGE,
        },
    },
    kem::ml_kem::{Ciphertext, DecapsulationKey, MlKemError, ParameterSet, SharedSecret, Suite},
};
use miden_processor::{
    ContextId, ExecutionError, ExecutionOutput, ProcessorError, operation::OperationError,
};
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{Rng, SeedableRng},
};

use crate::{
    helpers::decode_exported_witness,
    precompiles::helpers::{assert_settled, read_memory_felts},
};

/// The caller's values below the public key. The entries must leave them as they found them.
const CALLER_STACK: [u64; 12] = [101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112];
/// Logs an empty SHAKE256 claim before the entry runs.
const PREFIX: &str =
    "push.0.0.128 exec.::miden::core::precompiles::hashes::fips202::shake256_with_root
    exec.::miden::core::precompiles::log_deferred";
/// The address of the ciphertext in the memory of the entry's `call` (`CIPHERTEXT` in
/// `ml_kem::common`).
const CIPHERTEXT: u32 = 768;
/// The coefficients of a polynomial.
const N: usize = 256;
/// The modulus q.
const Q: i64 = 3329;
/// The least multiple of 2^11 whose product with q exceeds u32::MAX.
const Z_SCALE: i64 = ((1_i64 << 32) / Q / 2048 + 1) * 2048;
/// Where H(ek), the point alpha and the row blocks start in the advice:
/// `[m(8), H(ek)(8), alpha(2), 0, 0, rows]`. Each row block holds k key polynomials and the three
/// witness polynomials of the row: s z, g + B and h.
const EK_HASH: usize = 8;
const ALPHA: usize = 16;
const ROWS: usize = 20;

// TESTS
// ================================================================================================

/// Compare the VM's ciphertext, commitment and shared secret with native encapsulation.
/// Only the FIPS entry should extend the incoming root.
#[test]
fn ml_kem_encapsulate_matches_native_encapsulation() {
    for (seed, (set, suite)) in combinations().enumerate() {
        let case = format!("{set} in the {suite} suite");
        let (recipient, key, message) = prepare(seed as u64, set, suite);
        let (ciphertext, secret, advice) = key.encapsulate_internal(&message);
        let received = Ciphertext::from_bytes(set, suite, ciphertext.as_bytes()).unwrap();
        let recovered = recipient.decapsulate(&received).unwrap();
        assert_eq!(recovered.as_bytes(), secret.as_bytes(), "{case}");

        let (output, results) = run(set, suite, ENCAPSULATE, key.to_commitment(), &advice);
        assert_results(&results, &secret, ciphertext_commitment(&received), &case);
        let [context] = ciphertext_contexts(&output);
        let written = ciphertext_in_vm(&output, context, received.as_bytes().len());
        assert_eq!(written, received.as_bytes(), "{case}: the ciphertext");

        match suite {
            Suite::Fips => {
                let ek_hash = suite.h(&key.encapsulation_key().to_bytes());
                let claims = join_in_call_order(&fips_claims(set, &message, &ek_hash));
                assert_eq!(output.precompile_root(), fold_deferred_root(prefix_root(), claims));
                output
                    .precompile_witness
                    .expect("the prefix and the claims of G and PRF")
                    .prepare(
                        Arc::new(miden_precompiles::registry()),
                        &miden_precompiles::default_verification_precompile_limits(),
                    )
                    .unwrap()
                    .evaluate()
                    .unwrap();
            },
            Suite::Eidos => assert_eq!(output.precompile_root(), prefix_root(), "{case}"),
        }
    }
}

/// Build the expected root independently from the native hashes. Export the graph from
/// the returned root because the entry leaves the caller's logged root unchanged.
#[test]
fn ml_kem_encapsulate_with_root_returns_the_claims_in_call_order() {
    let mut batch = Vec::new();
    for set in ParameterSet::ALL {
        let suite = Suite::Fips;
        let (_, key, message) = prepare(set.k() as u64, set, suite);
        let (ciphertext, secret, advice) = key.encapsulate_internal(&message);

        let (output, results) = run(set, suite, EXPORT_ROOT, key.to_commitment(), &advice);
        assert_results(&results, &secret, ciphertext_commitment(&ciphertext), &set.to_string());
        let ek_hash = suite.h(&key.encapsulation_key().to_bytes());
        let leaves = fips_claims(set, &message, &ek_hash);
        let returned = Word::new(results[12..].try_into().unwrap());
        assert_eq!(returned, join_in_call_order(&leaves), "{set}");
        assert_eq!(output.precompile_root(), prefix_root(), "{set}");

        let exported = output.advice.get_mapped_values(&returned).expect("the exported graph");
        let witness = decode_exported_witness(exported);
        let prepared = witness
            .clone()
            .prepare(
                Arc::new(miden_precompiles::registry()),
                &miden_precompiles::default_verification_precompile_limits(),
            )
            .unwrap();
        assert_eq!(prepared.root(), returned, "{set}: the root of the exported graph");
        let mut claims = Vec::new();
        let mut joins = 0;
        for entry in witness.entries() {
            match entry {
                PrecompileWitnessEntry::Data { frame, chunks } => {
                    assert_eq!(frame.domain(), Fips202PrecompileDomain::TAG, "{set}");
                    let leaf = Node::try_data(*frame, chunks.as_slice()).unwrap().digest();
                    claims.push((frame.params()[0], leaf));
                },
                PrecompileWitnessEntry::Join { .. } => joins += 1,
                _ => panic!("{set}: an entry that is neither a claim nor a join"),
            }
        }
        let mut expected: Vec<_> =
            (0..leaves.len()).map(|i| (if i == 0 { 2 } else { 1 }, leaves[i])).collect();
        // The order of the entries is the export's; the root fixes the order of the joins.
        let sort = |claims: &mut Vec<(u32, Word)>| {
            claims.sort_by_key(|(op, leaf)| (*op, leaf.map(|e| e.as_canonical_u64())))
        };
        sort(&mut claims);
        sort(&mut expected);
        assert_eq!(claims, expected, "{set}: the claims of the exported graph");
        assert_eq!(joins, leaves.len() - 1, "{set}: the joins of the exported graph");

        batch.push((witness, returned));
    }
    assert_settled(batch);
}

/// Two calls use the same addresses in distinct contexts. The caller owns the word at the
/// same address in the root context, even after the second call.
#[test]
fn ml_kem_ciphertext_buffers_are_local_to_each_call() {
    let set = ParameterSet::MlKem512;
    let (_, key, _) = prepare(17, set, Suite::Eidos);
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let (ct1, _, advice1) = key.encapsulate_with_rng(&mut rng);
    let (ct2, _, advice2) = key.encapsulate_with_rng(&mut rng);
    assert_ne!(ct1.as_bytes(), ct2.as_bytes());

    let source = format!(
        "begin
            push.4.3.2.1 mem_storew_le.{CIPHERTEXT} dropw
            repeat.2
                dupw exec.::miden::core::crypto::kem::ml_kem_512_eidos::encapsulate
                dropw dropw dropw
            end
        end"
    );
    let inputs: Vec<_> = key.to_commitment().iter().map(Felt::as_canonical_u64).collect();
    let advice: AdviceStack = advice1.elements().chain(advice2.elements()).collect();
    let (output, _) = build_test!(&source, &inputs, advice).execute_for_output().unwrap();
    assert!(output.advice.stack().is_empty());
    let [ctx1, ctx2] = ciphertext_contexts(&output);
    assert_eq!(ciphertext_in_vm(&output, ctx1, set.ciphertext_len()), ct1.as_bytes());
    assert_eq!(ciphertext_in_vm(&output, ctx2, set.ciphertext_len()), ct2.as_bytes());
    assert_eq!(read_memory_felts(&output, CIPHERTEXT, 4), [1, 2, 3, 4].map(Felt::from_u32));
}

/// Check which assertion rejects each mutation. A later failure can mask a missing check.
#[test]
fn ml_kem_rejects_bad_inputs_at_the_responsible_check() {
    for (seed, (set, suite)) in combinations().enumerate() {
        let case = format!("{set} in the {suite} suite");
        let (recipient, key, message) = prepare(seed as u64, set, suite);
        let ek = key.encapsulation_key().to_bytes();
        let (ciphertext, _, advice) = key.encapsulate_internal(&message);
        let advice: Vec<Felt> = advice.elements().collect();
        let reject = |public_key: Word, advice: &[Felt], reason: &str| {
            let err = execute(set, suite, ENCAPSULATE, public_key, advice.iter().copied())
                .expect_err(reason);
            assert!(
                matches!(
                    err.kind(),
                    ProcessorError::Operation(OperationError::FailedAssertion { err_code, .. }) if *err_code == error_code_from_msg(reason)
                ),
                "{case}: {reason}: {err:?}"
            );
        };

        // The first coefficient of t_0 set to 4095, which is not below q.
        let mut malformed = ek.clone();
        malformed[0] = 0xff;
        malformed[1] |= 0x0f;
        assert!(
            matches!(
                PreparedEncapsulationKey::new(set, suite, &malformed),
                Err(MlKemError::InvalidEncapsulationKey)
            ),
            "{case}"
        );
        assert!(
            matches!(
                PreparedEncapsulationKey::new(set, suite, &ek[1..]),
                Err(MlKemError::InvalidLength { expected, actual })
                    if expected == ek.len() && actual == ek.len() - 1
            ),
            "{case}"
        );

        // The same prepared key and H(ek), committed in the public-key domain of the other suite.
        let other = match suite {
            Suite::Fips => Suite::Eidos,
            Suite::Eidos => Suite::Fips,
        };
        assert_eq!(public_key_in(suite, set, &advice), key.to_commitment(), "{case}");
        let reason = "ML-KEM prepared key does not match the public key";
        reject(public_key_in(other, set, &advice), &advice, reason);

        // Honest rows hold at every point. Changing only the point to u = (0, 1) must reach
        // the transcript check, which runs after both row assertions.
        let u = [Felt::ZERO, Felt::ONE];
        let mut at_u = advice.clone();
        at_u[ALPHA..ALPHA + 2].copy_from_slice(&u);
        reject(
            key.to_commitment(),
            &at_u,
            "ML-KEM evaluation point does not match the transcript",
        );
        // Since u^2 is in the base field and N is even, so is c = -(u^N + 1). In reverse
        // evaluation, h[255] and h[254] have weights c and c*u. Adding 1/c to one coefficient
        // produces (1, 0) or (0, 1), testing each coordinate independently.
        let weight = -(QuadFelt::new(u).exp_u64(N as u64) + QuadFelt::ONE);
        let c: Felt = weight.as_base().expect("the weight is in the base field");
        let delta = c.try_inverse().expect("the weight is nonzero");
        let h_last = ROWS + (set.k() + 3) * N - 1;
        for coefficient in [h_last, h_last - 1] {
            let mut changed = at_u.clone();
            changed[coefficient] += delta;
            reject(key.to_commitment(), &changed, "ML-KEM row identity does not hold");
        }

        // Honest row identities hold at any point. Only the transcript check should fail.
        let ek_hash = suite.h(&ek);
        let point = transcript_point(set, suite, &message, &ek_hash, &advice);
        assert_eq!(point, [advice[ALPHA], advice[ALPHA + 1]], "{case}: the fixture's point");
        for coordinate in [ALPHA, ALPHA + 1] {
            let mut moved = advice.clone();
            moved[coordinate] += Felt::ONE;
            reject(
                key.to_commitment(),
                &moved,
                "ML-KEM evaluation point does not match the transcript",
            );
        }

        // Check each limb of m and H(ek) and each of the first eight biased quotients
        // independently. Without the range check, changing a quotient would still break the row
        // identity.
        let g_0 = ROWS + (set.k() + 1) * N;
        let too_large = Felt::new(1 << 32).unwrap();
        for index in [0, EK_HASH, g_0].into_iter().flat_map(|start| start..start + 8) {
            let mut wide = advice.clone();
            wide[index] = too_large;
            let err = execute(set, suite, ENCAPSULATE, key.to_commitment(), wide)
                .expect_err("a limb above u32::MAX");
            assert_not_u32(&err, too_large, &format!("{case}, advice[{index}]"));
        }

        // A ciphertext changed in delivery no longer matches the commitment, and the recipient
        // derives another secret from it.
        let mut delivered = ciphertext.as_bytes().to_vec();
        delivered[0] ^= 1;
        let delivered = Ciphertext::from_bytes(set, suite, &delivered).unwrap();
        assert_ne!(ciphertext_commitment(&delivered), ciphertext_commitment(&ciphertext));
        let secret = recipient.decapsulate(&delivered).unwrap();
        let expected = recipient.decapsulate(&ciphertext).unwrap();
        assert_ne!(secret.as_bytes(), expected.as_bytes(), "{case}");
    }
}

/// Both suites share the compression code. For each width, check the two accepted endpoints
/// on the processor. Moving z by q keeps the same residue but crosses the opposite endpoint.
#[test]
fn ml_kem_compression_accepts_exactly_its_window() {
    let suite = Suite::Fips;
    for set in ParameterSet::ALL {
        let k = set.k();
        let (_, key, _) = prepare(k as u64, set, suite);
        let ek_hash = suite.h(&key.encapsulation_key().to_bytes());
        // (First message byte, row, coefficient, z + noise + message term).
        // The remaining message bytes are zero. Each group covers u low/high and v low/high.
        let edges = match set {
            ParameterSet::MlKem512 => {
                [(0, 1, 24, -1), (4, 1, 8, 3327), (18, 2, 22, -104), (9, 2, 196, 3224)]
            },
            ParameterSet::MlKem768 => {
                [(0, 2, 192, -1), (4, 2, 155, 3327), (15, 3, 98, -104), (2, 3, 72, 3224)]
            },
            ParameterSet::MlKem1024 => {
                [(6, 1, 233, 0), (1, 2, 94, 3328), (17, 4, 228, -52), (3, 4, 7, 3276)]
            },
        };
        for (first_byte, row, coefficient, edge) in edges {
            let case = format!("{set}, message {first_byte}, row {row}, coefficient {coefficient}");
            let mut message = [0; 32];
            message[0] = first_byte;
            let (_, _, advice) = key.encapsulate_internal(&message);
            let mut advice: Vec<Felt> = advice.elements().collect();
            let z = ROWS + row * (k + 3) * N + k * N + coefficient;
            let d = if row == k { set.dv() } else { set.du() };
            let (_, coins) = suite.g(&message, &ek_hash);
            let mut stream = vec![0; 64 * set.eta2()];
            suite.prf(coins.as_bytes(), (k + row) as u8, &mut stream);
            let bit = (message[coefficient / 8] >> (coefficient % 8)) & 1;
            let mu = if row == k { i64::from(bit) * ((Q + 1) / 2) } else { 0 };
            let noise = cbd_residue(&stream, set.eta2(), coefficient);
            assert_eq!(signed(advice[z]), (edge - noise - mu) * Z_SCALE, "{case}");
            execute(set, suite, ENCAPSULATE, key.to_commitment(), advice.iter().copied())
                .unwrap_or_else(|e| panic!("{case}: the edge is inside the window: {e:?}"));
            let point = transcript_point(set, suite, &message, &ek_hash, &advice);
            assert_eq!(point, advice[ALPHA..ALPHA + 2], "{case}: the fixture's point");

            // Move to the other side of the window while preserving z + q g. Recompute
            // the transcript point so only the compression dividend is out of range.
            let start = -(Q / 2 / (1 << d));
            let step = if edge == start {
                Q
            } else {
                assert_eq!(edge, start + Q - 1, "{case}");
                -Q
            };
            advice[z] += signed_felt(step * Z_SCALE);
            advice[z + N] -= signed_felt(step.signum());
            let point = transcript_point(set, suite, &message, &ek_hash, &advice);
            advice[ALPHA..ALPHA + 2].copy_from_slice(&point);

            let err = execute(set, suite, ENCAPSULATE, key.to_commitment(), advice)
                .expect_err("a coefficient outside the window");
            let w = Z_SCALE >> d;
            let dividend = signed_felt(w * ((edge + step) * (1 << d) + Q / 2));
            assert_not_u32(&err, dividend, &case);
        }
    }
}

fn assert_not_u32(err: &ExecutionError, value: Felt, case: &str) {
    assert!(
        matches!(
            err.kind(),
            ProcessorError::Operation(OperationError::U32AssertionFailed {
                err_code, invalid_values, ..
            }) if *err_code == error_code_from_msg("ML-KEM value is not a u32")
                && invalid_values.contains(&value)
        ),
        "{case}: {err:?}"
    );
}

/// Dropping the shared secret from the public stack leaves it in the FIPS witness.
/// Derive the expected root independently from the native G and PRF outputs.
#[test]
fn ml_kem_512_proofs_leave_only_the_fips_claims_outstanding() {
    use miden_core::program::{StackInputs, StackOutputs};
    use miden_core_lib::CoreLibrary;
    use miden_processor::{DefaultHost, Processor, WitnessOutput, advice::AdviceInputs};
    use miden_prover::Prover;
    use miden_verifier::{ExecutionProof, Verifier};

    let set = ParameterSet::MlKem512;
    for suite in Suite::ALL {
        let (_, key, message) = prepare(0, set, suite);
        let (ciphertext, _, advice) = key.encapsulate_internal(&message);
        let module = match suite {
            Suite::Fips => "ml_kem_512",
            Suite::Eidos => "ml_kem_512_eidos",
        };
        let source =
            format!("begin exec.::miden::core::crypto::kem::{module}::encapsulate dropw dropw end");
        let (program, ..) = build_test!(&source).compile().unwrap();
        let mut host = DefaultHost::default().with_library(&CoreLibrary::default()).unwrap();
        let advice = AdviceInputs::default().with_stack(advice.elements().collect());
        let WitnessOutput { claim, witness, .. } = Processor::new(&program)
            .with_stack_inputs(StackInputs::new(key.to_commitment().as_elements()).unwrap())
            .with_advice(advice)
            .record_witness()
            .run_sync(&mut host)
            .unwrap();
        let commitment = ciphertext_commitment(&ciphertext);
        let expected_stack = StackOutputs::new(commitment.as_elements()).unwrap();
        assert_eq!(*claim.stack_outputs(), expected_stack, "{suite}");

        let bytes = Prover::new().prove(witness).unwrap().to_bytes();
        let proof = ExecutionProof::read_from_bytes(&bytes).unwrap();
        let outcome = Verifier::new().verify(&claim, &proof).unwrap();
        let expected = match suite {
            Suite::Fips => {
                let ek_hash = suite.h(&key.encapsulation_key().to_bytes());
                let claims = join_in_call_order(&fips_claims(set, &message, &ek_hash));
                Some(fold_deferred_root(TRUE_DIGEST, claims))
            },
            Suite::Eidos => None,
        };
        assert_eq!(outcome.outstanding_precompile_root(), expected, "{suite}");
    }
}

#[test]
fn ml_kem_advice_debug_omits_its_elements() {
    let (_, key, message) = prepare(0, ParameterSet::MlKem512, Suite::Fips);
    let (_, _, advice) = key.encapsulate_internal(&message);
    assert_eq!(format!("{advice:?}"), "EncapsulationAdvice { .. }");
    assert_eq!(format!("{advice:#?}"), "EncapsulationAdvice { .. }");
}

// HELPERS
// ================================================================================================

/// Every parameter set in every suite.
fn combinations() -> impl Iterator<Item = (ParameterSet, Suite)> {
    ParameterSet::ALL
        .into_iter()
        .flat_map(|set| Suite::ALL.map(|suite| (set, suite)))
}

/// A recipient's key pair, the sender's prepared copy of its encapsulation key, and a message.
fn prepare(
    seed: u64,
    set: ParameterSet,
    suite: Suite,
) -> (DecapsulationKey, PreparedEncapsulationKey, [u8; 32]) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let recipient = DecapsulationKey::with_rng(set, suite, &mut rng);
    let ek = recipient.encapsulation_key().to_bytes();
    let key = PreparedEncapsulationKey::new(set, suite, &ek).unwrap();
    let mut message = [0; 32];
    rng.fill_bytes(&mut message);
    (recipient, key, message)
}

/// A public call and the number of words the caller must preserve.
#[derive(Clone, Copy)]
struct Entry {
    call: &'static str,
    result_words: usize,
}

const ENCAPSULATE: Entry = Entry { call: "encapsulate", result_words: 3 };
/// Export the graph and restore the returned root to its slot below K and the commitment.
const EXPORT_ROOT: Entry = Entry {
    call: "encapsulate_with_root movupw.3 adv.export_deferred_witness movdnw.3",
    result_words: 4,
};

/// Runs the entry after the logged prefix and returns its results from caller memory.
fn run(
    set: ParameterSet,
    suite: Suite,
    entry: Entry,
    public_key: Word,
    advice: &EncapsulationAdvice,
) -> (ExecutionOutput, Vec<Felt>) {
    let output = execute(set, suite, entry, public_key, advice.elements())
        .unwrap_or_else(|e| panic!("{} of {set} in the {suite} suite refused: {e:?}", entry.call));

    assert!(output.advice.stack().is_empty(), "advice left unread");
    let caller: Vec<u64> = (0..CALLER_STACK.len())
        .map(|i| output.stack.get_element(i).unwrap().as_canonical_u64())
        .collect();
    assert_eq!(caller, CALLER_STACK, "the caller's stack changed");
    let results = read_memory_felts(&output, 0, 4 * entry.result_words);
    (output, results)
}

/// Executes `entry` as [`run`] describes, on any advice.
fn execute(
    set: ParameterSet,
    suite: Suite,
    entry: Entry,
    public_key: Word,
    advice: impl IntoIterator<Item = Felt>,
) -> Result<ExecutionOutput, ExecutionError> {
    let suffix = match suite {
        Suite::Fips => "",
        Suite::Eidos => "_eidos",
    };
    let stores: String = (0..entry.result_words)
        .map(|i| format!(" mem_storew_le.{} dropw", 4 * i))
        .collect();
    let source = format!(
        "begin {PREFIX}
        exec.::miden::core::crypto::kem::ml_kem_{}{suffix}::{}{stores} end",
        256 * set.k(),
        entry.call
    );
    let inputs: Vec<u64> =
        public_key.iter().map(Felt::as_canonical_u64).chain(CALLER_STACK).collect();
    let advice: AdviceStack = advice.into_iter().collect();
    build_test!(&source, &inputs, advice)
        .execute_for_output()
        .map(|(output, _)| output)
}

/// Checks that `results` start with the shared secret as eight little-endian u32 limbs, followed
/// by the ciphertext commitment.
fn assert_results(results: &[Felt], secret: &SharedSecret, commitment: Word, case: &str) {
    let limbs: Vec<u8> = results[..8]
        .iter()
        .flat_map(|limb| u32::try_from(limb.as_canonical_u64()).unwrap().to_le_bytes())
        .collect();
    assert_eq!(limbs, secret.as_bytes(), "{case}: the shared secret");
    assert_eq!(Word::new(results[8..12].try_into().unwrap()), commitment, "{case}: commitment");
}

/// Context IDs follow the order of the calls. Require exactly one buffer per invocation.
fn ciphertext_contexts<const COUNT: usize>(output: &ExecutionOutput) -> [ContextId; COUNT] {
    let mut contexts = output.memory.contexts_at(CIPHERTEXT).filter(|ctx| !ctx.is_root());
    let result = core::array::from_fn(|_| contexts.next().expect("missing ciphertext buffer"));
    assert!(contexts.next().is_none(), "unexpected ciphertext buffer");
    result
}

fn ciphertext_in_vm(output: &ExecutionOutput, context: ContextId, len: usize) -> Vec<u8> {
    (0..(len / 4) as u32)
        .flat_map(|i| {
            let address = Felt::from_u32(CIPHERTEXT + i);
            let limb = output.memory.read_element(context, address).unwrap();
            u32::try_from(limb.as_canonical_u64()).unwrap().to_le_bytes()
        })
        .collect()
}

/// The public key of the prepared key and H(ek) in `advice`, committed in the public-key domain
/// of `suite`: the hash of H(ek) and the digest of the prepared key.
fn public_key_in(suite: Suite, set: ParameterSet, advice: &[Felt]) -> Word {
    let digest = key_digest(set, advice);
    let preimage: Vec<Felt> =
        advice[EK_HASH..EK_HASH + 8].iter().chain(digest.iter()).copied().collect();
    match suite {
        Suite::Fips => Eidos::hash_elements_in_domain(&preimage, ML_KEM_PUBLIC_KEY),
        Suite::Eidos => Eidos::hash_elements_in_domain(&preimage, ML_KEM_EIDOS_PUBLIC_KEY),
    }
}

/// The digest of the prepared key in `advice`: the key polynomials of every row block, hashed in
/// the domain ML_KEM_PREPARED_KEY.
fn key_digest(set: ParameterSet, advice: &[Felt]) -> Word {
    let k = set.k();
    let key: Vec<Felt> = advice[ROWS..]
        .chunks((k + 3) * N)
        .flat_map(|block| &block[..k * N])
        .copied()
        .collect();
    Eidos::hash_elements_in_domain(&key, ML_KEM_PREPARED_KEY)
}

/// The point that `check_point` requires for `advice`, computed from the native hashes of
/// `suite` and the advice: the transcript is the PRF streams of y as u32 limbs, the witness
/// polynomials of every row block, and the digest of the prepared key. Its digest d in the domain
/// ML_KEM_ROW_CHALLENGE gives alpha_0 = d_0 + 2^63 floor(d_2 / 2^32) and
/// alpha_1 = d_1 + 2^63 (d_2 mod 2^32).
fn transcript_point(
    set: ParameterSet,
    suite: Suite,
    message: &[u8; 32],
    ek_hash: &[u8; 32],
    advice: &[Felt],
) -> [Felt; 2] {
    let k = set.k();
    let (_, randomness) = suite.g(message, ek_hash);
    let mut transcript = Vec::new();
    for nonce in 0..k {
        let mut stream = vec![0; 64 * set.eta1()];
        suite.prf(randomness.as_bytes(), nonce as u8, &mut stream);
        transcript.extend(bytes_to_packed_u32_elements(&stream));
    }
    for block in advice[ROWS..].chunks((k + 3) * N) {
        transcript.extend_from_slice(&block[k * N..]);
    }
    transcript.extend(key_digest(set, advice).iter());
    let d = Eidos::hash_elements_in_domain(&transcript, ML_KEM_ROW_CHALLENGE);
    let d_2 = d[2].as_canonical_u64();
    let radix = Felt::new(1 << 63).unwrap();
    [
        d[0] + radix * Felt::from_u32((d_2 >> 32) as u32),
        d[1] + radix * Felt::from_u32(d_2 as u32),
    ]
}

/// Coefficient `c` of SamplePolyCBD_eta (FIPS 203, Algorithm 8) as a residue in 0 through q - 1.
fn cbd_residue(stream: &[u8], eta: usize, c: usize) -> i64 {
    let bit = |i: usize| i64::from((stream[i / 8] >> (i % 8)) & 1);
    let x: i64 = (0..eta).map(|j| bit(2 * c * eta + j)).sum();
    let y: i64 = (0..eta).map(|j| bit(2 * c * eta + eta + j)).sum();
    (x - y).rem_euclid(Q)
}

/// The field element of a signed integer of magnitude below p.
fn signed_felt(value: i64) -> Felt {
    if value < 0 {
        -Felt::new(value.unsigned_abs()).unwrap()
    } else {
        Felt::new(value as u64).unwrap()
    }
}

/// The signed integer of magnitude below p / 2 that a field element represents.
fn signed(value: Felt) -> i64 {
    let value = value.as_canonical_u64();
    if value > Felt::ORDER / 2 {
        -((Felt::ORDER - value) as i64)
    } else {
        value as i64
    }
}

/// The deferred root after the prefix: the empty SHAKE256 claim folded into the initial root.
fn prefix_root() -> Word {
    let frame = EidosFrame::new(Fips202PrecompileDomain::TAG, [1, 0, 0]);
    let claim = Node::try_data(frame, [[Felt::ZERO; 8]; 2]).unwrap().digest();
    fold_deferred_root(TRUE_DIGEST, claim)
}

/// The claims of a FIPS encapsulation of `message` in call order: the SHA3-512 claim of G on
/// m || H(ek), then a SHAKE256 claim of PRF on r || nonce for each nonce in order. The hash
/// outputs come from native ML-KEM.
fn fips_claims(set: ParameterSet, message: &[u8; 32], ek_hash: &[u8; 32]) -> Vec<Word> {
    let (secret, randomness) = Suite::Fips.g(message, ek_hash);
    // G hashes m || H(ek) with SHA3-512 (operation 2). Each PRF uses SHAKE256 (operation 1).
    let g_output = [secret.as_bytes(), &randomness.as_bytes()[..]].concat();
    let g = claim([2, 64, 64], &[&message[..], ek_hash].concat(), &g_output);
    let prf = (0..2 * set.k() + 1).map(|nonce| {
        let eta = if nonce < set.k() { set.eta1() } else { set.eta2() };
        let mut stream = vec![0; 64 * eta];
        Suite::Fips.prf(randomness.as_bytes(), nonce as u8, &mut stream);
        let input = [&randomness.as_bytes()[..], &[nonce as u8]].concat();
        claim([1, 33, stream.len() as u32], &input, &stream)
    });
    core::iter::once(g).chain(prf).collect()
}

/// The root that the hash layer builds from `claims`: each claim joined to the root so far, the
/// first as the root itself.
fn join_in_call_order(claims: &[Word]) -> Word {
    claims[1..]
        .iter()
        .fold(claims[0], |root, claim| Node::and(root, *claim).digest())
}

/// The digest of a FIPS 202 claim: the input, then the output, each as u32 limbs padded with
/// zeros to at least one chunk of eight.
fn claim(params: [u32; 3], input: &[u8], output: &[u8]) -> Word {
    let input = Node::chunks_from_bytes(input);
    let output = Node::chunks_from_bytes(output);
    let chunks = [input.payload().as_chunks(), output.payload().as_chunks()].concat();
    let frame = EidosFrame::new(Fips202PrecompileDomain::TAG, params);
    Node::try_data(frame, chunks).unwrap().digest()
}
