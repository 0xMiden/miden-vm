//! ML-KEM known answers and API tests for both suites.

mod vectors;

use alloc::vec::Vec;

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use super::*;
use crate::hash::eidos::{domains::ML_KEM_J, xof::eidos_xof};

/// The FIPS 203 encoding of `key`, which the public API reads but does not write.
#[allow(deprecated, reason = "the encoding of the ACVP vectors and the known answers")]
fn expanded_bytes(key: &DecapsulationKey) -> Vec<u8> {
    use ml_kem::ExpandedKeyEncoding;
    with_inner!(InnerDecapsulationKey, &key.inner, key => key.to_expanded_bytes().to_vec())
}

/// Sets the first coefficient of the 12-bit encoding at the start of `bytes` to `value`.
fn set_first_coefficient(bytes: &mut [u8], value: u16) {
    let [low, high] = value.to_le_bytes();
    bytes[0] = low;
    bytes[1] = (bytes[1] & 0xf0) | high;
}

/// `c` with the lowest bit of its first byte flipped.
fn modified(ciphertext: &Ciphertext) -> Ciphertext {
    let mut bytes = ciphertext.as_bytes().to_vec();
    bytes[0] ^= 1;
    Ciphertext::from_bytes(ciphertext.parameter_set(), ciphertext.suite(), &bytes).unwrap()
}

fn variants() -> impl Iterator<Item = (ParameterSet, Suite)> {
    ParameterSet::ALL
        .into_iter()
        .flat_map(|set| Suite::ALL.into_iter().map(move |suite| (set, suite)))
}

// KNOWN ANSWERS
// ================================================================================================

fn decode<const N: usize>(value: &str) -> [u8; N] {
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes).unwrap();
    bytes
}

fn check_key_generation(suite: Suite, case: &vectors::KeyGen) -> (Vec<u8>, Vec<u8>) {
    let set = case.set;
    let key = DecapsulationKey::from_seed(set, suite, &decode(case.seed));
    let ek = key.encapsulation_key().to_bytes();
    let dk = expanded_bytes(&key);
    assert_eq!(hex::encode(Sha3_256::digest(&ek)), case.ek_hash, "{set} {suite} ek");
    assert_eq!(hex::encode(Sha3_256::digest(&dk)), case.dk_hash, "{set} {suite} dk");
    (ek, dk)
}

fn check_encapsulation(
    set: ParameterSet,
    suite: Suite,
    ek: &[u8],
    message: &str,
    c_hash: &str,
    k: &str,
) -> Ciphertext {
    let key = EncapsulationKey::from_bytes(set, suite, ek).unwrap();
    let message = decode(message);
    let (ciphertext, secret) = key.encapsulate_internal(&message);
    assert_eq!(hex::encode(Sha3_256::digest(ciphertext.as_bytes())), c_hash, "{set} {suite} c");
    assert_eq!(hex::encode(secret.as_bytes()), k, "{set} {suite} K");
    let (derived, _) = suite.g(&message, &suite.h(ek));
    assert_eq!(derived.as_bytes(), secret.as_bytes(), "{set} {suite} G and H");
    ciphertext
}

#[test]
fn fips_key_generation_matches_acvp() {
    for case in vectors::KEY_GEN {
        check_key_generation(Suite::Fips, &case);
    }
}

#[test]
fn fips_encapsulation_matches_acvp() {
    for case in vectors::ENCAPSULATION {
        let ek = hex::decode(case.ek).unwrap();
        check_encapsulation(case.set, Suite::Fips, &ek, case.m, case.c_hash, case.k);
    }
}

#[test]
fn fips_decapsulation_matches_acvp() {
    for case in vectors::DECAPSULATION {
        let dk = hex::decode(case.dk).unwrap();
        let key = DecapsulationKey::from_expanded_bytes(case.set, Suite::Fips, &dk).unwrap();
        let c = hex::decode(case.c).unwrap();
        let ciphertext = Ciphertext::from_bytes(case.set, Suite::Fips, &c).unwrap();
        let secret = key.decapsulate(&ciphertext).unwrap();
        assert_eq!(hex::encode(secret.as_bytes()), case.k, "{}", case.set);
    }
}

#[test]
fn eidos_matches_known_answers() {
    for case in vectors::EIDOS {
        let set = case.key.set;
        let (ek, dk) = check_key_generation(Suite::Eidos, &case.key);
        let ciphertext = check_encapsulation(set, Suite::Eidos, &ek, case.m, case.c_hash, case.k);

        let key = DecapsulationKey::from_expanded_bytes(set, Suite::Eidos, &dk).unwrap();
        let secret = key.decapsulate(&ciphertext).unwrap();
        assert_eq!(hex::encode(secret.as_bytes()), case.k, "{set}");
        let rejected = key.decapsulate(&modified(&ciphertext)).unwrap();
        assert_eq!(hex::encode(rejected.as_bytes()), case.k_rejected, "{set} rejection");
    }
}

// BOTH SUITES
// ================================================================================================

/// A recipient recovers the sender's secret from the bytes the sender transmits.
#[test]
fn the_recipient_recovers_the_sender_secret() {
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    for (set, suite) in variants() {
        let recipient = DecapsulationKey::with_rng(set, suite, &mut rng);
        let ek = recipient.encapsulation_key().to_bytes();

        let sender_key = EncapsulationKey::from_bytes(set, suite, &ek).unwrap();
        // Encapsulation takes its message from the next 32 bytes of the generator.
        let mut message = [0; MESSAGE_LEN];
        rng.clone().fill_bytes(&mut message);
        let (ciphertext, sent) = sender_key.encapsulate_with_rng(&mut rng);
        assert_eq!(ciphertext.as_bytes().len(), set.ciphertext_len());
        let (expected_ciphertext, expected) = sender_key.encapsulate_internal(&message);
        assert_eq!(ciphertext.as_bytes(), expected_ciphertext.as_bytes(), "{set} {suite}");
        assert_eq!(sent.as_bytes(), expected.as_bytes(), "{set} {suite}");

        let received = Ciphertext::from_bytes(set, suite, ciphertext.as_bytes()).unwrap();
        let recovered = recipient.decapsulate(&received).unwrap();
        assert_eq!(recovered.as_bytes(), sent.as_bytes(), "{set} in the {suite} suite");
    }
}

#[test]
fn keys_round_trip_through_their_encodings() {
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    for (set, suite) in variants() {
        let key = DecapsulationKey::with_rng(set, suite, &mut rng);
        let ek = key.encapsulation_key();
        assert_eq!((key.parameter_set(), key.suite()), (set, suite));
        assert_eq!((ek.parameter_set(), ek.suite()), (set, suite));
        assert_eq!(ek.to_bytes().len(), set.encapsulation_key_len());
        assert_eq!(EncapsulationKey::from_bytes(set, suite, &ek.to_bytes()).unwrap(), ek);

        let seed = key.to_seed().expect("a generated key has a seed");
        let from_seed = DecapsulationKey::from_seed(set, suite, seed.as_bytes());
        assert_eq!(expanded_bytes(&from_seed), expanded_bytes(&key));

        let expanded = expanded_bytes(&key);
        assert_eq!(expanded.len(), set.decapsulation_key_len());
        let from_expanded = DecapsulationKey::from_expanded_bytes(set, suite, &expanded).unwrap();
        assert!(from_expanded.to_seed().is_none());
        assert_eq!(from_expanded.encapsulation_key(), ek);
    }
}

/// A modified ciphertext yields `J(z || c)`, with the `J` of the key's suite.
#[test]
fn implicit_rejection_returns_j_of_z_and_the_ciphertext() {
    let mut rng = ChaCha20Rng::seed_from_u64(3);
    for (set, suite) in variants() {
        let key = DecapsulationKey::with_rng(set, suite, &mut rng);
        let z = key.to_seed().unwrap().as_bytes()[32..].to_vec();
        let (ciphertext, _) = key.encapsulation_key().encapsulate_with_rng(&mut rng);
        let rejected = modified(&ciphertext);
        let input = [z.as_slice(), rejected.as_bytes()].concat();
        let j = match suite {
            Suite::Fips => {
                let mut hasher = Shake256::default();
                hasher.update(&input);
                let mut out = [0; 32];
                hasher.finalize_xof().read(&mut out);
                out.to_vec()
            },
            Suite::Eidos => eidos_xof(ML_KEM_J, &input, 32),
        };
        assert_eq!(key.decapsulate(&rejected).unwrap().as_bytes().as_slice(), j, "{set} {suite}");
    }
}

/// The suites are different schemes: from one seed they give different keys, and a ciphertext
/// decapsulated under the other suite's key yields another secret. A recipient must therefore
/// read the suite from the context of the ciphertext, not infer it.
#[test]
fn the_suites_do_not_interoperate() {
    let mut rng = ChaCha20Rng::seed_from_u64(4);
    for set in ParameterSet::ALL {
        let fips = DecapsulationKey::with_rng(set, Suite::Fips, &mut rng);
        let eidos =
            DecapsulationKey::from_seed(set, Suite::Eidos, fips.to_seed().unwrap().as_bytes());
        assert_ne!(fips.encapsulation_key().to_bytes(), eidos.encapsulation_key().to_bytes());

        let (ciphertext, sent) = eidos.encapsulation_key().encapsulate_with_rng(&mut rng);
        let as_fips = Ciphertext::from_bytes(set, Suite::Fips, ciphertext.as_bytes()).unwrap();
        assert_ne!(fips.decapsulate(&as_fips).unwrap().as_bytes(), sent.as_bytes());
        assert_eq!(eidos.decapsulate(&ciphertext).unwrap().as_bytes(), sent.as_bytes());
    }
}

#[test]
fn decapsulation_refuses_a_ciphertext_of_another_set_or_suite() {
    let mut rng = ChaCha20Rng::seed_from_u64(5);
    let key = DecapsulationKey::with_rng(ParameterSet::MlKem768, Suite::Eidos, &mut rng);
    for (set, suite) in variants().filter(|&variant| variant != (key.parameter_set(), key.suite()))
    {
        let ciphertext =
            Ciphertext::from_bytes(set, suite, &vec![0; set.ciphertext_len()]).unwrap();
        let expected = MlKemError::Mismatch {
            key_set: ParameterSet::MlKem768,
            key_suite: Suite::Eidos,
            ciphertext_set: set,
            ciphertext_suite: suite,
        };
        assert_eq!(key.decapsulate(&ciphertext).unwrap_err(), expected);
    }
}

#[test]
fn inputs_of_the_wrong_length_are_refused() {
    let wrong = |expected: usize| {
        [expected - 1, expected + 1]
            .map(|actual| (MlKemError::InvalidLength { expected, actual }, vec![0; actual]))
    };
    for (set, suite) in variants() {
        for (error, bytes) in wrong(set.encapsulation_key_len()) {
            assert_eq!(EncapsulationKey::from_bytes(set, suite, &bytes).unwrap_err(), error);
        }
        for (error, bytes) in wrong(set.decapsulation_key_len()) {
            assert_eq!(
                DecapsulationKey::from_expanded_bytes(set, suite, &bytes).unwrap_err(),
                error
            );
        }
        for (error, bytes) in wrong(set.ciphertext_len()) {
            assert_eq!(Ciphertext::from_bytes(set, suite, &bytes).unwrap_err(), error);
        }
    }
}

/// A coefficient of q - 1 passes the modulus check and one of q fails it, in an encapsulation key
/// and in the encapsulation key that a decapsulation key embeds with a matching hash. A
/// decapsulation key whose embedded hash is wrong is refused too, in either suite.
#[test]
fn malformed_keys_are_refused() {
    let mut rng = ChaCha20Rng::seed_from_u64(6);
    for (set, suite) in variants() {
        let key = DecapsulationKey::with_rng(set, suite, &mut rng);
        // The expanded key is dk_PKE || ek || H(ek) || z, where dk_PKE has 384 k bytes and ek
        // starts with t, whose first coefficient is the low 12 bits of its first two bytes.
        let ek_start = 384 * set.k();
        let hash_start = 768 * set.k() + 32;

        for (value, accepted) in [(3328, true), (3329, false)] {
            let mut ek = key.encapsulation_key().to_bytes();
            set_first_coefficient(&mut ek, value);
            assert_eq!(
                EncapsulationKey::from_bytes(set, suite, &ek).err(),
                (!accepted).then_some(MlKemError::InvalidEncapsulationKey),
                "{set} {suite}: encapsulation key with {value}"
            );

            let mut dk = expanded_bytes(&key);
            set_first_coefficient(&mut dk[ek_start..], value);
            let hash = suite.h(&dk[ek_start..hash_start]);
            dk[hash_start..hash_start + 32].copy_from_slice(&hash);
            assert_eq!(
                DecapsulationKey::from_expanded_bytes(set, suite, &dk).err(),
                (!accepted).then_some(MlKemError::InvalidDecapsulationKey),
                "{set} {suite}: decapsulation key with {value}"
            );
        }

        let mut dk = expanded_bytes(&key);
        dk[hash_start] ^= 1;
        let error = DecapsulationKey::from_expanded_bytes(set, suite, &dk).unwrap_err();
        assert_eq!(error, MlKemError::InvalidDecapsulationKey, "{set} {suite}: wrong hash");
    }
}

#[test]
fn debug_output_omits_secrets() {
    for suite in Suite::ALL {
        let key = DecapsulationKey::from_seed(ParameterSet::MlKem512, suite, &[0xa5; SEED_LEN]);
        let seed = key.to_seed().unwrap();
        let output = suite.g(&[0x3c; MESSAGE_LEN], &suite.h(&key.encapsulation_key().to_bytes()));
        assert_eq!(
            format!("{key:?}"),
            format!("DecapsulationKey {{ set: MlKem512, suite: {suite:?}, .. }}")
        );
        assert_eq!(format!("{seed:?}"), "SecretSeed { .. }");
        assert_eq!(format!("{output:?}"), "(SharedSecret { .. }, SecretSeed { .. })");
    }
}

#[cfg(feature = "ml-kem-components")]
#[test]
fn encryption_samples_follow_the_prf_nonces_and_widths() {
    // ML-KEM-512 is the only set whose y and noise widths differ: eta_1 = 3 gives 192 PRF bytes
    // for nonces 0 and 1, and eta_2 = 2 gives 128 bytes for nonces 2 to 4.
    const WIDTHS: [usize; 5] = [192, 192, 128, 128, 128];
    let message = [0x3c; MESSAGE_LEN];
    for suite in Suite::ALL {
        let key = DecapsulationKey::from_seed(ParameterSet::MlKem512, suite, &[0xa5; SEED_LEN])
            .encapsulation_key();
        let (_, randomness) = suite.g(&message, &suite.h(&key.to_bytes()));
        let mut nonce = 0;
        key.for_each_encryption_sample(&message, |bytes, coefficients| {
            let mut stream = [0; 192];
            let expected = &mut stream[..WIDTHS[nonce]];
            suite.prf(randomness.as_bytes(), nonce as u8, expected);
            assert_eq!(bytes, expected, "{suite} nonce {nonce}");
            assert_eq!(ml_kem::sample_poly_cbd(bytes).as_ref(), Some(coefficients));
            nonce += 1;
        });
        assert_eq!(nonce, WIDTHS.len(), "{suite}");
    }
}
