//! ML-KEM known answers and API tests for both suites.

mod vectors;

use alloc::vec::Vec;

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use super::*;
use crate::hash::eidos::{domains::ML_KEM_J, xof::eidos_xof};

/// The FIPS 203 encoding of `key`, which the public API reads but does not write.
#[allow(deprecated, reason = "the encoding of the ACVP vectors and the known answers")]
fn expanded_bytes(key: &DecapsulationKey) -> Vec<u8> {
    use ml_kem::ExpandedKeyEncoding;
    with_inner!(InnerDecapsulationKey, &key.inner, key => key.to_expanded_bytes().to_vec(), key.expanded.to_vec())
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
        let (ciphertext, sent) = sender_key.encapsulate_with_rng(&mut rng);
        assert_eq!(ciphertext.as_bytes().len(), set.ciphertext_len());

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

/// An encapsulation key with a coefficient of q or more, and a decapsulation key whose embedded
/// hash of the encapsulation key is wrong, in either suite.
#[test]
fn malformed_keys_are_refused() {
    let mut rng = ChaCha20Rng::seed_from_u64(6);
    for (set, suite) in variants() {
        let key = DecapsulationKey::with_rng(set, suite, &mut rng);

        let mut ek = key.encapsulation_key().to_bytes();
        // The first coefficient of t is the low 12 bits of the first two bytes: 4095 >= q.
        ek[0] = 0xff;
        ek[1] |= 0x0f;
        let error = EncapsulationKey::from_bytes(set, suite, &ek).unwrap_err();
        assert_eq!(error, MlKemError::InvalidEncapsulationKey, "{set} {suite}");

        let mut dk = expanded_bytes(&key);
        // H(ek) is at 768 k + 32, after dk_PKE and ek.
        dk[768 * set.k() + 32] ^= 1;
        let error = DecapsulationKey::from_expanded_bytes(set, suite, &dk).unwrap_err();
        assert_eq!(error, MlKemError::InvalidDecapsulationKey, "{set} {suite}");
    }
}

#[test]
fn public_key_modulus_check_covers_both_packed_coefficients() {
    for (set, suite) in variants() {
        let mut bytes = alloc::vec![0; set.encapsulation_key_len()];
        let start = 384 * set.k() - 3;
        // The last pair of t ends immediately before rho. Both coefficients can be q - 1.
        bytes[start..start + 3].copy_from_slice(&[0x00, 0x0d, 0xd0]);
        let key = EncapsulationKey::from_bytes(set, suite, &bytes).unwrap();
        assert_eq!(key.to_bytes(), bytes);
        for (index, bit) in [(start, 1), (start + 1, 0x10)] {
            bytes[index] |= bit;
            assert_eq!(
                EncapsulationKey::from_bytes(set, suite, &bytes).unwrap_err(),
                MlKemError::InvalidEncapsulationKey,
            );
            bytes[index] ^= bit;
        }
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
