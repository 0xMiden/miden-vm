//! ML-KEM key generation, encapsulation and decapsulation.
//!
//! Choose a [`ParameterSet`] and a [`Suite`] when generating or importing a key. [`Suite::Fips`]
//! implements FIPS 203. [`Suite::Eidos`] uses the same lattice parameters and encodings with
//! EIDOS-XOF in five separate domains.
//!
//! The sender uses the recipient's [`EncapsulationKey`] to produce a [`Ciphertext`] and a
//! [`SharedSecret`]. The recipient recovers the secret with [`DecapsulationKey::decapsulate`].
//! The Rust types carry the parameter set and suite. The wire encodings omit both, so obtain
//! them from the protocol when importing bytes. Both suites have the same lengths for a given set.
//!
//! Decapsulation reports a parameter-set or suite mismatch. For a matching ciphertext, it
//! re-encrypts the recovered message, compares ciphertexts in constant time and selects either
//! the recovered secret or the implicit-rejection secret `J(z || c)`. A successful return alone
//! does not authenticate the sender or confirm that both parties obtained the same secret.
//!
//! Both suites use Miden's fork of RustCrypto `ml-kem` 0.3.8, which lets each parameter set
//! select its hash functions. The upstream README states that the implementation has never
//! been independently audited.
//!
//! Our timing review covered the scalar EIDOS-XOF path. It did not cover RustCrypto's lattice
//! arithmetic or FIPS hash functions, or the Eidos SIMD backends.

mod eidos;

use alloc::vec::Vec;
use core::fmt;

#[cfg(any(test, feature = "testing", feature = "ml-kem-components"))]
use ml_kem::{B32, Fips202, HashSuite};
use ml_kem::{Decapsulate, KeyExport};
use rand::CryptoRng;
use thiserror::Error;

#[cfg(any(test, feature = "testing", feature = "ml-kem-components"))]
use self::eidos::EidosHashes;
use crate::utils::zeroize::Zeroizing;

/// Bytes of the seed `d || z` from which a decapsulation key is generated.
pub const SEED_LEN: usize = 64;

/// Bytes of the message `m` from which an encapsulation derives its shared secret and coins.
pub const MESSAGE_LEN: usize = 32;

/// Bytes of a shared secret.
pub const SHARED_SECRET_LEN: usize = 32;

// PARAMETER SETS AND SUITES
// ================================================================================================

/// A parameter set of FIPS 203, Section 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    /// ML-KEM-512, security category 1.
    MlKem512,
    /// ML-KEM-768, security category 3.
    MlKem768,
    /// ML-KEM-1024, security category 5.
    MlKem1024,
}

impl ParameterSet {
    /// The three parameter sets, in order of security category.
    pub const ALL: [Self; 3] = [Self::MlKem512, Self::MlKem768, Self::MlKem1024];

    /// The module rank `k`.
    pub const fn k(self) -> usize {
        match self {
            Self::MlKem512 => 2,
            Self::MlKem768 => 3,
            Self::MlKem1024 => 4,
        }
    }

    /// The width `eta_1` of the noise in the secret and in the encryption vector `y`.
    pub const fn eta1(self) -> usize {
        match self {
            Self::MlKem512 => 3,
            Self::MlKem768 | Self::MlKem1024 => 2,
        }
    }

    /// The width `eta_2` of the encryption noise `e_1` and `e_2`.
    pub const fn eta2(self) -> usize {
        2
    }

    /// The bits `d_u` of a compressed coefficient of `u`.
    pub const fn du(self) -> usize {
        match self {
            Self::MlKem512 | Self::MlKem768 => 10,
            Self::MlKem1024 => 11,
        }
    }

    /// The bits `d_v` of a compressed coefficient of `v`.
    pub const fn dv(self) -> usize {
        match self {
            Self::MlKem512 | Self::MlKem768 => 4,
            Self::MlKem1024 => 5,
        }
    }

    /// Bytes of an encapsulation key: `384 k + 32`.
    pub const fn encapsulation_key_len(self) -> usize {
        384 * self.k() + 32
    }

    /// Bytes of an encoded decapsulation key: `768 k + 96`.
    pub const fn decapsulation_key_len(self) -> usize {
        768 * self.k() + 96
    }

    /// Bytes of a ciphertext: `32 (d_u k + d_v)`.
    pub const fn ciphertext_len(self) -> usize {
        32 * (self.du() * self.k() + self.dv())
    }
}

impl fmt::Display for ParameterSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        })
    }
}

/// The hash functions an ML-KEM instance uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Suite {
    /// The functions of FIPS 203: SHA3-512, SHA3-256, SHAKE256 and SHAKE128.
    Fips,
    /// EIDOS-XOF in the domains `ML_KEM_G`, `ML_KEM_H`, `ML_KEM_J`, `ML_KEM_PRF` and
    /// `ML_KEM_XOF`. Not interoperable with FIPS 203.
    Eidos,
}

impl Suite {
    /// Both suites.
    pub const ALL: [Self; 2] = [Self::Fips, Self::Eidos];

    /// `H(input)`, the 32-byte hash of an encapsulation key.
    #[cfg(any(test, feature = "testing", feature = "ml-kem-components"))]
    pub fn h(self, input: &[u8]) -> [u8; 32] {
        match self {
            Self::Fips => Fips202.h(input),
            Self::Eidos => EidosHashes.h(input),
        }
        .into()
    }

    /// `(K, r) = G(m || h)`: the shared secret and the randomness of the encapsulation with
    /// message `m` to the key with hash `h`.
    ///
    /// Keep both outputs secret. With the public key and ciphertext, the PRF seed `r`
    /// suffices to recover `m` and derive `K`.
    #[cfg(any(test, feature = "testing", feature = "ml-kem-components"))]
    pub fn g(
        self,
        message: &[u8; MESSAGE_LEN],
        key_hash: &[u8; 32],
    ) -> (SharedSecret, SecretSeed<32>) {
        let input: [&[u8]; 2] = [message, key_hash];
        let (secret, randomness) = match self {
            Self::Fips => Fips202.g(&input),
            Self::Eidos => EidosHashes.g(&input),
        };
        (SharedSecret::new(secret.into()), SecretSeed::new(randomness.into()))
    }

    /// Fills `output` with the PRF stream for `seed || nonce`. For FIPS 203 sampling, pass a
    /// buffer of `64 * eta` bytes.
    #[cfg(any(test, feature = "testing", feature = "ml-kem-components"))]
    pub fn prf(self, seed: &[u8; 32], nonce: u8, output: &mut [u8]) {
        let seed = Zeroizing::new(B32::from(*seed));
        match self {
            Self::Fips => Fips202.prf(&seed, nonce, output),
            Self::Eidos => EidosHashes.prf(&seed, nonce, output),
        }
    }
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fips => "FIPS 203",
            Self::Eidos => "Eidos",
        })
    }
}

/// A malformed input to ML-KEM.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum MlKemError {
    /// A key or ciphertext does not have the length of its parameter set.
    #[error("expected {expected} bytes, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
    /// An encapsulation key fails the modulus check of FIPS 203, Section 7.2.
    #[error("the encapsulation key has a coefficient of q or more")]
    InvalidEncapsulationKey,
    /// An encoded decapsulation key fails the checks of FIPS 203, Section 7.3: its embedded
    /// encapsulation key fails the modulus check or does not hash to its embedded hash.
    #[error("the decapsulation key does not embed a valid encapsulation key and its hash")]
    InvalidDecapsulationKey,
    /// A ciphertext is for another parameter set or suite than the key.
    #[error(
        "the ciphertext is for {ciphertext_set} in the {ciphertext_suite} suite, the key for {key_set} in the {key_suite} suite"
    )]
    Mismatch {
        key_set: ParameterSet,
        key_suite: Suite,
        ciphertext_set: ParameterSet,
        ciphertext_suite: Suite,
    },
}

fn check_length(bytes: &[u8], expected: usize) -> Result<(), MlKemError> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(MlKemError::InvalidLength { expected, actual: bytes.len() })
    }
}

// DISPATCH TO ML-KEM
// ================================================================================================

/// Evaluates `$body` with `$params` naming the `ml-kem` parameter set of `$set` in `$suite`.
macro_rules! with_params {
    ($set:expr, $suite:expr, $params:ident => $body:expr) => {
        match ($set, $suite) {
            (ParameterSet::MlKem512, Suite::Fips) => {
                type $params = ml_kem::MlKem512;
                $body
            },
            (ParameterSet::MlKem768, Suite::Fips) => {
                type $params = ml_kem::MlKem768;
                $body
            },
            (ParameterSet::MlKem1024, Suite::Fips) => {
                type $params = ml_kem::MlKem1024;
                $body
            },
            (ParameterSet::MlKem512, Suite::Eidos) => {
                type $params = eidos::MlKem512;
                $body
            },
            (ParameterSet::MlKem768, Suite::Eidos) => {
                type $params = eidos::MlKem768;
                $body
            },
            (ParameterSet::MlKem1024, Suite::Eidos) => {
                type $params = eidos::MlKem1024;
                $body
            },
        }
    };
}

/// The inner key variant determines both the parameter set and the suite.
macro_rules! inner_enum {
    ($(#[$attr:meta])* $name:ident, $item:ident) => {
        inner_enum!(@declare $(#[$attr])* $name, $item,
            Fips512 = Fips(ml_kem::MlKem512),
            Fips768 = Fips(ml_kem::MlKem768),
            Fips1024 = Fips(ml_kem::MlKem1024),
            Eidos512 = Eidos(eidos::MlKem512),
            Eidos768 = Eidos(eidos::MlKem768),
            Eidos1024 = Eidos(eidos::MlKem1024));
    };
    (@declare $(#[$attr:meta])* $name:ident, $item:ident,
        $($variant:ident = $suite:ident($module:ident::$set:ident)),*) => {
        $(#[$attr])*
        enum $name {
            $($variant(ml_kem::$item<$module::$set>)),*
        }

        impl $name {
            fn parameters(&self) -> (ParameterSet, Suite) {
                match self {
                    $(Self::$variant(_) => (ParameterSet::$set, Suite::$suite)),*
                }
            }
        }

        $(impl From<ml_kem::$item<$module::$set>> for $name {
            fn from(value: ml_kem::$item<$module::$set>) -> Self {
                Self::$variant(value)
            }
        })*
    };
}

/// Evaluates `$body` with `$value` bound to the `ml-kem` item inside `$inner`, of enum `$name`.
macro_rules! with_inner {
    ($name:ident, $inner:expr, $value:ident => $body:expr) => {
        match $inner {
            $name::Fips512($value) => $body,
            $name::Fips768($value) => $body,
            $name::Fips1024($value) => $body,
            $name::Eidos512($value) => $body,
            $name::Eidos768($value) => $body,
            $name::Eidos1024($value) => $body,
        }
    };
}

inner_enum!(
    #[derive(Clone, PartialEq, Eq)]
    InnerEncapsulationKey,
    EncapsulationKey
);
inner_enum!(
    #[derive(Clone)]
    InnerDecapsulationKey,
    DecapsulationKey
);

// ENCAPSULATION KEY
// ================================================================================================

/// An ML-KEM encapsulation key that passed the modulus check of FIPS 203, Section 7.2.
#[derive(Clone, PartialEq, Eq)]
pub struct EncapsulationKey {
    inner: InnerEncapsulationKey,
}

impl EncapsulationKey {
    /// Reads the encoding `ByteEncode_12(t) || rho` of an encapsulation key of `set` in `suite`.
    ///
    /// # Errors
    ///
    /// Returns an error if `bytes` does not have the length of `set` or fails the modulus check.
    pub fn from_bytes(set: ParameterSet, suite: Suite, bytes: &[u8]) -> Result<Self, MlKemError> {
        check_length(bytes, set.encapsulation_key_len())?;
        let inner = with_params!(set, suite, P => {
            let key = ml_kem::Key::<ml_kem::EncapsulationKey<P>>::try_from(bytes)
                .expect("the length was checked");
            ml_kem::EncapsulationKey::<P>::new(&key)
                .map_err(|_| MlKemError::InvalidEncapsulationKey)?
                .into()
        });
        Ok(Self { inner })
    }

    /// Returns the polynomials of A^T in row-major order followed by those of t.
    /// Each polynomial lists its coefficients in increasing degree order, reduced modulo 3329.
    #[cfg(feature = "ml-kem-components")]
    pub fn encryption_polynomials(&self) -> Vec<[u16; 256]> {
        let k = self.parameter_set().k();
        let mut rows = Vec::with_capacity((k + 1) * k);
        with_inner!(InnerEncapsulationKey, &self.inner, key => rows.extend(key.encryption_polynomials()));
        rows
    }

    /// Recomputes y, e1 and e2 for the encapsulation of `message` under this key.
    /// Calls `visit` in nonce order for the k polynomials of y, the k polynomials of e1,
    /// then e2. Each call receives the PRF bytes and the coefficients in increasing degree
    /// order, reduced modulo 3329. Protect both like the message.
    #[cfg(feature = "ml-kem-components")]
    pub fn for_each_encryption_sample(
        &self,
        message: &[u8; MESSAGE_LEN],
        mut visit: impl FnMut(&[u8], &[u16; 256]),
    ) {
        let set = self.parameter_set();
        let suite = self.suite();
        let key_hash = with_inner!(InnerEncapsulationKey, &self.inner, key => key.key_hash());
        let (_, randomness) = suite.g(message, &key_hash.into());
        // FIPS 203, Algorithm 14, steps 9 to 17: nonces 0 to k - 1 sample y with eta_1, and
        // nonces k to 2k sample e1 and e2 with eta_2, each from 64 eta PRF bytes.
        let k = set.k() as u8;
        let mut stream = Zeroizing::new([0; 192]);
        for nonce in 0..=2 * k {
            let eta = if nonce < k { set.eta1() } else { set.eta2() };
            let bytes = &mut stream[..64 * eta];
            suite.prf(randomness.as_bytes(), nonce, bytes);
            let coefficients =
                Zeroizing::new(ml_kem::sample_poly_cbd(bytes).expect("eta is 2 or 3"));
            visit(bytes, &coefficients);
        }
    }

    /// Returns the encoding of the key, as [`EncapsulationKey::from_bytes`] reads it.
    pub fn to_bytes(&self) -> Vec<u8> {
        with_inner!(InnerEncapsulationKey, &self.inner, key => key.to_bytes().to_vec())
    }

    /// Returns the parameter set of the key.
    pub fn parameter_set(&self) -> ParameterSet {
        self.inner.parameters().0
    }

    /// Returns the suite of the key.
    pub fn suite(&self) -> Suite {
        self.inner.parameters().1
    }

    /// Encapsulates a fresh shared secret with a message drawn from `rng` (ML-KEM.Encaps, FIPS
    /// 203, Algorithm 20).
    pub fn encapsulate_with_rng<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> (Ciphertext, SharedSecret) {
        let mut message = Zeroizing::new([0; MESSAGE_LEN]);
        rng.fill_bytes(message.as_mut());
        self.encapsulate_internal(&message)
    }

    /// Encapsulates a fresh shared secret with a message drawn from the system-seeded random
    /// number generator.
    ///
    /// # Panics
    ///
    /// Panics if the generator cannot initialize or reseed from the system.
    #[cfg(feature = "std")]
    pub fn encapsulate(&self) -> (Ciphertext, SharedSecret) {
        self.encapsulate_with_rng(&mut rand::rng())
    }

    /// Encapsulates with the given message `m` (ML-KEM.Encaps_internal, FIPS 203, Algorithm 17).
    ///
    /// The ciphertext and the shared secret are functions of `m` and the key alone, so `m` must
    /// be 32 fresh uniform bytes that are used once and kept secret: anyone who learns `m`
    /// learns the shared secret. Use it for known-answer tests, and where the same encapsulation
    /// must be recomputed from its message, as in building advice for the VM; otherwise use
    /// [`EncapsulationKey::encapsulate_with_rng`].
    pub fn encapsulate_internal(&self, message: &[u8; MESSAGE_LEN]) -> (Ciphertext, SharedSecret) {
        let (bytes, secret) = with_inner!(InnerEncapsulationKey, &self.inner, key => {
            let (ciphertext, secret) = key.encapsulate_deterministic(message.into());
            (ciphertext.to_vec(), SharedSecret::new(secret.into()))
        });
        (
            Ciphertext {
                set: self.parameter_set(),
                suite: self.suite(),
                bytes,
            },
            secret,
        )
    }
}

impl fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncapsulationKey")
            .field("set", &self.parameter_set())
            .field("suite", &self.suite())
            .finish_non_exhaustive()
    }
}

// DECAPSULATION KEY
// ================================================================================================

/// An ML-KEM decapsulation key.
///
/// Its secret parts are wiped when it is dropped, and `Debug` omits them.
#[derive(Clone)]
pub struct DecapsulationKey {
    inner: InnerDecapsulationKey,
}

impl DecapsulationKey {
    /// Generates a key of `set` in `suite` from a seed drawn from `rng` (ML-KEM.KeyGen, FIPS 203,
    /// Algorithm 19).
    pub fn with_rng<R: CryptoRng + ?Sized>(set: ParameterSet, suite: Suite, rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0; SEED_LEN]);
        rng.fill_bytes(seed.as_mut());
        Self::from_seed(set, suite, &seed)
    }

    /// Generates a key of `set` in `suite` from a seed drawn from the system-seeded random number
    /// generator.
    ///
    /// # Panics
    ///
    /// Panics if the generator cannot initialize or reseed from the system.
    #[cfg(feature = "std")]
    pub fn new(set: ParameterSet, suite: Suite) -> Self {
        Self::with_rng(set, suite, &mut rand::rng())
    }

    /// Derives the key of `set` in `suite` from the seed `d || z` (ML-KEM.KeyGen_internal, FIPS
    /// 203, Algorithm 16). The seed is the key's private material.
    pub fn from_seed(set: ParameterSet, suite: Suite, seed: &[u8; SEED_LEN]) -> Self {
        let inner = with_params!(set, suite, P => {
            ml_kem::DecapsulationKey::<P>::from_seed((*seed).into()).into()
        });
        Self { inner }
    }

    /// Reads the FIPS 203 encoding `dk_PKE || ek || H(ek) || z` of a decapsulation key of `set`
    /// in `suite`. Keys read this way have no seed; prefer seeds where both ends allow.
    ///
    /// # Errors
    ///
    /// Returns an error if `bytes` does not have the length of `set`, if the embedded
    /// encapsulation key fails the modulus check, or if it does not hash to the embedded hash.
    pub fn from_expanded_bytes(
        set: ParameterSet,
        suite: Suite,
        bytes: &[u8],
    ) -> Result<Self, MlKemError> {
        check_length(bytes, set.decapsulation_key_len())?;
        let inner = with_params!(set, suite, P => {
            let expanded = Zeroizing::new(
                ml_kem::ExpandedDecapsulationKey::<P>::try_from(bytes)
                    .expect("the length was checked"),
            );
            #[allow(deprecated, reason = "the encoding of FIPS 203, read for interoperability")]
            let key = ml_kem::DecapsulationKey::<P>::from_expanded(&expanded)
                .map_err(|_| MlKemError::InvalidDecapsulationKey)?;
            key.into()
        });
        Ok(Self { inner })
    }

    /// Returns the seed `d || z` of the key, or `None` for a key read from its expanded encoding.
    /// The seed is private key material.
    pub fn to_seed(&self) -> Option<SecretSeed<SEED_LEN>> {
        with_inner!(InnerDecapsulationKey, &self.inner, key => {
            key.to_seed().map(|seed| SecretSeed::new(seed.into()))
        })
    }

    /// Returns the encapsulation key of this key.
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        let inner = with_inner!(InnerDecapsulationKey, &self.inner, key => {
            key.encapsulation_key().clone().into()
        });
        EncapsulationKey { inner }
    }

    /// Returns the parameter set of the key.
    pub fn parameter_set(&self) -> ParameterSet {
        self.inner.parameters().0
    }

    /// Returns the suite of the key.
    pub fn suite(&self) -> Suite {
        self.inner.parameters().1
    }

    /// Recovers the shared secret of `ciphertext` (ML-KEM.Decaps, FIPS 203, Algorithm 21).
    ///
    /// If re-encryption does not reproduce the supplied ciphertext, returns the implicit-rejection
    /// secret `J(z || c)`. Both outcomes use the same comparison and selection path.
    ///
    /// # Errors
    ///
    /// Returns [`MlKemError::Mismatch`] if the ciphertext is for another parameter set or suite.
    pub fn decapsulate(&self, ciphertext: &Ciphertext) -> Result<SharedSecret, MlKemError> {
        let (key_set, key_suite) = self.inner.parameters();
        if (ciphertext.set, ciphertext.suite) != (key_set, key_suite) {
            return Err(MlKemError::Mismatch {
                key_set,
                key_suite,
                ciphertext_set: ciphertext.set,
                ciphertext_suite: ciphertext.suite,
            });
        }
        let secret = with_inner!(InnerDecapsulationKey, &self.inner, key => {
            key.decapsulate_slice(&ciphertext.bytes).expect("the length was checked")
        });
        Ok(SharedSecret::new(secret.into()))
    }
}

impl fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecapsulationKey")
            .field("set", &self.parameter_set())
            .field("suite", &self.suite())
            .finish_non_exhaustive()
    }
}

// CIPHERTEXT AND SECRETS
// ================================================================================================

/// An ML-KEM ciphertext `c_1 || c_2` of the length of its parameter set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    set: ParameterSet,
    suite: Suite,
    bytes: Vec<u8>,
}

impl Ciphertext {
    /// Reads a ciphertext of `set` in `suite`. Only the length is checked: every byte string of
    /// that length is a ciphertext, which decapsulation either recovers or rejects implicitly.
    ///
    /// # Errors
    ///
    /// Returns an error if `bytes` does not have the length of `set`.
    pub fn from_bytes(set: ParameterSet, suite: Suite, bytes: &[u8]) -> Result<Self, MlKemError> {
        check_length(bytes, set.ciphertext_len())?;
        Ok(Self { set, suite, bytes: bytes.to_vec() })
    }

    /// Returns the bytes of the ciphertext.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the parameter set of the ciphertext.
    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }

    /// Returns the suite of the ciphertext.
    pub fn suite(&self) -> Suite {
        self.suite
    }
}

/// A secret seed, wiped on drop and omitted from debug output.
pub struct SecretSeed<const N: usize>(Zeroizing<[u8; N]>);

impl<const N: usize> SecretSeed<N> {
    fn new(bytes: [u8; N]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrows the seed. The caller is responsible for protecting any copies.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for SecretSeed<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretSeed").finish_non_exhaustive()
    }
}

/// A 32-byte shared secret, wiped when dropped and omitted by `Debug`.
pub struct SharedSecret(Zeroizing<[u8; SHARED_SECRET_LEN]>);

impl SharedSecret {
    fn new(bytes: [u8; SHARED_SECRET_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Returns the bytes of the secret.
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecret").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
