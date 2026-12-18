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
//! FIPS 203 uses RustCrypto's published `ml-kem` crate. Its README notes that the implementation
//! has not been independently audited. The local scalar Eidos implementation is experimental
//! and has not been reviewed for constant-time execution.
//!
//! Our timing review covered the scalar EIDOS-XOF path. It did not cover RustCrypto's lattice
//! arithmetic or FIPS hash functions, or the Eidos SIMD backends.

mod eidos;
mod lattice;

use alloc::vec::Vec;
use core::fmt;

use ml_kem::{Decapsulate, KeyExport};
use rand::CryptoRng;
#[cfg(any(test, feature = "testing", feature = "ml-kem-components"))]
use sha3::{Digest, Sha3_256, Sha3_512};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use thiserror::Error;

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
            Self::Fips => Sha3_256::digest(input).into(),
            Self::Eidos => EidosHashes.h(input),
        }
    }

    /// `(K, r) = G(m || h)`: the shared secret and the randomness of the encapsulation with
    /// message `m` to the key with hash `h`.
    ///
    /// Keep both outputs secret. With the public key and ciphertext, the PRF seed `r`
    /// suffices to recover `m` and derive `K`.
    #[cfg(any(test, feature = "testing"))]
    pub fn g(
        self,
        message: &[u8; MESSAGE_LEN],
        key_hash: &[u8; 32],
    ) -> (SharedSecret, SecretSeed<32>) {
        self.derive(message, key_hash)
    }

    #[cfg(any(test, feature = "testing", feature = "ml-kem-components"))]
    fn derive(self, message: &[u8; 32], key_hash: &[u8; 32]) -> (SharedSecret, SecretSeed<32>) {
        let (secret, randomness) = match self {
            Self::Fips => {
                let mut h = Sha3_512::new();
                Digest::update(&mut h, message);
                Digest::update(&mut h, key_hash);
                let (k, r) = h.finalize().split::<ml_kem::array::sizes::U32>();
                (k.into(), r.into())
            },
            Self::Eidos => EidosHashes.g(&[message, key_hash]),
        };
        (SharedSecret::new(secret), SecretSeed::new(randomness))
    }

    /// Fills `output` with the PRF stream for `seed || nonce`. For FIPS 203 sampling, pass a
    /// buffer of `64 * eta` bytes.
    #[cfg(any(test, feature = "testing"))]
    pub fn prf(self, seed: &[u8; 32], nonce: u8, output: &mut [u8]) {
        self.fill_prf(seed, nonce, output);
    }

    fn fill_prf(self, seed: &[u8; 32], nonce: u8, output: &mut [u8]) {
        match self {
            Self::Fips => {
                let mut h = Shake256::default();
                h.update(seed);
                h.update(&[nonce]);
                h.finalize_xof().read(output);
            },
            Self::Eidos => EidosHashes.prf(seed, nonce, output),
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

/// Selects the upstream FIPS parameter set.
macro_rules! with_params {
    ($set:expr, $params:ident => $body:expr) => {
        match $set {
            ParameterSet::MlKem512 => {
                type $params = ml_kem::MlKem512;
                $body
            },
            ParameterSet::MlKem768 => {
                type $params = ml_kem::MlKem768;
                $body
            },
            ParameterSet::MlKem1024 => {
                type $params = ml_kem::MlKem1024;
                $body
            },
        }
    };
}

fn parse_fips_key(set: ParameterSet, bytes: &[u8]) -> Result<InnerEncapsulationKey, MlKemError> {
    with_params!(set, P => {
        let key = ml_kem::Key::<ml_kem::EncapsulationKey<P>>::try_from(bytes)
            .expect("the length was checked");
        ml_kem::EncapsulationKey::<P>::new(&key)
            .map(Into::into)
            .map_err(|_| MlKemError::InvalidEncapsulationKey)
    })
}

/// The inner key variant determines both the parameter set and the suite.
macro_rules! inner_enum {
    ($(#[$attr:meta])* $name:ident, $item:ident, $set:expr) => {
        inner_enum!(@declare $(#[$attr])* $name, $item, $set,
            Fips512 = MlKem512, Fips768 = MlKem768, Fips1024 = MlKem1024);
    };
    (@declare $(#[$attr:meta])* $name:ident, $item:ident, $set:expr,
        $($variant:ident = $param:ident),*) => {
        $(#[$attr])*
        enum $name {
            $($variant(ml_kem::$item<ml_kem::$param>),)*
            Eidos(eidos::$item),
        }

        impl $name {
            fn parameters(&self) -> (ParameterSet, Suite) {
                match self {
                    $(Self::$variant(_) => (ParameterSet::$param, Suite::Fips),)*
                    Self::Eidos(key) => (($set)(key), Suite::Eidos),
                }
            }
        }

        $(impl From<ml_kem::$item<ml_kem::$param>> for $name {
            fn from(value: ml_kem::$item<ml_kem::$param>) -> Self {
                Self::$variant(value)
            }
        })*
    };
}

macro_rules! with_inner {
    ($name:ident, $inner:expr, $value:ident => $body:expr, $eidos:expr) => {
        match $inner {
            $name::Fips512($value) => $body,
            $name::Fips768($value) => $body,
            $name::Fips1024($value) => $body,
            $name::Eidos($value) => $eidos,
        }
    };
}

inner_enum!(
    #[derive(Clone, PartialEq, Eq)]
    InnerEncapsulationKey,
    EncapsulationKey,
    |key: &eidos::EncapsulationKey| key.set
);
inner_enum!(
    #[derive(Clone)]
    InnerDecapsulationKey,
    DecapsulationKey,
    |key: &eidos::DecapsulationKey| key.ek.set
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

        let inner = match suite {
            Suite::Fips => parse_fips_key(set, bytes)?,
            Suite::Eidos => {
                InnerEncapsulationKey::Eidos(eidos::EncapsulationKey::parse(set, bytes)?)
            },
        };
        Ok(Self { inner })
    }

    /// Returns the polynomials of A^T in row-major order followed by those of t.
    /// Each polynomial lists its coefficients in increasing degree order, reduced modulo 3329.
    #[cfg(feature = "ml-kem-components")]
    pub fn encryption_polynomials(&self) -> Vec<[u16; 256]> {
        let mut rows = if let InnerEncapsulationKey::Eidos(key) = &self.inner {
            key.rows.clone()
        } else {
            // RustCrypto exposes the encoded public key. Reconstruct the FIPS rows from it.
            let k = self.parameter_set().k();
            let mut rows = Vec::with_capacity((k + 1) * k);
            let bytes = self.to_bytes();
            let (t, rho) = bytes.split_at(k * 384);
            let rho = rho.try_into().expect("32-byte matrix seed");
            for i in 0..k {
                for j in 0..k {
                    rows.push(lattice::matrix(Suite::Fips, rho, i, j));
                }
            }
            rows.extend(t.chunks_exact(384).map(|chunk| lattice::decode(chunk, 12)));
            rows
        };
        for row in &mut rows {
            lattice::inverse(row);
        }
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
        visit: impl FnMut(&[u8], &[u16; 256]),
    ) {
        let suite = self.suite();
        let hash = match &self.inner {
            InnerEncapsulationKey::Eidos(key) => key.h,
            _ => suite.h(&self.to_bytes()),
        };
        let (_, coins) = suite.derive(message, &hash);
        lattice::samples(self.parameter_set(), suite, coins.as_bytes(), visit);
    }

    /// Returns the encoding of the key, as [`EncapsulationKey::from_bytes`] reads it.
    pub fn to_bytes(&self) -> Vec<u8> {
        with_inner!(InnerEncapsulationKey, &self.inner, key => key.to_bytes().to_vec(), key.bytes.clone())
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
        }, {
            let (ciphertext, secret) = key.encapsulate(message);
            (ciphertext, SharedSecret::new(secret))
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
        if suite == Suite::Eidos {
            return Self {
                inner: InnerDecapsulationKey::Eidos(eidos::DecapsulationKey::generate(set, seed)),
            };
        }
        let inner = with_params!(set, P => {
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
        if suite == Suite::Eidos {
            let key = eidos::DecapsulationKey::from_expanded(set, bytes)?;
            return Ok(Self { inner: InnerDecapsulationKey::Eidos(key) });
        }
        let inner = with_params!(set, P => {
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
        }, key.seed.as_ref().map(|s| SecretSeed::new(**s)))
    }

    /// Returns the encapsulation key of this key.
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        let inner = with_inner!(InnerDecapsulationKey, &self.inner, key => {
            key.encapsulation_key().clone().into()
        }, InnerEncapsulationKey::Eidos(key.ek.clone()));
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
            key.decapsulate_slice(&ciphertext.bytes).expect("the length was checked").into()
        }, key.decapsulate(&ciphertext.bytes));
        Ok(SharedSecret::new(secret))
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
