//! FIPS 204 key generation, signing, and verification for Miden message words.
//!
//! All three parameter sets sign the 32 little-endian bytes of a word using pure ML-DSA with an
//! empty context. Public keys and signatures use the FIPS 204 byte encodings.

pub use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey as EncodedPublicKey, MlDsa44, MlDsa65, MlDsa87,
    MlDsaParams,
};
use ml_dsa::{Seed, Verifier};
use rand::CryptoRng;
use thiserror::Error;

use crate::{Word, utils::zeroize::Zeroizing};

/// An ML-DSA signing key for parameter set `P`.
#[derive(Clone, Debug)]
pub struct SigningKey<P: MlDsaParams>(ml_dsa::SigningKey<P>);

impl<P: MlDsaParams> SigningKey<P> {
    /// Generates a signing key using the system-seeded random number generator.
    ///
    /// # Panics
    ///
    /// Panics if the generator cannot initialize or reseed from the system.
    #[cfg(feature = "std")]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self::with_rng(&mut rand::rng())
    }

    /// Generates a signing key using the supplied cryptographic RNG.
    pub fn with_rng<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new(Seed::default());
        rng.fill_bytes(&mut seed);
        Self(ml_dsa::SigningKey::from_seed(&seed))
    }

    /// Reconstructs the signing key from its 32-byte FIPS 204 key-generation seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ml_dsa::SigningKey::from_seed(seed.into()))
    }

    /// Borrows the 32-byte key-generation seed. This seed is private key material.
    pub fn as_seed(&self) -> &[u8; 32] {
        self.0.as_seed().as_ref()
    }

    /// Returns the public key for this signing key.
    pub fn public_key(&self) -> PublicKey<P> {
        PublicKey(self.0.as_ref().clone())
    }

    /// Signs the message word using the system-seeded random number generator.
    ///
    /// Returns an error if signing exhausts the rejection sampler.
    ///
    /// # Panics
    ///
    /// Panics if the generator cannot initialize or reseed from the system.
    #[cfg(feature = "std")]
    pub fn sign(&self, message: Word) -> Result<Signature<P>, SigningError> {
        self.sign_with_rng(message, &mut rand::rng())
    }

    /// Signs the message word using the supplied cryptographic RNG for signing randomness.
    ///
    /// Returns an error if signing exhausts the rejection sampler.
    pub fn sign_with_rng<R: CryptoRng + ?Sized>(
        &self,
        message: Word,
        rng: &mut R,
    ) -> Result<Signature<P>, SigningError> {
        self.0
            .expanded_key()
            .sign_randomized(&message.as_bytes(), &[], rng)
            .map(Signature)
            .map_err(|_| SigningError)
    }
}

/// ML-DSA signing exhausted the rejection sampler.
#[derive(Debug, Error)]
#[error("ML-DSA signing exhausted the rejection sampler")]
pub struct SigningError;

/// An ML-DSA public key for parameter set `P`.
#[derive(Clone, Debug)]
pub struct PublicKey<P: MlDsaParams>(ml_dsa::VerifyingKey<P>);

impl<P: MlDsaParams> PublicKey<P> {
    /// Reads a FIPS 204 public key. Returns `None` if the byte length is wrong for `P`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let encoded: &EncodedPublicKey<P> = bytes.try_into().ok()?;
        Some(Self(ml_dsa::VerifyingKey::decode(encoded)))
    }

    /// Returns the raw FIPS 204 public-key encoding.
    pub fn to_bytes(&self) -> EncodedPublicKey<P> {
        self.0.encode()
    }

    /// Checks the signature against the 32 little-endian bytes of the message word.
    pub fn verify(&self, message: Word, signature: &Signature<P>) -> bool {
        self.0.verify(&message.as_bytes(), &signature.0).is_ok()
    }
}

/// An ML-DSA signature for parameter set `P`.
#[derive(Clone, Debug)]
pub struct Signature<P: MlDsaParams>(ml_dsa::Signature<P>);

impl<P: MlDsaParams> Signature<P> {
    /// Reads a FIPS 204 signature. Returns `None` for a malformed encoding or out-of-range
    /// response.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let encoded: &EncodedSignature<P> = bytes.try_into().ok()?;
        ml_dsa::Signature::decode(encoded).map(Self)
    }

    /// Returns the raw FIPS 204 signature encoding.
    pub fn to_bytes(&self) -> EncodedSignature<P> {
        self.0.encode()
    }
}
