//! Digital Signature Algorithm (DSA) helper functions.
//!
//! This module provides helpers for signature schemes whose MASM verification procedures are in the
//! core library.
//!
//! These helpers encode public keys, signatures, messages, and advice inputs for the MASM
//! verification procedures exposed by the core library.
//!
//! Each submodule corresponds to a specific signature scheme:
//! - [`ecdsa_k256_keccak`]: ECDSA over secp256k1 with Keccak256 hashing
//! - [`ecdsa_p256_sha256`]: ECDSA over P-256 with SHA-256 hashing
//! - [`eddsa_25519_sha512`]: Ed25519 with SHA-512 hashing
//! - [`falcon512_eidos`]: Falcon-512 with the native VM hash
//! - [`ml_dsa`]: prepared keys and verification advice for ML-DSA-44, ML-DSA-65 and ML-DSA-87

pub mod ml_dsa;

// ECDSA K256 KECCAK
// ================================================================================================

/// ECDSA secp256k1 with Keccak256 signature helpers.
///
/// Functions in this module generate the public-key commitment and native advice witness expected
/// by the `ecdsa_k256_keccak::verify` and `ecdsa_k256_keccak::verify_bytes` ABIs. The public-key
/// coordinates are bound by that commitment, but `r` and `s` are not committed to a particular
/// signature encoding. Unlike the `miden-crypto` Rust verifier, the MASM verifier intentionally
/// accepts high-s values.
///
/// These helpers encode only the advice witness consumed by the verification procedures. The
/// recovery procedures instead read a word-aligned native EVM recovery witness from memory as
/// `R_LE_U32[8] || S_LE_U32[8] || V`, where `V` is 27 or 28. Callers must convert external EVM
/// wire signatures, whose scalar components are fixed-width big-endian byte strings, into that
/// native memory layout.
pub mod ecdsa_k256_keccak {
    extern crate alloc;

    use alloc::vec::Vec;

    use miden_core::{Felt, Word};
    use miden_crypto::{
        SequentialCommit,
        dsa::ecdsa_k256_keccak::{PublicKey, Signature, SigningKey},
    };

    /// Signs the provided message with the supplied secret key and encodes the resulting signature
    /// and public key into the native advice-stack format expected by `ecdsa_k256_keccak::verify`.
    ///
    /// The `miden-crypto` signer produces a low-s signature, but the returned elements are
    /// uncommitted advice witness data and the MASM verifier does not require low-s. See
    /// [`encode_signature()`] for the advice encoding. Use [`public_key_commitment()`] to derive
    /// the `PK_COMM` word that must be provided on the operand stack alongside the message.
    pub fn sign(sk: &SigningKey, msg: Word) -> Vec<Felt> {
        let pk = sk.public_key();
        let sig = sk.sign(msg);
        encode_signature(&pk, &sig)
    }

    /// Encodes the provided public key and signature into the native advice-stack format expected
    /// by `ecdsa_k256_keccak::verify` and `ecdsa_k256_keccak::verify_bytes`.
    ///
    /// The encoding is the structural order consumed from the advice stack:
    /// `[QX[8] || QY[8] || SIG_R[8] || SIG_S[8]]`, where each scalar value is a little-endian
    /// `u32` limb represented as a field element. The signature portion preserves `r` and `s`
    /// exactly, omits the recovery ID, and does not normalize or enforce low-s. The result is
    /// advice witness data, not a commitment to the supplied signature encoding.
    ///
    /// The public-key elements come from [`SequentialCommit::to_elements()`], matching the
    /// commitment returned by [`public_key_commitment()`].
    pub fn encode_signature(pk: &PublicKey, sig: &Signature) -> Vec<Felt> {
        let pk_elements = pk.to_elements();
        assert_eq!(
            pk_elements.len(),
            16,
            "ECDSA public key elements must be QX[8] || QY[8] native limbs",
        );

        let mut out = Vec::with_capacity(16 + 16);
        out.extend(pk_elements);
        out.extend_from_slice(&signature_felts(sig));
        out
    }

    /// Computes the `PK_COMM` word expected by `ecdsa_k256_keccak::verify` and
    /// `ecdsa_k256_keccak::verify_bytes`.
    ///
    /// The commitment is delegated to [`PublicKey::to_commitment()`], which commits to the same
    /// native-coordinate element sequence returned by [`SequentialCommit::to_elements()`].
    pub fn public_key_commitment(pk: &PublicKey) -> Word {
        pk.to_commitment()
    }

    fn signature_felts(signature: &Signature) -> [Felt; 16] {
        let mut felts = [Felt::from_u32(0); 16];
        felts[..8].copy_from_slice(&limbs_to_felts(be_bytes_to_le_limbs(signature.r())));
        felts[8..].copy_from_slice(&limbs_to_felts(be_bytes_to_le_limbs(signature.s())));
        felts
    }

    fn be_bytes_to_le_limbs(bytes: &[u8; 32]) -> [u32; 8] {
        core::array::from_fn(|i| {
            let offset = bytes.len() - (i + 1) * 4;
            u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("u32 limb"))
        })
    }

    fn limbs_to_felts<const N: usize>(limbs: [u32; N]) -> [Felt; N] {
        limbs.map(Felt::from_u32)
    }
}

// ECDSA P256 SHA256
// ================================================================================================

/// ECDSA P-256 with SHA-256 signature helpers.
///
/// Functions in this module generate the public-key commitment and native advice witness expected
/// by the `ecdsa_p256_sha256::verify` and `ecdsa_p256_sha256::verify_bytes` ABIs. Coordinates and
/// scalars are little-endian u32 limbs. The public-key coordinates are bound by the commitment;
/// `r` and `s` are an uncommitted witness, and high-s values are accepted.
///
/// The recovery procedures instead read a word-aligned native recovery witness from memory as
/// `R_LE_U32[8] || S_LE_U32[8] || V`, where `V` is 0 or 1 (the y-parity of R).
pub mod ecdsa_p256_sha256 {
    extern crate alloc;

    use alloc::vec::Vec;

    use miden_core::{Felt, Word};
    use miden_crypto::hash::{eidos::Eidos, sha2::Sha256};
    use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::hazmat::PrehashSigner};

    /// Signs the 32 little-endian bytes of `msg` hashed with SHA-256 and encodes the public key
    /// and signature as advice for `ecdsa_p256_sha256::verify`.
    pub fn sign(sk: &SigningKey, msg: Word) -> Vec<Felt> {
        let digest: [u8; 32] = Sha256::hash(&word_le_bytes(msg)).into();
        let sig: Signature = sk.sign_prehash(&digest).expect("SHA-256 prehash is valid");
        encode_signature(sk.verifying_key(), &sig)
    }

    /// Encodes `[QX[8] || QY[8] || R[8] || S[8]]` in advice-consumption order, each value as
    /// little-endian u32 limbs. No normalization is performed.
    pub fn encode_signature(pk: &VerifyingKey, sig: &Signature) -> Vec<Felt> {
        let mut out = public_key_elements(pk).to_vec();
        let (r, s) = sig.split_bytes();
        out.extend(be_bytes_to_le_felts(&r.into()));
        out.extend(be_bytes_to_le_felts(&s.into()));
        out
    }

    /// Returns `PK_COMM = Eidos::hash_elements(QX[8] || QY[8])`.
    pub fn public_key_commitment(pk: &VerifyingKey) -> Word {
        Eidos::hash_elements(&public_key_elements(pk))
    }

    /// Converts big-endian affine coordinates to `QX[8] || QY[8]` little-endian u32 limbs.
    pub(crate) fn public_key_felts(x: &[u8; 32], y: &[u8; 32]) -> [Felt; 16] {
        let mut felts = [Felt::ZERO; 16];
        felts[..8].copy_from_slice(&be_bytes_to_le_felts(x));
        felts[8..].copy_from_slice(&be_bytes_to_le_felts(y));
        felts
    }

    fn public_key_elements(pk: &VerifyingKey) -> [Felt; 16] {
        let point = pk.to_sec1_point(false);
        let x = point.x().expect("uncompressed point has an x-coordinate");
        let y = point.y().expect("uncompressed point has a y-coordinate");
        public_key_felts(&(*x).into(), &(*y).into())
    }

    fn be_bytes_to_le_felts(bytes: &[u8; 32]) -> [Felt; 8] {
        core::array::from_fn(|i| {
            let offset = 28 - 4 * i;
            let limb = u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("u32 limb"));
            Felt::from_u32(limb)
        })
    }

    /// Returns each felt of `msg` as eight little-endian bytes, which is the `(lo, hi)` u32 split
    /// performed by the MASM `store_word_u32s_le`.
    fn word_le_bytes(msg: Word) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (i, felt) in msg.iter().enumerate() {
            bytes[8 * i..8 * (i + 1)].copy_from_slice(&felt.as_canonical_u64().to_le_bytes());
        }
        bytes
    }
}

// EDDSA 25519 SHA512
// ================================================================================================

/// Ed25519 signature helpers for the `eddsa_25519_sha512::verify` and `verify_bytes` MASM ABIs.
///
/// Verification requires canonical public-key and signature encodings and rejects small-order
/// public keys and signature points. The public-key commitment matches `miden-crypto`; the
/// signature remains an uncommitted advice witness.
pub mod eddsa_25519_sha512 {
    extern crate alloc;

    use alloc::vec::Vec;

    use miden_core::{Felt, Word, serde::Serializable, utils::bytes_to_packed_u32_elements};
    use miden_crypto::{
        SequentialCommit,
        dsa::eddsa_25519_sha512::{PublicKey, Signature, SigningKey},
    };

    /// Signs the 32 little-endian bytes of a Word and encodes the public key and signature as
    /// advice for the MASM verifier. Use [`public_key_commitment()`] for its operand-stack input.
    pub fn sign(sk: &SigningKey, msg: Word) -> Vec<Felt> {
        encode_signature(&sk.public_key(), &sk.sign(msg))
    }

    /// Encodes `[A[8] || R[8] || S[8]]` in advice-consumption order, where each element is a
    /// packed little-endian u32 limb of the original RFC 8032 byte encodings. No normalization
    /// is performed. The same witness format serves Word and arbitrary-byte verification.
    pub fn encode_signature(pk: &PublicKey, sig: &Signature) -> Vec<Felt> {
        let mut elements = pk.to_elements();
        elements.extend(bytes_to_packed_u32_elements(&sig.to_bytes()));
        elements
    }

    /// Returns the Eidos commitment to the compressed public key's eight packed u32 limbs,
    /// matching the `PK_COMM` input to both MASM verification procedures.
    pub fn public_key_commitment(pk: &PublicKey) -> Word {
        pk.to_commitment()
    }
}

// FALCON 512
// ================================================================================================

/// Falcon-512 signature helpers.
///
/// Functions in this module generate data for the
/// `miden::core::crypto::dsa::falcon512_eidos::verify` MASM procedure.
pub mod falcon512_eidos {
    extern crate alloc;

    use alloc::vec::Vec;

    // Re-export signature type for users
    pub use miden_core::crypto::dsa::falcon512_eidos::{PublicKey, SecretKey, Signature};
    use miden_core::{
        Felt, Word,
        crypto::hash::Eidos,
        program::domain::{FALCON_PRODUCT_CHECK, FALCON_PRODUCT_CHECK_PAYLOAD_LEN},
    };

    /// The Falcon modulus.
    const M: u32 = 12289;

    /// Half of the Falcon modulus rounded down, i.e., (M - 1) / 2.
    const M_HALF: u32 = (M - 1) / 2;

    const N: usize = 512;

    /// Signs the message and encodes the signature for the `falcon512_eidos::verify` procedure.
    ///
    /// The result is always `Some`. Key decoding errors are reported when deserializing a
    /// [`SecretKey`], before calling this function.
    ///
    /// See [`encode_signature`] for the encoding format.
    pub fn sign(sk: &SecretKey, msg: Word) -> Option<Vec<Felt>> {
        let sig = sk.sign(msg);
        Some(encode_signature(sig.public_key(), &sig))
    }

    /// Encodes the provided Falcon public key and signature into a vector of field elements in the
    /// format expected by `miden::core::crypto::dsa::falcon512_eidos::verify` procedure.
    ///
    /// The advice stream contains:
    ///
    /// 1. The challenge point as `[tau1, tau0]` in the quadratic extension field, used to check
    ///    that the product polynomial equals the public-key polynomial times the centered signature
    ///    polynomial. The verifier checks that the point matches the transcript of the public-key
    ///    commitment, shifted signature, and product.
    /// 2. The expanded public key represented as the coefficients of a polynomial of degree < 512.
    /// 3. The signature represented as the coefficients of a polynomial of degree < 512, in the
    ///    shifted representation s2'_i = s2_i + (M - 1) / 2, where s2_i in [-(M-1)/2, (M-1)/2] is
    ///    the centered representative of the i-th coefficient. This representation allows the MASM
    ///    verifier to compute the square norm of each coefficient without any conditional
    ///    centering.
    /// 4. The product of the expanded public key and the centered signature polynomial in the ring
    ///    of polynomials with coefficients in the Miden field.
    /// 5. The nonce represented as 8 field elements.
    ///
    /// The result can be streamed straight to the advice provider before invoking
    /// `falcon512_eidos::verify`.
    ///
    /// # Panics
    ///
    /// Panics if the public key or signature polynomial does not contain 512 coefficients.
    pub fn encode_signature(pk: &PublicKey, sig: &Signature) -> Vec<Felt> {
        assert_eq!(pk.coefficients.len(), N, "public key must contain 512 coefficients");
        assert_eq!(sig.sig_poly().coefficients.len(), N, "s2 must contain 512 coefficients");

        // The product uses centered coefficients; advice carries shifted coefficients.
        let s2_balanced = sig.sig_poly().to_balanced_values();

        // Each convolution coefficient has absolute value at most
        // 512 * (M - 1) * (M - 1) / 2, so the signed sum fits in i64.
        let h_elements = pk.to_elements();
        let mut pi = [0i64; 2 * N];
        for (i, h_i) in h_elements.iter().enumerate() {
            let h_i = h_i.as_canonical_u64() as i64;
            for (j, &s2_j) in s2_balanced.iter().enumerate() {
                pi[i + j] += h_i * i64::from(s2_j);
            }
        }

        let nonce = sig.nonce().to_elements();
        let mut result = Vec::with_capacity(2 + 4 * N + nonce.len());
        // Reserve the challenge slots until the polynomial transcript is complete.
        result.extend([Felt::ZERO; 2]);
        result.extend(h_elements);
        // Shifted s2 coefficients lie in [0, M).
        result
            .extend(s2_balanced.iter().map(|&c| Felt::from_u32((c as i32 + M_HALF as i32) as u32)));
        result.extend(pi.iter().map(|&a| {
            let abs = Felt::new_unchecked(a.unsigned_abs());
            if a < 0 { -abs } else { abs }
        }));

        let digest = product_check_digest(
            pk.to_commitment(),
            &result[2 + N..2 + 2 * N],
            &result[2 + 2 * N..],
        );

        // Push [tau1, tau0] so two `adv_push` ops leave [tau0, tau1, ...] on the operand stack.
        result[..2].copy_from_slice(&[digest[1], digest[0]]);
        result.extend(nonce);

        result
    }

    /// Computes the Falcon product-check transcript digest.
    ///
    /// The transcript binds the public-key commitment, shifted signature coefficients in [0, M),
    /// and the claimed product with the centered signature polynomial. The verifier recomputes the
    /// public-key commitment separately from the expanded key.
    ///
    /// # Panics
    ///
    /// Panics unless `s2_shifted` contains 512 coefficients and `product` contains 1024.
    pub fn product_check_digest(public_key: Word, s2_shifted: &[Felt], product: &[Felt]) -> Word {
        assert_eq!(s2_shifted.len(), N, "s2 must contain 512 coefficients");
        assert_eq!(product.len(), 2 * N, "product must contain 1024 coefficients");

        let mut cv =
            Eidos::init_chaining_word(FALCON_PRODUCT_CHECK, FALCON_PRODUCT_CHECK_PAYLOAD_LEN);
        let first_block = core::array::from_fn(|i| if i < 4 { public_key[i] } else { Felt::ZERO });
        cv = Eidos::compress(cv, first_block);

        for chunk in s2_shifted.chunks(8).chain(product.chunks(8)) {
            cv = Eidos::compress(cv, chunk.try_into().expect("chunk length checked above"));
        }

        cv
    }
}
