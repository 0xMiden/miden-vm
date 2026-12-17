//! ML-KEM key preparation and private advice for the core library's encapsulation procedures.
//!
//! The issuer calls [`PreparedEncapsulationKey::new`] on the recipient's encapsulation key and
//! publishes the result of [`PreparedEncapsulationKey::to_commitment`]. The VM checks the key
//! polynomials and H(ek) supplied through advice against this commitment. It relies on the issuer
//! to derive both from the recipient's key using the chosen suite.
//!
//! The sender calls [`PreparedEncapsulationKey::encapsulate_with_rng`] once, delivers the returned
//! ciphertext to the recipient, and supplies the advice to the MASM entry for the same parameter
//! set and suite. The recipient can compare [`ciphertext_commitment`] of the delivered bytes with
//! the VM output before decapsulating.
//!
//! # Proofs and confidentiality
//!
//! The VM prover sees the message and shared secret in both suites. The Eidos procedures
//! compute all hashes in the VM. The FIPS procedures defer SHA3-512 and SHAKE256.
//!
//! Settle FIPS claims privately, either locally or with a prover the sender trusts with the
//! message and shared secret. For logged claims, `Prover::prove` includes the witness in the
//! execution proof even if the program discards the shared secret. The SHA3-512 claim reveals
//! both values directly. Each SHAKE256 claim reveals the seed needed to recover them from
//! the public key and ciphertext. Keep the execution proof private, including serialized
//! copies and any logs containing witness data.
//!
//! The native verifier evaluates both hashes and reports the root as outstanding. The
//! precompile prover cannot settle it because it lacks SHA3-512 support.
//!
//! Callers of `encapsulate_with_root` must log the returned root or include it in a root
//! they log for settlement. Otherwise a complete proof can leave the hash outputs unchecked.
//!
//! # Secret handling
//!
//! On drop, the builder wipes its buffers for the PRF streams, sampled polynomials,
//! row products, witnesses and advice. It hashes the transcript as it produces each element.
//! The RNG entry also wipes its message buffer. These guarantees exclude stack and register
//! temporaries and copies passed to an advice provider.
//!
//! `Debug` output for `AdviceStack` and `AdviceInputs` can expose the message copied from
//! [`EncapsulationAdvice::elements`].
//!
//! Build advice, execute the MASM and generate proofs where an observer cannot time operations on
//! the message. Both advice construction and VM execution divide message-dependent integers.
//!
//! # The row identity
//!
//! Row i of K-PKE.Encrypt is sum_j P_ij y_j in `Z_q[X]/(X^N + 1)`, where P is the prepared key
//! and y the vector sampled from the first PRF streams. The witness states the same product
//! over the integers,
//!
//! ```text
//! sum_j P_ij y_j = z_i + q g_i + (X^N + 1) h_i,
//! ```
//!
//! where the coefficients of P and y lie in [0, q). The VM checks the identity at a point
//! derived from the transcript. Before compression it adds the row noise to z_i and, for
//! the v row, also adds Decompress_1(m). For each coefficient, exactly one representative
//! of z_i modulo q makes the resulting compression dividend fit in a u32. The advice stores
//! this representative scaled by 1,290,240 and each signed quotient g_i biased by 2^31.

use alloc::vec::Vec;
use core::fmt;

use miden_core::{Felt, Word};
use miden_crypto::{
    hash::eidos::{
        Eidos,
        domains::{
            ML_KEM_CIPHERTEXT, ML_KEM_EIDOS_PUBLIC_KEY, ML_KEM_PREPARED_KEY, ML_KEM_PUBLIC_KEY,
            ML_KEM_ROW_CHALLENGE,
        },
    },
    kem::ml_kem::{
        Ciphertext, EncapsulationKey, MESSAGE_LEN, MlKemError, ParameterSet, SharedSecret, Suite,
    },
    utils::zeroize::{Zeroize, Zeroizing},
};
use rand::CryptoRng;

/// The degree of the ring `Z_q[X]/(X^N + 1)`.
const N: usize = 256;
/// The modulus q.
const Q: u32 = 3329;
/// The size of H(ek) in bytes.
const SEED_LEN: usize = 32;

/// The advice holds s z for each coefficient z of the row identity. s is the least multiple of
/// 2^11 with s q > 2^32 - 1. For every compression width d the MASM divides the dividend
/// w (2^d x + floor(q/2)), with w = s / 2^d, by w q: the dividend exceeds a u32 as soon as
/// its quotient reaches 2^d.
const Z_SCALE: i64 = 1_290_240;
/// The advice holds g + B for each signed quotient g of the row identity.
const QUOTIENT_BIAS: i64 = 1 << 31;
/// Every element of an Eidos digest is below 2^63.
const DIGEST_ELEMENT_RADIX: u64 = 1 << 63;

/// A polynomial of `Z_q[X]/(X^N + 1)` by its coefficients in 0 through q - 1.
type Poly = [u16; N];

// PREPARED ENCAPSULATION KEY
// ================================================================================================

/// An encapsulation key expanded for the MASM: the k rows of A^T and the row t^T, each polynomial
/// in coefficient form, and H(ek), all under the hash functions of the key's suite.
#[derive(Debug, Clone)]
pub struct PreparedEncapsulationKey {
    key: EncapsulationKey,
    /// Row-major: `rows[i * k + j]` is P_ij for i = 0..=k, where row k is t^T.
    rows: Vec<Poly>,
    ek_hash: [u8; SEED_LEN],
    /// Eidos hash of the row coefficients.
    digest: Word,
    /// Suite-specific commitment to H(ek) and the row digest.
    commitment: Word,
}

impl PreparedEncapsulationKey {
    /// Checks and expands the encoded encapsulation key `ek` for the selected parameter set
    /// and hash suite. The VM checks row products in coefficient form, so the prepared key
    /// stores the inverse NTT of each polynomial in A^T and t.
    ///
    /// # Errors
    /// Returns an error if the key has the wrong length or a coefficient of the encoded
    /// public vector is at least q (FIPS 203, Section 7.2).
    pub fn new(set: ParameterSet, suite: Suite, ek: &[u8]) -> Result<Self, MlKemError> {
        let key = EncapsulationKey::from_bytes(set, suite, ek)?;
        let rows = key.encryption_polynomials();
        let ek_hash = suite.h(ek);
        let coefficients = rows.iter().flatten().map(|&c| Felt::from_u32(c.into()));
        let digest =
            Eidos::hash_felt_iter_in_domain(coefficients, rows.len() * N, ML_KEM_PREPARED_KEY);
        let payload = u32_limbs(&ek_hash).chain(digest.iter().copied());
        let len = SEED_LEN / 4 + digest.len();
        let commitment = match suite {
            Suite::Fips => Eidos::hash_felt_iter_in_domain(payload, len, ML_KEM_PUBLIC_KEY),
            Suite::Eidos => Eidos::hash_felt_iter_in_domain(payload, len, ML_KEM_EIDOS_PUBLIC_KEY),
        };
        Ok(Self { key, rows, ek_hash, digest, commitment })
    }

    /// The encapsulation key that was prepared.
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.key
    }

    /// Returns the public key: the Eidos commitment to `[H(ek), KEY_DIGEST]`, with H(ek) as eight
    /// u32 limbs and KEY_DIGEST the hash of the prepared key in the domain `ML_KEM_PREPARED_KEY`.
    /// The commitment is in the domain `ML_KEM_PUBLIC_KEY` for the FIPS 203 suite and
    /// `ML_KEM_EIDOS_PUBLIC_KEY` for the Eidos suite.
    ///
    /// The prepared-key hash binds the number of coefficients, which differs for each set.
    pub fn to_commitment(&self) -> Word {
        self.commitment
    }

    /// Draws a fresh message from `rng` and returns the ciphertext, shared secret and private
    /// advice for the same encapsulation (FIPS 203, Algorithm 20).
    ///
    /// Deliver the ciphertext to the recipient. Supply the advice to the matching MASM
    /// procedure with [`Self::to_commitment`] on the operand stack.
    pub fn encapsulate_with_rng<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> (Ciphertext, SharedSecret, EncapsulationAdvice) {
        let mut message = Zeroizing::new([0; MESSAGE_LEN]);
        rng.fill_bytes(message.as_mut());
        self.encapsulate_internal(&message)
    }

    /// As [`Self::encapsulate_with_rng`], with the given message `m` (ML-KEM.Encaps_internal,
    /// FIPS 203, Algorithm 17).
    ///
    /// Use this entry point for deterministic tests. In production, prefer
    /// [`Self::encapsulate_with_rng`]. The message must be fresh, uniform and secret.
    pub fn encapsulate_internal(
        &self,
        message: &[u8; MESSAGE_LEN],
    ) -> (Ciphertext, SharedSecret, EncapsulationAdvice) {
        let (ciphertext, shared_secret) = self.key.encapsulate_internal(message);
        (ciphertext, shared_secret, self.advise(message))
    }

    /// Computes the witness of K-PKE.Encrypt with the coins of `m`, and returns the advice stack.
    fn advise(&self, message: &[u8; MESSAGE_LEN]) -> EncapsulationAdvice {
        let set = self.key.parameter_set();
        let k = set.k();
        // Only the PRF bytes for y enter the transcript. The remaining samples are the
        // k noise polynomials of u followed by the noise polynomial of v.
        let mut y_bytes = Zeroizing::new(Vec::with_capacity(k * 64 * set.eta1()));
        let mut samples = Zeroizing::new(Vec::with_capacity(2 * k + 1));
        self.key.for_each_encryption_sample(message, |bytes, poly| {
            if samples.len() < k {
                y_bytes.extend_from_slice(bytes);
            }
            samples.push(*poly);
        });
        assert_eq!(samples.len(), 2 * k + 1);
        let (y, errors) = samples.split_at(k);
        let mut witness = Zeroizing::new(Vec::with_capacity(k + 1));
        witness.resize_with(k + 1, || RowProduct::ZERO);
        for (row, product) in witness.iter_mut().enumerate() {
            self.row_product(row, y, &errors[row], message, product);
        }

        // Bind the streams for y, all row witnesses and the prepared key before deriving alpha.
        let transcript_len = k * 16 * set.eta1() + (k + 1) * 3 * N + 4;
        let transcript = u32_limbs(&y_bytes)
            .chain(witness.iter().flat_map(RowProduct::elements))
            .chain(self.digest.iter().copied());
        let point = fold_point(Eidos::hash_felt_iter_in_domain(
            transcript,
            transcript_len,
            ML_KEM_ROW_CHALLENGE,
        ));

        // The point is a sum of field elements, which need not be stored in canonical form.
        let canonical = |felt: Felt| felt.as_canonical_u64_ct();
        let advice_len = 20 + (k + 1) * (k + 3) * N;
        let mut elements = Zeroizing::new(Vec::with_capacity(advice_len));
        elements.extend(u32_limbs(message).chain(u32_limbs(&self.ek_hash)).map(canonical));
        elements.extend([point[0], point[1], Felt::ZERO, Felt::ZERO].map(canonical));
        for (row, product) in witness.iter().enumerate() {
            let key = &self.rows[row * k..(row + 1) * k];
            elements.extend(key.iter().flatten().map(|&c| u64::from(c)));
            elements.extend(product.elements().map(canonical));
        }
        debug_assert_eq!(elements.len(), advice_len);
        EncapsulationAdvice { elements }
    }

    /// Splits the integer product of row `row` with y into z + q g + (X^N + 1) h.
    fn row_product(
        &self,
        row: usize,
        y: &[Poly],
        noise: &Poly,
        message: &[u8; MESSAGE_LEN],
        product: &mut RowProduct,
    ) {
        let set = self.key.parameter_set();
        let k = set.k();
        let mut wide = Zeroizing::new([0u64; 2 * N]);
        for (j, y_j) in y.iter().enumerate() {
            for (a, &p_a) in self.rows[row * k + j].iter().enumerate() {
                for (b, &y_b) in y_j.iter().enumerate() {
                    wide[a + b] += u64::from(p_a) * u64::from(y_b);
                }
            }
        }
        let q = i64::from(Q);
        let start = window_start(if row < k { set.du() } else { set.dv() });
        for (c, &e) in noise.iter().enumerate() {
            // Only the v row adds Decompress_1(m) to the noise before compression.
            let mu = if row == k {
                let bit = (message[c / 8] >> (c % 8)) & 1;
                i64::from(bit) * ((q + 1) / 2)
            } else {
                0
            };
            // Reducing X^N to -1 subtracts the high half h from the low half. Choose g so
            // z + e + mu lies in [start, start + q) while z + q g equals the reduced product.
            let low = wide[c] as i64 - wide[c + N] as i64;
            let g = (low + i64::from(e) + mu - start).div_euclid(q);
            product.z[c] = low - q * g;
            product.g[c] = g;
            product.h[c] = wide[c + N];
        }
    }
}

// ENCAPSULATION ADVICE
// ================================================================================================

/// The private advice of one encapsulation, from which the MASM `encapsulate` reproduces its
/// shared secret and the commitment to its ciphertext.
///
/// Dropping this value wipes its advice buffer. The caller owns any copies made for a VM
/// advice provider.
pub struct EncapsulationAdvice {
    elements: Zeroizing<Vec<u64>>,
}

impl EncapsulationAdvice {
    /// Returns the advice elements in consumption order, from the top of the advice stack down:
    /// `[m(8), H(ek)(8), alpha(2), 0, 0, row blocks]`. The block of row i holds the k key
    /// polynomials P_i0, ..., P_i(k-1), then s z_i, g_i + B and h_i.
    pub fn elements(&self) -> impl ExactSizeIterator<Item = Felt> + '_ {
        self.elements.iter().map(|&value| Felt::new_unchecked(value))
    }
}

impl fmt::Debug for EncapsulationAdvice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EncapsulationAdvice { .. }")
    }
}

/// Returns the Eidos hash of the ciphertext's little-endian u32 limbs in the domain
/// `ML_KEM_CIPHERTEXT`, as the MASM `encapsulate` returns it.
pub fn ciphertext_commitment(ciphertext: &Ciphertext) -> Word {
    let limbs = u32_limbs(ciphertext.as_bytes());
    let len = limbs.len();
    Eidos::hash_felt_iter_in_domain(limbs, len, ML_KEM_CIPHERTEXT)
}

// ROW WITNESSES
// ================================================================================================

/// The witness of one row identity: sum_j P_ij y_j = z + q g + (X^N + 1) h.
struct RowProduct {
    z: [i64; N],
    g: [i64; N],
    h: [u64; N],
}

impl Zeroize for RowProduct {
    fn zeroize(&mut self) {
        self.z.zeroize();
        self.g.zeroize();
        self.h.zeroize();
    }
}

impl RowProduct {
    const ZERO: Self = Self { z: [0; N], g: [0; N], h: [0; N] };

    /// The row's witness as the advice states it: s z, then g + B, then h.
    fn elements(&self) -> impl Iterator<Item = Felt> + '_ {
        let z = self.z.iter().map(|&z| signed_felt(z * Z_SCALE));
        let g = self.g.iter().map(|&g| signed_felt(g + QUOTIENT_BIAS));
        // Each h is a sum of at most k N products of two residues, below 2^34.
        z.chain(g).chain(self.h.iter().map(|&h| Felt::new_unchecked(h)))
    }
}

/// First x with 2^d x + floor(q/2) >= 0. For each supported width, exactly the q consecutive
/// values starting here compress to a d-bit quotient without reducing it modulo 2^d.
const fn window_start(d: usize) -> i64 {
    -((Q as i64 / 2) >> d)
}

// POINT
// ================================================================================================

/// Derives the row evaluation point as in the MASM procedure `fold_point`. Splitting the
/// third digest element supplies extra bits to both 63-bit coordinates.
fn fold_point(digest: Word) -> [Felt; 2] {
    let d2 = digest[2].as_canonical_u64();
    let radix = Felt::new_unchecked(DIGEST_ELEMENT_RADIX);
    [
        digest[0] + radix * Felt::from_u32((d2 >> 32) as u32),
        digest[1] + radix * Felt::from_u32(d2 as u32),
    ]
}

// FIELD ENCODINGS
// ================================================================================================

/// The field element of a signed integer of magnitude below p, without a branch: for a negative
/// v, `v as u64` is 2^64 + v, and adding p wraps to p + v.
fn signed_felt(value: i64) -> Felt {
    let negative = (value >> 63) as u64;
    Felt::new_unchecked((value as u64).wrapping_add(Felt::ORDER & negative))
}

/// Bytes as little-endian u32 limbs.
fn u32_limbs(bytes: &[u8]) -> impl ExactSizeIterator<Item = Felt> + '_ {
    let (limbs, rest) = bytes.as_chunks::<4>();
    debug_assert!(rest.is_empty());
    limbs.iter().map(|&limb| Felt::from_u32(u32::from_le_bytes(limb)))
}
