//! The Eidos suite: ML-KEM with its hash functions computed by EIDOS-XOF.
//!
//! Each function of FIPS 203, Section 4.1, becomes EIDOS-XOF on the same input bytes, with the
//! same output length, in a domain of its own:
//!
//! | Function  | FIPS 203 | Eidos domain | Output                    |
//! |-----------|----------|--------------|---------------------------|
//! | `G`       | SHA3-512 | `ML_KEM_G`   | 64 bytes                  |
//! | `H`       | SHA3-256 | `ML_KEM_H`   | 32 bytes                  |
//! | `J`       | SHAKE256 | `ML_KEM_J`   | 32 bytes                  |
//! | `PRF_eta` | SHAKE256 | `ML_KEM_PRF` | `64 eta` bytes            |
//! | `XOF`     | SHAKE128 | `ML_KEM_XOF` | the stream SampleNTT reads |
//!
//! # Timing
//!
//! The scalar compression uses a fixed schedule of u32 additions, rotations and XORs. Its
//! control flow and memory indices depend only on public lengths. Splitting an input field
//! element into lanes uses canonical reduction, whose conditional subtraction is inactive here:
//! input limbs fit in a u32, and the high half of each initial chaining word is a BLAKE3 IV
//! word strictly below `u32::MAX`. Even with a full low half the word is below the Goldilocks
//! modulus, 0xffffffff00000001. Subsequent chaining words have their high bit cleared.
//!
//! The scalar analysis does not establish instruction-level timing for the x86 SIMD backends.

use alloc::vec::Vec;

use subtle::{ConditionallySelectable, ConstantTimeEq};

use super::{
    MlKemError, ParameterSet, Suite,
    lattice::{self, Poly, Q, accumulate, decode, encode, inverse, matrix, noise, ntt, reduce},
};
use crate::{
    hash::eidos::{
        domains::{ML_KEM_G, ML_KEM_H, ML_KEM_J, ML_KEM_PRF, ML_KEM_XOF},
        xof::EidosXof,
    },
    utils::zeroize::Zeroizing,
};

type B32 = [u8; 32];

/// The hash functions of the Eidos suite.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct EidosHashes;

impl EidosHashes {
    pub(super) fn g(&self, input: &[&[u8]]) -> (B32, B32) {
        let mut output = Zeroizing::new([0; 64]);
        EidosXof::new(ML_KEM_G, &concat(input)).squeeze(output.as_mut());
        let (mut a, mut b) = (B32::default(), B32::default());
        a.copy_from_slice(&output[..32]);
        b.copy_from_slice(&output[32..]);
        (a, b)
    }

    pub(super) fn h(&self, input: &[u8]) -> B32 {
        let mut output = B32::default();
        EidosXof::new(ML_KEM_H, input).squeeze(&mut output);
        output
    }

    pub(super) fn j(&self, input: &[&[u8]]) -> B32 {
        let mut output = B32::default();
        EidosXof::new(ML_KEM_J, &concat(input)).squeeze(&mut output);
        output
    }

    pub(super) fn prf(&self, s: &B32, b: u8, output: &mut [u8]) {
        let mut input = Zeroizing::new([0; 33]);
        input[..32].copy_from_slice(s);
        input[32] = b;
        EidosXof::new(ML_KEM_PRF, input.as_ref()).squeeze(output);
    }

    pub(super) fn xof(&self, rho: &B32, i: u8, j: u8) -> EidosXof {
        let mut input = [0; 34];
        input[..32].copy_from_slice(rho);
        input[32] = i;
        input[33] = j;
        EidosXof::new(ML_KEM_XOF, &input)
    }
}

/// Joins the inputs to G or J in a buffer that is wiped on drop.
fn concat(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(parts.iter().map(|part| part.len()).sum()));
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct EncapsulationKey {
    pub(super) set: ParameterSet,
    pub(super) bytes: Vec<u8>,
    /// Eidos H of the encoded key, shared by encapsulation and advice generation.
    pub(super) h: B32,
    /// NTT polynomials in row-major order for A transposed, followed by t.
    pub(super) rows: Vec<Poly>,
}

impl EncapsulationKey {
    pub(super) fn parse(set: ParameterSet, bytes: &[u8]) -> Result<Self, MlKemError> {
        let k = set.k();
        let (t, rho) = bytes.split_at(384 * k);
        // Check both packed coefficients before decoding reduces them modulo q (FIPS 203 §7.2).
        for b in t.chunks_exact(3) {
            let word = u32::from_le_bytes([b[0], b[1], b[2], 0]);
            if (word & 0xfff) >= Q || (word >> 12) >= Q {
                return Err(MlKemError::InvalidEncapsulationKey);
            }
        }
        let mut rows = expand(k, rho.try_into().expect("checked encapsulation key length"));
        rows.extend(t.chunks_exact(384).map(|c| decode(c, 12)));
        Ok(Self {
            set,
            bytes: bytes.to_vec(),
            h: EidosHashes.h(bytes),
            rows,
        })
    }

    pub(super) fn encapsulate(&self, m: &B32) -> (Vec<u8>, B32) {
        let (secret, coins) = EidosHashes.g(&[m, &self.h]);
        let coins = Zeroizing::new(coins);
        let k = self.set.k();

        let mut polys = Zeroizing::new(Vec::with_capacity(2 * k + 1));
        lattice::samples(self.set, Suite::Eidos, &coins, |_, poly| polys.push(*poly));
        let (y, errors) = polys.split_at_mut(k);
        for p in y.iter_mut() {
            ntt(p);
        }
        let mut out = Vec::with_capacity(self.set.ciphertext_len());
        // The first k rows produce u. The last row also includes the message and produces v.
        for (i, error) in errors.iter().enumerate() {
            let mut value = Zeroizing::new([0; 256]);
            for (j, yj) in y.iter().enumerate() {
                accumulate(&mut value, &self.rows[i * k + j], yj);
            }
            inverse(&mut value);
            add(&mut value, error);
            let width = if i == k {
                add(&mut value, &decode(m, 1));
                self.set.dv()
            } else {
                self.set.du()
            };
            encode(&mut out, &value, width);
        }
        (out, secret)
    }
}

fn expand(k: usize, rho: &B32) -> Vec<Poly> {
    let mut rows = Vec::with_capacity((k + 1) * k);
    for i in 0..k {
        for j in 0..k {
            rows.push(matrix(Suite::Eidos, rho, i, j));
        }
    }
    rows
}

fn add(lhs: &mut Poly, rhs: &Poly) {
    for (x, y) in lhs.iter_mut().zip(rhs) {
        *x = reduce(u32::from(*x) + u32::from(*y));
    }
}

#[derive(Clone)]
pub(super) struct DecapsulationKey {
    pub(super) ek: EncapsulationKey,
    pub(super) seed: Option<Zeroizing<[u8; 64]>>,
    pub(super) expanded: Zeroizing<Vec<u8>>,
}

impl DecapsulationKey {
    pub(super) fn generate(set: ParameterSet, seed: &[u8; 64]) -> Self {
        let k = set.k();
        let (rho, sigma) = EidosHashes.g(&[&seed[..32], &[k as u8]]);
        let sigma = Zeroizing::new(sigma);
        let mut rows = expand(k, &rho);
        let mut s = Zeroizing::new(Vec::with_capacity(k));
        let mut expanded = Zeroizing::new(Vec::with_capacity(set.decapsulation_key_len()));
        let mut bytes = Vec::with_capacity(set.encapsulation_key_len());
        for i in 0..k {
            noise(Suite::Eidos, &sigma, i, set.eta1(), |_, poly| s.push(*poly));
            ntt(&mut s[i]);
            encode(&mut expanded, &s[i], 12);
        }
        for i in 0..k {
            let mut t = Zeroizing::new([0; 256]);
            noise(Suite::Eidos, &sigma, k + i, set.eta1(), |_, poly| *t = *poly);
            ntt(&mut t);
            // Key generation multiplies by A. The cache stores its transpose for encryption.
            for (j, sj) in s.iter().enumerate() {
                accumulate(&mut t, &rows[j * k + i], sj);
            }
            encode(&mut bytes, &t, 12);
            rows.push(*t);
        }
        bytes.extend_from_slice(&rho);
        expanded.extend_from_slice(&bytes);
        let h = EidosHashes.h(&bytes);
        expanded.extend_from_slice(&h);
        expanded.extend_from_slice(&seed[32..]);
        Self {
            ek: EncapsulationKey { set, bytes, rows, h },
            seed: Some(Zeroizing::new(*seed)),
            expanded,
        }
    }

    pub(super) fn from_expanded(set: ParameterSet, bytes: &[u8]) -> Result<Self, MlKemError> {
        let ek = &bytes[384 * set.k()..bytes.len() - 64];
        let ek =
            EncapsulationKey::parse(set, ek).map_err(|_| MlKemError::InvalidDecapsulationKey)?;
        if ek.h != bytes[bytes.len() - 64..bytes.len() - 32] {
            return Err(MlKemError::InvalidDecapsulationKey);
        }
        Ok(Self {
            ek,
            seed: None,
            expanded: Zeroizing::new(bytes.to_vec()),
        })
    }

    pub(super) fn decapsulate(&self, c: &[u8]) -> B32 {
        let set = self.ek.set;
        let (u, v) = c.split_at(32 * set.du() * set.k());
        let mut product = Zeroizing::new([0; 256]);
        for (encoded_s, encoded_u) in
            self.expanded.chunks_exact(384).zip(u.chunks_exact(32 * set.du()))
        {
            let s = Zeroizing::new(decode(encoded_s, 12));
            let mut ui = decode(encoded_u, set.du());
            ntt(&mut ui);
            accumulate(&mut product, &s, &ui);
        }
        inverse(&mut product);
        let mut w = Zeroizing::new(decode(v, set.dv()));
        for (x, y) in w.iter_mut().zip(product.iter()) {
            *x = reduce(u32::from(*x) + Q - u32::from(*y));
        }
        let mut m = Zeroizing::new(Vec::with_capacity(32));
        encode(&mut m, &w, 1);
        let (check, candidate) =
            self.ek.encapsulate(m.as_slice().try_into().expect("32-byte message"));
        let candidate = Zeroizing::new(candidate);
        let check = Zeroizing::new(check);
        let z = &self.expanded[self.expanded.len() - 32..];
        let fallback = Zeroizing::new(EidosHashes.j(&[z, c]));
        let valid = check.as_slice().ct_eq(c);
        core::array::from_fn(|i| u8::conditional_select(&fallback[i], &candidate[i], valid))
    }
}
