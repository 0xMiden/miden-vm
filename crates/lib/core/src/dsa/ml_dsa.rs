//! Preparing a public-key commitment and verification advice for ML-DSA over a Miden word.
//!
//! At account creation the issuer expands the FIPS 204 public key and publishes
//! [`PreparedPublicKey::to_commitment`]. To authorize a message, supply that commitment and
//! the message to the MASM verifier, with [`PreparedPublicKey::encode_signature`] on the advice
//! stack. Only the three SHAKE256 claims are needed for deferred settlement.

use alloc::vec::Vec;

use miden_core::{Felt, Word};
use miden_crypto::hash::eidos::{
    Eidos,
    domains::{ML_DSA_PREPARED_KEY, ML_DSA_PUBLIC_KEY, ML_DSA_ROW_CHALLENGE},
};
use miden_precompiles::fips202::shake256;
use shake::{
    Shake128,
    digest::{ExtendableOutput, Update, XofReader},
};

/// Degree of the polynomial modulus in `Z_q[X]/(X^N + 1)`.
const N: usize = 256;
/// The modulus q.
const Q: u32 = 8_380_417;
/// The number of bits dropped from t (FIPS 204, Table 1).
const D: u32 = 13;
/// The size of tr = H(pk) and of the message representative mu, in bytes.
const TR_LEN: usize = 64;
/// The bytes of one block of SHAKE256.
const SHAKE256_RATE: usize = 136;
/// The advice holds v + B for each signed quotient v of the row identity.
const QUOTIENT_BIAS: u64 = 1 << 31;
/// Every element of an Eidos digest is below 2^63.
const DIGEST_ELEMENT_RADIX: u64 = 1 << 63;

/// A parameter set of FIPS 204, Table 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParameterSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

/// An ML-DSA key expanded from its canonical public encoding for repeated MASM verification.
#[derive(Debug, Clone)]
pub struct PreparedPublicKey {
    params: ParameterSet,
    rows: Vec<Poly>,
    tr: [u8; TR_LEN],
    digest: Word,
    commitment: Word,
}

impl PreparedPublicKey {
    /// Expands the encoded FIPS 204 public key. Returns `None` for a length mismatch.
    pub fn new(params: ParameterSet, pk: &[u8]) -> Option<Self> {
        if pk.len() != params.public_key_len() {
            return None;
        }
        let (rho, t1) = pk.split_at(32);
        let zetas = zetas();
        let mut rows = Vec::with_capacity(params.k() * (params.l() + 1));
        for i in 0..params.k() {
            for j in 0..params.l() {
                rows.push(inverse_ntt(rej_ntt_poly(rho, j as u8, i as u8), &zetas));
            }
            let mut scaled = [0; N];
            for (c, field) in bit_fields(&t1[320 * i..320 * (i + 1)], 10).enumerate() {
                scaled[c] = field << D;
            }
            rows.push(scaled);
        }
        let tr: [u8; TR_LEN] =
            shake256(pk, TR_LEN).try_into().expect("SHAKE256 returned the requested length");
        let elements: Vec<Felt> = rows.iter().flatten().map(|&c| Felt::from_u32(c)).collect();
        let digest = Eidos::hash_elements_in_domain(&elements, ML_DSA_PREPARED_KEY);
        let payload: Vec<Felt> = u32_limbs(&tr).chain(digest.iter().copied()).collect();
        let commitment = Eidos::hash_elements_in_domain(&payload, ML_DSA_PUBLIC_KEY);
        Some(Self { params, rows, tr, digest, commitment })
    }

    /// The operand-stack commitment authenticating the expanded rows and the public-key hash.
    pub fn to_commitment(&self) -> Word {
        self.commitment
    }

    /// Encodes a valid signature over the 32 little-endian message bytes with empty context.
    /// Returns advice in stack consumption order. Returns `None` for an invalid signature
    /// or if SampleInBall needs more than 272 bytes of SHAKE256 output.
    pub fn encode_signature(&self, message: Word, bytes: &[u8]) -> Option<Vec<Felt>> {
        let signature = Signature::decode(self.params, bytes)?;
        let bound = self.params.response_bound() as i32;
        if signature.z.iter().flatten().any(|&z| z.abs() > bound) {
            return None;
        }
        let formatted = [&self.tr[..], &[0, 0], &message.as_bytes()].concat();
        let mu = shake256(&formatted, TR_LEN);
        let stream = shake256(&signature.challenge, CHALLENGE_BYTES);
        let c = sample_in_ball(self.params, &stream)?;
        let rows = self.row_products(&signature.z, &c);
        let w1 = self.hinted_high_parts(&rows, &signature.hints);
        if shake256(&[mu, w1].concat(), self.params.challenge_len()) != signature.challenge {
            return None;
        }
        Some(self.witness(&signature, &c, &rows))
    }
}

impl ParameterSet {
    /// Number of rows of A.
    const fn k(self) -> usize {
        match self {
            Self::MlDsa44 => 4,
            Self::MlDsa65 => 6,
            Self::MlDsa87 => 8,
        }
    }

    const fn l(self) -> usize {
        match self {
            Self::MlDsa44 => 4,
            Self::MlDsa65 => 5,
            Self::MlDsa87 => 7,
        }
    }

    /// The bound of the private key coefficients.
    const fn eta(self) -> u32 {
        match self {
            Self::MlDsa44 | Self::MlDsa87 => 2,
            Self::MlDsa65 => 4,
        }
    }

    /// The number of nonzero coefficients of the challenge c.
    const fn tau(self) -> usize {
        match self {
            Self::MlDsa44 => 39,
            Self::MlDsa65 => 49,
            Self::MlDsa87 => 60,
        }
    }

    const fn beta(self) -> u32 {
        self.tau() as u32 * self.eta()
    }

    const fn gamma1(self) -> u32 {
        match self {
            Self::MlDsa44 => 1 << 17,
            Self::MlDsa65 | Self::MlDsa87 => 1 << 19,
        }
    }

    /// m = (q - 1) / (2 gamma2), the number of high parts.
    const fn high_parts(self) -> u32 {
        match self {
            Self::MlDsa44 => 44,
            Self::MlDsa65 | Self::MlDsa87 => 16,
        }
    }

    const fn gamma2(self) -> u32 {
        (Q - 1) / (2 * self.high_parts())
    }

    /// The largest number of hints in a signature.
    const fn omega(self) -> usize {
        match self {
            Self::MlDsa44 => 80,
            Self::MlDsa65 => 55,
            Self::MlDsa87 => 75,
        }
    }

    /// The size of the challenge seed c~, lambda / 4 bytes.
    const fn challenge_len(self) -> usize {
        match self {
            Self::MlDsa44 => 32,
            Self::MlDsa65 => 48,
            Self::MlDsa87 => 64,
        }
    }

    /// The bits of a packed response coefficient, 1 + bitlen(gamma1 - 1).
    const fn z_bits(self) -> usize {
        match self {
            Self::MlDsa44 => 18,
            Self::MlDsa65 | Self::MlDsa87 => 20,
        }
    }

    /// The bits of a packed high part, bitlen(m - 1).
    const fn w1_bits(self) -> usize {
        match self {
            Self::MlDsa44 => 6,
            Self::MlDsa65 | Self::MlDsa87 => 4,
        }
    }

    const fn public_key_len(self) -> usize {
        32 + 320 * self.k()
    }

    const fn signature_len(self) -> usize {
        self.challenge_len() + self.l() * 32 * self.z_bits() + self.omega() + self.k()
    }

    /// Each response coefficient must lie in `[-G, G]` for G = gamma1 - beta - 1.
    const fn response_bound(self) -> u32 {
        self.gamma1() - self.beta() - 1
    }
}

// FIPS 204 Appendix C bounds the candidate stream. The MASM reads two complete rate blocks.
const CHALLENGE_BYTES: usize = 2 * SHAKE256_RATE;

/// A polynomial of Z_q[X]/(X^N + 1) by its coefficients in 0..q-1.
type Poly = [u32; N];

/// The fields of `bits` bits of a little-endian bit string.
fn bit_fields(bytes: &[u8], bits: usize) -> impl Iterator<Item = u32> + '_ {
    (0..bytes.len() * 8 / bits).map(move |i| {
        (0..bits).fold(0, |value, b| {
            let at = i * bits + b;
            value | ((((bytes[at / 8] >> (at % 8)) & 1) as u32) << b)
        })
    })
}

/// Appends values as fields of `bits` bits; the values must fill whole bytes.
fn pack_fields(values: impl IntoIterator<Item = u32>, bits: usize, out: &mut Vec<u8>) {
    let (mut buffer, mut filled) = (0u64, 0);
    for value in values {
        debug_assert!(value < 1 << bits);
        buffer |= (value as u64) << filled;
        filled += bits;
        while filled >= 8 {
            out.push(buffer as u8);
            buffer >>= 8;
            filled -= 8;
        }
    }
    assert_eq!(filled, 0, "the fields fill whole bytes");
}

/// A decoded signature (Algorithm 27, sigDecode).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Signature {
    /// The challenge seed c~.
    challenge: Vec<u8>,
    /// The response z, with coefficients in -gamma1+1..gamma1.
    z: Vec<[i32; N]>,
    /// The positions of the hints in increasing order: 256 i + c for coefficient c of row i.
    hints: Vec<usize>,
}

impl Signature {
    /// Decodes a signature. Fails on a wrong length and on a hint encoding that
    /// HintBitUnpack rejects (Algorithm 21).
    fn decode(params: ParameterSet, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != params.signature_len() {
            return None;
        }
        let (challenge, rest) = bytes.split_at(params.challenge_len());
        let (response, y) = rest.split_at(params.l() * 32 * params.z_bits());
        let gamma1 = params.gamma1() as i32;
        let z = response
            .chunks_exact(32 * params.z_bits())
            .map(|packed| {
                let mut poly = [0; N];
                for (c, field) in bit_fields(packed, params.z_bits()).enumerate() {
                    poly[c] = gamma1 - field as i32;
                }
                poly
            })
            .collect();

        let omega = params.omega();
        let mut hints = Vec::new();
        let mut index = 0;
        for row in 0..params.k() {
            let end = y[omega + row] as usize;
            if end < index || end > omega {
                return None;
            }
            let first = index;
            while index < end {
                if index > first && y[index - 1] >= y[index] {
                    return None;
                }
                hints.push(row * N + y[index] as usize);
                index += 1;
            }
        }
        if y[index..omega].iter().any(|&byte| byte != 0) {
            return None;
        }
        Some(Self { challenge: challenge.to_vec(), z, hints })
    }
}

/// zeta^BitRev8(i) for zeta = 1753, the 512th root of unity of FIPS 204.
fn zetas() -> [u32; N] {
    let mut powers = [1u64; N];
    for i in 1..N {
        powers[i] = powers[i - 1] * 1753 % Q as u64;
    }
    core::array::from_fn(|i| powers[(i as u8).reverse_bits() as usize] as u32)
}

/// NTT^-1 (Algorithm 42).
fn inverse_ntt(mut w: Poly, zetas: &[u32; N]) -> Poly {
    let q = Q as u64;
    let (mut m, mut len) = (N, 1);
    while len < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let z = q - zetas[m] as u64;
            for j in start..start + len {
                let t = w[j] as u64;
                w[j] = ((t + w[j + len] as u64) % q) as u32;
                w[j + len] = ((t + q - w[j + len] as u64) % q * z % q) as u32;
            }
            start += 2 * len;
        }
        len *= 2;
    }
    // 256^-1 mod q.
    w.map(|x| (x as u64 * 8_347_681 % q) as u32)
}

/// RejNTTPoly (Algorithm 30), reading the SHAKE128 stream of rho || column || row.
fn rej_ntt_poly(rho: &[u8], column: u8, row: u8) -> Poly {
    let mut shake = Shake128::default();
    shake.update(rho);
    shake.update(&[column, row]);
    let mut reader = shake.finalize_xof();
    core::array::from_fn(|_| {
        loop {
            let mut bytes = [0; 3];
            reader.read(&mut bytes);
            let value = u32::from_le_bytes([bytes[0], bytes[1], bytes[2] & 0x7f, 0]);
            if value < Q {
                break value;
            }
        }
    })
}

/// SampleInBall (Algorithm 29) reads eight bytes of signs followed by candidate indices from
/// H(c~). Returns `None` if the prefix ends before the last index is accepted.
fn sample_in_ball(params: ParameterSet, stream: &[u8]) -> Option<[i8; N]> {
    let signs = u64::from_le_bytes(stream.get(..8)?.try_into().expect("eight bytes"));
    let mut c = [0i8; N];
    let mut at = 8;
    for i in N - params.tau()..N {
        let j = loop {
            let j = *stream.get(at)? as usize;
            at += 1;
            if j <= i {
                break j;
            }
        };
        c[i] = c[j];
        c[j] = if (signs >> (i + params.tau() - N)) & 1 == 1 {
            -1
        } else {
            1
        };
    }
    Some(c)
}

/// Decompose (Algorithm 36): (r1, r0) with r = r1 2 gamma2 + r0 mod q.
fn decompose(params: ParameterSet, r: u32) -> (u32, i32) {
    let gamma2 = params.gamma2() as i32;
    let r = (r % Q) as i32;
    let mut r0 = r % (2 * gamma2);
    if r0 > gamma2 {
        r0 -= 2 * gamma2;
    }
    if r - r0 == Q as i32 - 1 {
        (0, r0 - 1)
    } else {
        (((r - r0) / (2 * gamma2)) as u32, r0)
    }
}

/// UseHint (Algorithm 40).
fn use_hint(params: ParameterSet, hint: bool, r: u32) -> u32 {
    let m = params.high_parts();
    let (r1, r0) = decompose(params, r);
    match (hint, r0 > 0) {
        (false, _) => r1,
        (true, true) => (r1 + 1) % m,
        (true, false) => (r1 + m - 1) % m,
    }
}

/// The integer product of one row, sum_j P_ij r_j = y + q v + (X^N + 1) u, with y the
/// representative of the product modulo q that has (y + gamma2) in 0..q-1.
struct RowProduct {
    /// x = y + gamma2, in 0..q-1.
    x: [u32; N],
    v: [i64; N],
    u: [i64; N],
}

impl PreparedPublicKey {
    /// The integer product of every row for a response and a challenge.
    fn row_products(&self, z: &[[i32; N]], c: &[i8; N]) -> Vec<RowProduct> {
        let (l, q) = (self.params.l(), Q as i64);
        let gamma2 = self.params.gamma2() as i64;
        (0..self.params.k())
            .map(|i| {
                let key = &self.rows[i * (l + 1)..(i + 1) * (l + 1)];
                let mut wide = [0i64; 2 * N];
                for (p, r_j) in key[..l].iter().zip(z) {
                    for (a, &p_a) in p.iter().enumerate() {
                        for (b, &r_b) in r_j.iter().enumerate() {
                            wide[a + b] += p_a as i64 * r_b as i64;
                        }
                    }
                }
                for (a, &t_a) in key[l].iter().enumerate() {
                    for (b, &c_b) in c.iter().enumerate() {
                        wide[a + b] -= t_a as i64 * c_b as i64;
                    }
                }
                let mut out = RowProduct { x: [0; N], v: [0; N], u: [0; N] };
                for c in 0..N {
                    // X^N = (X^N + 1) - 1: the high half u is subtracted from the low half.
                    let low = wide[c] - wide[c + N];
                    // y is the representative with x = y + gamma2 in 0..q-1.
                    let x = (low + gamma2).rem_euclid(q);
                    out.x[c] = x as u32;
                    out.v[c] = (low - (x - gamma2)) / q;
                    out.u[c] = wide[c + N];
                }
                out
            })
            .collect()
    }

    /// w1Encode(UseHint(h, w)) (Algorithms 28 and 40), with w from the row products.
    fn hinted_high_parts(&self, rows: &[RowProduct], hints: &[usize]) -> Vec<u8> {
        let params = self.params;
        let mut packed = Vec::with_capacity(rows.len() * N * params.w1_bits() / 8);
        for (i, row) in rows.iter().enumerate() {
            let parts = row.x.iter().enumerate().map(|(c, &x)| {
                let w = (x + Q - params.gamma2()) % Q;
                use_hint(params, hints.binary_search(&(i * N + c)).is_ok(), w)
            });
            pack_fields(parts, params.w1_bits(), &mut packed);
        }
        packed
    }

    fn witness(&self, signature: &Signature, c: &[i8; N], rows: &[RowProduct]) -> Vec<Felt> {
        let params = self.params;
        let l = params.l();
        let m = params.high_parts() as u64;
        let bound = params.response_bound() as i64;

        // The transcript binds the response and its complement, the sampled challenge,
        // all four witness polynomials of each row, and the prepared-key digest.
        let response_len = 2 * l * N;
        let rows_start = response_len + N;
        let rows_end = rows_start + rows.len() * 4 * N;
        let mut transcript = Vec::with_capacity(rows_end + self.digest.len());
        for z in &signature.z {
            transcript.extend(z.iter().map(|&z| signed_felt(z as i64 + bound)));
            transcript.extend(z.iter().map(|&z| signed_felt(bound - z as i64)));
        }
        transcript.extend(c.iter().map(|&c| signed_felt(c as i64)));
        for row in rows {
            transcript.extend(row.x.iter().map(|&x| felt(m * x as u64)));
            transcript.extend(row.x.iter().map(|&x| felt(m * (Q - 1 - x) as u64)));
            transcript.extend(row.v.iter().map(|&v| signed_felt(v + QUOTIENT_BIAS as i64)));
            transcript.extend(row.u.iter().copied().map(signed_felt));
        }
        transcript.extend_from_slice(self.digest.as_elements());
        let point = fold_point(Eidos::hash_elements_in_domain(&transcript, ML_DSA_ROW_CHALLENGE));

        // Advice interleaves each prepared-key row with its transcript polynomials.
        let header_len = (TR_LEN + signature.challenge.len()) / 4 + 4;
        let row_len = (l + 1 + 4) * N;
        let mut elements = Vec::with_capacity(
            header_len + response_len + rows.len() * row_len + 1 + signature.hints.len(),
        );
        elements.extend(u32_limbs(&self.tr));
        elements.extend(u32_limbs(&signature.challenge));
        elements.extend([point[0], point[1], Felt::ZERO, Felt::ZERO]);
        elements.extend_from_slice(&transcript[..response_len]);
        let (witnesses, _) = transcript[rows_start..rows_end].as_chunks::<{ 4 * N }>();
        for (key, witness) in self.rows.chunks_exact(l + 1).zip(witnesses) {
            elements.extend(key.iter().flatten().map(|&c| Felt::from_u32(c)));
            elements.extend_from_slice(witness);
        }
        // From the highest position down, the positions between each hint and the one
        // before it. A list that does not increase gives a negative number, which the MASM
        // refuses.
        elements.push(felt(signature.hints.len() as u64));
        let mut bound = (params.k() * N) as i64;
        for &position in signature.hints.iter().rev() {
            elements.push(signed_felt(bound - 1 - position as i64));
            bound = position as i64;
        }

        elements
    }
}

/// The point of the row check for the digest of a transcript, as the MASM's `check_point`
/// derives it: alpha_0 = d_0 + 2^63 floor(d_2 / 2^32) and alpha_1 = d_1 + 2^63 (d_2 mod 2^32).
///
/// Each digest element is below 2^63, so two of them alone give at most 2^126 points. The
/// two parts of d_2 extend the coordinates to integers below 2^94 and 2^95, and no point then
/// has probability above (2^30 + 1) (2^31 + 1) / 2^189 for uniform digest elements.
fn fold_point(digest: Word) -> [Felt; 2] {
    let donor = digest[2].as_canonical_u64();
    let radix = felt(DIGEST_ELEMENT_RADIX);
    [
        digest[0] + radix * felt(donor >> 32),
        digest[1] + radix * felt(donor & 0xffff_ffff),
    ]
}

fn felt(value: u64) -> Felt {
    Felt::new(value).expect("a canonical field element")
}

/// The field element of a signed integer.
fn signed_felt(value: i64) -> Felt {
    felt(i128::from(value).rem_euclid(i128::from(Felt::ORDER)) as u64)
}

/// Bytes as little-endian u32 limbs.
fn u32_limbs(bytes: &[u8]) -> impl Iterator<Item = Felt> + '_ {
    let (limbs, rest) = bytes.as_chunks::<4>();
    debug_assert!(rest.is_empty());
    limbs.iter().map(|&limb| Felt::from_u32(u32::from_le_bytes(limb)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_in_ball_can_consume_the_second_rate_block() {
        for params in [ParameterSet::MlDsa44, ParameterSet::MlDsa65, ParameterSet::MlDsa87] {
            let mut stream = [255; CHALLENGE_BYTES];
            assert!(sample_in_ball(params, &stream).is_none());
            stream[SHAKE256_RATE..].fill(0);
            let c = sample_in_ball(params, &stream).unwrap();
            assert_eq!(c.iter().filter(|&&v| v == -1).count(), params.tau());
        }
    }
}
