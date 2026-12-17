//! Scalar reference arithmetic for the Eidos experiment and VM witness generation.
//! Coefficients are canonical residues. No dependence on RustCrypto key layout.

use alloc::vec::Vec;

use shake::{ExtendableOutput, Shake128, Update, XofReader};

use super::{ParameterSet, Suite, Zeroizing, eidos::EidosHashes};

pub(super) const Q: u32 = 3329;
pub(super) type Poly = [u16; 256];

/// FIPS 203 Appendix A, powers of 17 at bit-reversed indices.
const ZETAS: [u32; 128] = {
    let mut z = [0; 128];
    let mut i = 0u8;
    let mut power = 1;
    while i < 128 {
        z[(i.reverse_bits() >> 1) as usize] = power;
        power = (power * 17) % Q;
        i += 1;
    }
    z
};

pub(super) fn reduce(x: u32) -> u16 {
    (x % Q) as u16
}

/// FIPS 203, Algorithms 9 and 10.
pub(super) fn ntt(f: &mut Poly) {
    let mut index = 1;
    for len in [128, 64, 32, 16, 8, 4, 2] {
        for block in f.chunks_exact_mut(2 * len) {
            let z = ZETAS[index];
            index += 1;
            for j in 0..len {
                let a = u32::from(block[j]);
                let b = z * u32::from(block[j + len]) % Q;
                block[j] = reduce(a + b);
                block[j + len] = reduce(a + Q - b);
            }
        }
    }
}

pub(super) fn inverse(f: &mut Poly) {
    let mut index = 128;
    for len in [2, 4, 8, 16, 32, 64, 128] {
        for block in f.chunks_exact_mut(2 * len) {
            index -= 1;
            for j in 0..len {
                let a = u32::from(block[j]);
                let b = u32::from(block[j + len]);
                block[j] = reduce(a + b);
                block[j + len] = reduce(ZETAS[index] * (b + Q - a));
            }
        }
    }
    for x in f {
        *x = reduce(u32::from(*x) * 3303);
    }
}

/// Add a product in the NTT domain (Algorithms 11 and 12).
pub(super) fn accumulate(out: &mut Poly, a: &Poly, b: &Poly) {
    for (i, z) in ZETAS.iter().enumerate() {
        let j = 2 * i;
        let gamma = 17 * z * z % Q;
        let (a0, a1) = (u32::from(a[j]), u32::from(a[j + 1]));
        let (b0, b1) = (u32::from(b[j]), u32::from(b[j + 1]));
        out[j] = reduce(u32::from(out[j]) + a0 * b0 + gamma * (a1 * b1 % Q));
        out[j + 1] = reduce(u32::from(out[j + 1]) + a0 * b1 + a1 * b0);
    }
}

/// Read one packed polynomial, decompressing ciphertext coefficients when d < 12.
pub(super) fn decode(input: &[u8], d: usize) -> Poly {
    let mut bits = 0u32;
    let mut available = 0;
    let mut bytes = input.iter();
    core::array::from_fn(|_| {
        while available < d {
            bits |= u32::from(*bytes.next().expect("checked polynomial length")) << available;
            available += 8;
        }
        let x = bits & ((1 << d) - 1);
        bits >>= d;
        available -= d;
        if d == 12 {
            reduce(x)
        } else {
            ((Q * x + (1 << (d - 1))) >> d) as u16
        }
    })
}

/// Encode one polynomial, compressing ciphertext coefficients when d < 12.
pub(super) fn encode(out: &mut Vec<u8>, f: &Poly, d: usize) {
    let mut bits = 0u32;
    let mut available = 0;
    for &x in f {
        let x = u32::from(x);
        let c = if d == 12 {
            x
        } else {
            (((x << d) + Q / 2) / Q) & ((1 << d) - 1)
        };
        bits |= c << available;
        available += d;
        while available >= 8 {
            out.push(bits as u8);
            bits >>= 8;
            available -= 8;
        }
    }
}

/// Algorithm 7. Only public matrix entries use rejection sampling.
pub(super) fn matrix(suite: Suite, rho: &[u8; 32], col: usize, row: usize) -> Poly {
    match suite {
        Suite::Eidos => {
            let mut xof = EidosHashes.xof(rho, col as u8, row as u8);
            sample_ntt(|buf| xof.squeeze(buf))
        },
        Suite::Fips => {
            let mut h = Shake128::default();
            h.update(rho);
            h.update(&[col as u8, row as u8]);
            let mut xof = h.finalize_xof();
            sample_ntt(|buf| xof.read(buf))
        },
    }
}

fn sample_ntt(mut read: impl FnMut(&mut [u8])) -> Poly {
    let mut out = [0; 256];
    let mut n = 0;
    let mut block = [0; 168];
    loop {
        read(&mut block);
        for b in block.chunks_exact(3) {
            let word = u32::from_le_bytes([b[0], b[1], b[2], 0]);
            for x in [word & 4095, word >> 12] {
                if x < Q {
                    out[n] = x as u16;
                    n += 1;
                    if n == out.len() {
                        return out;
                    }
                }
            }
        }
    }
}

/// Algorithm 8. The PRF bytes and the polynomial are both private.
pub(super) fn noise(
    suite: Suite,
    seed: &[u8; 32],
    nonce: usize,
    eta: usize,
    mut visit: impl FnMut(&[u8], &Poly),
) {
    let mut bytes = Zeroizing::new([0u8; 192]);
    let stream = &mut bytes[..64 * eta];
    suite.fill_prf(seed, nonce as u8, stream);
    let bit = |i: usize| u32::from((stream[i / 8] >> (i % 8)) & 1);
    let mut p = Zeroizing::new([0u16; 256]);
    for (i, c) in p.iter_mut().enumerate() {
        let start = 2 * eta * i;
        let mut value = Q;
        for j in start..start + eta {
            value = value + bit(j) - bit(j + eta);
        }
        *c = reduce(value);
    }
    visit(stream, &p);
}

pub(super) fn samples(
    set: ParameterSet,
    suite: Suite,
    coins: &[u8; 32],
    mut visit: impl FnMut(&[u8], &Poly),
) {
    for nonce in 0..=2 * set.k() {
        let eta = if nonce < set.k() { set.eta1() } else { set.eta2() };
        noise(suite, coins, nonce, eta, &mut visit);
    }
}
