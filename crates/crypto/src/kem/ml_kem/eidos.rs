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

use ml_kem::{B32, HashSuite, Kem, XofReader, array::sizes::U32};

use crate::{
    hash::eidos::{
        domains::{ML_KEM_G, ML_KEM_H, ML_KEM_J, ML_KEM_PRF, ML_KEM_XOF},
        xof::EidosXof,
    },
    utils::zeroize::Zeroizing,
};

/// The hash functions of the Eidos suite.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct EidosHashes;

impl HashSuite for EidosHashes {
    type Xof = EidosXof;

    fn g(&self, input: &[&[u8]]) -> (B32, B32) {
        let mut output = Zeroizing::new([0; 64]);
        EidosXof::new(ML_KEM_G, &concat(input)).squeeze(output.as_mut());
        let (mut a, mut b) = (B32::default(), B32::default());
        a.copy_from_slice(&output[..32]);
        b.copy_from_slice(&output[32..]);
        (a, b)
    }

    fn h(&self, input: &[u8]) -> B32 {
        let mut output = B32::default();
        EidosXof::new(ML_KEM_H, input).squeeze(&mut output);
        output
    }

    fn j(&self, input: &[&[u8]]) -> B32 {
        let mut output = B32::default();
        EidosXof::new(ML_KEM_J, &concat(input)).squeeze(&mut output);
        output
    }

    fn prf(&self, s: &B32, b: u8, output: &mut [u8]) {
        let mut input = Zeroizing::new([0; 33]);
        input[..32].copy_from_slice(s);
        input[32] = b;
        EidosXof::new(ML_KEM_PRF, input.as_ref()).squeeze(output);
    }

    fn xof(&self, rho: &B32, i: u8, j: u8) -> EidosXof {
        let mut input = [0; 34];
        input[..32].copy_from_slice(rho);
        input[32] = i;
        input[33] = j;
        EidosXof::new(ML_KEM_XOF, &input)
    }
}

impl XofReader for EidosXof {
    fn read(&mut self, buffer: &mut [u8]) {
        self.squeeze(buffer);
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

macro_rules! eidos_parameter_set {
    ($(#[$doc:meta])* $name:ident = $fips:ty) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name;

        impl ml_kem::ParameterSet for $name {
            type K = <$fips as ml_kem::ParameterSet>::K;
            type Eta1 = <$fips as ml_kem::ParameterSet>::Eta1;
            type Eta2 = <$fips as ml_kem::ParameterSet>::Eta2;
            type Du = <$fips as ml_kem::ParameterSet>::Du;
            type Dv = <$fips as ml_kem::ParameterSet>::Dv;

            fn hash_suite() -> impl HashSuite {
                EidosHashes
            }
        }

        impl Kem for $name {
            type DecapsulationKey = ml_kem::DecapsulationKey<Self>;
            type EncapsulationKey = ml_kem::EncapsulationKey<Self>;
            type CiphertextSize = <$fips as Kem>::CiphertextSize;
            type SharedKeySize = U32;
        }
    };
}

eidos_parameter_set! {
    /// ML-KEM-512 in the Eidos suite.
    MlKem512 = ml_kem::MlKem512
}

eidos_parameter_set! {
    /// ML-KEM-768 in the Eidos suite.
    MlKem768 = ml_kem::MlKem768
}

eidos_parameter_set! {
    /// ML-KEM-1024 in the Eidos suite.
    MlKem1024 = ml_kem::MlKem1024
}
