//! Hash operations of the Keccak sponge.
//!
//! Two flag columns encode the operation's position in [`SpongeOp::ALL`] in unary.
//! [`COL_IS_FIPS`] is one for SHAKE256 and SHA3-512, and [`COL_IS_SHA3_512`] is one for SHA3-512.
//! Every per-operation value is therefore an affine function of the two flags.
//!
//! A new operation with an existing rate needs one more flag column and a table entry. A claim
//! operation with a fixed output length also needs a rule that fixes the output-length column, and
//! a new rate below 17 lanes needs its own rate-tail column and tail constraints; SHA3-512 has
//! both. A rate above 17 lanes does not fit: an absorbed lane reads its input through the
//! chunk-byte cells, and on the capacity slots 17 through 24 those cells hold node and chunk
//! records.
//!
//! [`COL_IS_FIPS`]: super::COL_IS_FIPS
//! [`COL_IS_SHA3_512`]: super::COL_IS_SHA3_512

use miden_core::{Felt, field::Algebra};
use miden_precompiles::fips202::{Fips202Request, SHA3_512_OP, SHAKE256_OP};

/// A hash operation of the sponge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpongeOp {
    /// Keccak-256, requested by Keccak nodes.
    Keccak256,
    /// SHAKE256, requested by FIPS 202 claims.
    Shake256,
    /// SHA3-512, requested by FIPS 202 claims.
    Sha3_512,
}

impl SpongeOp {
    /// The operations in the order of their flag encoding.
    pub const ALL: [Self; 3] = [Self::Keccak256, Self::Shake256, Self::Sha3_512];

    /// Returns the operation code that sponge requests and FIPS 202 frames carry.
    pub const fn code(self) -> u32 {
        match self {
            Self::Keccak256 => 0,
            Self::Shake256 => SHAKE256_OP,
            Self::Sha3_512 => SHA3_512_OP,
        }
    }

    /// Returns the rate in 64-bit lanes.
    pub const fn rate_lanes(self) -> usize {
        match self {
            Self::Keccak256 | Self::Shake256 => 17,
            Self::Sha3_512 => 9,
        }
    }

    /// Returns the byte that follows the message. From its least significant bit, it holds the
    /// domain separation bits and then the first padding bit.
    pub const fn suffix(self) -> u8 {
        match self {
            // Keccak-256 has no domain separation bits.
            Self::Keccak256 => 0x01,
            // SHAKE256 appends the domain separation bits 1111.
            Self::Shake256 => 0x1f,
            // SHA3-512 appends the domain separation bits 01.
            Self::Sha3_512 => 0x06,
        }
    }

    /// Returns whether the output can extend past the padded block. Only such an operation
    /// squeezes.
    pub const fn is_extendable(self) -> bool {
        matches!(self, Self::Shake256)
    }

    /// Returns the values of [`COL_IS_FIPS`](super::COL_IS_FIPS) and
    /// [`COL_IS_SHA3_512`](super::COL_IS_SHA3_512).
    pub const fn flags(self) -> [bool; 2] {
        [self as usize >= 1, self as usize >= 2]
    }
}

impl From<Fips202Request> for SpongeOp {
    fn from(request: Fips202Request) -> Self {
        match request {
            Fips202Request::Shake256 { .. } => Self::Shake256,
            Fips202Request::Sha3_512 { .. } => Self::Sha3_512,
        }
    }
}

/// Returns the affine function of the two flag columns that equals `value(op)` at `op.flags()`
/// for every operation.
pub(crate) fn per_op<E: Algebra<Felt>>(flags: [E; 2], value: impl Fn(SpongeOp) -> u32) -> E {
    let values = SpongeOp::ALL.map(|op| Felt::from_u32(value(op)));
    flags
        .into_iter()
        .zip(values.windows(2))
        .fold(E::from(values[0]), |sum, (flag, pair)| sum + flag * (pair[1] - pair[0]))
}

#[cfg(test)]
mod tests {
    use miden_core::field::PrimeCharacteristicRing;

    use super::*;

    #[test]
    fn per_op_takes_each_operation_value_at_its_flags() {
        let values: [fn(SpongeOp) -> u32; 4] = [
            SpongeOp::code,
            |op| op.rate_lanes() as u32,
            |op| op.suffix().into(),
            |op| op.is_extendable().into(),
        ];
        for value in values {
            for op in SpongeOp::ALL {
                let flags = op.flags().map(Felt::from_bool);
                assert_eq!(per_op(flags, value), Felt::from_u32(value(op)), "{op:?}");
            }
        }
    }
}
