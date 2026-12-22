//! The Eidos hash construction and its underlying compression function.
//!
//! The [Eidos API](crate::hash::eidos::Eidos) exposes a framed hash construction and a
//! [raw compression operation](crate::hash::eidos::Eidos::compress). Complete-hash methods apply
//! domain and length binding, framing, and padding. Raw compression processes one complete block
//! under a caller-supplied chaining value and adds no framing.
//!
//! Eidos digests occupy a 252-bit packed subspace: the high bit of each odd Eidos compression
//! output lane is cleared before two `u32` lanes are packed into one Goldilocks field element. The
//! resulting generic collision-resistance ceiling is 126 bits.
//!
//! Each digest element is below `2^63`, so digest elements are not uniform over the Goldilocks
//! field and their 32-byte serialization is not a uniform 256-bit string. Use
//! [`EidosRandomCoin::draw`](crate::rand::EidosRandomCoin::draw) for full-field sampling and
//! [`crate::aead::aead_eidos`] for authenticated encryption. The Fiat-Shamir challenger retains
//! the restricted output distribution; its soundness bounds must use the actual sampling support.
//!
//! See the [security and usage guide](https://docs.miden.xyz/miden-vm/design/eidos-security).

mod challenger;
mod compression;
mod construction;
pub mod domain;
pub mod domains;
pub mod encoding;
mod frame;
mod framing;
mod lmcs;
mod primitive;
pub mod xof;

#[cfg(test)]
mod tests;

pub use challenger::{EidosChallenger, MidenEidosChallenger};
pub use construction::Eidos;
pub use domain::{
    ByteString, Custom, DELEGATED_VERSIONING, DomainDescriptor, DomainEncoding, DomainNamespace,
    DomainTag, DomainVersion, EidosDomain, EidosDomainRegistry, EidosEncoding, FeltSequence,
    NAMESPACE_REGISTRY, Transcript, Xof, namespace, render_masm_constants,
};
pub use frame::EidosFrame;
pub use lmcs::{EidosLmcsCompressor, EidosLmcsHasher};

/// Number of Felts in one Eidos message block.
pub const BLOCK_LEN: usize = 8;

/// Number of Felts in an Eidos digest.
pub const DIGEST_WIDTH: usize = 4;

/// Number of independent Eidos inputs in one logical packed batch.
///
/// The logical width is fixed across targets. Backends with narrower SIMD registers process the
/// batch in independent sub-batches. Callers should fill tails by repeating a real lane and
/// discard the duplicate outputs.
pub const PACKED_LANES: usize = primitive::PACKED_LANES;

/// One packed base-field element, with one independent value per logical packed lane.
pub type PackedFelt = [crate::Felt; PACKED_LANES];

/// Lane-oriented chaining value retained between packed compression calls.
///
/// Packing into field elements is reserved for API boundaries.
type PackedU32ChainingValue = [[u32; PACKED_LANES]; 8];

/// One packed Eidos chaining value, with one independent CV per logical packed lane.
///
/// Raw compression accepts arbitrary canonical field elements here; callers must not assume that
/// an input CV already lies in Eidos's 252-bit output subspace.
pub type PackedChainingValue = [PackedFelt; DIGEST_WIDTH];

/// One packed Eidos digest, with one independent digest per logical packed lane.
pub type PackedDigest = PackedChainingValue;

/// One packed Eidos message block, with one independent block per logical packed lane.
pub(crate) type PackedBlock = [PackedFelt; BLOCK_LEN];

/// Arrange scalar digests into one packed batch.
#[inline]
pub(crate) fn pack_digest_lanes<T: Copy>(
    lanes: &[[T; DIGEST_WIDTH]; PACKED_LANES],
) -> [[T; PACKED_LANES]; DIGEST_WIDTH] {
    core::array::from_fn(|word| core::array::from_fn(|lane| lanes[lane][word]))
}

/// Extract one scalar digest from a packed batch.
#[inline]
pub(crate) fn unpack_digest_lane<T: Copy>(
    digest: &[[T; PACKED_LANES]; DIGEST_WIDTH],
    lane: usize,
) -> [T; DIGEST_WIDTH] {
    core::array::from_fn(|word| digest[word][lane])
}
