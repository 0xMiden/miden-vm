//! Keccak-256, SHAKE256 and SHA3-512 share the [`sponge`] and [`round`] chiplets.
//!
//! The sponge absorbs the input and passes the state to the round chiplet through
//! [`memory64`](super::memory64). The Keccak-256 [`node`] reads its digest from the final
//! permutation. For FIPS 202 claims, [`output`] checks the requested bytes against the
//! output chunks. The prover uses the [reference implementation](mod@reference) to
//! compute the intermediate states.

pub mod digest;
pub mod node;
pub mod output;
pub mod reference;
pub mod round;
pub mod sponge;

pub use digest::KeccakDigest;
