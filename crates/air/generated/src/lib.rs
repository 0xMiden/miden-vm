#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod byte_pair_commitments;

#[cfg(feature = "recursive-profiles")]
pub mod profiles;

pub mod precompiles;
pub mod vm;
