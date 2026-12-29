#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod byte_pair_commitments;

pub mod precompiles;
pub mod vm;
