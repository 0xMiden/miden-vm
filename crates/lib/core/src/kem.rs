//! Key encapsulation in the VM.
//!
//! Use [`ml_kem`] to prepare the recipient's key and generate private encapsulation advice.
//! Recipients decapsulate natively with [`miden_crypto::kem`].

pub mod ml_kem;
