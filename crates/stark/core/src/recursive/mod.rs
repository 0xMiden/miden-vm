//! Advice and security descriptors shared by the MASM recursive STARK verifiers.

pub mod advice;
mod descriptor;

pub use descriptor::{SecurityDescriptor, SecurityDescriptorError};
