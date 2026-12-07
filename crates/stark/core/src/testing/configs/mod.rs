//! Goldilocks field types and Poseidon2 helpers for STARK tests.

use p3_field::{ExtensionField, Field, extension::BinomialExtensionField};
use p3_goldilocks::Goldilocks;

/// Goldilocks base field.
pub type Felt = Goldilocks;

/// Quadratic extension of Goldilocks.
pub type QuadFelt = BinomialExtensionField<Felt, 2>;

/// Packed base field for SIMD operations.
pub type PackedFelt = <Felt as Field>::Packing;

/// Packed quadratic extension for SIMD operations.
pub type PackedQuadFelt = <QuadFelt as ExtensionField<Felt>>::ExtensionPacking;

pub mod goldilocks_poseidon2;
