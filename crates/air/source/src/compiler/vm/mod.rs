//! Symbolic circuit construction and compiled geometry for the authored VM relation.

mod multi_air;
mod recursive;

pub use miden_ace::compiler::{CapturedAir, CompiledRelation, LayoutKind};
use miden_core::field::QuadFelt;
use miden_stark::security::{AirShape, LookupShape};

pub use self::{
    multi_air::{CapturedVmRelation, build_canonical_multi_air_ace_circuit},
    recursive::{build_recursive_verifier_ace_circuit, recursive_verifier_ace_config},
};
use crate::{
    shared::geometry::NUM_OOD_POINTS,
    vm::{AIRS, logup::MIDEN_MAX_MESSAGE_WIDTH, statement},
};

/// Derive the security shape for tooling and differential validation.
pub fn derive_air_shape() -> AirShape {
    let mut shape = crate::shared::geometry::derive_air_shape(
        &AIRS,
        LookupShape {
            fractions_per_row: AIRS
                .iter()
                .map(|air| air.column_shape().iter().sum::<usize>())
                .sum::<usize>() as u32,
            max_message_width: MIDEN_MAX_MESSAGE_WIDTH as u32,
        },
        miden_crypto::hash::eidos::BLOCK_LEN,
    );
    shape.num_composed_constraints +=
        u32::from(statement::first_row_balance::<QuadFelt>().is_some());
    shape
}

/// Security shape from the same captured relation used for evaluators and ACE generation.
pub fn air_shape(relation: &CompiledRelation<'_>) -> AirShape {
    let geometry = relation.geometry();
    let fractions_per_row: usize =
        AIRS.iter().map(|air| air.column_shape().iter().sum::<usize>()).sum();
    AirShape {
        num_composed_constraints: (geometry.num_constraints + geometry.airs.len() - 1) as u32,
        max_constraint_degree: geometry.max_constraint_degree as u32,
        num_quotient_chunks: geometry.num_quotient_chunks as u32,
        max_combo: NUM_OOD_POINTS,
        num_deep_terms: Some(geometry.committed_width() as u32 + NUM_OOD_POINTS),
        lookup: Some(LookupShape {
            fractions_per_row: fractions_per_row as u32,
            max_message_width: MIDEN_MAX_MESSAGE_WIDTH as u32,
        }),
    }
}
