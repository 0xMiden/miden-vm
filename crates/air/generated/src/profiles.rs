//! Agreement profiles shared by the two recursive verifiers.

use miden_core::program::KernelDescriptor;
use miden_stark::{
    proof::ProofLayout,
    security::profiles::{FiniteProfiles, ProfileRelation},
};

use crate::{
    precompiles::protocol::PROTOCOL,
    vm::security::{AIR_SHAPE, FIXED_LOOKUP_ERROR_TERMS},
};

const VM_MAX: u32 = FIXED_LOOKUP_ERROR_TERMS + KernelDescriptor::MAX_NUM_PROCEDURES as u32;
const PVM_BOUNDARY: u32 = PROTOCOL.fixed_boundary_lookup_terms;

/// The host index for `stark::security::compute_finite_security_level`.
/// The top two index bits select ordinary VM, blinded VM or precompile proofs, in that order.
pub static FINITE_PROFILES: FiniteProfiles = FiniteProfiles::new(
    &[
        ProfileRelation {
            air: AIR_SHAPE,
            layout: ProofLayout::Ordinary,
            boundary_terms: FIXED_LOOKUP_ERROR_TERMS..=VM_MAX,
        },
        ProfileRelation {
            air: AIR_SHAPE,
            layout: ProofLayout::Blinded,
            boundary_terms: FIXED_LOOKUP_ERROR_TERMS..=VM_MAX,
        },
        ProfileRelation {
            air: PROTOCOL.air_shape,
            layout: ProofLayout::Ordinary,
            boundary_terms: PVM_BOUNDARY..=PVM_BOUNDARY,
        },
    ],
    include_bytes!("profiles.bin"),
);
