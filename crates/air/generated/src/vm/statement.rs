//! Production VM statement adapter for the authored transcript and reductions.

use alloc::vec::Vec;

use miden_air_definitions::vm as source;
use miden_core::{Felt, field::ExtensionField};
use miden_stark::{
    TraceShape,
    air::{FirstRowCorrection, MultiAir, ReductionError},
};
use p3_challenger::CanObserve;

use super::{MidenAir, proof_order::AIRS};

#[derive(Copy, Clone, Debug)]
pub struct MidenMultiAir;

impl MidenMultiAir {
    /// Construct the Miden multi-AIR statement marker.
    pub const fn new() -> Self {
        Self
    }
}

impl Default for MidenMultiAir {
    fn default() -> Self {
        Self::new()
    }
}

impl<EF: ExtensionField<Felt>> MultiAir<Felt, EF> for MidenMultiAir {
    type Air = MidenAir;
    fn airs(&self) -> &[MidenAir] {
        &AIRS
    }
    fn max_aux_inputs(&self) -> usize {
        source::statement::max_aux_inputs()
    }
    fn observe<C: CanObserve<Felt>>(
        &self,
        challenger: &mut C,
        air_inputs: &[Vec<Felt>],
        aux_inputs: &[Felt],
        _shape: &TraceShape,
    ) {
        source::statement::observe(challenger, air_inputs, aux_inputs)
    }
    fn first_row_balance(&self) -> Option<FirstRowCorrection<Felt, EF>> {
        source::statement::first_row_balance()
    }

    fn eval_external(
        &self,
        _challenges: &[EF],
        _air_inputs: &[Vec<Felt>],
        _aux_inputs: &[Felt],
        aux_values: &[&[EF]],
        _shape: &TraceShape,
    ) -> Result<Vec<EF>, ReductionError> {
        if aux_values.len() != AIRS.len() || aux_values.iter().any(|v| !v.is_empty()) {
            return Err("expected no VM auxiliary reports".into());
        }
        Ok(Vec::new())
    }
}
