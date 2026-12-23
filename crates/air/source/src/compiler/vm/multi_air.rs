use alloc::vec::Vec;

use miden_ace::{
    AceError,
    compiler::{AceCircuit, AceConfig, CapturedAir, CompiledRelation},
};
use miden_core::field::QuadFelt;

use crate::vm::{AIRS, MidenAir, statement};

/// One capture of the VM AIRs in canonical order. The native evaluator generator,
/// the ACE compiler and recursive verifier generation share this relation.
pub struct CapturedVmRelation {
    airs: Vec<(MidenAir, CapturedAir)>,
}

impl CapturedVmRelation {
    pub fn new() -> Result<Self, AceError> {
        let airs = AIRS
            .iter()
            .copied()
            .map(|air| Ok((air, CapturedAir::new(&air)?)))
            .collect::<Result<_, AceError>>()?;
        Ok(Self { airs })
    }

    pub fn airs(&self) -> &[(MidenAir, CapturedAir)] {
        &self.airs
    }

    /// Derive the quotient width from the captured degrees for the deployed relation.
    pub fn compile(&self) -> Result<CompiledRelation<'_>, AceError> {
        self.compile_with_chunks(None)
    }

    fn compile_with_chunks(&self, chunks: Option<usize>) -> Result<CompiledRelation<'_>, AceError> {
        let airs: Vec<_> = self.airs.iter().map(|(_, air)| air).collect();
        let relation = CompiledRelation::with_quotient_chunks(
            &airs,
            miden_crypto::hash::eidos::BLOCK_LEN,
            chunks,
        )?;
        if statement::first_row_balance::<QuadFelt>().is_some() {
            relation.with_first_row_balance()
        } else {
            Ok(relation)
        }
    }
}

/// Builds the order-invariant Miden circuit with canonical trace offsets and per-AIR fold
/// coefficients.
///
/// The circuit folds the joint first-row constraint with the local AIR constraints.
pub fn build_canonical_multi_air_ace_circuit(
    config: AceConfig,
) -> Result<AceCircuit<QuadFelt>, AceError> {
    CapturedVmRelation::new()?
        .compile_with_chunks(Some(config.num_quotient_chunks))?
        .build_circuit(config.layout)
}

#[cfg(test)]
mod tests {
    use miden_ace::{InputKey, compiler::LayoutKind};

    use super::*;
    use crate::vm::MIDEN_AIR_COUNT;

    #[test]
    fn canonical_circuit_uses_the_requested_quotient_width() {
        let build = |num_quotient_chunks| {
            build_canonical_multi_air_ace_circuit(AceConfig {
                num_quotient_chunks,
                layout: LayoutKind::Masm,
            })
        };
        assert!(build(0).is_err());
        let circuit = build(16).expect("explicit quotient width");
        assert_eq!(circuit.layout().counts.num_quotient_chunks, 16);
        assert_eq!(circuit.layout().counts.num_aux_boundary, 2);
    }

    #[test]
    fn canonical_multi_air_circuit_exposes_one_fold_coefficient_per_air() {
        let config = AceConfig {
            num_quotient_chunks: 8,
            layout: LayoutKind::Masm,
        };
        let circuit = build_canonical_multi_air_ace_circuit(config).expect("canonical circuit");
        let layout = circuit.layout();

        for air_index in 0..MIDEN_AIR_COUNT {
            let index = layout
                .index(InputKey::MultiAirFoldCoeff(air_index))
                .unwrap_or_else(|| panic!("canonical layout exposes fold coefficient {air_index}"));
            assert!(index < layout.total_inputs, "fold coefficient {air_index} is out of bounds");
        }
        assert!(layout.index(InputKey::MultiAirFoldCoeff(MIDEN_AIR_COUNT)).is_none());

        // The extra fold-coefficient slots must not break the READ-section alignment the
        // recursive verifier's `adv_pipe` ingestion relies on.
        let encoded = circuit.to_ace().expect("canonical circuit must be MASM encodable");
        assert!(
            encoded.size_in_felt().is_multiple_of(8),
            "encoded canonical circuit must be 8-felt aligned for adv_pipe"
        );
    }
}
