//! Conjectured and proven security bounds for the precompile chiplet stack.
//!
//! The chiplet stack proves a different statement from the VM and therefore has its own AIR shape.
//! Both statements use the round-budget formulas in [`miden_stark::security`] and the same
//! challenge field. Their recursive verifiers both use Eidos. Native verification derives alignment
//! and collision resistance from the commitment scheme used for each proof.
//!
//! Production AIR [metadata](miden_air::precompiles::protocol::metadata) stores the relation
//! shape used by the security calculation, while
//! `air_shape_matches_symbolic` checks it against the shape obtained from the chiplet AIRs.

use miden_core::proof::HashFunction;
#[cfg(test)]
use miden_stark::security::COMMITMENT_ALIGNMENT;
use miden_stark::{VerifierParams, security::CHALLENGE_FIELD_BITS};
pub use miden_stark::{
    grinding::GrindingSchedule,
    pcs::PcsParams,
    security::{
        AirShape, InstanceShape, LookupShape, ProofSecurityParameters, ProtocolParams,
        ProvenSecurityReport, SecurityReport, SecurityTerm,
    },
};

/// Number of out-of-domain points opened per committed column.
///
/// The chiplet AIRs use `local` and `next` rotations only.
const NUM_OOD_POINTS: u32 = 2;

/// Shape of the chiplet multi-AIR statement used by the security estimator.
///
/// This stored value must equal the shape returned by
/// `miden_air_definitions::precompiles::geometry::derive_air_shape`.
#[cfg(any(test, feature = "testing"))]
const AIR_SHAPE: AirShape = miden_air::precompiles::protocol::PROTOCOL.air_shape;

/// Build-compiled security shape of the precompile relation at the given commitment
/// alignment; this does not capture AIRs.
pub fn air_shape_for(alignment: usize) -> AirShape {
    let metadata = miden_air::precompiles::protocol::metadata();
    AirShape {
        num_deep_terms: Some(metadata.num_deep_terms(alignment)),
        ..metadata.air_shape
    }
}

/// Number of one-time lookup fractions added at the PVM boundary by the fixed `UintVal` and
/// `EcGroup` messages.
///
/// The build counts the fixed-message catalogue; the native estimator and the recursive verifier's
/// security descriptor both use this value.
pub(crate) const FIXED_BOUNDARY_LOOKUP_TERMS: u32 =
    miden_air::precompiles::protocol::PROTOCOL.fixed_boundary_lookup_terms;

/// Number of lookup fractions contributed by the fixed boundary messages.
pub const FIXED_LOOKUP_ERROR_TERMS: u32 = FIXED_BOUNDARY_LOOKUP_TERMS;

/// Combines authenticated protocol settings and capacity with trusted relation metadata.
pub fn proof_security_parameters(
    verified: &VerifierParams,
    alignment: usize,
    hash_fn: HashFunction,
) -> ProofSecurityParameters {
    security_parameters(
        *verified.protocol(),
        u32::from(verified.log_capacity()),
        alignment,
        hash_fn,
    )
}

/// Estimates a hypothetical configuration. Use [`proof_security_parameters`] after verification.
pub fn security_parameters(
    protocol_params: ProtocolParams,
    log_max_height: u32,
    alignment: usize,
    hash_fn: HashFunction,
) -> ProofSecurityParameters {
    ProofSecurityParameters {
        protocol_params,
        instance_shape: InstanceShape {
            log_max_height,
            field_bits: CHALLENGE_FIELD_BITS,
            collision_resistance: hash_fn.collision_resistance(),
        },
        hash_fn,
        air_shape: air_shape_for(alignment),
        num_ood_points: NUM_OOD_POINTS,
        num_lookup_boundary_terms: FIXED_LOOKUP_ERROR_TERMS,
    }
}

/// Independent reference estimators and constants for regression tests.
#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(test)]
mod tests {
    use miden_air::precompiles::policy::{precompile_grinding, precompile_pcs_params};
    use miden_air_definitions::precompiles::geometry::derive_air_shape;
    use miden_stark::grinding::FoldingGrinding;
    use p3_security::budget::report::{LOOKUP_LABEL, QUERY_LABEL};

    use super::{testing::*, *};

    /// Checks that the production AIR shape matches the current chiplet AIRs. A stale shape can
    /// make the reported security level differ from the level implied by the relation being
    /// verified.
    #[test]
    fn air_shape_matches_symbolic() {
        assert_eq!(AIR_SHAPE, derive_air_shape(), "AIR_SHAPE in security.rs is stale");
    }

    /// Every derived Rust security constant of the PVM relation, checked against a fixed numeric
    /// snapshot. `miden_stark::security` checks the constants that do not depend on the relation.
    ///
    /// The recursive estimator consumes the raw PVM shape rather than mirroring these Q16 values.
    #[test]
    fn derived_security_constants_match_snapshot() {
        const LOOKUP_BASE_FP: u64 = 7_460_544;
        const COMPOSITION_TERM_FP: u64 = 7_617_585;
        const OOD_BASE_FP: u64 = 8_073_553;
        const DEEP_BASE_FP: u64 = 7_626_228;
        const LOOKUP_POW_BITS_SNAPSHOT: u32 = 0;

        assert_eq!(LOOKUP_BASE, LOOKUP_BASE_FP, "LOOKUP_BASE_FP is stale");
        assert_eq!(COMPOSITION_TERM, COMPOSITION_TERM_FP, "COMPOSITION_TERM_FP is stale");
        assert_eq!(OOD_BASE, OOD_BASE_FP, "OOD_BASE_FP is stale");
        assert_eq!(DEEP_BASE, DEEP_BASE_FP, "DEEP_BASE_FP is stale");
        assert_eq!(
            LOOKUP_POW_BITS, LOOKUP_POW_BITS_SNAPSHOT,
            "the deployed preset disables lookup grinding"
        );
    }

    /// [`miden_air::precompiles::protocol::ProtocolMetadata::num_deep_terms`] at
    /// [`COMMITMENT_ALIGNMENT`] must reproduce the production AIR shape's stored
    /// `num_deep_terms` exactly, so authenticated security parameters compute the same
    /// level for an Eidos proof as the pinned AIR shape.
    #[test]
    fn num_deep_terms_matches_the_reference_alignment() {
        assert_eq!(
            air_shape_for(COMMITMENT_ALIGNMENT),
            AIR_SHAPE,
            "the build-compiled full-relation shape must equal the pinned AIR_SHAPE"
        );
        let metadata = miden_air::precompiles::protocol::metadata();
        assert_eq!(
            metadata.num_deep_terms(COMMITMENT_ALIGNMENT),
            AIR_SHAPE.num_deep_terms.unwrap()
        );
        assert_eq!(
            metadata.num_deep_terms(1),
            768,
            "unexpected Blake3 (alignment 1) DEEP term count"
        );
        assert_eq!(
            metadata.num_deep_terms(17),
            1_005,
            "unexpected Keccak (alignment 17) DEEP term count"
        );
    }

    /// Parameters built for a PVM proof must reproduce the independent PVM security report.
    #[test]
    fn proof_security_parameters_match_pvm_security_report() {
        let pcs_params = precompile_pcs_params();
        let expected_protocol_params =
            ProtocolParams::from_pcs(&pcs_params, &precompile_grinding());
        let security_parameters = security_parameters(
            ProtocolParams::from_pcs(&pcs_params, &precompile_grinding()),
            19,
            COMMITMENT_ALIGNMENT,
            HashFunction::Eidos,
        );

        assert_eq!(
            security_parameters.conjectured_security_report(),
            security_report(&expected_protocol_params, 19)
        );
        assert_eq!(
            security_parameters.protocol_params.log_final_degree,
            pcs_params.log_final_degree()
        );
        assert_eq!(security_parameters.num_ood_points, NUM_OOD_POINTS);
    }

    /// PVM estimates must account for the chiplet stack's larger column batch, even when the
    /// deployed query count gives it the same final level as the MVM.
    #[test]
    fn proven_security_uses_the_precompile_air_shape() {
        let pcs_params = precompile_pcs_params();
        let pvm = security_parameters(
            ProtocolParams::from_pcs(&pcs_params, &precompile_grinding()),
            19,
            COMMITMENT_ALIGNMENT,
            HashFunction::Eidos,
        );
        let mvm = ProofSecurityParameters {
            air_shape: miden_air::vm::security::AIR_SHAPE,
            num_lookup_boundary_terms: miden_air::vm::security::CORE_BOUNDARY_LOOKUP_TERMS,
            ..pvm
        };
        let pvm_report: ProvenSecurityReport = pvm.proven_security_report();
        let mvm_report = mvm.proven_security_report();
        let batch_bits = |report: &ProvenSecurityReport| {
            report
                .udr
                .terms()
                .iter()
                .find(|term| term.label == "batch-combination")
                .unwrap()
                .bits
                .bits()
        };
        assert!(batch_bits(&pvm_report) < batch_bits(&mvm_report));
        assert_eq!(pvm.proven_security_level(), 57);
    }

    /// The deployed preset's computed security level, per trace height, with the round that
    /// determines it at each. The chiplet stack emits far more lookup fractions per row than the
    /// VM does, so its lookup round overtakes the query phase at a much shorter trace.
    #[test]
    fn deployed_preset_grades_by_trace_height() {
        let params = ProtocolParams::from_pcs(&precompile_pcs_params(), &precompile_grinding());

        for (log_height, expected_level, expected_binding) in [
            (16, 96, QUERY_LABEL),
            (18, 95, LOOKUP_LABEL),
            (20, 93, LOOKUP_LABEL),
            (24, 89, LOOKUP_LABEL),
        ] {
            let report = security_report(&params, log_height);
            assert_eq!(
                report.security_level(),
                expected_level,
                "unexpected level at log height {log_height}"
            );
            assert_eq!(
                report.binding_term().label,
                expected_binding,
                "unexpected binding round at log height {log_height}"
            );
        }
    }

    /// Checks every round against values computed independently from its documented formula.
    ///
    /// The final level alone would not expose a wrong coefficient in a term that does not determine
    /// the minimum. These vectors therefore check all seven terms separately.
    #[test]
    fn security_report_matches_reference_vectors() {
        // (queries, query PoW, DEEP PoW, folding PoW, log height)
        //   -> [lookup, composition, ood, deep, folding, query, collision], level
        const VECTORS: &[((u32, u8, u8, u8, u32), [u64; 7], u32)] = &[
            (
                (27, 17, 12, 4, 6),
                [7_067_205, 7_617_585, 7_693_931, 7_822_836, 8_257_536, 6_335_399, 8_257_536],
                96,
            ),
            (
                (27, 17, 12, 4, 16),
                [6_411_967, 7_617_585, 7_039_549, 7_167_476, 7_105_087, 6_335_399, 8_257_536],
                96,
            ),
            (
                (27, 17, 12, 4, 19),
                [6_215_359, 7_617_585, 6_842_942, 6_970_868, 6_908_479, 6_335_399, 8_257_536],
                94,
            ),
            (
                (27, 17, 12, 4, 20),
                [6_149_823, 7_617_585, 6_777_406, 6_905_332, 6_842_943, 6_335_399, 8_257_536],
                93,
            ),
            (
                (27, 17, 12, 4, 24),
                [5_887_679, 7_617_585, 6_515_262, 6_643_188, 6_580_799, 6_335_399, 8_257_536],
                89,
            ),
            (
                (7, 0, 0, 0, 16),
                [6_411_967, 7_617_585, 7_039_549, 6_381_044, 6_842_943, 1_353_667, 8_257_536],
                20,
            ),
        ];

        let base = ProtocolParams::from_pcs(&precompile_pcs_params(), &precompile_grinding());
        for &(
            (num_queries, query_pow_bits, deep_pow_bits, folding_pow_bits, log_height),
            rounds,
            level,
        ) in VECTORS
        {
            let params = ProtocolParams {
                num_queries,
                grinding: GrindingSchedule {
                    query: query_pow_bits,
                    deep: deep_pow_bits,
                    folding: FoldingGrinding::uniform(folding_pow_bits),
                    ..base.grinding
                },
                ..base
            };
            let report = security_report(&params, log_height);

            assert_eq!(
                (*report.terms()).map(|term| term.bits),
                rounds,
                "round-bit mismatch at {params:?}, log height {log_height}"
            );
            assert_eq!(
                report.security_level(),
                level,
                "unexpected level at {params:?}, log height {log_height}"
            );
        }
    }

    /// Taller traces can never be more secure under the same parameters.
    #[test]
    fn security_is_monotone_in_trace_height() {
        let params = ProtocolParams::from_pcs(&precompile_pcs_params(), &precompile_grinding());
        let mut previous = u32::MAX;
        for log_height in 6..=30u32 {
            let level = security_report(&params, log_height).security_level();
            assert!(level <= previous, "level rose at log height {log_height}");
            previous = level;
        }
    }
}
