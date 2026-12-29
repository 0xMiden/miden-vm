//! Security reports for authenticated VM proofs.
use miden_air::vm::security::{AIR_SHAPE, FIXED_LOOKUP_ERROR_TERMS, RAW_WIDTHS};
#[cfg(test)]
use miden_air::vm::security::{COMPOSITION_TERM, DEEP_BASE, LOOKUP_BASE, OOD_BASE};
#[cfg(test)]
use miden_air::vm::{
    config,
    security::{COMMITMENT_ALIGNMENT, LOOKUP_POW_BITS},
};
#[cfg(test)]
use miden_air_definitions::compiler::vm::derive_air_shape;
use miden_air_definitions::shared::geometry::NUM_OOD_POINTS;
use miden_core::proof::HashFunction;
#[cfg(test)]
use miden_stark::security::COLLISION_RESISTANCE;
use miden_stark::security::{CHALLENGE_FIELD_BITS, protocol_params};
pub use miden_stark::{
    grinding::GrindingSchedule,
    pcs::PcsParams,
    security::{
        AirShape, DecodingRegime, FiniteSecurityReport, InstanceShape, LookupShape,
        ProofSecurityParameters, ProtocolParams, ProvenSecurityReport, RegimeReport,
        SecurityEstimateError, SecurityReport, SecurityTerm,
    },
};
#[cfg(test)]
use p3_security::budget::report::{LOOKUP_LABEL, QUERY_LABEL};

#[cfg(test)]
const fn deployed_instance(log_max_height: u32) -> InstanceShape {
    InstanceShape {
        log_max_height,
        field_bits: CHALLENGE_FIELD_BITS,
        collision_resistance: COLLISION_RESISTANCE,
    }
}

/// Number of DEEP-quotient batching terms for a commitment scheme with the given column
/// alignment, holding every other AIR shape input fixed at [`miden_air::vm::security::AIR_SHAPE`]'s
/// stored values.
///
/// Only the per-column padding is alignment-dependent, so this recomputes committed column counts
/// from the compiler's stored raw widths and quotient chunk count. A native verifier
/// computing the security level of a proof committed under a different LMCS (Blake3, alignment 1;
/// Keccak, alignment 17) calls this instead of using the alignment-8
/// [`miden_air::vm::security::AIR_SHAPE`], which is fixed for the Eidos-only recursive verifier.
pub(crate) fn num_deep_terms(alignment: usize) -> u32 {
    miden_air_definitions::shared::geometry::num_deep_terms_for_widths(
        RAW_WIDTHS,
        AIR_SHAPE.num_quotient_chunks as usize,
        alignment,
    )
}

/// Builds MVM security parameters from values obtained during proof verification.
///
/// Use the verified trace height and the verifier's PCS, grinding, commitment alignment,
/// and hash settings. Take `num_kernel_procedures` from the authenticated execution claim.
pub fn proof_security_parameters(
    pcs_params: &PcsParams,
    grinding: &GrindingSchedule,
    log_max_height: u32,
    num_kernel_procedures: u32,
    alignment: usize,
    hash_fn: HashFunction,
) -> ProofSecurityParameters {
    mvm_security_parameters_from_protocol(
        protocol_params(pcs_params, grinding),
        log_max_height,
        num_kernel_procedures,
        alignment,
        hash_fn,
    )
}

fn mvm_security_parameters_from_protocol(
    protocol_params: ProtocolParams,
    log_max_height: u32,
    num_kernel_procedures: u32,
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
        air_shape: AirShape {
            num_deep_terms: Some(num_deep_terms(alignment)),
            ..AIR_SHAPE
        },
        num_ood_points: NUM_OOD_POINTS,
        num_lookup_boundary_terms: FIXED_LOOKUP_ERROR_TERMS + num_kernel_procedures,
    }
}

/// Synthetic VM descriptors and native reports for regression tests.
#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(test)]
mod tests {
    use core::num::NonZeroU32;

    use miden_stark::{ProofMode, grinding::FoldingGrinding};
    use p3_security::{ErrorBits, fixed};

    use super::{testing::*, *};

    #[test]
    fn blinded_vm_mask_and_remainder_lengths() {
        let pcs = config::zk_pcs_params();
        assert_eq!(pcs.mask_coefficients(2), Some(64));
        for log_rows in 16u8..=28 {
            let arity = pcs.log_folding_arity();
            let folded = (log_rows - pcs.log_final_degree()).div_ceil(arity) * arity;
            let terminal = pcs.coefficient_bound(log_rows).unwrap() >> folded;
            assert_eq!(terminal, if log_rows % 2 == 0 { 72 } else { 144 });
        }
    }

    #[test]
    fn finite_agreement_at_the_blinded_vm_boundary() {
        let list_size = |pcs: &PcsParams, agreement| {
            proof_security_parameters(
                pcs,
                &config::grinding(),
                16,
                0,
                COMMITMENT_ALIGNMENT,
                HashFunction::Eidos,
            )
            .try_finite_security_report(agreement)
            .map(|report| report.joint_list_size)
        };

        // At n = 2^19, 196608^2 = n * 73728. Blinding raises K from 65536 to 73728,
        // so this count is admissible only for the ordinary proof.
        let blinded = config::zk_pcs_params();
        assert_eq!(list_size(&config::pcs_params(), 196_608), Ok(16));
        assert_eq!(list_size(&blinded, 196_608), Err(SecurityEstimateError::InvalidAgreement));
        assert_eq!(list_size(&blinded, 196_609), Ok(163_840));
    }

    #[test]
    fn masked_security_charges_the_rounded_fri_rate() {
        use p3_security::budget::report::{
            DEEP_COMPOSITION_LABEL, FOLDING_LABEL, OUT_OF_DOMAIN_LABEL,
        };

        let base = PcsParams::new(3, 2, 7, 28).unwrap();
        // Both heights take five arity-four folds. With a 64-coefficient remainder, nine
        // and ten extra coefficients at the cap both round to five. At 128 they stay distinct.
        for (log_rows, extra, terminal) in
            [(16u8, 10, 69), (17, 10, 138), (16, 9, 69), (17, 9, 137)]
        {
            let params = |pcs: &PcsParams| {
                proof_security_parameters(
                    pcs,
                    &config::grinding(),
                    u32::from(log_rows),
                    0,
                    COMMITMENT_ALIGNMENT,
                    HashFunction::Eidos,
                )
            };
            let ordinary = params(&base).conjectured_security_report();
            let pcs = base
                .with_mode(ProofMode::Blinded {
                    extra_final_coefficients: NonZeroU32::new(extra).unwrap(),
                    salt_width: 4,
                })
                .unwrap();
            let accepted = terminal * 4usize.pow(5);
            assert_eq!(pcs.coefficient_bound(log_rows), Some(accepted));
            let masked = params(&pcs);
            let report = masked.conjectured_security_report();
            let bits = |r: &SecurityReport, label: &str| {
                r.terms().iter().find(|term| term.label == label).unwrap().bits
            };
            let rate = accepted as f64 / (8usize << log_rows) as f64;
            let field_bits = CHALLENGE_FIELD_BITS as f64 / fixed::ONE as f64;
            let cutoff = rate * (1.0 + (core::f64::consts::E / rate).log2() / field_bits);
            let expected = 17.0 - 28.0 * cutoff.log2();
            let actual = bits(&report, QUERY_LABEL) as f64 / fixed::ONE as f64;
            assert!((0.0..0.002).contains(&(expected - actual)));
            assert_eq!(report.security_level(), 96);
            assert_eq!(bits(&report, FOLDING_LABEL), bits(&ordinary, FOLDING_LABEL));
            assert_eq!(bits(&report, LOOKUP_LABEL), bits(&ordinary, LOOKUP_LABEL));
            assert!(bits(&report, OUT_OF_DOMAIN_LABEL) < bits(&ordinary, OUT_OF_DOMAIN_LABEL));
            assert!(
                bits(&report, DEEP_COMPOSITION_LABEL) < bits(&ordinary, DEEP_COMPOSITION_LABEL)
            );

            // Use the rounded wire length independently of the native report. Both regimes
            // are query-bound here, including the two additional OOD opening slots.
            let proven = masked.proven_security_report();
            let height = (1u64 << log_rows) as f64;
            let expanded = accepted as f64 + 2.0;
            let rho = expanded / (8.0 * height);
            let udr = 17.0 - 28.0 * ((1.0 + rho) / 2.0).log2();
            let ldr = 17.0 - 28.0 * (rho.sqrt() * (1.0 + 0.5 / 1000.0)).log2();
            assert_directed(proven.udr.binding().bits, udr);
            assert_directed(proven.ldr.unwrap().binding().bits, ldr);

            let term = |label| proven.udr.terms().iter().find(|t| t.label == label).unwrap().bits;
            let degree = 9.0 * (expanded - 1.0) + height - 1.0;
            // W - 1 for columns, one for the two points and one for the mask scale.
            let columns = masked.air_shape.num_deep_terms.unwrap() - masked.num_ood_points;
            let degree_sum = f64::from((columns - 1) + 1 + 1);
            let batch = 125.0 + 12.0 - (degree_sum * 8.0 * height).log2();
            assert_directed(term(p3_security::report::DEEP_LABEL), 125.0 - degree.log2());
            assert_directed(term(p3_security::report::BATCH_LABEL), batch);
        }
    }

    /// The deployed preset has about 57 proven query bits in LDR, versus about 39 in UDR.
    /// Selecting a regime must use the complete bound, including DEEP column batching.
    #[test]
    fn proven_security_selects_the_stronger_complete_regime() {
        let mut parameters = proof_security_parameters(
            &config::pcs_params(),
            &config::grinding(),
            20,
            0,
            COMMITMENT_ALIGNMENT,
            HashFunction::Eidos,
        );
        let report = parameters.proven_security_report();
        let ldr = report.ldr.as_ref().unwrap();
        assert!(ldr.security_bits() > report.udr.security_bits());
        assert_eq!(report.security_bits(), ldr.security_bits());
        assert_eq!(parameters.proven_security_level(), 57);
        assert!(parameters.proven_security_level() < parameters.conjectured_security_level());

        // With many queries and no DEEP grinding, the LDR batching loss makes UDR stronger.
        parameters.instance_shape.log_max_height = 29;
        parameters.protocol_params.num_queries = 150;
        parameters.protocol_params.query_pow_bits = 31;
        parameters.protocol_params.deep_pow_bits = 0;
        parameters.protocol_params.folding_grinding = FoldingGrinding::uniform(0);
        let report = parameters.proven_security_report();
        assert!(report.udr.security_bits() > report.ldr.as_ref().unwrap().security_bits());
        assert_eq!(report.security_bits(), report.udr.security_bits());
        assert_eq!(report.udr.binding().label, "batch-combination");
        assert_eq!(parameters.proven_security_level(), report.security_level());
    }

    /// OOD rejection must fit within the whole-bit sampling support, and the
    /// commitment collision bound must still cap the complete report independently.
    #[test]
    fn proven_security_respects_the_challenger_and_collision_bound() {
        for (hash_fn, expected_bits) in
            [(HashFunction::Eidos, 115.0), (HashFunction::Blake3_256, 117.0)]
        {
            let mut parameters = proof_security_parameters(
                &config::pcs_params(),
                &config::grinding(),
                20,
                0,
                COMMITMENT_ALIGNMENT,
                hash_fn,
            );
            parameters.air_shape.num_composed_constraints = 1024;
            let report = parameters.proven_security_report();
            let composition =
                report.udr.terms().iter().find(|term| term.label == "air-composition").unwrap();
            assert_eq!(composition.security_bits(), expected_bits);

            // Isolate the collision cap from the lookup boundary correction, which is applied
            // after capping in the existing round budget and can lower an exact integer level.
            parameters.num_lookup_boundary_terms = 0;
            parameters.instance_shape.collision_resistance = 20;
            assert_eq!(parameters.proven_security_level(), 20);
        }
    }

    fn assert_directed(actual: u64, expected: f64) {
        let floor = (expected * fixed::ONE as f64) as u64;
        assert!(actual <= floor && floor - actual <= 1, "{actual} vs {floor}");
    }

    /// A single fold must be charged even when the height-to-final-degree gap is smaller than
    /// the configured log arity. At the final degree itself there is no folding challenge.
    #[test]
    fn proven_security_counts_partial_and_absent_folding_rounds() {
        let mut parameters = proof_security_parameters(
            &config::pcs_params(),
            &config::grinding(),
            8,
            0,
            COMMITMENT_ALIGNMENT,
            HashFunction::Eidos,
        );
        parameters.protocol_params.num_queries = 150;
        parameters.protocol_params.query_pow_bits = 31;
        parameters.protocol_params.folding_grinding = FoldingGrinding::uniform(0);
        let ldt_bits = |report: &ProvenSecurityReport| {
            report
                .udr
                .terms()
                .iter()
                .find(|term| term.label == "low-degree-test")
                .unwrap()
                .bits
        };
        let expected_folding = 125.0 - (3.0 * (2048.0 + 1.0_f64)).log2();
        assert_directed(ldt_bits(&parameters.proven_security_report()), expected_folding);

        parameters.protocol_params.log_final_degree = 8;
        let alpha = (1.0 + (256.0 + 2.0) / 2048.0_f64) / 2.0;
        let expected_query = 31.0 - 150.0 * alpha.log2();
        assert_directed(ldt_bits(&parameters.proven_security_report()), expected_query);
    }

    /// Both regimes include the lookup term with the kernel's boundary fractions, and list
    /// decoding charges it the selected candidate's list size.
    #[test]
    fn proven_security_includes_lookup_boundary_terms_in_both_regimes() {
        use p3_security::proximity::list_size_ldr_m;

        let mut parameters = proof_security_parameters(
            &config::pcs_params(),
            &config::grinding(),
            20,
            255,
            COMMITMENT_ALIGNMENT,
            HashFunction::Eidos,
        );
        parameters.protocol_params.num_queries = 150;
        parameters.protocol_params.query_pow_bits = 31;
        parameters.protocol_params.deep_pow_bits = 31;
        parameters.protocol_params.folding_grinding = FoldingGrinding::uniform(31);
        let shape = parameters.air_shape.lookup.unwrap();
        let coefficient =
            f64::from(shape.max_message_width + 2) * f64::from(shape.fractions_per_row);
        let correction = miden_stark::security::lookup_boundary_correction(
            parameters.num_lookup_boundary_terms,
            shape.fractions_per_row,
            20,
        );
        let expected = 126.0 - 20.0 - coefficient.log2() - correction as f64 / fixed::ONE as f64;
        let report = parameters.proven_security_report();
        let ldr = report.ldr.as_ref().unwrap();
        let DecodingRegime::ListDecoding { m } = ldr.regime else {
            panic!("the LDR report must name its proximity parameter");
        };
        let list_loss = (list_size_ldr_m(3, m as usize)).log2();
        for (regime, expected) in [(&report.udr, expected), (ldr, expected - list_loss)] {
            let lookup = regime.terms().iter().find(|term| term.label == LOOKUP_LABEL).unwrap();
            assert_directed(lookup.bits, expected);
            assert_eq!(regime.binding().label, LOOKUP_LABEL);
        }
        parameters.num_lookup_boundary_terms = 0;
        let without_boundary = parameters.proven_security_report();
        assert!(without_boundary.udr.security_bits() > report.udr.security_bits());
    }

    /// Where the lookup round binds in list decoding, charging its list size moves the proximity
    /// parameter and lowers the level that Plonky3's unscaled composition reports.
    #[test]
    fn proven_security_charges_the_list_size_to_the_lookup_round() {
        let mut parameters = proof_security_parameters(
            &config::pcs_params(),
            &config::grinding(),
            20,
            0,
            COMMITMENT_ALIGNMENT,
            HashFunction::Eidos,
        );
        parameters.protocol_params.num_queries = 66;
        parameters.protocol_params.query_pow_bits = 0;
        parameters.protocol_params.deep_pow_bits = 31;
        parameters.protocol_params.folding_grinding = FoldingGrinding::uniform(31);
        let (unscaled, _) = plonky3_proven_report(&parameters);
        let report = parameters.proven_security_report();
        assert_eq!(unscaled.security_bits() as u32, 95);
        assert_eq!(unscaled.ldr.as_ref().unwrap().binding().label, LOOKUP_LABEL);
        assert_eq!(parameters.proven_security_level(), 91);
        assert!(report.security_bits() < unscaled.security_bits());
    }

    /// Lookup never limits the score in these cases, so we can compare the selected
    /// multiplicity and all other terms with Plonky3 at the same batching degrees.
    #[test]
    fn proven_security_matches_plonky3_where_the_lookup_round_does_not_bind() {
        for log_max_height in [6, 8, 20, 29] {
            let parameters = proof_security_parameters(
                &config::pcs_params(),
                &config::grinding(),
                log_max_height,
                0,
                COMMITMENT_ALIGNMENT,
                HashFunction::Eidos,
            );
            let (expected, lookup_bits) = plonky3_proven_report(&parameters);
            let report = parameters.proven_security_report();
            assert_directed(report.binding().1.bits, expected.security_bits());
            let regimes = [(&report.udr, &expected.udr)]
                .into_iter()
                .chain(report.ldr.as_ref().zip(expected.ldr.as_ref()));
            assert_eq!(report.ldr.is_some(), expected.ldr.is_some());
            for (actual, expected) in regimes {
                let regime = match actual.regime {
                    DecodingRegime::UniqueDecoding => p3_security::Regime::UniqueDecoding,
                    DecodingRegime::ListDecoding { m } => {
                        p3_security::Regime::ListDecoding { m: m as usize }
                    },
                };
                assert_eq!(regime, expected.regime);
                assert_eq!(actual.terms().len(), expected.terms().len());
                assert_ne!(actual.binding().label, LOOKUP_LABEL);
                for (actual, expected) in actual.terms().iter().zip(expected.terms()) {
                    assert_eq!(actual.label, expected.label);
                    if actual.label == LOOKUP_LABEL {
                        assert!(actual.security_bits() <= lookup_bits);
                    } else {
                        assert_directed(actual.bits, expected.bits.bits());
                    }
                }
            }
        }
    }

    /// Use Plonky3 to grade the same DEEP degree and hold Miden's lookup score
    /// fixed across regimes. Return that score alongside the reference report.
    fn plonky3_proven_report(
        parameters: &ProofSecurityParameters,
    ) -> (p3_security::SecurityReport, f64) {
        use p3_security::{GrindingSites, StarkAirParams, fri::FriRegime};

        let params = &parameters.protocol_params;
        let log_height = parameters.instance_shape.log_max_height as usize;
        let log_arity = params.log_folding_arity as usize;
        let num_rounds = log_height
            .saturating_sub(parameters.protocol_params.log_final_degree as usize)
            .div_ceil(log_arity);
        let fri = FriRegime {
            log_blowup: params.log_blowup as usize,
            num_queries: params.num_queries as usize,
            log_final_poly_len: (log_height + params.log_blowup as usize)
                .saturating_sub(num_rounds * log_arity),
            max_log_arity: if num_rounds == 0 { 0 } else { log_arity },
            commit_pow_bits: params.folding_grinding.uniform_bits().expect("uniform FRI grinding"),
            query_pow_bits: params.query_pow_bits as usize,
        };
        let air = StarkAirParams {
            num_constraints: parameters.air_shape.num_composed_constraints as usize,
            max_constraint_degree: parameters.air_shape.max_constraint_degree as usize,
            num_quotient_chunks: parameters.air_shape.num_quotient_chunks as usize,
            max_combo: parameters.air_shape.max_combo.max(parameters.num_ood_points) as usize,
        };
        let shape = p3_security::InstanceShape {
            log_trace_length: log_height,
            modulus_bits: 125,
            collision_resistance: parameters.instance_shape.collision_resistance as usize,
            // Match the Plonky3 degree k - 1 to (W - 1) + (P - 1) = M - 2.
            num_batched_functions: parameters
                .air_shape
                .num_deep_terms
                .map_or(1, |m| m as usize - 1),
        };
        let lookup_bits = parameters
            .conjectured_security_report()
            .terms()
            .iter()
            .find(|term| term.label == LOOKUP_LABEL)
            .unwrap()
            .bits as f64
            / fixed::ONE as f64;
        let lookup =
            [p3_security::SecurityTerm::new(LOOKUP_LABEL, ErrorBits::from_log2(lookup_bits))];
        let grinding = GrindingSites {
            out_of_domain: params.ood_pow_bits as usize,
            batch_combination: params.deep_pow_bits as usize,
            ..GrindingSites::NONE
        };
        let report =
            p3_security::stark::proven_security_report(&fri, &air, &shape, &lookup, &grinding);
        (report, lookup_bits)
    }

    /// A trace too short to admit a list-decoding proximity parameter still has a UDR report.
    #[test]
    fn proven_security_falls_back_to_unique_decoding() {
        let parameters = proof_security_parameters(
            &config::pcs_params(),
            &config::grinding(),
            1,
            0,
            COMMITMENT_ALIGNMENT,
            HashFunction::Eidos,
        );
        let report = parameters.proven_security_report();
        assert!(report.ldr.is_none());
        assert_eq!(report.security_bits(), report.udr.security_bits());
        assert!(parameters.proven_security_level() > 0);
    }

    /// Power-of-two error coefficients make the root-counting bounds exact without using the
    /// estimator's logarithm implementation. The collision cap must be applied after sampling.
    #[test]
    fn eidos_root_counts_use_the_sampling_support_before_capping() {
        use p3_security::budget::report::{COMPOSITION_LABEL, DEEP_COMPOSITION_LABEL};

        let params = ProtocolParams {
            num_queries: 150,
            query_pow_bits: 31,
            deep_pow_bits: 0,
            ..protocol_params(&config::pcs_params(), &config::grinding())
        };
        let air = AirShape {
            num_composed_constraints: 1024,
            num_deep_terms: Some(1024 + NUM_OOD_POINTS),
            lookup: Some(LookupShape {
                max_message_width: 6,
                fractions_per_row: 128,
            }),
            ..AIR_SHAPE
        };
        let instance = deployed_instance(20);
        let mut proof = ProofSecurityParameters {
            protocol_params: params,
            instance_shape: instance,
            air_shape: air,
            hash_fn: HashFunction::Eidos,
            num_ood_points: NUM_OOD_POINTS,
            num_lookup_boundary_terms: 0,
        };
        let report = proof.conjectured_security_report();
        for (label, bits) in [
            // The lookup coefficient is (6 + 2) * 128 = 2^10, at height 2^20:
            // error <= 2^30 / 2^126 = 2^-96.
            (LOOKUP_LABEL, 96u32),
            // Each batching coefficient is 2^10, so error <= 2^10 / 2^126 = 2^-116.
            (COMPOSITION_LABEL, 116),
            // DEEP batching also pays the LDE height (20 + 3).
            (DEEP_COMPOSITION_LABEL, 93),
        ] {
            assert_eq!(
                report.terms().iter().find(|term| term.label == label).unwrap().bits,
                u64::from(bits) * 65_536,
                "wrong sampling denominator for {label}"
            );
        }

        // A lower commitment-security assumption caps the 116-bit batching bound at 100.
        // Subtracting two bits from an already capped report would incorrectly give 98.
        proof.instance_shape.collision_resistance = 100;
        let capped = proof.conjectured_security_report();
        assert_eq!(
            capped.terms().iter().find(|term| term.label == COMPOSITION_LABEL).unwrap().bits,
            100 * 65_536
        );

        // A single query stays below the cap, exposing the actual rate.
        proof.protocol_params.num_queries = 1;
        proof.protocol_params.query_pow_bits = 0;
        let single = proof.conjectured_security_report();
        assert_eq!(
            single.terms().iter().find(|term| term.label == QUERY_LABEL).unwrap().bits,
            fixed::bits_per_query(params.log_blowup, CHALLENGE_FIELD_BITS)
        );
    }

    #[test]
    fn full_field_challengers_use_the_ambient_field_for_composition() {
        for (hash_fn, alignment) in [(HashFunction::Blake3_256, 1), (HashFunction::Keccak, 17)] {
            let parameters = proof_security_parameters(
                &config::pcs_params(),
                &config::grinding(),
                20,
                0,
                alignment,
                hash_fn,
            );
            let report = parameters.conjectured_security_report();
            let loss = fixed::ceil_log2(u64::from(AIR_SHAPE.num_composed_constraints));
            let credit = fixed::from_bits(parameters.protocol_params.composition_pow_bits);
            assert_eq!(
                report.terms()[1].bits,
                (CHALLENGE_FIELD_BITS - loss + credit).min(parameters.instance_shape.cap())
            );
        }
    }

    /// Checks that [`miden_air::vm::security::AIR_SHAPE`] matches the current AIRs. A stale shape
    /// can make the reported security level differ from the level implied by the relation being
    /// verified.
    #[test]
    fn air_shape_matches_symbolic() {
        assert_eq!(AIR_SHAPE, derive_air_shape(), "AIR_SHAPE in security.rs is stale");
    }

    #[test]
    fn mvm_security_parameters_use_commitment_alignment() {
        let pcs = config::pcs_params();
        let grinding = config::grinding();
        for (hash, alignment, terms) in [
            (HashFunction::Blake3_256, 1, 268),
            (HashFunction::Eidos, COMMITMENT_ALIGNMENT, 274),
            (HashFunction::Keccak, 17, 359),
        ] {
            let params = proof_security_parameters(&pcs, &grinding, 20, 0, alignment, hash);
            assert_eq!(params.air_shape.num_deep_terms, Some(terms), "{hash:?}");
            assert_eq!(params.hash_fn, hash);
            assert_eq!(params.instance_shape.collision_resistance, hash.collision_resistance());
        }
    }

    #[test]
    fn mvm_security_parameters_match_the_fixed_eidos_shape() {
        for pcs in [config::pcs_params(), config::zk_pcs_params()] {
            let expected = protocol_params(&pcs, &config::grinding());
            let params = proof_security_parameters(
                &pcs,
                &config::grinding(),
                22,
                255,
                COMMITMENT_ALIGNMENT,
                HashFunction::Eidos,
            );

            assert_eq!(params, fixed_air_parameters(&expected, 22, HashFunction::Eidos, 255));
            assert_eq!(params.protocol_params.log_final_degree, u32::from(pcs.log_final_degree()));
            assert_eq!(params.protocol_params.mode, pcs.mode());
            assert_eq!(params.num_ood_points, NUM_OOD_POINTS);
        }
    }

    /// The lookup bound is `115 - log_height` whole bits for both presets. At the crossover it
    /// ties the query grade in whole bits, so also check which term actually binds.
    #[test]
    fn deployed_preset_grades_by_trace_height() {
        for (pcs, max_height, first_lookup, query_bits, proven_bits) in [
            (config::pcs_params(), 29, 19, 96, 57),
            (config::zk_pcs_params(), 28, 18, 97, 58),
        ] {
            for log_height in 16..=max_height {
                let params = proof_security_parameters(
                    &pcs,
                    &config::grinding(),
                    log_height,
                    0,
                    COMMITMENT_ALIGNMENT,
                    HashFunction::Eidos,
                );
                let report = params.conjectured_security_report();
                let query = report.terms().iter().find(|term| term.label == QUERY_LABEL).unwrap();
                assert_eq!(fixed::to_bits(query.bits), query_bits, "{params:?}");
                let expected = if log_height < first_lookup {
                    (query_bits, QUERY_LABEL)
                } else {
                    (115 - log_height, LOOKUP_LABEL)
                };
                assert_eq!(
                    (report.security_level(), report.binding_term().label),
                    expected,
                    "{params:?}"
                );
                let proven = params.proven_security_report();
                assert_eq!(proven.security_bits() as u32, proven_bits, "{params:?}");
                assert_eq!(proven.binding().1.label, p3_security::report::LDT_LABEL, "{params:?}");
            }
        }
    }

    /// Every derived Rust security constant of the VM relation, checked against a fixed numeric
    /// snapshot. `miden_stark::security` checks the constants that do not depend on the relation.
    ///
    /// This test does not read the MASM source; it checks that the Rust-side values below have not
    /// silently drifted from the pinned snapshot.
    #[test]
    fn derived_security_constants_match_snapshot() {
        const LOOKUP_BASE_FP: u64 = 7_578_599;
        const COMPOSITION_TERM_FP: u64 = 7_648_554;
        const OOD_BASE_FP: u64 = 8_030_818;
        const DEEP_BASE_FP: u64 = 7_727_516;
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

    /// Checks every round against values computed independently from its documented formula.
    ///
    /// Final-level and monotonicity tests do not expose an error in a term that never determines
    /// the minimum. These vectors therefore include parameters that move the query, DEEP, and
    /// FRI folding terms away from the security cap and make their individual values
    /// observable.
    #[test]
    fn security_report_matches_reference_vectors() {
        // (queries, query PoW, DEEP PoW, folding PoW, log height)
        //   -> [lookup, composition, ood, deep, folding, query, collision], level
        const VECTORS: &[((u32, u32, u32, u8, u32), [u64; 7], u32)] = &[
            (
                (27, 17, 12, 4, 6),
                [7_185_322, 7_648_554, 7_645_438, 7_924_124, 8_257_536, 6_335_399, 8_257_536],
                96,
            ),
            (
                (27, 17, 12, 4, 20),
                [6_267_878, 7_648_554, 6_729_109, 7_006_620, 6_908_479, 6_335_399, 8_257_536],
                95,
            ),
            (
                (27, 17, 12, 4, 23),
                [6_071_270, 7_648_554, 6_532_501, 6_810_012, 6_711_871, 6_335_399, 8_257_536],
                92,
            ),
            (
                (27, 17, 12, 4, 29),
                [5_678_054, 7_648_554, 6_139_285, 6_416_796, 6_318_655, 6_335_399, 8_257_536],
                86,
            ),
            (
                (7, 0, 0, 0, 20),
                [6_267_878, 7_648_554, 6_729_109, 6_220_188, 6_646_335, 1_353_667, 8_257_536],
                20,
            ),
            (
                (150, 31, 31, 31, 29),
                [5_678_054, 7_648_554, 6_139_285, 7_661_980, 8_088_127, 8_257_536, 8_257_536],
                86,
            ),
        ];

        let base = protocol_params(&config::pcs_params(), &config::grinding());
        for &(
            (num_queries, query_pow_bits, deep_pow_bits, folding_pow_bits, log_height),
            rounds,
            level,
        ) in VECTORS
        {
            let params = ProtocolParams {
                num_queries,
                query_pow_bits,
                deep_pow_bits,
                folding_grinding: FoldingGrinding::uniform(folding_pow_bits),
                ..base
            };
            let report = security_report(&params, log_height, HashFunction::Eidos, 0);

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

    /// A proof with the maximum kernel witness reports a lower lookup-round bound than a bare one
    /// at the same height, since `emit_chiplets_boundary` adds one lookup fraction per kernel
    /// procedure digest on top of the per-row bus terms `AIR_SHAPE` counts.
    #[test]
    fn lookup_boundary_correction_lowers_the_lookup_term_with_a_full_kernel_witness() {
        let lookup_bits = |report: SecurityReport| {
            report.terms().iter().find(|term| term.label == LOOKUP_LABEL).unwrap().bits
        };

        let params = protocol_params(&config::pcs_params(), &config::grinding());
        let bare = lookup_bits(security_report(&params, 6, HashFunction::Eidos, 0));
        let full_kernel = lookup_bits(security_report(&params, 6, HashFunction::Eidos, 255));
        assert!(
            full_kernel < bare,
            "a full kernel witness should lower the lookup round's bound, got {full_kernel} vs \
             {bare}"
        );
    }
}
