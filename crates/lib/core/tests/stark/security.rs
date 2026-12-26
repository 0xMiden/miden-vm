//! Tests for the common MVM/PVM recursive security estimator.

use miden_air::vm::security as vm_metadata;
use miden_core::{Felt, Word, program::domain::SECURITY_DESCRIPTOR};
use miden_crypto::hash::eidos::Eidos;
use miden_stark::{
    ProtocolParams,
    grinding::{FoldingGrinding, GrindingSchedule},
};
use miden_utils_testing::Test;
use miden_vm_stark::security::ProofSecurityParameters;

use crate::support::security::{
    ESTIMATOR_LOG_HEIGHT_MIN, LOG_BLOWUPS, LOG_HEIGHT_MAX, LOG_LDE_SIZE_MAX,
    MAX_COMPOSED_CONSTRAINTS, MAX_CONSTRAINT_DEGREE, MAX_DEEP_TERMS, MVM_LOG_HEIGHT_MIN,
    NUM_QUERIES_MAX, POW_BITS_MAX, PVM_LOG_HEIGHT_MIN, log_height_max,
};

/// Check the MVM lookup formula at every height the estimator accepts and every kernel size.
/// Maximize the query count and the query and DEEP grinding difficulties so the lookup round
/// determines the minimum.
#[test]
fn vm_lookup_round_matches_native_exhaustively() {
    use miden_air::vm::config;
    use miden_core::program::KernelDescriptor;

    let heights = LOG_HEIGHT_MAX - ESTIMATOR_LOG_HEIGHT_MIN + 1;
    let kernel_sizes = KernelDescriptor::MAX_NUM_PROCEDURES as u64 + 1;
    let cell = |height: u64, kernel_procedures: u64| {
        let mut parameters = miden_vm_stark::security::security_parameters(
            config::default_params(),
            (ESTIMATOR_LOG_HEIGHT_MIN + height) as u32,
            kernel_procedures as u32,
            vm_metadata::COMMITMENT_ALIGNMENT,
            miden_core::proof::HashFunction::Eidos,
        );
        let protocol = &mut parameters.protocol_params;
        protocol.num_queries = NUM_QUERIES_MAX as u32;
        protocol.grinding.query = POW_BITS_MAX as u8;
        protocol.grinding.deep = POW_BITS_MAX as u8;
        protocol.grinding.folding = FoldingGrinding::uniform(0);
        parameters
    };
    for (parameters, level) in estimator_grid(CONJECTURED, heights, kernel_sizes, &cell) {
        assert_eq!(level, u64::from(parameters.conjectured_security_level()), "{parameters:?}");
    }
}

/// Feed each cell's commitment through advice, in row-major order. Using a single program
/// for the entire sweep keeps the independent native oracle affordable.
pub(super) fn estimator_grid(
    estimator: &str,
    outer: u64,
    inner: u64,
    cell: &dyn Fn(u64, u64) -> ProofSecurityParameters,
) -> Vec<(ProofSecurityParameters, u64)> {
    let mut cells = Vec::new();
    for outer_value in 0..outer {
        for inner_value in 0..inner {
            cells.push(cell(outer_value, inner_value));
        }
    }
    let openings: Vec<_> = cells.iter().map(|params| opening(&descriptor(params))).collect();
    let keys: Vec<u64> = openings.iter().flat_map(|(key, _)| <[u64; 4]>::from(*key)).collect();
    let source = format!(
        "use miden::core::stark::security
        begin
            push.0
            dup u32lt.{len}
            while.true
                padw adv_loadw
                exec.security::{estimator}
                dup.1 mem_store
                add.1 dup u32lt.{len}
            end
            drop
        end",
        len = cells.len()
    );
    let mut test = build_test!(source.as_str(), &[], &keys);
    test.advice_inputs = test.advice_inputs.with_map(openings);
    let (output, _) = test.execute_for_output().expect("estimator sweep execution failed");
    cells
        .into_iter()
        .enumerate()
        .map(|(address, params)| {
            let level = output
                .memory
                .read_element(
                    miden_processor::ContextId::root(),
                    Felt::new_unchecked(address as u64),
                )
                .unwrap();
            (params, level.as_canonical_u64())
        })
        .collect()
}

#[derive(Copy, Clone)]
struct SecurityDescriptor {
    log_blowup: u64,
    auxiliary_pow_bits: u64,
    composition_pow_bits: u64,
    ood_pow_bits: u64,
    num_composed_constraints: u64,
    max_constraint_degree: u64,
    num_deep_terms: u64,
    max_message_width: u64,
    num_lookup_boundary_terms: u64,
    lookup_fractions_per_row: u64,
    log_max_height: u64,
    num_queries: u64,
    query_pow_bits: u64,
    deep_pow_bits: u64,
    folds: FoldingGrinding,
}

impl SecurityDescriptor {
    fn protocol(&self) -> ProtocolParams {
        use miden_air::vm::config;
        ProtocolParams {
            log_blowup: self.log_blowup.try_into().unwrap(),
            num_queries: self.num_queries.try_into().unwrap(),
            grinding: GrindingSchedule {
                query: self.query_pow_bits.try_into().unwrap(),
                deep: self.deep_pow_bits.try_into().unwrap(),
                auxiliary: self.auxiliary_pow_bits.try_into().unwrap(),
                composition: self.composition_pow_bits.try_into().unwrap(),
                ood: self.ood_pow_bits.try_into().unwrap(),
                folding: self.folds,
            },
            ..config::default_params()
        }
    }

    fn into_record(self) -> Record {
        descriptor(&native_parameters(&self))
    }
}

fn vm_security_descriptor(
    num_queries: u32,
    query_pow_bits: u32,
    deep_pow_bits: u32,
    folding_pow_bits: u32,
    log_max_height: u32,
    num_kernel_procedures: u32,
) -> Record {
    SecurityDescriptor {
        log_blowup: u64::from(miden_air::vm::config::LOG_BLOWUP),
        num_queries: u64::from(num_queries),
        query_pow_bits: u64::from(query_pow_bits),
        auxiliary_pow_bits: 0,
        composition_pow_bits: 0,
        ood_pow_bits: 0,
        deep_pow_bits: u64::from(deep_pow_bits),
        folds: FoldingGrinding::uniform(folding_pow_bits as u8),
        log_max_height: u64::from(log_max_height),
        max_message_width: u64::from(vm_metadata::LOOKUP_SHAPE.max_message_width),
        num_composed_constraints: u64::from(vm_metadata::AIR_SHAPE.num_composed_constraints),
        max_constraint_degree: u64::from(vm_metadata::AIR_SHAPE.max_constraint_degree),
        num_deep_terms: u64::from(vm_metadata::AIR_SHAPE.num_deep_terms.unwrap()),
        lookup_fractions_per_row: u64::from(vm_metadata::LOOKUP_SHAPE.fractions_per_row),
        num_lookup_boundary_terms: u64::from(
            vm_metadata::FIXED_LOOKUP_ERROR_TERMS + num_kernel_procedures,
        ),
    }
    .into_record()
}

/// Builds the native parameters of a synthetic descriptor.
///
/// The MVM constructor supplies the shared PCS, field, and commitment settings. Every value carried
/// by the descriptor is then replaced with the synthetic test value.
fn native_parameters(descriptor: &SecurityDescriptor) -> ProofSecurityParameters {
    use miden_vm_stark::security;

    let mut params = security::security_parameters(
        descriptor.protocol(),
        descriptor.log_max_height as u32,
        0,
        vm_metadata::COMMITMENT_ALIGNMENT,
        miden_core::proof::HashFunction::Eidos,
    );
    params.air_shape.num_composed_constraints = descriptor.num_composed_constraints as u32;
    params.air_shape.max_constraint_degree = descriptor.max_constraint_degree as u32;
    // Derive a quotient-chunk count for the synthetic degree.
    params.air_shape.num_quotient_chunks = params
        .air_shape
        .max_constraint_degree
        .saturating_sub(1)
        .max(1)
        .next_power_of_two();
    params.air_shape.num_deep_terms = Some(descriptor.num_deep_terms as u32);
    params.air_shape.lookup = Some(security::LookupShape {
        fractions_per_row: descriptor.lookup_fractions_per_row as u32,
        max_message_width: descriptor.max_message_width as u32,
    });
    params.num_lookup_boundary_terms = descriptor.num_lookup_boundary_terms as u32;
    params
}

/// Computes the native whole-bit level for a synthetic descriptor.
fn native_level(descriptor: &SecurityDescriptor) -> u64 {
    u64::from(native_parameters(descriptor).conjectured_security_level())
}

pub(super) type Record = [u64; 40];

/// Independent layout oracle. Unlike the production encoder this also admits synthetic
/// schedules, small query counts and out-of-envelope fields for the negative tests.
pub(super) fn descriptor(parameters: &ProofSecurityParameters) -> Record {
    let protocol = &parameters.protocol_params;
    let air = &parameters.air_shape;
    let lookup = air.lookup.unwrap();
    let grinding = protocol.grinding;
    let explicit = grinding.folding.per_round_bits();
    let entries = explicit.unwrap_or_default();
    let mut record = [0; 40];
    record[..12].copy_from_slice(&[
        protocol.log_blowup.into(),
        protocol.log_folding_arity.into(),
        protocol.log_final_degree.into(),
        protocol.num_queries.into(),
        grinding.auxiliary.into(),
        grinding.composition.into(),
        grinding.ood.into(),
        grinding.deep.into(),
        grinding.query.into(),
        grinding.folding.uniform_bits().unwrap_or_default() as u64,
        u64::from(explicit.is_some()),
        entries.len() as u64,
    ]);
    for (slot, &entry) in record[12..23].iter_mut().zip(entries) {
        *slot = u64::from(entry);
    }
    let mode = protocol.mode;
    record[23..].copy_from_slice(&[
        mode.layout_tag().into(),
        if mode.is_blinded() { 16 } else { 0 },
        mode.salt_width().into(),
        parameters.instance_shape.log_max_height.into(),
        parameters.hash_fn as u64,
        parameters.instance_shape.field_bits,
        parameters.instance_shape.collision_resistance.into(),
        parameters.num_ood_points.into(),
        parameters.num_lookup_boundary_terms.into(),
        air.num_composed_constraints.into(),
        air.max_constraint_degree.into(),
        air.num_quotient_chunks.into(),
        air.max_combo.into(),
        air.num_deep_terms.unwrap().into(),
        lookup.max_message_width.into(),
        lookup.fractions_per_row.into(),
        0,
    ]);
    record
}

pub(super) fn opening(record: &Record) -> (Word, Vec<Felt>) {
    let values = record.map(Felt::new_unchecked);
    (Eidos::hash_elements_in_domain(&values, SECURITY_DESCRIPTOR), values.to_vec())
}

pub(super) fn estimator_test(source: &str, record: &Record, caller: &[u64]) -> Test {
    let entry = opening(record);
    let mut stack = <[u64; 4]>::from(entry.0).to_vec();
    stack.extend_from_slice(caller);
    let mut test = build_test!(source, &stack);
    test.advice_inputs = test.advice_inputs.with_map([entry]);
    test
}

pub(super) const CONJECTURED: &str = "compute_conjectured_security_level";
pub(super) const PROVEN: &str = "compute_proven_security_level";

/// Runs `estimator` on a descriptor.
pub(super) fn run_estimator(
    estimator: &str,
    descriptor: &Record,
) -> Result<u64, miden_processor::ExecutionError> {
    let source = format!("use miden::core::stark::security\nbegin exec.security::{estimator} end");
    estimator_test(&source, descriptor, &[])
        .execute_for_output()
        .map(|(output, _)| output.stack.get_num_elements(1)[0].as_canonical_u64())
}

#[test]
fn security_parameters_round_trip_preserves_all_five_blocks() {
    use miden_core::Felt;

    use crate::helpers::{masm_store_felts, read_memory_felt, read_memory_word};

    for layout in [0, 2] {
        let mut fields = vm_security_descriptor(29, 17, 12, 4, 16, 3);
        if layout == 2 {
            fields[23..26].copy_from_slice(&[2, 16, 4]);
        }
        let (digest, record) = opening(&fields);
        let source = format!(
            "
            use miden::core::stark::security_params
            begin
                {}
                push.123 mem_store.63 push.456 mem_store.104
                push.0 exec.security_params::commit
                mem_storew_le.40
                push.64 movdn.4 exec.security_params::open
                push.0 exec.security_params::commit
                push.64 movdn.4 exec.security_params::open
            end
            ",
            masm_store_felts(&record, 0)
        );
        let (output, _) = build_test!(source.as_str(), &[], &[1234]).execute_for_output().unwrap();
        assert_eq!(output.advice.stack(), &[Felt::from_u32(1234)]);
        assert_eq!(read_memory_word(&output, 40), digest);
        for (i, &felt) in record.iter().enumerate() {
            assert_eq!(read_memory_felt(&output, 64 + i as u32), felt);
        }
        assert_eq!(read_memory_felt(&output, 63), Felt::from_u32(123));
        assert_eq!(read_memory_felt(&output, 104), Felt::from_u32(456));
    }
}

#[test]
fn estimators_authenticate_the_entire_descriptor_before_grading() {
    use miden_core::Felt;

    let fields = vm_security_descriptor(29, 16, 12, 4, 16, 3);
    let (digest, preimage) = opening(&fields);
    let stack: [u64; 4] = digest.into();
    for bound in ["conjectured", "proven"] {
        let source = format!(
            "begin exec.::miden::core::stark::security::compute_{bound}_security_level end"
        );
        let make_test = |record| {
            let mut test = build_test!(source.as_str(), &stack);
            test.advice_inputs = test.advice_inputs.with_map([(digest, record)]);
            test
        };
        make_test(preimage.clone()).execute_for_output().unwrap();
        assert!(build_test!(source.as_str(), &stack).execute_for_output().is_err());

        // A changed field must fail authentication even if it would also fail a shape check.
        for index in 0..preimage.len() {
            let mut changed = preimage.clone();
            changed[index] += Felt::ONE;
            expect_assert_error_code_from_msg!(
                make_test(changed),
                "security parameter commitment mismatch"
            );
        }
        for len in [39, 41] {
            let mut changed = preimage.clone();
            changed.resize(len, Felt::ZERO);
            expect_assert_error_code_from_msg!(
                make_test(changed),
                "invalid security parameter length"
            );
        }
    }
}

/// Requires both MASM estimates of a verifier's descriptor to agree with the native estimator: the
/// conjectured level exactly, and the proven level conservatively and within one bit of native and
/// of the exhaustive reference.
pub(super) fn assert_estimates_match_native(descriptor: &Record, native: &ProofSecurityParameters) {
    let accepted = "the estimator must accept a verifier's descriptor";
    let conjectured = run_estimator(CONJECTURED, descriptor).expect(accepted);
    let proven = run_estimator(PROVEN, descriptor).expect(accepted);
    super::security_proven::assert_matches_native(
        native,
        conjectured,
        proven,
        "verifier descriptor",
    );
}

#[rstest::rstest]
fn blinded_layout_accounts_for_rate_and_deep_mask(#[values(3, 4, 5, 6)] log_blowup: u64) {
    // A single query without grinding exposes the full Q16 rate, including bits lost to rounding
    // the final estimate down to a whole number of bits.
    let mut parameters = native_parameters(&SecurityDescriptor {
        log_blowup,
        num_queries: 1,
        query_pow_bits: 0,
        ..minimal_synthetic_shape()
    });
    parameters.protocol_params.mode = miden_air::vm::config::zk_params().mode;
    let report = parameters.conjectured_security_report();
    let query = report
        .terms()
        .iter()
        .find(|term| term.label == p3_security::budget::report::QUERY_LABEL)
        .unwrap();
    assert_eq!(
        query.bits,
        estimator_constant(&format!("BLINDED_BITS_PER_QUERY_{log_blowup}_FP"))
    );

    for log_max_height in [16, 17, log_height_max(log_blowup).min(28)] {
        let base = SecurityDescriptor {
            log_blowup,
            log_max_height,
            ..minimal_synthetic_shape()
        };
        for shape in [
            // Query binds with both FRI rates and the minimum raw DEEP count of one.
            SecurityDescriptor {
                num_queries: 7,
                query_pow_bits: 0,
                ..base
            },
            // The mask takes the DEEP count from a power of two to the next rounding interval.
            SecurityDescriptor {
                num_deep_terms: 256,
                deep_pow_bits: 0,
                ..base
            },
            // The raw limit still allows a blinded mask as the 8193rd term.
            SecurityDescriptor {
                num_deep_terms: 8192,
                deep_pow_bits: 0,
                ..base
            },
        ] {
            let mut params = native_parameters(&shape);
            let estimate = |params: &ProofSecurityParameters| {
                let level = run_estimator(CONJECTURED, &descriptor(params)).unwrap();
                assert_eq!(level, u64::from(params.conjectured_security_level()));
                level
            };
            let ordinary = estimate(&params);
            params.protocol_params.mode = miden_air::vm::config::zk_params().mode;
            let blinded = estimate(&params);
            assert!(blinded < ordinary);
        }
    }
}

/// Exercises each branch used to compute the query and lookup terms.
///
/// These descriptors are synthetic, but all of them satisfy the estimator's input bounds. Each
/// comment derives the expected result, which is also checked against the native estimator.
#[test]
fn common_security_estimator_wires_each_computed_round() {
    let baseline = SecurityDescriptor {
        log_blowup: 3,
        num_queries: 150,
        query_pow_bits: 31,
        auxiliary_pow_bits: 0,
        composition_pow_bits: 0,
        ood_pow_bits: 0,
        deep_pow_bits: 31,
        folds: FoldingGrinding::uniform(31),
        log_max_height: 6,
        max_message_width: 255,
        num_composed_constraints: 1,
        max_constraint_degree: 0,
        num_deep_terms: 1,
        lookup_fractions_per_row: 1,
        num_lookup_boundary_terms: 0,
    };

    let cases = [
        // floor(7 * 193381 / 65536) + 0 = 20.
        (
            "query",
            SecurityDescriptor {
                num_queries: 7,
                query_pow_bits: 0,
                ..baseline
            },
            20,
        ),
        // A = 257 and R = 0: floor(126 - log2(257) - 6) = 111. At this envelope corner,
        // composition is 113 bits, OOD is 126 - 6 - 4 = 116 bits, DEEP and the query round reach
        // the cap, and height 6 has no fold.
        (
            "lookup at the envelope corner",
            SecurityDescriptor {
                folds: FoldingGrinding::uniform(0),
                num_composed_constraints: 8192,
                max_constraint_degree: 9,
                num_deep_terms: 8192,
                ..baseline
            },
            111,
        ),
        // With 31 bits of auxiliary grinding, lookup reaches the cap. Composition with 8192
        // constraints then binds at 126 + 0 - 13 = 113.
        (
            "composition",
            SecurityDescriptor {
                auxiliary_pow_bits: 31,
                num_composed_constraints: 8192,
                ..baseline
            },
            113,
        ),
        // With composition grinding as well, the OOD round binds. Degree nine has c = 8 quotient
        // chunks and k = bitlen(10) = 4, giving 126 + 0 - 6 - 4 = 116.
        (
            "out-of-domain",
            SecurityDescriptor {
                auxiliary_pow_bits: 31,
                composition_pow_bits: 31,
                num_composed_constraints: 8192,
                max_constraint_degree: 9,
                ..baseline
            },
            116,
        ),
        // OOD grinding raises the OOD round to its 125-bit maximum, one Q16 unit below the cap.
        (
            "out-of-domain maximum",
            SecurityDescriptor {
                auxiliary_pow_bits: 31,
                composition_pow_bits: 31,
                ood_pow_bits: 31,
                ..baseline
            },
            125,
        ),
        // At log height 10 uniform 31-bit grinding leaves every round at 125 bits or more.
        // With [31, 0], the second fold has log height 8 and contributes 123 - 3 - 8 = 112 bits.
        (
            "later low-difficulty fold",
            SecurityDescriptor {
                auxiliary_pow_bits: 31,
                composition_pow_bits: 31,
                ood_pow_bits: 31,
                log_max_height: 10,
                folds: FoldingGrinding::per_round(&[31, 0]).unwrap(),
                ..baseline
            },
            112,
        ),
        (
            "uniform folds at the same height",
            SecurityDescriptor {
                auxiliary_pow_bits: 31,
                composition_pow_bits: 31,
                ood_pow_bits: 31,
                log_max_height: 10,
                ..baseline
            },
            125,
        ),
        // A = 504, b = 1477 + 11 = 1488, R = 1: slack covers the correction,
        // so no borrow is needed and the result is 126 - 9 - 22 = 95.
        (
            "lookup without a borrow",
            SecurityDescriptor {
                log_max_height: 22,
                max_message_width: 16,
                lookup_fractions_per_row: 28,
                num_lookup_boundary_terms: 258,
                ..baseline
            },
            95,
        ),
        // R = 216_110 = 3 * 65536 + 19_502. The 1,488-unit slack cannot cover the
        // remainder, so the result is 126 - 9 - 6 - 3 - 1 = 107.
        (
            "lookup with whole-bit correction and a borrow",
            SecurityDescriptor {
                max_message_width: 16,
                lookup_fractions_per_row: 28,
                num_lookup_boundary_terms: 4096,
                ..baseline
            },
            107,
        ),
        // The largest correction allowed by the envelope, combined with its largest coefficient:
        // A = 65_536 and R = 6_051_072 = 92 * 65_536 + 21_760 at height 6. Since A is a power of
        // two, slack is zero and a borrow is needed: 126 - 16 - 6 - 92 - 1 = 11.
        (
            "lookup at the correction bound",
            SecurityDescriptor {
                max_message_width: 65_534,
                lookup_fractions_per_row: 1,
                num_lookup_boundary_terms: 4096,
                ..baseline
            },
            11,
        ),
    ];

    for (binding_term, descriptor, expected_level) in cases {
        let actual = run_estimator(CONJECTURED, &descriptor.into_record())
            .unwrap_or_else(|err| panic!("{binding_term} wiring probe failed: {err}"));
        assert_eq!(actual, expected_level, "unexpected result for {binding_term}");
        assert_eq!(
            native_level(&descriptor),
            expected_level,
            "{binding_term} probe expectation drifted from the native estimator"
        );
    }
}

/// Check DEEP rounding and grinding on both sides of each power of two and at the term-count
/// limit. Every other round scores higher, so the returned minimum isolates the DEEP term.
#[test]
fn deep_round_matches_native_at_rounding_boundaries() {
    // At height 6 and log blowup 3 with no grinding, the exact 126-bit support gives
    // 126 - 3 - ceil(log2(n)) - 6. Each further unit of log blowup costs one bit.
    for log_blowup in LOG_BLOWUPS {
        for (num_deep_terms, unground_level) in
            [(255, 109), (256, 109), (257, 108), (8191, 104), (8192, 104)]
        {
            for log_max_height in [6, LOG_LDE_SIZE_MAX - log_blowup] {
                // On this shape, lookup scores 117 - h bits. One bit of auxiliary grinding
                // raises it to 118 - h and selects the full estimator. DEEP scores at most 116 - h.
                for (deep_pow_bits, auxiliary_pow_bits) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
                    let descriptor = SecurityDescriptor {
                        log_blowup,
                        num_deep_terms,
                        log_max_height,
                        deep_pow_bits,
                        auxiliary_pow_bits,
                        ..minimal_synthetic_shape()
                    };
                    let expected =
                        unground_level - (log_blowup - 3) - (log_max_height - 6) + deep_pow_bits;
                    let actual = run_estimator(CONJECTURED, &descriptor.into_record())
                        .expect("DEEP probe must execute");
                    assert_eq!(
                        actual, expected,
                        "DEEP mismatch at log blowup {log_blowup}, n={num_deep_terms}, \
                         height={log_max_height}, DEEP={deep_pow_bits}, auxiliary={auxiliary_pow_bits}"
                    );
                    assert_eq!(
                        native_level(&descriptor),
                        expected,
                        "native DEEP expectation drifted"
                    );
                }
            }
        }
    }
}

/// The fold round follows the proof's log blowup. With every other round lifted above it, the
/// single fold of a height-8 trace earns `123 - log_blowup - 8` bits on both the uniform and the
/// explicit path, and both estimates must equal the native one.
#[test]
fn fold_rounds_follow_the_log_blowup() {
    for log_blowup in LOG_BLOWUPS {
        let lifted = SecurityDescriptor {
            log_blowup,
            auxiliary_pow_bits: 31,
            composition_pow_bits: 31,
            ood_pow_bits: 31,
            ..minimal_synthetic_shape()
        };
        let fold = 123 - log_blowup - 8;
        for (round, descriptor, expected) in [
            (
                "uniform fold",
                SecurityDescriptor {
                    log_max_height: 8,
                    folds: FoldingGrinding::uniform(0),
                    ..lifted
                },
                fold,
            ),
            (
                "explicit fold",
                SecurityDescriptor {
                    log_max_height: 8,
                    folds: FoldingGrinding::per_round(&[0]).unwrap(),
                    ..lifted
                },
                fold,
            ),
        ] {
            let actual = run_estimator(CONJECTURED, &descriptor.into_record())
                .unwrap_or_else(|err| panic!("{round} probe failed: {err}"));
            assert_eq!(actual, expected, "{round} at log blowup {log_blowup}");
            assert_eq!(native_level(&descriptor), expected, "native {round} expectation drifted");
        }
    }
}

fn estimator_constant(name: &str) -> u64 {
    let prefix = format!("const {name} = ");
    include_str!("../../asm/stark/security.masm")
        .lines()
        .find_map(|line| line.trim().strip_prefix(&prefix)?.parse().ok())
        .unwrap_or_else(|| panic!("missing estimator constant {name}"))
}

/// The OOD round must agree with the native estimator at every accepted constraint degree. The
/// estimator's closed form k = 2 + [degree >= 3] + [degree >= 6] holds through degree nine, so
/// raising its degree bound without changing k fails here. Auxiliary and composition grinding
/// lift their rounds above the OOD round, and OOD grinding must add to it.
#[test]
fn ood_round_matches_native_at_every_accepted_degree() {
    let max_degree = estimator_constant("MAX_CONSTRAINT_DEGREE");
    for max_constraint_degree in 0..=max_degree {
        let k = 2 + u64::from(max_constraint_degree >= 3) + u64::from(max_constraint_degree >= 6);
        for (log_max_height, ood_pow_bits) in [(6, 0), (29, 0), (29, 5)] {
            let descriptor = SecurityDescriptor {
                auxiliary_pow_bits: 31,
                composition_pow_bits: 31,
                ood_pow_bits,
                max_constraint_degree,
                log_max_height,
                ..minimal_synthetic_shape()
            };
            let expected = 126 + ood_pow_bits - log_max_height - k;
            let actual = run_estimator(CONJECTURED, &descriptor.into_record())
                .expect("OOD probe must execute");
            assert_eq!(
                actual, expected,
                "OOD mismatch at degree {max_constraint_degree}, height {log_max_height}"
            );
            assert_eq!(native_level(&descriptor), expected, "native OOD expectation drifted");
        }
    }
}

/// Checks the conservative lookup approximation on shapes not produced by either verifier.
///
/// For some synthetic shapes, the lower bound on the logarithmic slack is too small to determine
/// whether the native calculation borrows a bit. The first three cases pin examples where
/// MASM returns exactly one bit less. The following grid checks that MASM never returns more than
/// the native estimator and never differs by more than one bit. Every grid point lies inside the
/// estimator envelope; `estimators_reject_descriptors_outside_the_envelope` covers the rest.
#[test]
fn slack_bound_never_overstates_and_loses_at_most_one_bit() {
    let case = |h, width, frac, boundary| SecurityDescriptor {
        log_blowup: 3,
        num_queries: 150,
        query_pow_bits: 31,
        auxiliary_pow_bits: 0,
        composition_pow_bits: 0,
        ood_pow_bits: 0,
        deep_pow_bits: 31,
        folds: FoldingGrinding::uniform(31),
        log_max_height: h,
        max_message_width: width,
        num_composed_constraints: 1,
        max_constraint_degree: 0,
        num_deep_terms: 1,
        lookup_fractions_per_row: frac,
        num_lookup_boundary_terms: boundary,
    };

    for (descriptor, expected) in [
        (case(6, 8, 28, 1000), 110),
        (case(7, 8, 28, 2048), 109),
        (case(8, 8, 28, 4096), 108),
    ] {
        let actual = run_estimator(CONJECTURED, &descriptor.into_record())
            .expect("supported descriptor must execute");
        assert_eq!(actual, expected, "conservative test case changed");
        assert_eq!(
            native_level(&descriptor) - actual,
            1,
            "conservative test case must remain one bit below native"
        );
    }

    for h in [6, 17, 29] {
        for (width, frac) in
            [(255, 1), (16, 28), (18, 317), (30, 2048), (126, 512), (5, 9361), (98, 100)]
        {
            for boundary in [0, 1, 258, 4096] {
                let descriptor = case(h, width, frac, boundary);
                let actual =
                    run_estimator(CONJECTURED, &descriptor.into_record()).unwrap_or_else(|err| {
                        panic!(
                            "band case h={h} width={width} frac={frac} boundary={boundary}: {err}"
                        )
                    });
                let native = native_level(&descriptor);
                assert!(
                    actual <= native,
                    "estimator overstates security at h={h} width={width} frac={frac} \
                     boundary={boundary}: {actual} > {native}"
                );
                assert!(
                    native - actual <= 1,
                    "estimator drifts more than one bit at h={h} width={width} frac={frac} \
                     boundary={boundary}: {actual} vs {native}"
                );
            }
        }
    }
}

/// How an estimator must reject a descriptor: an assertion with this message, or a u32 operation
/// on a value that is not a u32.
#[derive(Clone, Copy, Debug)]
enum Rejection {
    Assertion(&'static str),
    NotU32,
}

impl Rejection {
    fn matches(self, result: &Result<u64, miden_processor::ExecutionError>) -> bool {
        use miden_core::mast::error_code_from_msg;
        use miden_processor::{ProcessorError, operation::OperationError};

        let Err(error) = result else {
            return false;
        };
        let ProcessorError::Operation(err) = error.kind() else {
            return false;
        };
        match (self, err) {
            (
                Self::Assertion(message),
                OperationError::FailedAssertion { err_code, .. }
                | OperationError::U32AssertionFailed { err_code, .. },
            ) => *err_code == error_code_from_msg(message),
            (Self::NotU32, OperationError::NotU32Values { .. }) => true,
            _ => false,
        }
    }
}

/// Both estimators must reject every descriptor outside the envelope that their bounds rely on,
/// each at the check that owns the violated bound.
///
/// The relation, height, and reserved fields and the protocol parameters are checked before
/// the conjectured bound dispatches, so one branch suffices for them. The lookup fields are checked
/// by the lookup round, which both branches reach: the baseline takes
/// `conjectured_with_lookup_deep_query`, and one bit of auxiliary grinding sends the same
/// descriptors through `conjectured_with_all_rounds`.
///
/// `protocol_params::validate` owns the protocol encoding rules, and the
/// `load_proof_parameters` tests check each rule with its message, so one case here shows that
/// both estimators apply them. `security_proven` checks at every height that an explicit schedule
/// must cover the proof's folds.
#[test]
fn estimators_reject_descriptors_outside_the_envelope() {
    use Rejection::{Assertion, NotU32};

    let baseline = SecurityDescriptor {
        log_blowup: 3,
        num_queries: 27,
        query_pow_bits: 17,
        auxiliary_pow_bits: 0,
        composition_pow_bits: 0,
        ood_pow_bits: 0,
        deep_pow_bits: 12,
        folds: FoldingGrinding::uniform(4),
        log_max_height: 22,
        max_message_width: 16,
        num_composed_constraints: 427,
        max_constraint_degree: 9,
        num_deep_terms: 138,
        lookup_fractions_per_row: 28,
        num_lookup_boundary_terms: 258,
    };
    let outside = |descriptor: SecurityDescriptor, change: fn(&mut SecurityDescriptor)| {
        let mut descriptor = descriptor;
        change(&mut descriptor);
        descriptor.into_record()
    };
    let with_field = |descriptor: SecurityDescriptor, field: usize, value: u64| {
        let mut stack = descriptor.into_record();
        stack[field] = value;
        stack
    };

    let mut cases = vec![
        (
            "query count".to_string(),
            outside(baseline, |d| d.num_queries = 151),
            Assertion("query count exceeds verifier limit"),
        ),
        (
            "trace height floor".to_string(),
            outside(baseline, |d| d.log_max_height = ESTIMATOR_LOG_HEIGHT_MIN - 1),
            Assertion("log trace height below the estimator envelope"),
        ),
        (
            "trace height ceiling".to_string(),
            outside(baseline, |d| d.log_max_height = 30),
            Assertion("log trace height exceeds the estimator envelope"),
        ),
        (
            "constraint degree".to_string(),
            outside(baseline, |d| d.max_constraint_degree = u64::from(MAX_CONSTRAINT_DEGREE) + 1),
            Assertion("max_constraint_degree exceeds the estimator envelope"),
        ),
        (
            "zero composed constraints".to_string(),
            outside(baseline, |d| d.num_composed_constraints = 0),
            Assertion("num_composed_constraints must be positive"),
        ),
        (
            "composed constraints ceiling".to_string(),
            outside(baseline, |d| {
                d.num_composed_constraints = u64::from(MAX_COMPOSED_CONSTRAINTS) + 1
            }),
            Assertion("num_composed_constraints exceeds the estimator envelope"),
        ),
        (
            "zero DEEP terms".to_string(),
            outside(baseline, |d| d.num_deep_terms = 0),
            Assertion("num_deep_terms must be positive"),
        ),
        (
            "DEEP terms ceiling".to_string(),
            outside(baseline, |d| d.num_deep_terms = u64::from(MAX_DEEP_TERMS) + 1),
            Assertion("num_deep_terms exceeds the estimator envelope"),
        ),
    ];
    // The estimators grade every log blowup that the shared decoder admits, and no other.
    for log_blowup in [LOG_BLOWUPS.start() - 1, LOG_BLOWUPS.end() + 1] {
        cases.push((
            format!("log blowup {log_blowup}"),
            SecurityDescriptor { log_blowup, ..baseline }.into_record(),
            Assertion("unsupported recursive verification blowup"),
        ));
    }
    // Above log blowup 3, the LDE bound caps the height below the common height bound.
    for log_blowup in LOG_BLOWUPS.skip(1) {
        let log_max_height = LOG_LDE_SIZE_MAX - log_blowup + 1;
        cases.push((
            format!("log height {log_max_height} at log blowup {log_blowup}"),
            SecurityDescriptor { log_blowup, log_max_height, ..baseline }.into_record(),
            Assertion("log LDE height exceeds the estimator envelope"),
        ));
    }
    for layout in [1, 3, 2 + (1 << 32)] {
        cases.push((
            format!("layout tag {layout}"),
            with_field(baseline, 23, layout),
            Assertion("unsupported security descriptor layout"),
        ));
    }
    for (field, value, message) in [
        (26, 29, "blinded log trace height exceeds the estimator envelope"),
        (36, 0, "num_deep_terms must be positive"),
        (36, 8193, "num_deep_terms exceeds the estimator envelope"),
    ] {
        let mut stack = with_field(baseline, 23, 2);
        stack[24..26].copy_from_slice(&[16, 4]);
        stack[field] = value;
        cases.push((format!("blinded field {field} = {value}"), stack, Assertion(message)));
    }
    // Recompute the digest for each malformed record so these reach validation.
    for (offset, value, message) in [
        (1, 3, "invalid recursive folding arity"),
        (2, 8, "invalid recursive final degree"),
        (10, 2, "invalid FRI schedule flag"),
        (10, 1, "invalid uniform folding difficulty"),
        (11, 12, "invalid FRI schedule length"),
        (22, 1, "unused FRI fold slots must be zero"),
        (24, 16, "invalid extra final coefficients"),
        (25, 4, "invalid salt width"),
        (27, 0, "unsupported estimator hash function"),
        (28, 0, "unsupported estimator field size"),
        (29, 0, "unsupported estimator collision resistance"),
        (30, 1, "unsupported number of OOD points"),
        (34, 0, "unsupported number of quotient chunks"),
        (34, 9, "unsupported number of quotient chunks"),
        (33, 1, "unsupported number of quotient chunks"),
        (34, 4, "unsupported number of quotient chunks"),
        (35, 1, "unsupported maximum combination"),
        (39, 1, "reserved descriptor fields must be zero"),
    ] {
        cases.push((
            format!("field {offset} = {value}"),
            with_field(baseline, offset, value),
            Assertion(message),
        ));
    }
    // The composed-constraint, degree, DEEP-term, and height fields.
    for field in [32, 33, 36, 26] {
        cases.push((
            format!("non-u32 field {field}"),
            with_field(baseline, field, 1 << 32),
            NotU32,
        ));
    }

    for auxiliary_pow_bits in [0, 1] {
        let base = SecurityDescriptor { auxiliary_pow_bits, ..baseline };
        let branch = |bound: &str| format!("{bound} with {auxiliary_pow_bits} auxiliary bits");
        cases.extend([
            (
                branch("boundary terms"),
                outside(base, |d| d.num_lookup_boundary_terms = 4097),
                Assertion("boundary terms exceed the estimator envelope"),
            ),
            (
                branch("lookup coefficient floor"),
                outside(base, |d| (d.max_message_width, d.lookup_fractions_per_row) = (254, 1)),
                Assertion("lookup coefficient below the estimator envelope"),
            ),
            (
                branch("zero lookup coefficient"),
                outside(base, |d| d.lookup_fractions_per_row = 0),
                Assertion("lookup coefficient below the estimator envelope"),
            ),
            (
                branch("lookup message-width factor"),
                outside(base, |d| (d.max_message_width, d.lookup_fractions_per_row) = (65535, 1)),
                Assertion("lookup message width exceeds the estimator envelope"),
            ),
            (
                branch("lookup fractions factor"),
                outside(base, |d| d.lookup_fractions_per_row = 65537),
                Assertion("lookup fractions exceed the estimator envelope"),
            ),
            (
                branch("lookup coefficient product"),
                outside(base, |d| (d.max_message_width, d.lookup_fractions_per_row) = (254, 257)),
                Assertion("lookup coefficient exceeds the estimator envelope"),
            ),
            // Each factor is within its own bound, and their product is 2^32.
            (
                branch("lookup coefficient above u32"),
                outside(base, |d| {
                    (d.max_message_width, d.lookup_fractions_per_row) = (65534, 65536)
                }),
                NotU32,
            ),
            (
                branch("non-u32 message width"),
                with_field(base, 37, 1 << 32),
                Assertion("max_message_width must be a u32"),
            ),
            (branch("non-u32 boundary terms"), with_field(base, 31, 1 << 32), NotU32),
            (branch("non-u32 lookup fractions"), with_field(base, 38, 1 << 32), NotU32),
        ]);
    }

    for estimator in [CONJECTURED, PROVEN] {
        for auxiliary_pow_bits in [0, 1] {
            let base = SecurityDescriptor { auxiliary_pow_bits, ..baseline }.into_record();
            assert!(
                run_estimator(estimator, &base).is_ok(),
                "{estimator} must accept the baseline with {auxiliary_pow_bits} auxiliary bits"
            );
        }
        for (bound, descriptor, rejection) in &cases {
            let result = run_estimator(estimator, descriptor);
            assert!(
                rejection.matches(&result),
                "{estimator} must reject the {bound} with {rejection:?}: {result:?}"
            );
        }
    }
}

/// Locals are word-aligned. Moving the frame by a word exercises both offsets of the
/// eight-felt-aligned opening, including the proven estimator's arithmetic scratch.
#[test]
fn estimator_openings_preserve_adjacent_caller_locals() {
    let record = vm_security_descriptor(27, 17, 12, 4, 16, 0);
    for estimator in [CONJECTURED, PROVEN] {
        let expected = run_estimator(estimator, &record).unwrap();
        for locals in [4, 8] {
            let source = format!(
                "use miden::core::stark::security
                @locals({locals})
                proc caller
                    push.73 loc_store.0
                    push.91 loc_store.{last}
                    exec.security::{estimator}
                    loc_load.0 eq.73 assert
                    loc_load.{last} eq.91 assert
                end
                begin exec.caller end",
                last = locals - 1,
            );
            let (output, _) = estimator_test(&source, &record, &[]).execute_for_output().unwrap();
            assert_eq!(output.stack[0].as_canonical_u64(), expected);
        }
    }
}

#[test]
fn common_security_estimator_preserves_the_caller_stack() {
    use miden_core::Felt;
    use miden_vm_stark::security;

    let descriptor = vm_security_descriptor(27, 17, 12, 4, 22, 255);
    let caller_values = [91_001, 91_002, 91_003, 91_004];

    let source = "
        use miden::core::stark::security
        begin
            exec.security::compute_conjectured_security_level
        end
    ";
    let expected_level =
        u64::from(security::testing::conjectured_security_level(27, 17, 12, 4, 22, 255));
    let mut expected = vec![expected_level];
    expected.extend(caller_values);
    let claim = estimator_test(source, &descriptor, &caller_values)
        .execute()
        .expect("the estimator must execute");
    let actual: Vec<u64> = claim
        .stack_outputs()
        .get_num_elements(expected.len())
        .iter()
        .map(Felt::as_canonical_u64)
        .collect();
    assert_eq!(actual, expected, "the estimator changed caller-owned stack values");
}

/// Q16 lookup-boundary correction, mirroring `lookup_boundary_correction` in the estimator.
/// Used to place synthetic descriptors provably inside the envelope before executing them.
fn correction_fp(boundary: u64, frac: u64, h: u64) -> u64 {
    if boundary == 0 {
        return 0;
    }
    (boundary * miden_stark::security::LOG2_E).div_ceil(frac).div_ceil(1 << h)
}

/// Checks requirements shared by the MVM and PVM descriptors.
///
/// The verifier-specific drift tests check each AIR shape against the estimator's bounds. This
/// test checks that the largest intermediate values fit in u32 and that the lookup subtraction
/// remains valid for both deployed shapes.
#[test]
fn recursive_verifier_ranges_fit_security_estimator_envelope() {
    use miden_air::vm::security as vm;
    use miden_air_definitions::{
        precompiles::primitives::byte_pair_lut::LOG_TRACE_HEIGHT,
        vm::trace::and8_lookup::LOG_AND8_LOOKUP_TRACE_HEIGHT,
    };
    use miden_precompiles_stark::setup::security as pvm;
    use miden_stark::security::{
        EIDOS_CHALLENGE_SAMPLE_BITS, FIXED_POINT_FRACTIONAL_BITS, LOG2_E, bits_per_query,
    };

    assert_eq!(MVM_LOG_HEIGHT_MIN, u64::from(LOG_AND8_LOOKUP_TRACE_HEIGHT));
    assert_eq!(PVM_LOG_HEIGHT_MIN, u64::from(LOG_TRACE_HEIGHT));
    let max_bits_per_query = bits_per_query(*LOG_BLOWUPS.end() as u32);

    // u32 extremes of the estimator's arithmetic over its asserted envelope: the query product at
    // 150 queries and the largest log blowup, the correction numerator at 4,096 boundary terms,
    // and the two slack products at the largest gap a 65,536-bounded coefficient allows
    // (g < 32,768, t1 < LOG2_E / 2).
    let u32_max = u64::from(u32::MAX);
    assert!(NUM_QUERIES_MAX * max_bits_per_query <= u32_max);
    assert!(4_096 * LOG2_E <= u32_max);
    assert!(LOG2_E * 32_767 <= u32_max);
    assert!((LOG2_E / 2) * 32_767 <= u32_max);

    // A deliberately conservative check combines the maximum accepted height with the largest
    // correction, which occurs at the minimum accepted height. No reachable proof can have both
    // effects at once, so this lower-bounds the lookup base for each deployed relation.
    for (name, width, frac, boundary, h_min) in [
        (
            "MVM",
            u64::from(vm::LOOKUP_SHAPE.max_message_width),
            u64::from(vm::LOOKUP_SHAPE.fractions_per_row),
            u64::from(vm::FIXED_LOOKUP_ERROR_TERMS)
                + miden_core::program::KernelDescriptor::MAX_NUM_PROCEDURES as u64,
            MVM_LOG_HEIGHT_MIN,
        ),
        (
            "PVM",
            u64::from(pvm::testing::LOOKUP_SHAPE.max_message_width),
            u64::from(pvm::testing::LOOKUP_SHAPE.fractions_per_row),
            u64::from(pvm::FIXED_LOOKUP_ERROR_TERMS),
            PVM_LOG_HEIGHT_MIN,
        ),
    ] {
        let coefficient = (width + 2) * frac;
        let q = u64::from(64 - (coefficient - 1).leading_zeros());
        let r_w = correction_fp(boundary, frac, h_min) >> FIXED_POINT_FRACTIONAL_BITS;
        let field_whole_bits = EIDOS_CHALLENGE_SAMPLE_BITS >> FIXED_POINT_FRACTIONAL_BITS;
        let base = field_whole_bits - q - LOG_HEIGHT_MAX - r_w;
        assert!(base >= 1, "{name} lookup base leaves less than one bit for the correction");
    }
}

/// A consumer's acceptance threshold (`u32lt.TARGET assertz` over the estimator's level) must
/// reject a below-target level and accept an at-target one. This exercises the estimator and
/// threshold in isolation; the stark e2e consumer tests apply the same threshold after a real
/// verification but cannot reach the reject arm, because the standard prover does not emit
/// reduced-query proofs.
#[test]
fn security_level_threshold_rejects_below_target() {
    // Same target as the stark e2e consumer program.
    const TARGET: u64 = 96;

    let source = format!(
        "
        use miden::core::stark::security

        begin
            exec.security::compute_conjectured_security_level
            u32lt.{TARGET} assertz
        end
        "
    );

    // The deployed preset at a height below the lookup/query crossover computes to exactly the
    // target: the threshold assert must pass.
    let at = estimator_test(&source, &vm_security_descriptor(27, 17, 12, 4, 18, 0), &[]);
    at.execute_for_output().expect("an at-target level must be accepted");

    // Fewer queries and less grinding computes a level below the target: the threshold assert
    // must fail.
    let below = estimator_test(&source, &vm_security_descriptor(22, 16, 12, 4, 20, 0), &[]);
    assert!(below.execute_for_output().is_err(), "a below-target level must be rejected");

    // The same preset at the maximum supported height falls below the target on the lookup round
    // alone. This is why the computed level cannot be a property of the parameters by themselves.
    let tall = estimator_test(&source, &vm_security_descriptor(27, 17, 12, 4, 29, 0), &[]);
    assert!(tall.execute_for_output().is_err(), "a below-target level must be rejected");
}

#[test]
fn security_estimator_root_matches_procref() {
    use miden_core::Felt;
    use miden_processor::ContextId;

    let source = "
        begin
            procref.::miden::core::stark::security::compute_conjectured_security_level
            mem_storew_le.0 dropw
        end
    ";
    let expected: [u64; 4] = miden_core_lib::CoreLibrary::default()
        .conjectured_security_estimator_root()
        .into();
    let (output, _) = build_test!(source, &[])
        .execute_for_output()
        .expect("the estimator procref must execute");
    let actual = core::array::from_fn(|address| {
        output
            .memory
            .read_element(ContextId::root(), Felt::from_u32(address as u32))
            .expect("the procref word was stored")
            .as_canonical_u64()
    });

    assert_eq!(actual, expected);
}

/// Returns a synthetic shape whose lookup term has the largest value allowed by the estimator.
///
/// The coefficient and height use their lower bounds and there is no boundary correction, giving
/// a 111-bit lookup term. This lets the query term determine the result over as much of its input
/// range as the estimator permits.
fn minimal_synthetic_shape() -> SecurityDescriptor {
    SecurityDescriptor {
        log_blowup: 3,
        num_queries: NUM_QUERIES_MAX,
        query_pow_bits: POW_BITS_MAX,
        auxiliary_pow_bits: 0,
        composition_pow_bits: 0,
        ood_pow_bits: 0,
        deep_pow_bits: POW_BITS_MAX,
        folds: FoldingGrinding::uniform(POW_BITS_MAX as u8),
        log_max_height: 6,
        max_message_width: 255,
        num_composed_constraints: 1,
        max_constraint_degree: 0,
        num_deep_terms: 1,
        lookup_fractions_per_row: 1,
        num_lookup_boundary_terms: 0,
    }
}

/// Compare all 151 query counts and 32 grinding difficulties at each log blowup. The lookup
/// term caps both estimates at 111 bits on this shape.
#[test]
fn synthetic_query_grid_matches_native_exhaustively() {
    for log_blowup in LOG_BLOWUPS {
        let cell = |num_queries, query_pow_bits| {
            native_parameters(&SecurityDescriptor {
                log_blowup,
                num_queries,
                query_pow_bits,
                ..minimal_synthetic_shape()
            })
        };
        let grid = estimator_grid(CONJECTURED, NUM_QUERIES_MAX + 1, POW_BITS_MAX + 1, &cell);
        for (parameters, level) in grid {
            assert_eq!(
                level,
                u64::from(parameters.conjectured_security_level()),
                "synthetic mismatch: {:?}",
                parameters.protocol_params
            );
        }
    }
}

/// The public root getter and the in-VM procedure reference must identify the same estimator.
#[test]
fn proven_security_estimator_root_matches_procref() {
    use miden_core::Felt;
    use miden_processor::ContextId;

    let source = "
        begin
            procref.::miden::core::stark::security::compute_proven_security_level
            mem_storew_le.0 dropw
        end
    ";
    let expected: [u64; 4] = miden_core_lib::proven_security_estimator_root().into();
    let (output, _) = build_test!(source, &[])
        .execute_for_output()
        .expect("the proven estimator procref must execute");
    let actual = core::array::from_fn(|address| {
        output
            .memory
            .read_element(ContextId::root(), Felt::from_u32(address as u32))
            .expect("the procref word was stored")
            .as_canonical_u64()
    });
    assert_eq!(expected, actual);
    assert_ne!(
        miden_core_lib::proven_security_estimator_root(),
        miden_core_lib::conjectured_security_estimator_root(),
    );
}

/// Bound the cost of automatic regime selection and preserve the caller's live stack and memory.
#[test]
fn proven_security_estimator_cycles_and_caller_state() {
    use miden_core::Felt;
    use miden_processor::ContextId;

    let caller_values = [91001, 91002, 91003, 91004];
    // These uniform schedules take the UDR or M-endpoint shortcut. The budgets include the
    // clock reads. The proven matrix covers the full search and explicit fold schedules.
    for (layout, queries, query_pow, deep_pow, folding_pow, height, proven_budget) in [
        (0, 27, 17, 12, 4, 20, 2_175),
        (0, 150, 31, 0, 0, 29, 1_800),
        (0, 27, 17, 12, 4, 6, 2_275),
        (0, 150, 31, 31, 31, 29, 1_800),
        (2, 29, 17, 12, 4, 16, 2_200),
        (2, 29, 17, 12, 4, 6, 2_300),
        (2, 150, 31, 0, 0, 28, 1_800),
    ] {
        let mut inputs =
            vm_security_descriptor(queries, query_pow, deep_pow, folding_pow, height, 255);
        if layout == 2 {
            inputs[23..26].copy_from_slice(&[2, 16, 4]);
        }
        for (estimator, budget) in [(CONJECTURED, 975), (PROVEN, proven_budget)] {
            let source = format!(
                "
                use miden::core::stark::security
                begin
                    push.123456 mem_store.1024
                    clk mem_store.0
                    exec.security::{estimator}
                    clk mem_store.1
                end
            "
            );
            let (output, _) = estimator_test(&source, &inputs, &caller_values)
                .execute_for_output()
                .expect("the security estimator must execute");
            let actual: Vec<u64> =
                output.stack.get_num_elements(5).iter().map(Felt::as_canonical_u64).collect();
            assert_eq!(&actual[1..], &caller_values);
            let read = |address| {
                output
                    .memory
                    .read_element(ContextId::root(), Felt::from_u32(address))
                    .expect("the caller wrote this memory cell")
                    .as_canonical_u64()
            };
            assert_eq!(read(1024), 123456);
            let cycles = read(1) - read(0);
            assert!(cycles < budget, "{estimator} consumed {cycles} cycles at height {height}");
            println!(
                "{estimator}: layout={layout}, h={height}, queries={queries}, pow=({query_pow},{deep_pow},{folding_pow}), level={}, cycles={cycles}",
                actual[0]
            );
        }
    }
}

/// Hardcoded MASM coefficients must be revisited when either recursive protocol changes.
#[test]
fn proven_estimator_protocol_assumptions_match_both_verifiers() {
    let vm = miden_vm_stark::security::security_parameters(
        miden_air::vm::config::default_params(),
        20,
        0,
        vm_metadata::COMMITMENT_ALIGNMENT,
        miden_core::proof::HashFunction::Eidos,
    );
    let pvm = miden_precompiles_stark::setup::security::security_parameters(
        miden_air::precompiles::policy::default_params(),
        20,
        vm_metadata::COMMITMENT_ALIGNMENT,
        miden_core::proof::HashFunction::Eidos,
    );
    for parameters in [vm, pvm] {
        assert!(LOG_BLOWUPS.contains(&u64::from(parameters.protocol_params.log_blowup)));
        assert_eq!(parameters.protocol_params.log_folding_arity, 2);
        assert_eq!(parameters.protocol_params.log_final_degree, 7);
        assert_eq!(parameters.num_ood_points, 2);
        assert_eq!(parameters.air_shape.max_combo, 2);
        assert!(parameters.air_shape.num_quotient_chunks <= 8);
    }
    assert_eq!(miden_stark::security::EIDOS_CHALLENGE_SAMPLE_BITS >> 16, 126);
    assert_eq!(p3_security::proximity::LDR_M_CAP, 1000);
}
