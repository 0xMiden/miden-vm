//! Tests for the common MVM/PVM recursive security estimator.

use miden_air::vm::security as vm_metadata;

use super::{
    EXAMPLE_FIB_SMALL, fib_stack_inputs, generate_recursive_verifier_data, vm_verify_proof_program,
};
use crate::support::security::{
    LOG_HEIGHT_MAX, MVM_LOG_HEIGHT_MIN, NUM_QUERIES_MAX, POW_BITS_MAX, PVM_LOG_HEIGHT_MIN,
    descriptor_entry, estimator_test,
};

#[test]
fn vm_verify_proof_rejects_oversized_num_queries() {
    let mut data = generate_recursive_verifier_data(EXAMPLE_FIB_SMALL, fib_stack_inputs(), None);
    data.proof_stream[0] = NUM_QUERIES_MAX + 1;

    let source = vm_verify_proof_program();
    let test = build_test!(
        source.as_str(),
        &data.initial_stack(),
        data.advice_stack(),
        data.store,
        data.advice_map
    );
    expect_assert_error_code_from_msg!(test, "num_queries must be at most 150");
}

/// The MVM lookup round must agree with the native estimator at every supported trace height and
/// kernel size. Query inputs and DEEP grinding are maximized so lookup determines the returned
/// minimum at every cell. The common query calculation is covered separately over its complete
/// input domain.
#[test]
fn vm_lookup_round_matches_native_exhaustively() {
    use Axis::{Fixed, Inner, Outer};
    use miden_core::program::KernelDescriptor;

    const LOG_HEIGHT_SPAN: u64 = LOG_HEIGHT_MAX - MVM_LOG_HEIGHT_MIN + 1;
    const NUM_KERNEL_PROCEDURES_BOUND: u64 = KernelDescriptor::MAX_NUM_PROCEDURES as u64 + 1;

    vm_sweep(
        LOG_HEIGHT_SPAN,
        NUM_KERNEL_PROCEDURES_BOUND,
        [
            Fixed(NUM_QUERIES_MAX),
            Fixed(POW_BITS_MAX),
            Fixed(POW_BITS_MAX),
            Fixed(0),
            Outer(MVM_LOG_HEIGHT_MIN),
            Inner(0),
        ],
    );
}

/// How one estimator input is supplied across [`vm_sweep`] or [`pvm_sweep`]: held at a constant, or
/// taken from a loop counter shifted by an offset.
#[derive(Copy, Clone)]
enum Axis {
    Fixed(u64),
    Inner(u64),
    Outer(u64),
}

impl Axis {
    /// MASM that pushes this input, given how deep the two loop counters currently sit.
    fn push(self, inner_depth: usize) -> String {
        match self {
            Self::Fixed(value) => format!("push.{value}"),
            Self::Inner(0) => format!("dup.{inner_depth}"),
            Self::Inner(offset) => format!("dup.{inner_depth} add.{offset}"),
            Self::Outer(0) => format!("dup.{}", inner_depth + 1),
            Self::Outer(offset) => format!("dup.{} add.{offset}", inner_depth + 1),
        }
    }

    /// The value this input takes at a given grid cell.
    fn value(self, outer: u64, inner: u64) -> u32 {
        let raw = match self {
            Self::Fixed(value) => value,
            Self::Inner(offset) => inner + offset,
            Self::Outer(offset) => outer + offset,
        };
        raw as u32
    }
}

fn run_sweep_grid(adapter: &str, push_args: &str, outer_bound: u64, inner_bound: u64) -> Vec<u64> {
    use miden_core::Felt;
    use miden_processor::ContextId;

    let source = format!(
        "
        use miden::core::stark::security
        use miden::core::stark::security_descriptor
        use {{
            SECURITY_DESCRIPTOR_PTR, LOG_BLOWUP_PTR, AUXILIARY_POW_BITS_PTR,
            NUM_COMPOSED_CONSTRAINTS_PTR, NUM_LOOKUP_BOUNDARY_TERMS_PTR,
        }} from miden::core::stark::constants

        # Reuse a fresh, zero-initialized ordinary descriptor across the grid.
        # The schedule, slack and remaining grinding fields stay zero throughout.
        proc estimate
            {adapter}
            mem_store.AUXILIARY_POW_BITS_PTR
            mem_storew_le.NUM_COMPOSED_CONSTRAINTS_PTR dropw
            push.0 movdn.3 mem_storew_le.NUM_LOOKUP_BOUNDARY_TERMS_PTR dropw
            mem_storew_le.SECURITY_DESCRIPTOR_PTR dropw
            push.SECURITY_DESCRIPTOR_PTR exec.security_descriptor::commit
            exec.security::compute_conjectured_security_level
        end

        begin
            push.0.4.7.3 mem_storew_le.LOG_BLOWUP_PTR dropw
            push.0
            dup push.{outer_bound} u32lt
            while.true
                push.0
                dup push.{inner_bound} u32lt
                while.true
                    {push_args}
                    exec.estimate
                    dup.2 push.{inner_bound} mul dup.2 add
                    mem_store
                    add.1
                    dup push.{inner_bound} u32lt
                end
                drop
                add.1
                dup push.{outer_bound} u32lt
            end
            drop
        end
        "
    );

    let (output, _) = build_test!(source.as_str(), &[])
        .execute_for_output()
        .expect("estimator sweep execution failed");
    let ctx = ContextId::root();

    (0..outer_bound * inner_bound)
        .map(|address| {
            output
                .memory
                .read_element(ctx, Felt::new_unchecked(address))
                .expect("every swept address is written")
                .as_canonical_u64()
        })
        .collect()
}

/// Runs the estimator over an `outer_bound` by `inner_bound` grid in one VM execution and checks
/// every cell against the native implementation.
///
/// `axes` supplies the procedure's six inputs in call order. They are pushed deepest-first, so
/// each push sinks the loop counters one slot further and the `dup` depths shift accordingly.
fn vm_sweep(outer_bound: u64, inner_bound: u64, axes: [Axis; 6]) {
    use miden_vm_stark::security;

    let push_args = (0..6)
        .rev()
        .map(|position| axes[position].push(5 - position))
        .collect::<Vec<_>>()
        .join(" ");

    let adapter = format!(
        "
            movup.5 add.{core_boundary_terms}
            movup.5 swap
            push.{fractions_per_row} swap
            push.{max_message_width}
            push.{num_deep_terms}
            push.{max_constraint_degree}
            push.{num_composed_constraints}
            push.{lookup_pow_bits}
        ",
        lookup_pow_bits = vm_metadata::LOOKUP_POW_BITS,
        max_message_width = vm_metadata::LOOKUP_SHAPE.max_message_width,
        num_composed_constraints = vm_metadata::AIR_SHAPE.num_composed_constraints,
        max_constraint_degree = vm_metadata::AIR_SHAPE.max_constraint_degree,
        num_deep_terms = vm_metadata::AIR_SHAPE.num_deep_terms.unwrap(),
        fractions_per_row = vm_metadata::LOOKUP_SHAPE.fractions_per_row,
        core_boundary_terms = vm_metadata::FIXED_LOOKUP_ERROR_TERMS,
    );
    let levels = run_sweep_grid(&adapter, &push_args, outer_bound, inner_bound);
    for outer in 0..outer_bound {
        for inner in 0..inner_bound {
            let masm = levels[(outer * inner_bound + inner) as usize];
            let native = u64::from(security::testing::conjectured_security_level(
                axes[0].value(outer, inner),
                axes[1].value(outer, inner),
                axes[2].value(outer, inner),
                u8::try_from(axes[3].value(outer, inner)).expect("fold difficulty fits in u8"),
                axes[4].value(outer, inner),
                axes[5].value(outer, inner),
            ));
            assert_eq!(
                masm,
                native,
                "mismatch at inputs {:?}",
                axes.map(|axis| axis.value(outer, inner))
            );
        }
    }
}

/// Raw estimator inputs for boundary tests, including invalid values that the checked
/// native descriptor cannot represent.
#[derive(Copy, Clone)]
struct SecurityDescriptor {
    lookup_pow_bits: u64,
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
    folding_pow_bits: u64,
}

impl SecurityDescriptor {
    fn from_stack(fields: [u64; 12]) -> Self {
        Self {
            lookup_pow_bits: fields[0],
            num_composed_constraints: fields[1],
            max_constraint_degree: fields[2],
            num_deep_terms: fields[3],
            max_message_width: fields[4],
            num_lookup_boundary_terms: fields[5],
            lookup_fractions_per_row: fields[6],
            log_max_height: fields[7],
            num_queries: fields[8],
            query_pow_bits: fields[9],
            deep_pow_bits: fields[10],
            folding_pow_bits: fields[11],
        }
    }

    fn into_stack(self) -> [u64; 12] {
        [
            self.lookup_pow_bits,
            self.num_composed_constraints,
            self.max_constraint_degree,
            self.num_deep_terms,
            self.max_message_width,
            self.num_lookup_boundary_terms,
            self.lookup_fractions_per_row,
            self.log_max_height,
            self.num_queries,
            self.query_pow_bits,
            self.deep_pow_bits,
            self.folding_pow_bits,
        ]
    }
}

fn vm_security_descriptor(
    num_queries: u32,
    query_pow_bits: u32,
    deep_pow_bits: u32,
    folding_pow_bits: u32,
    log_max_height: u32,
    num_kernel_procedures: u32,
) -> [u64; 12] {
    SecurityDescriptor {
        num_queries: u64::from(num_queries),
        query_pow_bits: u64::from(query_pow_bits),
        lookup_pow_bits: u64::from(vm_metadata::LOOKUP_POW_BITS),
        deep_pow_bits: u64::from(deep_pow_bits),
        folding_pow_bits: u64::from(folding_pow_bits),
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
    .into_stack()
}

/// Computes the native whole-bit level for a synthetic descriptor.
///
/// The MVM constructor supplies the shared PCS, field, and commitment settings. Every value carried
/// by the descriptor is then replaced with the synthetic test value.
fn native_level(descriptor: &SecurityDescriptor) -> u64 {
    native_level_for_layout(descriptor, false)
}

fn native_level_for_layout(descriptor: &SecurityDescriptor, blinded: bool) -> u64 {
    use miden_air::vm::config;
    use miden_vm_stark::security;

    let pcs = if blinded {
        config::zk_pcs_params()
    } else {
        config::pcs_params()
    };
    let mut params = security::proof_security_parameters(
        &pcs,
        &config::grinding(),
        descriptor.log_max_height as u32,
        0,
        vm_metadata::COMMITMENT_ALIGNMENT,
        miden_core::proof::HashFunction::Eidos,
    );
    params.protocol_params.num_queries = descriptor.num_queries as u32;
    params.protocol_params.query_pow_bits = descriptor.query_pow_bits as u32;
    params.protocol_params.lookup_pow_bits = descriptor.lookup_pow_bits as u32;
    params.protocol_params.deep_pow_bits = descriptor.deep_pow_bits as u32;
    params.protocol_params.folding_grinding = miden_stark::grinding::FoldingGrinding::uniform(
        u8::try_from(descriptor.folding_pow_bits).expect("fold difficulty fits in u8"),
    );
    params.air_shape.num_composed_constraints = descriptor.num_composed_constraints as u32;
    params.air_shape.max_constraint_degree = descriptor.max_constraint_degree as u32;
    params.air_shape.num_deep_terms = Some(descriptor.num_deep_terms as u32);
    params.air_shape.lookup = Some(security::LookupShape {
        fractions_per_row: descriptor.lookup_fractions_per_row as u32,
        max_message_width: descriptor.max_message_width as u32,
    });
    params.num_lookup_boundary_terms = descriptor.num_lookup_boundary_terms as u32;
    u64::from(params.conjectured_security_report().security_level())
}

fn run_estimator(descriptor: SecurityDescriptor) -> Result<u64, miden_processor::ExecutionError> {
    run_estimator_for_layout(descriptor, 0)
}

fn run_estimator_for_layout(
    descriptor: SecurityDescriptor,
    layout: u64,
) -> Result<u64, miden_processor::ExecutionError> {
    let source = "
        use miden::core::stark::security
        begin
            exec.security::compute_conjectured_security_level
        end
    ";
    estimator_test(source, descriptor.into_stack(), layout, &[])
        .execute_for_output()
        .map(|(output, _)| output.stack.get_num_elements(1)[0].as_canonical_u64())
}

#[test]
fn descriptor_round_trip_preserves_the_variable_schedule_and_slack() {
    use miden_core::{Felt, chiplets::hasher, program::domain::SECURITY_DESCRIPTOR};

    use crate::helpers::{masm_store_felts, read_memory_felt, read_memory_word};

    // The codec can carry an explicit schedule even while the estimators require uniform
    // grinding. Exercise both sides of the block boundary and the final slot for the salt width.
    for (n, layout) in [(0, 0), (0, 2), (2, 2), (3, 2), (4, 2), (11, 0), (10, 2)] {
        let fields = vm_security_descriptor(29, 16, 12, 0, 16, 3);
        let (_, mut record) = descriptor_entry(fields, layout);
        record[7] = Felt::from_u8(1);
        record[11] = Felt::from_u8(n as u8);
        // Move both blinded parameters past the new schedule.
        if layout == 2 {
            record.copy_within(12..14, 12 + n);
        }
        for (round, entry) in record[12..12 + n].iter_mut().enumerate() {
            *entry = Felt::from_u8(1 + round as u8);
        }
        let source = format!(
            "
            use miden::core::stark::security_descriptor
            begin
                {}
                push.123 mem_store.63 push.456 mem_store.96
                push.0 exec.security_descriptor::commit
                mem_storew_le.32
                push.64 movdn.4 exec.security_descriptor::open
            end
            ",
            masm_store_felts(&record, 0)
        );
        let (output, _) = build_test!(source.as_str(), &[]).execute_for_output().unwrap();
        assert_eq!(
            read_memory_word(&output, 32),
            hasher::hash_elements_in_domain(&record, SECURITY_DESCRIPTOR),
        );
        for (i, &felt) in record.iter().enumerate() {
            assert_eq!(read_memory_felt(&output, 64 + i as u32), felt);
        }
        assert_eq!(read_memory_felt(&output, 63), Felt::from_u32(123));
        assert_eq!(read_memory_felt(&output, 96), Felt::from_u32(456));
    }
}

#[test]
fn estimator_authenticates_the_entire_descriptor_before_grading() {
    use miden_core::Felt;

    let fields = vm_security_descriptor(29, 16, 12, 4, 16, 3);
    let (digest, mut preimage) = descriptor_entry(fields, 2);
    let stack: [u64; 4] = digest.into();
    let source =
        "begin exec.::miden::core::stark::security::compute_conjectured_security_level end";
    let make_test = |preimage| {
        let mut test = build_test!(source, &stack);
        test.advice_inputs = test.advice_inputs.with_map([(digest, preimage)]);
        test
    };
    let (output, _) = make_test(preimage.clone()).execute_for_output().unwrap();
    assert_eq!(
        output.stack.get_num_elements(1)[0].as_canonical_u64(),
        native_level_for_layout(&SecurityDescriptor::from_stack(fields), true),
    );

    // Every cell is committed, including the unused schedule suffix.
    for index in 0..preimage.len() {
        let mut changed = preimage.clone();
        changed[index] += Felt::ONE;
        expect_assert_error_code_from_msg!(
            make_test(changed),
            "security descriptor commitment mismatch"
        );
    }
    preimage.pop();
    expect_assert_error_code_from_msg!(make_test(preimage), "invalid security descriptor length");
}

#[test]
fn estimators_reject_unsupported_grinding_modes_even_with_a_matching_digest() {
    use miden_core::{Felt, chiplets::hasher, program::domain::SECURITY_DESCRIPTOR};

    let fields = vm_security_descriptor(29, 16, 12, 4, 16, 3);
    let (_, record) = descriptor_entry(fields, 0);
    // An explicit schedule is a different mode even when its length is zero.
    for (index, message) in [
        (7, "explicit fold schedules are unsupported"),
        (8, "lookup grinding must be zero"),
        (9, "constraint composition grinding must be zero"),
        (10, "OOD grinding must be zero"),
    ] {
        let mut changed = record.clone();
        changed[index] += Felt::ONE;
        let digest = hasher::hash_elements_in_domain(&changed, SECURITY_DESCRIPTOR);
        let stack: [u64; 4] = digest.into();
        for bound in ["conjectured", "proven"] {
            let source = format!(
                "begin exec.::miden::core::stark::security::compute_{bound}_security_level end"
            );
            let mut test = build_test!(source.as_str(), &stack);
            test.advice_inputs = test.advice_inputs.with_map([(digest, changed.clone())]);
            expect_assert_error_code_from_msg!(test, message);
        }
    }
}

#[test]
fn blinded_layout_accounts_for_rate_and_deep_mask() {
    let base = SecurityDescriptor {
        log_max_height: 16,
        ..minimal_synthetic_shape()
    };
    for height in [16, 17, 28] {
        for descriptor in [
            // Query binds with both FRI rates.
            SecurityDescriptor {
                num_queries: 7,
                query_pow_bits: 0,
                log_max_height: height,
                ..base
            },
            // The mask takes the DEEP count from a power of two to the next rounding interval.
            SecurityDescriptor {
                num_deep_terms: 256,
                deep_pow_bits: 0,
                log_max_height: height,
                ..base
            },
        ] {
            let ordinary = run_estimator_for_layout(descriptor, 0).unwrap();
            let blinded = run_estimator_for_layout(descriptor, 2).unwrap();
            assert_eq!(ordinary, native_level_for_layout(&descriptor, false));
            assert_eq!(blinded, native_level_for_layout(&descriptor, true));
            assert!(blinded < ordinary);
        }
    }
}

#[test]
fn proven_estimator_checks_layout_and_blinded_height() {
    let source = "
        use miden::core::stark::security
        begin
            exec.security::compute_proven_security_level
        end
    ";
    for (layout, height, message) in [
        (1, 16, "unsupported security descriptor layout"),
        (2, 29, "blinded log trace height exceeds the estimator envelope"),
    ] {
        let fields = vm_security_descriptor(29, 17, 12, 4, height, 0);
        let test = estimator_test(source, fields, layout, &[]);
        expect_assert_error_code_from_msg!(test, message);
    }
}

/// Exercises each branch used to compute the query and lookup terms.
///
/// These descriptors are synthetic, but all of them satisfy the estimator's input bounds. Each
/// comment derives the expected result, which is also checked against the native estimator. The
/// tests for the input bounds and native dominance calculation cover the four terms omitted by the
/// MASM procedure.
#[test]
fn common_security_estimator_wires_each_computed_round() {
    let baseline = SecurityDescriptor {
        num_queries: 150,
        query_pow_bits: 31,
        lookup_pow_bits: 0,
        deep_pow_bits: 31,
        folding_pow_bits: 31,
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
        // composition is 113 bits, DEEP exceeds it, OOD exceeds 116 bits, and folding exceeds
        // 114 bits.
        (
            "dominated-round envelope corner",
            SecurityDescriptor {
                folding_pow_bits: 0,
                num_composed_constraints: 8192,
                max_constraint_degree: 9,
                num_deep_terms: 8192,
                ..baseline
            },
            111,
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
        let actual = run_estimator(descriptor)
            .unwrap_or_else(|err| panic!("{binding_term} wiring probe failed: {err}"));
        assert_eq!(actual, expected_level, "unexpected result for {binding_term}");
        assert_eq!(
            native_level(&descriptor),
            expected_level,
            "{binding_term} probe expectation drifted from the native estimator"
        );
    }
}

/// DEEP must determine the returned minimum on both sides of a power-of-two boundary and at
/// the term-count ceiling. Lookup is 117 - height bits on this shape, strictly above every probe;
/// query and the omitted rounds are also higher. Grinding must add to the DEEP result.
#[test]
fn deep_round_matches_native_at_rounding_boundaries() {
    // At height 6 with no grinding, the exact 126-bit support gives
    // 123 - ceil(log2(n)) - 6.
    for (num_deep_terms, unground_level) in
        [(255, 109), (256, 109), (257, 108), (8191, 104), (8192, 104)]
    {
        for log_max_height in [6, 29] {
            for deep_pow_bits in [0, 1] {
                let descriptor = SecurityDescriptor {
                    num_deep_terms,
                    log_max_height,
                    deep_pow_bits,
                    ..minimal_synthetic_shape()
                };
                let expected = unground_level - (log_max_height - 6) + deep_pow_bits;
                let actual = run_estimator(descriptor).expect("DEEP probe must execute");
                assert_eq!(
                    actual, expected,
                    "DEEP mismatch at n={num_deep_terms}, height={log_max_height}, grinding={deep_pow_bits}"
                );
                assert_eq!(native_level(&descriptor), expected, "native DEEP expectation drifted");
            }
        }
    }
}

/// Checks the conservative lookup approximation on shapes not produced by either verifier.
///
/// For some synthetic shapes, the lower bound on the logarithmic slack is too small to determine
/// whether the native calculation borrows a bit. The first three cases pin examples where
/// MASM returns exactly one bit less. The following grid checks that MASM never returns more than
/// the native estimator and never differs by more than one bit. Each grid point is checked against
/// the estimator's `base >= 1` requirement before execution. Unsupported inputs are tested
/// separately by `estimator_envelope_violations_trap`.
#[test]
fn slack_bound_never_overstates_and_loses_at_most_one_bit() {
    let case = |h, width, frac, boundary| SecurityDescriptor {
        num_queries: 150,
        query_pow_bits: 31,
        lookup_pow_bits: 0,
        deep_pow_bits: 31,
        folding_pow_bits: 31,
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
        let actual = run_estimator(descriptor).expect("supported descriptor must execute");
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
                let coefficient = (width + 2) * frac;
                let q = u64::from(64 - (coefficient - 1).leading_zeros());
                let r_w = correction_fp(boundary, frac, h) >> 16;
                assert!(
                    126 - q - h > r_w,
                    "grid design error: h={h} width={width} frac={frac} boundary={boundary} is \
                     outside the estimator envelope"
                );
                let actual = run_estimator(descriptor).unwrap_or_else(|err| {
                    panic!("band case h={h} width={width} frac={frac} boundary={boundary}: {err}")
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

/// Checks that each unsupported-input condition is rejected.
///
/// The arithmetic and the proof that four native terms may be omitted both rely on these bounds.
/// Returning a level outside them would make one of those arguments invalid.
#[test]
fn estimator_envelope_violations_trap() {
    let baseline = SecurityDescriptor {
        num_queries: 27,
        query_pow_bits: 17,
        lookup_pow_bits: 0,
        deep_pow_bits: 12,
        folding_pow_bits: 4,
        log_max_height: 22,
        max_message_width: 16,
        num_composed_constraints: 427,
        max_constraint_degree: 9,
        num_deep_terms: 138,
        lookup_fractions_per_row: 28,
        num_lookup_boundary_terms: 258,
    };
    assert!(run_estimator(baseline).is_ok(), "the baseline must be accepted");
    assert!(run_estimator_for_layout(baseline, 1).is_err(), "unsupported layout must trap");

    let cases = [
        ("lookup grinding", SecurityDescriptor { lookup_pow_bits: 1, ..baseline }),
        ("query count", SecurityDescriptor { num_queries: 151, ..baseline }),
        ("query grinding", SecurityDescriptor { query_pow_bits: 32, ..baseline }),
        ("DEEP grinding", SecurityDescriptor { deep_pow_bits: 32, ..baseline }),
        ("folding grinding", SecurityDescriptor { folding_pow_bits: 32, ..baseline }),
        ("trace height floor", SecurityDescriptor { log_max_height: 5, ..baseline }),
        ("trace height ceiling", SecurityDescriptor { log_max_height: 30, ..baseline }),
        (
            "constraint degree",
            SecurityDescriptor { max_constraint_degree: 10, ..baseline },
        ),
        (
            "zero composed constraints",
            SecurityDescriptor { num_composed_constraints: 0, ..baseline },
        ),
        (
            "composed constraints ceiling",
            SecurityDescriptor {
                num_composed_constraints: 8193,
                ..baseline
            },
        ),
        ("zero DEEP terms", SecurityDescriptor { num_deep_terms: 0, ..baseline }),
        ("DEEP terms ceiling", SecurityDescriptor { num_deep_terms: 8193, ..baseline }),
        (
            "boundary terms",
            SecurityDescriptor {
                num_lookup_boundary_terms: 4097,
                ..baseline
            },
        ),
        (
            "lookup coefficient floor",
            SecurityDescriptor {
                max_message_width: 254,
                lookup_fractions_per_row: 1,
                ..baseline
            },
        ),
        (
            "lookup message-width factor",
            SecurityDescriptor {
                max_message_width: 65535,
                lookup_fractions_per_row: 1,
                ..baseline
            },
        ),
        (
            "lookup fractions factor",
            SecurityDescriptor {
                lookup_fractions_per_row: 65537,
                ..baseline
            },
        ),
        (
            "lookup coefficient product",
            SecurityDescriptor {
                max_message_width: 254,
                lookup_fractions_per_row: 257,
                ..baseline
            },
        ),
        (
            "zero lookup coefficient",
            SecurityDescriptor { lookup_fractions_per_row: 0, ..baseline },
        ),
    ];
    for (bound, descriptor) in cases {
        assert!(run_estimator(descriptor).is_err(), "{bound} violation must trap");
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
    let claim = estimator_test(source, descriptor, 0, &caller_values)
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
    use miden_air::vm::security as vm;
    if boundary == 0 {
        return 0;
    }
    (boundary * vm::LOG2_E).div_ceil(frac).div_ceil(1 << h)
}

/// Checks requirements shared by the MVM and PVM descriptors.
///
/// The verifier-specific drift tests check each AIR shape against the estimator's bounds. This
/// test checks that both relations use the same PCS constants, that the largest intermediate
/// values fit in u32, and that the lookup subtraction remains valid for both deployed shapes.
#[test]
fn recursive_verifier_ranges_fit_security_estimator_envelope() {
    use miden_air::vm::security as vm;
    use miden_air_definitions::precompiles::primitives::byte_pair_lut::TRACE_HEIGHT;
    use miden_precompiles_stark::setup::security as pvm;

    assert_eq!(PVM_LOG_HEIGHT_MIN, TRACE_HEIGHT.ilog2() as u64);
    assert_eq!(vm::FIXED_POINT_FRACTIONAL_BITS, pvm::testing::FIXED_POINT_FRACTIONAL_BITS);
    assert_eq!(vm::FIXED_POINT_ONE, pvm::testing::FIXED_POINT_ONE);
    assert_eq!(vm::BITS_PER_QUERY, pvm::testing::BITS_PER_QUERY);
    assert_eq!(vm::SECURITY_CAP, pvm::testing::SECURITY_CAP);
    assert_eq!(vm::FOLDING_BASE, pvm::testing::FOLDING_BASE);
    assert_eq!(vm::LOG2_E, pvm::testing::LOG2_E);

    // u32 extremes of the estimator's arithmetic over its asserted envelope: the query product at
    // 150 queries, the correction numerator at 4,096 boundary terms, and the two slack products
    // at the largest gap a 65,536-bounded coefficient allows (g < 32,768, t1 < LOG2_E / 2).
    let u32_max = u64::from(u32::MAX);
    assert!(NUM_QUERIES_MAX * vm::BITS_PER_QUERY <= u32_max);
    assert!(4_096 * vm::LOG2_E <= u32_max);
    assert!(vm::LOG2_E * 32_767 <= u32_max);
    assert!((vm::LOG2_E / 2) * 32_767 <= u32_max);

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
        let r_w = correction_fp(boundary, frac, h_min) >> 16;
        let field_whole_bits =
            miden_stark::security::EIDOS_CHALLENGE_SAMPLE_BITS >> vm::FIXED_POINT_FRACTIONAL_BITS;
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
    let at = estimator_test(&source, vm_security_descriptor(27, 17, 12, 4, 18, 0), 0, &[]);
    at.execute_for_output().expect("an at-target level must be accepted");

    // Fewer queries and less grinding computes a level below the target: the threshold assert
    // must fail.
    let below = estimator_test(&source, vm_security_descriptor(22, 16, 12, 4, 20, 0), 0, &[]);
    assert!(below.execute_for_output().is_err(), "a below-target level must be rejected");

    // The same preset at the maximum supported height falls below the target on the lookup round
    // alone. This is why the computed level cannot be a property of the parameters by themselves.
    let tall = estimator_test(&source, vm_security_descriptor(27, 17, 12, 4, 29, 0), 0, &[]);
    assert!(tall.execute_for_output().is_err(), "a below-target level must be rejected");
}

/// The PVM lookup round must agree with the native estimator at every supported trace height.
/// Query inputs and DEEP grinding are maximized so lookup determines the returned minimum at
/// every height.
#[test]
fn pvm_lookup_round_matches_native_exhaustively() {
    use Axis::{Fixed, Outer};
    use miden_air_definitions::precompiles::primitives::byte_pair_lut::TRACE_HEIGHT;

    const LOG_HEIGHT_SPAN: u64 = LOG_HEIGHT_MAX - PVM_LOG_HEIGHT_MIN + 1;

    assert_eq!(TRACE_HEIGHT.ilog2() as u64, PVM_LOG_HEIGHT_MIN);

    pvm_sweep(
        LOG_HEIGHT_SPAN,
        1,
        [
            Fixed(NUM_QUERIES_MAX),
            Fixed(POW_BITS_MAX),
            Fixed(POW_BITS_MAX),
            Fixed(0),
            Outer(PVM_LOG_HEIGHT_MIN),
        ],
    );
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

/// Runs the PVM estimator over an `outer_bound × inner_bound` grid in one VM execution and checks
/// every cell against the native PVM implementation.
fn pvm_sweep(outer_bound: u64, inner_bound: u64, axes: [Axis; 5]) {
    use miden_air::precompiles::policy::{precompile_grinding, precompile_pcs_params};
    use miden_precompiles_stark::setup::security;

    let air_shape = miden_air::precompiles::protocol::metadata().air_shape;

    let push_args = (0..5)
        .rev()
        .map(|position| axes[position].push(4 - position))
        .collect::<Vec<_>>()
        .join(" ");

    let adapter = format!(
        "
            movup.4
            push.{fractions_per_row}
            push.{boundary_terms}
            push.{max_message_width}
            push.{num_deep_terms}
            push.{max_constraint_degree}
            push.{num_composed_constraints}
            push.{lookup_pow_bits}
        ",
        lookup_pow_bits = security::testing::LOOKUP_POW_BITS,
        max_message_width = security::testing::LOOKUP_SHAPE.max_message_width,
        num_composed_constraints = air_shape.num_composed_constraints,
        max_constraint_degree = air_shape.max_constraint_degree,
        num_deep_terms = air_shape.num_deep_terms.unwrap(),
        fractions_per_row = security::testing::LOOKUP_SHAPE.fractions_per_row,
        boundary_terms = security::FIXED_LOOKUP_ERROR_TERMS,
    );
    let levels = run_sweep_grid(&adapter, &push_args, outer_bound, inner_bound);
    let pcs_params = precompile_pcs_params();

    for outer in 0..outer_bound {
        for inner in 0..inner_bound {
            let masm = levels[(outer * inner_bound + inner) as usize];

            let mut params =
                miden_stark::security::protocol_params(&pcs_params, &precompile_grinding());
            params.num_queries = axes[0].value(outer, inner);
            params.query_pow_bits = axes[1].value(outer, inner);
            params.deep_pow_bits = axes[2].value(outer, inner);
            params.folding_grinding = miden_stark::grinding::FoldingGrinding::uniform(
                u8::try_from(axes[3].value(outer, inner)).expect("fold difficulty fits in u8"),
            );
            let log_height = axes[4].value(outer, inner);
            let native =
                u64::from(security::testing::security_report(&params, log_height).security_level());

            assert_eq!(
                masm,
                native,
                "PVM mismatch at inputs {:?}",
                axes.map(|axis| axis.value(outer, inner))
            );
        }
    }
}

/// Runs the estimator over a grid of synthetic descriptors in one VM execution, varying two
/// descriptor fields, and checks every cell's returned minimum against the native estimator.
///
/// Field indices follow the descriptor order (0 = `lookup_pow_bits` .. 11 =
/// `folding_pow_bits`). Fields are pushed deepest-first, so when descriptor index `i`
/// is pushed, `11 - i` values already sit above the loop counters.
fn synthetic_sweep(
    template: SecurityDescriptor,
    (outer_field, outer_start, outer_bound): (usize, u64, u64),
    (inner_field, inner_start, inner_bound): (usize, u64, u64),
) {
    let fields = template.into_stack();
    let push_args = (0..12)
        .rev()
        .map(|i| {
            let depth = 11 - i;
            if i == outer_field {
                Axis::Outer(outer_start).push(depth)
            } else if i == inner_field {
                Axis::Inner(inner_start).push(depth)
            } else {
                format!("push.{}", fields[i])
            }
        })
        .collect::<Vec<_>>()
        .join(" ");

    let levels = run_sweep_grid("", &push_args, outer_bound, inner_bound);
    for outer in 0..outer_bound {
        for inner in 0..inner_bound {
            let mut descriptor_fields = fields;
            descriptor_fields[outer_field] = outer_start + outer;
            descriptor_fields[inner_field] = inner_start + inner;
            let descriptor = SecurityDescriptor::from_stack(descriptor_fields);

            let masm = levels[(outer * inner_bound + inner) as usize];
            assert_eq!(
                masm,
                native_level(&descriptor),
                "synthetic mismatch at outer field {outer_field} = {}, inner field \
                 {inner_field} = {}",
                outer_start + outer,
                inner_start + inner,
            );
        }
    }
}

/// Returns a synthetic shape whose lookup term has the largest value allowed by the estimator.
///
/// The coefficient and height use their lower bounds and there is no boundary correction, giving
/// a 111-bit lookup term. This lets the query term determine the result over as much of its input
/// range as the estimator permits.
fn minimal_synthetic_shape() -> SecurityDescriptor {
    SecurityDescriptor {
        num_queries: NUM_QUERIES_MAX,
        query_pow_bits: POW_BITS_MAX,
        lookup_pow_bits: 0,
        deep_pow_bits: POW_BITS_MAX,
        folding_pow_bits: POW_BITS_MAX,
        log_max_height: 6,
        max_message_width: 255,
        num_composed_constraints: 1,
        max_constraint_degree: 0,
        num_deep_terms: 1,
        lookup_fractions_per_row: 1,
        num_lookup_boundary_terms: 0,
    }
}

/// Every query count the estimator accepts against every grinding value, covering the complete
/// 151 x 32 domain on the minimal shape. The query term binds wherever it lies below the 111-bit
/// lookup ceiling; above it the lookup term bounds both implementations identically, so minimum
/// parity is checked at every cell.
#[test]
fn synthetic_query_grid_matches_native_exhaustively() {
    synthetic_sweep(
        minimal_synthetic_shape(),
        (8, 0, NUM_QUERIES_MAX + 1),
        (9, 0, POW_BITS_MAX + 1),
    );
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

#[test]
fn proven_security_estimator_rejects_invalid_descriptors() {
    let source = "
        use miden::core::stark::security
        begin
            exec.security::compute_proven_security_level
        end
    ";
    let baseline = vm_security_descriptor(27, 17, 12, 4, 20, 0);
    for (field, invalid) in [
        (0, 1),
        (1, 0),
        (1, 8193),
        (2, 10),
        (3, 0),
        (3, 8193),
        (4, 65535),
        (5, 4097),
        (6, 65537),
        (7, 5),
        (7, 30),
        (8, 151),
        (9, 32),
        (10, 32),
        (11, 32),
    ] {
        let mut descriptor = baseline;
        descriptor[field] = invalid;
        assert!(
            estimator_test(source, descriptor, 0, &[]).execute_for_output().is_err(),
            "invalid descriptor field {field}={invalid} must trap"
        );
    }
    for field in 0..12 {
        let mut descriptor = baseline;
        descriptor[field] = 1 << 32;
        assert!(
            estimator_test(source, descriptor, 0, &[]).execute_for_output().is_err(),
            "non-u32 descriptor field {field} must trap"
        );
    }
}

/// Bound the cost of automatic regime selection and preserve the caller's live stack and memory.
#[test]
fn proven_security_estimator_cycles_and_caller_state() {
    use miden_core::Felt;
    use miden_processor::ContextId;

    let caller_values = [91001, 91002, 91003, 91004];
    for (layout, queries, query_pow, deep_pow, folding_pow, height) in [
        (0, 27, 17, 12, 4, 20),
        (0, 150, 31, 0, 0, 29),
        (0, 27, 17, 12, 4, 6),
        (0, 150, 31, 31, 31, 29),
        (2, 29, 17, 12, 4, 16),
        (2, 29, 17, 12, 4, 6),
        (2, 150, 31, 0, 0, 28),
    ] {
        let descriptor =
            vm_security_descriptor(queries, query_pow, deep_pow, folding_pow, height, 255);
        for estimator in ["compute_conjectured_security_level", "compute_proven_security_level"] {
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
            let (output, _) = estimator_test(&source, descriptor, layout, &caller_values)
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
            // Includes descriptor authentication and clock overhead. These cases take the
            // UDR or M-endpoint shortcut. The proven matrix bounds the full search.
            let budget = if layout == 2 { 1_750 } else { 1_700 };
            println!(
                "{estimator}: layout={layout}, h={height}, queries={queries}, pow=({query_pow},{deep_pow},{folding_pow}), level={}, cycles={cycles}",
                actual[0]
            );
            assert!(cycles < budget, "{estimator} shortcut took {cycles} cycles, layout {layout}");
        }
    }
}

/// Hardcoded MASM coefficients must be revisited when either recursive protocol changes.
#[test]
fn proven_estimator_protocol_assumptions_match_both_verifiers() {
    use core::num::NonZeroU32;

    use miden_stark::ProofMode;

    let blinded = miden_air::vm::config::zk_pcs_params();
    assert_eq!(
        blinded.mode(),
        ProofMode::Blinded {
            extra_final_coefficients: NonZeroU32::new(16).unwrap(),
            salt_width: 4,
        }
    );
    for log_height in 6..=28 {
        assert_eq!(blinded.coefficient_bound(log_height), Some(9 << (log_height - 3)));
    }
    let vm = miden_vm_stark::security::proof_security_parameters(
        &miden_air::vm::config::pcs_params(),
        &miden_air::vm::config::grinding(),
        20,
        0,
        vm_metadata::COMMITMENT_ALIGNMENT,
        miden_core::proof::HashFunction::Eidos,
    );
    let pvm = miden_precompiles_stark::setup::security::proof_security_parameters(
        &miden_air::precompiles::policy::precompile_pcs_params(),
        &miden_air::precompiles::policy::precompile_grinding(),
        20,
        vm_metadata::COMMITMENT_ALIGNMENT,
        miden_core::proof::HashFunction::Eidos,
    );
    for parameters in [vm, pvm] {
        assert_eq!(parameters.protocol_params.log_blowup, 3);
        assert_eq!(parameters.protocol_params.log_folding_arity, 2);
        assert_eq!(parameters.protocol_params.log_final_degree, 7);
        assert_eq!(parameters.num_ood_points, 2);
        assert_eq!(parameters.air_shape.max_combo, 2);
        assert!(parameters.air_shape.num_quotient_chunks <= 8);
        assert_eq!(parameters.protocol_params.ood_pow_bits, 0);
    }
    assert_eq!(miden_stark::security::EIDOS_CHALLENGE_SAMPLE_BITS >> 16, 126);
    assert_eq!(p3_security::proximity::LDR_M_CAP, 1000);
}
