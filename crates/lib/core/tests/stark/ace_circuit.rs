//! Generated ACE artifacts, protocol constants, and input-region bounds.

use miden_air::vm::config;
use miden_core::{Felt, field::QuadFelt, mast::error_code_from_msg};
#[cfg(feature = "constraints-tools")]
use miden_core_lib::constraints_regen;
use miden_processor::{ExecutionError, ProcessorError, operation::OperationError};

use super::{pvm_layout_const, vm_layout_const};
use crate::helpers::{read_memory_felt, stark_constant};

#[cfg(feature = "constraints-tools")]
#[test]
fn generated_recursive_verifier_artifacts_match_air() {
    constraints_regen::run(constraints_regen::Mode::Check)
        .expect("recursive-verifier artifact drift check failed");
}

#[cfg(feature = "constraints-tools")]
#[test]
fn common_security_estimator_matches_native() {
    constraints_regen::common_security_estimator_matches_native()
        .expect("common estimator drift check failed");
}

#[cfg(feature = "constraints-tools")]
#[test]
fn security_masm_matches_air() {
    constraints_regen::security_masm_matches_air().expect("security literal drift check failed");
}

/// The table's assertion for a log blowup that has no row.
const NO_PREPROCESSED_COMMITMENT: &str =
    "no pinned preprocessed commitment for the proof's log blowup";

fn fails_with(error: &ExecutionError, message: &str) -> bool {
    matches!(
        error.kind(),
        ProcessorError::Operation(OperationError::FailedAssertion { err_code, .. })
            if *err_code == error_code_from_msg(message)
    )
}

/// At each supported log blowup, `load_air_context` must store the pinned preprocessed
/// commitment and the quotient and tree parameters derived by the native verifier.
/// The quotient shift ratio must agree across all blowups. The table must reject a log
/// blowup outside its range.
///
/// The quotient degree comes from the AIRs and the blowup from the accepted range. At the VM's
/// preset both are eight, so deriving one from the other would hide a relation where they differ.
#[test]
fn blowup_constants_match_native_derivation() {
    use miden_air::precompiles::protocol;
    use miden_air_definitions::{
        compiler::precompiles::build_canonical_precompile_ace_circuit,
        precompiles::primitives::byte_pair_lut::LOG_TRACE_HEIGHT,
        vm::and8_lookup::columns::LOG_AND8_LOOKUP_TRACE_HEIGHT,
    };
    use miden_core::field::TwoAdicField;
    use miden_stark::{quotient_recomposition_inputs, recursive::advice::RECURSIVE_LOG_BLOWUPS};

    let (log_blowup_min, log_blowup_max) =
        (*RECURSIVE_LOG_BLOWUPS.start(), *RECURSIVE_LOG_BLOWUPS.end());
    assert_eq!(
        (stark_constant("LOG_BLOWUP_MIN"), stark_constant("LOG_BLOWUP_MAX")),
        (u32::from(log_blowup_min), u32::from(log_blowup_max)),
        "the MASM blowup range differs from RECURSIVE_LOG_BLOWUPS"
    );
    // The tests iterate `LOG_BLOWUPS`, and their `#[values(3, 4, 5, 6)]` lists spell it out.
    assert_eq!(
        crate::support::security::LOG_BLOWUPS,
        u64::from(log_blowup_min)..=u64::from(log_blowup_max),
        "update LOG_BLOWUPS and the tests' #[values] lists of log blowups"
    );

    // init_seed raises the LDE generator to 2^log_blowup with exp.u7.
    assert!(log_blowup_max < 7, "the trace-generator exponent must fit in seven bits");
    // utils::validate_inputs bounds the LDE domain by the field's two-adic subgroup. The wrappers'
    // height bound is the largest trace that the smallest blowup admits under it.
    assert_eq!(stark_constant("LOG_LDE_SIZE_MAX") as usize, Felt::TWO_ADICITY);
    assert_eq!(
        crate::support::security::LOG_HEIGHT_MAX + u64::from(log_blowup_min),
        u64::from(stark_constant("LOG_LDE_SIZE_MAX")),
        "the wrappers' height bound must be the largest trace of the smallest blowup"
    );

    let vm_log_quotient_degree = miden_air::vm::AIRS
        .iter()
        .map(miden_stark::log_quotient_degree::<Felt, QuadFelt, _>)
        .max()
        .expect("the Miden AIR set is non-empty");
    let pvm_quotient_chunks = build_canonical_precompile_ace_circuit()
        .expect("PVM canonical circuit")
        .layout()
        .counts
        .num_quotient_chunks;
    // Each row supplies the log quotient degree, log height of the preprocessed table,
    // commitment lookup and AIR log heights for one relation.
    type CommitmentLookup = fn(u8) -> Option<[u64; 4]>;
    let relations: [(&str, u8, u32, CommitmentLookup, &[u64]); 2] = [
        (
            "vm",
            vm_log_quotient_degree,
            u32::from(LOG_AND8_LOOKUP_TRACE_HEIGHT),
            config::eidos_preprocessed_commitment,
            &[10, 11, 12],
        ),
        (
            "pvm",
            pvm_quotient_chunks.ilog2() as u8,
            u32::from(LOG_TRACE_HEIGHT),
            protocol::eidos_preprocessed_commitment,
            &[16, 7, 12, 16, 11, 7, 10, 12, 13, 14, 9, 8],
        ),
    ];
    for (relation, log_quotient_degree, preprocessed_log_height, commitment_at, log_heights) in
        relations
    {
        let evaluator = std::fs::read_to_string(format!(
            "{}/asm/sys/{relation}/constraints_eval.masm",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("read generated constraints evaluator");
        let shift_ratio = evaluator
            .lines()
            .find_map(|line| line.trim().strip_prefix("const QUOTIENT_SHIFT_RATIO = "))
            .and_then(|value| value.parse::<u64>().ok())
            .expect("QUOTIENT_SHIFT_RATIO in the generated evaluator");

        // Stores the log blowup as `utils::load_proof_parameters` does, then loads the context.
        let load_air_context = |log_blowup: u8| {
            let source = format!(
                "use {{LOG_BLOWUP_FACTOR_PTR}} from miden::core::stark::constants
                 use miden::core::sys::{relation}
                 begin
                     push.{log_blowup} mem_store.LOG_BLOWUP_FACTOR_PTR
                     exec.{relation}::load_air_context
                 end"
            );
            build_test!(&source, &[], log_heights)
        };

        for log_blowup in RECURSIVE_LOG_BLOWUPS {
            let quotient = quotient_recomposition_inputs::<Felt>(log_quotient_degree, log_blowup)
                .expect("the quotient degree fits every accepted blowup");
            assert_eq!(shift_ratio, quotient.shift_ratio.as_canonical_u64(), "{relation}");
            let commitment = commitment_at(log_blowup).unwrap_or_else(|| {
                panic!("{relation}: no pinned preprocessed commitment for log blowup {log_blowup}")
            });
            let tree_depth = preprocessed_log_height + u32::from(log_blowup);

            let (output, _) = load_air_context(log_blowup)
                .execute_for_output()
                .expect("load_air_context must accept each supported log blowup");
            let stored = |name: &str, offset: u32| {
                read_memory_felt(&output, stark_constant(name) + offset).as_canonical_u64()
            };
            assert_eq!(
                core::array::from_fn(|limb| stored("PREPROCESSED_TRACE_COM_PTR", limb as u32)),
                commitment,
                "{relation}: preprocessed commitment at log blowup {log_blowup}"
            );
            assert_eq!(
                [
                    stored("QUOTIENT_FIRST_SHIFT_PTR", 0),
                    stored("QUOTIENT_FIRST_WEIGHT_PTR", 0),
                    stored("PREPROCESSED_INDEX_MASK_PTR", 0),
                    stored("PREPROCESSED_TREE_DEPTH_PTR", 0),
                ],
                [
                    quotient.first_shift.as_canonical_u64(),
                    quotient.first_weight.as_canonical_u64(),
                    (1 << tree_depth) - 1,
                    u64::from(tree_depth),
                ],
                "{relation}: first shift, first weight, index mask, tree depth at log blowup \
                 {log_blowup}"
            );
        }

        // Zero is what the cell holds when the proof parameters were never loaded.
        for log_blowup in [0, log_blowup_min - 1, log_blowup_max + 1] {
            let error = load_air_context(log_blowup).execute().expect_err(
                "load_air_context must reject a log blowup without a pinned commitment",
            );
            assert!(
                fails_with(&error, NO_PREPROCESSED_COMMITMENT),
                "{relation}: log blowup {log_blowup} failed elsewhere: {error:?}"
            );
        }
    }
}

/// Fold coefficients follow the selector block and must fit before the ACE circuit stream.
/// The static memory-layout audit checks declared allocations and immediate addresses. These
/// writes use a computed base plus an offset, so check the evaluator's actual offset here.
#[test]
fn staged_fold_coefficients_fit_the_declared_ace_input_region() {
    const STAGING_PROC: &str = "stage_air_fold_coefficients";
    const OFFSET_SITE: &str = "push.AUXILIARY_ACE_INPUTS_PTR add.";
    /// Base felts per staged coefficient (one quadratic-extension element).
    const COEFFICIENT_STRIDE: u32 = 2;

    let shared = include_str!("../../asm/stark/constraints_eval_inputs.masm");
    let masm_const = |source: &str, name: &str, what: &str| -> u32 {
        let prefix = format!("const {name} = ");
        source
            .lines()
            .find_map(|line| line.trim().strip_prefix(&prefix)?.parse::<u32>().ok())
            .unwrap_or_else(|| panic!("missing {what} constant {name}"))
    };

    let first_selector_offset = masm_const(shared, "FIRST_SELECTOR_OFFSET", "shared");
    let selector_stride = masm_const(shared, "SELECTOR_STRIDE", "shared");
    assert!(
        !shared.contains(&format!("proc {STAGING_PROC}")),
        "the shared module must not carry a second fold-coefficient algorithm"
    );

    for (relation, layout_const, evaluator) in [
        (
            "vm",
            vm_layout_const as fn(&str) -> u32,
            include_str!("../../asm/sys/vm/constraints_eval.masm"),
        ),
        (
            "pvm",
            pvm_layout_const as fn(&str) -> u32,
            include_str!("../../asm/sys/pvm/constraints_eval.masm"),
        ),
    ] {
        let num_airs = masm_const(evaluator, "NUM_AIRS", relation);
        let region_felts =
            layout_const("ACE_CIRCUIT_STREAM_PTR") - layout_const("AUXILIARY_ACE_INPUTS_PTR");

        // Walk the procedure declarations rather than the raw text so a rename fails here instead
        // of turning this guard into a silent no-op.
        let mut declares_staging = false;
        let mut in_staging = false;
        let mut staged_offset = None;
        for line in evaluator.lines() {
            let trimmed = line.trim();
            if let Some(rest) =
                trimmed.strip_prefix("pub proc ").or_else(|| trimmed.strip_prefix("proc "))
            {
                let name = rest.split(['(', ' ']).next().unwrap_or(rest);
                if name == STAGING_PROC {
                    assert!(
                        !trimmed.starts_with("pub "),
                        "{relation}: {STAGING_PROC} must stay private to the evaluator"
                    );
                }
                declares_staging |= name == STAGING_PROC;
                in_staging = name == STAGING_PROC;
            }
            if in_staging && let Some(offset) = trimmed.strip_prefix(OFFSET_SITE) {
                staged_offset = offset.parse::<u32>().ok();
            }
        }
        assert!(declares_staging, "{relation}: {STAGING_PROC} is no longer declared");
        let staged_offset =
            staged_offset.unwrap_or_else(|| panic!("{relation}: {STAGING_PROC} has no offset"));

        let selectors_end = first_selector_offset + selector_stride * num_airs;
        assert_eq!(
            staged_offset, selectors_end,
            "{relation}: the evaluator stages fold coefficients off the slot right after the \
             selector block"
        );
        let coefficients_end = selectors_end + COEFFICIENT_STRIDE * num_airs;
        assert!(
            coefficients_end <= region_felts,
            "{relation}: {num_airs} fold coefficients end at felt {coefficients_end}, past the \
             {region_felts}-felt AUXILIARY_ACE_INPUTS_PTR region; enlarge the region before \
             staging them"
        );
    }
}
