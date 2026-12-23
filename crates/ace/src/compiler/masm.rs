//! Rendering support for the relation-local MASM ACE evaluator wrapper.

use std::{format, string::String};

use miden_core::{Felt, Word, crypto::hash::Eidos};
use miden_crypto::hash::eidos::domains::GENERIC_FELT_SEQUENCE;
use miden_stark::QuotientRecompositionInputs;

use crate::AceError;

/// Relation-specific inputs to the shared MASM constraint-evaluator renderer.
#[derive(Clone, Debug)]
pub struct MasmConstraintsEvalConfig<'a> {
    /// Command responsible for regenerating the artifact, shown in its header.
    pub generated_by: &'a str,
    /// Module exporting this relation's `PUBLIC_INPUTS_PTR`, `AUXILIARY_ACE_INPUTS_PTR`,
    /// and `ACE_CIRCUIT_STREAM_PTR`. For a first-row balance, `AUX_BUS_BOUNDARY_PTR` addresses
    /// two consecutive extension elements, the public correction and its fold weight.
    pub layout_module: &'a str,
    /// Number of READ variables in the encoded ACE circuit.
    pub num_inputs: usize,
    /// Number of evaluation gates in the encoded ACE circuit.
    pub num_eval_gates: usize,
    /// Total encoded circuit-stream length, in felts.
    pub stream_len: usize,
    /// Log2 of the longest periodic-column cycle across the relation's AIRs.
    pub max_cycle_len_log: u32,
    /// Number of AIR instances in the relation.
    pub num_airs: usize,
    /// Felt offset of AIR 0's fold coefficient from `AUXILIARY_ACE_INPUTS_PTR`.
    /// AIR k's slot is `2k` felts further, in canonical AIR order.
    pub fold_coefficient_offset: usize,
    /// Relation-local inputs for reconstructing the quotient from its chunks.
    pub quotient_inputs: QuotientRecompositionInputs<Felt>,
    /// Eidos digest of the circuit-stream the relation accepts.
    pub circuit_digest: Word,
    /// Stage the weight for the joint first-row constraint in the second boundary slot.
    pub first_row_balance: bool,
}

/// Renders the fold-coefficient staging procedure of a relation's evaluator. It is private to the
/// evaluator module: the only production caller is `execute_constraint_evaluation_check`.
///
/// The native verifier folds the per-AIR constraint evaluations as a Horner chain over proof order,
/// so the AIR opened last carries `beta^0` and the one opened first `beta^(num_airs - 1)`. Walking
/// `id_by_pos` from the last proof position to the first produces every power with one
/// multiplication between consecutive positions, each written to the slot of the AIR at that
/// position.
fn render_fold_coefficient_staging(config: &MasmConstraintsEvalConfig<'_>) -> String {
    let num_airs = config.num_airs;
    let mut steps = Vec::with_capacity(num_airs);
    for position in (0..num_airs).rev() {
        let load = if position == 0 {
            "dup.5 mem_load".to_string()
        } else {
            format!("dup.5 add.{position} mem_load")
        };
        let advance = if position == 0 { "" } else { "\n    dup.3 dup.3 ext2mul" };
        steps.push(format!(
            "    # proof position {position}: coefficient beta^{exponent} to that AIR's slot\n    \
             {load} mul.2 dup.5 add\n    \
             # => [destination, c0, c1, beta0, beta1, coefficient_ptr, id_by_pos_ptr]\n    \
             dup.2 dup.2 dup.2 mem_store swap add.1 mem_store\n    \
             # => [c0, c1, beta0, beta1, coefficient_ptr, id_by_pos_ptr]{advance}",
            exponent = num_airs - 1 - position,
        ));
    }
    format!(
        "#! Stages AIR k's multi-AIR fold coefficient `beta^(NUM_AIRS - 1 - pos_k)` in its READ slot.\n\
         #!\n\
         #! The native verifier folds the per-AIR constraint evaluations in commitment\n\
         #! order, so the AIR opened last carries `beta^0` and the one opened first\n\
         #! `beta^(NUM_AIRS - 1)`. Walking `id_by_pos` from the last proof position to the first\n\
         #! produces every power with one multiplication between consecutive positions; each is written\n\
         #! to that AIR's slot. The proof-order pass must have filled `id_by_pos`, and the transcript\n\
         #! must have sampled `beta` into `CONSTRAINT_COMPOSITION_COEFS_PTR`.\n\
         #!\n\
         #! Inputs:  [...]\n\
         #! Outputs: [...]\n\
         proc stage_air_fold_coefficients\n    \
         push.PROOF_ORDER_IDS_PTR\n    \
         push.AUXILIARY_ACE_INPUTS_PTR add.{offset}\n    \
         padw mem_loadw_le.CONSTRAINT_COMPOSITION_COEFS_PTR drop drop\n    \
         push.0.1\n    \
         # => [c0, c1, beta0, beta1, coefficient_ptr, id_by_pos_ptr]\n    # Each step copies its coefficient and destination before storing c0 then c1.\n\
         {steps}\n    \
         {finish}\n\
         end\n",
        finish = if config.first_row_balance {
            r#"ext2mul movup.2 drop movup.2 drop
    # => [beta^NUM_AIRS(2), ...]
    padw mem_loadw_le.OOD_POINT_PTR
    # => [z^N(2), z(2), beta^NUM_AIRS(2), ...]
    sub.1 movup.3 movup.3 sub.1 ext2inv ext2mul ext2mul
    # => [beta^NUM_AIRS * (z^N - 1) / (z - 1) (2), ...]
    mem_store.FIRST_ROW_WEIGHT_PTR mem_store.FIRST_ROW_WEIGHT_HI_PTR"#
        } else {
            "drop drop drop drop drop drop"
        },
        offset = config.fold_coefficient_offset,
        steps = steps.join("\n"),
    )
}

/// Render the MASM wrapper that prepares ACE inputs, authenticates the circuit, and executes it.
///
/// Both the Miden VM and PVM use this renderer. Their circuit sizes, quotient inputs, and memory
/// layouts remain relation-local parameters; the authentication and evaluation control flow has
/// one source.
pub fn render_masm_constraints_eval(
    config: &MasmConstraintsEvalConfig<'_>,
) -> Result<String, AceError> {
    if !config.stream_len.is_multiple_of(8) {
        return Err(AceError::InvalidInputLayout {
            message: "ACE stream must be 8-felt aligned".into(),
        });
    }

    let stream_blocks = config.stream_len / 8;
    let stream_felts =
        u32::try_from(config.stream_len).map_err(|_| AceError::InvalidInputLayout {
            message: "ACE stream length must fit in Eidos's u32 length binding".into(),
        })?;
    let stream_init_cv = Eidos::init_chaining_word(GENERIC_FELT_SEQUENCE, stream_felts);
    let circuit_digest = config.circuit_digest;
    let quotient = config.quotient_inputs;
    let (ood_import, boundary_import, weight_layout) = if config.first_row_balance {
        (
            "    OOD_POINT_PTR,\n",
            "    AUX_BUS_BOUNDARY_PTR,\n",
            "# The public correction occupies the first extension slot. The second holds\n\
             # beta^NUM_AIRS * (z^N - 1) / (z - 1), the weight of the joint constraint.\n\
             const FIRST_ROW_WEIGHT_PTR = AUX_BUS_BOUNDARY_PTR + 2\n\
             const FIRST_ROW_WEIGHT_HI_PTR = FIRST_ROW_WEIGHT_PTR + 1\n\n",
        )
    } else {
        ("", "", "")
    };

    Ok(format!(
        concat!(
            "# GENERATED by `{generated_by}` — do not edit by hand.\n",
            "use miden::core::crypto::hashes::eidos\n",
            "use {{\n",
            "    CONSTRAINT_COMPOSITION_COEFS_PTR,\n",
            "    LOG_AIR_TRACE_LENGTHS_PTR,\n",
            "{ood_import}    PROOF_ORDER_IDS_PTR,\n",
            "}} from miden::core::stark::constants\n",
            "use miden::core::stark::constraints_eval_inputs\n",
            "use {{\n",
            "    ACE_CIRCUIT_STREAM_PTR,\n",
            "    AUXILIARY_ACE_INPUTS_PTR,\n",
            "{boundary_import}    PUBLIC_INPUTS_PTR,\n",
            "}} from {layout_module}\n\n",
            "# CONSTANTS\n",
            "# =================================================================================================\n\n",
            "{weight_layout}# Number of READ variables (inputs + constants) for the constraint evaluation circuit.\n",
            "const NUM_INPUTS_CIRCUIT = {num_inputs}\n\n",
            "# Number of evaluation gates in the constraint evaluation circuit\n",
            "const NUM_EVAL_GATES_CIRCUIT = {num_eval_gates}\n\n",
            "# Log2 of the longest periodic-column cycle.\n",
            "const MAX_CYCLE_LEN_LOG = {max_cycle_len_log}\n\n",
            "# Number of AIR instances in the relation.\n",
            "const NUM_AIRS = {num_airs}\n\n",
            "# Number of 8-felt blocks in the authenticated ACE circuit stream.\n",
            "const ACE_STREAM_BLOCKS = {stream_blocks}\n\n",
            "# Precomputed generic Felt-sequence chaining word for the fixed-length stream.\n",
            "const ACE_STREAM_INIT_CV_0 = {stream_init_cv_0}\n",
            "const ACE_STREAM_INIT_CV_1 = {stream_init_cv_1}\n",
            "const ACE_STREAM_INIT_CV_2 = {stream_init_cv_2}\n",
            "const ACE_STREAM_INIT_CV_3 = {stream_init_cv_3}\n\n",
            "# Quotient recomposition inputs derived from the circuit's quotient arity and the\n",
            "# relation's PCS configuration. QUOTIENT_SHIFT_RATIO depends on arity;\n",
            "# QUOTIENT_FIRST_SHIFT depends on the canonical LDE shift and blowup; and\n",
            "# QUOTIENT_FIRST_WEIGHT depends on both.\n",
            "const QUOTIENT_SHIFT_RATIO = {quotient_shift_ratio}\n",
            "const QUOTIENT_FIRST_SHIFT = {quotient_first_shift}\n",
            "const QUOTIENT_FIRST_WEIGHT = {quotient_first_weight}\n\n",
            "# Eidos digest of the ACE circuit stream this relation accepts. One circuit serves\n",
            "# every proof order, so it is the advice-map key and the value the loader pins.\n",
            "const ACE_CIRCUIT_DIGEST_0 = {circuit_digest_0}\n",
            "const ACE_CIRCUIT_DIGEST_1 = {circuit_digest_1}\n",
            "const ACE_CIRCUIT_DIGEST_2 = {circuit_digest_2}\n",
            "const ACE_CIRCUIT_DIGEST_3 = {circuit_digest_3}\n\n",
            "# ERRORS\n",
            "# =================================================================================================\n\n",
            "const ERR_CIRCUIT_DIGEST_MISMATCH = \"ACE circuit stream does not match the compiled-in circuit digest\"\n\n",
            "# CONSTRAINT EVALUATION CHECKER\n",
            "# =================================================================================================\n\n",
            "#! Prepares selector and fold-coefficient inputs, authenticates the ACE circuit, and\n",
            "#! checks that the circuit evaluates to zero.\n",
            "#!\n",
            "#! Requires bounded original AIR heights, commitment-order IDs, and the relation's public,\n",
            "#! lookup-boundary, and OOD values in ACE READ order. The transcript must have stored the\n",
            "#! lifted domain powers and constraint-composition challenges.\n",
            "#!\n",
            "#! Inputs:  [...]\n",
            "#! Outputs: [...]\n",
            "pub proc execute_constraint_evaluation_check()\n",
            "    push.QUOTIENT_SHIFT_RATIO\n",
            "    push.QUOTIENT_FIRST_SHIFT\n",
            "    push.QUOTIENT_FIRST_WEIGHT\n",
            "    push.AUXILIARY_ACE_INPUTS_PTR\n",
            "    push.LOG_AIR_TRACE_LENGTHS_PTR\n",
            "    push.NUM_AIRS\n",
            "    push.MAX_CYCLE_LEN_LOG\n",
            "    exec.constraints_eval_inputs::set_up_auxiliary_inputs_ace\n",
            "\n    exec.stage_air_fold_coefficients\n\n",
            "    exec.load_and_authenticate_ace_circuit\n\n",
            "    push.NUM_EVAL_GATES_CIRCUIT\n",
            "    push.NUM_INPUTS_CIRCUIT\n",
            "    push.PUBLIC_INPUTS_PTR\n",
            "    eval_circuit\n",
            "    drop drop drop\n",
            "end\n\n",
            "#! Loads the ACE circuit from the advice map and pins it to the compiled-in digest.\n",
            "#!\n",
            "#! Fetches the stream under its expected digest, writes it at `ACE_CIRCUIT_STREAM_PTR`,\n",
            "#! and checks the digest computed from those same blocks.\n",
            "proc load_and_authenticate_ace_circuit\n",
            "    push.ACE_CIRCUIT_DIGEST_3.ACE_CIRCUIT_DIGEST_2.ACE_CIRCUIT_DIGEST_1.ACE_CIRCUIT_DIGEST_0\n",
            "    # => [ACE_CIRCUIT_DIGEST(4), ...]\n",
            "    adv.push_mapval\n",
            "    push.ACE_CIRCUIT_STREAM_PTR\n",
            "    push.ACE_STREAM_INIT_CV_3.ACE_STREAM_INIT_CV_2.ACE_STREAM_INIT_CV_1.ACE_STREAM_INIT_CV_0\n",
            "    padw padw\n",
            "    # => [zero(8), CV(4), ptr, ACE_CIRCUIT_DIGEST(4), ...]\n",
            "    repeat.ACE_STREAM_BLOCKS\n",
            "        adv_pipe\n",
            "        exec.eidos::compress\n",
            "    end\n",
            "    exec.eidos::digest\n",
            "    # => [STREAM_DIGEST(4), end_ptr, ACE_CIRCUIT_DIGEST(4), ...]\n",
            "    movup.4 drop\n",
            "    # => [STREAM_DIGEST(4), ACE_CIRCUIT_DIGEST(4), ...]\n",
            "    assert_eqw.err=ERR_CIRCUIT_DIGEST_MISMATCH\n",
            "end\n",
            "\n{fold_coefficient_proc}",
        ),
        ood_import = ood_import,
        boundary_import = boundary_import,
        weight_layout = weight_layout,
        generated_by = config.generated_by,
        layout_module = config.layout_module,
        num_inputs = config.num_inputs,
        num_eval_gates = config.num_eval_gates,
        max_cycle_len_log = config.max_cycle_len_log,
        num_airs = config.num_airs,
        stream_blocks = stream_blocks,
        quotient_shift_ratio = quotient.shift_ratio.as_canonical_u64(),
        quotient_first_shift = quotient.first_shift.as_canonical_u64(),
        quotient_first_weight = quotient.first_weight.as_canonical_u64(),
        fold_coefficient_proc = render_fold_coefficient_staging(config),
        stream_init_cv_0 = stream_init_cv[0].as_canonical_u64(),
        stream_init_cv_1 = stream_init_cv[1].as_canonical_u64(),
        stream_init_cv_2 = stream_init_cv[2].as_canonical_u64(),
        stream_init_cv_3 = stream_init_cv[3].as_canonical_u64(),
        circuit_digest_0 = circuit_digest[0].as_canonical_u64(),
        circuit_digest_1 = circuit_digest[1].as_canonical_u64(),
        circuit_digest_2 = circuit_digest[2].as_canonical_u64(),
        circuit_digest_3 = circuit_digest[3].as_canonical_u64(),
    ))
}

#[cfg(test)]
mod tests {
    use miden_core::Felt;
    use miden_stark::QuotientRecompositionInputs;

    use super::{MasmConstraintsEvalConfig, render_masm_constraints_eval};

    fn config() -> MasmConstraintsEvalConfig<'static> {
        MasmConstraintsEvalConfig {
            generated_by: "test",
            first_row_balance: false,
            layout_module: "miden::core::sys::test::layout",
            num_inputs: 16,
            num_eval_gates: 8,
            stream_len: 64,
            max_cycle_len_log: 5,
            num_airs: 4,
            fold_coefficient_offset: 44,
            quotient_inputs: QuotientRecompositionInputs {
                shift_ratio: Felt::new_unchecked(2),
                first_shift: Felt::new_unchecked(3),
                first_weight: Felt::new_unchecked(5),
            },
            circuit_digest: [7, 11, 13, 17].map(Felt::new_unchecked).into(),
        }
    }

    #[test]
    fn only_fold_coefficients_use_commitment_order() {
        let masm = render_masm_constraints_eval(&config()).unwrap();
        let (setup, folding) = masm.split_once("proc stage_air_fold_coefficients").unwrap();
        assert!(setup.contains("push.LOG_AIR_TRACE_LENGTHS_PTR"));
        assert!(!setup.contains("push.PROOF_ORDER_IDS_PTR"));
        assert!(folding.contains("push.PROOF_ORDER_IDS_PTR"));
    }

    /// The single authenticated segment must be a whole number of `adv_pipe` blocks.
    #[test]
    fn a_misaligned_stream_is_refused() {
        let mut config = config();
        config.stream_len = 60;
        assert!(render_masm_constraints_eval(&config).is_err());
    }
}
