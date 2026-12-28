//! Rendering support for the relation-local MASM ACE evaluator wrapper.

use std::{format, string::String, vec::Vec};

use miden_core::{Felt, Word, crypto::hash::Eidos};
use miden_crypto::hash::eidos::domains::GENERIC_FELT_SEQUENCE;
use miden_stark::{quotient_recomposition_inputs, recursive::advice::RECURSIVE_LOG_BLOWUPS};

use crate::AceError;

/// Relation-specific inputs to the shared MASM constraint-evaluator renderer.
#[derive(Clone, Debug)]
pub struct MasmConstraintsEvalConfig<'a> {
    /// Command responsible for regenerating the artifact, shown in its header.
    pub generated_by: &'a str,
    /// Module exporting this relation's `PUBLIC_INPUTS_PTR`, `AUXILIARY_ACE_INPUTS_PTR`,
    /// and `ACE_CIRCUIT_STREAM_PTR`.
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
    /// Primitive root of unity whose order is the relation's quotient chunk count.
    /// Supply [`MasmBlowupConstantsTable::quotient_shift_ratio`] from
    /// [`render_masm_blowup_constants`].
    pub quotient_shift_ratio: Felt,
    /// Eidos digest of the circuit-stream the relation accepts.
    pub circuit_digest: Word,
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
         drop drop drop drop drop drop\n\
         end\n",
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

    Ok(format!(
        concat!(
            "# GENERATED by `{generated_by}` — do not edit by hand.\n",
            "use miden::core::crypto::hashes::eidos\n",
            "use {{\n",
            "    CONSTRAINT_COMPOSITION_COEFS_PTR,\n",
            "    LOG_AIR_TRACE_LENGTHS_PTR,\n",
            "    PROOF_ORDER_IDS_PTR,\n",
            "    QUOTIENT_FIRST_SHIFT_PTR,\n",
            "    QUOTIENT_FIRST_WEIGHT_PTR,\n",
            "}} from miden::core::stark::constants\n",
            "use miden::core::stark::constraints_eval_inputs\n",
            "use {{\n",
            "    ACE_CIRCUIT_STREAM_PTR,\n",
            "    AUXILIARY_ACE_INPUTS_PTR,\n",
            "    PUBLIC_INPUTS_PTR,\n",
            "}} from {layout_module}\n\n",
            "# CONSTANTS\n",
            "# =================================================================================================\n\n",
            "# Number of READ variables (inputs + constants) for the constraint evaluation circuit.\n",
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
            "# A primitive root of unity whose order is the circuit's quotient chunk count.\n",
            "const QUOTIENT_SHIFT_RATIO = {quotient_shift_ratio}\n\n",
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
            "    mem_load.QUOTIENT_FIRST_SHIFT_PTR\n",
            "    mem_load.QUOTIENT_FIRST_WEIGHT_PTR\n",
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
        generated_by = config.generated_by,
        layout_module = config.layout_module,
        num_inputs = config.num_inputs,
        num_eval_gates = config.num_eval_gates,
        max_cycle_len_log = config.max_cycle_len_log,
        num_airs = config.num_airs,
        stream_blocks = stream_blocks,
        quotient_shift_ratio = config.quotient_shift_ratio.as_canonical_u64(),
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

/// A relation's `blowup_constants` table and common quotient shift ratio, rendered for its
/// parameters module.
#[derive(Clone, Debug, Default)]
pub struct MasmBlowupConstantsTable {
    /// The named constants of every supported log blowup, to place with the module's other
    /// constants.
    pub constants: String,
    /// The `blowup_constants` procedure, which pushes one row's constants by name.
    pub procedure: String,
    /// Primitive root of unity whose order is the relation's quotient chunk count, shared across
    /// every supported log blowup.
    pub quotient_shift_ratio: Felt,
}

/// Renders the constants, lookup procedure, and common quotient shift ratio for a relation's
/// `blowup_constants` table across [`RECURSIVE_LOG_BLOWUPS`].
///
/// Each row contains the pinned preprocessed commitment, the quotient's first coset shift and
/// first recomposition weight, and the preprocessed tree's index mask and depth. The depth is
/// `preprocessed_log_height + log_blowup`. The rendered procedure rejects any log blowup outside
/// [`RECURSIVE_LOG_BLOWUPS`].
///
/// `preprocessed_commitment` must return the pinned commitment to the relation's preprocessed
/// trace extended at the requested blowup. The verifier uses that value to authenticate openings.
///
/// # Errors
///
/// Returns an error if any supported log blowup lacks a commitment, contains a non-canonical
/// commitment limb, is smaller than `log_quotient_degree`, or has a preprocessed tree depth
/// exceeding the 32 bits available in a query index.
pub fn render_masm_blowup_constants(
    log_quotient_degree: u8,
    preprocessed_log_height: u8,
    preprocessed_commitment: impl Fn(u8) -> Option<[u64; 4]>,
) -> Result<MasmBlowupConstantsTable, AceError> {
    let invalid = |message: String| AceError::InvalidInputLayout { message };
    let (first, last) = (*RECURSIVE_LOG_BLOWUPS.start(), *RECURSIVE_LOG_BLOWUPS.end());
    // The ratio depends only on the quotient degree.
    let quotient_shift_ratio = quotient_recomposition_inputs::<Felt>(log_quotient_degree, first)
        .map_err(|err| invalid(err.to_string()))?
        .shift_ratio;

    let mut constants = String::from(
        "\n# Preprocessed commitment, quotient's first coset shift and first recomposition weight,\n\
         # and preprocessed tree index mask and depth at each log blowup.\n",
    );

    for (index, log_blowup) in RECURSIVE_LOG_BLOWUPS.enumerate() {
        let raw_commitment = preprocessed_commitment(log_blowup).ok_or_else(|| {
            invalid(format!("no pinned preprocessed commitment for log blowup {log_blowup}"))
        })?;
        let commitment = Word::try_from(raw_commitment).map_err(|err| {
            invalid(format!("invalid preprocessed commitment for log blowup {log_blowup}: {err}"))
        })?;
        let quotient_inputs =
            quotient_recomposition_inputs::<Felt>(log_quotient_degree, log_blowup)
                .map_err(|err| invalid(err.to_string()))?;

        // The DEEP query procedure masks u32 query indices to the preprocessed tree's depth.
        let tree_depth = u32::from(preprocessed_log_height) + u32::from(log_blowup);
        if tree_depth > u32::BITS {
            return Err(invalid(format!(
                "log blowup {log_blowup}: preprocessed tree depth {tree_depth} exceeds u32 indices"
            )));
        }

        if index > 0 {
            constants.push('\n');
        }
        constants.push_str(&format!(
            "const PREPROCESSED_TRACE_COM_LOG_BLOWUP_{b} = [{c0}, {c1}, {c2}, {c3}]\n\
             const QUOTIENT_FIRST_SHIFT_LOG_BLOWUP_{b} = {shift}\n\
             const QUOTIENT_FIRST_WEIGHT_LOG_BLOWUP_{b} = {weight}\n\
             const PREPROCESSED_INDEX_MASK_LOG_BLOWUP_{b} = {index_mask}\n\
             const PREPROCESSED_TREE_DEPTH_LOG_BLOWUP_{b} = {tree_depth}\n",
            b = log_blowup,
            c0 = commitment[0].as_canonical_u64(),
            c1 = commitment[1].as_canonical_u64(),
            c2 = commitment[2].as_canonical_u64(),
            c3 = commitment[3].as_canonical_u64(),
            shift = quotient_inputs.first_shift.as_canonical_u64(),
            weight = quotient_inputs.first_weight.as_canonical_u64(),
            index_mask = (1u64 << tree_depth) - 1,
        ));
    }

    let mut procedure = String::from(
        "\n#! Returns the preprocessed commitment, the quotient's first coset shift and first\n\
         #! recomposition weight, and the preprocessed tree's index mask and depth. Fails if the\n\
         #! relation has no preprocessed commitment pinned for this log blowup.\n\
         #!\n\
         #! Inputs:  [log_blowup, ...]\n\
         #! Outputs: [PREPROCESSED_TRACE_COM, quotient_first_shift, quotient_first_weight,\n\
         #!           index_mask, tree_depth, ...]\n\
         pub proc blowup_constants(log_blowup: u8) -> (word, felt, felt, u32, u8)\n",
    );
    let render_row = |log_blowup: u8, indent: &str| {
        format!(
            "{indent}push.PREPROCESSED_TREE_DEPTH_LOG_BLOWUP_{log_blowup}\n\
             {indent}push.PREPROCESSED_INDEX_MASK_LOG_BLOWUP_{log_blowup}\n\
             {indent}push.QUOTIENT_FIRST_WEIGHT_LOG_BLOWUP_{log_blowup}\n\
             {indent}push.QUOTIENT_FIRST_SHIFT_LOG_BLOWUP_{log_blowup}\n\
             {indent}push.PREPROCESSED_TRACE_COM_LOG_BLOWUP_{log_blowup}\n"
        )
    };

    // Check the last row explicitly so an unsupported log blowup cannot select it by default.
    for (depth, log_blowup) in (first..last).enumerate() {
        let indent = "    ".repeat(depth + 1);
        procedure.push_str(&format!("{indent}dup eq.{log_blowup}\n{indent}if.true\n"));
        procedure.push_str(&format!("{indent}    drop\n"));
        procedure.push_str(&render_row(log_blowup, &format!("{indent}    ")));
        procedure.push_str(&format!("{indent}else\n"));
    }
    let indent = "    ".repeat(usize::from(last - first) + 1);
    procedure.push_str(&format!(
        "{indent}eq.{last} assert.err=\"no pinned preprocessed commitment for the proof's \
         log blowup\"\n"
    ));
    procedure.push_str(&render_row(last, &indent));
    for depth in (1..=usize::from(last - first)).rev() {
        procedure.push_str(&format!("{}end\n", "    ".repeat(depth)));
    }
    procedure.push_str("end\n");

    Ok(MasmBlowupConstantsTable {
        constants,
        procedure,
        quotient_shift_ratio,
    })
}

#[cfg(test)]
mod tests {
    use miden_core::Felt;
    use miden_stark::recursive::advice::RECURSIVE_LOG_BLOWUPS;

    use super::{
        MasmConstraintsEvalConfig, render_masm_blowup_constants, render_masm_constraints_eval,
    };

    fn config() -> MasmConstraintsEvalConfig<'static> {
        MasmConstraintsEvalConfig {
            generated_by: "test",
            layout_module: "miden::core::sys::test::layout",
            num_inputs: 16,
            num_eval_gates: 8,
            stream_len: 64,
            max_cycle_len_log: 5,
            num_airs: 4,
            fold_coefficient_offset: 44,
            quotient_shift_ratio: Felt::new_unchecked(2),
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

    #[test]
    fn blowup_table_checks_each_commitment_limb() {
        let min_blowup = *RECURSIVE_LOG_BLOWUPS.start();
        for log_blowup in RECURSIVE_LOG_BLOWUPS {
            for limb in 0..4 {
                for value in [Felt::ORDER - 1, Felt::ORDER, u64::MAX] {
                    let mut word = [0; 4];
                    word[limb] = value;
                    let result = render_masm_blowup_constants(min_blowup, 16, |b| {
                        Some(if b == log_blowup { word } else { [0; 4] })
                    });
                    assert_eq!(
                        result.is_ok(),
                        value < Felt::ORDER,
                        "log blowup {log_blowup}, limb {limb}, value {value}"
                    );
                }
            }
        }
    }

    /// Rejects missing commitments, incompatible quotient degrees, and preprocessed trees
    /// whose depth exceeds u32 query indices.
    #[test]
    fn invalid_blowup_table_inputs_are_refused() {
        let min_blowup = *RECURSIVE_LOG_BLOWUPS.start();
        let max_blowup = *RECURSIVE_LOG_BLOWUPS.end();
        let valid_commitment = |log_blowup: u8| Some([u64::from(log_blowup), 1, 2, 3]);

        // Missing commitment for one supported blowup.
        assert!(
            render_masm_blowup_constants(min_blowup, 16, |b| (b != max_blowup).then_some([0; 4]))
                .is_err()
        );
        // Quotient degree exceeds the smallest supported blowup.
        assert!(render_masm_blowup_constants(min_blowup + 1, 16, valid_commitment).is_err());
        // Preprocessed tree depth exceeds 32 bits at the largest supported blowup.
        let max_valid_height = u32::BITS as u8 - max_blowup;
        assert!(
            render_masm_blowup_constants(min_blowup, max_valid_height + 1, valid_commitment)
                .is_err()
        );
        render_masm_blowup_constants(min_blowup, max_valid_height, valid_commitment).unwrap();
    }
}
