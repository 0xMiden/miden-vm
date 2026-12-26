use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::num::NonZeroU32;
use std::{fmt::Write as _, fs, io, println};

use miden_ace::{
    EXT_DEGREE, InputKey, InputLayout, RecursiveAceCircuit,
    compiler::{
        CapturedAir, CompiledRelation, LayoutKind, MasmAuxTraceConfig, MasmBlowupConstantsTable,
        MasmConstraintsEvalConfig, MasmMemoryExtents, MasmMemoryLayout, OodScatterPlan,
        RelationGeometry, render_masm_aux_trace, render_masm_blowup_constants,
        render_masm_constraints_eval, render_masm_deep_queries, render_masm_ext2_power,
        render_proof_order_maps,
    },
};
use miden_air::vm::{
    MIDEN_AIR_COUNT,
    config::{self, PROTOCOL_ID},
};
use miden_air_definitions::vm::AIRS;
use miden_core::{
    Felt, WORD_SIZE, Word,
    crypto::hash::Eidos,
    field::{BasedVectorSpace, QuadFelt, TwoAdicField},
    program::KernelDescriptor,
};
use miden_crypto::hash::eidos::{BLOCK_LEN as EIDOS_BLOCK_WIDTH, domains::LMCS_LEAF};
use miden_stark::{
    ProofMode, config::relation_digest, pcs::PcsParams, recursive::advice::RECURSIVE_LOG_BLOWUPS,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Check,
    Write,
}

const CONSTRAINTS_EVAL_PATH: &str = "asm/sys/vm/constraints_eval.masm";
const VM_WRAPPER_PATH: &str = "asm/sys/vm/mod.masm";
const VM_LAYOUT_PATH: &str = "asm/sys/vm/layout.masm";
const STARK_CONSTANTS_PATH: &str = "asm/stark/constants.masm";
const VM_OOD_FRAMES_PATH: &str = "asm/sys/vm/ood_frames.masm";
const VM_AUX_TRACE_PATH: &str = "asm/sys/vm/aux_trace.masm";
const VM_DEEP_QUERIES_PATH: &str = "asm/sys/vm/deep_queries.masm";
const VM_PARAMETERS_PATH: &str = "asm/sys/vm/parameters.masm";
const FRI_HELPER_PATH: &str = "asm/pcs/fri/helper.masm";
const FRI_VERIFIER_PATH: &str = "asm/pcs/fri/frie2f4.masm";
const FRI_PARAMETERS_PATH: &str = "asm/pcs/fri/parameters.masm";
const VM_PUBLIC_INPUTS_PATH: &str = "asm/sys/vm/public_inputs.masm";
const SECURITY_ESTIMATOR_PATH: &str = "asm/stark/security.masm";
/// Per-AIR trace regions are padded to the LMCS sponge rate before concatenation.
const LMCS_ALIGNMENT: usize = config::SPONGE_RATE;

/// Felts moved by one `adv_pipe`.
///
/// This transport width governs block/segment arithmetic and destination alignment;
/// [`LMCS_ALIGNMENT`] independently governs column-padding widths.
const ADV_PIPE_BLOCK_FELTS: usize = 8;

/// Computes the relation digest used by recursive verification.
pub(crate) fn compute_relation_digest(circuit_digest: &[Felt; 4]) -> [Felt; 4] {
    relation_digest(PROTOCOL_ID, &Word::new(*circuit_digest))
}

/// Runs write (`--write`) or staleness-check (`--check`) mode.
pub fn run(mode: Mode) -> Result<(), String> {
    match mode {
        Mode::Check => check(),
        Mode::Write => write().map_err(|e| format!("{e}")),
    }
}

/// Runs the full regeneration flow.
///
/// Generation never accepts a new relation identity: the pinned digests in `miden_air::vm::config`
/// must already name the circuit the authored AIRs compile to.
fn write() -> io::Result<()> {
    let artifact = compute_artifacts()?;
    pinned_identity_matches_artifact(&artifact)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    write_artifacts(&artifact)
}

/// Checks generated artifacts against current AIR-derived values.
fn check() -> Result<(), String> {
    let artifact = compute_artifacts().map_err(|err| err.to_string())?;
    constraints_eval_masm_matches_artifact(&artifact)?;
    relation_digest_matches_artifact(&artifact)?;
    public_inputs_masm_matches_air()?;
    vm_geometry_matches_artifact(&artifact)?;
    common_security_estimator_matches_native()?;
    security_masm_matches_air()?;
    Ok(())
}

/// Generate a full computed snapshot from the authored AIRs.
fn compute_artifacts() -> io::Result<ComputedArtifacts> {
    let constants = read_file(STARK_CONSTANTS_PATH)?;
    let fri_capacity =
        parse_masm_const::<u64>(&constants, "FRI_FORWARD_REGION_SIZE", STARK_CONSTANTS_PATH)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let fri_start = parse_masm_const::<u32>(&constants, "FRI_COM_PTR", STARK_CONSTANTS_PATH)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if fri_capacity > u64::from(u32::MAX) + 1 - u64::from(fri_start) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "FRI workspace exceeds u32 memory"));
    }
    let fri_parameters = render_fri_parameters(
        config::pcs_params(),
        config::zk_pcs_params(),
        miden_air::precompiles::policy::precompile_pcs_params(),
        fri_capacity,
    )?;
    let captured = AIRS
        .iter()
        .map(CapturedAir::new)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let airs: Vec<_> = captured.iter().collect();
    let relation = CompiledRelation::from_captured(&airs, LMCS_ALIGNMENT)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    // The circuit topology is fixed across proof orders; MASM applies proof-order-specific ingest
    // scatter and fold-coefficient staging.
    let source = relation
        .build_circuit(LayoutKind::Masm)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let input_layout = source.layout();
    let circuit = RecursiveAceCircuit::try_from(
        source
            .to_ace()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?,
    )
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

    let num_quotient_chunks = input_layout.counts.num_quotient_chunks;
    if !num_quotient_chunks.is_power_of_two() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("quotient chunk count {num_quotient_chunks} is not a power of two"),
        ));
    }
    let log_quotient_degree = num_quotient_chunks.ilog2() as u8;

    let blowup_constants = render_masm_blowup_constants(
        log_quotient_degree,
        miden_air_definitions::vm::and8_lookup::columns::LOG_AND8_LOOKUP_TRACE_HEIGHT,
        config::eidos_preprocessed_commitment,
    )
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

    let circuit_digest = word_to_array(circuit.commitment);
    let relation_digest = compute_relation_digest(&circuit_digest);
    let vm_geometry =
        VmGeometry::from_compiled(relation.geometry(), input_layout, circuit.stream_len)?;
    let constraints_eval = render_constraints_eval_file(
        &circuit,
        blowup_constants.quotient_shift_ratio,
        &vm_geometry,
        max_periodic_cycle_len_log(relation.geometry())?,
    )?;
    let vm_ood_frames = render_vm_ood_frames(&vm_geometry)?;
    let vm_aux_trace = render_masm_aux_trace(&MasmAuxTraceConfig {
        generated_by: "make regenerate-constraints",
        boundary_module: "miden::core::sys::vm::parameters",
        correction_module: "miden::core::sys::vm::public_inputs",
        correction_procedure: "compute_outer_logup_correction",
        num_airs: MIDEN_AIR_COUNT,
    })
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

    let vm_parameters = render_vm_parameters(&vm_geometry, &relation_digest, &blowup_constants)?;

    Ok(ComputedArtifacts {
        num_inputs: circuit.num_inputs,
        num_eval_gates: circuit.num_eval_gates,
        stream_blocks: circuit.stream_len / 8,
        circuit_digest,
        relation_digest,
        constraints_eval,
        vm_ood_frames,
        vm_aux_trace,
        vm_deep_queries: render_masm_deep_queries(
            "make regenerate-constraints",
            "miden::core::sys::vm::parameters",
            true,
        ),
        vm_parameters,
        fri_parameters,
        fri_helper: render_fri_module(
            include_str!("templates/fri/helper.masm"),
            include_str!("templates/fri/remainder.masm"),
            "load_remainder",
        ),
        fri_verifier: render_fri_module(
            include_str!("templates/fri/frie2f4.masm"),
            include_str!("templates/fri/queries.masm"),
            "verify",
        ),
    })
}

/// Specialize the fixed-length loaders, evaluators and query loops. The MASM module
/// shares the fold and cursor operations and dispatches once before the query loop.
fn render_fri_module(module: &str, template: &str, prefix: &str) -> String {
    let mut procedures = String::new();
    for (variant, size, evaluate) in [
        ("half", "REMAINDER_HALF", "evaluate_fri_remainder_poly_max_degree_plus_1_half"),
        ("max", "REMAINDER_MAX", "evaluate_fri_remainder_poly_max_degree_plus_1"),
        ("blinded_half", "BLINDED_REMAINDER_HALF", "evaluate_blinded_remainder_half"),
        ("blinded_max", "BLINDED_REMAINDER_MAX", "evaluate_blinded_remainder_max"),
    ] {
        // Only the ordinary variants expose a standalone query verifier.
        let standalone_query = match variant {
            "half" | "max" => include_str!("templates/fri/standalone_query.masm"),
            _ => "",
        };
        procedures.push_str(
            &template
                .replace("{{standalone_query}}", standalone_query)
                .trim_start()
                .replace("{{variant}}", variant)
                .replace("{{coefficients}}", &format!("{size}_COEFFICIENTS"))
                .replace("{{blocks}}", &format!("{size}_BLOCKS"))
                .replace("{{evaluate}}", evaluate),
        );
        procedures.push('\n');
    }
    let dispatch = include_str!("templates/fri/dispatch.masm").replace("{{prefix}}", prefix);
    module
        .replace("{{specializations}}", procedures.trim_end())
        .replace("{{dispatch}}", dispatch.trim_end())
}

/// All three presets share the fold schedule. Only the blinded VM admits extra coefficients.
fn render_fri_parameters(
    vm: PcsParams,
    zk_vm: PcsParams,
    pvm: PcsParams,
    forward_capacity: u64,
) -> io::Result<String> {
    let presets = [vm, zk_vm, pvm];
    if presets.iter().any(|pcs| pcs.log_folding_arity() != 2) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the MASM FRI verifier requires folding arity four",
        ));
    }
    let log_final_degree = vm.log_final_degree();
    if presets.iter().any(|pcs| pcs.log_final_degree() != log_final_degree) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VM and PVM must share the MASM FRI remainder bound",
        ));
    }
    if vm.mode().is_blinded() || pvm.mode().is_blinded() || !zk_vm.mode().is_blinded() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "only the blinded VM must admit extra final coefficients",
        ));
    }
    if log_final_degree < 3 || usize::from(log_final_degree) >= Felt::TWO_ADICITY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the FRI remainder bound must fit u32 and contain at least eight coefficients",
        ));
    }
    let max_coefficients = 1u64 << log_final_degree;
    // At the terminal height there are no folds, so the PCS bound is the wire length.
    // Both the full and half remainders must contain whole eight-felt blocks.
    let blinded_max_coefficients = zk_vm.coefficient_bound(log_final_degree).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid blinded FRI remainder bound")
    })?;
    let limbs = <QuadFelt as BasedVectorSpace<Felt>>::DIMENSION;
    if !(blinded_max_coefficients * limbs).is_multiple_of(2 * ADV_PIPE_BLOCK_FELTS) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the blinded half remainder must contain whole eight-felt blocks",
        ));
    }
    // The smallest accepted blowup admits the tallest trace, regardless of the presets.
    // Each fold stores two words and removes two bits from the log height.
    let min_log_blowup = *RECURSIVE_LOG_BLOWUPS.start();
    let max_height = Felt::TWO_ADICITY.saturating_sub(usize::from(min_log_blowup));
    let layers = max_height
        .saturating_sub(usize::from(log_final_degree))
        .div_ceil(usize::from(vm.log_folding_arity()));
    let required_felts = (layers * 2 * WORD_SIZE + blinded_max_coefficients * limbs) as u64;
    if required_felts > forward_capacity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "FRI layers and remainder need {required_felts} felts, but the workspace has {forward_capacity}"
            ),
        ));
    }
    Ok(format!(
        "#! Shared fold-4 parameters for the VM and PVM recursive verifiers.\n\
         #! Remainder lengths count quadratic-extension coefficients.\n\n\
         # Generated by make regenerate-constraints. Do not edit.\n\n\
         pub const FRI_FOLD_ARITY = 4\n\
         pub const LOG_FINAL_DEGREE = {log_final_degree}\n\
         pub const REMAINDER_MAX_COEFFICIENTS = {max_coefficients}\n\
         pub const BLINDED_REMAINDER_MAX_COEFFICIENTS = {blinded_max_coefficients}\n"
    ))
}

struct VmGeometry {
    public_inputs_ptr: usize,
    num_public_values: usize,
    raw_preprocessed_widths: Vec<usize>,
    preprocessed_widths: Vec<usize>,
    preprocessed_width: usize,
    main_widths: Vec<usize>,
    main_width: usize,
    aux_widths: Vec<usize>,
    aux_width: usize,
    quotient_width: usize,
    row_width: usize,
    ood_row_felts: usize,
    ood_frame_felts: usize,
    ood_pipe_blocks: usize,
    aux_bus_boundary_ptr: usize,
    auxiliary_ace_inputs_ptr: usize,
    ace_circuit_stream_ptr: usize,
    /// Felt offset of AIR 0's first selector from `auxiliary_ace_inputs_ptr`.
    air_selector_offset: usize,
    /// Felt offset of AIR 0's fold-coefficient slot from `auxiliary_ace_inputs_ptr`.
    fold_coefficient_offset: usize,
}

impl VmGeometry {
    fn from_compiled(
        compiled: &RelationGeometry,
        input_layout: &InputLayout,
        stream_len: usize,
    ) -> io::Result<Self> {
        if compiled.airs.len() != MIDEN_AIR_COUNT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the compiled VM relation has {} AIRs, expected {MIDEN_AIR_COUNT}",
                    compiled.airs.len()
                ),
            ));
        }
        compiled
            .validate_masm_layout(input_layout)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        if compiled.num_public != miden_air::vm::NUM_PUBLIC_VALUES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VM ACE public values disagree with the statement schema",
            ));
        }
        let raw_preprocessed_widths: Vec<_> =
            compiled.airs.iter().map(|air| air.preprocessed.raw_width).collect();
        let preprocessed_widths: Vec<_> =
            compiled.airs.iter().map(|air| air.preprocessed.width).collect();
        let preprocessed_width = compiled.preprocessed_width;
        let main_widths: Vec<_> = compiled.airs.iter().map(|air| air.main.width).collect();
        let main_width = compiled.main_width;
        let aux_widths: Vec<_> = compiled.airs.iter().map(|air| air.aux.width).collect();
        let aux_width = compiled.aux_width;
        let quotient_width = compiled.quotient_width;
        let row_width = preprocessed_width + main_width + aux_width + quotient_width;

        let layout = read_file(VM_LAYOUT_PATH)?;
        let kernel_witness_ptr =
            parse_masm_const::<usize>(&layout, "KERNEL_WITNESS_PTR", VM_LAYOUT_PATH)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let kernel_witness_end = kernel_witness_ptr
            .checked_add(WORD_SIZE * KernelDescriptor::MAX_NUM_PROCEDURES)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "the kernel witness end overflows")
            })?;
        let constants = read_file(STARK_CONSTANTS_PATH)?;
        let state_start =
            parse_masm_const::<usize>(&constants, "RELATION_STATE_START", STARK_CONSTANTS_PATH)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let state_felts = kernel_witness_end.checked_sub(state_start).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "VM state ends before its anchor")
        })?;
        let scatter =
            vm_scatter_plan(&preprocessed_widths, &main_widths, &aux_widths, quotient_width)?;
        let memory = MasmMemoryLayout::new(
            &constants,
            input_layout,
            MasmMemoryExtents {
                state_felts,
                stream_felts: stream_len,
                query_row_felts: row_width,
                scatter_felts: scatter.table_felts(),
            },
        )
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

        let ood_index =
            require_input_index(input_layout, InputKey::Preprocessed { offset: 0, index: 0 })?;
        let next_ood_index =
            require_input_index(input_layout, InputKey::Preprocessed { offset: 1, index: 0 })?;
        let aux_bus_boundary_index =
            require_input_index(input_layout, InputKey::AuxBusBoundary(0))?;
        let auxiliary_ace_inputs_index = require_input_index(input_layout, InputKey::Alpha)?;
        let air_selector_offset = input_layout_extent(
            auxiliary_ace_inputs_index,
            require_input_index(input_layout, InputKey::IsFirstAir(0))?,
            "per-AIR selectors",
        )?;
        let fold_coefficient_index =
            require_input_index(input_layout, InputKey::MultiAirFoldCoeff(0))?;
        let fold_coefficient_offset = input_layout_extent(
            auxiliary_ace_inputs_index,
            fold_coefficient_index,
            "fold coefficients",
        )?;

        let ood_row_felts = input_layout_extent(ood_index, next_ood_index, "current OOD row")?;
        let ood_frame_felts = input_layout_extent(ood_index, aux_bus_boundary_index, "OOD frame")?;
        let input_ptr = |index| {
            memory
                .input_ptr(index)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
        };
        let aux_bus_boundary_ptr = input_ptr(aux_bus_boundary_index)?;
        let auxiliary_ace_inputs_ptr = input_ptr(auxiliary_ace_inputs_index)?;
        let ace_circuit_stream_ptr = input_ptr(input_layout.total_inputs)?;

        Ok(Self {
            public_inputs_ptr: memory.ace_inputs_start(),
            num_public_values: input_layout.counts.num_public,
            raw_preprocessed_widths,
            preprocessed_widths,
            preprocessed_width,
            main_widths,
            main_width,
            aux_widths,
            aux_width,
            quotient_width,
            row_width,
            ood_row_felts,
            ood_frame_felts,
            ood_pipe_blocks: ood_row_felts / ADV_PIPE_BLOCK_FELTS,
            aux_bus_boundary_ptr,
            auxiliary_ace_inputs_ptr,
            ace_circuit_stream_ptr,
            air_selector_offset,
            fold_coefficient_offset,
        })
    }
}

fn require_input_index(input_layout: &InputLayout, key: InputKey) -> io::Result<usize> {
    input_layout.index(key).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("VM ACE input layout is missing {key:?}"),
        )
    })
}

fn input_layout_extent(start: usize, end: usize, label: &str) -> io::Result<usize> {
    end.checked_sub(start)
        .and_then(|slots| slots.checked_mul(EXT_DEGREE))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("VM ACE {label} extent is reversed or overflows"),
            )
        })
}

/// Renders VM protocol constants, geometry, the message-width-specific LogUp power, and the
/// rendered `blowup_constants` table.
fn render_vm_parameters(
    geometry: &VmGeometry,
    relation_digest: &[Felt; 4],
    blowup_constants: &MasmBlowupConstantsTable,
) -> io::Result<String> {
    // The handwritten VM commitment-order pass solves Masking::size for these two
    // quotient degrees and the deployed one-eighth slack. The VM query reader consumes
    // one word of salt per private leaf.
    let zk = config::zk_pcs_params();
    let expected_mode = ProofMode::Blinded {
        extra_final_coefficients: NonZeroU32::new(16).unwrap(),
        salt_width: 4,
    };
    let degrees =
        miden_air::vm::AIRS.map(|air| miden_stark::log_quotient_degree::<Felt, QuadFelt, _>(&air));
    if degrees != [3, 3, 1, 1]
        || zk.log_final_degree() != 7
        || zk.mode() != expected_mode
        || zk.mask_coefficients(EXT_DEGREE) != Some(2 * zk.num_queries() + 6)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VM parameters no longer match the recursive trace geometry or private leaf layout",
        ));
    }
    let mut output = String::from(
        "# Generated by `make regenerate-constraints`. Do not edit.\n\n\
         use miden::core::stark::types\n\n\
         # Protocol commitments under the native Eidos configuration.\n",
    );
    let max_message_width =
        u32::try_from(miden_air_definitions::vm::logup::MIDEN_MAX_MESSAGE_WIDTH).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "LogUp message width exceeds u32")
        })?;
    for (index, felt) in relation_digest.iter().enumerate() {
        writeln!(output, "pub const RELATION_DIGEST_{index} = {}", felt.as_canonical_u64())
            .unwrap();
    }
    output.push_str("\n# Security parameters from miden_air::vm::security.\n");
    let air_shape = miden_air::vm::security::AIR_SHAPE;
    for (name, value) in [
        ("HASH_FN", miden_core::proof::HashFunction::Eidos as u64),
        ("FIELD_BITS", miden_stark::security::CHALLENGE_FIELD_BITS),
        ("COLLISION_RESISTANCE", u64::from(miden_stark::security::COLLISION_RESISTANCE)),
        (
            "NUM_OOD_POINTS",
            u64::from(miden_air_definitions::shared::geometry::NUM_OOD_POINTS),
        ),
        ("NUM_QUOTIENT_CHUNKS", u64::from(air_shape.num_quotient_chunks)),
        ("MAX_COMBO", u64::from(air_shape.max_combo)),
        ("MAX_MESSAGE_WIDTH", u64::from(max_message_width)),
        ("NUM_COMPOSED_CONSTRAINTS", u64::from(air_shape.num_composed_constraints)),
        ("MAX_CONSTRAINT_DEGREE", u64::from(air_shape.max_constraint_degree)),
        (
            "NUM_DEEP_TERMS",
            u64::from(air_shape.num_deep_terms.expect("the VM uses DEEP composition")),
        ),
        (
            "LOOKUP_FRACTIONS_PER_ROW",
            u64::from(miden_air::vm::security::LOOKUP_SHAPE.fractions_per_row),
        ),
    ] {
        writeln!(output, "pub const {name} = {value}").unwrap();
    }

    let and8_log_height =
        miden_air_definitions::vm::and8_lookup::columns::LOG_AND8_LOOKUP_TRACE_HEIGHT;
    writeln!(output, "\n# Fixed And8 preprocessed height.").unwrap();
    writeln!(output, "pub const AND8_LOOKUP_LOG_HEIGHT = {and8_log_height}").unwrap();
    output.push_str(&blowup_constants.constants);

    let air_names = AIRS.iter().map(|air| air.name()).collect::<Vec<_>>().join(", ");
    writeln!(output, "\n# Per-AIR widths in canonical order: {air_names}.").unwrap();
    writeln!(
        output,
        "# Preprocessed: {} raw columns -> {} aligned base felts = {}.",
        format_sum(&geometry.raw_preprocessed_widths),
        format_sum(&geometry.preprocessed_widths),
        geometry.preprocessed_width,
    )
    .unwrap();
    writeln!(
        output,
        "# Main: {} = {} aligned base felts.",
        format_sum(&geometry.main_widths),
        geometry.main_width,
    )
    .unwrap();
    writeln!(
        output,
        "# Auxiliary coordinates: {} = {} aligned base felts.",
        format_sum(&geometry.aux_widths),
        geometry.aux_width,
    )
    .unwrap();

    output.push_str(
        "\n# Query-row blocks and LMCS leaf frames, in commitment-group order.\n\
                     # Each block contains eight base felts.\n",
    );
    for (group, width) in [
        ("PREPROCESSED", geometry.preprocessed_width),
        ("MAIN", geometry.main_width),
        ("AUX", geometry.aux_width),
        ("QUOTIENT", geometry.quotient_width),
    ] {
        if width == 0 || !width.is_multiple_of(EIDOS_BLOCK_WIDTH) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "VM {group} query width {width} must be a positive multiple of {EIDOS_BLOCK_WIDTH}"
                ),
            ));
        }
        writeln!(output, "pub const {group}_ROW_DOUBLE_WORDS = {}", width / EIDOS_BLOCK_WIDTH)
            .unwrap();
        // Eidos frames each row separately. The four-felt salt occupies a full block,
        // and the quotient has an additional padded extension-field mask before the salt.
        let blinded_blocks = match group {
            "PREPROCESSED" => 0,
            "QUOTIENT" => 2,
            _ => 1,
        };
        for (prefix, extra_blocks) in [("", 0), ("BLINDED_", blinded_blocks)] {
            if !prefix.is_empty() && extra_blocks == 0 {
                continue;
            }
            let encoded_len = width
                .checked_add(extra_blocks * EIDOS_BLOCK_WIDTH)
                .and_then(|len| u32::try_from(len).ok())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("VM {group} LMCS encoded length exceeds u32"),
                    )
                })?;
            let cv = Eidos::init_chaining_word(LMCS_LEAF, encoded_len);
            writeln!(
                output,
                "pub const {prefix}{group}_LMCS_INIT_CV = [{}, {}, {}, {}]",
                cv[0], cv[1], cv[2], cv[3]
            )
            .unwrap();
        }
    }

    writeln!(output, "\n# VM ACE READ addresses derived from InputLayout.").unwrap();
    writeln!(
        output,
        "# Stack I/O: {} public values in {} base-field cells immediately before AUX_RAND_ELEM_PTR.",
        geometry.num_public_values,
        geometry.num_public_values * EXT_DEGREE,
    )
    .unwrap();
    writeln!(
        output,
        "# OOD frame: {} base felts; each current/next row has {} scalar evaluations.",
        geometry.ood_frame_felts, geometry.row_width
    )
    .unwrap();
    writeln!(
        output,
        "# Query scratch row: {} preprocessed + {} main + {} auxiliary + {} quotient felts.",
        geometry.preprocessed_width,
        geometry.main_width,
        geometry.aux_width,
        geometry.quotient_width
    )
    .unwrap();
    let shared_stark_slots = geometry.air_selector_offset / EXT_DEGREE;
    let selector_slots = geometry
        .fold_coefficient_offset
        .checked_sub(geometry.air_selector_offset)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VM ACE fold coefficients precede per-AIR selectors",
            )
        })?
        / EXT_DEGREE;
    let auxiliary_felts = geometry
        .ace_circuit_stream_ptr
        .checked_sub(geometry.auxiliary_ace_inputs_ptr)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VM ACE circuit stream precedes auxiliary inputs",
            )
        })?;
    let auxiliary_slots = auxiliary_felts / EXT_DEGREE;
    let padding_slots = auxiliary_slots
        .checked_sub(shared_stark_slots)
        .and_then(|slots| slots.checked_sub(selector_slots))
        .and_then(|slots| slots.checked_sub(MIDEN_AIR_COUNT))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VM ACE auxiliary allocation cannot fit STARK variables, selectors, and \
                 fold coefficients",
            )
        })?;
    writeln!(
        output,
        "# Auxiliary ACE inputs, in memory order (one slot = {EXT_DEGREE} base felts):\n\
         #   {shared_stark_slots} shared STARK slots; {selector_slots} selectors for {MIDEN_AIR_COUNT} AIRs;\n\
         #   {MIDEN_AIR_COUNT} fold coefficients; {padding_slots} alignment slots.\n\
         #   Total: {auxiliary_slots} slots ({auxiliary_felts} base felts)."
    )
    .unwrap();
    for (name, value) in [
        ("PUBLIC_INPUTS_PTR", geometry.public_inputs_ptr),
        ("AUX_BUS_BOUNDARY_PTR", geometry.aux_bus_boundary_ptr),
        ("AUXILIARY_ACE_INPUTS_PTR", geometry.auxiliary_ace_inputs_ptr),
        ("ACE_CIRCUIT_STREAM_PTR", geometry.ace_circuit_stream_ptr),
    ] {
        u32::try_from(value).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, format!("VM {name} exceeds u32 memory"))
        })?;
        writeln!(output, "pub const {name} = {value}").unwrap();
    }
    output.push_str("\n# Words of the normalized boundary array, two extension values per word.\n");
    for word in 1..MIDEN_AIR_COUNT * EXT_DEGREE / WORD_SIZE {
        writeln!(
            output,
            "pub const AUX_BOUNDARY_WORD_{word}_PTR = AUX_BUS_BOUNDARY_PTR + {}",
            word * WORD_SIZE
        )
        .unwrap();
    }
    writeln!(
        output,
        "\n#! Computes gamma = beta^{max_message_width}, using the VM's maximum LogUp message width.\n\
         #! Preserves caller stack values.\n\
         #!\n\
         #! Input:  [beta0, beta1, ...]\n\
         #! Output: [gamma0, gamma1, ...]\n\
         pub proc derive_logup_separator(beta: types::QuadFelt) -> types::QuadFelt"
    )
    .unwrap();
    for instruction in render_masm_ext2_power(max_message_width).lines() {
        writeln!(output, "    {instruction}").unwrap();
    }
    output.push_str("end\n");
    output.push_str(&blowup_constants.procedure);
    Ok(output)
}

fn vm_scatter_plan(
    preprocessed_widths: &[usize],
    main_widths: &[usize],
    aux_widths: &[usize],
    quotient_width: usize,
) -> io::Result<OodScatterPlan> {
    OodScatterPlan::new(preprocessed_widths, main_widths, aux_widths, quotient_width)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

fn render_vm_ood_frames(geometry: &VmGeometry) -> io::Result<String> {
    let plan = vm_scatter_plan(
        &geometry.preprocessed_widths,
        &geometry.main_widths,
        &geometry.aux_widths,
        geometry.quotient_width,
    )?;
    let proof_order_maps = render_proof_order_maps(MIDEN_AIR_COUNT)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

    let procedures = plan.render(&proof_order_maps);

    Ok(format!(
        r#"# GENERATED by `cargo run -p miden-core-lib --features constraints-tools --bin regenerate-constraints -- --write` — do not edit by hand.
use {{
    OOD_SCATTER_TABLE_PTR,
    PROOF_ORDER_IDS_PTR,
    PROOF_ORDER_POSITIONS_PTR,
}} from miden::core::stark::constants
use miden::core::stark::types

# Number of AIR instances in the relation.
# NUM_AIRS = {num_airs}

# Per-row OOD layout uses LMCS alignment {LMCS_ALIGNMENT}:
#   preprocessed: {preprocessed_parts} = {preprocessed} scalar evaluations
#   main:         {main_parts} = {main} scalar evaluations
#   aux:          {aux_parts} = {aux} scalar evaluations
#   quotient:     {quotient} scalar evaluations
# The advice stream supplies {ood_felts} base felts, read as {pipe_blocks} `adv_pipe` blocks.

{procedures}"#,
        num_airs = MIDEN_AIR_COUNT,
        preprocessed_parts = format_sum(&geometry.preprocessed_widths),
        preprocessed = geometry.preprocessed_width,
        main_parts = format_sum(&geometry.main_widths),
        main = geometry.main_width,
        aux_parts = format_sum(&geometry.aux_widths),
        aux = geometry.aux_width,
        quotient = geometry.quotient_width,
        ood_felts = geometry.ood_row_felts,
        pipe_blocks = geometry.ood_pipe_blocks,
    ))
}

fn format_sum(parts: &[usize]) -> String {
    parts.iter().map(usize::to_string).collect::<Vec<_>>().join(" + ")
}

fn write_artifacts(artifact: &ComputedArtifacts) -> io::Result<()> {
    write_file(CONSTRAINTS_EVAL_PATH, &artifact.constraints_eval)?;
    write_file(VM_OOD_FRAMES_PATH, &artifact.vm_ood_frames)?;
    write_file(VM_AUX_TRACE_PATH, &artifact.vm_aux_trace)?;
    write_file(VM_DEEP_QUERIES_PATH, &artifact.vm_deep_queries)?;
    write_file(VM_PARAMETERS_PATH, &artifact.vm_parameters)?;
    write_file(FRI_PARAMETERS_PATH, &artifact.fri_parameters)?;
    write_file(FRI_HELPER_PATH, &artifact.fri_helper)?;
    write_file(FRI_VERIFIER_PATH, &artifact.fri_verifier)?;
    println!(
        "wrote asm/sys/vm/constraints_eval.masm ({} inputs, {} eval gates, repeat.{})",
        artifact.num_inputs, artifact.num_eval_gates, artifact.stream_blocks
    );
    println!(
        "wrote VM recursive-verifier parameters, LogUp stage, DEEP queries, OOD frames and shared FRI verifier"
    );
    Ok(())
}

fn word_to_array(word: Word) -> [Felt; 4] {
    [word[0], word[1], word[2], word[3]]
}

fn render_constraints_eval_file(
    circuit: &RecursiveAceCircuit,
    quotient_shift_ratio: Felt,
    geometry: &VmGeometry,
    max_cycle_len_log: u32,
) -> io::Result<String> {
    render_masm_constraints_eval(&MasmConstraintsEvalConfig {
        generated_by: "cargo run -p miden-core-lib --features constraints-tools --bin \
                           regenerate-constraints -- --write",
        layout_module: "miden::core::sys::vm::parameters",
        num_inputs: circuit.num_inputs,
        num_eval_gates: circuit.num_eval_gates,
        stream_len: circuit.stream_len,
        max_cycle_len_log,
        num_airs: MIDEN_AIR_COUNT,
        // The VM's canonical READ layout reserves one fold-coefficient slot per AIR, so its
        // evaluator stages them from the proof-order maps; that block is what makes the circuit
        // order-invariant.
        fold_coefficient_offset: geometry.fold_coefficient_offset,
        quotient_shift_ratio,
        circuit_digest: circuit.commitment,
    })
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

fn max_periodic_cycle_len_log(geometry: &RelationGeometry) -> io::Result<u32> {
    if !geometry.shared_period.is_power_of_two() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "maximum AIR periodic cycle length must be a power of two",
        ));
    }
    Ok(geometry.shared_period.ilog2())
}

/// Verify that the ACE circuit constants in `constraints_eval.masm` match the current AIR.
pub fn constraints_eval_masm_matches_air() -> Result<(), String> {
    let artifact = compute_artifacts().map_err(|e| e.to_string())?;
    constraints_eval_masm_matches_artifact(&artifact)
}

fn constraints_eval_masm_matches_artifact(artifact: &ComputedArtifacts) -> Result<(), String> {
    let masm = read_file(CONSTRAINTS_EVAL_PATH).map_err(|e| e.to_string())?;
    if masm != artifact.constraints_eval {
        return Err(format!("{CONSTRAINTS_EVAL_PATH} is stale"));
    }
    Ok(())
}

/// Verify that RELATION_DIGEST in `crates/air/generated/src/vm/config.rs` and
/// `sys/vm/parameters.masm` matches the current AIR.
pub fn relation_digest_matches_air() -> Result<(), String> {
    let artifact = compute_artifacts().map_err(|e| e.to_string())?;
    relation_digest_matches_artifact(&artifact)
}

/// Checks the pinned relation identity against the circuit the authored AIRs compile to.
fn pinned_identity_matches_artifact(artifact: &ComputedArtifacts) -> Result<(), String> {
    const UPDATE_HINT: &str = "an intentional relation change must update the pinned constants \
                               in crates/air/generated/src/vm/config.rs before regenerating";
    if config::ACE_CIRCUIT_DIGEST != artifact.circuit_digest {
        return Err(format!(
            "ACE_CIRCUIT_DIGEST in crates/air/generated/src/vm/config.rs is stale (it binds the \
             transcript to the one circuit the recursive verifier evaluates): expected {:?}; \
             {UPDATE_HINT}",
            artifact.circuit_digest.map(|felt| felt.as_canonical_u64())
        ));
    }
    if config::RELATION_DIGEST != artifact.relation_digest {
        return Err(format!(
            "RELATION_DIGEST in crates/air/generated/src/vm/config.rs is stale: expected {:?}; \
             {UPDATE_HINT}",
            artifact.relation_digest.map(|felt| felt.as_canonical_u64())
        ));
    }
    Ok(())
}

fn relation_digest_matches_artifact(artifact: &ComputedArtifacts) -> Result<(), String> {
    pinned_identity_matches_artifact(artifact)?;

    if read_file(VM_PARAMETERS_PATH).map_err(|err| err.to_string())? != artifact.vm_parameters {
        return Err(format!("{VM_PARAMETERS_PATH} is stale"));
    }

    // The generated map/scatter hook is specialized to one block per AIR. A stale value would
    // leave an AIR without a routed out-of-domain segment.
    let ood_frames = read_file(VM_OOD_FRAMES_PATH).map_err(|e| e.to_string())?;
    let scatter_airs = parse_masm_const::<usize>(&ood_frames, "NUM_AIRS", VM_OOD_FRAMES_PATH)?;
    if scatter_airs != MIDEN_AIR_COUNT {
        return Err("NUM_AIRS in sys/vm/ood_frames.masm is stale".into());
    }

    Ok(())
}

/// Verify that Miden VM public-input constants match the current AIR set.
pub(crate) fn public_inputs_masm_matches_air() -> Result<(), String> {
    let public_inputs = read_file(VM_PUBLIC_INPUTS_PATH).map_err(|e| e.to_string())?;
    let num_miden_airs =
        parse_masm_const::<usize>(&public_inputs, "NUM_MIDEN_AIRS", VM_PUBLIC_INPUTS_PATH)?;
    if num_miden_airs != MIDEN_AIR_COUNT {
        return Err("NUM_MIDEN_AIRS in sys/vm/public_inputs.masm is stale".into());
    }

    Ok(())
}

/// Checks generated parameters and verifier hooks against the AIR geometry.
pub fn vm_geometry_matches_air() -> Result<(), String> {
    let artifact = compute_artifacts().map_err(|e| e.to_string())?;
    vm_geometry_matches_artifact(&artifact)
}

fn vm_geometry_matches_artifact(artifact: &ComputedArtifacts) -> Result<(), String> {
    for (path, expected) in [
        (VM_AUX_TRACE_PATH, artifact.vm_aux_trace.as_str()),
        (VM_DEEP_QUERIES_PATH, artifact.vm_deep_queries.as_str()),
        (VM_OOD_FRAMES_PATH, artifact.vm_ood_frames.as_str()),
        (VM_PARAMETERS_PATH, artifact.vm_parameters.as_str()),
        (FRI_PARAMETERS_PATH, artifact.fri_parameters.as_str()),
        (FRI_HELPER_PATH, artifact.fri_helper.as_str()),
        (FRI_VERIFIER_PATH, artifact.fri_verifier.as_str()),
    ] {
        let actual = read_file(path).map_err(|e| e.to_string())?;
        if actual != expected {
            return Err(format!("{path} is stale; run `make regenerate-constraints`"));
        }
    }

    Ok(())
}

/// Checks the common estimator's relation-independent constants against `miden_stark::security`
/// and the recursive verifier's parameter envelope.
///
/// The parity tests compare final native and MASM levels. This check covers the constants
/// independently, including values from rounds that do not determine the final level for the
/// deployed relations. [`security_masm_matches_air`] and the PVM's
/// `pvm_security_masm_matches_air` check each relation's shape against the estimator's bounds.
pub fn common_security_estimator_matches_native() -> Result<(), String> {
    use miden_stark::{recursive::advice::RECURSIVE_LOG_FOLDING_ARITY, security};

    let estimator = read_file(SECURITY_ESTIMATOR_PATH).map_err(|e| e.to_string())?;
    let parsed = |name: &str| parse_masm_const::<u64>(&estimator, name, SECURITY_ESTIMATOR_PATH);
    let whole_bits = |q16: u64| q16 >> security::FIXED_POINT_FRACTIONAL_BITS;
    let log_blowup_min = *RECURSIVE_LOG_BLOWUPS.start();
    let folding_base =
        security::folding_base(RECURSIVE_LOG_FOLDING_ARITY).map_err(|err| err.to_string())?;
    for (name, expected) in [
        ("FP_SHIFT", u64::from(security::FIXED_POINT_FRACTIONAL_BITS)),
        ("FP_ONE", security::FIXED_POINT_ONE),
        ("LOG2_E_FP", security::LOG2_E),
        ("CHALLENGE_SAMPLE_BITS", whole_bits(security::EIDOS_CHALLENGE_SAMPLE_BITS)),
        ("SECURITY_CAP_BITS", whole_bits(security::SECURITY_CAP)),
        // Accepting an OOD point conditions on a base-field rejection, which costs one Q16 unit.
        ("OOD_CAP_BITS", whole_bits(security::SECURITY_CAP - 1)),
        ("FOLDING_BITS_BEFORE_DOMAIN", whole_bits(folding_base)),
        // The smallest log blowup admits the fewest quotient chunks.
        ("MAX_CONSTRAINT_DEGREE", (1u64 << log_blowup_min) + 1),
    ] {
        if parsed(name)? != expected {
            return Err(format!("{name} in {SECURITY_ESTIMATOR_PATH} is stale"));
        }
    }

    // For dimension dH, round log2(2^(b+1)/(2^b+d)) down. The finite-height correction
    // uses d = 1 for both layouts, which is conservative for the blinded dimension 9H/8.
    let one = security::FIXED_POINT_ONE as f64;
    for log_blowup in RECURSIVE_LOG_BLOWUPS {
        let rate_bound = f64::from(1u32 << log_blowup) + 1.0;
        let udr_rate = |dimension: f64| {
            let denominator = f64::from(1u32 << log_blowup) + dimension;
            ((f64::from(log_blowup) + 1.0 - denominator.log2()) * one).floor() as u64
        };
        let udr_correction = 2.0 * core::f64::consts::LOG2_E / rate_bound * one;
        for (name, expected) in [
            (
                format!("BITS_PER_QUERY_{log_blowup}_FP"),
                security::bits_per_query(u32::from(log_blowup)),
            ),
            (format!("UDR_QUERY_RATE_{log_blowup}_FP"), udr_rate(1.0)),
            (format!("BLINDED_UDR_QUERY_RATE_{log_blowup}_FP"), udr_rate(9.0 / 8.0)),
            (format!("UDR_QUERY_CORRECTION_{log_blowup}_FP"), udr_correction.ceil() as u64),
        ] {
            if parsed(&name)? != expected {
                return Err(format!("{name} in {SECURITY_ESTIMATOR_PATH} is stale"));
            }
        }
    }

    // The verifier's `LOG_HEIGHT_MAX` is `LOG_LDE_SIZE_MAX - LOG_BLOWUP_MIN`.
    let constants = read_file(STARK_CONSTANTS_PATH).map_err(|e| e.to_string())?;
    let stark_constant =
        |name: &str| parse_masm_const::<u64>(&constants, name, STARK_CONSTANTS_PATH);
    if parsed("MAX_LOG_HEIGHT")?
        != stark_constant("LOG_LDE_SIZE_MAX")? - stark_constant("LOG_BLOWUP_MIN")?
    {
        return Err(format!("MAX_LOG_HEIGHT in {SECURITY_ESTIMATOR_PATH} is stale"));
    }
    Ok(())
}

/// Checks the MVM descriptor against the common estimator's bounds and the MVM wrapper.
///
/// The estimator's closed-form rounds hold only while the MVM shape satisfies its documented
/// bounds. `air_shape_matches_symbolic` checks the stored shape against the AIRs; the checks below
/// fail if that shape leaves the estimator envelope. They also pin the estimator's minimum height
/// to the MVM wrapper's.
pub fn security_masm_matches_air() -> Result<(), String> {
    let estimator = read_file(SECURITY_ESTIMATOR_PATH).map_err(|e| e.to_string())?;
    let wrapper = read_file(VM_WRAPPER_PATH).map_err(|e| e.to_string())?;
    let air_shape = miden_air::vm::security::AIR_SHAPE;
    let parsed = |name: &str| parse_masm_const::<u64>(&estimator, name, SECURITY_ESTIMATOR_PATH);
    let lookup = air_shape.lookup.expect("the MVM uses a lookup argument");
    let lookup_coefficient =
        (u64::from(lookup.max_message_width) + 2) * u64::from(lookup.fractions_per_row);
    let max_boundary_terms = u64::from(miden_air::vm::security::FIXED_LOOKUP_ERROR_TERMS)
        + KernelDescriptor::MAX_NUM_PROCEDURES as u64;
    if u64::from(air_shape.num_composed_constraints) > parsed("MAX_COMPOSED_CONSTRAINTS")? {
        return Err("the MVM composed-constraint count exceeds the estimator envelope".into());
    }
    if u64::from(air_shape.max_constraint_degree) > parsed("MAX_CONSTRAINT_DEGREE")? {
        return Err("the MVM constraint degree exceeds the estimator envelope".into());
    }
    if u64::from(air_shape.num_deep_terms.expect("the MVM uses DEEP composition"))
        > parsed("MAX_DEEP_TERMS")?
    {
        return Err("the MVM DEEP term count exceeds the estimator envelope".into());
    }
    if lookup_coefficient < parsed("MIN_LOOKUP_COEFFICIENT")? {
        return Err("the MVM lookup coefficient falls below the estimator envelope".into());
    }
    if lookup_coefficient > parsed("MAX_LOOKUP_COEFFICIENT")? {
        return Err("the MVM lookup coefficient exceeds the estimator envelope".into());
    }
    if max_boundary_terms > parsed("MAX_BOUNDARY_TERMS")? {
        return Err("the MVM boundary-term maximum exceeds the estimator envelope".into());
    }
    if parsed("MIN_LOG_HEIGHT")?
        != parse_masm_const::<u64>(&wrapper, "LOG_HEIGHT_MIN", VM_WRAPPER_PATH)?
    {
        return Err(format!("MIN_LOG_HEIGHT in {SECURITY_ESTIMATOR_PATH} is stale"));
    }

    let parameters = read_file(VM_PARAMETERS_PATH).map_err(|err| err.to_string())?;
    let wrapper_source = (&wrapper, VM_WRAPPER_PATH);
    let parameters_source = (&parameters, VM_PARAMETERS_PATH);
    for (name, (source, path), expected) in [
        ("HASH_FN", parameters_source, miden_core::proof::HashFunction::Eidos as u64),
        ("FIELD_BITS", parameters_source, miden_stark::security::CHALLENGE_FIELD_BITS),
        (
            "COLLISION_RESISTANCE",
            parameters_source,
            u64::from(miden_stark::security::COLLISION_RESISTANCE),
        ),
        (
            "NUM_OOD_POINTS",
            parameters_source,
            u64::from(miden_air_definitions::shared::geometry::NUM_OOD_POINTS),
        ),
        (
            "NUM_QUOTIENT_CHUNKS",
            parameters_source,
            u64::from(air_shape.num_quotient_chunks),
        ),
        ("MAX_COMBO", parameters_source, u64::from(air_shape.max_combo)),
        (
            "MAX_MESSAGE_WIDTH",
            parameters_source,
            miden_air::vm::security::LOOKUP_SHAPE.max_message_width as u64,
        ),
        (
            "NUM_COMPOSED_CONSTRAINTS",
            parameters_source,
            miden_air::vm::security::AIR_SHAPE.num_composed_constraints as u64,
        ),
        (
            "MAX_CONSTRAINT_DEGREE",
            parameters_source,
            miden_air::vm::security::AIR_SHAPE.max_constraint_degree as u64,
        ),
        (
            "NUM_DEEP_TERMS",
            parameters_source,
            miden_air::vm::security::AIR_SHAPE
                .num_deep_terms
                .expect("the MVM uses DEEP composition") as u64,
        ),
        (
            "FIXED_LOOKUP_ERROR_TERMS",
            wrapper_source,
            miden_air::vm::security::FIXED_LOOKUP_ERROR_TERMS as u64,
        ),
        (
            "LOOKUP_FRACTIONS_PER_ROW",
            parameters_source,
            miden_air::vm::security::LOOKUP_SHAPE.fractions_per_row as u64,
        ),
        (
            "MAX_NUM_KERNEL_PROCEDURES",
            wrapper_source,
            KernelDescriptor::MAX_NUM_PROCEDURES as u64,
        ),
    ] {
        let actual = parse_masm_const::<u64>(source, name, path)?;
        if actual != expected {
            return Err(format!("{name} in {path} is stale"));
        }
    }

    Ok(())
}

fn parse_masm_const<T: core::str::FromStr>(
    masm: &str,
    name: &str,
    file_label: &str,
) -> Result<T, String>
where
    T::Err: core::fmt::Debug,
{
    let prefix = format!("const {name} = ");
    let metadata_prefix = format!("# {name} = ");
    masm.lines()
        .find_map(|line| {
            let line = line.trim();
            let value = line
                .strip_prefix("pub ")
                .unwrap_or(line)
                .strip_prefix(&prefix)
                .or_else(|| line.strip_prefix(&metadata_prefix))?;
            let value = value.split('#').next().unwrap_or(value).trim();
            value.parse::<T>().ok()
        })
        .ok_or_else(|| format!("constant {name} not found in {file_label}"))
}

fn read_file(rel_path: &str) -> io::Result<String> {
    let path = format!("{}/{}", env!("CARGO_MANIFEST_DIR"), rel_path);
    fs::read_to_string(&path)
        .map_err(|e| io::Error::new(e.kind(), format!("failed to read {path}: {e}")))
}

fn write_file(rel_path: &str, contents: &str) -> io::Result<()> {
    let path = format!("{}/{}", env!("CARGO_MANIFEST_DIR"), rel_path);
    fs::write(&path, contents)
        .map_err(|e| io::Error::new(e.kind(), format!("failed to write {path}: {e}")))
}

struct ComputedArtifacts {
    num_inputs: usize,
    num_eval_gates: usize,
    stream_blocks: usize,
    circuit_digest: [Felt; 4],
    relation_digest: [Felt; 4],
    constraints_eval: String,
    vm_ood_frames: String,
    vm_aux_trace: String,
    vm_deep_queries: String,
    vm_parameters: String,
    /// Shared FRI constants derived from the matching native VM and PVM presets.
    fri_parameters: String,
    fri_helper: String,
    fri_verifier: String,
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec};

    use super::*;

    #[test]
    fn fri_parameters_check_arity_alignment_and_capacity() {
        let params = |blowup, fold, degree| PcsParams::new(blowup, fold, degree, 27).unwrap();
        let vm = config::pcs_params();
        let zk = config::zk_pcs_params();
        // Eleven eight-felt layer records and 144 quadratic extension coefficients.
        let expected = render_fri_parameters(vm, zk, vm, 376).unwrap();
        assert!(expected.contains("pub const BLINDED_REMAINDER_MAX_COEFFICIENTS = 144\n"));
        assert!(render_fri_parameters(vm, zk, vm, 375).is_err());
        for log_blowup in RECURSIVE_LOG_BLOWUPS {
            let same_fri = params(log_blowup, 2, 7);
            let same_zk = same_fri.with_mode(zk.mode()).unwrap();
            assert!(render_fri_parameters(same_fri, same_zk, same_fri, 375).is_err());
            assert_eq!(
                render_fri_parameters(vm, zk, same_fri, 512).unwrap(),
                expected,
                "blowup must not affect FRI coefficient parameters"
            );
        }
        let blinded = |extra| ProofMode::Blinded {
            extra_final_coefficients: NonZeroU32::new(extra).unwrap(),
            salt_width: 4,
        };
        let unaligned = vm.with_mode(blinded(10)).unwrap();
        assert!(render_fri_parameters(vm, unaligned, vm, 512).is_err());
        assert!(render_fri_parameters(vm, vm, vm, 512).is_err());
        assert!(render_fri_parameters(vm, zk, zk, 512).is_err());
        for unsupported_fold in [1, 3] {
            let other = params(3, unsupported_fold, 7);
            assert!(render_fri_parameters(vm, zk, other, 512).is_err());
            assert!(render_fri_parameters(other, zk, vm, 512).is_err());
            let other_zk = other.with_mode(zk.mode()).unwrap();
            assert!(render_fri_parameters(vm, other_zk, vm, 512).is_err());
        }
        let smaller = params(3, 2, 6);
        let smaller_zk = smaller.with_mode(blinded(8)).unwrap();
        assert!(render_fri_parameters(vm, zk, smaller, 512).is_err());
        assert!(render_fri_parameters(vm, smaller_zk, vm, 512).is_err());
        // Twelve layer records and at most 72 quadratic extension coefficients.
        assert!(render_fri_parameters(smaller, smaller_zk, smaller, 240).is_ok());
        assert!(render_fri_parameters(smaller, smaller_zk, smaller, 239).is_err());
        for (unsupported_degree, extra) in [(2, 1), (8, 32), (32, 1 << 29)] {
            let other = params(3, 2, unsupported_degree);
            let other_zk = other.with_mode(blinded(extra)).unwrap();
            assert!(render_fri_parameters(other, other_zk, other, 512).is_err());
        }
    }

    /// A group every AIR occupies is indexed correctly by proof-order position, and one with a
    /// single occupant needs no table at all. Anything between the two would address past the
    /// group's slots, so the renderer must refuse it instead of emitting it.
    #[test]
    fn scatter_plan_rejects_partially_occupied_commitment_groups() {
        // The VM preprocessed commitment group is occupied only by `MidenAir::And8Lookup`.
        assert!(vm_scatter_plan(&[0, 0, 0, 16], &[8; 4], &[8; 4], 8).is_ok());
        // Every AIR occupies the group.
        assert!(vm_scatter_plan(&[16; 4], &[8; 4], &[8; 4], 8).is_ok());
        // Two of four: the proof-order position no longer indexes the group's slots.
        let Err(partial) = vm_scatter_plan(&[16, 0, 0, 16], &[8; 4], &[8; 4], 8) else {
            panic!("a partially occupied group must be refused");
        };
        assert!(
            partial
                .to_string()
                .contains("preprocessed commitment group is occupied by 2 of 4"),
            "unexpected refusal: {partial}"
        );
    }

    /// Synthetic row widths with configurable preprocessed occupancy and the VM auxiliary layout.
    fn scatter_test_geometry(preprocessed_widths: &[usize]) -> VmGeometry {
        let preprocessed_widths = preprocessed_widths.to_vec();
        let main_widths = vec![8; preprocessed_widths.len()];
        let aux_widths = vec![8; preprocessed_widths.len()];
        let preprocessed_width: usize = preprocessed_widths.iter().sum();
        let main_width: usize = main_widths.iter().sum();
        let aux_width: usize = aux_widths.iter().sum();
        let quotient_width = 8;
        let row_width = preprocessed_width + main_width + aux_width + quotient_width;
        VmGeometry {
            public_inputs_ptr: 0,
            num_public_values: 32,
            raw_preprocessed_widths: preprocessed_widths.clone(),
            preprocessed_widths,
            preprocessed_width,
            main_widths,
            main_width,
            aux_widths,
            aux_width,
            quotient_width,
            row_width,
            ood_row_felts: row_width * EXT_DEGREE,
            ood_frame_felts: 2 * row_width * EXT_DEGREE,
            ood_pipe_blocks: row_width * EXT_DEGREE / ADV_PIPE_BLOCK_FELTS,
            aux_bus_boundary_ptr: 0,
            auxiliary_ace_inputs_ptr: 0,
            // Auxiliary slots: 10 shared, 12 selectors, 4 fold coefficients, 2 padding.
            ace_circuit_stream_ptr: 28 * EXT_DEGREE,
            air_selector_offset: 10 * EXT_DEGREE,
            fold_coefficient_offset: 22 * EXT_DEGREE,
        }
    }

    #[test]
    fn deep_query_parameters_reject_empty_or_unaligned_rows() {
        let mut geometry = scatter_test_geometry(&[0, 0, 0, 8]);
        for invalid_width in [0, EIDOS_BLOCK_WIDTH - 1] {
            geometry.main_width = invalid_width;
            let error = render_vm_parameters(
                &geometry,
                &[Felt::ZERO; 4],
                &MasmBlowupConstantsTable::default(),
            )
            .unwrap_err();
            assert!(error.to_string().contains("MAIN query width"), "{error}");
        }
    }

    #[test]
    fn auxiliary_input_layout_rejects_reversed_or_truncated_regions() {
        let assert_rejected = |geometry: &VmGeometry, expected: &str| {
            let error = render_vm_parameters(
                geometry,
                &[Felt::ZERO; 4],
                &MasmBlowupConstantsTable::default(),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(error.to_string(), expected);
        };

        let mut geometry = scatter_test_geometry(&[0, 0, 0, 8]);
        geometry.air_selector_offset = geometry.fold_coefficient_offset + EXT_DEGREE;
        assert_rejected(&geometry, "VM ACE fold coefficients precede per-AIR selectors");

        let mut geometry = scatter_test_geometry(&[0, 0, 0, 8]);
        geometry.auxiliary_ace_inputs_ptr = geometry.ace_circuit_stream_ptr + EXT_DEGREE;
        assert_rejected(&geometry, "VM ACE circuit stream precedes auxiliary inputs");

        let mut geometry = scatter_test_geometry(&[0, 0, 0, 8]);
        geometry.ace_circuit_stream_ptr = geometry.fold_coefficient_offset;
        assert_rejected(
            &geometry,
            "VM ACE auxiliary allocation cannot fit STARK variables, selectors, and \
             fold coefficients",
        );
    }
}
