//! Behavioral oracles for the PVM statement and shape transcript hook.

use miden_air::precompiles::{
    ChipletAir, ChipletMultiAir, PVM_RELATION_DIGEST,
    protocol::{PVM_PREPROCESSED_COMMITMENT, eidos_preprocessed_commitment},
};
use miden_core::{Felt, Word, field::QuadFelt};
use miden_crypto::hash::eidos::MidenEidosChallenger;
use miden_precompiles_stark::setup::config::eidos_config;
use miden_stark::{
    TraceShape,
    air::Statement,
    config::protocol_challenger,
    grinding::{FoldingGrinding, GrindingSchedule, PcsGrinding},
    pcs::PcsParams,
    recursive::advice::packed_proof_parameters,
};
use p3_challenger::{CanObserve, FieldChallenger};

use super::pvm_layout_const;
use crate::helpers::{masm_push_word, masm_store_felts, read_memory_felt, stark_constant};

const ROOT: [u64; 4] = [101, 102, 103, 104];
const HEIGHTS: [u8; 12] = [6, 7, 8, 16, 10, 11, 12, 13, 14, 15, 9, 17];
const MAIN_COMMITMENT: [u64; 4] = [201, 202, 203, 204];

pub(super) fn statement_challenger(
    params: PcsParams,
    grinding: GrindingSchedule,
    root: Word,
    heights: Vec<u8>,
) -> MidenEidosChallenger {
    let config = eidos_config(params, grinding, PVM_RELATION_DIGEST.map(Felt::new_unchecked));
    let mut challenger = protocol_challenger(&config);
    challenger.observe_slice(
        &eidos_preprocessed_commitment(params.log_blowup())
            .unwrap()
            .map(Felt::new_unchecked),
    );
    let statement = Statement::<Felt, QuadFelt, _>::new(
        ChipletMultiAir::new(),
        vec![(ChipletAir::TRANSCRIPT_EVAL_INDEX, root.as_elements().to_vec())],
        vec![],
    )
    .expect("PVM statement must match the native relation");
    let shape =
        TraceShape::from_log_heights::<Felt, QuadFelt, _>(statement.airs(), heights).unwrap();
    statement.observe(&mut challenger, &shape);
    challenger
}

fn pvm_masm_const(name: &str) -> u64 {
    let source = include_str!("../../asm/sys/pvm/parameters.masm");
    let prefix = format!("pub const {name} = ");
    source
        .lines()
        .find_map(|line| line.trim().strip_prefix(&prefix)?.parse().ok())
        .unwrap_or_else(|| panic!("missing PVM MASM constant {name}"))
}

fn pvm_word(prefix: &str) -> [u64; 4] {
    core::array::from_fn(|index| pvm_masm_const(&format!("{prefix}_{index}")))
}

fn stage_statement_and_shape() -> String {
    let root = masm_push_word(&Word::new(ROOT.map(Felt::new_unchecked)));
    let heights =
        masm_store_felts(&HEIGHTS.map(Felt::from_u8), stark_constant("LOG_AIR_TRACE_LENGTHS_PTR"));
    format!(
        r#"
        # Both words must be overwritten, including every high extension coordinate.
        push.99.98.97.96
        push.PUBLIC_INPUTS_PTR mem_storew_le
        push.PUBLIC_INPUTS_PTR add.4 mem_storew_le dropw

        {root}
        exec.public_inputs::stage_public_root
        {heights}
        "#,
    )
}

/// Returns the source and its advice stack, which holds the two proof-parameter felts.
fn transcript_source(params: PcsParams, grinding: &GrindingSchedule) -> (String, [u64; 2]) {
    let setup = stage_statement_and_shape();
    let main = masm_push_word(&Word::new(MAIN_COMMITMENT.map(Felt::new_unchecked)));
    let relation = masm_push_word(&Word::new(pvm_word("RELATION_DIGEST").map(Felt::new_unchecked)));
    let preprocessed =
        masm_push_word(&Word::new(PVM_PREPROCESSED_COMMITMENT.map(Felt::new_unchecked)));
    let parameters = packed_proof_parameters(&params, grinding).unwrap();
    let log_height = HEIGHTS.iter().max().unwrap();
    let source = format!(
        r#"
        use {{
            LOG_TRACE_LENGTH_PTR, PREPROCESSED_TRACE_COM_PTR, RELATION_DIGEST_PTR
        }} from miden::core::stark::constants
        use miden::core::stark::random_coin
        use miden::core::stark::utils
        use {{PUBLIC_INPUTS_PTR}} from miden::core::sys::pvm::layout
        use miden::core::sys::pvm::public_inputs

        begin
            {setup}

            {relation}
            mem_storew_le.RELATION_DIGEST_PTR dropw
            {preprocessed}
            mem_storew_le.PREPROCESSED_TRACE_COM_PTR dropw

            exec.utils::load_proof_parameters
            push.{log_height} mem_store.LOG_TRACE_LENGTH_PTR
            exec.random_coin::init_seed

            exec.public_inputs::process_public_inputs

            {main}
            exec.random_coin::observe_word
            exec.random_coin::sample_felt
            swap drop
        end
        "#,
    );
    (source, parameters.map(|felt| felt.as_canonical_u64()))
}

#[rstest::rstest]
#[case::uniform(FoldingGrinding::uniform(4))]
#[case::partially_filled_block(FoldingGrinding::per_round(&[4, 0, 6, 2, 0]).unwrap())]
fn pvm_public_input_hook_matches_the_rust_challenger(#[case] folding: FoldingGrinding) {
    let params = PcsParams::new(3, 2, 7, 27).unwrap();
    let grinding = GrindingSchedule::from_pcs(PcsGrinding::new(12, folding, 17).unwrap());
    let (source, advice) = transcript_source(params, &grinding);
    let (output, _) = build_test!(&source, &[], &advice)
        .execute_for_output()
        .expect("PVM public-input hook must execute");

    let public_inputs_ptr = pvm_layout_const("PUBLIC_INPUTS_PTR");
    let preprocessed_com_ptr = stark_constant("PREPROCESSED_TRACE_COM_PTR");
    let mut challenger = statement_challenger(
        params,
        grinding,
        Word::new(ROOT.map(Felt::new_unchecked)),
        HEIGHTS.to_vec(),
    );
    challenger.observe_slice(&MAIN_COMMITMENT.map(Felt::new_unchecked));
    let mut cv_oracle = challenger.clone();
    let expected_cv: [Felt; 4] = core::array::from_fn(|_| cv_oracle.sample_algebra_element());
    let expected_sample: Felt = challenger.sample_algebra_element();

    for (i, expected) in expected_cv.iter().enumerate() {
        assert_eq!(
            read_memory_felt(&output, stark_constant("RANDOM_COIN_CV_PTR") + i as u32),
            *expected,
            "Eidos transcript CV differs at index {i}"
        );
    }
    assert_eq!(output.stack.get_element(0), Some(expected_sample));
    assert_eq!(
        read_memory_felt(&output, stark_constant("RANDOM_COIN_INPUT_LENGTH_PTR")),
        Felt::ZERO
    );
    assert_eq!(
        read_memory_felt(&output, stark_constant("RANDOM_COIN_OUTPUT_LENGTH_PTR")),
        Felt::from_u8(3)
    );

    for (i, expected) in ROOT.into_iter().enumerate() {
        assert_eq!(
            read_memory_felt(&output, public_inputs_ptr + 2 * i as u32),
            Felt::new_unchecked(expected),
            "public root limb {i} mismatch"
        );
        assert_eq!(
            read_memory_felt(&output, public_inputs_ptr + 2 * i as u32 + 1),
            Felt::ZERO,
            "public root extension coordinate {i} was not zeroed"
        );
    }
    for (i, expected) in PVM_PREPROCESSED_COMMITMENT.into_iter().enumerate() {
        assert_eq!(
            read_memory_felt(&output, preprocessed_com_ptr + i as u32),
            Felt::new_unchecked(expected),
            "stored preprocessed commitment limb {i} mismatch"
        );
    }
}
