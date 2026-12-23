use alloc::vec::Vec;

use miden_core::{
    Felt,
    field::{Field, PrimeCharacteristicRing, QuadFelt},
    utils::RowMajorMatrix,
};
#[cfg(feature = "std")]
use miden_stark::lookup::debug::{ValidateLayout, ValidateLookupAir};
use miden_stark::lookup::{
    Challenges, LookupFractions, LookupMessage, build_logup_aux_trace, build_lookup_fractions,
};

use super::{
    algebra::cv_storage_coefficient,
    constraints_tests::eval_main_row,
    layout::*,
    lookup::{
        EIDOS_COMPRESSION_LOOKUP_COLUMN_SHAPE, FOOTER_INPUT_COLUMN, FOOTER_OUTPUT_COLUMN,
        NARROW_BATCH_COLUMNS,
    },
    model::low_output,
    narrow::NARROW_SLOTS,
    periodic::{P_IS_AB, P_IS_CD, P_IS_FOOTER, get_periodic_column_values},
    schedule::fused_step_at,
    test_support::{
        EidosCompressionLookupAir, EidosCompressionMode, EidosCompressionRow, NarrowLookup,
        NarrowLookupKind, OverlayRelationKind, generate_trace_block_with_cycle_id, lookup_plan,
    },
    trace::{TraceMode, generate_felt_trace_block_with_cycle_id},
};
use crate::vm::{
    MidenAir,
    constraints::{
        and8_lookup::eidos::{self as eidos_lookup, BytePairRelation, Rotation},
        lookup::messages::{
            AeadEidosCompressionInputMsg, HasherCompressionLinkMsg, byte_pair_relation_bus,
        },
    },
    logup::{BusId, MIDEN_MAX_MESSAGE_WIDTH},
};

fn test_block() -> [u32; 16] {
    [
        0x0000_0001,
        0x0000_0002,
        0x0000_0003,
        0x0000_0004,
        0x8000_0005,
        0x0000_0006,
        0x0000_0007,
        0x0000_0008,
        0x0000_0009,
        0x8000_000a,
        0x8000_000b,
        0x0000_000c,
        0x0000_000d,
        0x0000_000e,
        0x0000_000f,
        0x0000_0010,
    ]
}

fn test_h() -> [u32; 8] {
    [
        0x0000_0021,
        0x8000_0001,
        0x8000_0022,
        0x0000_0043,
        0x0000_0023,
        0x0000_0065,
        0x0000_0024,
        0x0000_0087,
    ]
}

fn count_narrow(plan: &[NarrowLookup], kind: NarrowLookupKind, sign: i8) -> usize {
    plan.iter().filter(|lookup| lookup.kind == kind && lookup.sign == sign).count()
}

fn felt_trace_matrix(mode: TraceMode) -> RowMajorMatrix<Felt> {
    felt_trace_matrix_with_cycle_id(0, mode)
}

fn felt_trace_matrix_with_cycle_id(
    compression_cycle_id: u64,
    mode: TraceMode,
) -> RowMajorMatrix<Felt> {
    let trace =
        generate_trace_block_with_cycle_id(test_block(), test_h(), compression_cycle_id, mode);
    felt_matrix_from_rows(&trace.rows)
}

fn felt_matrix_from_rows(rows: &[EidosCompressionRow]) -> RowMajorMatrix<Felt> {
    let values = rows
        .iter()
        .flat_map(|row| row.iter().map(|&value| Felt::new_unchecked(value)))
        .collect();
    RowMajorMatrix::new(values, NUM_COLS)
}

fn raw_challenges() -> [QuadFelt; 2] {
    [QuadFelt::from_u32(7), QuadFelt::from_u32(11)]
}

fn lookup_challenges() -> Challenges<QuadFelt> {
    let [alpha, beta] = raw_challenges();
    Challenges::new(alpha, beta, MIDEN_MAX_MESSAGE_WIDTH, BusId::COUNT)
}

fn lookup_fractions(trace: &RowMajorMatrix<Felt>) -> LookupFractions<Felt, QuadFelt> {
    build_lookup_fractions(
        &EidosCompressionLookupAir,
        trace,
        None,
        &get_periodic_column_values(),
        &lookup_challenges(),
    )
}

fn sum_fractions(fractions: &[(Felt, QuadFelt)]) -> QuadFelt {
    fractions.iter().map(|&(m, d)| d.inverse() * m).sum()
}

fn lookup_sigma(trace: &RowMajorMatrix<Felt>) -> QuadFelt {
    sum_fractions(lookup_fractions(trace).fractions())
}

fn fractions_at(
    fractions: &LookupFractions<Felt, QuadFelt>,
    row: usize,
    column: usize,
) -> &[(Felt, QuadFelt)] {
    let count_idx = row * fractions.num_columns() + column;
    let start = fractions.counts()[..count_idx].iter().sum::<usize>();
    let end = start + fractions.counts()[count_idx];
    &fractions.fractions()[start..end]
}

fn expected_column_counts(row: usize, mode: EidosCompressionMode) -> [usize; NUM_LOGUP_COLS] {
    let mut counts = [0; NUM_LOGUP_COLS];
    match row_kind(row) {
        RowKind::Ab | RowKind::Cd | RowKind::AbDiag | RowKind::CdDiag => {
            for (column, slots) in NARROW_SLOTS.as_chunks::<2>().0.iter().enumerate() {
                counts[column] = slots.len();
            }
        },
        RowKind::Footer(footer) => {
            for (column, slots) in NARROW_SLOTS.as_chunks::<2>().0.iter().enumerate() {
                counts[column] = slots.iter().filter(|slot| slot.footer_bus.is_some()).count();
            }
            if footer == FOOTER_ROWS - 1 {
                counts[FOOTER_INPUT_COLUMN] = 1;
            }
            if mode == EidosCompressionMode::AeadXof {
                counts[FOOTER_OUTPUT_COLUMN] = 2;
            }
        },
    }
    counts
}

fn assert_lookup_fraction_counts(mode: EidosCompressionMode, trace_mode: TraceMode) {
    let fractions = lookup_fractions(&felt_trace_matrix(trace_mode));
    assert_eq!(fractions.shape(), EIDOS_COMPRESSION_LOOKUP_COLUMN_SHAPE);
    assert_eq!(fractions.counts().len(), BLOCK_PERIOD * NUM_LOGUP_COLS);

    for row in 0..BLOCK_PERIOD {
        let expected = expected_column_counts(row, mode);
        let actual = &fractions.counts()[row * NUM_LOGUP_COLS..(row + 1) * NUM_LOGUP_COLS];
        assert_eq!(actual, expected, "row {row}");
    }
}

fn pack_pair(lo: u32, hi: u32) -> Felt {
    Felt::from_u32(lo) + Felt::from_u64(1 << 32) * Felt::from_u32(hi)
}

fn add_to_raw_cell(cell: &mut u64, delta: Felt) {
    *cell = (Felt::new_unchecked(*cell) + delta).as_canonical_u64();
}

fn compression_link_fields(block: [u32; 16], h: [u32; 8], final_v: [u32; 16]) -> [Felt; 16] {
    let low = low_output(final_v);
    core::array::from_fn(|idx| match idx {
        0..=7 => pack_pair(block[2 * idx], block[2 * idx + 1]),
        8..=11 => {
            let pair = idx - 8;
            pack_pair(h[2 * pair], h[2 * pair + 1])
        },
        12..=15 => {
            let pair = idx - 12;
            pack_pair(low[2 * pair], low[2 * pair + 1] & 0x7fff_ffff)
        },
        _ => unreachable!(),
    })
}

fn aead_input_fields(block: [u32; 16], h: [u32; 8], clk: u64) -> [Felt; 16] {
    core::array::from_fn(|idx| match idx {
        0..=7 => pack_pair(block[2 * idx], block[2 * idx + 1]),
        8..=11 => {
            let pair = idx - 8;
            pack_pair(h[2 * pair], h[2 * pair + 1])
        },
        12 => Felt::new_unchecked(clk),
        13..=15 => Felt::ZERO,
        _ => unreachable!(),
    })
}

#[test]
fn lookup_plan_and_column_liveness_match_the_18_lookup_column_design() {
    let mut expected = [2; 18];
    expected[16] = 1;
    assert_eq!(EIDOS_COMPRESSION_LOOKUP_COLUMN_SHAPE, expected);
    assert_eq!(NARROW_BATCH_COLUMNS, 16);
    assert_eq!(FOOTER_INPUT_COLUMN, 16);
    assert_eq!(FOOTER_OUTPUT_COLUMN, 17);

    let first = lookup_plan(0, EidosCompressionMode::Compression);
    assert_eq!(first.narrow.len(), 32);
    assert_eq!(first.narrow_aux_columns(), 16);
    assert!(first.overlay_relations.is_empty());

    let later = lookup_plan(1, EidosCompressionMode::Compression);
    assert_eq!(later.narrow.len(), 32);
    assert!(later.overlay_relations.is_empty());

    let footer0 = lookup_plan(FOOTER_START, EidosCompressionMode::Compression);
    assert_eq!(footer0.narrow.len(), 25);
    assert!(footer0.overlay_relations.is_empty());

    let footer3 = lookup_plan(BLOCK_PERIOD - 1, EidosCompressionMode::Compression);
    assert_eq!(footer3.narrow.len(), 25);
    assert_eq!(footer3.overlay_relations.len(), 1);
    assert_eq!(footer3.overlay_relations[0].kind, OverlayRelationKind::CompressionLink);
}

#[test]
fn lookup_plans_follow_periodic_row_families() {
    let columns = get_periodic_column_values();

    for (row, &is_ab_value) in columns[P_IS_AB].iter().enumerate() {
        let plan = lookup_plan(row, EidosCompressionMode::Compression);
        let is_ab = is_ab_value.as_canonical_u64() == 1;
        let is_cd = columns[P_IS_CD][row].as_canonical_u64() == 1;
        let is_footer = columns[P_IS_FOOTER][row].as_canonical_u64() == 1;

        assert_eq!(is_ab, count_narrow(&plan.narrow, NarrowLookupKind::Rot12, -1) > 0);
        assert_eq!(is_cd, count_narrow(&plan.narrow, NarrowLookupKind::Rot7, -1) > 0);
        assert_eq!(is_footer, count_narrow(&plan.narrow, NarrowLookupKind::RangeCheck, -1) > 0);
    }
}

#[test]
fn lookup_air_emits_expected_compression_fraction_counts() {
    assert_lookup_fraction_counts(EidosCompressionMode::Compression, TraceMode::Compression);
}

#[test]
fn lookup_air_emits_expected_aead_fraction_counts() {
    assert_lookup_fraction_counts(EidosCompressionMode::AeadXof, TraceMode::AeadXof { clk: 19 });
}

#[test]
#[cfg(feature = "std")]
fn lookup_degree_annotations_match_air_expressions() {
    let layout = ValidateLayout {
        preprocessed_width: 0,
        trace_width: NUM_COLS,
        num_public_values: 0,
        num_periodic_columns: get_periodic_column_values().len(),
        permutation_width: EIDOS_COMPRESSION_LOOKUP_COLUMN_SHAPE.len(),
        num_permutation_challenges: 2,
        num_permutation_values: 1,
    };

    ValidateLookupAir::validate(&EidosCompressionLookupAir, layout)
        .unwrap_or_else(|err| panic!("EidosCompression lookup validation failed: {err}"));
}

#[test]
fn derived_rotation_encode_expected_relations() {
    let cycle_id = 7;
    let challenges = lookup_challenges();
    let trace = generate_trace_block_with_cycle_id(
        test_block(),
        test_h(),
        cycle_id,
        TraceMode::Compression,
    );
    let fractions = lookup_fractions(&felt_matrix_from_rows(&trace.rows));

    for (row, trace_row) in trace.rows[..FUSED_G_ROWS].iter().enumerate() {
        let step = fused_step_at(row).expect("row is fused");
        let lhs = trace_row[g_bd_rot_slot_col(MISSING_ROTATION_G, MISSING_ROTATION_BYTE, 0)] as u8;
        let rhs = trace_row[g_bd_rot_slot_col(MISSING_ROTATION_G, MISSING_ROTATION_BYTE, 1)] as u8;
        let rotation = Rotation::from_bits(step.second_rotation);
        let result = eidos_lookup::contribution(rotation, MISSING_ROTATION_BYTE, lhs, rhs);
        let relation = BytePairRelation::for_rotation(rotation, MISSING_ROTATION_BYTE);
        let expected = challenges.encode(
            byte_pair_relation_bus(relation) as usize,
            [
                Felt::from_u8(lhs),
                Felt::from_u8(rhs),
                eidos_lookup::normalize(MISSING_ROTATION_BYTE, Felt::from_u32(result)),
            ],
        );
        assert!(fractions_at(&fractions, row, 31 / 2).contains(&(-Felt::ONE, expected)));
    }
}

#[test]
fn top_bit_overlay_lookup_rejects_the_other_locally_valid_branch() {
    let mut trace =
        generate_felt_trace_block_with_cycle_id(test_block(), test_h(), 0, TraceMode::Compression);
    let honest = RowMajorMatrix::new(trace.rows.iter().flatten().copied().collect(), NUM_COLS);

    let footer = BLOCK_PERIOD - 1;
    let row = &mut trace.rows[footer];
    let a = row[F_TOP_BIT_SLOT_BASE_COL];
    let mask = Felt::from_u8(F_TOP_BIT_MASK);
    let valid_h = Felt::from_u8((a.as_canonical_u64() as u8) & F_TOP_BIT_MASK);
    let wrong_h = mask - valid_h;
    let wrong_x = a + mask - wrong_h.double();
    row[F_TOP_BIT_SLOT_BASE_COL + 2] =
        eidos_lookup::denormalize(F_TOP_BIT_LOOKUP_BYTE_POSITION, wrong_x);

    // Keep the packed digest and its overlapping footer CV coordinate unchanged while selecting
    // the other locally valid boolean branch.
    let digest_delta = -Felt::from_u64(1 << 56) * (wrong_h - valid_h);
    row[footer_interface_tail_col(FOOTER_ROWS - 1)] += digest_delta;
    row[F_CV_STORAGE_COLS[0]] -= digest_delta / Felt::from_u16(1 << 8);

    for row in 0..BLOCK_PERIOD {
        assert!(
            eval_main_row(&trace.rows, row).iter().all(|&value| value == Felt::ZERO),
            "locally valid top-bit branch failed on row {row}",
        );
    }

    let forged = RowMajorMatrix::new(trace.rows.iter().flatten().copied().collect(), NUM_COLS);
    let honest_fractions = lookup_fractions(&honest);
    let forged_fractions = lookup_fractions(&forged);
    let challenges = lookup_challenges();
    let correct_x = Felt::from_u8((a.as_canonical_u64() as u8) ^ F_TOP_BIT_MASK);
    let encode = |x| challenges.encode(BusId::And8Lookup as usize, [a, mask, x]);
    let column = F_TOP_BIT_NARROW_SLOT / 2;

    assert!(
        fractions_at(&honest_fractions, footer, column).contains(&(-Felt::ONE, encode(correct_x))),
    );
    assert!(
        fractions_at(&forged_fractions, footer, column).contains(&(-Felt::ONE, encode(wrong_x))),
    );
    assert_ne!(lookup_sigma(&honest), lookup_sigma(&forged));
}

#[test]
fn footer_input_encoding_matches_each_domain_standard_message() {
    let challenges = lookup_challenges();

    let compression = generate_trace_block_with_cycle_id(
        test_block(),
        test_h(),
        0,
        TraceMode::CompressionWithMultiplicity { multiplicity: 3 },
    );
    let compression_fractions = lookup_fractions(&felt_matrix_from_rows(&compression.rows));
    let compression_fields = compression_link_fields(test_block(), test_h(), compression.final_v);
    let expected_compression = HasherCompressionLinkMsg {
        block: core::array::from_fn(|idx| compression_fields[idx]),
        cv_in: core::array::from_fn(|idx| compression_fields[8 + idx]),
        cv_out: core::array::from_fn(|idx| compression_fields[12 + idx]),
    }
    .encode(&challenges);
    assert!(
        fractions_at(&compression_fractions, BLOCK_PERIOD - 1, FOOTER_INPUT_COLUMN)
            .contains(&(-Felt::from_u8(3), expected_compression)),
    );

    let clk = 19;
    let aead =
        generate_trace_block_with_cycle_id(test_block(), test_h(), 0, TraceMode::AeadXof { clk });
    let aead_fractions = lookup_fractions(&felt_matrix_from_rows(&aead.rows));
    let aead_fields = aead_input_fields(test_block(), test_h(), clk);
    let expected_aead = AeadEidosCompressionInputMsg {
        clk: Felt::new_unchecked(clk),
        state: core::array::from_fn(|idx| aead_fields[idx]),
    }
    .encode(&challenges);
    assert!(
        fractions_at(&aead_fractions, BLOCK_PERIOD - 1, FOOTER_INPUT_COLUMN)
            .contains(&(-Felt::ONE, expected_aead)),
    );
    assert_ne!(expected_compression, expected_aead, "bus domains must remain separated");
}

#[test]
fn derived_rotation_lookup_binds_the_omitted_next_b_transition() {
    let honest =
        generate_trace_block_with_cycle_id(test_block(), test_h(), 0, TraceMode::Compression);
    let honest_fractions = lookup_fractions(&felt_matrix_from_rows(&honest.rows));
    let honest_sigma = lookup_sigma(&felt_matrix_from_rows(&honest.rows));
    let derived_column = 31 / 2;

    for row in 0..FUSED_G_ROWS - 1 {
        let step = fused_step_at(row).expect("row is fused");
        let next_step = fused_step_at(row + 1).expect("next row is fused");
        let affected_word = step.lane_map[MISSING_ROTATION_G][1];
        let affected_next_g = next_step
            .lane_map
            .iter()
            .position(|lane| lane[1] == affected_word)
            .expect("the affected word remains in a B lane");
        let mut rows = honest.rows;

        add_to_raw_cell(&mut rows[row + 1][g_bd_rot_slot_col(affected_next_g, 0, 0)], Felt::ONE);
        let mutated = lookup_fractions(&felt_matrix_from_rows(&rows));
        assert_ne!(
            fractions_at(&mutated, row, derived_column),
            fractions_at(&honest_fractions, row, derived_column),
            "the derived tuple did not read the affected next-row B input on row {row}",
        );
        assert_ne!(lookup_sigma(&felt_matrix_from_rows(&rows)), honest_sigma);

        // A second mutation with the opposite byte weight restores the total used by the derived
        // tuple. The main AIR's unaffected lane transition is responsible for rejecting this case.
        let anchored_next_g = (affected_next_g + 1) % NUM_G;
        add_to_raw_cell(&mut rows[row + 1][g_bd_rot_slot_col(anchored_next_g, 0, 0)], -Felt::ONE);
        let compensated = lookup_fractions(&felt_matrix_from_rows(&rows));
        assert_eq!(
            fractions_at(&compensated, row, derived_column),
            fractions_at(&honest_fractions, row, derived_column),
        );
    }
}

#[test]
fn derived_rotation_cannot_cancel_a_mutated_stored_contribution() {
    let honest =
        generate_trace_block_with_cycle_id(test_block(), test_h(), 0, TraceMode::Compression);
    let honest_fractions = lookup_fractions(&felt_matrix_from_rows(&honest.rows));
    let honest_sigma = lookup_sigma(&felt_matrix_from_rows(&honest.rows));
    let mut rows = honest.rows;

    // Raising both terms by one leaves `next_B_sum - stored_result_sum` unchanged. The omitted
    // tuple therefore stays honest, while the independently looked-up stored tuple must change.
    add_to_raw_cell(&mut rows[0][g_bd_rot_slot_col(0, 0, 2)], Felt::ONE);
    add_to_raw_cell(&mut rows[1][g_bd_rot_slot_col(0, 0, 0)], Felt::ONE);
    let mutated = lookup_fractions(&felt_matrix_from_rows(&rows));
    assert_eq!(fractions_at(&mutated, 0, 31 / 2), fractions_at(&honest_fractions, 0, 31 / 2));
    assert_ne!(
        fractions_at(&mutated, 0, F_TOP_BIT_NARROW_SLOT / 2),
        fractions_at(&honest_fractions, 0, F_TOP_BIT_NARROW_SLOT / 2),
    );
    assert_ne!(lookup_sigma(&felt_matrix_from_rows(&rows)), honest_sigma);
}

#[test]
fn dedicated_rotation_bus_encodes_the_normalized_physical_contribution() {
    let honest =
        generate_trace_block_with_cycle_id(test_block(), test_h(), 0, TraceMode::Compression);
    let mut rows = honest.rows;
    let row = 0;
    let g = 0;
    let byte = 1;
    let base = g_bd_rot_slot_col(g, byte, 0);
    let a = Felt::new_unchecked(rows[row][base]);
    let b = Felt::new_unchecked(rows[row][base + 1]);

    add_to_raw_cell(&mut rows[row][base + 2], Felt::ONE);
    let wrong_physical = Felt::new_unchecked(rows[row][base + 2]);
    let fractions = lookup_fractions(&felt_matrix_from_rows(&rows));
    let challenges = lookup_challenges();
    let rotation = Rotation::from_bits(fused_step_at(row).expect("fused row").second_rotation);
    let relation = BytePairRelation::for_rotation(rotation, byte);
    let expected = challenges.encode(
        byte_pair_relation_bus(relation) as usize,
        [a, b, eidos_lookup::normalize(byte, wrong_physical)],
    );

    let narrow_slot = F_TOP_BIT_NARROW_SLOT + byte;
    assert!(fractions_at(&fractions, row, narrow_slot / 2).contains(&(-Felt::ONE, expected)));
    assert_ne!(
        lookup_sigma(&felt_matrix_from_rows(&honest.rows)),
        lookup_sigma(&felt_matrix_from_rows(&rows)),
    );
}

#[test]
fn derived_rotation_lookup_binds_both_uncommitted_tuple_inputs() {
    let honest =
        generate_trace_block_with_cycle_id(test_block(), test_h(), 0, TraceMode::Compression);
    let honest_fractions = lookup_fractions(&felt_matrix_from_rows(&honest.rows));

    for field in 0..2 {
        let mut rows = honest.rows;
        add_to_raw_cell(
            &mut rows[0][g_bd_rot_slot_col(MISSING_ROTATION_G, MISSING_ROTATION_BYTE, field)],
            Felt::ONE,
        );
        let mutated = lookup_fractions(&felt_matrix_from_rows(&rows));
        assert_ne!(
            fractions_at(&mutated, 0, 31 / 2),
            fractions_at(&honest_fractions, 0, 31 / 2),
            "missing tuple field {field} was not bound",
        );
    }
}

#[test]
fn derived_rotation_rejects_a_compensated_last_fused_footer_mutation() {
    let honest =
        generate_trace_block_with_cycle_id(test_block(), test_h(), 0, TraceMode::Compression);
    let honest_fractions = lookup_fractions(&felt_matrix_from_rows(&honest.rows));
    let honest_sigma = lookup_sigma(&felt_matrix_from_rows(&honest.rows));
    let mut rows = honest.rows;
    let affected_idx = F_FUTURE_W_WORD_INDICES
        .iter()
        .position(|&word_idx| word_idx == 4)
        .expect("footer 0 carries final B word four");

    add_to_raw_cell(&mut rows[FOOTER_START][footer_future_w_col(0, affected_idx)], Felt::ONE);
    let coefficient = cv_storage_coefficient::<Felt>(7);
    add_to_raw_cell(&mut rows[FOOTER_START][F_B_SUM_CORRECTION_COL], coefficient.inverse());

    let mutated = lookup_fractions(&felt_matrix_from_rows(&rows));
    assert_ne!(
        fractions_at(&mutated, FUSED_G_ROWS - 1, 31 / 2),
        fractions_at(&honest_fractions, FUSED_G_ROWS - 1, 31 / 2),
    );
    assert_ne!(lookup_sigma(&felt_matrix_from_rows(&rows)), honest_sigma);
}

#[test]
fn external_input_binds_every_footer_three_payload_field() {
    for mode in [TraceMode::Compression, TraceMode::AeadXof { clk: 19 }] {
        let honest = generate_trace_block_with_cycle_id(test_block(), test_h(), 0, mode);
        let honest_sigma = lookup_sigma(&felt_matrix_from_rows(&honest.rows));
        let row = BLOCK_PERIOD - 1;

        let mut columns = Vec::new();
        columns.extend((0..6).map(|idx| footer_r_col(FOOTER_ROWS - 1, idx)));
        columns.extend((0..F_RANGE_SLOTS).map(|limb| footer_range_slot_col(limb, 0)));
        columns.extend(F_CV_STORAGE_COLS);
        match mode {
            TraceMode::Compression => {
                columns.extend((0..4).map(footer_interface_tail_col));
            },
            TraceMode::AeadXof { .. } => columns.push(F_INTERFACE_TAIL0_COL),
            TraceMode::CompressionWithMultiplicity { .. } => unreachable!(),
        }

        columns.sort_unstable();
        columns.dedup();
        for col in columns {
            let mut rows = honest.rows;
            rows[row][col] += 1;
            assert_ne!(
                lookup_sigma(&felt_matrix_from_rows(&rows)),
                honest_sigma,
                "external input omitted mode {mode:?}, column {col}",
            );
        }
    }
}

#[test]
fn aead_output_batch_binds_both_pairs_on_every_footer() {
    let periodic = get_periodic_column_values();
    let challenges = lookup_challenges();
    let honest = generate_trace_block_with_cycle_id(
        test_block(),
        test_h(),
        0,
        TraceMode::AeadXof { clk: 19 },
    );
    let honest_matrix = felt_matrix_from_rows(&honest.rows);
    let honest_fractions = build_lookup_fractions(
        &EidosCompressionLookupAir,
        &honest_matrix,
        None,
        &periodic,
        &challenges,
    );

    for footer in 0..FOOTER_ROWS {
        let row = FOOTER_START + footer;
        for slot in [
            F_HIGH_EVEN_SLOT_BASE,
            F_HIGH_ODD_SLOT_BASE,
            F_OUTPUT_EVEN_SLOT_BASE,
            F_OUTPUT_ODD_SLOT_BASE,
        ] {
            let mut rows = honest.rows;
            rows[row][footer_xor_slot_col(slot, 0)] += 1;
            let mutated = lookup_fractions(&felt_matrix_from_rows(&rows));
            assert_ne!(
                fractions_at(&mutated, row, FOOTER_OUTPUT_COLUMN),
                fractions_at(&honest_fractions, row, FOOTER_OUTPUT_COLUMN),
                "AEAD output slot {slot} was not bound on footer {footer}",
            );
        }
    }
}

#[test]
fn suffix_and_explicit_columns_match_the_emitted_fractions() {
    for (mode, is_aead) in [(TraceMode::Compression, false), (TraceMode::AeadXof { clk: 19 }, true)]
    {
        let main = felt_trace_matrix(mode);
        let fractions = lookup_fractions(&main);
        let (aux, reports) =
            build_logup_aux_trace(&MidenAir::EidosCompression, &main, &raw_challenges());
        assert!(reports.is_empty());
        assert_eq!(aux.values.len(), BLOCK_PERIOD * NUM_LOGUP_COLS);

        let mut suffix = QuadFelt::ZERO;
        for (row, actual) in aux.values.as_chunks::<NUM_LOGUP_COLS>().0.iter().enumerate().rev() {
            let mut expected: [QuadFelt; NUM_LOGUP_COLS] =
                core::array::from_fn(|group| sum_fractions(fractions_at(&fractions, row, group)));
            suffix += expected.iter().copied().sum::<QuadFelt>();
            // The last narrow group is implicit, so its column stores group zero.
            expected[NARROW_BATCH_COLUMNS - 1] = expected[0];
            expected[0] = suffix;
            assert_eq!(actual, &expected, "row {row}");

            if row != BLOCK_PERIOD - 1 {
                assert_eq!(actual[FOOTER_INPUT_COLUMN], QuadFelt::ZERO);
            }
            if !is_aead || row < FOOTER_START {
                assert_eq!(actual[FOOTER_OUTPUT_COLUMN], QuadFelt::ZERO);
            }
        }
    }
}
