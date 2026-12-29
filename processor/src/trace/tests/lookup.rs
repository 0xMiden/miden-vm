//! End-to-end collection-phase tests for the prover-side LogUp pipeline.
//!
//! Collects the lookup fractions of real processor traces and checks the production AIRs
//! against their auxiliary traces. The And8 checks also reconstruct the cleared row equations
//! directly from the raw fractions.

use alloc::{boxed::Box, vec::Vec};
use core::borrow::BorrowMut;
use std::collections::HashMap;

use miden_air::vm::{MidenMultiAir, config};
use miden_air_definitions::vm::{
    AeadStreamCols, ControllerCols, MidenAir, VmTrace,
    logup::{BusId, HasherCompressionLinkMsg, MIDEN_MAX_MESSAGE_WIDTH},
    trace::{
        CHIPLETS_WIDTH, RowIndex,
        and8_lookup::{
            AND8_TABLE_ROWS, BYTE_PAIR_RELATION_COUNT, BytePairRelation, NUM_AND8_LOOKUP_COLS,
            RANGE_CHECK_LOOKUP_COL,
        },
        eidos_compression::{
            EIDOS_COMPRESSION_CYCLE_LEN, F_COMPRESSION_MULTIPLICITY_COL, F_MODE_COL,
            NUM_EIDOS_COMPRESSION_COLS,
        },
    },
};
use miden_core::{
    Felt, Word,
    advice::AdviceInputs,
    crypto::{
        hash::Eidos,
        merkle::{MerkleStore, MerkleTree},
    },
    field::{PrimeCharacteristicRing, QuadFelt},
    operations::Operation,
    program::StackInputs,
    utils::{Matrix, RowMajorMatrix},
};
use miden_stark::{
    StarkConfig,
    air::{BaseAir, LiftedAir, ProverStatement, Statement},
    debug,
    lookup::{Challenges, LookupFractions, LookupMessage, build_lookup_fractions},
};
use miden_vm_stark::setup::config::eidos_config;
use p3_air::DebugConstraintBuilder;
use p3_matrix::{dense::RowMajorMatrixView, stack::ViewPair};

use super::{
    build_trace_from_ops, build_trace_from_ops_with_inputs, lookup_harness::InteractionLog,
};

const EIDOS_COMPRESSION_NARROW_COLUMN_CAPACITY: usize = 2;
const EIDOS_COMPRESSION_NARROW_LOOKUP_COLUMNS: usize = 16;
const EIDOS_COMPRESSION_FOOTER_LOOKUP_COLUMN_SHAPE: [usize; 2] = [1, 2];
const EIDOS_COMPRESSION_LOOKUP_COLUMNS: usize =
    EIDOS_COMPRESSION_NARROW_LOOKUP_COLUMNS + EIDOS_COMPRESSION_FOOTER_LOOKUP_COLUMN_SHAPE.len();
const AND8_COLUMN_SHAPE: [usize; 4] = [1, 2, 2, 2];
const AND8_PAIRED_MAIN_COLUMNS: [(usize, usize); 3] = [
    (BytePairRelation::Rot12Pos1 as usize, BytePairRelation::Rot7Pos0 as usize),
    (BytePairRelation::Rot7Pos2 as usize, BytePairRelation::Rot12Pos3 as usize),
    (BytePairRelation::Rot7Pos3 as usize, RANGE_CHECK_LOOKUP_COL),
];
static PANIC_HOOK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Pad/Add/Mul/Drop inside a span — same kind of ops the decoder/stack tests use, with
/// enough variety to exercise decoder, stack, and range-check bus emitters.
fn tiny_span() -> Vec<Operation> {
    vec![
        Operation::Pad,
        Operation::Pad,
        Operation::Add,
        Operation::Pad,
        Operation::Mul,
        Operation::Drop,
    ]
}

fn aead_stream_trace() -> VmTrace {
    // Stack layout: [K_CTR(4), counter, src_ptr, dst_ptr, remaining, tail(8)].
    build_trace_from_ops(
        vec![Operation::CryptoStream],
        &[
            1, 2, 3, 4, // K_CTR
            0, // counter
            0, // src_ptr
            8, // dst_ptr
            1, // remaining
            0, 0, 0, 0, 0, 0, 0, 0, // tail
        ],
    )
}

fn mixed_bitwise_aead_stream_trace() -> VmTrace {
    // The first four operations leave the initial stack unchanged while recording one ordinary
    // bitwise row before the AEAD stream operation in execution order.
    build_trace_from_ops(
        vec![
            Operation::Pad,
            Operation::Pad,
            Operation::U32and,
            Operation::Drop,
            Operation::CryptoStream,
        ],
        &[
            1, 2, 3, 4, // K_CTR
            0, // counter
            0, // src_ptr
            8, // dst_ptr
            1, // remaining
            0, 0, 0, 0, 0, 0, 0, 0, // tail
        ],
    )
}

fn mpverify_trace() -> VmTrace {
    let leaves: Vec<Word> = (0..8).map(test_word).collect();
    let tree = MerkleTree::new(&leaves).expect("test Merkle tree should be valid");
    let store = MerkleStore::from(&tree);
    let leaf_idx = 5usize;
    let node = leaves[leaf_idx];
    let root = tree.root();
    let stack = [
        node[0],
        node[1],
        node[2],
        node[3],
        Felt::new_unchecked(tree.depth() as u64),
        Felt::new_unchecked(leaf_idx as u64),
        root[0],
        root[1],
        root[2],
        root[3],
        Felt::ZERO,
        Felt::ZERO,
        Felt::ZERO,
        Felt::ZERO,
        Felt::ZERO,
        Felt::ZERO,
    ];
    let advice_inputs = AdviceInputs::default().with_merkle_store(store);
    build_trace_from_ops_with_inputs(
        vec![Operation::MpVerify(Felt::ZERO)],
        StackInputs::new(&stack).expect("test stack inputs should be valid"),
        advice_inputs,
    )
}

fn test_word(value: usize) -> Word {
    [Felt::new_unchecked(value as u64), Felt::ZERO, Felt::ZERO, Felt::ZERO].into()
}

/// One (numerator, denominator) pair per And8 lookup group.
type And8Row = [(QuadFelt, QuadFelt); AND8_COLUMN_SHAPE.len()];

fn and8_challenges() -> [QuadFelt; 2] {
    [QuadFelt::new([Felt::from_u32(7), Felt::ONE]), QuadFelt::from_u32(13)]
}

/// Check the production auxiliary columns against fractions collected independently of the scan.
fn checked_and8_aux(
    main: &RowMajorMatrix<Felt>,
    preprocessed: &RowMajorMatrix<Felt>,
) -> (RowMajorMatrix<QuadFelt>, Vec<And8Row>) {
    let air = MidenAir::AND8_LOOKUP;
    let [alpha, beta] = and8_challenges();
    let challenges = Challenges::new(alpha, beta, MIDEN_MAX_MESSAGE_WIDTH, BusId::COUNT);
    let fractions = build_lookup_fractions(&air, main, Some(preprocessed), &[], &challenges);
    assert_eq!(fractions.shape(), &AND8_COLUMN_SHAPE);
    let (aux, reports) =
        air.build_aux_trace_with_preprocessed(main, Some(preprocessed), &[], &[], &[alpha, beta]);
    assert!(reports.is_empty());
    assert_eq!(aux.width(), AND8_COLUMN_SHAPE.len());
    assert_eq!(aux.height(), main.height());

    assert_eq!(fractions.num_rows(), aux.height());
    let mut pairs = fractions.fractions().iter();
    let mut folds = Vec::with_capacity(aux.height());
    for (index, counts) in fractions.counts().chunks(aux.width()).enumerate() {
        let row: And8Row = core::array::from_fn(|col| {
            let (mut v, mut u) = (QuadFelt::ZERO, QuadFelt::ONE);
            for _ in 0..counts[col] {
                let &(multiplicity, encoded) = pairs.next().unwrap();
                v = v * encoded + u * multiplicity;
                u *= encoded;
            }
            (v, u)
        });
        for (col, &fold) in row.iter().enumerate() {
            assert!(and8_column_holds(&aux, index, col, fold), "And8 row {index}, column {col}");
        }
        folds.push(row);
    }
    assert_eq!(folds.len(), aux.height());
    assert!(pairs.next().is_none());
    (aux, folds)
}

fn and8_column_holds(
    aux: &RowMajorMatrix<QuadFelt>,
    row: usize,
    col: usize,
    (v, u): (QuadFelt, QuadFelt),
) -> bool {
    let start = row * aux.width();
    let current = &aux.values[start..start + aux.width()];
    let value = if col == 0 {
        // The suffix beyond the last row is empty. It never wraps to row zero.
        let next = aux.values.get(start + aux.width()).copied().unwrap_or(QuadFelt::ZERO);
        current[0] - next - current[1..].iter().copied().sum::<QuadFelt>()
    } else {
        current[col]
    };
    u * value == v
}

#[test]
fn lookup_constraints_close_for_tiny_span() {
    let trace = build_trace_from_ops(tiny_span(), &[]);
    miden_vm_stark::debug::check_constraints(&trace);
}

#[test]
fn lookup_constraints_close_for_compress() {
    let trace = build_trace_from_ops(vec![Operation::Compress], &[1, 2, 3, 4, 5, 6, 7, 8]);
    miden_vm_stark::debug::check_constraints(&trace);
}

#[test]
fn deduplicated_compress_keeps_unit_controller_multiplicity() {
    // The fourth word backs up the input CV. After the first compression, swap that backup into
    // the CV position so the second COMPRESS issues the identical physical request.
    let trace = build_trace_from_ops(
        vec![
            Operation::Compress,
            Operation::SwapW2,
            Operation::SwapW3,
            Operation::SwapW2,
            Operation::Compress,
        ],
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 9, 10, 11, 12],
    );
    let (_, chip_matrix, eidos_compression_matrix, _) =
        trace.main_trace().clone().into_air_matrices();
    let log = InteractionLog::new(&trace);

    let block = [1, 2, 3, 4, 5, 6, 7, 8].map(Felt::new_unchecked);
    let cv_in = [9, 10, 11, 12].map(Felt::new_unchecked);
    let output = Eidos::compress(Word::new(cv_in), block);
    let message = HasherCompressionLinkMsg {
        block,
        cv_in,
        cv_out: core::array::from_fn(|idx| output[idx]),
    };
    let denominator = message.encode(&log.challenges);

    let chip_fractions = build_lookup_fractions(
        &MidenAir::CHIPLETS,
        &chip_matrix,
        None,
        &BaseAir::<Felt>::periodic_columns(&MidenAir::CHIPLETS),
        &log.challenges,
    );
    let eidos_compression_fractions = build_lookup_fractions(
        &MidenAir::EIDOS_COMPRESSION,
        &eidos_compression_matrix,
        None,
        &BaseAir::<Felt>::periodic_columns(&MidenAir::EIDOS_COMPRESSION),
        &log.challenges,
    );
    let matching_multiplicities = |fractions: &LookupFractions<Felt, QuadFelt>| {
        fractions
            .fractions()
            .iter()
            .filter_map(|&(multiplicity, encoded)| (encoded == denominator).then_some(multiplicity))
            .collect::<Vec<_>>()
    };

    let two = Felt::new_unchecked(2);
    assert_eq!(matching_multiplicities(&chip_fractions), vec![Felt::ONE, Felt::ONE]);
    assert_eq!(matching_multiplicities(&eidos_compression_fractions), vec![-two]);
    assert_eq!(log.net_multiplicity(&message), Felt::ZERO);

    // The aggregate provider cancels both unit controller emissions in the complete four-AIR
    // ledger, and the composed constraints close as well.
    miden_vm_stark::debug::check_constraints(&trace);
}

#[test]
fn lookup_constraints_close_for_aead_stream() {
    let trace = aead_stream_trace();
    miden_vm_stark::debug::check_constraints(&trace);
}

#[test]
fn lookup_constraints_close_for_mixed_bitwise_aead_stream() {
    let trace = mixed_bitwise_aead_stream_trace();
    miden_vm_stark::debug::check_constraints(&trace);
}

#[test]
fn lookup_constraints_close_for_fibonacci_span() {
    let mut ops = Vec::new();
    for _ in 0..149 {
        ops.extend([Operation::Swap, Operation::Dup1, Operation::Add]);
    }
    let trace = build_trace_from_ops(ops, &[0, 1]);
    miden_vm_stark::debug::check_constraints(&trace);
}

#[test]
fn eidos_compression_lookup_row_shape_matches_expected_interactions() {
    const CANONICAL_REQUESTS_PER_BLOCK: u64 = 684;
    const REQUESTS_PER_DEDICATED_ROTATION_RELATION: u64 = 56;
    const BYTE_LOOKUP_REQUESTS_PER_EIDOS_COMPRESSION_BLOCK: u64 = 964;

    let trace = build_trace_from_ops(tiny_span(), &[]);
    let (_, _, eidos_compression_matrix, and8_matrix) = trace.into_air_matrices();

    assert_eq!(
        eidos_compression_matrix.height() % EIDOS_COMPRESSION_CYCLE_LEN,
        0,
        "Eidos compression trace height must be a whole number of compression blocks",
    );

    let raw = rand::random::<[Felt; 4]>();
    let alpha = QuadFelt::new([raw[0], raw[1]]);
    let beta = QuadFelt::new([raw[2], raw[3]]);
    let challenges =
        Challenges::<QuadFelt>::new(alpha, beta, MIDEN_MAX_MESSAGE_WIDTH, BusId::COUNT);
    let eidos_compression_periodic =
        BaseAir::<Felt>::periodic_columns(&MidenAir::EIDOS_COMPRESSION);
    let eidos_compression_fractions = build_lookup_fractions(
        &MidenAir::EIDOS_COMPRESSION,
        &eidos_compression_matrix,
        None,
        &eidos_compression_periodic,
        &challenges,
    );

    assert_eq!(eidos_compression_fractions.num_rows(), eidos_compression_matrix.height());
    assert_eidos_compression_column_shape("row-shape test", &eidos_compression_fractions);

    for (row, column_counts) in eidos_compression_fractions
        .counts()
        .chunks(eidos_compression_fractions.num_columns())
        .enumerate()
    {
        let cycle_row = row % EIDOS_COMPRESSION_CYCLE_LEN;
        let actual: usize = column_counts.iter().sum();
        let row_start = row * NUM_EIDOS_COMPRESSION_COLS;
        let is_aead = eidos_compression_matrix.values[row_start + F_MODE_COL] == Felt::ONE;
        let compression_multiplicity =
            eidos_compression_matrix.values[row_start + F_COMPRESSION_MULTIPLICITY_COL];
        let expected = expected_eidos_compression_fraction_entry_range_at_cycle_row(
            cycle_row,
            is_aead,
            compression_multiplicity,
        );
        assert!(
            expected.contains(&actual),
            "EidosCompression lookup count mismatch at row {row} cycle row {cycle_row}",
        );
    }

    let block_count = eidos_compression_matrix.height() / EIDOS_COMPRESSION_CYCLE_LEN;
    let expected_eidos_compression_byte_lookup_total =
        block_count as u64 * BYTE_LOOKUP_REQUESTS_PER_EIDOS_COMPRESSION_BLOCK;
    let mut actual_eidos_compression_byte_lookup_total = 0;
    for row in 0..AND8_TABLE_ROWS {
        let row_start = row * NUM_AND8_LOOKUP_COLS;
        for col in 0..BYTE_PAIR_RELATION_COUNT {
            actual_eidos_compression_byte_lookup_total +=
                and8_matrix.values[row_start + col].as_canonical_u64();
        }
    }
    assert_eq!(
        actual_eidos_compression_byte_lookup_total, expected_eidos_compression_byte_lookup_total,
        "EidosCompression byte-lookup multiplicities do not match EidosCompression requests",
    );

    // Each block has fourteen rows per rotation family. Canonical XOR aggregates 16 ordinary
    // ANDs per fused row, rot12 positions 0/2, rot7 position 1, and 17 ANDs per footer row. Each
    // dedicated rotation relation receives four requests on each of its fourteen active fused rows.
    let relation_totals: [u64; BYTE_PAIR_RELATION_COUNT] = core::array::from_fn(|relation| {
        (0..AND8_TABLE_ROWS)
            .map(|row| and8_matrix.values[row * NUM_AND8_LOOKUP_COLS + relation].as_canonical_u64())
            .sum()
    });
    assert_eq!(
        relation_totals[BytePairRelation::CanonicalXor.index()],
        block_count as u64 * CANONICAL_REQUESTS_PER_BLOCK,
    );
    for relation in [
        BytePairRelation::Rot12Pos1,
        BytePairRelation::Rot7Pos0,
        BytePairRelation::Rot7Pos2,
        BytePairRelation::Rot12Pos3,
        BytePairRelation::Rot7Pos3,
    ] {
        assert_eq!(
            relation_totals[relation.index()],
            block_count as u64 * REQUESTS_PER_DEDICATED_ROTATION_RELATION,
            "unexpected multiplicity total for {relation:?}",
        );
    }

    let padding_start = AND8_TABLE_ROWS * NUM_AND8_LOOKUP_COLS;
    let padding_byte_lookup_total: u64 =
        and8_matrix.values[padding_start..].iter().map(Felt::as_canonical_u64).sum();
    assert_eq!(
        padding_byte_lookup_total, 0,
        "byte-pair multiplicities must live only on real byte-pair table rows",
    );
}

fn expected_eidos_compression_narrow_interactions_at_cycle_row(cycle_row: usize) -> usize {
    match cycle_row {
        0..=27 => 32,
        28..=31 => 25,
        _ => unreachable!("cycle row must be in 0..{EIDOS_COMPRESSION_CYCLE_LEN}"),
    }
}

fn expected_eidos_compression_footer_interactions_at_cycle_row(cycle_row: usize) -> usize {
    match cycle_row {
        31 => 1,
        0..=30 => 0,
        _ => unreachable!("cycle row must be in 0..{EIDOS_COMPRESSION_CYCLE_LEN}"),
    }
}

fn expected_eidos_compression_fraction_entry_range_at_cycle_row(
    cycle_row: usize,
    is_aead: bool,
    compression_multiplicity: Felt,
) -> core::ops::RangeInclusive<usize> {
    match cycle_row {
        28..=31 if is_aead => {
            let expected = expected_eidos_compression_narrow_interactions_at_cycle_row(cycle_row)
                + if cycle_row == 31 { 3 } else { 2 };
            expected..=expected
        },
        31 if compression_multiplicity != Felt::ZERO => 26..=26,
        31 => 25..=25,
        _ => {
            let expected = expected_eidos_compression_narrow_interactions_at_cycle_row(cycle_row);
            expected..=expected
        },
    }
}

#[test]
fn eidos_compression_lookup_ledger_fits_narrow_slot_cap() {
    const SLOTS_PER_BATCH_COLUMN: usize = 2;
    const COMPRESSION_DENOMINATORS_PER_BLOCK: usize = 997;

    let trace = build_trace_from_ops(tiny_span(), &[]);
    let (_, _, eidos_compression_matrix, _) = trace.into_air_matrices();
    let raw = rand::random::<[Felt; 4]>();
    let alpha = QuadFelt::new([raw[0], raw[1]]);
    let beta = QuadFelt::new([raw[2], raw[3]]);
    let challenges =
        Challenges::<QuadFelt>::new(alpha, beta, MIDEN_MAX_MESSAGE_WIDTH, BusId::COUNT);
    let eidos_compression_periodic =
        BaseAir::<Felt>::periodic_columns(&MidenAir::EIDOS_COMPRESSION);
    let eidos_compression_fractions = build_lookup_fractions(
        &MidenAir::EIDOS_COMPRESSION,
        &eidos_compression_matrix,
        None,
        &eidos_compression_periodic,
        &challenges,
    );
    let (narrow_batch_columns, _) =
        assert_eidos_compression_column_shape("lookup ledger", &eidos_compression_fractions);
    let narrow_slot_cap = narrow_batch_columns * SLOTS_PER_BATCH_COLUMN;
    let row_lookup_cap =
        narrow_slot_cap + EIDOS_COMPRESSION_FOOTER_LOOKUP_COLUMN_SHAPE.iter().sum::<usize>();

    let mut total = 0;
    for cycle_row in 0..EIDOS_COMPRESSION_CYCLE_LEN {
        let narrow_pressure =
            expected_eidos_compression_narrow_interactions_at_cycle_row(cycle_row);
        assert!(
            narrow_pressure <= narrow_slot_cap,
            "cycle row {cycle_row} has narrow lookup pressure {narrow_pressure}, above cap \
             {narrow_slot_cap}",
        );
        total += narrow_pressure
            + expected_eidos_compression_footer_interactions_at_cycle_row(cycle_row);
    }

    assert_eq!(total, COMPRESSION_DENOMINATORS_PER_BLOCK);
    assert!(
        total <= EIDOS_COMPRESSION_CYCLE_LEN * row_lookup_cap,
        "lookup ledger must fit the fixed per-row lookup-column capacity",
    );
}

#[test]
fn lookup_constraints_reject_tampered_aead_output_pair_lane() {
    let trace = aead_stream_trace();
    let (core_matrix, mut chip_matrix, eidos_compression_matrix, and8_matrix) =
        trace.main_trace().clone().into_air_matrices();

    let first_stream_row = aead_stream_rows(&trace)
        .next()
        .expect("AEAD stream trace should contain stream rows");
    let row = &mut chip_matrix.values.as_chunks_mut::<CHIPLETS_WIDTH>().0[first_stream_row];
    let stream: &mut AeadStreamCols<Felt> = row[3..23].borrow_mut();
    stream.read_mut().lane_base += Felt::ONE;

    assert_trace_constraints_reject(
        &trace,
        core_matrix,
        chip_matrix,
        eidos_compression_matrix,
        and8_matrix,
    );
}

#[test]
fn lookup_constraints_reject_tampered_aead_request_source_pointer() {
    let trace = aead_stream_trace();
    let (core_matrix, mut chip_matrix, eidos_compression_matrix, and8_matrix) =
        trace.main_trace().clone().into_air_matrices();

    let first_low_second_row = aead_stream_rows(&trace)
        .nth(2)
        .expect("AEAD stream trace should contain low-second rows");
    let row = &mut chip_matrix.values.as_chunks_mut::<CHIPLETS_WIDTH>().0[first_low_second_row];
    let stream: &mut AeadStreamCols<Felt> = row[3..23].borrow_mut();
    stream.low_second_mut().src_ptr += Felt::ONE;

    assert_trace_constraints_reject(
        &trace,
        core_matrix,
        chip_matrix,
        eidos_compression_matrix,
        and8_matrix,
    );
}

#[test]
fn lookup_constraints_reject_tampered_merkle_start_flag() {
    let trace = mpverify_trace();
    let (core_matrix, mut chip_matrix, eidos_compression_matrix, and8_matrix) =
        trace.main_trace().clone().into_air_matrices();

    let main = trace.main_trace();
    let first_merkle_start = (0..main.chiplets_height())
        .map(RowIndex::from)
        .find(|&row| {
            if !main.is_controller_row(row) {
                return false;
            }
            let controller = main.chiplet_cols(row).controller_cols();
            controller.merkle_or_padding == Felt::ONE
                && controller.s0 == Felt::ONE
                && controller.s2 == Felt::ONE
                && controller.merkle_is_start() == Felt::ONE
        })
        .expect("MPVERIFY trace should contain a Merkle start row");
    let row =
        &mut chip_matrix.values.as_chunks_mut::<CHIPLETS_WIDTH>().0[first_merkle_start.as_usize()];
    let controller: &mut ControllerCols<Felt> = row[1..].borrow_mut();
    controller.row_data[2] -= Felt::ONE;

    assert_trace_constraints_reject(
        &trace,
        core_matrix,
        chip_matrix,
        eidos_compression_matrix,
        and8_matrix,
    );
}

fn assert_eidos_compression_column_shape(
    label: &str,
    fractions: &LookupFractions<Felt, QuadFelt>,
) -> (usize, usize) {
    let shape = fractions.shape();

    assert_eq!(
        shape.len(),
        EIDOS_COMPRESSION_LOOKUP_COLUMNS,
        "{label}: EidosCompression lookup aux width drifted",
    );

    for (col, &count) in shape.iter().enumerate() {
        let expected = if col < EIDOS_COMPRESSION_NARROW_LOOKUP_COLUMNS {
            EIDOS_COMPRESSION_NARROW_COLUMN_CAPACITY
        } else {
            EIDOS_COMPRESSION_FOOTER_LOOKUP_COLUMN_SHAPE
                [col - EIDOS_COMPRESSION_NARROW_LOOKUP_COLUMNS]
        };
        assert_eq!(
            count, expected,
            "{label}: EidosCompression lookup column {col} has shape {count}, expected {expected}",
        );
    }

    assert_eq!(
        fractions.num_columns(),
        EIDOS_COMPRESSION_LOOKUP_COLUMNS,
        "{label}: EidosCompression lookup aux width drifted",
    );

    (
        EIDOS_COMPRESSION_NARROW_LOOKUP_COLUMNS,
        EIDOS_COMPRESSION_FOOTER_LOOKUP_COLUMN_SHAPE.len(),
    )
}

fn assert_eidos_compression_oracle_coverage(
    label: &str,
    eidos_compression_matrix: &RowMajorMatrix<Felt>,
    fractions: &LookupFractions<Felt, QuadFelt>,
) {
    assert_eq!(
        fractions.num_rows() % EIDOS_COMPRESSION_CYCLE_LEN,
        0,
        "{label}: Eidos compression trace height must be a whole number of compression blocks",
    );

    let (narrow_batch_columns, footer_columns) =
        assert_eidos_compression_column_shape(label, fractions);

    let mut seen_cycle_rows = [false; EIDOS_COMPRESSION_CYCLE_LEN];
    let mut saw_narrow_only_row = false;
    let mut saw_full_narrow_pair = false;
    let mut saw_footer_fraction = false;
    for (row, column_counts) in fractions.counts().chunks(fractions.num_columns()).enumerate() {
        let cycle_row = row % EIDOS_COMPRESSION_CYCLE_LEN;
        seen_cycle_rows[cycle_row] = true;

        for (col, &count) in column_counts[..narrow_batch_columns].iter().enumerate() {
            assert!(
                count <= EIDOS_COMPRESSION_NARROW_COLUMN_CAPACITY,
                "{label}: row {row} cycle row {cycle_row} narrow column {col} pushed {count} \
                 fractions, above batch-2 capacity",
            );
            saw_full_narrow_pair |= count == 2;
        }
        for (offset, &count) in column_counts[narrow_batch_columns..].iter().enumerate() {
            let capacity = EIDOS_COMPRESSION_FOOTER_LOOKUP_COLUMN_SHAPE[offset];
            assert!(
                count <= capacity,
                "{label}: row {row} cycle row {cycle_row} footer column {} pushed {count} \
                 fractions, above capacity {capacity}",
                narrow_batch_columns + offset,
            );
            saw_footer_fraction |= count != 0;
        }

        let overlay_total: usize = column_counts[narrow_batch_columns..].iter().sum();
        saw_narrow_only_row |= overlay_total == 0;

        let actual: usize = column_counts.iter().sum();
        let row_start = row * eidos_compression_matrix.width();
        let is_aead = eidos_compression_matrix.values[row_start + F_MODE_COL] == Felt::ONE;
        let compression_multiplicity =
            eidos_compression_matrix.values[row_start + F_COMPRESSION_MULTIPLICITY_COL];
        let expected = expected_eidos_compression_fraction_entry_range_at_cycle_row(
            cycle_row,
            is_aead,
            compression_multiplicity,
        );
        assert!(
            expected.contains(&actual),
            "{label}: EidosCompression lookup count mismatch at row {row} cycle row {cycle_row}",
        );
    }

    assert!(
        seen_cycle_rows.into_iter().all(|seen| seen),
        "{label}: oracle trace must exercise every Eidos compression cycle row",
    );
    assert_eq!(footer_columns, EIDOS_COMPRESSION_FOOTER_LOOKUP_COLUMN_SHAPE.len());
    assert!(saw_narrow_only_row, "{label}: oracle trace must exercise narrow lookup rows");
    assert!(
        saw_full_narrow_pair && saw_footer_fraction,
        "{label}: oracle trace must exercise full batch-2 pairs and footer lookup columns",
    );
}

/// Checks the honest trace against the complete composed AIR, including global lookup closure.
pub(super) fn assert_global_lookup_balance(trace: &VmTrace) {
    miden_vm_stark::debug::check_constraints(trace);
}

/// Checks that caller-supplied matrices change the prover-emitted lookup multiset.
///
/// Boundary interactions are unchanged, so a nonzero delta against the honest matrices implies
/// that the mutated complete lookup ledger cannot close. Comparing raw encoded interactions keeps
/// this regression independent of constraint-builder diagnostics.
pub(super) fn assert_global_lookup_balance_rejects(
    label: &str,
    trace: &VmTrace,
    core_matrix: &RowMajorMatrix<Felt>,
    chip_matrix: &RowMajorMatrix<Felt>,
    eidos_compression_matrix: &RowMajorMatrix<Felt>,
    and8_matrix: &RowMajorMatrix<Felt>,
    expected_bus: &str,
) {
    let (honest_core, honest_chiplets, honest_eidos, honest_and8) =
        trace.main_trace().clone().into_air_matrices();
    let raw = rand::random::<[Felt; 4]>();
    let challenges = Challenges::<QuadFelt>::new(
        QuadFelt::new([raw[0], raw[1]]),
        QuadFelt::new([raw[2], raw[3]]),
        MIDEN_MAX_MESSAGE_WIDTH,
        BusId::COUNT,
    );

    let honest = lookup_multiplicities(
        &honest_core,
        &honest_chiplets,
        &honest_eidos,
        &honest_and8,
        &challenges,
    );
    let attacked = lookup_multiplicities(
        core_matrix,
        chip_matrix,
        eidos_compression_matrix,
        and8_matrix,
        &challenges,
    );

    let mut delta = honest;
    for (denominator, multiplicity) in attacked {
        *delta.entry(denominator).or_insert(Felt::ZERO) -= multiplicity;
    }
    delta.retain(|_, multiplicity| *multiplicity != Felt::ZERO);

    assert!(
        !delta.is_empty(),
        "{label}: mutation did not change the {expected_bus} lookup multiset",
    );
}

fn lookup_multiplicities(
    core_matrix: &RowMajorMatrix<Felt>,
    chip_matrix: &RowMajorMatrix<Felt>,
    eidos_compression_matrix: &RowMajorMatrix<Felt>,
    and8_matrix: &RowMajorMatrix<Felt>,
    challenges: &Challenges<QuadFelt>,
) -> HashMap<QuadFelt, Felt> {
    let chip_periodic = BaseAir::<Felt>::periodic_columns(&MidenAir::CHIPLETS);
    let eidos_compression_periodic =
        BaseAir::<Felt>::periodic_columns(&MidenAir::EIDOS_COMPRESSION);
    let and8_preprocessed = MidenAir::AND8_LOOKUP
        .preprocessed_trace()
        .expect("And8 lookup AIR declares a preprocessed table");
    let fractions = [
        build_lookup_fractions(&MidenAir::CORE, core_matrix, None, &[], challenges),
        build_lookup_fractions(&MidenAir::CHIPLETS, chip_matrix, None, &chip_periodic, challenges),
        build_lookup_fractions(
            &MidenAir::EIDOS_COMPRESSION,
            eidos_compression_matrix,
            None,
            &eidos_compression_periodic,
            challenges,
        ),
        build_lookup_fractions(
            &MidenAir::AND8_LOOKUP,
            and8_matrix,
            Some(&and8_preprocessed),
            &[],
            challenges,
        ),
    ];

    let mut totals = HashMap::new();
    for fractions in fractions {
        for &(multiplicity, denominator) in fractions.fractions() {
            *totals.entry(denominator).or_insert(Felt::ZERO) += multiplicity;
        }
    }
    totals
}
fn aead_stream_rows(trace: &VmTrace) -> impl Iterator<Item = usize> + '_ {
    let main = trace.main_trace();
    (0..main.chiplets_height()).filter(move |&row| main.is_aead_stream_row(row.into()))
}

/// Asserts that caller-supplied Eidos per-AIR matrices violate at least one AIR constraint.
///
/// This keeps mutation tests on the same four-AIR statement and transcript configuration as the
/// production prover. The panic hook is temporarily suppressed because the debug checker reports
/// the first violated constraint by panicking.
pub(super) fn assert_trace_constraints_reject(
    trace: &VmTrace,
    core_matrix: RowMajorMatrix<Felt>,
    chip_matrix: RowMajorMatrix<Felt>,
    eidos_compression_matrix: RowMajorMatrix<Felt>,
    and8_matrix: RowMajorMatrix<Felt>,
) {
    let statement = trace_statement(
        trace,
        vec![core_matrix, chip_matrix, eidos_compression_matrix, and8_matrix],
    );
    let config = eidos_config(config::pcs_params(), config::grinding(), config::RELATION_DIGEST);
    let _guard = PANIC_HOOK_LOCK.lock().expect("panic hook lock poisoned");
    let panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        debug::check_constraints(&statement, config.challenger());
    }));
    std::panic::set_hook(panic_hook);
    assert!(result.is_err(), "mutated trace should violate AIR constraints");
}

fn trace_statement(
    trace: &VmTrace,
    matrices: Vec<RowMajorMatrix<Felt>>,
) -> ProverStatement<Felt, QuadFelt, MidenMultiAir> {
    let (public_values, aux_inputs) = trace.public_inputs().to_air_inputs();
    let statement = Statement::<Felt, QuadFelt, _>::new(
        MidenMultiAir::new(),
        vec![(0, public_values)],
        aux_inputs,
    )
    .expect("valid statement inputs");
    ProverStatement::new(statement, matrices).expect("valid trace shapes")
}

#[test]
fn build_lookup_fractions_runs_on_execution_trace() {
    let trace = build_trace_from_ops(tiny_span(), &[]);
    assert_lookup_fractions_run("tiny span", &trace);
}

#[test]
fn build_lookup_fractions_run_for_aead_stream() {
    let trace = aead_stream_trace();
    assert_lookup_fractions_run("AEAD stream", &trace);
}

#[test]
fn build_lookup_fractions_run_for_mixed_bitwise_aead_stream() {
    let trace = mixed_bitwise_aead_stream_trace();
    assert_lookup_fractions_run("mixed bitwise/AEAD stream", &trace);
}

#[test]
fn and8_suffix_and_fraction_columns_bind_interior_and_final_rows() {
    let trace = build_trace_from_ops(tiny_span(), &[]);
    let (_, _, _, and8_matrix) = trace.into_air_matrices();
    let preprocessed = MidenAir::AND8_LOOKUP
        .preprocessed_trace()
        .expect("And8 AIR must declare its fixed byte-pair table");

    let (mut aux, _) = checked_and8_aux(&and8_matrix, &preprocessed);
    // A cyclic read of the first accumulator would change the last-row equation.
    assert_ne!(aux.values[0], QuadFelt::ZERO);
    let challenges = and8_challenges();
    for row in [AND8_TABLE_ROWS / 2 + 37, aux.height() - 1] {
        // Evaluate only this row. The preceding transition also reads the mutated accumulator.
        let last = row + 1 == aux.height();
        let failures = |aux: &RowMajorMatrix<QuadFelt>| {
            let mut builder = DebugConstraintBuilder::new_with_permutation(
                row,
                row_pair(&and8_matrix, row),
                row_pair(&preprocessed, row),
                &[],
                Felt::from_bool(row == 0),
                Felt::from_bool(last),
                Felt::from_bool(!last),
                row_pair(aux, row),
                &challenges,
                &[],
                &[],
            );
            <MidenAir as LiftedAir<Felt, QuadFelt>>::eval(
                &MidenAir::AND8_LOOKUP,
                &mut builder,
                &(),
            );
            builder.failures().iter().map(|failure| failure.constraint).collect::<Vec<_>>()
        };
        assert!(failures(&aux).is_empty(), "honest And8 row {row}");

        // The transition and last-row equations precede the three fraction equations.
        let suffix = usize::from(last);
        for col in 0..aux.width() {
            let index = row * aux.width() + col;
            aux.values[index] += QuadFelt::ONE;
            let expected = if col == 0 { vec![suffix] } else { vec![suffix, col + 1] };
            assert_eq!(failures(&aux), expected, "And8 row {row}, column {col}");
            aux.values[index] -= QuadFelt::ONE;
        }
    }
}

fn row_pair<T: Clone + Send + Sync>(matrix: &RowMajorMatrix<T>, row: usize) -> ViewPair<'_, T> {
    let view = |i: usize| {
        let start = i * matrix.width();
        RowMajorMatrixView::new_row(&matrix.values[start..start + matrix.width()])
    };
    ViewPair::new(view(row), view((row + 1) % matrix.height()))
}

#[test]
#[should_panic(expected = "joint first-row balance is non-zero")]
fn and8_paired_columns_reject_opposite_multiplicity_deltas_across_domains() {
    let trace = build_trace_from_ops(tiny_span(), &[]);
    let (core_matrix, chip_matrix, eidos_compression_matrix, honest_and8_matrix) =
        trace.main_trace().clone().into_air_matrices();
    let preprocessed = MidenAir::AND8_LOOKUP
        .preprocessed_trace()
        .expect("And8 AIR must declare its fixed byte-pair table");

    let (honest_aux, _) = checked_and8_aux(&honest_and8_matrix, &preprocessed);

    // Each attack preserves the untagged sum of the two multiplicities. Distinct bus prefixes
    // and payloads must nevertheless keep both denominators independently binding.
    let attack_rows = [1025, 4097, AND8_TABLE_ROWS - 1];
    let mut attacked_and8_matrix = honest_and8_matrix;
    let main_width = attacked_and8_matrix.width();
    for (pair, &row) in AND8_PAIRED_MAIN_COLUMNS.iter().zip(&attack_rows) {
        attacked_and8_matrix.values[row * main_width + pair.0] += Felt::ONE;
        attacked_and8_matrix.values[row * main_width + pair.1] -= Felt::ONE;
    }

    // Rebuilding the auxiliary trace satisfies all local equations but changes the subtotal.
    let (rebuilt, folds) = checked_and8_aux(&attacked_and8_matrix, &preprocessed);
    assert_ne!(rebuilt.values[0], honest_aux.values[0]);
    for (pair_idx, &row) in attack_rows.iter().enumerate() {
        let col = pair_idx + 1;
        assert!(
            !and8_column_holds(&honest_aux, row, col, folds[row][col]),
            "opposite multiplicity deltas survived in And8 pair column {col}",
        );
    }

    let statement = trace_statement(
        &trace,
        vec![core_matrix, chip_matrix, eidos_compression_matrix, attacked_and8_matrix],
    );
    let config = eidos_config(config::pcs_params(), config::grinding(), config::RELATION_DIGEST);
    debug::check_constraints(&statement, config.challenger());
}

fn assert_lookup_fractions_run(label: &str, trace: &VmTrace) {
    let (core_matrix, chip_matrix, eidos_compression_matrix, and8_matrix) =
        trace.main_trace().clone().into_air_matrices();
    // Core has no periodic columns.
    let chip_periodic = BaseAir::<Felt>::periodic_columns(&MidenAir::CHIPLETS);
    let eidos_compression_periodic =
        BaseAir::<Felt>::periodic_columns(&MidenAir::EIDOS_COMPRESSION);
    let and8_preprocessed = MidenAir::AND8_LOOKUP
        .preprocessed_trace()
        .expect("byte-pair lookup AIR declares a preprocessed table");

    // QuadFelt challenges for LogUp, built from 4 random Felts (QuadFelt itself doesn't
    // have a direct distribution, so we draw base-field elements and pair them).
    let raw = rand::random::<[Felt; 4]>();
    let alpha = QuadFelt::new([raw[0], raw[1]]);
    let beta = QuadFelt::new([raw[2], raw[3]]);
    let challenges =
        Challenges::<QuadFelt>::new(alpha, beta, MIDEN_MAX_MESSAGE_WIDTH, BusId::COUNT);

    // --- Core ---
    let core_fractions =
        build_lookup_fractions(&MidenAir::CORE, &core_matrix, None, &[], &challenges);
    assert!(
        !core_fractions.fractions().is_empty(),
        "{label}: no Core fractions collected — trace is degenerate or emitters are broken",
    );

    // --- Chiplets ---
    let chip_fractions = build_lookup_fractions(
        &MidenAir::CHIPLETS,
        &chip_matrix,
        None,
        &chip_periodic,
        &challenges,
    );
    assert!(
        !chip_fractions.fractions().is_empty(),
        "{label}: no Chiplets fractions collected — trace is degenerate or emitters are broken",
    );

    // --- Eidos compression ---
    let eidos_compression_fractions = build_lookup_fractions(
        &MidenAir::EIDOS_COMPRESSION,
        &eidos_compression_matrix,
        None,
        &eidos_compression_periodic,
        &challenges,
    );
    assert!(
        !eidos_compression_fractions.fractions().is_empty(),
        "{label}: no Eidos compression fractions collected — trace is degenerate or emitters are broken",
    );
    assert_eidos_compression_oracle_coverage(
        label,
        &eidos_compression_matrix,
        &eidos_compression_fractions,
    );

    // --- Byte-pair lookup table ---
    let and8_fractions = build_lookup_fractions(
        &MidenAir::AND8_LOOKUP,
        &and8_matrix,
        Some(&and8_preprocessed),
        &[],
        &challenges,
    );
    assert!(
        !and8_fractions.fractions().is_empty(),
        "{label}: no byte-pair table fractions collected - Eidos compression must drive byte lookups",
    );

    miden_vm_stark::debug::check_constraints(trace);
}
