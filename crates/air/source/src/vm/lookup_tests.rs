//! VM lookup integration checks for the shared LogUp framework.

use miden_core::{
    field::{PrimeCharacteristicRing, QuadFelt},
    utils::{Matrix, RowMajorMatrix},
};
use miden_stark::{
    air::LiftedAir,
    lookup::{
        Challenges, accumulate_slow, build_logup_aux_trace, build_logup_aux_trace_with_width,
    },
};

use crate::vm::Felt;

/// The chunked driver, over an AIR whose lookup reads a separate preprocessed window, matches
/// slow accumulation of the same fractions. The And8 lookup's 2^16-row trace spans many
/// accumulation chunks; a zero-multiplicity middle block and a live final row cover chunk
/// boundaries and the seed of the backwards scan.
#[test]
fn chunked_driver_matches_slow_accumulation_with_preprocessed_window() {
    use miden_stark::{air::BaseAir, lookup::build_lookup_fractions};

    use crate::vm::{
        MidenAir,
        logup::{BusId, MIDEN_MAX_MESSAGE_WIDTH},
    };

    let air = MidenAir::AND8_LOOKUP;
    let preprocessed = air.preprocessed_trace().expect("And8 lookup has a preprocessed table");
    let num_rows = preprocessed.height();
    let width = air.width();
    let mut main = RowMajorMatrix::new(
        (0..num_rows * width).map(|i| Felt::from_usize(i % 17 + 1)).collect(),
        width,
    );
    main.values[512 * width..(num_rows - 1) * width].fill(Felt::ZERO);
    let challenges = [QuadFelt::new([Felt::from_u32(7), Felt::ONE]), QuadFelt::from_u32(13)];
    let lookup_challenges =
        Challenges::new(challenges[0], challenges[1], MIDEN_MAX_MESSAGE_WIDTH, BusId::COUNT);
    let fractions = build_lookup_fractions(
        &air,
        &main,
        Some(&preprocessed),
        &air.periodic_columns(),
        &lookup_challenges,
    );
    let (expected, sigma_prime) = accumulate_slow(&fractions);
    let (actual, aux_values) = build_logup_aux_trace(&air, &main, &challenges);
    let borrowed =
        air.build_aux_trace_with_preprocessed(&main, Some(&preprocessed), &[], &[], &challenges);
    assert_eq!(borrowed.0, actual);
    assert!(borrowed.1.is_empty());
    assert!(aux_values.is_empty());
    assert_eq!(actual.height(), num_rows);
    assert_eq!(actual.width(), expected.len());
    let output_width = actual.width() + 2;
    let (padded, padded_sums) = build_logup_aux_trace_with_width(
        &air,
        &main,
        Some(&preprocessed),
        &challenges,
        output_width,
    );
    assert_eq!(padded.height(), num_rows);
    assert_eq!(padded.width(), output_width);
    assert_eq!(padded_sums, aux_values);
    for (row_idx, row) in actual.values.chunks_exact(actual.width()).enumerate() {
        let padded_row = &padded.values[row_idx * output_width..(row_idx + 1) * output_width];
        assert_eq!(&padded_row[..actual.width()], row);
        assert_eq!(&padded_row[actual.width()..], &[QuadFelt::ZERO; 2]);
        // Subtract the uncentered prefix from the total, including the live final row.
        let suffix = sigma_prime * Felt::from_usize(num_rows - row_idx) - expected[0][row_idx];
        assert_eq!(row[0], suffix, "row {row_idx}");
        for column in 1..row.len() {
            assert_eq!(row[column], expected[column][row_idx], "row {row_idx}, column {column}");
        }
    }
}

#[test]
#[should_panic(expected = "auxiliary trace width must accommodate all LogUp columns")]
fn logup_rejects_width_smaller_than_lookup_columns() {
    use miden_stark::air::BaseAir;

    let air = crate::vm::MidenAir::EIDOS_COMPRESSION;
    let main = RowMajorMatrix::new(Felt::zero_vec(32 * air.width()), air.width());
    let challenges = [QuadFelt::from_u32(7), QuadFelt::from_u32(13)];
    let lookup_width = air.column_shape().len();
    assert!(lookup_width > 1);
    let _ = build_logup_aux_trace_with_width(&air, &main, None, &challenges, lookup_width - 1);
}

#[test]
fn borrowed_logup_rejects_missing_or_malformed_setup_windows() {
    use miden_stark::air::BaseAir;

    let air = crate::vm::MidenAir::AND8_LOOKUP;
    let main = RowMajorMatrix::new(Felt::zero_vec(8 * air.width()), air.width());
    let width = air.preprocessed_width();
    let challenges = [QuadFelt::from_u32(7), QuadFelt::from_u32(13)];
    let assert_rejected = |air: crate::vm::MidenAir,
                           main: &RowMajorMatrix<Felt>,
                           preprocessed: Option<&RowMajorMatrix<Felt>>,
                           expected: &str| {
        let error = std::panic::catch_unwind(|| {
            air.build_aux_trace_with_preprocessed(main, preprocessed, &[], &[], &challenges)
        })
        .expect_err("invalid setup must fail before fraction accumulation");
        let message = error
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| {
                error.downcast_ref::<std::string::String>().map(std::string::String::as_str)
            })
            .expect("validation panic must have a message");
        assert!(message.contains(expected), "expected {expected:?}, got {message:?}");
    };
    for (expected, preprocessed) in [
        ("LogUp preprocessed presence", None),
        (
            "LogUp preprocessed width mismatch",
            Some(RowMajorMatrix::new(Felt::zero_vec(8 * (width + 1)), width + 1)),
        ),
        (
            "LogUp preprocessed height mismatch",
            Some(RowMajorMatrix::new(Felt::zero_vec(4 * width), width)),
        ),
    ] {
        assert_rejected(air, &main, preprocessed.as_ref(), expected);
    }
    let no_table_air = crate::vm::MidenAir::EIDOS_COMPRESSION;
    let main = RowMajorMatrix::new(Felt::zero_vec(32 * no_table_air.width()), no_table_air.width());
    let unexpected = RowMajorMatrix::new(Felt::zero_vec(32), 1);
    assert_rejected(no_table_air, &main, Some(&unexpected), "LogUp preprocessed presence");
}
