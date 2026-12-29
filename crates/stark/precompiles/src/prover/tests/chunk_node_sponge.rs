//! Tests for the composite chunk, Keccak-node, and Keccak-sponge chiplet.

use std::{vec, vec::Vec};

use miden_core::{
    Felt,
    crypto::hash::Keccak256,
    deferred::Node,
    field::{PrimeCharacteristicRing, QuadFelt},
    utils::{Matrix, RowMajorMatrix, bytes_to_packed_u32_elements},
};
use miden_precompiles::fips202::{Fips202Request, sha3_512, shake256};
use miden_stark::{
    air::{BaseAir, ConstraintDegrees},
    lookup::{
        LookupAir, ProverLookupBuilder,
        debug::{ValidateLayout, ValidateLookupAir},
    },
};
use rand::{RngExt, SeedableRng, rngs::StdRng};

use crate::prover::{
    hash::{
        chunk::{
            self, ChunkAir,
            trace::{ChunkRequires, generate_trace_padded_to as chunk_trace},
        },
        chunk_node,
        chunk_node_sponge::{
            ChunkNodeSpongeAir, NUM_AUX_COLS, NUM_MAIN_COLS, trace::generate_trace,
        },
        keccak::{
            node::{
                self, KeccakNodeAir,
                trace::{KeccakNodeRequires, generate_trace as node_trace},
            },
            round::RoundRequires,
            sponge::{
                self, KeccakSpongeAir, NUM_AUX_COLS as SPONGE_NUM_AUX_COLS,
                trace::{SpongeRequires, generate_trace_padded_to as sponge_trace},
            },
        },
    },
    logup::{Challenges, NUM_LOGUP_VALUES, NUM_RANDOMNESS},
    primitives::byte_pair_lut::BytePairLutRequires,
    relations::{MAX_MESSAGE_WIDTH, NUM_BUS_IDS},
    session::{Session, SessionTraces, Truthy},
    tests::{
        assert_same_rational_fold, log_quotient_degree, lookup_column_folds, lookup_fractions,
        sum_rational_folds,
    },
    transcript::eidos::trace::EidosRequires,
};

#[test]
fn all_suffix_offsets_match_keccak_and_close_the_chiplet_stack() {
    let mut session = Session::new();
    let mut claims = Vec::new();
    // Exercise each offset in the first rate lane, lane 16, and lane 16 after a full block.
    // The suffix and trailing 0x80 can share a byte; one session checks the invocation seams.
    for lane_start in [0, 128, 264] {
        for offset in 0..8 {
            let input = std::vec![0xa5; lane_start + offset];
            let (digest, claim) = session.keccak(&input);
            let expected = bytes_to_packed_u32_elements(Keccak256::hash(&input).as_ref());
            assert_eq!(digest.to_felts().as_slice(), expected.as_slice());
            claims.push(claim);
        }
    }
    let root = session.assert_and_fold(claims);
    session.finish(root).check();
}

#[test]
fn shake256_checks_both_length_boundaries_and_shares_the_round_table() {
    use miden_air_definitions::precompiles::hash::{chunk_node_sponge::fips202, keccak::output};

    let mut session = Session::new();
    let (_, keccak) = session.keccak(&[0x1e; 137]);
    let mut claims = vec![keccak];
    for (input_len, output_len) in [
        (0, 0),
        (1, 1),
        (1, 2),
        (1, 3),
        (1, 4),
        (1, 5),
        (1, 6),
        (1, 7),
        (31, 32),
        (32, 31),
        (33, 33),
        (135, 135),
        (136, 136),
        (137, 137),
        (0, 137),
        (137, 0),
        (137, 1024),
    ] {
        let input: Vec<_> = (0..input_len).map(|i| i as u8).collect();
        claims.push(record_shake256(&mut session, &input, &shake256(&input, output_len)));
    }
    let root = session.assert_and_fold(claims);
    let expected_heights = session.trace_heights().unwrap();
    let traces = session.finish(root);
    assert_eq!(traces.mains().map(Matrix::height), expected_heights);
    traces.check();

    let main = traces.mains()[0];
    let (rows, []) = main.values.as_chunks::<NUM_MAIN_COLS>() else {
        panic!("partial trace row")
    };
    let is_output = |row: &[Felt; NUM_MAIN_COLS]| row[sponge::COL_IS_OUTPUT] == Felt::ONE;
    let last_full_lane = rows
        .iter()
        .rposition(|row| {
            is_output(row) && row[fips202::OUTPUT_OFFSET + output::COL_FULL] == Felt::ONE
        })
        .unwrap();
    // Four to seven output bytes select the high limb for the byte decomposition.
    let partial_high_limb = rows
        .iter()
        .position(|row| {
            is_output(row) && row[fips202::OUTPUT_OFFSET + output::COL_COUNT_BITS + 2] == Felt::ONE
        })
        .unwrap();
    let (continuation_end, _) = rows
        .iter()
        .enumerate()
        .skip(sponge::SPONGE_PERIOD - 1)
        .step_by(sponge::SPONGE_PERIOD)
        .find(|(_, row)| is_output(row) && row[sponge::COL_IS_LAST_BLOCK] == Felt::ZERO)
        .unwrap();

    // The empty SHAKE256 call follows the two Keccak periods. A continuing output
    // block needs a nonzero inverse of the remaining byte count at its last row.
    for (row, column, value) in [
        (2 * sponge::SPONGE_PERIOD, output::COL_REMAINING, Felt::ONE),
        (continuation_end, output::COL_REMAINING_INV, Felt::ZERO),
    ] {
        let mut bad = main.clone();
        bad.values[row * NUM_MAIN_COLS + fips202::OUTPUT_OFFSET + column] = value;
        super::assert_local_rejects(ChunkNodeSpongeAir, &bad);
    }
    for row in [last_full_lane, partial_high_limb] {
        let mut bad = main.clone();
        bad.values[row * NUM_MAIN_COLS + fips202::OUTPUT_OFFSET + output::COL_BYTES] += Felt::ONE;
        super::assert_local_rejects(ChunkNodeSpongeAir, &bad);
    }
}

#[test]
fn shake256_trace_grows_when_output_needs_an_eighth_chunk() {
    let input = [0xa5; 135];
    // Both requests use one permutation. Five input chunks leave two slots for output.
    for (output_len, expected_height) in [(64, 32), (65, 64)] {
        let mut session = Session::new();
        let claim = record_shake256(&mut session, &input, &shake256(&input, output_len));
        let root = session.assert_and_fold([claim]);
        assert_eq!(session.trace_heights().unwrap()[0], expected_height);
        let traces = session.finish(root);
        assert_eq!(traces.mains()[0].height(), expected_height);
        traces.check();
    }
}

#[test]
fn shake256_binds_the_last_squeezed_byte_to_the_output_chunk() {
    let output = shake256(b"abc", 137);
    let mut session = Session::new();
    let claim = record_shake256(&mut session, b"abc", &output);
    let root = session.assert_and_fold([claim]);
    let traces = session.finish(root);
    traces.check();

    // One input chunk precedes five output chunks. Byte 136 starts the second squeeze
    // block and occupies lane 1 of the last chunk. Its other seven bytes are padding.
    assert_output_lane_bound(&traces, 4 * 5 + 1, u64::from(output[136]), 1);
}

#[test]
fn sha3_512_binds_both_digest_chunks() {
    let input = [0xa5; 64];
    let digest = sha3_512(&input);
    let mut session = Session::new();
    let claim =
        record_fips202(&mut session, Fips202Request::Sha3_512 { input: 64 }, &input, &digest);
    let root = session.assert_and_fold([claim]);
    let traces = session.finish(root);
    traces.check();

    // The input occupies lanes 0..8. Change the last lane of each digest chunk in turn.
    for lane in [3, 7] {
        let bytes = digest[8 * lane..8 * (lane + 1)].try_into().unwrap();
        // Flip the first and last bytes separately to exercise both limbs.
        for mask in [1, 1 << 56] {
            assert_output_lane_bound(&traces, 8 + lane, u64::from_le_bytes(bytes), mask);
        }
    }
}

/// Changing only a committed output limb leaves the local constraints satisfied. The
/// memory lookups must still distinguish the computed lane from its altered copy.
fn assert_output_lane_bound(traces: &SessionTraces, lane: usize, expected: u64, mask: u64) {
    use crate::prover::{
        hash::memory64::{CHUNK_ADDR_BASE, Memory64Msg},
        logup::LookupMessage,
        tests::bus_balance::session_stack_net,
    };

    let mains = traces.mains();
    let mut main = mains[0].clone();
    let offset = chunk_cell(lane / 4, chunk::COL_F_BEGIN + 2 * (lane % 4));
    let limbs = |n: u64| [Felt::from_u32(n as u32), Felt::from_u32((n >> 32) as u32)];
    let original = limbs(expected);
    let changed = limbs(expected ^ mask);
    assert_eq!(main.values[offset..offset + 2], original);
    main.values[offset..offset + 2].copy_from_slice(&changed);
    super::check_local(ChunkNodeSpongeAir, &main);

    let challenges = super::lookup_challenges();
    let net = session_stack_net(&mains, &[(0, &main)], &challenges);
    let address = Felt::from_u64(CHUNK_ADDR_BASE + lane as u64);
    for ([lo, hi], multiplicity) in [(original, Felt::ONE), (changed, -Felt::ONE)] {
        let message = Memory64Msg { addr: address, lo, hi };
        assert_eq!(net[&message.encode(&challenges)].0, multiplicity);
    }
}

#[test]
fn sha3_512_shares_the_sponge_with_shake256_and_keccak() {
    let mut session = Session::new();
    let mut claims = Vec::new();
    for input in [[0; 64], [0xff; 64], core::array::from_fn(|i| i as u8)] {
        claims.push(record_fips202(
            &mut session,
            Fips202Request::Sha3_512 { input: 64 },
            &input,
            &sha3_512(&input),
        ));
        claims.push(record_shake256(&mut session, &input, &shake256(&input, 192)));
    }
    // Keccak must occupy the first sponge periods even when registered last.
    let (_, keccak) = session.keccak(&[0x1e; 137]);
    claims.push(keccak);
    let root = session.assert_and_fold(claims);
    let heights = session.trace_heights().unwrap();
    let traces = session.finish(root);
    assert_eq!(traces.mains().map(Matrix::height), heights);
    traces.check();

    // Two Keccak periods precede the first SHA3-512 permutation. The suffix and the final
    // padding bit occupy opposite ends of lane 8.
    let main = traces.mains()[0];
    let start = 2 * sponge::SPONGE_PERIOD;
    let at = |slot: usize, col: usize| main.values[(start + slot) * NUM_MAIN_COLS + col];
    assert_eq!(at(8, sponge::COL_PAD_LO), Felt::from_u8(6));
    assert_eq!(
        at(sponge::program::FINAL_BIT_SLOT, sponge::STATE_NEW_BYTES_RANGE.start + 7),
        Felt::from_u8(128)
    );
    for (slot, col) in [
        (8, sponge::COL_PAD_LO),
        (0, sponge::COL_IS_SHA3_512),
        (31, sponge::COL_IS_LAST_BLOCK),
    ] {
        let mut bad = main.clone();
        bad.values[(start + slot) * NUM_MAIN_COLS + col] = Felt::ZERO;
        super::assert_local_rejects(ChunkNodeSpongeAir, &bad);
    }
}

#[test]
fn sha3_512_absorbs_nine_lanes_and_pads_exact_blocks() {
    let mut session = Session::new();
    let mut claims = Vec::new();
    // The suffix and final bit share a byte at 71 and 143. A multiple of 72 requires a
    // separate padding block, even when the chunk containing the last byte has spare lanes.
    for len in [0, 1, 33, 71, 72, 73, 143, 144, 145, 288, 1024] {
        let input: Vec<_> = (0..len).map(|i| i as u8).collect();
        let request = Fips202Request::Sha3_512 { input: len };
        claims.push(record_fips202(&mut session, request, &input, &sha3_512(&input)));
    }
    let root = session.assert_and_fold(claims);
    let heights = session.trace_heights().unwrap();
    let traces = session.finish(root);
    assert_eq!(traces.mains().map(Matrix::height), heights);
    traces.check();
}

#[test]
fn sha3_512_full_block_cannot_consume_a_tenth_lane() {
    let input = [0x5a; 72];
    let request = Fips202Request::Sha3_512 { input: 72 };
    let mut session = Session::new();
    let claim = record_fips202(&mut session, request, &input, &sha3_512(&input));
    let root = session.assert_and_fold([claim]);
    let traces = session.finish(root);
    traces.check();

    // Move one of the three zero lanes from the padding block into the first block.
    // The tape and the final cursor still agree, but slot 9 belongs to capacity.
    let mut main = traces.mains()[0].clone();
    let (rows, []) = main.values.as_chunks_mut::<NUM_MAIN_COLS>() else {
        panic!("partial trace row")
    };
    rows[9][sponge::COL_IS_CHUNK_AVAIL] = Felt::ONE;
    rows[sponge::SPONGE_PERIOD + 2][sponge::COL_IS_CHUNK_AVAIL] = Felt::ZERO;
    for row in &mut rows[10..=sponge::SPONGE_PERIOD + 2] {
        row[sponge::COL_CHUNK_PTR] += Felt::ONE;
    }
    super::assert_local_rejects(ChunkNodeSpongeAir, &main);
}

#[test]
fn sha3_512_enforces_the_rate_digest_length_and_operation_across_blocks() {
    // Retag the last SHAKE256 block, adjusting the suffix and byte counter to SHA3-512.
    for (input_len, output_len, accepted) in [
        (64, 64, true),
        (72, 64, false), // The suffix falls outside the SHA3-512 rate.
        (64, 56, false), // The digest is short by a full lane.
        (64, 63, false),
        (64, 65, false),
        (136 + 64, 64, false), // The operation changes between blocks.
    ] {
        let input = vec![0; input_len];
        let mut session = Session::new();
        let claim = record_shake256(&mut session, &input, &shake256(&input, output_len));
        let root = session.assert_and_fold([claim]);
        let traces = session.finish(root);
        traces.check();
        let mut main = traces.mains()[0].clone();
        let (rows, []) = main.values.as_chunks_mut::<NUM_MAIN_COLS>() else {
            panic!("partial trace row")
        };
        let start = input_len / 136 * sponge::SPONGE_PERIOD;
        let block = &mut rows[start..start + sponge::SPONGE_PERIOD];
        let remaining = block[9][sponge::COL_BYTES_LEFT];
        for (slot, row) in block.iter_mut().enumerate() {
            row[sponge::COL_IS_SHA3_512] = Felt::ONE;
            if slot >= 9 {
                row[sponge::COL_BYTES_LEFT] = remaining;
            }
        }
        let pad = &mut block[(input_len % 136) / 8];
        pad[sponge::COL_PAD_LO] = Felt::from_u8(6);
        pad[sponge::CHUNK_BYTES_RANGE.start] = Felt::from_u8(6);
        if accepted {
            super::check_local(ChunkNodeSpongeAir, &main);
        } else {
            super::assert_local_rejects(ChunkNodeSpongeAir, &main);
        }
    }
}

#[test]
fn equal_length_sha3_and_shake_claims_bind_distinct_frames() {
    use miden_air_definitions::precompiles::hash::chunk_node_sponge::fips202;

    use crate::prover::{
        logup::LookupMessage, tests::bus_balance::session_stack_net,
        transcript::eidos::EidosInitMsg,
    };

    let input = [0x47; 64];
    let sha3 = Fips202Request::Sha3_512 { input: 64 };
    let shake = Fips202Request::Shake256 { input: 64, output: 64 };
    let trace = |request, output: &[u8]| {
        let mut session = Session::new();
        let claim = record_fips202(&mut session, request, &input, output);
        let root = session.assert_and_fold([claim]);
        let traces = session.finish(root);
        traces.check();
        traces
    };
    let original = trace(sha3, &sha3_512(&input));
    let other = trace(shake, &shake256(&input, 64));

    // Both sides would balance even if they used the same wrong operation code.
    let challenges = super::lookup_challenges();
    for (traces, op) in [(&original, 2), (&other, 1)] {
        // The first invocation starts at row and lane zero. Each 64-byte segment fills eight lanes.
        let request = challenges.encode(
            crate::prover::relations::BusId::KeccakSponge as usize,
            [0, 0, 64, op, 8, 64, 16].map(Felt::from_u32),
        );
        let lookups = lookup_fractions(&ChunkNodeSpongeAir, traces.mains()[0], &challenges);
        let counts = &lookups.counts()[..lookups.num_columns()];
        let contributions = |start: usize, width: usize| {
            let offset = counts[..start].iter().sum::<usize>();
            let len = counts[start..start + width].iter().sum::<usize>();
            &lookups.fractions()[offset..offset + len]
        };
        let sponge = contributions(chunk_node::NUM_AUX_COLS, SPONGE_NUM_AUX_COLS);
        let claim = contributions(NUM_AUX_COLS - fips202::NUM_AUX_COLS, fips202::NUM_AUX_COLS);
        assert!(sponge.contains(&(Felt::ONE, request)), "sponge operation {op}");
        assert!(claim.contains(&(-Felt::ONE, request)), "claim operation {op}");
    }

    // Pair a valid SHAKE256 sponge trace with the SHA3-512 transcript. The lengths agree,
    // so only the operation code distinguishes the two initial Eidos chaining words.
    let mains = original.mains();
    let replacement = other.mains()[0];
    let compression_id = mains[0].values[fips202::EIDOS_HEAD_OFFSET];
    assert_eq!(compression_id, replacement.values[fips202::EIDOS_HEAD_OFFSET]);
    let net = session_stack_net(&mains, &[(0, replacement)], &challenges);
    for (request, multiplicity) in [(sha3, -Felt::ONE), (shake, Felt::ONE)] {
        let initial_cv = request.frame().initial_chaining_word().into_elements();
        let msg = EidosInitMsg { compression_id, initial_cv };
        assert_eq!(net[&msg.encode(&challenges)].0, multiplicity);
    }
}

fn record_shake256(session: &mut Session, input: &[u8], output: &[u8]) -> Truthy {
    let request = Fips202Request::Shake256 {
        input: input.len() as u32,
        output: output.len() as u32,
    };
    record_fips202(session, request, input, output)
}

fn record_fips202(
    session: &mut Session,
    request: Fips202Request,
    input: &[u8],
    output: &[u8],
) -> Truthy {
    let input_chunks = Node::chunks_from_bytes(input);
    let output_chunks = Node::chunks_from_bytes(output);
    let chunks = [input_chunks.payload().as_chunks(), output_chunks.payload().as_chunks()].concat();
    session.record_fips202(request, &chunks).unwrap()
}

#[test]
fn layout_and_lookup_shape_match_design() {
    assert_eq!(chunk_node::NUM_AUX_COLS, 2);
    let composite_shape = <ChunkNodeSpongeAir as LookupAir<
        ProverLookupBuilder<'_, Felt, QuadFelt>,
    >>::column_shape(&ChunkNodeSpongeAir);
    assert_eq!(&composite_shape[..chunk_node::NUM_AUX_COLS], [3, 3]);
    assert_eq!(NUM_MAIN_COLS, 72);
    assert_eq!(NUM_AUX_COLS, 12);
    assert_eq!(
        &composite_shape[chunk_node::NUM_AUX_COLS + SPONGE_NUM_AUX_COLS..],
        [4, 1, 3, 3, 3]
    );
    assert_eq!(<ChunkNodeSpongeAir as BaseAir<Felt>>::width(&ChunkNodeSpongeAir), NUM_MAIN_COLS);
    assert_eq!(
        ConstraintDegrees::from_air::<Felt, QuadFelt, _>(&ChunkNodeSpongeAir),
        ConstraintDegrees { base: 5, ext: 5 },
    );
    assert_eq!(log_quotient_degree(&ChunkNodeSpongeAir), 2);

    ValidateLookupAir::validate(
        &ChunkNodeSpongeAir,
        ValidateLayout {
            preprocessed_width: ChunkNodeSpongeAir.preprocessed_width(),
            trace_width: ChunkNodeSpongeAir.width(),
            num_public_values: 0,
            num_periodic_columns: ChunkNodeSpongeAir.periodic_columns().len(),
            permutation_width: NUM_AUX_COLS,
            num_permutation_challenges: NUM_RANDOMNESS,
            num_permutation_values: NUM_LOGUP_VALUES,
        },
    )
    .unwrap_or_else(|err| panic!("ChunkNodeSpongeAir lookup validation failed: {err}"));
}

#[test]
fn serialized_records_fit_the_sponge_height_at_allocation_boundaries() {
    let mut node = KeccakNodeRequires::new();
    let mut sponge = SpongeRequires::new();
    let mut chunk = ChunkRequires::new();
    let mut round = RoundRequires::new();
    let mut bpl = BytePairLutRequires::new();
    let mut eidos = EidosRequires::new();

    // An empty session still needs one complete period for the periodic program.
    let empty = generate_trace(chunk.clone(), node.clone(), sponge.clone(), &[]);
    assert_eq!(empty.height(), sponge::SPONGE_PERIOD);
    super::check_local(ChunkNodeSpongeAir, &empty);

    // Cross chunk, sponge-block, and padded-height boundaries, including empty input.
    for len in [0, 1, 31, 32, 33, 127, 128, 135, 136, 137, 159, 160, 271, 272, 273] {
        let input = vec![0xa5; len];
        node.require(&input, &mut sponge, &mut chunk, &mut round, &mut bpl, &mut eidos);
        let counts = (node.total_rows(), chunk.total_chunks(), sponge.total_active_rows());
        // Interning must precede allocation in every component.
        node.require(&input, &mut sponge, &mut chunk, &mut round, &mut bpl, &mut eidos);
        assert_eq!((node.total_rows(), chunk.total_chunks(), sponge.total_active_rows()), counts,);
        let periods = counts.2 as usize / sponge::SPONGE_PERIOD;
        assert!(counts.0 as usize <= periods);
        assert!(counts.1 as usize <= 5 * periods);
        let natural_height = sponge_trace(sponge.clone(), 0).height();
        let composite = generate_trace(chunk.clone(), node.clone(), sponge.clone(), &[]);
        assert_eq!(composite.height(), natural_height, "input length {len}");
        super::check_local(ChunkNodeSpongeAir, &composite);
    }
}

#[test]
fn packed_lookup_columns_match_the_standalone_components() {
    let input: Vec<u8> = (0u8..200).collect();
    let mut node = KeccakNodeRequires::new();
    let mut sponge = SpongeRequires::new();
    let mut chunk = ChunkRequires::new();
    let mut round = RoundRequires::new();
    let mut bpl = BytePairLutRequires::new();
    let mut eidos = EidosRequires::new();
    node.require(&input, &mut sponge, &mut chunk, &mut round, &mut bpl, &mut eidos);
    let chunk_main = chunk_trace(chunk.clone(), 0);
    let node_main = node_trace(node.clone());
    let sponge_main = sponge_trace(sponge.clone(), 0);
    let composite_main = generate_trace(chunk, node, sponge, &[]);
    assert_eq!(composite_main.height(), sponge_main.height());

    let mut rng = StdRng::seed_from_u64(0x3524_c011);
    let challenges = Challenges::new(
        QuadFelt::new([Felt::from(rng.random::<u32>()), Felt::from(rng.random::<u32>())]),
        QuadFelt::new([Felt::from(rng.random::<u32>()), Felt::from(rng.random::<u32>())]),
        MAX_MESSAGE_WIDTH,
        NUM_BUS_IDS,
    );
    let composite_folds =
        lookup_column_folds(&lookup_fractions(&ChunkNodeSpongeAir, &composite_main, &challenges));
    let chunk_folds = lookup_column_folds(&lookup_fractions(&ChunkAir, &chunk_main, &challenges));
    let node_folds =
        lookup_column_folds(&lookup_fractions(&KeccakNodeAir, &node_main, &challenges));
    let sponge_folds =
        lookup_column_folds(&lookup_fractions(&KeccakSpongeAir, &sponge_main, &challenges));

    assert_same_rational_fold(
        sum_rational_folds(composite_folds.iter().flat_map(|row| row[..2].iter().copied())),
        sum_rational_folds(
            chunk_folds.iter().chain(&node_folds).flat_map(|row| row.iter().copied()),
        ),
        "serialization must preserve every chunk and node lookup",
    );
    for row in 0..composite_main.height() {
        for col in 0..SPONGE_NUM_AUX_COLS {
            assert_same_rational_fold(
                composite_folds[row][chunk_node::NUM_AUX_COLS + col],
                sponge_folds[row][col],
                "shared cells must not change sponge lookups",
            );
        }
    }

    for (name, folds) in [("chunk", &chunk_folds), ("node", &node_folds), ("sponge", &sponge_folds)]
    {
        for col in 0..folds[0].len() {
            assert!(
                folds.iter().any(|row| row[col].0 != QuadFelt::ZERO),
                "the fixture must activate {name} lookup column {col}",
            );
        }
    }
}

/// Map the standalone node record to all live copies in one composite period. Tests use
/// logical fields so a coordinated mutation reaches every consumer of that field.
fn node_locations(column: usize) -> (core::ops::Range<usize>, usize) {
    use chunk_node as c;
    match column {
        node::COL_ACT => (0..32, c::COL_NODE_ACT),
        node::COL_SPONGE_SEQ_ID_HEAD => (0..21, c::COL_SPONGE_HEAD),
        node::COL_CHUNK_SEQ_ID_HEAD => (0..24, c::COL_CHUNK_HEAD),
        node::COL_N_SPONGE_PERMS => (17..21, c::COL_NODE_PERMS),
        node::COL_N_CHUNKS => (17..24, c::COL_NODE_CHUNKS),
        node::COL_ABSORPTION_ID_CHUNKS => (17..22, c::COL_INPUT_ID),
        node::COL_LEN_BYTES => (17..23, c::COL_LEN),
        node::COL_ABSORPTION_ID_DIGEST_CHUNKS => (19..23, c::COL_DIGEST_ID),
        node::COL_ABSORPTION_ID_KECCAK => (21..24, c::COL_NODE_ID),
        node::COL_OUT_MULT => (23..24, c::COL_OUT_MULT),
        node::COL_LAST_CHUNK_REM => (17..18, c::COL_REMAINDER),
        node::COL_N_CHUNKS_INV => (17..18, c::COL_CHUNKS_INV),
        node::COL_D_BEGIN..node::COL_D_END => {
            let offset = column - node::COL_D_BEGIN;
            (19 + offset / 4..20 + offset / 4, c::PAYLOAD[offset % 4])
        },
        node::COL_H_INPUT_CHUNKS_BEGIN..node::COL_H_KECCAK_END => {
            let offset = column - node::COL_H_INPUT_CHUNKS_BEGIN;
            (21 + offset / 4..22 + offset / 4, c::PAYLOAD[offset % 4])
        },
        _ => panic!("unknown node column {column}"),
    }
}

pub(super) fn read_node(main: &RowMajorMatrix<Felt>, index: usize) -> [Felt; node::NUM_MAIN_COLS] {
    core::array::from_fn(|column| {
        let (rows, physical) = node_locations(column);
        main.values[(index * 32 + rows.start) * NUM_MAIN_COLS + physical]
    })
}

pub(super) fn write_node(
    main: &mut RowMajorMatrix<Felt>,
    index: usize,
    record: &[Felt; node::NUM_MAIN_COLS],
) {
    for (column, &value) in record.iter().enumerate() {
        let (rows, physical) = node_locations(column);
        for row in rows {
            main.values[(index * 32 + row) * NUM_MAIN_COLS + physical] = value;
        }
    }
    // The controller advances each namespace head after its final consumer in this period.
    for row in 21..32 {
        main.values[(index * 32 + row) * NUM_MAIN_COLS + chunk_node::COL_SPONGE_HEAD] = record
            [node::COL_SPONGE_SEQ_ID_HEAD]
            + Felt::from_u8(32) * record[node::COL_N_SPONGE_PERMS];
    }
    for row in 24..32 {
        main.values[(index * 32 + row) * NUM_MAIN_COLS + chunk_node::COL_CHUNK_HEAD] =
            record[node::COL_CHUNK_SEQ_ID_HEAD] + record[node::COL_N_CHUNKS];
    }
}

pub(super) fn chunk_cell(index: usize, column: usize) -> usize {
    let row = chunk_node::CHUNK_ROWS[index % 7];
    let columns = if row == 24 {
        chunk_node::CHUNK_CAPACITY_COLUMNS
    } else {
        chunk_node::CHUNK_LATE_COLUMNS
    };
    (index / 7 * 32 + row) * NUM_MAIN_COLS + columns[column]
}

/// Assemble independently forged standalone records without calling the production writer.
pub(super) fn assemble(
    chunk: &RowMajorMatrix<Felt>,
    records: &[[Felt; node::NUM_MAIN_COLS]],
    sponge: &RowMajorMatrix<Felt>,
) -> RowMajorMatrix<Felt> {
    let height = sponge.height();
    let mut values = vec![Felt::ZERO; height * NUM_MAIN_COLS];
    for row in 0..height {
        values[row * NUM_MAIN_COLS..row * NUM_MAIN_COLS + sponge::NUM_MAIN_COLS].copy_from_slice(
            &sponge.values[row * sponge::NUM_MAIN_COLS..(row + 1) * sponge::NUM_MAIN_COLS],
        );
    }
    let mut main = RowMajorMatrix::new(values, NUM_MAIN_COLS);
    let mut padding = [Felt::ZERO; node::NUM_MAIN_COLS];
    for index in 0..height / 32 {
        let record = records.get(index).unwrap_or(&padding);
        write_node(&mut main, index, record);
        let sponge_head = record[node::COL_SPONGE_SEQ_ID_HEAD]
            + Felt::from_u8(32) * record[node::COL_N_SPONGE_PERMS];
        let chunk_head = record[node::COL_CHUNK_SEQ_ID_HEAD] + record[node::COL_N_CHUNKS];
        padding[node::COL_SPONGE_SEQ_ID_HEAD] = sponge_head;
        padding[node::COL_CHUNK_SEQ_ID_HEAD] = chunk_head;
    }
    let mut sequence = 0;
    let mut id = chunk.values[chunk::COL_ABSORPTION_ID] - Felt::ONE;
    let mut act = chunk.values[chunk::COL_ACT];
    for row in 0..height {
        let is_chunk = chunk_node::CHUNK_ROWS.contains(&(row % 32));
        if is_chunk {
            for column in 0..chunk::NUM_MAIN_COLS {
                main.values[chunk_cell(sequence, column)] =
                    chunk.values[sequence * chunk::NUM_MAIN_COLS + column];
            }
            id = chunk.values[sequence * chunk::NUM_MAIN_COLS + chunk::COL_ABSORPTION_ID];
            act = chunk.values[sequence * chunk::NUM_MAIN_COLS + chunk::COL_ACT];
        }
        main.values[row * NUM_MAIN_COLS + chunk_node::COL_CHUNK_SEQ] = Felt::from_usize(sequence);
        main.values[row * NUM_MAIN_COLS + chunk_node::COL_CHUNK_ID] = id;
        main.values[row * NUM_MAIN_COLS + chunk_node::COL_CHUNK_ACT] = act;
        if is_chunk {
            sequence += 1;
        }
    }
    main
}

#[test]
fn serialized_controllers_reject_transport_and_period_seam_corruption() {
    let mut session = Session::new();
    let claims = [vec![0x51; 135], vec![0x52; 137]].map(|input| session.keccak(&input).1);
    let root = session.assert_and_fold(claims);
    let traces = session.finish(root);
    traces.check();
    let main = traces.mains()[0];
    use chunk_node as c;
    for (row, column) in [
        (18, c::COL_LEN),
        (20, c::COL_DIGEST_ID),
        (22, c::COL_NODE_ID),
        (31, c::COL_SPONGE_HEAD),
        (32, c::COL_CHUNK_HEAD),
        (25, c::COL_CHUNK_ID),
        (32, c::COL_CHUNK_SEQ),
        (18, c::COL_NODE_ACT),
    ] {
        let mut forged = main.clone();
        forged.values[row * NUM_MAIN_COLS + column] += Felt::ONE;
        crate::prover::tests::assert_local_rejects(ChunkNodeSpongeAir, &forged);
    }
}

#[test]
fn next_row_node_payloads_are_authenticated_by_their_consumers() {
    let mut session = Session::new();
    let (_, claim) = session.keccak(&[0x51; 135]);
    let root = session.assert_and_fold([claim]);
    let traces = session.finish(root);
    let mains = traces.mains();
    let challenges = super::lookup_challenges();
    // The digest and node blocks each borrow four cells from the following phase.
    for phase in [20, 22] {
        let mut forged = mains[0].clone();
        forged.values[phase * NUM_MAIN_COLS + chunk_node::PAYLOAD[0]] += Felt::ONE;
        crate::prover::tests::check_local(ChunkNodeSpongeAir, &forged);
        assert!(
            !super::bus_balance::session_stack_residual(&mains, &[(0, &forged)], &challenges)
                .is_empty()
        );
    }
}
