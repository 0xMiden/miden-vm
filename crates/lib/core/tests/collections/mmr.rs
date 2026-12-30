use miden_core::{WORD_SIZE, field::PrimeField64};
use miden_crypto::{
    hash::eidos::{BLOCK_LEN, domains::MMR_PEAKS},
    merkle::mmr::{Forest, MmrPeaks, PartialMmr},
};
use miden_processor::{ProcessorError, advice::AdviceStack, operation::OperationError};
use miden_utils_testing::{
    EMPTY_WORD, Felt, ONE, TRUNCATE_STACK_PROC, Word, ZERO,
    crypto::{
        Eidos, MerkleError, MerkleStore, MerkleTree, Mmr, NodeIndex, init_merkle_leaf,
        init_merkle_leaves,
    },
    expect_exec_error_matches, felt_slice_to_ints,
};
use rstest::rstest;

// TESTS
// ================================================================================================

#[test]
fn test_num_leaves_to_num_peaks() {
    let hash_size = "
    use miden::core::collections::mmr

    begin
      exec.mmr::num_leaves_to_num_peaks
    end
    ";

    build_test!(hash_size, &[0b0000]).expect_stack(&[0]);
    build_test!(hash_size, &[0b0001]).expect_stack(&[1]);
    build_test!(hash_size, &[0b0011]).expect_stack(&[2]);
    build_test!(hash_size, &[0b0011]).expect_stack(&[2]);
    build_test!(hash_size, &[0b1100]).expect_stack(&[2]);
    build_test!(hash_size, &[0b1000_0000_0000_0000]).expect_stack(&[1]);
    build_test!(hash_size, &[0b1010_1100_0011_1001]).expect_stack(&[8]);
    build_test!(hash_size, &[0b1111_1111_1111_1111]).expect_stack(&[16]);
    build_test!(hash_size, &[0b1111_1111_1111_1111_0000]).expect_stack(&[16]);
    build_test!(hash_size, &[0b0001_1111_1111_1111_1111]).expect_stack(&[17]);

    // Compare the packaged call with the same clock probe without it.
    let measure = |operation: &str| {
        let source = format!(
            "use miden::core::collections::mmr
             {TRUNCATE_STACK_PROC}
             begin
               clk push.7 {operation} drop clk swap sub
               exec.truncate_stack
             end"
        );
        build_test!(&source).get_last_stack_state()[0].as_canonical_u64()
    };
    assert_eq!(measure("exec.mmr::num_leaves_to_num_peaks") - measure(""), 46);
}

#[test]
fn test_num_peaks_to_message_size() {
    let hash_size = "
    use miden::core::collections::mmr

    begin
      exec.mmr::num_peaks_to_message_size
    end
    ";

    // minimum size is 16
    build_test!(hash_size, &[1]).expect_stack(&[16 * 4]);
    build_test!(hash_size, &[2]).expect_stack(&[16 * 4]);
    build_test!(hash_size, &[3]).expect_stack(&[16 * 4]);
    build_test!(hash_size, &[4]).expect_stack(&[16 * 4]);
    build_test!(hash_size, &[7]).expect_stack(&[16 * 4]);
    build_test!(hash_size, &[11]).expect_stack(&[16 * 4]);
    build_test!(hash_size, &[16]).expect_stack(&[16 * 4]);

    // after that, size is round to the next even number
    build_test!(hash_size, &[17]).expect_stack(&[18 * 4]);
    build_test!(hash_size, &[18]).expect_stack(&[18 * 4]);
    build_test!(hash_size, &[19]).expect_stack(&[20 * 4]);
    build_test!(hash_size, &[20]).expect_stack(&[20 * 4]);
    build_test!(hash_size, &[21]).expect_stack(&[22 * 4]);
    build_test!(hash_size, &[22]).expect_stack(&[22 * 4]);
}

#[test]
fn test_mmr_get_single_peak() -> Result<(), MerkleError> {
    // This test uses a single merkle tree as the only MMR peak
    let leaves = &[1, 2, 3, 4];
    let merkle_tree = MerkleTree::new(init_merkle_leaves(leaves))?;
    let merkle_root = merkle_tree.root();
    let merkle_store = MerkleStore::from(&merkle_tree);
    let mut advice_stack = AdviceStack::new();
    advice_stack.append_word(merkle_root);

    for pos in 0..(leaves.len() as u64) {
        let source = format!(
            "
            use miden::core::collections::mmr

            begin
                push.{num_leaves} push.1000 mem_store # leaves count
                padw adv_loadw push.1004 mem_storew_le dropw # MMR single peak

                push.1000 push.{pos} exec.mmr::get

                swapw dropw
            end",
            num_leaves = leaves.len(),
            pos = pos,
        );

        let test = build_test!(source, &[], advice_stack, merkle_store.clone());
        let leaf = merkle_store.get_node(merkle_root, NodeIndex::new(2, pos)?)?;

        // the stack currently returns the leaf in stack(BE) order; match runtime behavior.
        let stack = word_to_ints(&leaf);
        test.expect_stack(&stack);
    }

    Ok(())
}

#[test]
fn test_mmr_get_fails_for_absent_leaf() {
    let source = "
    use miden::core::collections::mmr

    begin
        push.4 push.1000 mem_store
        push.1000 push.4 exec.mmr::get
    end";

    let test = build_test!(source, &[]);
    assert!(test.execute().is_err());
}

#[test]
fn test_mmr_get_two_peaks() -> Result<(), MerkleError> {
    // This test uses two merkle trees for the MMR, one with 8 elements, and one with 2
    let leaves1 = &[1, 2, 3, 4, 5, 6, 7, 8];
    let merkle_tree1 = MerkleTree::new(init_merkle_leaves(leaves1))?;
    let merkle_root1 = merkle_tree1.root();
    let leaves2 = &[9, 10];
    let merkle_tree2 = MerkleTree::new(init_merkle_leaves(leaves2))?;
    let merkle_root2 = merkle_tree2.root();
    let num_leaves = leaves1.len() + leaves2.len();

    let mut merkle_store = MerkleStore::new();
    merkle_store.extend(merkle_tree1.inner_nodes());
    merkle_store.extend(merkle_tree2.inner_nodes());

    let mut advice_stack = AdviceStack::new();
    advice_stack.append_word(merkle_root1);
    advice_stack.append_word(merkle_root2);

    let examples = [
        // absolute_pos, leaf
        (0, merkle_store.get_node(merkle_root1, NodeIndex::new(3u8, 0u64)?)?),
        (1, merkle_store.get_node(merkle_root1, NodeIndex::new(3u8, 1u64)?)?),
        (2, merkle_store.get_node(merkle_root1, NodeIndex::new(3u8, 2u64)?)?),
        (3, merkle_store.get_node(merkle_root1, NodeIndex::new(3u8, 3u64)?)?),
        (7, merkle_store.get_node(merkle_root1, NodeIndex::new(3u8, 7u64)?)?),
        (8, merkle_store.get_node(merkle_root2, NodeIndex::new(1u8, 0u64)?)?),
        (9, merkle_store.get_node(merkle_root2, NodeIndex::new(1u8, 1u64)?)?),
    ];

    for (absolute_pos, leaf) in examples {
        let source = format!(
            "
            use miden::core::collections::mmr

            begin
                push.{num_leaves} push.1000 mem_store # leaves count
                padw adv_loadw push.1004 mem_storew_le dropw # MMR first peak
                padw adv_loadw push.1008 mem_storew_le dropw # MMR second peak

                push.1000 push.{absolute_pos} exec.mmr::get

                swapw dropw
            end",
        );

        let test = build_test!(source, &[], advice_stack, merkle_store.clone());

        let stack = word_to_ints(&leaf);
        test.expect_stack(&stack);
    }

    Ok(())
}

#[test]
fn test_mmr_tree_with_one_element() -> Result<(), MerkleError> {
    // This test uses three merkle trees for the MMR, one with 8 elements, one with 2, and one with
    // a single leaf. The test is ensure the single leaf case is supported, the other two are used
    // for variaty
    let leaves1 = &[1, 2, 3, 4, 5, 6, 7, 8];
    let leaves2 = &[9, 10];
    let leaves3 = &[11];

    let merkle_tree1 = MerkleTree::new(init_merkle_leaves(leaves1))?;
    let merkle_tree2 = MerkleTree::new(init_merkle_leaves(leaves2))?;

    let merkle_root1 = merkle_tree1.root();
    let merkle_root2 = merkle_tree2.root();
    let merkle_root3 = init_merkle_leaves(leaves3)[0];

    let mut merkle_store = MerkleStore::new();
    merkle_store.extend(merkle_tree1.inner_nodes());
    merkle_store.extend(merkle_tree2.inner_nodes());

    // In the case of a single leaf, the leaf is itself also the root
    let stack = word_to_ints(&merkle_root3);

    // Test case for single element MMR
    let mut advice_stack = AdviceStack::new();
    advice_stack.append_word(merkle_root3);
    let source = format!(
        "
        use miden::core::collections::mmr

        begin
            push.{num_leaves} push.1000 mem_store # leaves count
            padw adv_loadw push.1004 mem_storew_le dropw # MMR first peak

            push.1000 push.{pos} exec.mmr::get

            swapw dropw
        end",
        num_leaves = leaves3.len(),
        pos = 0,
    );
    let test = build_test!(source, &[], advice_stack, merkle_store.clone());
    test.expect_stack(&stack);

    // Test case for the single element tree in a MMR with multiple trees
    let mut advice_stack = AdviceStack::new();
    advice_stack.append_word(merkle_root1);
    advice_stack.append_word(merkle_root2);
    advice_stack.append_word(merkle_root3);
    let num_leaves = leaves1.len() + leaves2.len() + leaves3.len();
    let source = format!(
        "
        use miden::core::collections::mmr

        begin
            push.{num_leaves} push.1000 mem_store # leaves count
            padw adv_loadw push.1004 mem_storew_le dropw # MMR first peak
            padw adv_loadw push.1008 mem_storew_le dropw # MMR second peak
            padw adv_loadw push.1012 mem_storew_le dropw # MMR third peak

            push.1000 push.{pos} exec.mmr::get

            swapw dropw
        end",
        num_leaves = num_leaves,
        pos = num_leaves - 1,
    );
    let test = build_test!(source, &[], advice_stack, merkle_store.clone());
    test.expect_stack(&stack);

    Ok(())
}

#[test]
fn test_mmr_unpack() {
    let number_of_leaves: u64 = 0b10101; // 3 peaks, 21 leaves

    // The hash data is not the same as the peaks, it is padded to 16 elements
    let peaks: [[Felt; 4]; 16] = [
        // 3 peaks. These hashes are invalid, we can't produce data for any of these peaks (only
        // for testing)
        [ZERO, ZERO, ZERO, ONE],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(2)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(3)],
        // Padding, the MMR is padded to a minimum length of 16
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
    ];
    let peaks_hash = mmr_commitment_from_elements(number_of_leaves, &peaks.concat());

    let mmr_ptr = 1000_u32;
    let mut stack = felt_slice_to_ints(&*peaks_hash);
    stack.push(mmr_ptr as u64);

    // both the advice stack and merkle store start empty (data is available in
    // the map and pushed to the advice stack by the MASM code)
    let advice_stack = &[];
    let store = MerkleStore::new();

    let mut mmr_mem_repr: Vec<Felt> = Vec::with_capacity(peaks.len() + 1);
    mmr_mem_repr.extend_from_slice(&[Felt::new_unchecked(number_of_leaves), ZERO, ZERO, ZERO]);
    mmr_mem_repr.extend_from_slice(&peaks.as_slice().concat());

    // Advice map key is the hash word (positions 0-3 on stack)
    let hash_key = peaks_hash;
    let advice_map: &[(Word, Vec<Felt>)] = &[
        // Under the MMR key is the number_of_leaves, followed by the MMR peaks, and any padding
        (hash_key, mmr_mem_repr),
    ];

    let source = "
        use miden::core::collections::mmr
        begin exec.mmr::unpack end
    ";
    let test = build_test!(source, &stack, advice_stack, store, advice_map.iter().cloned());

    #[rustfmt::skip]
    let expect_memory = [
        number_of_leaves, 0, 0, 0, // MMR leaves (only one Felt is used)
        0, 0, 0, 1,                // first peak
        0, 0, 0, 2,                // second peak
        0, 0, 0, 3,                // third peak
    ];
    test.expect_stack(&[]);
    test.expect_stack_and_memory(&[], mmr_ptr, &expect_memory);
}

#[test]
fn test_mmr_unpack_invalid_hash() {
    // The hash data is not the same as the peaks, it is padded to 16 elements
    let mut hash_data: [[Felt; 4]; 16] = [
        // 3 peaks. These hashes are invalid, we can't produce data for any of these peaks (only
        // for testing)
        [ZERO, ZERO, ZERO, ONE],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(2)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(3)],
        // Padding, the MMR is padded to a minimum length o 16
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
        EMPTY_WORD.into(),
    ];
    let number_of_leaves = 0b10101;
    let hash = mmr_commitment_from_elements(number_of_leaves, &hash_data.concat());

    // Set up the VM stack: mmr::unpack expects [HASH, mmr_ptr, ...]
    let mmr_ptr = 1000;
    let mut stack = felt_slice_to_ints(&*hash);
    stack.push(mmr_ptr);

    // both the advice stack and merkle store start empty (data is available in
    // the map and pushed to the advice stack by the MASM code)
    let advice_stack = &[];
    let store = MerkleStore::new();

    // corrupt the data, this changes the hash and the commitment check must fail
    hash_data[0][0] += ONE;

    let mut map_data: Vec<Felt> = Vec::with_capacity(hash_data.len() + 1);
    map_data.extend_from_slice(&[Felt::new_unchecked(number_of_leaves), ZERO, ZERO, ZERO]); // 3 peaks, 21 leaves
    map_data.extend_from_slice(&hash_data.as_slice().concat());

    let hash_key = hash;
    let advice_map: &[(Word, Vec<Felt>)] = &[
        // Under the MMR key is the number_of_leaves, followed by the MMR peaks, and any padding
        (hash_key, map_data),
    ];

    let source = "
        use miden::core::collections::mmr
        begin exec.mmr::unpack end
    ";
    let test = build_test!(source, &stack, advice_stack, store, advice_map.iter().cloned());

    assert!(test.execute().is_err());
}

#[test]
fn test_mmr_unpack_rejects_forged_num_leaves() -> Result<(), MerkleError> {
    let mmr_ptr = 1000_u32;
    let leaves = init_merkle_leaves(&[1, 2]);
    let merkle_tree = MerkleTree::new(leaves.clone())?;
    let two_leaf_peak = merkle_tree.root();

    let mut honest_peaks = vec![two_leaf_peak];
    honest_peaks.resize(16, Word::default());
    let peak_hash = mmr_commitment(2, &honest_peaks);

    let source = format!(
        "
        use miden::core::collections::mmr

        begin
            exec.mmr::unpack
            push.{mmr_ptr} push.0 exec.mmr::get

            swapw dropw
        end
        "
    );

    let mut initial_stack = felt_slice_to_ints(&*peak_hash);
    initial_stack.push(mmr_ptr as u64);

    let peak_elements = Word::words_as_elements(&honest_peaks);

    let mut honest_map_data = vec![Felt::new_unchecked(2), ZERO, ZERO, ZERO];
    honest_map_data.extend_from_slice(peak_elements.as_ref());
    let honest_advice_map = [(peak_hash, honest_map_data)];

    build_test!(
        source.as_str(),
        &initial_stack,
        &[],
        MerkleStore::from(&merkle_tree),
        honest_advice_map.iter().cloned()
    )
    .expect_stack(&word_to_ints(&leaves[0]));

    let mut forged_map_data = vec![Felt::new_unchecked(1), ZERO, ZERO, ZERO];
    forged_map_data.extend_from_slice(peak_elements.as_ref());
    let forged_advice_map = [(peak_hash, forged_map_data)];

    assert_ne!(two_leaf_peak, leaves[0]);
    let forged_test = build_test!(
        source.as_str(),
        &initial_stack,
        &[],
        MerkleStore::new(),
        forged_advice_map.iter().cloned()
    );
    assert!(forged_test.execute().is_err());

    Ok(())
}

#[test]
fn test_partial_mmr_peaks_hash_binds_num_leaves() {
    let mut mmr = Mmr::new();
    for i in 1u64..=7 {
        mmr.add(init_merkle_leaf(i)).unwrap();
    }

    let accumulator = mmr.peaks();
    let partial = PartialMmr::from_peaks(accumulator.clone());

    let mut padded_peaks = accumulator.peaks().to_vec();
    padded_peaks.resize(16, Word::default());

    assert_eq!(
        partial.peaks().hash_peaks(),
        mmr_commitment(accumulator.num_leaves() as u64, &padded_peaks)
    );
}

/// Tests the case of an MMR with more than 16 peaks
#[test]
fn test_mmr_unpack_large_mmr() {
    let number_of_leaves: u64 = 0b11111111111111111; // 17 peaks

    let peaks: [[Felt; 4]; 18] = [
        // These hashes are invalid, we can't produce data for any of these peaks (only for
        // testing)
        [ZERO, ZERO, ZERO, ONE],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(2)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(3)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(4)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(5)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(6)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(7)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(8)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(9)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(10)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(11)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(12)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(13)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(14)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(15)],
        [ZERO, ZERO, ZERO, Felt::new_unchecked(16)],
        // Padding, peaks greater than 16 are padded to an even number
        [ZERO, ZERO, ZERO, Felt::new_unchecked(17)],
        EMPTY_WORD.into(),
    ];
    let peaks_hash = mmr_commitment_from_elements(number_of_leaves, &peaks.concat());

    // Set up the VM stack: mmr::unpack expects [HASH, mmr_ptr, ...]
    let mmr_ptr = 1000_u32;
    let mut stack = felt_slice_to_ints(&*peaks_hash);
    stack.push(mmr_ptr as u64);

    // both the advice stack and merkle store start empty (data is available in
    // the map and pushed to the advice stack by the MASM code)
    let advice_stack = &[];
    let store = MerkleStore::new();

    let mut mmr_mem_repr: Vec<Felt> = Vec::with_capacity(peaks.len() + 1);
    mmr_mem_repr.extend_from_slice(&[Felt::new_unchecked(number_of_leaves), ZERO, ZERO, ZERO]);
    mmr_mem_repr.extend_from_slice(&peaks.as_slice().concat());

    // Advice map key is the hash word (positions 0-3 on stack)
    let hash_key = peaks_hash;
    let advice_map: &[(Word, Vec<Felt>)] = &[(hash_key, mmr_mem_repr)];

    let source = "
        use miden::core::collections::mmr
        begin exec.mmr::unpack end
    ";
    let test = build_test!(source, &stack, advice_stack, store, advice_map.iter().cloned());

    #[rustfmt::skip]
    let expect_memory = [
        number_of_leaves, 0, 0, 0, // MMR leaves (only one Felt is used)
        0, 0, 0, 1,                // peaks
        0, 0, 0, 2,
        0, 0, 0, 3,
        0, 0, 0, 4,
        0, 0, 0, 5,
        0, 0, 0, 6,
        0, 0, 0, 7,
        0, 0, 0, 8,
        0, 0, 0, 9,
        0, 0, 0, 10,
        0, 0, 0, 11,
        0, 0, 0, 12,
        0, 0, 0, 13,
        0, 0, 0, 14,
        0, 0, 0, 15,
        0, 0, 0, 16,
        0, 0, 0, 17,
    ];
    test.expect_stack(&[]);
    test.expect_stack_and_memory(&[], mmr_ptr, &expect_memory);
}

#[test]
fn test_mmr_pack_roundtrip() {
    let mut mmr = Mmr::new();
    mmr.add(init_merkle_leaf(1)).unwrap();
    mmr.add(init_merkle_leaf(2)).unwrap();
    mmr.add(init_merkle_leaf(3)).unwrap();

    let accumulator = mmr.peaks();
    let mut hash_data = accumulator.peaks().to_vec();
    hash_data.resize(16, Word::default());
    let hash = accumulator.hash_peaks();
    assert_eq!(hash, mmr_commitment(accumulator.num_leaves() as u64, &hash_data));
    let mmr_ptr = 1000;
    let mut stack = felt_slice_to_ints(&*hash);
    stack.push(mmr_ptr);
    stack.push(mmr_ptr);

    // both the advice stack and merkle store start empty (data is available in
    // the map and pushed to the advice stack by the MASM code)
    let advice_stack = &[];
    let store = MerkleStore::new();

    let mut map_data: Vec<Felt> = Vec::with_capacity(hash_data.len() + 1);
    map_data.extend_from_slice(&[
        Felt::new_unchecked(accumulator.num_leaves() as u64),
        ZERO,
        ZERO,
        ZERO,
    ]);
    map_data.extend_from_slice(Word::words_as_elements(&hash_data).as_ref());

    // Advice map key is the hash word
    let hash_key = hash;
    let advice_map: &[(Word, Vec<Felt>)] = &[(hash_key, map_data)];

    let source = "
        use miden::core::collections::mmr

        begin
            exec.mmr::unpack
            exec.mmr::pack

            swapw dropw
        end
    ";
    let test = build_test!(source, &stack, advice_stack, store, advice_map.iter().cloned());
    // Expected stack after pack: [HASH, ...], then swapw dropw leaves [h0, h1, h2, h3]
    let expected_stack: Vec<u64> = hash.iter().map(Felt::as_canonical_u64).collect();

    let mut expect_memory: Vec<u64> = Vec::new();

    // first the number of leaves
    expect_memory.extend_from_slice(&[accumulator.num_leaves() as u64, 0, 0, 0]);
    // followed by the peaks
    expect_memory.extend(digests_to_ints(accumulator.peaks()));
    // followed by padding data
    let size = 4 + 16 * 4;
    expect_memory.resize(size, 0);

    test.expect_stack_and_memory(&expected_stack, 1000, &expect_memory);
}

#[test]
fn test_mmr_pack() {
    let source = "
        use miden::core::collections::mmr

        begin
            push.3.1000 mem_store  # num_leaves, 2 peaks
            push.1.1004 mem_store  # peak1
            push.2.1008 mem_store  # peak2

            push.1000 exec.mmr::pack

            swapw dropw
        end
    ";

    let mut hash_data: Vec<Felt> = Vec::new();

    #[rustfmt::skip]
    hash_data.extend_from_slice( &[
        ONE, ZERO, ZERO, ZERO, // peak1
        Felt::new_unchecked(2), ZERO, ZERO, ZERO, // peak2
    ]);
    hash_data.resize(16 * 4, ZERO); // padding data

    let hash = mmr_commitment_from_elements(3, &hash_data);
    // Under the canonical layout, adv.insert_mem uses the digest word in
    // stack order as the advice map key. So here we use the digest as-is.
    let hash_key = hash;

    let mut expect_data: Vec<Felt> = Vec::new();
    expect_data.extend_from_slice(&[Felt::new_unchecked(3), ZERO, ZERO, ZERO]); // num_leaves
    expect_data.extend_from_slice(&hash_data);

    let (execution_output, _) = build_test!(source).execute_for_output().unwrap();

    let advice_data = execution_output.advice.get_mapped_values(&hash_key).unwrap();
    assert_eq!(advice_data, &expect_data);
}

#[test]
fn test_mmr_add_single() {
    let mmr_ptr = 1000;
    let source = format!(
        "
        use miden::core::collections::mmr

        begin
            push.{mmr_ptr} # the address of the mmr
            push.4.3.2.1   # the new peak (stack order for [1,2,3,4])
            exec.mmr::add  # add the element
        end
    "
    );

    // when there is a single element, there is nothing to merge with, so the data is just in the
    // MMR
    #[rustfmt::skip]
    let expect_data = &[
        1, 0, 0, 0, // num_leaves
        1, 2, 3, 4, // peak
    ];
    build_test!(&source).expect_stack_and_memory(&[], mmr_ptr, expect_data);
}

#[rstest]
#[case::merge_all(0xffff, 16)]
#[case::grow_padding(0x1fffe, 18)]
#[case::shrink_padding(0x1ffff, 18)]
#[case::shrink_partial(0x3fffb, 18)]
fn test_mmr_add_preserves_word_after_peaks(#[case] count: usize, #[case] capacity: usize) {
    let forest = Forest::new(count).unwrap();
    let peak_count = u64::from(count.count_ones());
    let peaks = MmrPeaks::new(forest, (1..=peak_count).map(init_merkle_leaf).collect()).unwrap();
    let leaf = peak_count + 1;
    let hash = peaks.hash_peaks();
    let mut data = vec![Felt::new_unchecked(count as u64), ZERO, ZERO, ZERO];
    data.extend(peaks.flatten_and_pad_peaks());
    let mut stack = word_to_ints(&hash);
    stack.push(1000);
    let sentinel = 1004 + capacity * 4;

    let source = format!(
        "
        use miden::core::collections::mmr
        begin
            exec.mmr::unpack
            push.4.3.2.1 mem_storew_le.{sentinel} dropw
            push.1000.0.0.0.{leaf} exec.mmr::add
            push.1000 exec.mmr::pack
            swapw dropw
        end
    "
    );
    let mut mmr = PartialMmr::from_peaks(peaks);
    mmr.add(init_merkle_leaf(leaf), false).unwrap();
    let expected = mmr.peaks();
    let mut memory = vec![expected.num_leaves() as u64, 0, 0, 0];
    memory.extend(felt_slice_to_ints(&expected.flatten_and_pad_peaks()));
    assert!(memory.len() <= 4 + capacity * 4);
    memory.resize(4 + capacity * 4, 0);
    memory.extend([1, 2, 3, 4]);

    let test = build_test!(&source, &stack, &[], MerkleStore::new(), [(hash, data)]);
    test.expect_stack_and_memory(&word_to_ints(&expected.hash_peaks()), 1000, &memory);
}

const ADD_TO_MMR_WITH_COUNT: &str = "
    use miden::core::collections::mmr
    begin
        mem_store.1000
        push.1000 padw exec.mmr::add
    end
";

#[rstest]
#[case::full(u32::MAX as u64)]
#[case::invalid_header(Felt::ORDER_U64 - 1)]
fn test_mmr_add_rejects_invalid_leaf_count(#[case] count: u64) {
    let test = build_debug_test!(ADD_TO_MMR_WITH_COUNT, &[count]);
    let expected_code = miden_core::mast::error_code_from_msg("MMR leaf count overflow");
    let invalid_count =
        Felt::new_unchecked(if count == u32::MAX as u64 { count + 1 } else { count });
    expect_exec_error_matches!(
        test,
        ProcessorError::Operation(OperationError::U32AssertionFailed {
            err_code, invalid_values, ..
        }) if err_code == expected_code && invalid_values.as_slice() == [invalid_count]
    );

    // Without source metadata, retain rejection and the offending value across execution modes.
    let test = build_test!(ADD_TO_MMR_WITH_COUNT, &[count]);
    match test.execute().expect_err("invalid leaf count must fail").into_kind() {
        ProcessorError::Operation(OperationError::NotU32Values { values }) => {
            assert_eq!(values, [invalid_count]);
        },
        ProcessorError::Operation(OperationError::U32AssertionFailed {
            err_code,
            err_msg,
            invalid_values,
        }) => {
            assert_eq!(err_code, expected_code);
            assert!(err_msg.is_none());
            assert_eq!(invalid_values, [invalid_count]);
        },
        error => panic!("unexpected invalid-count error: {error:?}"),
    }
}

#[test]
fn test_mmr_add_accepts_last_leaf() {
    let mut source = String::from("use miden::core::collections::mmr begin mem_store.1000");
    let mut memory = vec![u32::MAX as u64, 0, 0, 0];
    for peak in 0..31 {
        let value = 100 + peak * 4;
        let address = 1004 + peak * 4;
        source.push_str(&format!(
            " push.{}.{}.{}.{} mem_storew_le.{address} dropw",
            value + 3,
            value + 2,
            value + 1,
            value,
        ));
        memory.extend(value..value + 4);
    }
    source.push_str(" push.8.7.6.5 mem_storew_le.1132 dropw push.1000.4.3.2.1 exec.mmr::add end");
    let test = build_test!(&source, &[u32::MAX as u64 - 1]);
    // Preserve each existing peak, append the 32nd at 1128, and retain the sentinel.
    memory.extend([1, 2, 3, 4, 5, 6, 7, 8]);
    test.expect_stack_and_memory(&[], 1000, &memory);
}

#[test]
fn test_mmr_two() {
    let mmr_ptr = 1000;
    let source = format!(
        "
        use miden::core::collections::mmr

        begin
            push.{mmr_ptr} # first peak
            push.4.3.2.1
            exec.mmr::add

            push.{mmr_ptr} # second peak
            push.8.7.6.5
            exec.mmr::add
        end
    "
    );

    let mut mmr = Mmr::new();
    mmr.add([ONE, Felt::new_unchecked(2), Felt::new_unchecked(3), Felt::new_unchecked(4)].into())
        .unwrap();
    mmr.add(
        [
            Felt::new_unchecked(5),
            Felt::new_unchecked(6),
            Felt::new_unchecked(7),
            Felt::new_unchecked(8),
        ]
        .into(),
    )
    .unwrap();

    let accumulator = mmr.peaks();
    let num_leaves = accumulator.num_leaves() as u64;
    let mut expected_memory = vec![num_leaves, 0, 0, 0];
    expected_memory.extend(digests_to_ints(accumulator.peaks()));

    build_test!(&source).expect_stack_and_memory(&[], mmr_ptr, &expected_memory);
}

#[test]
fn test_mmr_add_then_mtree_get() {
    let mmr_ptr = 1000;

    let leaves_a = init_merkle_leaves(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let leaves_b = init_merkle_leaves(&[9, 10, 11, 12, 13, 14, 15, 16]);
    let tree_a = MerkleTree::new(leaves_a).unwrap();
    let tree_b = MerkleTree::new(leaves_b).unwrap();
    let root_a = tree_a.root();
    let root_b = tree_b.root();
    let merged_root = Eidos::merge(&[root_a, root_b]);

    let mut store = MerkleStore::default();
    store.extend(tree_a.inner_nodes());
    store.extend(tree_b.inner_nodes());

    let root_a_vals = word_to_ints(&root_a);
    let root_b_vals = word_to_ints(&root_b);

    let source = format!(
        "
        use miden::core::collections::mmr

        {TRUNCATE_STACK_PROC}

        begin
            push.{mmr_ptr}
            push.{}.{}.{}.{}
            exec.mmr::add

            push.{mmr_ptr}
            push.{}.{}.{}.{}
            exec.mmr::add

            push.{mmr_ptr}
            add.4
            mem_loadw_le

            push.0
            push.1
            mtree_get

            exec.truncate_stack
        end
        ",
        root_a_vals[3],
        root_a_vals[2],
        root_a_vals[1],
        root_a_vals[0],
        root_b_vals[3],
        root_b_vals[2],
        root_b_vals[1],
        root_b_vals[0],
    );

    let mut expect_stack = word_to_ints(&root_a);
    expect_stack.extend(word_to_ints(&merged_root));

    let test = build_test!(&source, &[], &[], store);
    test.expect_stack(&expect_stack);
}

#[test]
fn test_add_mmr_large() {
    let mmr_ptr = 1000;
    let source = format!(
        "
        use miden::core::collections::mmr

        begin
            push.{mmr_ptr}.0.0.0.1 exec.mmr::add
            push.{mmr_ptr}.0.0.0.2 exec.mmr::add
            push.{mmr_ptr}.0.0.0.3 exec.mmr::add
            push.{mmr_ptr}.0.0.0.4 exec.mmr::add
            push.{mmr_ptr}.0.0.0.5 exec.mmr::add
            push.{mmr_ptr}.0.0.0.6 exec.mmr::add
            push.{mmr_ptr}.0.0.0.7 exec.mmr::add

            push.{mmr_ptr} exec.mmr::pack

            swapw dropw
        end
    "
    );

    let mut mmr = Mmr::new();
    for i in 1u64..=7 {
        mmr.add(init_merkle_leaf(i)).unwrap();
    }

    let accumulator = mmr.peaks();

    let num_leaves = accumulator.num_leaves() as u64;
    let mut expected_memory = vec![num_leaves, 0, 0, 0];
    expected_memory.extend(digests_to_ints(accumulator.peaks()));

    let mut hash_data = accumulator.peaks().to_vec();
    hash_data.resize(16, Word::default());
    let expect_stack = word_to_ints(&mmr_commitment(num_leaves, &hash_data));
    build_test!(&source).expect_stack_and_memory(&expect_stack, mmr_ptr, &expected_memory);
}

#[test]
fn test_mmr_large_add_roundtrip() {
    let mmr_ptr = 1000_u32;

    // Build the initial 7-leaf MMR using the canonical leaf encoding.
    let mut mmr = Mmr::new();
    for i in 1u64..=7 {
        mmr.add(init_merkle_leaf(i)).unwrap();
    }

    let old_accumulator = mmr.peaks();
    let mut hash_data = old_accumulator.peaks().to_vec();
    hash_data.resize(16, Word::default());
    let hash = mmr_commitment(old_accumulator.num_leaves() as u64, &hash_data);

    // Set up the VM stack: mmr::unpack expects [HASH, mmr_ptr, ...]
    let mut stack = felt_slice_to_ints(&*hash);
    stack.push(mmr_ptr as u64);

    // both the advice stack and merkle store start empty (data is available in
    // the map and pushed to the advice stack by the MASM code)
    let advice_stack = &[];
    let store = MerkleStore::new();

    let mut map_data: Vec<Felt> = Vec::with_capacity(hash_data.len() + 1);
    let num_leaves = old_accumulator.num_leaves() as u64;
    map_data.extend_from_slice(&[Felt::new_unchecked(num_leaves), ZERO, ZERO, ZERO]);
    map_data.extend_from_slice(Word::words_as_elements(&hash_data));

    // Advice map key is the hash word
    let hash_key = hash;
    let advice_map: &[(Word, Vec<Felt>)] = &[(hash_key, map_data)];

    let source = format!(
        "
        use miden::core::collections::mmr

        begin
            exec.mmr::unpack
            push.{mmr_ptr}.0.0.0.8 exec.mmr::add
            push.{mmr_ptr} exec.mmr::pack

            swapw dropw
        end
    "
    );

    mmr.add(init_merkle_leaf(8)).unwrap();

    let new_accumulator = mmr.peaks();
    let num_leaves = new_accumulator.num_leaves() as u64;
    let mut expected_memory = vec![num_leaves, 0, 0, 0];
    let mut new_peaks = new_accumulator.peaks().to_vec();
    // make sure the old peaks are zeroed
    new_peaks.resize(16, Word::default());
    expected_memory.extend(digests_to_ints(&new_peaks));

    // Expected stack after pack+swapw+dropw: [h0, h1, h2, h3]
    let expect_stack = word_to_ints(&mmr_commitment(num_leaves, &new_peaks));

    let test = build_test!(source, &stack, advice_stack, store, advice_map.iter().cloned());
    test.expect_stack_and_memory(&expect_stack, mmr_ptr, &expected_memory);
}

// HELPER FUNCTIONS
// ================================================================================================

fn digests_to_ints(digests: &[Word]) -> Vec<u64> {
    digests
        .iter()
        .flat_map(Into::<[Felt; WORD_SIZE]>::into)
        .map(|v| v.as_canonical_u64())
        .collect()
}

fn word_to_ints(word: &Word) -> Vec<u64> {
    let arr: [Felt; WORD_SIZE] = (*word).into();
    arr.iter().map(Felt::as_canonical_u64).collect()
}

fn mmr_commitment(num_leaves: u64, padded_peaks: &[Word]) -> Word {
    mmr_commitment_from_elements(num_leaves, Word::words_as_elements(padded_peaks))
}

fn mmr_commitment_from_elements(num_leaves: u64, padded_peak_elements: &[Felt]) -> Word {
    let mut cv = Eidos::init_chaining_word_with_params(
        MMR_PEAKS,
        [num_leaves as u32, (num_leaves >> 32) as u32, 0],
    );

    for &block in padded_peak_elements.as_chunks::<BLOCK_LEN>().0 {
        cv = Eidos::compress(cv, block);
    }

    cv
}

#[test]
fn test_mmr_add_cycle_baselines() {
    let clock_delta = |count: u64, routine: &str| {
        let source = format!(
            "use miden::core::collections::mmr
             {TRUNCATE_STACK_PROC}
             proc consume dropw drop end
             proc empty nop end
             begin push.{count} mem_store.1000
                clk mem_store.512 {routine} clk mem_load.512 sub exec.truncate_stack end"
        );
        let test = build_test!(&source, &[1, 2, 3, 4, 1000]);
        test.get_last_stack_state()[0].as_canonical_u64()
    };
    // Setup precedes the first clk; stack cleanup follows the second clk.
    // One nop and five drops independently isolate the same four instrumentation cycles.
    assert_eq!(clock_delta(0, "exec.empty"), 5);
    assert_eq!(clock_delta(0, "exec.consume"), 9);
    // Original clocks were measured at 202e3a44061b with the same probe.
    for (count, expected, original) in [
        (0, 134, 153),
        (1, 175, 196),
        (3, 217, 240),
        (7, 260, 285),
        (15, 303, 330),
        (31, 346, 375),
        (2_147_483_647, 1464, 1545),
        (2, 133, 152),
        (4, 133, 152),
        (6, 133, 152),
        (10, 133, 152),
        (42, 133, 152),
        (4_294_967_294, 133, 152),
    ] {
        let actual = clock_delta(count, "exec.mmr::add") - 4;
        assert_eq!(actual, expected, "leaf count {count}");
        assert!(
            actual <= original,
            "leaf count {count} took {actual} cycles, exceeding original {original}",
        );
    }
}
