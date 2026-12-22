use miden_core::serde::Serializable;
use miden_crypto::hash::sha2::Sha256;
use miden_utils_testing::{
    IntoBytes, group_slice_elements, push_inputs,
    rand::{seeded_element, seeded_word},
};

use crate::helpers::InputError::Assertion;

const NON_U32_WORD: u64 = u32::MAX as u64 + 2;

const SHA256_HASH_SOURCE: &str = "
    use miden::core::crypto::hashes::sha256

    begin
        exec.sha256::hash
    end";
const SHA256_MERGE_SOURCE: &str = "
    use miden::core::crypto::hashes::sha256

    begin
        exec.sha256::merge
    end";

#[test]
fn sha256_hash_bytes() {
    // Deterministic length sweep under the 1023 cap, covering every byte
    // alignment mod 4 (the message ending halfway through a u32),
    // the memory-word boundary, and the SHA-256 padding boundaries
    // (55/56 flip the extra pad block, 64 is a full block).
    let mut seed = 3u64;
    for length_in_bytes in [0u64, 1, 2, 4, 55, 56, 58, 63, 64, 65, 66, 513, 1023] {
        let ibytes: Vec<u8> = (0..length_in_bytes as usize)
            .map(|_| seeded_element(&mut seed).as_canonical_u64() as u8)
            .collect();
        let ipadding: Vec<u8> = vec![0; (4 - (length_in_bytes as usize % 4)) % 4];

        // Note: We need .rev() here because push_inputs generates MASM push instructions.
        // MASM push puts each value on top, so pushing [a, b, c] results in stack [c, b, a].
        // To get word0 on top after all pushes (and after mem_store.1 pops length),
        // we need to push wordN-1 first, then ..., then word0, then length.
        let ifelts = [
            group_slice_elements::<u8, 4>(&[ibytes.clone(), ipadding].concat())
                .iter()
                .map(|&bytes| u32::from_be_bytes(bytes) as u64)
                .rev()
                .collect::<Vec<u64>>(),
            vec![length_in_bytes; 1],
        ]
        .concat();

        let source = format!(
            "
    use miden::core::crypto::hashes::sha256

    begin
        # push inputs on the stack
        {inputs}

        # mem.0 - input data address
        push.10000 mem_store.0

        # mem.1 - length in bytes
        mem_store.1

        # mem.2 - length in words
        mem_load.1 u32overflowing_add.15 assertz u32div.16 mem_store.2

        # Load input data into memory address 10000, 10004, ...
        mem_load.2 neq.0
        while.true
            mem_load.0 mem_storew_be dropw
            mem_load.0 u32overflowing_add.4 assertz mem_store.0
            mem_load.2 u32overflowing_sub.1 assertz dup mem_store.2 neq.0
        end

        # Compute hash of memory address 10000, 10004, ...
        mem_load.1
        push.10000
        exec.sha256::hash_bytes

        # truncate the stack
        swapdw dropw dropw
    end",
            inputs = push_inputs(&ifelts)
        );

        let obytes = Sha256::hash(&ibytes).to_bytes();
        let ofelts = group_slice_elements::<u8, 4>(&obytes)
            .iter()
            .map(|&bytes| u32::from_be_bytes(bytes) as u64)
            .collect::<Vec<u64>>();

        let test = build_test!(source, &[]);
        test.expect_stack(&ofelts);
    }
}

#[test]
fn sha256_2_to_1_hash() {
    let mut seed = 1u64;
    let (input0, input1) = (seeded_word(&mut seed), seeded_word(&mut seed));
    let (input0, input1) = (input0.into_bytes(), input1.into_bytes());

    let mut ibytes = [0u8; 64];
    ibytes[..32].copy_from_slice(&input0);
    ibytes[32..].copy_from_slice(&input1);

    let ifelts: Vec<u64> = group_slice_elements::<u8, 4>(&ibytes)
        .iter()
        .map(|&bytes| u32::from_be_bytes(bytes) as u64)
        .collect();

    let obytes = Sha256::hash(&ibytes).to_bytes();
    let ofelts: Vec<u64> = group_slice_elements::<u8, 4>(&obytes)
        .iter()
        .map(|&bytes| u32::from_be_bytes(bytes) as u64)
        .collect();

    build_test!(SHA256_MERGE_SOURCE, &ifelts).expect_stack(&ofelts);
}

#[test]
fn sha256_1_to_1_hash() {
    let mut seed = 2u64;
    let ibytes = seeded_word(&mut seed).into_bytes();
    let ifelts: Vec<u64> = group_slice_elements::<u8, 4>(&ibytes)
        .iter()
        .map(|&bytes| u32::from_be_bytes(bytes) as u64)
        .collect();

    let obytes = Sha256::hash(&ibytes).to_bytes();
    let ofelts: Vec<u64> = group_slice_elements::<u8, 4>(&obytes)
        .iter()
        .map(|&bytes| u32::from_be_bytes(bytes) as u64)
        .collect();

    build_test!(SHA256_HASH_SOURCE, &ifelts).expect_stack(&ofelts);
}

#[test]
fn sha256_hash_and_merge_reject_each_non_u32_message_word() {
    for (source, len) in [(SHA256_HASH_SOURCE, 8), (SHA256_MERGE_SOURCE, 16)] {
        for index in 0..len {
            let mut input_words = vec![0; len];
            input_words[index] = NON_U32_WORD;
            Assertion("invalid sha256 message word")
                .check(build_test!(source, &input_words).execute().unwrap_err());
        }
    }
}

#[test]
fn sha256_hash_bytes_rejects_each_non_u32_memory_word() {
    for addr in 10000..10016 {
        let source = format!(
            "use miden::core::crypto::hashes::sha256
            begin
                push.{NON_U32_WORD} mem_store.{addr}
                push.64.10000 exec.sha256::hash_bytes
            end"
        );
        Assertion("invalid sha256 message word")
            .check(build_test!(&source, &[]).execute().unwrap_err());
    }
}
