use std::sync::Arc;

use miden_assembly::{Assembler, Linkage};
use miden_core::{Felt, deferred::Node, events::EventName, utils::bytes_to_packed_u32_elements};
use miden_core_lib::{
    CoreLibrary,
    handlers::precompiles::{
        fips202::{SHA3_512_EVENT_NAME, SHAKE256_EVENT_NAME},
        sha256::SHA256_DIGEST_EVENT_NAME,
        sha512::SHA512_DIGEST_EVENT_NAME,
    },
};
use miden_crypto::hash::{
    keccak::Keccak256,
    sha2::{Sha256, Sha512},
};
use miden_precompiles::{
    CurveId, CurvePrecompile, Keccak256Precompile, UintDomain, UintPrecompile,
};
use miden_processor::{
    DefaultHost, ExecutionError, Processor, ProcessorError,
    advice::{AdviceMutation, AdviceStack},
    event::EventHandler,
    operation::OperationError,
};

use super::helpers::{
    TRUNCATE_STACK_TO_OUTPUT_PROC, assert_precompile_witness_round_trips,
    assert_sha3_512_unsupported, masm_store_felts, read_memory_felts, read_stack_felts,
    run_precompile_program,
};

const IN_PTR: u32 = 128;
const OUT_PTR: u32 = 256;
const DIGEST_FELTS: usize = 8;
const BYTES_PER_FELT: usize = 4;

#[test]
fn deferred_chunks_digest_matches_host() {
    assert_deferred_chunks_digest_matches_host(1);
}

#[test]
fn deferred_two_chunks_digest_matches_host() {
    assert_deferred_chunks_digest_matches_host(2);
}

#[test]
fn deferred_three_chunks_digest_matches_host() {
    assert_deferred_chunks_digest_matches_host(3);
}

#[test]
fn deferred_dynamic_chunks_digest_matches_host() {
    assert_deferred_chunks_digest_matches_host(4);
}

#[test]
fn deferred_dynamic_chunks_rejects_encoded_length_overflow() {
    let num_chunks = u32::MAX / 8 + 1;
    let source = format!(
        "begin push.{num_chunks} push.{IN_PTR} exec.::miden::core::precompiles::register_chunks_mem end"
    );

    let error = run_precompile_program(&source).expect_err("encoded length overflow must trap");
    let expected_error_code =
        miden_core::mast::error_code_from_msg("Deferred CHUNKS length must fit in u32");
    assert!(
        matches!(
            error.kind(),
            ProcessorError::Operation(OperationError::U32AssertionFailed { err_code, .. }) if *err_code == expected_error_code
        ),
        "encoded length overflow reached the wrong guard: {error:?}",
    );
}

fn assert_deferred_chunks_digest_matches_host(num_chunks: usize) {
    let chunks = (0..num_chunks)
        .map(|chunk| core::array::from_fn(|i| Felt::from_u32((chunk * 8 + i + 1) as u32)))
        .collect::<Vec<_>>();
    let stores = masm_store_felts(&chunks.concat(), IN_PTR);
    let register = if num_chunks <= 3 {
        format!("push.{IN_PTR}\nexec.::miden::core::precompiles::register_chunks_mem_{num_chunks}")
    } else {
        format!(
            "push.{num_chunks} push.{IN_PTR}\nexec.::miden::core::precompiles::register_chunks_mem"
        )
    };
    let source = format!(
        r#"
        begin
            {stores}
            {register}
            swapw dropw
        end
        "#,
    );

    let output = run_precompile_program(&source).expect("CHUNKS registration must execute");
    let expected = Node::chunks(chunks).expect("non-empty CHUNKS node").digest();
    assert_eq!(read_stack_felts(&output, 4), expected.as_elements());
}

#[test]
fn deferred_expression_digest_matches_host() {
    let input: Vec<u8> = (0u8..32).collect();
    let input_chunk: [Felt; 8] = bytes_to_packed_u32_elements(&input).try_into().unwrap();
    let output_chunk: [Felt; 8] = bytes_to_packed_u32_elements(Keccak256::hash(&input).as_ref())
        .try_into()
        .unwrap();
    let stores = format!(
        "{}\n{}",
        masm_store_felts(&input_chunk, IN_PTR),
        masm_store_felts(&output_chunk, OUT_PTR),
    );
    let frame = Keccak256Precompile::assert_frame(input.len() as u32).as_word();
    let frame = frame
        .iter()
        .rev()
        .map(Felt::as_canonical_u64)
        .map(|felt| felt.to_string())
        .collect::<Vec<_>>()
        .join(".");
    let source = format!(
        r#"
        begin
            {stores}
            push.{IN_PTR}
            exec.::miden::core::precompiles::register_chunks_mem_1
            push.{OUT_PTR}
            exec.::miden::core::precompiles::register_chunks_mem_1
            swapw
            push.{frame}
            exec.::miden::core::precompiles::register_expr
            swapw dropw
        end
        "#,
    );

    let output = run_precompile_program(&source).expect("expression registration must execute");
    let input_digest = Node::chunks(vec![input_chunk]).unwrap().digest();
    let output_digest = Node::chunks(vec![output_chunk]).unwrap().digest();
    let expected =
        Keccak256Precompile::assert_node(input.len() as u32, input_digest, output_digest).digest();
    assert_eq!(read_stack_felts(&output, 4), expected.as_elements());
}

#[test]
fn deferred_memory_value_digest_matches_host() {
    let limbs = core::array::from_fn(|i| (i + 1) as u32);
    let chunk = limbs.map(Felt::from_u32);
    let stores = masm_store_felts(&chunk, IN_PTR);
    let cv = UintPrecompile::value_frame(UintDomain::U256).initial_chaining_word();
    let cv = cv
        .iter()
        .rev()
        .map(Felt::as_canonical_u64)
        .map(|felt| felt.to_string())
        .collect::<Vec<_>>()
        .join(".");
    let source = format!(
        r#"
        begin
            {stores}
            push.1 push.{IN_PTR} push.{cv}
            exec.::miden::core::precompiles::register_mem
            swapw dropw
        end
        "#,
    );

    let output = run_precompile_program(&source).expect("memory registration must execute");
    let expected = UintPrecompile::value_node(UintDomain::U256, limbs).digest();
    assert_eq!(read_stack_felts(&output, 4), expected.as_elements());
}

#[test]
fn deferred_memory_pair_list_digest_matches_host_for_multiple_blocks() {
    let curve = CurveId::Secp256k1;
    let generator = CurvePrecompile::generator_node(curve).digest();
    let scalar_one =
        UintPrecompile::value_node(UintDomain::K1Scalar, [1, 0, 0, 0, 0, 0, 0, 0]).digest();
    let scalar_two =
        UintPrecompile::value_node(UintDomain::K1Scalar, [2, 0, 0, 0, 0, 0, 0, 0]).digest();
    let two_generator =
        Node::try_pair_list(CurvePrecompile::msm_frame(1), vec![(generator, scalar_two)])
            .expect("curve MSM frame must accept a pair list")
            .digest();
    let pairs = vec![(generator, scalar_one), (two_generator, scalar_two)];
    let payload = pairs
        .iter()
        .flat_map(|(point, scalar)| point.as_elements().iter().chain(scalar.as_elements()).copied())
        .collect::<Vec<_>>();
    let stores = masm_store_felts(&payload, IN_PTR);
    let cv = CurvePrecompile::msm_frame(2)
        .initial_chaining_word()
        .iter()
        .rev()
        .map(Felt::as_canonical_u64)
        .map(|felt| felt.to_string())
        .collect::<Vec<_>>()
        .join(".");
    let source = format!(
        r#"
        begin
            {stores}

            exec.::miden::core::precompiles::fields::k1_scalar::push_two_digest
            exec.::miden::core::precompiles::curves::secp256k1::mul_scalar_generator
            dropw

            push.2 push.{IN_PTR} push.{cv}
            exec.::miden::core::precompiles::register_mem
            swapw dropw
        end
        "#,
    );

    let output = run_precompile_program(&source).expect("pair-list registration must execute");
    let expected = Node::try_pair_list(CurvePrecompile::msm_frame(2), pairs)
        .expect("curve MSM frame must accept a pair list")
        .digest();
    assert_eq!(read_stack_felts(&output, 4), expected.as_elements());
}

#[test]
fn sha512_hash_bytes_mem_writes_full_digest_at_padding_boundaries() {
    for len in [0, 1, 31, 32, 64, 95, 96, 111, 112, 127, 128, 129, 255, 256] {
        let input: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let output = run_hash_mem("sha512", "hash_bytes_mem", &input, 0)
            .expect("sha512::hash_bytes_mem must execute");
        assert_eq!(output, pack_digest(&Sha512::hash(&input)), "input length {len}");
    }
}

#[test]
fn sha512_hash_bytes_mem_rejects_malformed_packed_memory() {
    for (input_ptr, stored_value, len_bytes) in [
        (IN_PTR + 1, 0u64, 1),
        (IN_PTR, 1u64 << 32, 4),
        (IN_PTR, 0x0100, 1),
        (IN_PTR, 1, 0),
    ] {
        let source = format!(
            "begin push.{stored_value} push.{IN_PTR} mem_store \
             push.{OUT_PTR} push.{len_bytes} push.{input_ptr} \
             exec.::miden::core::precompiles::hashes::sha512::hash_bytes_mem end"
        );
        assert!(
            run_precompile_program(&source).is_err(),
            "malformed packed message was accepted"
        );
    }
}

#[test]
fn sha512_hash_bytes_mem_allows_overlapping_output() {
    let input: Vec<u8> = (0u8..96).collect();
    let stores = masm_store_felts(&bytes_to_packed_u32_elements(&input), IN_PTR);
    let source = format!(
        "begin {stores} push.{IN_PTR} push.96 push.{IN_PTR} \
         exec.::miden::core::precompiles::hashes::sha512::hash_bytes_mem end"
    );
    let output =
        run_precompile_program(&source).expect("hash must bind input before writing output");
    assert_precompile_witness_round_trips(&output);
    assert_eq!(read_memory_felts(&output, IN_PTR, 16), pack_digest(&Sha512::hash(&input)));
}

#[test]
fn sha512_hash_bytes_mem_rejects_a_forged_upper_digest_half() {
    let input = b"abc";
    let mut digest: [u8; 64] = Sha512::hash(input).into();
    digest[32] ^= 1;
    let handler: Arc<dyn EventHandler> =
        Arc::new(move |_: &miden_processor::ProcessorState<'_>| {
            let mut advice = AdviceStack::new();
            advice.append_for_adv_pipe(&bytes_to_packed_u32_elements(&digest));
            Ok(vec![AdviceMutation::extend_advice_stack(advice)])
        });
    let library = CoreLibrary::default();
    let stores = masm_store_felts(&bytes_to_packed_u32_elements(input), IN_PTR);
    let source = format!(
        "begin {stores} push.{OUT_PTR} push.3 push.{IN_PTR} \
         exec.::miden::core::precompiles::hashes::sha512::hash_bytes_mem end"
    );
    let program = Assembler::default()
        .with_package(library.package(), Linkage::Dynamic)
        .unwrap()
        .assemble_program("sha512_forged_digest", source)
        .unwrap()
        .unwrap_program();
    let mut host = DefaultHost::default().with_library(&library).unwrap();
    assert!(host.replace_handler(SHA512_DIGEST_EVENT_NAME, handler).unwrap());
    let result = Processor::new(&program).execute().prepare().unwrap().run_sync(&mut host);
    assert!(result.is_err(), "the second SHA-512 output chunk must be authenticated");
}

#[test]
fn sha256_hash_bytes_mem_writes_digest_at_padding_boundaries() {
    for len in [0, 1, 31, 32, 55, 56, 63, 64, 65, 119, 120, 127, 128, 200] {
        let input: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let output = run_hash_mem("sha256", "hash_bytes_mem", &input, 0)
            .expect("sha256::hash_bytes_mem must execute");
        assert_eq!(output, pack_digest(&Sha256::hash(&input)), "input length {len}");
    }
}

#[test]
fn sha256_hash_bytes_mem_rejects_malformed_packed_memory() {
    for (input_ptr, stored_value, len_bytes) in [
        (IN_PTR + 1, 0u64, 1),
        (IN_PTR, 1u64 << 32, 4),
        (IN_PTR, 0x0100, 1),
        (IN_PTR, 1, 0),
    ] {
        let source = format!(
            "begin push.{stored_value} push.{IN_PTR} mem_store \
             push.{OUT_PTR} push.{len_bytes} push.{input_ptr} \
             exec.::miden::core::precompiles::hashes::sha256::hash_bytes_mem end"
        );
        assert!(
            run_precompile_program(&source).is_err(),
            "malformed packed message was accepted"
        );
    }
}

#[test]
fn sha256_hash_bytes_mem_allows_overlapping_output() {
    let input: Vec<u8> = (0u8..96).collect();
    let stores = masm_store_felts(&bytes_to_packed_u32_elements(&input), IN_PTR);
    let source = format!(
        "begin {stores} push.{IN_PTR} push.96 push.{IN_PTR} \
         exec.::miden::core::precompiles::hashes::sha256::hash_bytes_mem end"
    );
    let output =
        run_precompile_program(&source).expect("hash must bind input before writing output");
    assert_precompile_witness_round_trips(&output);
    assert_eq!(read_memory_felts(&output, IN_PTR, 8), pack_digest(&Sha256::hash(&input)));
}

#[test]
fn sha256_hash_bytes_mem_rejects_a_forged_digest() {
    let input = b"abc";
    let mut digest: [u8; 32] = Sha256::hash(input).into();
    digest[31] ^= 1;
    let handler: Arc<dyn EventHandler> =
        Arc::new(move |_: &miden_processor::ProcessorState<'_>| {
            let mut advice = AdviceStack::new();
            advice.append_for_adv_pipe(&bytes_to_packed_u32_elements(&digest));
            Ok(vec![AdviceMutation::extend_advice_stack(advice)])
        });
    let library = CoreLibrary::default();
    let stores = masm_store_felts(&bytes_to_packed_u32_elements(input), IN_PTR);
    let source = format!(
        "begin {stores} push.{OUT_PTR} push.3 push.{IN_PTR} \
         exec.::miden::core::precompiles::hashes::sha256::hash_bytes_mem end"
    );
    let program = Assembler::default()
        .with_package(library.package(), Linkage::Dynamic)
        .unwrap()
        .assemble_program("sha256_forged_digest", source)
        .unwrap()
        .unwrap_program();
    let mut host = DefaultHost::default().with_library(&library).unwrap();
    assert!(host.replace_handler(SHA256_DIGEST_EVENT_NAME, handler).unwrap());
    let result = Processor::new(&program).execute().prepare().unwrap().run_sync(&mut host);
    assert!(result.is_err(), "a forged SHA-256 digest must fail the deferred assertion");
}

#[test]
fn keccak_hash_1_chunk_mem_writes_expected_digest() {
    let input: Vec<u8> = (0u8..32).collect();

    let keccak = run_hash_mem("keccak256", "hash_1_chunk_mem", &input, 0)
        .expect("keccak256::hash_1_chunk_mem must execute");
    assert_eq!(keccak, pack_digest(&Keccak256::hash(&input)));
}

#[test]
fn keccak_hash_bytes_mem_handles_short_preimages() {
    let input = b"hash wrapper coverage";

    let keccak = run_hash_mem("keccak256", "hash_bytes_mem", input, 0)
        .expect("keccak256::hash_bytes_mem must execute");
    assert_eq!(keccak, pack_digest(&Keccak256::hash(input)));
}

#[test]
fn keccak_hash_2_chunks_mem_hashes_concatenated_inputs() {
    let left: Vec<u8> = (0u8..32).collect();
    let right: Vec<u8> = (32u8..64).collect();
    let mut preimage = left;
    preimage.extend_from_slice(&right);

    let output = run_hash_mem("keccak256", "hash_2_chunks_mem", &preimage, 0)
        .expect("keccak256::hash_2_chunks_mem must execute");
    assert_eq!(output, pack_digest(&Keccak256::hash(&preimage)));
}

/// The wrapper must accept preimage memory that was never written to, matching the in-VM rule
/// that unwritten memory reads as zero.
#[test]
fn keccak_hash_bytes_mem_hashes_never_written_region() {
    const UNWRITTEN_FELTS: usize = 8;
    let preimage = vec![0u8; UNWRITTEN_FELTS * BYTES_PER_FELT];

    let output = run_hash_mem("keccak256", "hash_bytes_mem", &[], UNWRITTEN_FELTS)
        .expect("keccak256::hash_bytes_mem must execute");
    assert_eq!(output, pack_digest(&Keccak256::hash(&preimage)));
}

/// Same as above, but the preimage starts with non-zero elements that are written to memory, so
/// only its tail relies on unwritten memory.
#[test]
fn keccak_hash_2_chunks_mem_hashes_never_written_tail() {
    const UNWRITTEN_FELTS: usize = 8;
    let written: Vec<u8> = (1u8..=32).collect();
    let mut preimage = written.clone();
    preimage.resize(written.len() + UNWRITTEN_FELTS * BYTES_PER_FELT, 0);

    let output = run_hash_mem("keccak256", "hash_2_chunks_mem", &written, UNWRITTEN_FELTS)
        .expect("keccak256::hash_2_chunks_mem must execute");
    assert_eq!(output, pack_digest(&Keccak256::hash(&preimage)));
}

/// Hashes `input` followed by `trailing_zero_felts` zero elements which the test program does not
/// write to memory, so that they rely on zero-initialized VM memory.
fn run_hash_mem(
    module: &str,
    proc: &str,
    input: &[u8],
    trailing_zero_felts: usize,
) -> Result<Vec<Felt>, ExecutionError> {
    let input_felts = bytes_to_packed_u32_elements(input);
    let stores = masm_store_felts(&input_felts, IN_PTR);
    let source = format!(
        r#"
        begin
            {stores}
            push.{OUT_PTR}
            push.{len_bytes}
            push.{IN_PTR}
            exec.::miden::core::precompiles::hashes::{module}::{proc}
        end
        "#,
        len_bytes = input.len() + trailing_zero_felts * BYTES_PER_FELT,
    );

    let output = run_precompile_program(&source)?;
    assert_precompile_witness_round_trips(&output);
    let digest_felts = if module == "sha512" { 16 } else { DIGEST_FELTS };
    Ok(read_memory_felts(&output, OUT_PTR, digest_felts))
}

fn pack_digest(bytes: &[u8]) -> Vec<Felt> {
    bytes_to_packed_u32_elements(bytes)
}

#[test]
fn hash_precompile_cycle_baselines() {
    let input: Vec<u8> = (0u8..32).collect();
    let left: Vec<u8> = (0u8..32).collect();
    let right: Vec<u8> = (32u8..64).collect();
    let mut bytes64 = left;
    bytes64.extend_from_slice(&right);
    let short = b"hash wrapper coverage";

    let mut mismatches = Vec::new();
    for (name, source, expected) in [
        (
            "keccak_hash_1_chunk_mem",
            cycle_hash_mem_source("keccak256", "hash_1_chunk_mem", &input),
            136,
        ),
        (
            "keccak_hash_2_chunks_mem",
            cycle_hash_mem_source("keccak256", "hash_2_chunks_mem", &bytes64),
            136,
        ),
        (
            "keccak_hash_bytes_mem_short",
            cycle_hash_mem_source("keccak256", "hash_bytes_mem", short),
            195,
        ),
    ] {
        let output =
            run_precompile_program(&source).unwrap_or_else(|err| panic!("{name} failed: {err:?}"));
        let cycles = read_stack_felts(&output, 1)[0].as_canonical_u64();
        if cycles != expected {
            mismatches.push(format!("{name}: expected {expected}, got {cycles}"));
        }
    }

    assert!(mismatches.is_empty(), "cycle count changed:\n{}", mismatches.join("\n"));
}

fn cycle_hash_mem_source(module: &str, proc: &str, input: &[u8]) -> String {
    let input_felts = bytes_to_packed_u32_elements(input);
    let stores = masm_store_felts(&input_felts, IN_PTR);
    format!(
        r#"
        {TRUNCATE_STACK_TO_OUTPUT_PROC}
        begin
            {stores}
            push.{OUT_PTR}
            push.{len_bytes}
            push.{IN_PTR}
            clk push.512 mem_store
            exec.::miden::core::precompiles::hashes::{module}::{proc}
            clk push.512 mem_load sub
            exec.truncate_stack_to_output
        end
        "#,
        len_bytes = input.len(),
        module = module,
        proc = proc,
    )
}

#[test]
fn shake256_deferred_claims_settle_across_chunk_and_rate_boundaries() {
    use miden_core::deferred::{TRUE_DIGEST, fold_deferred_root};
    use miden_precompiles::fips202::{shake256, shake256_frame};
    use miden_precompiles_stark::{
        HashFunction, prover::prove_precompiles, verifier::verify_deferred,
    };

    let mut roots = Vec::new();
    let mut witnesses = Vec::new();
    for (input_len, output_len) in [
        (0, 0),
        (0, 1),
        (1, 0),
        (31, 33),
        (32, 32),
        (32, 136),
        (33, 31),
        (135, 137),
        (136, 136),
        (137, 135),
        (137, 272),
        (271, 273),
        (272, 272),
        (273, 271),
    ] {
        let data: Vec<u8> = (0..input_len).map(|i| i as u8).collect();
        let input = masm_store_felts(&bytes_to_packed_u32_elements(&data), IN_PTR);
        let program = format!(
            "begin {input} push.{output_len}.{input_len}.{IN_PTR}
            exec.::miden::core::precompiles::hashes::fips202::shake256_with_root
            exec.::miden::core::precompiles::log_deferred end"
        );
        let execution = run_precompile_program(&program).unwrap();
        let out_ptr = IN_PTR + 8 * miden_precompiles::n_chunks(input_len).get();
        let digest = shake256(&data, output_len as usize);
        let input_chunks = Node::chunks_from_bytes(&data);
        let output_chunks = Node::chunks_from_bytes(&digest);
        let expected = output_chunks.payload().as_chunks().as_flattened();
        assert_eq!(
            read_memory_felts(&execution, out_ptr, expected.len()),
            expected,
            "SHAKE256 with {input_len} input bytes and {output_len} output bytes",
        );
        assert_precompile_witness_round_trips(&execution);
        let chunks =
            [input_chunks.payload().as_chunks(), output_chunks.payload().as_chunks()].concat();
        let claim = Node::try_data(shake256_frame(input_len, output_len), chunks).unwrap();
        let expected_root = fold_deferred_root(TRUE_DIGEST, claim.digest());
        assert_eq!(execution.precompile_root(), expected_root);
        roots.push(expected_root);
        witnesses.push(execution.precompile_witness.unwrap());
    }
    let settlement = prove_precompiles(witnesses, HashFunction::Eidos).unwrap();
    assert_eq!(settlement.roots, roots);
    let batch_root = roots.into_iter().reduce(fold_deferred_root).unwrap();
    verify_deferred(&settlement.proof, batch_root).unwrap();
}

#[test]
fn shake256_handler_rejects_invalid_buffers() {
    use miden_precompiles::fips202::MAX_SEGMENT_BYTES;
    use miden_processor::ExecutionOptions;

    let last_aligned = u32::MAX - 3;
    let too_long = MAX_SEGMENT_BYTES + 1;
    let limit = ExecutionOptions::DEFAULT_MAX_HASH_LEN_BYTES as u32;
    let length = format!("SHAKE256 segment length {too_long} exceeds {MAX_SEGMENT_BYTES} bytes");
    for (ptr, input, output, cause) in [
        (1, 1, 1, "address 1 is not word-aligned"),
        (last_aligned, 1, 1, &format!("start: {last_aligned}, padded length: 16 felts")),
        (0, too_long, 0, &length),
        (0, 0, too_long, &length),
        (0, 1, limit, "SHAKE256 hash work limit"),
    ] {
        let program = format!(
            "begin push.{output}.{input}.{ptr}
            exec.::miden::core::precompiles::hashes::fips202::shake256_with_root dropw end"
        );
        let err = run_precompile_program(&program).expect_err("invalid SHAKE256 buffer");
        assert_hash_event_error(&err, SHAKE256_EVENT_NAME, cause);
    }
}

#[test]
fn sha3_512_wrapper_registers_the_digest_across_chunk_and_rate_boundaries() {
    use miden_core::deferred::{TRUE_DIGEST, fold_deferred_root};
    use miden_precompiles::fips202::{Fips202Request, sha3_512};

    for len in [0, 31, 32, 33, 64, 71, 72, 73, 144] {
        let input: Vec<_> = (0..len).map(|i| i as u8).collect();
        let stores = masm_store_felts(&bytes_to_packed_u32_elements(&input), IN_PTR);
        let source = format!(
            "begin {stores} push.{len}.{IN_PTR}
            exec.::miden::core::precompiles::hashes::fips202::sha3_512_with_root
            exec.::miden::core::precompiles::log_deferred end"
        );
        let execution = run_precompile_program(&source).unwrap();

        let input_chunks = Node::chunks_from_bytes(&input);
        let output_chunks = Node::chunks_from_bytes(&sha3_512(&input));
        let message = input_chunks.payload().as_chunks();
        let digest = output_chunks.payload().as_chunks();
        let limbs = message.as_flattened();
        assert_eq!(read_memory_felts(&execution, IN_PTR, limbs.len()), limbs);
        let out_ptr = IN_PTR + limbs.len() as u32;
        assert_eq!(read_memory_felts(&execution, out_ptr, 16), digest.as_flattened());
        assert_precompile_witness_round_trips(&execution);

        let frame = Fips202Request::Sha3_512 { input: len }.frame();
        let claim = Node::try_data(frame, [message, digest].concat()).unwrap();
        let root = fold_deferred_root(TRUE_DIGEST, claim.digest());
        assert_eq!(execution.precompile_root(), root);
        assert_sha3_512_unsupported(execution.precompile_witness.unwrap());
    }
}

#[test]
fn sha3_512_handler_rejects_invalid_buffers() {
    use miden_precompiles::fips202::MAX_SEGMENT_BYTES;

    // A 33-byte input occupies two chunks, followed by two digest chunks.
    let ptr = u32::MAX - 31;
    let too_long = MAX_SEGMENT_BYTES + 1;
    let length = format!("SHA3-512 segment length {too_long} exceeds {MAX_SEGMENT_BYTES} bytes");
    for (ptr, len, cause) in [
        (1, 0, "address 1 is not word-aligned"),
        (ptr, 33, &format!("start: {ptr}, padded length: 32 felts")),
        (0, too_long, &length),
    ] {
        let source = format!(
            "begin push.{len}.{ptr}
            exec.::miden::core::precompiles::hashes::fips202::sha3_512_with_root dropw end"
        );
        let err = run_precompile_program(&source).expect_err("invalid SHA3-512 buffer");
        assert_hash_event_error(&err, SHA3_512_EVENT_NAME, cause);
    }
}

#[test]
fn sha3_512_rejects_a_forged_digest() {
    use miden_core::deferred::PrecompileError;

    let source = "begin push.72.128
        exec.::miden::core::precompiles::hashes::fips202::sha3_512_with_root
        exec.::miden::core::precompiles::log_deferred end";
    let library = CoreLibrary::default();
    let (program, ..) = build_test!(source, &[]).compile().unwrap();
    let run = |digest: [u8; 64]| {
        let handler: Arc<dyn EventHandler> =
            Arc::new(move |_: &miden_processor::ProcessorState<'_>| {
                let mut advice = AdviceStack::new();
                advice.append_for_adv_pipe(&bytes_to_packed_u32_elements(&digest));
                Ok(vec![AdviceMutation::extend_advice_stack(advice)])
            });
        let mut host = DefaultHost::default().with_library(&library).unwrap();
        assert!(host.replace_handler(SHA3_512_EVENT_NAME, handler).unwrap());
        Processor::new(&program).execute().run_sync(&mut host)
    };
    let digest = miden_precompiles::fips202::sha3_512(&[0; 72]);
    run(digest).expect("the host's digest is the claimed one");
    // Byte 0 lies in the first digest chunk and byte 63 in the last.
    for byte in [0, 63] {
        let mut forged = digest;
        forged[byte] ^= 1;
        let err = run(forged).expect_err("every digest chunk must be authenticated");
        assert!(
            matches!(err.kind(), ProcessorError::Deferred(source)
                if matches!(source.root(), PrecompileError::AssertionFailed)),
            "byte {byte}: {err:?}"
        );
    }
}

#[test]
fn sha3_512_limits_charge_the_unpadded_input_and_digest() {
    let source = "begin push.33.128
        exec.::miden::core::precompiles::hashes::fips202::sha3_512_with_root
        exec.::miden::core::precompiles::log_deferred end";
    assert_hash_work_limit(source, SHA3_512_EVENT_NAME, 33, 64);
}

#[test]
fn shake256_limits_charge_the_requested_output_before_padding() {
    // The ML-DSA-44 sampler absorbs 32 bytes and requests two 136-byte rate blocks.
    let source = "begin push.272.32.128
        exec.::miden::core::precompiles::hashes::fips202::shake256_with_root
        exec.::miden::core::precompiles::log_deferred end";
    assert_hash_work_limit(source, SHAKE256_EVENT_NAME, 32, 272);
}

fn assert_hash_work_limit(source: &str, event: EventName, input: u32, output: u32) {
    use miden_core::deferred::{
        PrecompileError, PrecompileLimitError, PreparationError, WorkLimit,
    };
    use miden_precompiles::{HASH_WORK, default_verification_precompile_limits, registry};
    use miden_processor::ExecutionOptions;

    let bytes = input + output;
    let below = bytes - 1;
    let (program, ..) = build_test!(source, &[]).compile().unwrap();
    let run = |limit: u32| {
        let options = ExecutionOptions::default().with_max_hash_len_bytes(limit as usize);
        let mut host = DefaultHost::default().with_library(&CoreLibrary::default()).unwrap();
        Processor::new(&program).with_options(options).execute().run_sync(&mut host)
    };
    let err = run(below).expect_err("the limit is one byte short");
    assert_hash_event_error(
        &err,
        event,
        &format!(
            "hash work limit of {below} bytes exceeded (input: {input} B, output: {output} B)"
        ),
    );
    let witness = run(bytes).unwrap().precompile_witness.unwrap();
    let limits = |max_size| {
        let limit = WorkLimit {
            max_count: 1,
            max_total_size: bytes.into(),
            max_size,
        };
        default_verification_precompile_limits().with_class(HASH_WORK, limit)
    };
    assert!(matches!(
        witness.clone().prepare(Arc::new(registry()), &limits(below)),
        Err(PreparationError::Precompile(PrecompileError::Limit(
            PrecompileLimitError::ItemSize { actual, max, .. }
        ))) if actual == bytes && max == below
    ));
    witness
        .prepare(Arc::new(registry()), &limits(bytes))
        .unwrap()
        .evaluate()
        .unwrap();
}

fn assert_hash_event_error(err: &ExecutionError, event: EventName, cause: &str) {
    let ProcessorError::Event { event_id, source, .. } = err.kind() else {
        panic!("expected a hash event error, got {err:?}");
    };
    assert_eq!(*event_id, event.to_event_id());
    assert!(source.to_string().contains(cause), "expected {cause:?}, got {source}");
}
