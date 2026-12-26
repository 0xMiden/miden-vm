//! Cache identity for transaction proofs used by recursive benchmarks.

use miden_air::vm::config;
use miden_core::{
    Word, crypto::hash::Blake3_256, proof::ExecutionProofCompatibility, serde::Serializable,
    utils::to_hex,
};
use miden_stark::{StarkConfig, config::EidosConfig};
use miden_vm::{HashFunction, ProgramInfo};
use p3_challenger::{CanFinalizeDigest, CanObserve};

const TX_PROOF_CACHE_KEY_VERSION: &[u8] = b"miden-synthetic-recursive-tx-proof-cache-v8-eidos";
pub(super) const INNER_PROOF_HASH: HashFunction = HashFunction::Eidos;

pub(super) fn tx_proof_cache_key(
    program_info: &ProgramInfo,
    stack_values: &[u64],
    compatibility: &ExecutionProofCompatibility,
) -> String {
    let mut program_bytes = Vec::new();
    program_bytes.extend_from_slice(&program_info.program_hash().as_bytes());
    for digest in program_info.kernel_procedures() {
        program_bytes.extend_from_slice(&digest.as_bytes());
    }

    let mut stack_bytes = Vec::with_capacity(stack_values.len() * 8);
    for value in stack_values {
        stack_bytes.extend_from_slice(&value.to_le_bytes());
    }
    // Native verification checks these roots even when the MVM proof has no deferred work.
    let mut compatibility_bytes = vec![compatibility.format()];
    compatibility.vm_verifier_roots().write_into(&mut compatibility_bytes);
    compatibility.pvm_verifier_roots().write_into(&mut compatibility_bytes);
    let hash_fn_byte = [INNER_PROOF_HASH as u8];
    let protocol = protocol_digest_bytes(
        &miden_vm_stark::setup::config::eidos_config(config::RELATION_DIGEST),
        &config::default_params(),
    );
    let digest: [u8; 32] = Blake3_256::hash_iter(
        [
            TX_PROOF_CACHE_KEY_VERSION,
            env!("CARGO_PKG_VERSION").as_bytes(),
            protocol.as_slice(),
            compatibility_bytes.as_slice(),
            program_bytes.as_slice(),
            stack_bytes.as_slice(),
            hash_fn_byte.as_slice(),
        ]
        .into_iter(),
    )
    .into();
    to_hex(digest)
}

/// Bind the relation, Eidos transcript version and complete protocol, including unused folds.
pub(super) fn protocol_digest_bytes(
    config: &EidosConfig,
    params: &miden_stark::ProtocolParams,
) -> [u8; Word::SERIALIZED_SIZE] {
    let mut challenger = config.challenger();
    challenger.observe_slice(&params.to_recursive_elements().expect("recursive preset"));
    Word::new(challenger.finalize()).as_bytes()
}
