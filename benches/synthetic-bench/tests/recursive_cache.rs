use miden_core::{Felt, Word, proof::ExecutionProofCompatibility};
use miden_verifier::Verifier;
use miden_vm::ProgramInfo;

#[path = "../benches/recursive_verify/cache_key.rs"]
mod cache_key;

use cache_key::{protocol_digest_bytes, tx_proof_cache_key};

#[test]
fn cache_binds_the_entire_folding_declaration() {
    use miden_air::vm::config::{RELATION_DIGEST, default_params};
    use miden_stark::grinding::FoldingGrinding;
    use miden_vm_stark::setup::config::eidos_config;

    let config = eidos_config(RELATION_DIGEST);
    let mut params = default_params();
    let uniform = protocol_digest_bytes(&config, &params);
    let bits = params.grinding.folding.uniform_bits().unwrap() as u8;
    params.grinding.folding = FoldingGrinding::per_round(&[bits; 11]).unwrap();
    let explicit = protocol_digest_bytes(&config, &params);
    assert_ne!(explicit, uniform);

    let mut entries = [bits; 11];
    entries[10] ^= 1;
    params.grinding.folding = FoldingGrinding::per_round(&entries).unwrap();
    assert_ne!(protocol_digest_bytes(&config, &params), explicit);
}

#[test]
fn verifier_roots_separate_transaction_cache_entries() {
    let program = ProgramInfo::new(Word::default(), Default::default());
    let compatibility = Verifier::proof_compatibility();
    let key = tx_proof_cache_key(&program, &[0, 1], &compatibility);
    let other_root = Word::new([Felt::ONE; 4]);

    for (vm_roots, pvm_roots) in [
        (vec![other_root], compatibility.pvm_verifier_roots().to_vec()),
        (compatibility.vm_verifier_roots().to_vec(), vec![other_root]),
    ] {
        let changed = ExecutionProofCompatibility::new(vm_roots, pvm_roots).unwrap();
        assert_ne!(key, tx_proof_cache_key(&program, &[0, 1], &changed));
    }
    assert_eq!(key, tx_proof_cache_key(&program, &[0, 1], &compatibility));
}
