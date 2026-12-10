use miden_assembly::Assembler;
use miden_core::{
    Felt,
    proof::{
        CURRENT_VM_VERIFIER_ROOT, ExecutionProof, HashFunction, PrecompileStatus, StarkProof,
        VmProof,
    },
};
use miden_processor::{DefaultHost, Processor, TraceGenerationError, WitnessOutput};
use miden_prover::{AdviceInputs, Prover, ProverError};
use miden_verifier::Verifier;
use rand::{SeedableRng, rngs::StdRng};

#[test]
fn native_eidos_blinded_execution() {
    let program = Assembler::default()
        .assemble_program("private_advice", "begin adv_push drop end")
        .unwrap()
        .unwrap_program();
    let witness = |private: u64| {
        Processor::new(&program)
            .with_advice(
                AdviceInputs::default().with_stack(vec![Felt::new_unchecked(private)].into()),
            )
            .record_witness()
            .run_sync(&mut DefaultHost::default())
            .unwrap()
    };
    let prover = Prover::new();
    let verifier = Verifier::new();
    let WitnessOutput { claim, witness: first, .. } = witness(7);
    let mut rng = StdRng::seed_from_u64(5);
    let proof = prover.prove_zk(first, &mut rng).unwrap();
    assert_eq!(proof.vm().proof.bytes()[0], 2);
    let outcome = verifier.verify(&claim, &proof).unwrap();
    assert!(outcome.is_complete());
    assert!(outcome.vm_security_parameters().blinded);
    assert_eq!(outcome.vm_security_parameters().protocol_params.num_queries, 29);
    assert_eq!(outcome.vm_security_parameters().fri_degree_slack, 1 << 13);
    assert!(outcome.vm_security_parameters().conjectured_security_level() >= 96);
    assert_eq!(outcome.vm_security_parameters().proven_security_level(), None);

    let altered = |bytes| {
        ExecutionProof::new(
            VmProof {
                proof: StarkProof::new(bytes, HashFunction::Eidos),
                precompile_root: proof.vm().precompile_root,
            },
            PrecompileStatus::Empty,
        )
    };
    assert!(verifier.verify(&claim, &altered(vec![])).is_err());
    let mut bytes = proof.vm().proof.bytes().to_vec();
    for tag in [0, 1, 0xff] {
        bytes[0] = tag;
        assert!(verifier.verify(&claim, &altered(bytes.clone())).is_err());
    }

    let mut bytes = proof.vm().proof.bytes().to_vec();
    bytes[1] += 1;
    assert!(verifier.verify(&claim, &altered(bytes)).is_err());

    let (ordinary, _) = witness(7).witness.into_parts();
    let (blinded, _) = witness(7).witness.into_parts();
    let budget = miden_vm_stark::memory::budget_for(u64::MAX, true);
    let ordinary = ordinary.build_trace(&prover.trace_budget()).unwrap();
    let blinded = blinded.build_trace(&budget).unwrap();
    let heights = ordinary.trace_len_summary().padded_heights();
    assert_eq!(heights, blinded.trace_len_summary().padded_heights());
    assert_eq!(ordinary.into_air_matrices(), blinded.into_air_matrices());
    let estimate = budget.prover_peak_bytes(&heights).unwrap();
    let err = prover
        .clone()
        .with_max_prover_memory_bytes(estimate - 1)
        .prove_zk(witness(7).witness, &mut rng)
        .unwrap_err();
    assert!(matches!(err, ProverError::TraceGeneration(
        TraceGenerationError::ProverMemoryExceeded { estimated_bytes, budget_bytes },
    ) if estimated_bytes == estimate && budget_bytes == estimate - 1));

    let err = miden_vm_stark::recursive::RecursiveVerifierInputs::for_request(
        CURRENT_VM_VERIFIER_ROOT,
        &proof,
        &claim,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        miden_vm_stark::recursive::RecursiveVerifierInputsError::UnsupportedZkProof,
    ));

    // The witness and claim are identical. Only the RNG state advances.
    let second_proof = prover.prove_zk(witness(7).witness, &mut rng).unwrap();
    assert_ne!(proof.vm().proof.bytes(), second_proof.vm().proof.bytes());
    assert!(verifier.verify(&claim, &second_proof).unwrap().is_complete());
}

#[test]
fn native_blinding_with_byte_hashes() {
    let program = Assembler::default()
        .assemble_program("private_advice", "begin adv_push drop end")
        .unwrap()
        .unwrap_program();
    let mut rng = StdRng::seed_from_u64(17);
    for hash in [HashFunction::Blake3_256, HashFunction::Keccak] {
        let WitnessOutput { claim, witness, .. } = Processor::new(&program)
            .with_advice(AdviceInputs::default().with_stack(vec![Felt::new_unchecked(7)].into()))
            .record_witness()
            .run_sync(&mut DefaultHost::default())
            .unwrap();
        let proof = Prover::new().with_hash_fn(hash).prove_zk(witness, &mut rng).unwrap();
        let outcome = Verifier::new().verify(&claim, &proof).unwrap();
        let params = outcome.vm_security_parameters();
        assert!(outcome.is_complete());
        assert!(params.blinded);
        assert_eq!(params.hash_fn, hash);
        assert_eq!(params.protocol_params.num_queries, 29);
        assert_eq!(params.fri_degree_slack, 1 << 13);
        assert!(params.conjectured_security_level() >= 96);
        assert_eq!(params.proven_security_level(), None);
    }
}

#[test]
fn blinded_vm_keeps_deferred_precompile_obligations() {
    let program = Assembler::default()
        .assemble_program("deferred", "begin log_deferred end")
        .unwrap()
        .unwrap_program();
    let WitnessOutput { claim, witness, .. } = Processor::new(&program)
        .record_witness()
        .run_sync(&mut DefaultHost::default())
        .unwrap();
    let proof = Prover::new().prove_zk(witness, &mut StdRng::seed_from_u64(23)).unwrap();
    assert!(matches!(proof.precompile(), PrecompileStatus::Deferred(_)));
    let verifier = Verifier::new();
    let outcome = verifier.verify(&claim, &proof).unwrap();
    assert!(outcome.vm_security_parameters().blinded);
    assert!(!outcome.is_complete());
    assert_eq!(outcome.outstanding_precompile_root(), Some(proof.vm().precompile_root));

    let stripped = ExecutionProof::new(proof.vm().clone(), PrecompileStatus::Empty);
    assert!(matches!(
        verifier.verify(&claim, &stripped),
        Err(miden_verifier::VerificationError::MissingPrecompileProof)
    ));
}
