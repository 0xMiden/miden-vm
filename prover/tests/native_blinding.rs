use core::num::NonZeroU32;

use miden_air::vm::{MIDEN_AIR_COUNT, config};
use miden_assembly::Assembler;
use miden_core::{
    Felt,
    proof::{
        CURRENT_VM_VERIFIER_ROOT, ExecutionProof, HashFunction, PrecompileStatus, StarkProof,
        VmProof,
    },
};
use miden_processor::{DefaultHost, Processor, TraceGenerationError, WitnessOutput};
use miden_prover::{AdviceInputs, GrindingSchedule, Prover, ProverError, StarkParameters};
use miden_stark::{
    ProofMode,
    proof::{ProofHeader, ProofLayout},
};
use miden_verifier::{SecurityRequirement, Verifier};
use miden_vm_stark::recursive::{RecursiveVerifierInputs, RecursiveVerifierInputsError};
use rand::{SeedableRng, rngs::StdRng};

const BLINDED_MODE: ProofMode = ProofMode::Blinded {
    extra_final_coefficients: NonZeroU32::new(16).unwrap(),
    salt_width: 4,
};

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
    let header = ProofHeader::read(&proof.vm().proof, MIDEN_AIR_COUNT).unwrap();
    assert_eq!(header.layout, ProofLayout::Blinded);
    let layout_offset = proof.vm().proof.bytes().len() - header.body.len();
    let outcome = verifier.verify(&claim, &proof).unwrap();
    let params = outcome.vm_security_parameters();
    assert!(outcome.is_complete());
    assert_eq!(params.protocol_params.num_queries, 29);
    assert_eq!(params.protocol_params.mode, BLINDED_MODE);
    assert_eq!(params.instance_shape.log_max_height, 16);
    assert!(params.conjectured_security_level() >= 96);
    assert_eq!(params.proven_security_level(), 58);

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
        bytes[layout_offset] = tag;
        assert!(verifier.verify(&claim, &altered(bytes.clone())).is_err());
    }

    // The layout byte is followed by the height count and the four original log heights.
    let mut bytes = proof.vm().proof.bytes().to_vec();
    assert_eq!(&header.body[1..9], &4u64.to_le_bytes());
    bytes[layout_offset + 9] += 1;
    assert!(verifier.verify(&claim, &altered(bytes)).is_err());

    let preflight = |budget| {
        let (vm, _) = witness(7).witness.into_parts();
        vm.build_trace(&budget)
    };
    let heights = preflight(prover.trace_budget()).unwrap().trace_len_summary().padded_heights();
    assert_eq!(heights, [64, 64, 64, 65_536]);
    // Pin the limits independently of the estimator. The private widths in base elements
    // are [56, 32, 142, 15]. Blinding repeats the traces to [8192, 8192, 512, 65536].
    // Core and Chiplets each need 2 * 1024 scratch rows for a 696-coefficient tail.
    // Private traces cost 71_838_720 or 123_128_832 bytes. Three four-element salts
    // and one quadratic DEEP mask add 58_720_256 bytes before the 5/4 safety factor.
    let ordinary_peak = 591_148_800;
    let zk_peak = 728_661_760;
    assert_eq!(prover.trace_budget().prover_peak_bytes(&heights), Some(ordinary_peak));
    assert_eq!(prover.zk_trace_budget().prover_peak_bytes(&heights), Some(zk_peak));

    // Both budgets admit the same trace at their respective peaks.
    let ordinary_prover = prover.clone().with_max_prover_memory_bytes(ordinary_peak);
    let zk_prover = prover.clone().with_max_prover_memory_bytes(zk_peak);
    let ordinary = preflight(ordinary_prover.trace_budget()).unwrap();
    let blinded = preflight(zk_prover.zk_trace_budget()).unwrap();
    assert_eq!(heights, blinded.trace_len_summary().padded_heights());
    assert_eq!(ordinary.into_air_matrices(), blinded.into_air_matrices());
    let ordinary_proof = ordinary_prover.prove(witness(7).witness).unwrap();
    assert_eq!(
        ProofHeader::read(&ordinary_proof.vm().proof, MIDEN_AIR_COUNT).unwrap().layout,
        ProofLayout::Ordinary
    );

    // At one byte below each peak, diagnostics and proving must report the same shortfall.
    for (blinded, peak) in [(false, ordinary_peak), (true, zk_peak)] {
        let limited = prover.clone().with_max_prover_memory_bytes(peak - 1);
        let budget = if blinded {
            limited.zk_trace_budget()
        } else {
            limited.trace_budget()
        };
        let result = if blinded {
            limited.prove_zk(witness(7).witness, &mut rng)
        } else {
            limited.prove(witness(7).witness)
        };
        let Err(ProverError::TraceGeneration(err)) = result else {
            panic!("expected a trace generation error at one byte below {peak}");
        };
        for err in [preflight(budget).unwrap_err(), err] {
            assert!(matches!(
                err,
                TraceGenerationError::ProverMemoryExceeded { estimated_bytes, budget_bytes }
                    if estimated_bytes == peak && budget_bytes == peak - 1
            ));
        }
    }

    // At the exact blinded limit, the same witness and claim give a fresh proof.
    let second_proof = zk_prover.prove_zk(witness(7).witness, &mut rng).unwrap();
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
        assert_eq!(params.hash_fn, hash);
        assert_eq!(params.protocol_params.num_queries, 29);
        assert_eq!(params.protocol_params.mode, BLINDED_MODE);
        assert_eq!(params.instance_shape.log_max_height, 16);
        assert!(params.conjectured_security_level() >= 96);
        assert_eq!(params.proven_security_level(), 58);
    }
}

#[test]
fn blinded_vm_keeps_deferred_precompile_obligations() {
    let program = Assembler::default()
        .assemble_program("deferred", "begin log_deferred end")
        .unwrap()
        .unwrap_program();
    let run = || {
        Processor::new(&program)
            .record_witness()
            .run_sync(&mut DefaultHost::default())
            .unwrap()
    };
    // Only the query count distinguishes the two defaults.
    for queries in [27, 29] {
        let params = StarkParameters::new(3, queries, config::grinding()).unwrap();
        let prover = Prover::new().with_vm_parameters(params);
        let WitnessOutput { claim, witness, .. } = run();
        let proof = prover.prove_zk(witness, &mut StdRng::seed_from_u64(23)).unwrap();
        assert!(matches!(proof.precompile(), PrecompileStatus::Deferred(_)));
        let verifier = Verifier::new().with_security_requirement(SecurityRequirement::Proven(1));
        let outcome = verifier.verify(&claim, &proof).unwrap();
        let bits = outcome.vm_security_parameters().finite_security_level();
        let check = |n| {
            Verifier::new()
                .with_security_requirement(SecurityRequirement::ProvenByAgreement(n))
                .verify(&claim, &proof)
        };
        assert!(bits > 0);
        assert_eq!(check(bits).unwrap(), outcome);
        assert!(matches!(
            check(bits + 1),
            Err(miden_verifier::VerificationError::InsufficientSecurityLevel { actual, required })
                if actual == bits && required == bits + 1
        ));
        let protocol = outcome.vm_security_parameters().protocol_params;
        assert!(protocol.mode.is_blinded());
        assert_eq!(protocol.num_queries as usize, queries);
        let default_result = Verifier::new().verify(&claim, &proof);
        if queries == 29 {
            assert_eq!(default_result.unwrap(), outcome);
        } else {
            assert!(matches!(
                default_result,
                Err(miden_verifier::VerificationError::MissingSecurityRequirement)
            ));
        }
        assert!(!outcome.is_complete());
        assert_eq!(outcome.outstanding_precompile_root(), Some(proof.vm().precompile_root));

        assert!(matches!(
            RecursiveVerifierInputs::for_request(CURRENT_VM_VERIFIER_ROOT, &proof, &claim),
            Err(RecursiveVerifierInputsError::InvalidProofShape(
                "blinded proofs require an empty deferred root"
            ))
        ));

        let stripped = ExecutionProof::new(proof.vm().clone(), PrecompileStatus::Empty);
        assert!(matches!(
            verifier.verify(&claim, &stripped),
            Err(miden_verifier::VerificationError::MissingPrecompileProof)
        ));
    }
}

#[test]
fn short_core_trace_is_valid_only_for_native_verification() {
    use miden_air_definitions::vm::{TraceLenSummary, VmTrace, trace::MainTrace};
    use miden_vm_stark::{prover::VmProver, verifier};

    let WitnessOutput { claim, witness, .. } = simple_witness();
    let trace = witness.into_parts().0.build_trace(&Prover::new().trace_budget()).unwrap();

    // Remove only padding. The Core AIR permits 32 rows, but the MASM verifier requires 64.
    let lengths = *trace.trace_len_summary();
    let mut heights = lengths.padded_heights();
    heights[0] = 32;
    let lengths = TraceLenSummary::new(
        lengths.core_rows(),
        lengths.chiplets(),
        lengths.eidos_compression_rows(),
        lengths.byte_pair_lookup_rows(),
        heights,
    )
    .unwrap();
    let last = trace.main_trace().last_program_row();
    let root = trace.precompile_root();
    let (mut core, chiplets, eidos, and8) = trace.into_air_matrices();
    core.values.truncate(32 * core.width);
    let main = MainTrace::from_parts(core.values, chiplets.values, eidos.values, and8.values, last);
    let short = |main| {
        VmTrace::new_from_parts(
            claim.to_program_info(),
            *claim.stack_inputs(),
            *claim.stack_outputs(),
            root,
            main,
            lengths,
        )
    };
    let params = StarkParameters::new(3, 35, GrindingSchedule::NONE).unwrap();
    let default = config::default_parameters(ProofLayout::Ordinary);
    for choice in [default, params] {
        let vm = VmProver::new(choice, None)
            .prove(short(main.clone()), HashFunction::Eidos, false)
            .unwrap();
        let verified = verifier::verify_with_parameters(&claim, &vm).unwrap();
        SecurityRequirement::Proven(1).check(&verified).unwrap();
        assert_eq!(verifier::verify(&claim, &vm).is_ok(), choice == default);
        let proof = ExecutionProof::new(vm, PrecompileStatus::Empty);
        assert!(matches!(
            RecursiveVerifierInputs::for_request(CURRENT_VM_VERIFIER_ROOT, &proof, &claim),
            Err(RecursiveVerifierInputsError::InvalidProofShape(
                "recursive VM proofs require at least 64 rows per AIR"
            ))
        ));
    }
}

#[test]
fn non_default_parameters_preserve_the_blinded_layout() {
    let with_queries = |queries| {
        let params = StarkParameters::new(4, queries, GrindingSchedule::NONE).unwrap();
        Prover::new().with_vm_parameters(params)
    };
    let prover = with_queries(30);
    let vm = simple_witness().witness.into_parts().0;
    let heights = vm
        .build_trace(&prover.zk_trace_budget())
        .unwrap()
        .trace_len_summary()
        .padded_heights();
    let peak = prover.zk_trace_budget().prover_peak_bytes(&heights).unwrap();
    assert!(peak > Prover::new().zk_trace_budget().prover_peak_bytes(&heights).unwrap());
    // Only the blinded layout needs a larger mask when the query count increases.
    let fewer = with_queries(29);
    assert!(peak > fewer.zk_trace_budget().prover_peak_bytes(&heights).unwrap());
    assert_eq!(
        prover.trace_budget().prover_peak_bytes(&heights).unwrap(),
        fewer.trace_budget().prover_peak_bytes(&heights).unwrap()
    );
    let limited = prover.clone().with_max_prover_memory_bytes(peak - 1);
    assert!(matches!(
        limited.prove_zk(simple_witness().witness, &mut StdRng::seed_from_u64(8)),
        Err(ProverError::TraceGeneration(
            TraceGenerationError::ProverMemoryExceeded { estimated_bytes, .. }
        )) if estimated_bytes == peak
    ));

    let verifier = Verifier::new().with_security_requirement(SecurityRequirement::Proven(1));
    let mut rng = StdRng::seed_from_u64(7);
    for hash in [HashFunction::Eidos, HashFunction::Blake3_256, HashFunction::Keccak] {
        let WitnessOutput { claim, witness, .. } = simple_witness();
        let proof = prover.clone().with_hash_fn(hash).prove_zk(witness, &mut rng).unwrap();
        let proof = ExecutionProof::read_from_bytes(&proof.to_bytes()).unwrap();
        let outcome = verifier.verify(&claim, &proof).unwrap();
        let vm = outcome.vm_security_parameters();
        assert_eq!(vm.hash_fn, hash);
        let protocol = vm.protocol_params;
        assert_eq!(protocol.mode, BLINDED_MODE);
        assert_eq!((protocol.log_blowup, protocol.num_queries), (4, 30));

        let inputs = RecursiveVerifierInputs::for_request(CURRENT_VM_VERIFIER_ROOT, &proof, &claim);
        if hash == HashFunction::Eidos {
            inputs.unwrap();
        } else {
            assert!(matches!(
                inputs,
                Err(RecursiveVerifierInputsError::UnsupportedHashFunction(found)) if found == hash
            ));
        }
    }
}

fn simple_witness() -> WitnessOutput {
    let program = Assembler::default()
        .assemble_program("simple", "begin push.1 drop end")
        .unwrap()
        .unwrap_program();
    Processor::new(&program)
        .record_witness()
        .run_sync(&mut DefaultHost::default())
        .unwrap()
}
