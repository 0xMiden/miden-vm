use core::num::NonZeroU32;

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
use miden_verifier::{
    ProofMode, SecurityRequirement, StarkPolicy, VerificationError, Verifier, VerifierLimits,
};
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
    assert_eq!(proof.vm().proof.bytes()[..2], [3, 2]);
    let outcome = verifier.verify(&claim, &proof).unwrap();
    let params = outcome.vm_security_parameters();
    assert!(outcome.is_complete());
    assert_eq!(params.protocol_params.num_queries, 29);
    assert_eq!(params.protocol_params.mode, BLINDED_MODE);
    assert_eq!(params.instance_shape.log_max_height, 16);
    assert!(params.conjectured_security_level() >= 96);
    assert_eq!(params.proven_security_level(), 58);
    assert_eq!(params.log_capacity(), 16);
    for limits in [None, Some(VerifierLimits::Recursive)] {
        let policy = |bits| {
            let requirement = SecurityRequirement::Proven(bits);
            Verifier::new().with_stark_policy(match limits {
                None => StarkPolicy::Presets(Some(requirement)),
                Some(limits) => StarkPolicy::shared(limits, requirement),
            })
        };
        assert!(policy(58).verify(&claim, &proof).unwrap().is_complete());
        assert!(matches!(
            policy(59).verify(&claim, &proof),
            Err(VerificationError::InsufficientSecurityLevel { actual: 58, required: 59 })
        ));
    }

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
    for tag in [0, 1, 2, 0xff] {
        bytes[0] = tag;
        assert!(verifier.verify(&claim, &altered(bytes.clone())).is_err());
    }

    // The blinded protocol header is followed by the height count and the four original log
    // heights.
    let mut bytes = proof.vm().proof.bytes().to_vec();
    assert_eq!(&bytes[20..28], &4u64.to_le_bytes());
    bytes[28] += 1;
    assert!(verifier.verify(&claim, &altered(bytes)).is_err());

    let preflight = |budget| {
        let (vm, _) = witness(7).witness.into_parts();
        vm.build_trace(&budget)
    };
    let ordinary_budget = prover.trace_budget().unwrap();
    let blinded_budget = prover.zk_trace_budget().unwrap();
    let trace = preflight(ordinary_budget).unwrap();
    let heights = trace.trace_len_summary().padded_heights();
    assert_eq!(heights, [64, 64, 64, 65_536]);
    // A backend caller can supply a completed trace directly, bypassing the facade.
    assert!(matches!(
        miden_vm_stark::prover::prove_with_parameters(
            trace,
            HashFunction::Eidos,
            &miden_prover::zk_vm_params(),
            miden_vm_stark::prover::ProvingStrategy::Eager,
        ),
        Err(miden_prover::VmProvingError::ModeMismatch)
    ));
    // Pin the limits independently of the estimator. The private widths in base elements
    // are [56, 32, 142, 15]. Blinding repeats the traces to [8192, 8192, 512, 65536].
    // Core and Chiplets each need 2 * 1024 scratch rows for a 696-coefficient tail.
    // Private traces cost 71_838_720 or 123_128_832 bytes. Three four-element salts
    // and one quadratic DEEP mask add 58_720_256 bytes before the 5/4 safety factor.
    let ordinary_peak = 591_148_800;
    let zk_peak = 728_661_760;
    assert_eq!(ordinary_budget.prover_peak_bytes(&heights), Some(ordinary_peak));
    assert_eq!(blinded_budget.prover_peak_bytes(&heights), Some(zk_peak));

    // Both budgets admit the same trace at their respective peaks.
    let ordinary_prover = prover
        .clone()
        .with_max_prover_memory_bytes(ordinary_peak)
        .with_hash_lde_blocks(true);
    let zk_prover = prover.clone().with_max_prover_memory_bytes(zk_peak).with_hash_lde_blocks(true);
    let ordinary = preflight(ordinary_prover.trace_budget().unwrap()).unwrap();
    let blinded = preflight(zk_prover.zk_trace_budget().unwrap()).unwrap();
    assert_eq!(heights, blinded.trace_len_summary().padded_heights());
    assert_eq!(ordinary.into_air_matrices(), blinded.into_air_matrices());
    let ordinary_proof = ordinary_prover.prove(witness(7).witness).unwrap();
    assert_eq!(ordinary_proof.vm().proof.bytes()[..2], [3, 0]);

    // At one byte below each peak, diagnostics and proving must report the same shortfall.
    for (blinded, peak) in [(false, ordinary_peak), (true, zk_peak)] {
        let limited = prover.clone().with_max_prover_memory_bytes(peak - 1);
        let budget = if blinded {
            limited.zk_trace_budget()
        } else {
            limited.trace_budget()
        }
        .unwrap();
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
        assert_eq!(params.log_capacity(), 16);
        let recursive = Verifier::new().with_stark_policy(StarkPolicy::shared(
            VerifierLimits::Recursive,
            SecurityRequirement::Proven(58),
        ));
        assert!(recursive.verify(&claim, &proof).is_err());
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
    assert!(outcome.vm_security_parameters().protocol_params.mode.is_blinded());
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

#[test]
fn independent_protocols_survive_complete_and_standalone_verification() {
    use miden_verifier::{
        FoldingGrinding, NativeLimits, default_precompile_params, default_vm_params, zk_vm_params,
    };

    let program = Assembler::default()
        .assemble_program("two_protocols", "begin log_deferred end")
        .unwrap()
        .unwrap_program();
    let record = || {
        Processor::new(&program)
            .record_witness()
            .run_sync(&mut DefaultHost::default())
            .unwrap()
    };
    let mut vm = default_vm_params();
    vm.log_blowup = 4;
    vm.grinding.auxiliary = 1;
    let mut pvm = default_precompile_params();
    pvm.num_queries += 1;
    pvm.grinding.folding = FoldingGrinding::per_round(&[4; 63]).unwrap();

    let prover = Prover::new().with_vm_params(vm).unwrap().with_precompile_params(pvm).unwrap();
    let WitnessOutput { claim, witness, .. } = record();
    let proof = prover.prove_full(witness).unwrap();
    let PrecompileStatus::Proven(precompile) = proof.precompile() else {
        panic!("missing precompile proof")
    };
    let root = proof.vm().precompile_root;
    assert!(Verifier::new().verify(&claim, &proof).is_err());
    assert!(Verifier::new().verify_precompile(precompile, root).is_err());

    let policy = |bounds, bits| {
        Verifier::new().with_stark_policy(StarkPolicy::shared(
            VerifierLimits::Native(bounds),
            SecurityRequirement::Conjectured(bits),
        ))
    };
    let verifier = policy(NativeLimits::default(), 90);
    let verified = verifier.verify(&claim, &proof).unwrap();
    assert!(verified.is_complete());
    assert_eq!(verified.vm_security_parameters().protocol(), &vm);
    let params = verifier.verify_precompile(precompile, root).unwrap();
    assert_eq!(verified.precompile_security_parameters(), Some(&params));
    assert_eq!(params.protocol(), &pvm);

    let exact = |vm, precompile| {
        Verifier::new().with_stark_policy(StarkPolicy::Custom {
            vm: VerifierLimits::Exact(vm),
            precompile: VerifierLimits::Exact(precompile),
            requirement: SecurityRequirement::Conjectured(90),
        })
    };
    assert_eq!(exact(vm, pvm).verify(&claim, &proof).unwrap(), verified);
    let wrong_vm = exact(default_vm_params(), pvm);
    assert!(matches!(
        wrong_vm.verify(&claim, &proof),
        Err(VerificationError::StarkVerificationError(..))
    ));
    assert_eq!(wrong_vm.verify_precompile(precompile, root).unwrap(), params);
    let wrong_precompile = exact(vm, default_precompile_params());
    assert!(matches!(
        wrong_precompile.verify(&claim, &proof),
        Err(VerificationError::PrecompileStarkVerification(_))
    ));
    assert!(matches!(
        wrong_precompile.verify_precompile(precompile, root),
        Err(VerificationError::PrecompileStarkVerification(_))
    ));

    let level = params.conjectured_security_level();
    assert!(
        matches!(policy(NativeLimits::default(), level+1).verify_precompile(precompile, root),
        Err(VerificationError::InsufficientSecurityLevel { actual, .. }) if actual == level)
    );
    assert!(
        policy(
            NativeLimits {
                max_log_lde_height: 19,
                ..Default::default()
            },
            90
        )
        .verify(&claim, &proof)
        .is_err()
    );
    assert!(
        policy(
            NativeLimits {
                max_grinding_entries: 62,
                ..Default::default()
            },
            90
        )
        .verify_precompile(precompile, root)
        .is_err()
    );
    assert!(
        Verifier::new()
            .with_stark_policy(StarkPolicy::shared(
                VerifierLimits::Recursive,
                SecurityRequirement::Conjectured(90),
            ))
            .verify_precompile(precompile, root)
            .is_err()
    );

    // Unused explicit entries are part of the transcript too.
    let mut altered = precompile.clone();
    let mut bytes = altered.proof.bytes().to_vec();
    bytes[15 + 62] ^= 1;
    altered.proof = StarkProof::new(bytes, HashFunction::Eidos);
    assert!(verifier.verify_precompile(&altered, root).is_err());

    let wrong_mode = Prover::new().with_vm_params(zk_vm_params()).unwrap();
    assert!(matches!(
        wrong_mode.trace_budget(),
        Err(ProverError::VmProofGeneration(miden_prover::VmProvingError::ModeMismatch))
    ));
    assert!(matches!(
        wrong_mode.prove(record().witness),
        Err(ProverError::VmProofGeneration(miden_prover::VmProvingError::ModeMismatch))
    ));
    assert!(matches!(
        prover.zk_trace_budget(),
        Err(ProverError::VmProofGeneration(miden_prover::VmProvingError::ModeMismatch))
    ));
    assert!(matches!(
        prover.prove_zk(record().witness, &mut StdRng::seed_from_u64(3)),
        Err(ProverError::VmProofGeneration(miden_prover::VmProvingError::ModeMismatch))
    ));
    let unsupported = prover.with_hash_fn(HashFunction::Keccak);
    assert!(matches!(
        unsupported.trace_budget(),
        Err(ProverError::VmProofGeneration(miden_prover::VmProvingError::UnsupportedSetup))
    ));
    assert!(matches!(
        unsupported.prove(record().witness),
        Err(ProverError::VmProofGeneration(miden_prover::VmProvingError::UnsupportedSetup))
    ));
}

#[test]
fn native_folding_geometry_is_verified_and_graded_from_the_header() {
    use miden_prover::default_vm_params;
    use miden_verifier::NativeLimits;

    let program = Assembler::default()
        .assemble_program("folding", "begin push.1 drop end")
        .unwrap()
        .unwrap_program();
    for (arity, cap) in [(1, 6), (3, 7)] {
        let mut protocol = default_vm_params();
        protocol.log_folding_arity = arity;
        protocol.log_final_degree = cap;
        let WitnessOutput { claim, witness, .. } = Processor::new(&program)
            .record_witness()
            .run_sync(&mut DefaultHost::default())
            .unwrap();
        let proof = Prover::new().with_vm_params(protocol).unwrap().prove(witness).unwrap();
        let verifier = Verifier::new().with_stark_policy(StarkPolicy::shared(
            VerifierLimits::Native(NativeLimits::default()),
            SecurityRequirement::Conjectured(90),
        ));
        let outcome = verifier.verify(&claim, &proof).unwrap();
        let verified = outcome.vm_security_parameters();
        assert_eq!(verified.protocol(), &protocol);
        assert_eq!(verified.log_capacity(), 16);
        assert!(verified.proven_security_level() > 0);
        assert!(
            RecursiveVerifierInputs::for_request(CURRENT_VM_VERIFIER_ROOT, &proof, &claim).is_err()
        );
        let mut changed = proof.vm().clone();
        let mut bytes = changed.proof.bytes().to_vec();
        bytes[3] = 2;
        changed.proof = StarkProof::new(bytes, HashFunction::Eidos);
        assert!(
            verifier
                .verify(&claim, &ExecutionProof::new(changed, PrecompileStatus::Empty))
                .is_err()
        );
    }
}
