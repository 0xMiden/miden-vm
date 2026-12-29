//! Integration tests for the public proving lifecycle and recursive-verifier regressions.

use alloc::sync::Arc;

use miden_assembly::{Assembler, DefaultSourceManager, Linkage};
use miden_core::{
    Felt, program::ExecutionClaim, proof::ExecutionProof, utils::bytes_to_packed_u32_elements,
};
use miden_core_lib::CoreLibrary;
use miden_utils_testing::{
    PrimeField64, recursive_verifier::generate_request_inputs, stack_inputs_from_ints,
};
use miden_vm::{
    DefaultHost, HashFunction, Processor, Prover, StackInputs, VerificationOutcome, Verifier,
    WitnessOutput,
};

/// Applies the integration tests' policy to all STARK components in a verification outcome.
fn minimum_conjectured_security_level(outcome: &VerificationOutcome) -> u32 {
    let vm_security_level = outcome.vm_security_parameters().conjectured_security_level();
    outcome
        .precompile_security_parameters()
        .map_or(vm_security_level, |precompile_parameters| {
            vm_security_level.min(precompile_parameters.conjectured_security_level())
        })
}

fn masm_push_felts(felts: &[Felt]) -> String {
    felts
        .iter()
        .rev()
        .map(|felt| format!("push.{}", felt.as_canonical_u64()))
        .collect::<Vec<_>>()
        .join(" ")
}

fn assert_prove_verify(
    source: &str,
    hash_fn: HashFunction,
    hash_name: &str,
    print_stack_outputs: bool,
    verify_recursively: bool,
) {
    let program = Assembler::default()
        .assemble_program("program", source)
        .unwrap()
        .unwrap_program();
    let stack_inputs = stack_inputs_from_ints([0, 1]);
    let mut host =
        DefaultHost::default().with_source_manager(Arc::new(DefaultSourceManager::default()));
    println!("Proving with {hash_name}...");
    let prover = Prover::new().with_hash_fn(hash_fn);
    let WitnessOutput { claim, witness, .. } = Processor::new(&program)
        .with_stack_inputs(stack_inputs)
        .record_witness()
        .run_sync(&mut host)
        .expect("execution failed");
    assert_eq!(claim.to_program_info(), program.to_info());
    assert_eq!(claim.stack_inputs(), &stack_inputs);
    let proof = prover.prove_full(witness).expect("Proving failed");

    println!("Proof generated successfully!");
    if print_stack_outputs {
        println!("Stack outputs: {:?}", claim.stack_outputs());
    }

    if verify_recursively {
        assert_recursive_verify(&claim, &proof);
    }

    println!("Verifying proof...");
    let outcome = Verifier::new().verify(&claim, &proof).expect("Verification failed");
    assert!(outcome.is_complete());

    println!(
        "Verification successful! Security level: {}",
        minimum_conjectured_security_level(&outcome)
    );
}

fn assert_recursive_verify(claim: &ExecutionClaim, proof: &ExecutionProof) {
    let verifier_root = CoreLibrary::default().vm_recursive_verifier_root();
    let verifier_inputs = generate_request_inputs(verifier_root, proof, claim)
        .expect("recursive verifier request construction failed");

    let source = "
        use miden::core::sys
        use miden::core::sys::vm

        begin
            # Initial stack: [CLAIM_COMMITMENT].
            dupw
            procref.vm::verify_proof exec.sys::build_proof_request_key
            adv.push_mapval dropw
            exec.vm::verify_proof
            # => [security_descriptor, D]
            exec.sys::truncate_stack
        end
    ";

    let mut test = crate::build_test!(
        source,
        &verifier_inputs.initial_stack(),
        &verifier_inputs.advice_stack(),
        verifier_inputs.store,
        verifier_inputs.advice_map
    );
    test.libraries.push(CoreLibrary::default().package());
    test.execute().expect("recursive verifier execution failed");
}

#[test]
fn test_clear_deferred_prove_verify() {
    // Exercise proof plumbing for the unsafe opcode. A production kernel epilogue must
    // recursively verify the top stack root before executing clear_deferred.
    assert_prove_verify(
        "begin
            padw log_deferred dropw
            adv.push_deferred_root padw adv_loadw
            clear_deferred dropw
        end",
        HashFunction::Eidos,
        "Eidos",
        false,
        false,
    );
}

#[test]
fn test_all_hash_functions_prove_verify() {
    let source = "
        begin
            repeat.149
                swap dup.1 add
            end
        end
    ";

    // The direct verifier accepts every supported proof hasher. The recursive MASM verifier is
    // Eidos-only and is exercised separately below.
    for (hash_fn, hash_name) in [
        (HashFunction::Blake3_256, "Blake3_256"),
        (HashFunction::Keccak, "Keccak"),
        (HashFunction::Eidos, "Eidos"),
    ] {
        assert_prove_verify(source, hash_fn, hash_name, false, false);
    }
}

#[test]
fn test_u32div_prove_verify() {
    // Together, these divisions exercise both quotient limbs, both limbs of the remainder and its
    // bound, and replay of more than one U32DIV range-check batch.
    let source = "
        begin
            push.3866705 push.524299 u32divmod drop drop
            push.196612 push.3 u32divmod drop drop
        end
    ";
    assert_prove_verify(source, HashFunction::Eidos, "Eidos", false, true);
}

#[test]
fn test_exp_lowerings_prove_verify() {
    let exponent = Felt::ORDER_U64 - 1;
    let source = format!(
        "
        begin
            push.3 push.5 exp eq.243 assert
            push.3 exp.{exponent} eq.1 assert
        end
    "
    );
    assert_prove_verify(&source, HashFunction::Eidos, "Eidos", false, true);
}

#[test]
fn test_keccak_precompile_wrapper_prove_verify_final() {
    let core_lib = CoreLibrary::default();
    let input: Vec<u8> = (0u8..32).collect();
    let input = masm_push_felts(&bytes_to_packed_u32_elements(&input));
    let source = format!(
        "
        begin
            {input}
            exec.::miden::core::crypto::hashes::keccak256::hash
            dropw dropw
        end
        "
    );
    let program = Assembler::default()
        .with_package(core_lib.package(), Linkage::Dynamic)
        .expect("failed to link core library")
        .assemble_program("keccak_precompile_wrapper_test", &source)
        .expect("failed to assemble Keccak precompile wrapper test")
        .unwrap_program();
    let mut host = DefaultHost::default()
        .with_library(&core_lib)
        .expect("failed to load CoreLibrary into the host");

    let WitnessOutput { claim, witness, .. } = Processor::new(&program)
        .record_witness()
        .run_sync(&mut host)
        .expect("failed to execute Keccak precompile program");
    let proof = Prover::new()
        .prove_full(witness)
        .expect("failed to prove Keccak precompile execution");
    assert_eq!(claim.to_program_info(), program.to_info());
    assert_eq!(claim.stack_inputs(), &StackInputs::default());

    assert!(matches!(proof.precompile(), miden_vm::PrecompileStatus::Proven(_)));
    let outcome = Verifier::new().verify(&claim, &proof).expect("Verification failed");
    assert!(outcome.is_complete());
    assert_eq!(outcome.outstanding_precompile_root(), None);
}

/// Equal-heights regression: tiny program where every AIR lands at MIN_TRACE_LEN.
/// Catches mistakes in the MASM `air_order` reconstruction's tie-break rule.
#[test]
fn test_equal_heights_recursive() {
    let source = "
        begin
            push.1 drop
        end
    ";
    assert_prove_verify(source, HashFunction::Eidos, "Eidos", false, true);
}

/// Hash-heavy program where chiplets grow beyond the core trace. Regression for per-AIR-height
/// boundary handling on the sliced core trace.
#[test]
fn test_hash_heavy_divergent_heights() {
    let source = "
        begin
            padw padw padw
            repeat.20
                compress
            end
            dropw dropw dropw
        end
    ";
    assert_prove_verify(source, HashFunction::Eidos, "Eidos", false, false);
}

/// Exercises the MASM recursive verifier when the Eidos compression AIR is taller than
/// the core trace.
#[test]
fn test_hash_heavy_divergent_heights_recursive() {
    let source = "
        begin
            padw padw padw
            repeat.20
                compress
            end
            dropw dropw dropw
        end
    ";
    assert_prove_verify(source, HashFunction::Eidos, "Eidos", false, true);
}

/// Regression for phase alignment in the shared bitwise/AEAD stream trace region. The ordinary
/// `u32and` executes first, but the stream entry must still begin on a period-8 boundary.
#[test]
fn test_mixed_u32and_crypto_stream_prove_verify() {
    let source = "
        begin
            push.1 push.1 u32and drop
            padw push.100 mem_storew_le dropw
            padw push.104 mem_storew_le dropw
            push.1 push.0 push.200 push.100 padw
            crypto_stream
            dropw dropw
        end
    ";
    assert_prove_verify(source, HashFunction::Eidos, "Eidos", false, false);
}

/// A precompile request produces deferred material: the outer statement binds a non-TRUE
/// deferred root and the default prover attaches a STARK-backed deferred proof. The MASM
/// recursive verifier must consume that non-trivial deferred root end to end.
#[test]
fn test_eidos_recursive_verify_with_precompile_requests() {
    // One keccak256 chunk hashed through the precompile wrapper registers a deferred claim.
    const IN_PTR: u32 = 128;
    const OUT_PTR: u32 = 256;
    const CHUNK_BYTES: u32 = 32;

    let stores = (0..8_u32)
        .map(|i| format!("push.{} push.{} mem_store", i + 1, IN_PTR + i))
        .collect::<Vec<_>>()
        .join("\n            ");
    let source = format!(
        "
        begin
            {stores}
            push.{OUT_PTR}
            push.{CHUNK_BYTES}
            push.{IN_PTR}
            exec.::miden::core::precompiles::hashes::keccak256::hash_1_chunk_mem
        end
        "
    );

    let core_lib = CoreLibrary::default();
    let mut assembler = Assembler::default();
    assembler
        .link_package(core_lib.package(), Linkage::Dynamic)
        .expect("failed to link core library package");
    let program = assembler
        .assemble_program("program", source.as_str())
        .expect("failed to assemble keccak precompile fixture")
        .unwrap_program();

    let mut host = DefaultHost::default()
        .with_library(&core_lib)
        .expect("failed to load core library into the host");
    let WitnessOutput { claim, witness, .. } = Processor::new(&program)
        .record_witness()
        .run_sync(&mut host)
        .expect("execution failed");
    let proof = Prover::new()
        .with_hash_fn(HashFunction::Eidos)
        .prove_full(witness)
        .expect("Proving failed");
    assert_eq!(claim.to_program_info(), program.to_info());
    assert_eq!(claim.stack_inputs(), &StackInputs::default());

    // The precompile request left non-trivial deferred material behind.
    assert!(matches!(proof.precompile(), miden_vm::PrecompileStatus::Proven(_)));
    assert_ne!(proof.vm().precompile_root, miden_core::deferred::TRUE_DIGEST);

    assert_recursive_verify(&claim, &proof);

    let outcome = Verifier::new().verify(&claim, &proof).expect("Verification failed");
    assert!(outcome.is_complete());
}

// PROVER API LIFECYCLE TESTS
// ================================================================================================

mod prover_api_lifecycle {
    use miden_assembly::Assembler;
    use miden_core::{
        Felt, Word, ZERO,
        deferred::{Node, PrecompileWitnessEntry, deferred_chunks_frame},
    };
    use miden_precompiles::{UintDomain, UintPrecompile};
    use miden_vm::{
        DefaultHost, ExecutionClaim, ExecutionOptions, ExecutionProof, ExecutionWitness,
        FoldingGrinding, GrindingSchedule, HashFunction, PcsGrinding, PcsParamsError,
        PrecompileLimits, PrecompileProof, PrecompileStatus, PrecompileWitness, Processor, Program,
        Prover, ProverError, SecurityRequirement, StackInputs, StackOutputs, StarkParameters,
        StarkProof, VerificationError, VerificationOutcome, Verifier, WitnessOutput,
    };

    use super::minimum_conjectured_security_level;

    fn assemble(source: &str) -> Program {
        Assembler::default()
            .assemble_program("program", source)
            .expect("program should compile")
            .unwrap_program()
    }

    fn word_literal(word: Word) -> String {
        format!(
            "[{}, {}, {}, {}]",
            word[0].as_canonical_u64(),
            word[1].as_canonical_u64(),
            word[2].as_canonical_u64(),
            word[3].as_canonical_u64(),
        )
    }

    fn u256_program(value: u64) -> Program {
        let value_frame = UintPrecompile::value_frame(UintDomain::U256);
        let mut value_chunk = [ZERO; 8];
        value_chunk[0] = Felt::new(value).expect("test U256 value is a felt");
        let value_digest = Node::value(value_frame, value_chunk)
            .expect("U256 value node should be valid")
            .digest();
        let equality_cv =
            UintPrecompile::op_frame(UintPrecompile::EQ_OP_ID).initial_chaining_word();

        // This is the inlined equivalent of the core library's U256 `push_*_digest`, `assert_eq`,
        // `precompiles::register_fixed_expr`, and `precompiles::log_deferred` procedures. The
        // processor's built-in registry seeds the constant U256 value nodes used here.
        let source = format!(
            "begin\n\
                 push.{}\n\
                 push.{}\n\
                 push.{}\n\
                 adv.register_deferred\n\
                 movdnw.2\n\
                 compress\n\
                 dropw dropw\n\
                 log_deferred\n\
                 dropw\n\
             end",
            word_literal(value_digest),
            word_literal(value_digest),
            word_literal(equality_cv),
        );

        assemble(&source)
    }

    fn witness_for(program: &Program) -> ExecutionWitness {
        Processor::new(program)
            .record_witness()
            .run_sync(&mut DefaultHost::default())
            .expect("execution should produce a witness")
            .witness
    }

    #[test]
    fn unused_parameters_leave_the_other_stark_at_its_preset() {
        let params = StarkParameters::new(4, 32, GrindingSchedule::NONE).unwrap();
        let verifier = Verifier::new();
        let prover = Prover::new().with_precompile_parameters(params);

        // The same prover can produce a complete VM proof or defer the batch.
        let plain = witness_for(&assemble("begin push.1 drop end"));
        let claim = plain.claim();
        let proof = prover.prove_full(plain).unwrap();
        let outcome = verifier.verify(&claim, &proof).unwrap();
        assert!(outcome.is_complete());
        let vm = outcome.vm_security_parameters().protocol_params;
        assert_eq!((vm.log_blowup, vm.num_queries), (3, 27));

        let witness = witness_for(&u256_program(1));
        let claim = witness.claim();
        let deferred = prover.prove(witness).unwrap();
        let root = verifier
            .verify(&claim, &deferred)
            .unwrap()
            .outstanding_precompile_root()
            .unwrap();
        let PrecompileStatus::Deferred(batch) = deferred.precompile() else {
            panic!("missing deferred batch")
        };
        let proof = Prover::new()
            .with_vm_parameters(params)
            .prove_precompiles(vec![batch.clone()])
            .unwrap();
        let pvm = verifier.verify_precompile(&proof, root).unwrap().protocol_params;
        assert_eq!((pvm.log_blowup, pvm.num_queries), (3, 27));
    }

    /// Check both components at the lower of their levels and one bit above it.
    fn check_parameter_policy(
        prover: Prover,
    ) -> (ExecutionClaim, ExecutionProof, VerificationOutcome) {
        let witness = witness_for(&u256_program(1));
        let claim = witness.claim();
        let proof = prover.prove_full(witness).unwrap();
        let proof = ExecutionProof::read_from_bytes(&proof.to_bytes()).unwrap();
        for verifier in [
            Verifier::new(),
            Verifier::new().with_min_conjectured_security_level_per_stark(0),
            Verifier::new().with_security_requirement(SecurityRequirement::ProvenByAgreement(0)),
            Verifier::new()
                .with_security_requirement(SecurityRequirement::Proven(1))
                .with_security_requirement(SecurityRequirement::Proven(0)),
        ] {
            assert!(matches!(
                verifier.verify(&claim, &proof),
                Err(VerificationError::MissingSecurityRequirement)
            ));
        }

        let outcome = Verifier::new()
            .with_min_conjectured_security_level_per_stark(1)
            .verify(&claim, &proof)
            .unwrap();
        let vm = outcome.vm_security_parameters();
        let pvm = outcome.precompile_security_parameters().unwrap();
        for (requirement, bits) in [
            (
                SecurityRequirement::Proven as fn(u32) -> _,
                vm.proven_security_level().min(pvm.proven_security_level()),
            ),
            (
                SecurityRequirement::ProvenByAgreement,
                vm.finite_security_level().min(pvm.finite_security_level()),
            ),
        ] {
            let verify = |n| {
                Verifier::new().with_security_requirement(requirement(n)).verify(&claim, &proof)
            };
            assert!(bits > 0);
            assert_eq!(verify(bits).unwrap(), outcome);
            assert!(matches!(
                verify(bits + 1),
                Err(VerificationError::InsufficientSecurityLevel { actual, required })
                    if actual == bits && required == bits + 1
            ));
        }
        (claim, proof, outcome)
    }

    #[test]
    fn vm_minimum_applies_with_a_preset_batch() {
        let pcs = PcsGrinding::new(12, FoldingGrinding::uniform(4), 17).unwrap();
        let params = StarkParameters::new(3, 7, GrindingSchedule::from_pcs(pcs)).unwrap();
        let (_, _, outcome) = check_parameter_policy(Prover::new().with_vm_parameters(params));
        let vm = outcome.vm_security_parameters();
        let pvm = outcome.precompile_security_parameters().unwrap();
        assert!(vm.proven_security_level() < pvm.proven_security_level());
        assert!(vm.finite_security_level() < pvm.finite_security_level());
    }

    #[test]
    fn batch_minimum_applies_with_a_preset_vm() {
        // Only the grinding schedule differs from the default.
        let params = StarkParameters::new(3, 27, GrindingSchedule::NONE).unwrap();
        let (claim, proof, outcome) =
            check_parameter_policy(Prover::new().with_precompile_parameters(params));
        let vm = outcome.vm_security_parameters();
        let pvm = outcome.precompile_security_parameters().unwrap();
        assert!(pvm.proven_security_level() < vm.proven_security_level());
        assert!(pvm.finite_security_level() < vm.finite_security_level());

        // A non-default batch must be refused before verifying the VM transcript.
        let (_, mut vm, batch) = proof.into_parts();
        let (mut bytes, hash) = vm.proof.into_parts();
        *bytes.last_mut().unwrap() ^= 1;
        vm.proof = StarkProof::new(bytes, hash);
        let changed = ExecutionProof::new(vm, batch);
        assert!(matches!(
            Verifier::new().verify(&claim, &changed),
            Err(VerificationError::MissingSecurityRequirement)
        ));
        assert!(matches!(
            Verifier::new()
                .with_security_requirement(SecurityRequirement::Proven(1))
                .verify(&claim, &changed),
            Err(VerificationError::StarkVerificationError(..))
        ));
    }

    #[test]
    fn vm_only_and_standalone_batch_proofs_use_their_own_parameters() {
        let vm_schedule = GrindingSchedule::new(1, 0, 0, PcsGrinding::NONE).unwrap();
        let pcs = PcsGrinding::new(2, FoldingGrinding::uniform(1), 3).unwrap();
        let batch_schedule = GrindingSchedule::from_pcs(pcs);
        let prover = Prover::new()
            .with_vm_parameters(StarkParameters::new(4, 32, vm_schedule).unwrap())
            .with_precompile_parameters(StarkParameters::new(3, 31, batch_schedule).unwrap());
        let verifier = Verifier::new().with_security_requirement(SecurityRequirement::Proven(1));

        let witness = witness_for(&assemble("begin push.1 drop end"));
        let claim = witness.claim();
        let proof = prover.prove_full(witness).unwrap();
        let outcome = verifier.verify(&claim, &proof).unwrap();
        assert!(outcome.precompile_security_parameters().is_none());
        let vm = outcome.vm_security_parameters().protocol_params;
        assert_eq!((vm.log_blowup, vm.num_queries, vm.lookup_pow_bits), (4, 32, 1));

        let (vm, batch) = witness_for(&u256_program(1)).into_parts();
        let proof = prover.prove_precompiles(vec![batch.unwrap()]).unwrap();
        let pvm = verifier
            .verify_precompile(&proof, vm.precompile_root())
            .unwrap()
            .protocol_params;
        assert_eq!((pvm.log_blowup, pvm.num_queries, pvm.lookup_pow_bits), (3, 31, 0));
        assert_eq!((pvm.deep_pow_bits, pvm.query_pow_bits), (2, 3));
        assert_eq!(pvm.folding_grinding, FoldingGrinding::uniform(1));
    }

    #[test]
    fn transport_preserves_vm_and_batch_parameters() -> Result<(), PcsParamsError> {
        let folds = FoldingGrinding::per_round(&[2, 0, 1, 2, 3, 0])?;
        let schedule = GrindingSchedule::new(1, 2, 3, PcsGrinding::new(4, folds, 5)?)?;
        let prover = Prover::new()
            .with_vm_parameters(StarkParameters::new(4, 32, schedule).unwrap())
            .with_precompile_parameters(
                StarkParameters::new(5, 14, GrindingSchedule::NONE).unwrap(),
            );
        for hash in [HashFunction::Eidos, HashFunction::Blake3_256, HashFunction::Keccak] {
            let (claim, proof, outcome) = check_parameter_policy(prover.clone().with_hash_fn(hash));
            let vm = outcome.vm_security_parameters();
            let pvm = outcome.precompile_security_parameters().unwrap();
            for parameters in [vm, pvm] {
                assert_eq!(parameters.hash_fn, hash);
                assert!(!parameters.protocol_params.mode.is_blinded());
            }
            assert_eq!((vm.protocol_params.log_blowup, vm.protocol_params.num_queries), (4, 32));
            assert_eq!(vm.protocol_params.folding_grinding, folds);
            assert_eq!((pvm.protocol_params.log_blowup, pvm.protocol_params.num_queries), (5, 14));
            if hash == HashFunction::Eidos {
                super::assert_recursive_verify(&claim, &proof);
            }

            let PrecompileStatus::Proven(batch) = proof.precompile() else {
                panic!("missing batch")
            };
            let root = proof.vm().precompile_root;
            assert!(pvm.proven_security_level() < vm.proven_security_level());
            assert!(pvm.finite_security_level() < vm.finite_security_level());
            assert!(matches!(
                Verifier::new().verify_precompile(batch, root),
                Err(VerificationError::MissingSecurityRequirement)
            ));
            for (requirement, bits) in [
                (SecurityRequirement::Proven as fn(u32) -> _, pvm.proven_security_level()),
                (SecurityRequirement::ProvenByAgreement, pvm.finite_security_level()),
            ] {
                let verify = |n| {
                    Verifier::new()
                        .with_security_requirement(requirement(n))
                        .verify_precompile(batch, root)
                };
                assert_eq!(verify(bits).unwrap(), *pvm);
                assert!(matches!(
                    verify(bits + 1),
                    Err(VerificationError::InsufficientSecurityLevel { actual, .. }) if actual == bits
                ));
            }

            let verifier = Verifier::new()
                .with_security_requirement(SecurityRequirement::ProvenByAgreement(1));
            // Changing a valid difficulty must invalidate the proof even if the policy admits it.
            let (_, mut vm, batch) = proof.into_parts();
            let (mut bytes, hash) = vm.proof.into_parts();
            bytes[3] ^= 1;
            vm.proof = StarkProof::new(bytes, hash);
            let changed = ExecutionProof::new(vm, batch);
            assert!(matches!(
                verifier.verify(&claim, &changed),
                Err(VerificationError::StarkVerificationError(..))
            ));
        }
        Ok(())
    }

    fn assert_execution_security_levels(
        claim: &ExecutionClaim,
        proof: &ExecutionProof,
        expected: &VerificationOutcome,
    ) {
        let actual = minimum_conjectured_security_level(expected);
        for minimum in [None, Some(0), Some(actual - 1), Some(actual), Some(actual + 1)] {
            let verifier = minimum
                .map(|minimum| {
                    Verifier::new().with_min_conjectured_security_level_per_stark(minimum)
                })
                .unwrap_or_default();
            let result = verifier.verify(claim, proof);
            if let Some(required) = minimum.filter(|minimum| *minimum > actual) {
                assert!(matches!(
                    result,
                    Err(VerificationError::InsufficientSecurityLevel { actual: found, required: min })
                        if found == actual && min == required
                ));
            } else {
                // Enforcing a minimum must preserve all authenticated parameters and obligations.
                assert_eq!(result.expect("sufficient security should be accepted"), *expected);
            }
        }
    }

    fn assert_complete(
        program: &Program,
        stack_inputs: StackInputs,
        stack_outputs: StackOutputs,
        proof: &ExecutionProof,
    ) {
        let claim =
            ExecutionClaim::from_program_info(program.to_info(), stack_inputs, stack_outputs);
        let outcome = Verifier::new()
            .verify(&claim, proof)
            .expect("complete execution proof should verify");
        assert_eq!(
            Verifier::new()
                .with_security_requirement(SecurityRequirement::Proven(0))
                .verify(&claim, proof)
                .unwrap(),
            outcome
        );
        assert!(outcome.is_complete());
        assert_eq!(
            outcome.precompile_security_parameters().is_some(),
            matches!(proof.precompile(), PrecompileStatus::Proven(_)),
        );
        assert_eq!(minimum_conjectured_security_level(&outcome), 96);
        assert_eq!(outcome.outstanding_precompile_root(), None);
    }

    #[test]
    fn vm_witness_can_be_proved_directly() {
        let witness = witness_for(&assemble("begin push.1 drop end"));
        let claim = witness.claim();
        let (vm_witness, precompile_witness) = witness.into_parts();
        assert!(precompile_witness.is_none());

        let proof = Prover::new()
            .with_hash_fn(HashFunction::Blake3_256)
            .prove_vm_witness(vm_witness)
            .expect("VM witness should prove directly");

        assert!(matches!(proof.precompile(), PrecompileStatus::Empty));
        let outcome = Verifier::new()
            .verify(&claim, &proof)
            .expect("direct VM witness proof should verify");
        assert!(outcome.is_complete());
    }

    #[test]
    fn direct_vm_witness_proving_rejects_precompile_work() {
        let (vm_witness, precompile_witness) = witness_for(&u256_program(1)).into_parts();
        assert!(precompile_witness.is_some());

        let error = Prover::new()
            .prove_vm_witness(vm_witness)
            .expect_err("VM witness with precompile work should be rejected");

        assert!(matches!(error, ProverError::VmWitnessHasPrecompiles));
    }

    #[test]
    fn complete_witness_proving_with_single_row_fragments() {
        let stack_inputs = StackInputs::default();
        let prover = Prover::new();
        let execution_options = ExecutionOptions::default()
            .with_core_trace_fragment_size(1)
            .expect("one-row trace fragments should be supported");

        for program in [assemble("begin push.1 drop end"), u256_program(1)] {
            let mut host = DefaultHost::default();
            let WitnessOutput { claim, witness, .. } = Processor::new(&program)
                .with_options(execution_options.clone())
                .with_stack_inputs(stack_inputs)
                .record_witness()
                .run_sync(&mut host)
                .expect("witness recording should succeed");
            let outputs = *claim.stack_outputs();
            let proof = prover.prove_full(witness).expect("witness should prove");

            assert_complete(&program, stack_inputs, outputs, &proof);
        }
    }

    #[test]
    fn delegated_and_batched_precompile_proving_composes_across_transport() {
        let prover = Prover::new();
        let witness = witness_for(&u256_program(1));
        let one_claim = witness.claim();
        let one_deferred = prover
            .prove(witness)
            .expect("root-one execution should produce a deferred proof");
        assert!(matches!(one_deferred.precompile(), PrecompileStatus::Deferred(_)));
        let one_root = one_deferred.vm().precompile_root;
        let deferred_outcome = Verifier::new()
            .verify(&one_claim, &one_deferred)
            .expect("deferred VM proof should verify");
        assert_eq!(deferred_outcome.outstanding_precompile_root(), Some(one_root));
        assert!(deferred_outcome.precompile_security_parameters().is_none());
        assert_execution_security_levels(&one_claim, &one_deferred, &deferred_outcome);
        assert!(matches!(
            Verifier::new()
                .with_verification_precompile_limits(PrecompileLimits::new(0))
                .verify(&one_claim, &one_deferred),
            Err(VerificationError::DeferredWitnessPreparation(_))
        ));

        // This unrelated witness would fail evaluation because its final node is data, not TRUE.
        // Reject its root mismatch before reaching that evaluation failure.
        let unrelated_witness = ExecutionProof::new(
            one_deferred.vm().clone(),
            PrecompileStatus::Deferred(
                PrecompileWitness::from_entries(vec![PrecompileWitnessEntry::Data {
                    frame: deferred_chunks_frame(1),
                    chunks: vec![[ZERO; 8]],
                }])
                .expect("data is a structurally valid witness"),
            ),
        );
        assert!(matches!(
            Verifier::new().verify(&one_claim, &unrelated_witness),
            Err(VerificationError::DeferredWitnessRootMismatch)
        ));

        // Insufficient VM security must reject before checking the unrelated witness.
        let actual = deferred_outcome.vm_security_parameters().conjectured_security_level();
        let required = actual + 1;
        assert!(matches!(
            Verifier::new()
                .with_min_conjectured_security_level_per_stark(required)
                .verify(&one_claim, &unrelated_witness),
            Err(VerificationError::InsufficientSecurityLevel { actual: found, required: min })
                if found == actual && min == required
        ));

        let two_witness = witness_for(&u256_program(2));
        let two_claim = two_witness.claim();
        let two_deferred = Prover::new()
            .prove(two_witness)
            .expect("root-two execution should produce a deferred proof");

        let one_encoded = one_deferred.to_bytes();
        let one_transported = ExecutionProof::read_from_bytes(&one_encoded)
            .expect("root-one deferred proof transport should decode without runtime evaluation");
        let two_transported = ExecutionProof::read_from_bytes(&two_deferred.to_bytes())
            .expect("root-two deferred proof transport should decode without runtime evaluation");

        let PrecompileStatus::Deferred(one_precompile) = one_transported.precompile() else {
            panic!("transported root-one proof should remain deferred");
        };
        let PrecompileStatus::Deferred(two_precompile) = two_transported.precompile() else {
            panic!("transported root-two proof should remain deferred");
        };
        assert!(matches!(
            Prover::new()
                .with_verification_precompile_limits(PrecompileLimits::new(0))
                .prove_precompiles(vec![one_precompile.clone()]),
            Err(ProverError::PrecompileProofGeneration(_))
        ));
        let two_root = two_transported.vm().precompile_root;
        let ordered_roots = vec![one_root, two_root, one_root];

        let shared_precompile = Prover::new()
            .with_hash_fn(HashFunction::Eidos)
            .prove_precompiles(vec![
                one_precompile.clone(),
                two_precompile.clone(),
                one_precompile.clone(),
            ])
            .expect("portable precompile witnesses should prove in one batch");
        assert_eq!(shared_precompile.roots, ordered_roots);

        let verifier = Verifier::new();
        let root_one_security_parameters = verifier
            .verify_precompile(&shared_precompile, one_root)
            .expect("shared precompile proof should directly verify root one");
        assert_eq!(root_one_security_parameters.conjectured_security_level(), 96);

        let actual = root_one_security_parameters.conjectured_security_level();
        for required in [0, actual - 1, actual, actual + 1] {
            let result = Verifier::new()
                .with_min_conjectured_security_level_per_stark(required)
                .verify_precompile(&shared_precompile, one_root);
            if required > actual {
                assert!(matches!(
                    result,
                    Err(VerificationError::InsufficientSecurityLevel { actual: found, required: min })
                        if found == actual && min == required
                ));
            } else {
                assert_eq!(
                    result.expect("sufficient precompile security should be accepted"),
                    root_one_security_parameters
                );
            }
        }

        let root_two_security_parameters = verifier
            .verify_precompile(&shared_precompile, two_root)
            .expect("compatible extra roots should directly verify root two");
        assert_eq!(root_two_security_parameters.conjectured_security_level(), 96);

        let mut reordered_precompile = shared_precompile.clone();
        reordered_precompile.roots.swap(0, 1);
        assert!(matches!(
            verifier.verify_precompile(&reordered_precompile, one_root),
            Err(VerificationError::PrecompileStarkVerification(_))
        ));

        let mut missing_duplicate_precompile = shared_precompile.clone();
        missing_duplicate_precompile.roots.remove(2);
        assert!(matches!(
            verifier.verify_precompile(&missing_duplicate_precompile, one_root),
            Err(VerificationError::PrecompileStarkVerification(_))
        ));

        let mutated_vm_root = ExecutionProof::new(
            miden_vm::VmProof {
                proof: one_transported.vm().proof.clone(),
                precompile_root: two_root,
            },
            one_transported.precompile().clone(),
        )
        .complete(shared_precompile.clone())
        .expect("completion should attach a compatible precompile proof");
        assert!(matches!(
            verifier.verify(&one_claim, &mutated_vm_root),
            Err(VerificationError::StarkVerificationError(..))
        ));

        let mut trailing_vm_bytes = one_deferred.vm().proof.bytes().to_vec();
        trailing_vm_bytes.push(0);
        let trailing_vm_proof = ExecutionProof::new(
            miden_vm::VmProof {
                proof: StarkProof::new(trailing_vm_bytes, one_deferred.vm().proof.hash_fn()),
                precompile_root: one_root,
            },
            one_deferred.precompile().clone(),
        );
        assert!(matches!(
            verifier.verify(&one_claim, &trailing_vm_proof),
            Err(VerificationError::StarkVerificationError(..))
        ));

        let invalid_complete = one_transported
            .clone()
            .complete(PrecompileProof {
                proof: StarkProof::new(vec![0, 0], HashFunction::Eidos),
                roots: vec![one_root],
            })
            .expect("completion should only attach the precompile proof");
        let error = Verifier::new()
            .verify(&one_claim, &invalid_complete)
            .expect_err("the verifier should reject an invalid precompile STARK");
        assert!(matches!(error, VerificationError::PrecompileStarkVerification(_)));

        let one_complete = one_transported
            .complete(shared_precompile.clone())
            .expect("shared proof should complete the root-one execution");
        let two_complete = two_transported
            .complete(shared_precompile)
            .expect("shared proof should complete the root-two execution");
        let one_outcome = Verifier::new()
            .verify(&one_claim, &one_complete)
            .expect("completed root-one execution should verify");
        let two_outcome = Verifier::new()
            .verify(&two_claim, &two_complete)
            .expect("completed root-two execution should verify");
        assert!(one_outcome.is_complete());
        assert!(two_outcome.is_complete());
        assert_eq!(
            one_outcome.precompile_security_parameters(),
            Some(&root_one_security_parameters)
        );
        assert_eq!(
            two_outcome.precompile_security_parameters(),
            Some(&root_two_security_parameters)
        );
        assert_eq!(minimum_conjectured_security_level(&one_outcome), 96);
        assert_eq!(minimum_conjectured_security_level(&two_outcome), 96);
        assert_execution_security_levels(&one_claim, &one_complete, &one_outcome);
    }
}

mod execution_witness_serialization {
    use std::sync::Arc;

    use miden_assembly::{Assembler, DefaultSourceManager};
    #[cfg(feature = "arbitrary")]
    use miden_core::Felt;
    use miden_core::{
        Word,
        mast::{
            BasicBlockNodeBuilder, ExternalNodeBuilder, JoinNodeBuilder, MastForest, MastNodeExt,
        },
        operations::Operation,
        serde::Serializable,
    };
    use miden_processor::{DefaultHost, HostLibrary, StackInputs};
    use miden_prover::{GrindingSchedule, HashFunction, Prover, StarkParameters};
    #[cfg(feature = "arbitrary")]
    use miden_utils_testing::proptest::prelude::*;
    use miden_verifier::Verifier;
    use miden_vm::{ExecutionWitness, Processor, Program, WitnessOutput};

    fn default_source_manager_host() -> DefaultHost {
        DefaultHost::default().with_source_manager(Arc::new(DefaultSourceManager::default()))
    }

    fn create_simple_library() -> HostLibrary {
        let mut mast_forest = MastForest::new();
        let swap_block = BasicBlockNodeBuilder::new(vec![Operation::Swap, Operation::Swap])
            .add_to_forest(&mut mast_forest)
            .unwrap();
        mast_forest.make_root(swap_block);
        HostLibrary::from(Arc::new(mast_forest))
    }

    fn external_lib_proc_digest() -> Word {
        let mut forest = MastForest::new();
        let swap_block = BasicBlockNodeBuilder::new(vec![Operation::Swap, Operation::Swap])
            .add_to_forest(&mut forest)
            .unwrap();
        forest.get_node_by_id(swap_block).unwrap().digest()
    }

    fn external_program() -> Program {
        let mut program = MastForest::new();
        let basic_block = BasicBlockNodeBuilder::new(vec![Operation::Pad, Operation::Drop])
            .add_to_forest(&mut program)
            .unwrap();
        let external_node = ExternalNodeBuilder::new(external_lib_proc_digest())
            .add_to_forest(&mut program)
            .unwrap();
        let root = JoinNodeBuilder::new([basic_block, external_node])
            .add_to_forest(&mut program)
            .unwrap();
        program.make_root(root);
        Program::new(Arc::new(program), root)
    }

    fn stack_neutral_program_source(operations: &[u8]) -> String {
        let mut source = String::from("begin push.1 drop");
        for operation in operations {
            source.push_str(match operation {
                0 => " push.1 drop",
                1 => " push.1 push.2 add drop",
                2 => " push.1 dup drop drop",
                _ => " push.1 push.2 swap drop drop",
            });
        }
        source.push_str(" end");
        source
    }

    fn execute_witness(source: &str, stack_inputs: StackInputs) -> ExecutionWitness {
        let program = Assembler::default()
            .assemble_program("program", source)
            .expect("program should compile")
            .unwrap_program();
        let mut host = default_source_manager_host();
        Processor::new(&program)
            .with_stack_inputs(stack_inputs)
            .record_witness()
            .run_sync(&mut host)
            .map(|output| output.witness)
            .expect("execution should produce a witness")
    }

    fn write_execution_witness_fuzz_seed(
        corpus_dir: &std::path::Path,
        name: &str,
        witness: ExecutionWitness,
    ) {
        let bytes = witness.to_bytes();
        ExecutionWitness::read_from_bytes(&bytes)
            .expect("witness seed should pass adversarial byte-slice decoding");
        std::fs::write(corpus_dir.join(name), bytes).expect("witness seed should be writable");
    }

    #[test]
    #[ignore = "generates corpus files rather than asserting behavior"]
    fn generate_execution_witness_fuzz_seeds() {
        let corpus_dir =
            std::path::Path::new("../tools/miden-core-fuzz/corpus/execution_witness_deserialize");
        std::fs::create_dir_all(corpus_dir).expect("fuzz corpus directory should be writable");

        let ordinary =
            execute_witness(&stack_neutral_program_source(&[0, 1, 2, 3]), StackInputs::default());
        write_execution_witness_fuzz_seed(corpus_dir, "ordinary.bin", ordinary);

        let deferred = execute_witness("begin log_deferred end", StackInputs::default());
        write_execution_witness_fuzz_seed(corpus_dir, "deferred.bin", deferred);
    }

    #[cfg(feature = "arbitrary")]
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn proptest_execution_witness_round_trip_preserves_replay(
            inputs in prop::collection::vec(any::<u32>(), 0..=16),
            operations in prop::collection::vec(0_u8..4, 0..=16),
        ) {
            let source = stack_neutral_program_source(&operations);
            let stack = inputs.iter().copied().map(Felt::from_u32).collect::<Vec<_>>();
            let stack_inputs = StackInputs::new(&stack).expect("generated stack should be valid");
            let witness = execute_witness(&source, stack_inputs);

            let expected_claim = witness.claim();
            let witness_bytes = witness.to_bytes();
            let restored = ExecutionWitness::read_from_bytes(&witness_bytes)
                .expect("generated witness should round trip");

            prop_assert_eq!(restored.claim(), expected_claim);
            prop_assert_eq!(restored.to_bytes(), witness_bytes);

            let budget = Prover::new().trace_budget();
            let original_trace = witness.into_parts().0.build_trace(&budget)
                .expect("original witness should build a trace");
            let restored_trace = restored.into_parts().0.build_trace(&budget)
                .expect("deserialized witness should build a trace");
            prop_assert_eq!(restored_trace.public_inputs(), original_trace.public_inputs());
            prop_assert_eq!(restored_trace.trace_len_summary(), original_trace.trace_len_summary());
            prop_assert!(
                restored_trace.into_air_matrices() == original_trace.into_air_matrices(),
                "witness round trip changed the replayed AIR matrices"
            );
        }
    }

    #[test]
    fn test_execution_witness_round_trip_proves_external_library_program() {
        std::thread::Builder::new()
            .name("execution-witness-round-trip".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(execution_witness_round_trip_proves_external_library_program)
            .expect("failed to spawn round-trip test thread")
            .join()
            .expect("round-trip test thread panicked");
    }

    fn execution_witness_round_trip_proves_external_library_program() {
        let program = external_program();
        let mut host = default_source_manager_host();
        host.load_library(create_simple_library())
            .expect("failed to load test library into host");
        let WitnessOutput { claim, witness, .. } = Processor::new(&program)
            .record_witness()
            .run_sync(&mut host)
            .expect("execution should produce a witness");
        let witness_bytes = witness.to_bytes();
        let restored_witness = ExecutionWitness::read_from_bytes(&witness_bytes)
            .expect("execution witness round trip");
        assert_eq!(restored_witness.claim(), claim);
        let proof = Prover::new()
            .prove(restored_witness)
            .expect("restored execution witness should prove");

        let outcome = Verifier::new().verify(&claim, &proof).expect("Verification failed");
        assert!(outcome.is_complete());
    }

    #[test]
    fn test_execution_witness_round_trip_preserves_precompile_witness() {
        std::thread::Builder::new()
            .name("partial-precompile-witness".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(execution_witness_round_trip_preserves_precompile_witness)
            .expect("failed to spawn partial-witness test thread")
            .join()
            .expect("partial-witness test thread panicked");
    }

    fn execution_witness_round_trip_preserves_precompile_witness() {
        let source = "begin log_deferred end";
        let program = Assembler::default()
            .assemble_program("program", source)
            .expect("program should compile")
            .unwrap_program();
        let mut host = default_source_manager_host();
        let witness = Processor::new(&program)
            .record_witness()
            .run_sync(&mut host)
            .map(|output| output.witness)
            .expect("execution should produce a witness");

        let witness_bytes = witness.to_bytes();
        let inspected =
            ExecutionWitness::read_from_bytes(&witness_bytes).expect("witness round trip");
        let (vm, precompile) = inspected.into_parts();
        let expected_deferred_root = vm.precompile_root();
        let precompile = precompile.expect("deferred execution should carry a precompile witness");
        let expected_witness = precompile;

        let proving =
            ExecutionWitness::read_from_bytes(&witness_bytes).expect("witness round trip");
        let proof = Prover::new()
            .prove(proving)
            .expect("portable partial proof should be produced from the restored witness");

        let miden_vm::PrecompileStatus::Deferred(portable) = proof.precompile() else {
            panic!("partial proving should keep the deferred proof portable");
        };
        assert_eq!(portable, &expected_witness);
        let claim = ExecutionWitness::read_from_bytes(&witness_bytes)
            .expect("witness round trip")
            .claim();
        let outcome =
            Verifier::new().verify(&claim, &proof).expect("deferred VM proof should verify");
        assert_eq!(outcome.outstanding_precompile_root(), Some(expected_deferred_root));

        let precompile_proof = Prover::new()
            .with_hash_fn(HashFunction::Blake3_256)
            .with_vm_parameters(StarkParameters::new(4, 32, GrindingSchedule::NONE).unwrap())
            .prove_precompiles(vec![portable.clone()])
            .expect("restored portable witness should prove directly");
        let complete = proof.complete(precompile_proof).expect("matching proof should complete");
        assert!(Verifier::new().verify(&claim, &complete).unwrap().is_complete());
    }
}
