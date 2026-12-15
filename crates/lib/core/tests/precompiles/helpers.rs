use miden_assembly::{Assembler, Linkage};
use miden_core::{Felt, deferred::TRUE_DIGEST, program::MIN_STACK_DEPTH};
use miden_core_lib::CoreLibrary;
use miden_processor::{
    ContextId, DefaultHost, ExecutionError, ExecutionOutput, Processor, StackInputs,
};

pub use crate::helpers::assert_precompile_witness_round_trips;

pub type U32x8 = [u32; 8];

pub const TRUNCATE_STACK_TO_OUTPUT_PROC: &str = "
@locals(4)
proc truncate_stack_to_output
     loc_storew_be.0 dropw movupw.3
    sdepth neq.16
    while.true
        dropw movupw.3
        sdepth neq.16
    end
    loc_loadw_be.0
end
";

pub fn run_precompile_program(source: &str) -> Result<ExecutionOutput, ExecutionError> {
    run_precompile_program_with_stack(source, &[])
}

pub fn run_precompile_program_with_stack(
    source: &str,
    stack: &[Felt],
) -> Result<ExecutionOutput, ExecutionError> {
    let stack_inputs = StackInputs::new(stack).expect("invalid precompile test stack inputs");
    let core_lib = CoreLibrary::default();
    let mut assembler = Assembler::default();
    assembler
        .link_package(core_lib.package(), Linkage::Dynamic)
        .expect("failed to link core library package");
    let program = assembler
        .assemble_program("precompile_test", source)
        .expect("failed to assemble precompile test program")
        .unwrap_program();

    let mut host = DefaultHost::default()
        .with_library(&core_lib)
        .expect("failed to load CoreLibrary into the host");

    let output = Processor::new(&program)
        .with_stack_inputs(stack_inputs)
        .execute()
        .prepare()
        .expect("processor construction")
        .run_sync(&mut host);

    if let Ok(output) = &output {
        assert!(output.advice.stack().is_empty(), "precompile wrappers must consume advice");
    }

    output
}

/// The SHA3-512 wrapper and the ML-KEM claim graph both start with the same FIPS 202
/// operation. Check that the prover rejects that entry before reaching any SHAKE256 claims.
pub fn assert_sha3_512_unsupported(witness: miden_core::deferred::PrecompileWitness) {
    use miden_core::deferred::PrecompileWitnessEntry;
    use miden_precompiles::fips202::Fips202Request;
    use miden_precompiles_stark::prover::{
        HashFunction, PrecompileProvingError, SessionInputError, WitnessLocation, prove_precompiles,
    };

    let Some(PrecompileWitnessEntry::Data { frame, .. }) = witness.entries().first() else {
        panic!("expected the SHA3-512 claim as the first witness entry");
    };
    assert!(matches!(
        Fips202Request::from_frame(*frame),
        Some(Fips202Request::Sha3_512 { .. })
    ));

    let err = prove_precompiles(vec![witness], HashFunction::Eidos)
        .expect_err("the precompile STARK has no SHA3-512 AIR");
    assert!(
        matches!(
            err,
            PrecompileProvingError::Input(SessionInputError::Invalid {
                location: WitnessLocation::Entry { witness: 0, entry: 1 },
                reason: "deferred operation is not supported by the precompile STARK",
            })
        ),
        "{err:?}"
    );
}

#[test]
fn log_deferred_wrapper_consumes_digest_and_preserves_tail() {
    let tail = [
        Felt::new_unchecked(9),
        Felt::new_unchecked(10),
        Felt::new_unchecked(11),
        Felt::new_unchecked(12),
        Felt::new_unchecked(13),
        Felt::new_unchecked(14),
        Felt::new_unchecked(15),
        Felt::new_unchecked(16),
        Felt::new_unchecked(17),
        Felt::new_unchecked(18),
        Felt::new_unchecked(19),
        Felt::new_unchecked(20),
    ];
    let stack = TRUE_DIGEST.as_elements().iter().copied().chain(tail).collect::<Vec<_>>();
    let source = "begin exec.::miden::core::precompiles::log_deferred end";

    let output = run_precompile_program_with_stack(source, &stack)
        .expect("log_deferred wrapper should accept TRUE_DIGEST");

    assert_eq!(read_stack_felts(&output, tail.len()), tail);
    assert!(output.precompile_witness.is_some(), "log_deferred leaves a precompile witness");
    assert_ne!(output.precompile_root(), TRUE_DIGEST);
    assert_precompile_witness_round_trips(&output);
}

pub fn expect_precompile_trap(source: &str) -> ExecutionError {
    run_precompile_program(source).expect_err("expected precompile program to trap")
}

pub fn expect_precompile_trap_with_stack(
    source: &str,
) -> (ExecutionError, [Felt; MIN_STACK_DEPTH]) {
    let core_lib = CoreLibrary::default();
    let mut assembler = Assembler::default();
    assembler
        .link_package(core_lib.package(), Linkage::Dynamic)
        .expect("failed to link core library package");
    let program = assembler
        .assemble_program("precompile_test", source)
        .expect("failed to assemble precompile test program")
        .unwrap_program();

    let mut host = DefaultHost::default()
        .with_library(&core_lib)
        .expect("failed to load CoreLibrary into the host");
    let mut session =
        Processor::new(&program).execute().start().expect("precompile session starts");
    let error = session
        .run_until_halt_sync(&mut host)
        .expect_err("expected precompile program to trap");
    let stack = core::array::from_fn(|index| session.state().get_stack_item(index));
    (error, stack)
}

pub fn read_stack_felts(output: &ExecutionOutput, len: usize) -> Vec<Felt> {
    (0..len).map(|i| output.stack.get_element(i).expect("stack element")).collect()
}

pub fn read_memory_felts(output: &ExecutionOutput, ptr: u32, len: usize) -> Vec<Felt> {
    (0..len as u32)
        .map(|i| {
            output
                .memory
                .read_element(ContextId::root(), Felt::from_u32(ptr + i))
                .expect("memory element")
        })
        .collect()
}

pub fn assert_stack_u32x8(output: &ExecutionOutput, expected: U32x8) {
    assert_eq!(read_stack_u32x8(output), expected);
}

pub fn assert_memory_u32x8(output: &ExecutionOutput, ptr: u32, expected: U32x8) {
    assert_eq!(read_memory_u32x8(output, ptr), expected);
}

pub fn masm_store_felts(felts: &[Felt], base_addr: u32) -> String {
    felts
        .iter()
        .enumerate()
        .map(|(i, felt)| {
            format!("push.{} push.{} mem_store", felt.as_canonical_u64(), base_addr + i as u32)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn masm_store_u32x8(limbs: U32x8, base_addr: u32) -> String {
    let limbs = limbs.map(Felt::from_u32);
    masm_store_felts(&limbs, base_addr)
}

pub fn masm_push_u32x8(limbs: U32x8) -> String {
    let limbs = limbs.map(Felt::from_u32);
    format!("push.{}", felt_list(&limbs))
}

fn read_stack_u32x8(output: &ExecutionOutput) -> U32x8 {
    felts_to_u32x8(read_stack_felts(output, 8))
}

fn read_memory_u32x8(output: &ExecutionOutput, ptr: u32) -> U32x8 {
    felts_to_u32x8(read_memory_felts(output, ptr, 8))
}

fn felts_to_u32x8(felts: Vec<Felt>) -> U32x8 {
    core::array::from_fn(|i| {
        felts[i].as_canonical_u64().try_into().expect("u32x8 limb must fit in u32")
    })
}

fn felt_list(felts: &[Felt]) -> String {
    felts
        .iter()
        .rev()
        .map(|felt| felt.as_canonical_u64().to_string())
        .collect::<Vec<_>>()
        .join(".")
}
