use std::sync::LazyLock;

use miden_core::{
    Word,
    advice::AdviceInputs,
    program::{Program, StackInputs, StackOutputs},
    serde::Deserializable,
};
use miden_core_lib::CoreLibrary;
use miden_processor::{DefaultHost, ExecutionError, Processor};

use super::MasmVerificationError;

pub(super) fn vm() -> Result<&'static VerifierProgram, MasmVerificationError> {
    static VM: LazyLock<Option<VerifierProgram>> = LazyLock::new(|| {
        VerifierProgram::load(
            include_bytes!(concat!(env!("OUT_DIR"), "/vm.masb")),
            include_bytes!(concat!(env!("OUT_DIR"), "/vm.root")),
            CoreLibrary::vm_recursive_verifier_root,
        )
    });
    VM.as_ref().ok_or(MasmVerificationError::VerifierRootMismatch("VM"))
}

pub(super) fn pvm() -> Result<&'static VerifierProgram, MasmVerificationError> {
    static PVM: LazyLock<Option<VerifierProgram>> = LazyLock::new(|| {
        VerifierProgram::load(
            include_bytes!(concat!(env!("OUT_DIR"), "/pvm.masb")),
            include_bytes!(concat!(env!("OUT_DIR"), "/pvm.root")),
            CoreLibrary::pvm_recursive_verifier_root,
        )
    });
    PVM.as_ref().ok_or(MasmVerificationError::VerifierRootMismatch("PVM"))
}

/// A verifier and the runtime library whose procedure root matches its assembled `procref`.
pub(super) struct VerifierProgram {
    program: Program,
    root: Word,
    library: CoreLibrary,
}

impl VerifierProgram {
    fn load(
        program: &[u8],
        assembled_root: &[u8; Word::SERIALIZED_SIZE],
        verifier_root: fn(&CoreLibrary) -> Word,
    ) -> Option<Self> {
        let library = CoreLibrary::default();
        let root = verifier_root(&library);
        if root.as_bytes() != *assembled_root {
            return None;
        }
        let program = Program::read_from_bytes(program)
            .expect("build script produced a valid verifier program");
        Some(Self { program, root, library })
    }

    pub(super) fn root(&self) -> Word {
        self.root
    }

    pub(super) fn run(
        &self,
        commitment: Word,
        advice: AdviceInputs,
    ) -> Result<StackOutputs, ExecutionError> {
        let stack =
            StackInputs::new(commitment.as_elements()).expect("one word fits the input stack");
        let mut host = DefaultHost::default()
            .with_library(self.library.mast_forest())
            .expect("a MAST forest has no event handlers to register");
        Ok(Processor::new(&self.program)
            .with_stack_inputs(stack)
            .with_advice(advice)
            .execute()
            .run_sync(&mut host)?
            .stack)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_mismatched_runtime_verifier_root() {
        let verifier = VerifierProgram::load(
            include_bytes!(concat!(env!("OUT_DIR"), "/vm.masb")),
            include_bytes!(concat!(env!("OUT_DIR"), "/vm.root")),
            CoreLibrary::pvm_recursive_verifier_root,
        );
        assert!(verifier.is_none());
    }
}
