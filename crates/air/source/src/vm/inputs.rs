//! VM public inputs, their wire encoding, and statement-input layout.

use alloc::{vec, vec::Vec};

use miden_core::{
    Felt, WORD_SIZE, Word,
    deferred::DeferredRoot,
    program::{MIN_STACK_DEPTH, ProgramInfo, StackInputs, StackOutputs},
    serde::{ByteReader, ByteWriter, Deserializable, DeserializationError, Serializable},
    utils::ToElements,
};

use super::MidenAir;
#[cfg(feature = "arbitrary")]
mod arbitrary;

// PUBLIC INPUTS
// ================================================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(feature = "arbitrary", test),
    miden_test_serialization_macros::serialization_test
)]
pub struct PublicInputs {
    program_info: ProgramInfo,
    stack_inputs: StackInputs,
    stack_outputs: StackOutputs,
    deferred_root: DeferredRoot,
}

impl PublicInputs {
    /// Creates a new instance of `PublicInputs` from program information, stack inputs and outputs,
    /// and the final deferred root.
    pub fn new(
        program_info: ProgramInfo,
        stack_inputs: StackInputs,
        stack_outputs: StackOutputs,
        deferred_root: DeferredRoot,
    ) -> Self {
        Self {
            program_info,
            stack_inputs,
            stack_outputs,
            deferred_root,
        }
    }

    pub fn stack_inputs(&self) -> StackInputs {
        self.stack_inputs
    }

    pub fn stack_outputs(&self) -> StackOutputs {
        self.stack_outputs
    }

    pub fn program_info(&self) -> ProgramInfo {
        self.program_info.clone()
    }

    /// Returns the final deferred root.
    pub fn deferred_root(&self) -> DeferredRoot {
        self.deferred_root
    }

    /// Returns the canonical commitment to the kernel of the verified statement: the value the
    /// recursive verifier observes into the transcript in place of the raw kernel-procedure
    /// digest list. See
    /// [`KernelDescriptor::commitment`](miden_core::program::KernelDescriptor::commitment).
    pub fn kernel_commitment(&self) -> Word {
        self.program_info.kernel_commitment()
    }

    /// Returns the indexed public values for Core (stack I/O) and Chiplets (final root),
    /// followed by the statement inputs (program hash and kernel procedure digests).
    pub fn to_air_inputs(&self) -> (Vec<(usize, Vec<Felt>)>, Vec<Felt>) {
        let mut stack = Vec::with_capacity(NUM_CORE_PUBLIC_VALUES);
        stack.extend_from_slice(self.stack_inputs.as_ref());
        stack.extend_from_slice(self.stack_outputs.as_ref());
        let air_inputs = vec![
            (MidenAir::CORE.instance_index(), stack),
            (MidenAir::CHIPLETS.instance_index(), self.deferred_root.as_elements().to_vec()),
        ];

        let kernel_felts = Word::words_as_elements(self.program_info.kernel_procedures());
        let mut aux_inputs = Vec::with_capacity(AUX_KERNEL_DIGESTS + kernel_felts.len());
        aux_inputs.extend_from_slice(self.program_info.program_hash().as_elements());
        aux_inputs.extend_from_slice(kernel_felts);

        (air_inputs, aux_inputs)
    }

    /// Converts public inputs into a vector of field elements (Felt) in the canonical order:
    /// - program info elements (including kernel procedure hashes)
    /// - stack inputs
    /// - stack outputs
    /// - final deferred root
    pub fn to_elements(&self) -> Vec<Felt> {
        let mut result = self.program_info.to_elements();
        result.extend_from_slice(self.stack_inputs.as_ref());
        result.extend_from_slice(self.stack_outputs.as_ref());
        result.extend_from_slice(self.deferred_root.as_ref());
        result
    }
}

// SERIALIZATION
// ================================================================================================

impl Serializable for PublicInputs {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        self.program_info.write_into(target);
        self.stack_inputs.write_into(target);
        self.stack_outputs.write_into(target);
        self.deferred_root.write_into(target);
    }
}

impl Deserializable for PublicInputs {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let program_info = ProgramInfo::read_from(source)?;
        let stack_inputs = StackInputs::read_from(source)?;
        let stack_outputs = StackOutputs::read_from(source)?;
        let deferred_root = DeferredRoot::read_from(source)?;

        Ok(PublicInputs {
            program_info,
            stack_inputs,
            stack_outputs,
            deferred_root,
        })
    }
}

// PROCESSOR AIR
// ================================================================================================

/// Core reads the initial and final operand stacks.
pub const NUM_CORE_PUBLIC_VALUES: usize = 2 * MIN_STACK_DEPTH;
/// Chiplets binds the final deferred root at the start of the reverse-ordered log.
pub const NUM_CHIPLETS_PUBLIC_VALUES: usize = WORD_SIZE;
/// Total number of public values in the VM constraint evaluation.
pub const NUM_PUBLIC_VALUES: usize = NUM_CORE_PUBLIC_VALUES + NUM_CHIPLETS_PUBLIC_VALUES;

// Statement inputs used by observation and external lookup closure.
pub(super) const AUX_PROGRAM_HASH: usize = 0;
pub(super) const AUX_KERNEL_DIGESTS: usize = WORD_SIZE;
