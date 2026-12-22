extern crate alloc;

use alloc::{string::String, vec::Vec};

use miden_assembly::ast::ConstantValue;
use miden_core::{Felt, Word};
use miden_core_lib::CoreLibrary;
use miden_mast_package::PackageExport;
use miden_processor::{
    ContextId, ExecutionError, ExecutionOutput, ProcessorError, operation::OperationError,
};

#[derive(Clone, Copy, Debug)]
pub enum InputError {
    Assertion(&'static str),
    NotU32(u64),
}

impl InputError {
    #[track_caller]
    pub fn check(self, error: ExecutionError) {
        let ProcessorError::Operation(op) = error.kind() else {
            panic!("expected {self:?}, got {error:?}");
        };
        match (self, op) {
            (Self::NotU32(value), OperationError::NotU32Values { values }) => {
                assert_eq!(values.as_slice(), &[Felt::new_unchecked(value)]);
            },
            (
                Self::Assertion(message),
                OperationError::FailedAssertion { err_code, err_msg }
                | OperationError::U32AssertionFailed { err_code, err_msg, .. },
            ) => {
                assert_eq!(*err_code, miden_core::mast::error_code_from_msg(message), "{message}");
                assert!(err_msg.is_none());
            },
            _ => panic!("expected {self:?}, got {error:?}"),
        }
    }
}

/// Returns the value of the public integer constant `name` exported by
/// `miden::core::stark::constants` in the compiled core library.
pub fn stark_constant(name: &str) -> u32 {
    let path = format!("::miden::core::stark::constants::{name}");
    let package = CoreLibrary::default().package();
    let Some(PackageExport::Constant(constant)) = package.manifest.get_export(path.as_str()) else {
        panic!("{path} is not an exported constant");
    };
    let ConstantValue::Int(value) = &constant.value else {
        panic!("{path} is not an integer constant");
    };
    let value = value.inner().as_int();
    u32::try_from(value).unwrap_or_else(|_| panic!("{path} does not fit in u32"))
}

/// Reads an initialized felt from root-context memory.
pub fn read_memory_felt(output: &ExecutionOutput, addr: u32) -> Felt {
    output
        .memory
        .read_element(ContextId::root(), Felt::from_u32(addr))
        .unwrap_or_else(|_| panic!("memory address {addr} was not written"))
}

/// Reads four initialized felts in address order from root-context memory.
pub fn read_memory_word(output: &ExecutionOutput, addr: u32) -> Word {
    Word::new(core::array::from_fn(|i| {
        let addr = addr.checked_add(i as u32).expect("word address overflows u32");
        read_memory_felt(output, addr)
    }))
}

/// Generates MASM code to store field elements sequentially in memory starting at `base_addr`.
pub fn masm_store_felts(felts: &[Felt], base_addr: u32) -> String {
    felts
        .iter()
        .enumerate()
        .map(|(i, felt)| {
            let value = felt.as_canonical_u64();
            let offset = u32::try_from(i).unwrap_or_else(|_| {
                panic!("too many felts to store from base address {base_addr}")
            });
            let addr = base_addr.checked_add(offset).unwrap_or_else(|| {
                panic!("memory address overflow storing felt {i} from base address {base_addr}")
            });
            format!("push.{value} push.{addr} mem_store")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Generates MASM code to push field elements onto the stack while preserving their original order.
pub fn masm_push_felts(felts: &[Felt]) -> String {
    felts
        .iter()
        .rev()
        .map(|felt| format!("push.{}", felt.as_canonical_u64()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Generates one MASM instruction that pushes a word in its original element order.
pub fn masm_push_word(word: &Word) -> String {
    let elements = word
        .iter()
        .rev()
        .map(|felt| felt.as_canonical_u64().to_string())
        .collect::<Vec<_>>()
        .join(".");
    format!("push.{elements}")
}

/// Portable transport preserves the execution's complete precompile obligation.
pub fn assert_precompile_witness_round_trips(output: &ExecutionOutput) {
    use std::sync::Arc;

    use miden_core::{
        deferred::{PrecompileWitness, TRUE_DIGEST},
        serde::{Deserializable, Serializable},
    };

    let decoded =
        Option::<PrecompileWitness>::read_from_bytes(&output.precompile_witness.to_bytes())
            .expect("portable precompile witness must round-trip");
    assert_eq!(decoded, output.precompile_witness);
    let decoded_root = decoded
        .map(|witness| {
            witness
                .prepare(
                    Arc::new(miden_precompiles::registry()),
                    &miden_precompiles::default_verification_precompile_limits(),
                )
                .expect("execution-produced witness must prepare")
                .root()
        })
        .unwrap_or(TRUE_DIGEST);
    assert_eq!(decoded_root, output.precompile_root());
}

/// Reads an explicitly exported caller root and checks its portable graph without a PVM proof.
pub fn assert_exported_manual_root(
    output: &ExecutionOutput,
    root_offset: usize,
) -> miden_core::deferred::PrecompileWitness {
    let root = Word::new(core::array::from_fn(|i| {
        output.stack.get_element(root_offset + i).expect("root element")
    }));
    assert_manual_graph(output, root)
}

/// Decodes a witness value stored in the advice map by `adv.export_deferred_witness`.
pub fn decode_exported_witness(value: &[Felt]) -> miden_core::deferred::PrecompileWitness {
    use miden_core::{
        deferred::PrecompileWitness, serde::Deserializable, utils::packed_u32_elements_to_bytes,
    };

    let byte_len = usize::try_from(value[0].as_canonical_u64()).unwrap();
    let mut bytes = packed_u32_elements_to_bytes(&value[1..]);
    bytes.truncate(byte_len);
    PrecompileWitness::read_from_bytes(&bytes).expect("exported witness must decode")
}

fn assert_manual_graph(
    output: &ExecutionOutput,
    root: Word,
) -> miden_core::deferred::PrecompileWitness {
    use std::sync::Arc;

    use miden_core::deferred::TRUE_DIGEST;

    assert_eq!(output.precompile_root(), TRUE_DIGEST, "manual calls must not log");
    assert!(output.precompile_witness.is_none());
    assert!(output.advice.stack().is_empty());
    let value = output.advice.get_mapped_values(&root).expect("root must be exported");
    let witness = decode_exported_witness(value);
    assert_eq!(
        witness
            .clone()
            .prepare(
                Arc::new(miden_precompiles::registry()),
                &miden_precompiles::default_verification_precompile_limits(),
            )
            .unwrap()
            .root(),
        root
    );
    witness
}

/// Checks a nonzero stack tail beneath a signature call while preserving recovery results.
pub fn signature_source_with_stack_tail(source: &str, procedure: &str) -> String {
    let mut check = String::new();
    // Expose the tail beneath recovery's sixteen result limbs, then restore those results.
    // This scratch area is separate from the message, signature, and Ed25519 scratch fixtures.
    if procedure.starts_with("recover") {
        for ptr in [4096, 4100, 4104, 4108] {
            check.push_str(&format!("push.{ptr} mem_storew_le dropw "));
        }
    }
    check.push_str("push.99.98.97.96 assert_eqw.err=\"signature overwrote stack tail\" ");
    if procedure.starts_with("recover") {
        for ptr in [4108, 4104, 4100, 4096] {
            check.push_str(&format!("padw push.{ptr} mem_loadw_le "));
        }
    }
    let truncate = "exec.::miden::core::sys::truncate_stack";
    source
        .replacen("begin", "begin push.99.98.97.96", 1)
        .replace(truncate, &format!("{check}{truncate}"))
}

/// Exports the operation's root, optionally composing it with an independent caller root.
/// Both paths consume the root-first return while preserving the native result layout.
pub fn manual_signature_source(
    source: &str,
    module: &str,
    procedure: &str,
    composed: bool,
) -> String {
    let start = if composed {
        "begin padw padw exec.::miden::core::precompiles::append_root push.64 mem_storew_le dropw"
    } else {
        "begin"
    };
    let finish = if composed {
        // Save the returned root for comparison, then compose in place without disturbing the
        // ordinary results, including all sixteen recovery limbs.
        "adv.export_deferred_witness push.68 mem_storew_le \
         push.64 exec.::miden::core::precompiles::append_root_ptr \
         padw push.64 mem_loadw_le adv.export_deferred_witness dropw"
    } else {
        "adv.export_deferred_witness dropw"
    };
    source.replacen("begin", start, 1).replace(
        &format!("exec.::miden::core::crypto::dsa::{module}::{procedure}"),
        &format!("exec.::miden::core::crypto::dsa::{module}::{procedure}_with_root {finish}"),
    )
}

pub fn assert_manual_signature_matches_native(
    native: &ExecutionOutput,
    manual: &ExecutionOutput,
    obligations: usize,
    root_ands: usize,
    composed: bool,
) {
    use miden_core::deferred::{DEFERRED_AND_FRAME, Node, PrecompileWitnessEntry, TRUE_DIGEST};

    assert_eq!(manual.advice.map().len(), 1 + usize::from(composed));
    let root = if composed {
        Word::new(core::array::from_fn(|i| read_memory_felt(manual, 68 + i as u32)))
    } else {
        *manual.advice.map().iter().next().unwrap().0
    };
    let witness = assert_manual_graph(manual, root);
    assert_eq!(native.precompile_root(), Node::and(TRUE_DIGEST, root).digest());
    if composed {
        let expected = Node::and(Node::and(TRUE_DIGEST, TRUE_DIGEST).digest(), root).digest();
        let combined = assert_manual_graph(manual, expected);
        assert_eq!(combined.entries().iter().filter(|entry| {
            matches!(entry, PrecompileWitnessEntry::Join { frame, .. } if *frame == DEFERRED_AND_FRAME)
        }).count(), root_ands + 2, "composition must retain both independent subgraphs");
    }
    assert_eq!(native.stack, manual.stack, "ordinary results and tail must match");
    assert_eq!(witness.entries().iter().filter(|entry| {
        matches!(entry, PrecompileWitnessEntry::Join { frame, .. } if *frame == DEFERRED_AND_FRAME)
    }).count(), root_ands, "the returned root must use the expected grouping");
    let uint_eq =
        miden_precompiles::UintPrecompile::op_frame(miden_precompiles::UintPrecompile::EQ_OP_ID);
    let curve_eq =
        miden_precompiles::CurvePrecompile::op_frame(miden_precompiles::CurvePrecompile::EQ_OP_ID);
    assert_eq!(witness.entries().iter().filter(|entry| {
        matches!(entry, PrecompileWitnessEntry::Join { frame, .. } if *frame == uint_eq || *frame == curve_eq)
    }).count(), obligations - 1, "all arithmetic/curve bindings must be present alongside the hash assertion");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masm_store_felts_accepts_last_u32_address() {
        let source = masm_store_felts(&[Felt::new_unchecked(7)], u32::MAX);

        assert_eq!(source, format!("push.7 push.{} mem_store", u32::MAX));
    }

    #[test]
    #[should_panic(
        expected = "memory address overflow storing felt 1 from base address 4294967295"
    )]
    fn masm_store_felts_panics_clearly_on_address_overflow() {
        masm_store_felts(&[Felt::new_unchecked(7), Felt::new_unchecked(11)], u32::MAX);
    }
}
