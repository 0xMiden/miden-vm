extern crate alloc;

/// Instantiates a test with Miden core library included.
#[macro_export]
macro_rules! build_test {
    ($source:expr $(, $tail:expr)* $(,)?) => {{
        let core_lib = miden_core_lib::CoreLibrary::default();
        let source = $source;
        miden_utils_testing::build_test_by_mode!(false, source $(, $tail)*)
            .with_library(core_lib.package())
            .with_event_handlers(core_lib.handlers())
    }}
}

/// Instantiates a test in debug mode with Miden core library included.
#[macro_export]
macro_rules! build_debug_test {
    ($source:expr $(, $tail:expr)* $(,)?) => {{
        let core_lib = miden_core_lib::CoreLibrary::default();
        let source = $source;
        miden_utils_testing::build_test_by_mode!(true, source $(, $tail)*)
            .with_library(core_lib.package())
            .with_event_handlers(core_lib.handlers())
    }}
}

/// Asserts that executing the test fails with a FailedAssertion.
#[macro_export]
macro_rules! expect_assert_error_message {
    ($test:expr $(,)?) => {
        ::miden_utils_testing::expect_exec_error_matches!(
            $test,
            ::miden_processor::ProcessorError::Operation(
                ::miden_processor::operation::OperationError::FailedAssertion {
                    ..
                }
            )
        );
    };
    ($test:expr, $min_len:expr $(,)?) => {
        ::miden_utils_testing::expect_exec_error_matches!(
            $test,
            ::miden_processor::ProcessorError::Operation(
                ::miden_processor::operation::OperationError::FailedAssertion {
                    err_msg,
                    ..
                }
            )
            if err_msg.as_deref().map(|msg| msg.len() > $min_len).unwrap_or(false)
        );
    };
    ($test:expr, contains $needle:expr $(,)?) => {
        ::miden_utils_testing::expect_exec_error_matches!(
            $test,
            ::miden_processor::ProcessorError::Operation(
                ::miden_processor::operation::OperationError::FailedAssertion {
                    err_msg,
                    ..
                }
            )
            if err_msg
                .as_deref()
                .map(|msg| msg.len() > 5 && msg.contains($needle))
                .unwrap_or(false)
        );
    };
}

#[macro_export]
macro_rules! expect_assert_error_code_from_msg {
    ($test:expr, $msg:expr $(,)?) => {
        ::miden_utils_testing::expect_exec_error_matches!(
            $test,
            ::miden_processor::ProcessorError::Operation(
                ::miden_processor::operation::OperationError::FailedAssertion {
                    err_code,
                    err_msg,
                }
            )
            if err_code == ::miden_core::mast::error_code_from_msg($msg) && err_msg.is_none()
        );
    };
}

#[test]
fn core_library_does_not_export_fri_preprocess_test_helper() {
    use miden_core_lib::CoreLibrary;

    let core_lib = CoreLibrary::default();
    let package = core_lib.package();

    assert!(
        package
            .get_procedure_root_by_path("::miden::core::pcs::fri::frie2f4::preprocess")
            .is_none(),
        "FRI preprocess helper must not be exported by corelib",
    );
}

#[test]
fn core_library_exports_crypto_wrappers() {
    use miden_core_lib::CoreLibrary;

    let core_lib = CoreLibrary::default();
    let package = core_lib.package();

    for path in [
        "::miden::core::crypto::hashes::keccak256::hash_bytes",
        "::miden::core::crypto::hashes::keccak256::hash",
        "::miden::core::crypto::hashes::keccak256::merge",
        "::miden::core::crypto::dsa::ecdsa_k256_keccak::verify",
        "::miden::core::crypto::dsa::ecdsa_k256_keccak::verify_bytes",
        "::miden::core::crypto::dsa::ecdsa_k256_keccak::recover",
        "::miden::core::crypto::dsa::ecdsa_k256_keccak::recover_bytes",
    ] {
        assert!(
            package.get_procedure_root_by_path(path).is_some(),
            "{path} must be exported by corelib",
        );
    }
}

#[test]
fn core_library_exports_eidos_streaming_api() {
    use miden_core_lib::CoreLibrary;

    let core_lib = CoreLibrary::default();
    let package = core_lib.package();
    let module = "::miden::core::crypto::hashes::eidos";

    for procedure in [
        "init_chaining_word",
        "init_chaining_word_in_domain",
        "init_with_chaining_word",
        "init",
        "init_in_domain",
        "compress",
        "digest",
        "copy_digest",
        "absorb_double_words_from_memory",
        "prepare_hasher_state",
        "hash_elements_with_state",
        "hash_elements",
        "hash_elements_in_domain",
        "pad_and_hash_elements",
    ] {
        let path = format!("{module}::{procedure}");
        assert!(
            package.get_procedure_root_by_path(path.as_str()).is_some(),
            "{path} must be exported by corelib",
        );
    }

    for procedure in ["init_no_padding", "hash_elements_with_domain"] {
        let path = format!("{module}::{procedure}");
        assert!(
            package.get_procedure_root_by_path(path.as_str()).is_none(),
            "{path} must not be exported by corelib",
        );
    }
}

#[test]
fn core_packages_do_not_block_sibling_miden_namespaces() {
    use std::sync::Arc;

    use miden_assembly::{
        Assembler, DefaultSourceManager, Linkage,
        ast::{Module, ModuleKind},
    };
    use miden_core_lib::CoreLibrary;

    let source_manager = Arc::new(DefaultSourceManager::default());
    let protocol_utils = Module::parser(Some(ModuleKind::Library))
        .parse_str(
            None,
            "namespace miden::protocol_utils\npub proc identity push.0 drop end",
            source_manager.clone(),
        )
        .expect("protocol utility module should parse");

    let mut assembler = Assembler::new(source_manager);
    assembler
        .link_package(CoreLibrary::default().package(), Linkage::Dynamic)
        .expect("official Miden packages should link");

    assembler
        .assemble_library("miden-protocol-utils", protocol_utils, None::<Box<Module>>)
        .expect("official packages must not claim the parent of miden::protocol_utils");
}

#[test]
fn precompile_semantic_api_is_available_from_precompiles_crate() {
    let _ = miden_precompiles::registry();
    let _ = miden_precompiles::UintPrecompile::domain();
}

#[test]
fn core_library_load_registers_required_handlers() {
    use miden_core_lib::{
        CoreLibrary,
        handlers::{
            aead_eidos::AEAD_EIDOS_DECRYPT_EVENT_NAME,
            ecdsa_k256_keccak::ECDSA_K256_KECCAK_RECOVER_EVENT_NAME,
            ecdsa_p256_sha256::ECDSA_P256_SHA256_RECOVER_EVENT_NAME,
            precompiles::{
                keccak256::KECCAK256_DIGEST_EVENT_NAME, sha256::SHA256_DIGEST_EVENT_NAME,
                uint_field_inv::UINT_FIELD_INV_EVENT_NAME,
            },
        },
    };
    use miden_processor::{BaseHost, DefaultHost};

    let core_lib = CoreLibrary::default();
    let mut host = DefaultHost::default();
    host.load_library(&core_lib).expect("failed to load core library");

    for event in [
        AEAD_EIDOS_DECRYPT_EVENT_NAME,
        KECCAK256_DIGEST_EVENT_NAME,
        UINT_FIELD_INV_EVENT_NAME,
        ECDSA_K256_KECCAK_RECOVER_EVENT_NAME,
        SHA256_DIGEST_EVENT_NAME,
        ECDSA_P256_SHA256_RECOVER_EVENT_NAME,
    ] {
        assert_eq!(host.resolve_event(event.to_event_id()), Some(&event));
    }
}

mod collections;
mod crypto;
mod helpers;
mod mast_forest_merge;
mod math;
mod mem;
mod pcs;
mod precompiles;
mod stark_asserts;
mod support;
mod sys;
mod word;

mod stark;

// The Fast ABI passes descriptors by pointer and digests by value.
#[test]
fn verifier_signatures_match_operand_stack_layout() {
    use miden_assembly::ast::types::Type;
    use miden_core_lib::CoreLibrary;
    use miden_mast_package::PackageExport;

    let core_lib = CoreLibrary::default();
    let package = core_lib.package();
    for (path, inputs, outputs) in [
        ("::miden::core::stark::verifier::verify", 20, 0),
        ("::miden::core::stark::security_descriptor::commit", 1, 4),
        ("::miden::core::stark::security_descriptor::open", 5, 0),
        ("::miden::core::stark::security::compute_conjectured_security_level", 4, 1),
        ("::miden::core::stark::security::compute_proven_security_level", 4, 1),
        ("::miden::core::sys::vm::verify_proof", 4, 8),
        ("::miden::core::sys::pvm::verify_proof", 4, 4),
    ] {
        let Some(PackageExport::Procedure(export)) = package.manifest.get_export(path) else {
            panic!("missing procedure: {path}");
        };
        let signature = export.signature.as_ref().expect("typed procedure");
        assert_eq!(
            signature.params.iter().map(Type::size_in_felts).sum::<usize>(),
            inputs,
            "{path} inputs"
        );
        assert_eq!(
            signature.results.iter().map(Type::size_in_felts).sum::<usize>(),
            outputs,
            "{path} outputs"
        );
    }

    // The exported type layout uses bytes. MASM addresses and the transcript count felts.
    let check_record = |name: &str, felts: usize, fields: &[(&str, u32)]| {
        let path = format!("::miden::core::stark::types::{name}");
        let Some(PackageExport::Type(export)) = package.manifest.get_export(path.as_str()) else {
            panic!("missing type: {path}");
        };
        let Type::Struct(record) = &export.ty else {
            panic!("expected struct: {path}");
        };
        assert_eq!(export.ty.min_alignment(), 32, "{path}");
        assert_eq!(export.ty.size_in_felts(), felts, "{path}");
        let record = record.get();
        assert_eq!(record.len(), fields.len(), "{path}");
        for (field, &(name, offset)) in record.fields().iter().zip(fields) {
            assert_eq!(field.name.as_deref(), Some(name), "{path}");
            assert_eq!(field.offset, offset * 4, "{path}.{name}");
            if !matches!(name, "params" | "schedule_and_slack") {
                assert_eq!(field.ty, Type::U32, "{path}.{name}");
            }
        }
        record
    };
    let params = check_record(
        "ProofParameters",
        24,
        &[
            ("num_queries", 0),
            ("query_pow_bits", 1),
            ("deep_pow_bits", 2),
            ("folding_pow_bits", 3),
            ("log_blowup", 4),
            ("log_final_degree", 5),
            ("folding_arity", 6),
            ("explicit_schedule", 7),
            ("auxiliary_pow_bits", 8),
            ("composition_pow_bits", 9),
            ("ood_pow_bits", 10),
            ("schedule_len", 11),
            ("schedule_and_slack", 12),
        ],
    );
    let Type::Array(tail) = &params.get(12).ty else {
        panic!("expected a schedule and slack array");
    };
    assert_eq!(tail.len(), 12);
    assert_eq!(tail.element_type(), &Type::U32);
    let descriptor = check_record(
        "SecurityDescriptor",
        32,
        &[
            ("params", 0),
            ("num_composed_constraints", 24),
            ("max_constraint_degree", 25),
            ("num_deep_terms", 26),
            ("max_message_width", 27),
            ("num_lookup_boundary_terms", 28),
            ("lookup_fractions_per_row", 29),
            ("log_max_height", 30),
            ("layout", 31),
        ],
    );
    let Type::Struct(embedded) = &descriptor.get(0).ty else {
        panic!("expected embedded proof parameters");
    };
    assert_eq!(embedded.get(), params);

    let Some(PackageExport::Type(export)) = package
        .manifest
        .get_export("::miden::core::crypto::dsa::falcon512_eidos::StoredCoefficient")
    else {
        panic!("missing coefficient memory type");
    };
    assert_eq!(
        export.ty.size_in_bytes(),
        4,
        "coefficient buffers advance one felt per coefficient"
    );
    assert_eq!(export.ty.min_alignment(), 4);
}
