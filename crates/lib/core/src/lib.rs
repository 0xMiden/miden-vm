#![no_std]

#[cfg(feature = "std")]
extern crate std;

#[cfg(any(feature = "constraints-tools", all(test, feature = "std")))]
pub mod constraints_regen;
pub mod dsa;
pub mod ecdh;
pub mod handlers;

extern crate alloc;

use alloc::{sync::Arc, vec, vec::Vec};

use miden_core::{Word, events::EventName, mast::MastForest};
use miden_mast_package::Package;
use miden_processor::{HostLibrary, event::EventHandler};
use miden_utils_sync::LazyLock;

use crate::handlers::{
    aead_eidos::{AEAD_EIDOS_DECRYPT_EVENT_NAME, handle_aead_eidos_decrypt},
    debug::default_debug_handlers,
    ecdsa_k256_keccak::{ECDSA_K256_KECCAK_RECOVER_EVENT_NAME, handle_ecdsa_k256_keccak_recover},
    ecdsa_p256_sha256::{ECDSA_P256_SHA256_RECOVER_EVENT_NAME, handle_ecdsa_p256_sha256_recover},
    falcon_div::{FALCON_DIV_EVENT_NAME, handle_falcon_div},
    precompiles::{
        ed25519::{ED25519_DECOMPRESS_EVENT_NAME, handle_ed25519_decompress},
        fips202::{SHAKE256_EVENT_NAME, handle_shake256},
        keccak256::{KECCAK256_DIGEST_EVENT_NAME, handle_keccak256_digest},
        sha256::{SHA256_DIGEST_EVENT_NAME, handle_sha256_digest},
        sha512::{SHA512_DIGEST_EVENT_NAME, handle_sha512_digest},
        uint_field_inv::{UINT_FIELD_INV_EVENT_NAME, handle_uint_field_inv},
    },
    readonly::readonly_noop_handlers,
    security::{OPEN_PROFILE_EVENT_NAME, handle_open_profile},
    smt_peek::{SMT_PEEK_EVENT_NAME, handle_smt_peek},
    sorted_array::{
        LOWERBOUND_ARRAY_EVENT_NAME, LOWERBOUND_KEY_VALUE_EVENT_NAME, handle_lowerbound_array,
        handle_lowerbound_key_value,
    },
    u64_div::{U64_DIV_EVENT_NAME, handle_u64_div},
    u128_div::{U128_DIV_EVENT_NAME, handle_u128_div},
    u256_div::{U256_DIV_EVENT_NAME, handle_u256_div},
};

/// Event emitted by `sys::pvm::request_proof` to request an asynchronously supplied PVM proof
/// package. The PVM verifier root is at stack positions 1 through 4 and the deferred root is at
/// positions 5 through 8.
///
/// Emitting the event does not authenticate the root. The calling program must establish it before
/// making the request and must verify the returned PVM proof against the unchanged value.
///
/// The core library does not register a default handler. Hosts that support on-demand settlement
/// should handle this event and return advice-map and Merkle-store mutations containing a package
/// keyed by `proof_request_key(pvm_verifier_root, deferred_root)`. The procedure fetches that
/// package after the handler returns.
pub const PVM_PROOF_REQUEST_EVENT_NAME: EventName =
    EventName::new("miden::core::sys::pvm::request_proof");

// CORE LIBRARY
// ================================================================================================

/// The Miden core library, providing a set of optimized procedures for Miden programs.
///
/// This library wraps the `miden-core` [`Package`].
///
/// When the core library is dynamically linked during assembly time, procedures can be called from
/// any Miden program and are serialized as 32 bytes, reducing the amount of code that needs to be
/// shared between parties for proving and verifying program execution.
///
/// # Contents
///
/// The core library provides several categories of functionality:
///
/// - **Cryptographic primitives**: Eidos, Blake3, SHA-256, Falcon signature verification, and
///   stable core facades for bundled deferred precompiles under `::miden::core::*`.
/// - **Mathematical operations**: Division operations for u64, u128, and u256.
/// - **Data structures**: Sparse Merkle Tree operations, Merkle Mountain Range (MMR), and sorted
///   array utilities with lower-bound search capabilities.
/// - **Memory operations**: Efficient hashing and "un-hashing" of large amounts of data.
///
/// # Usage
///
/// The core library is typically used with the assembler to enable core library procedures
/// in compiled programs:
///
/// ```rust,ignore
/// use miden_assembly::{Assembler, Linkage};
/// use miden_core_lib::CoreLibrary;
///
/// let core_lib = CoreLibrary::default();
/// let mut assembler = Assembler::new(source_manager);
/// assembler.link_package(core_lib.package(), Linkage::Dynamic).unwrap();
/// ```
///
/// For program execution, you'll also need to register the event handlers:
///
/// ```rust,ignore
/// # let core_lib = CoreLibrary::default();
/// let handlers = core_lib.handlers();
/// // Register handlers with your host...
/// ```
///
/// Stack and memory print-style debug handlers are registered with stdout writers by default.
/// These handlers can print private values if a program moves witness data onto the operand stack
/// or into memory. Privacy-sensitive hosts should replace or unregister these handlers. Advice
/// debug handlers can expose witness data directly, so hosts must opt into those explicitly.
///
/// [`Package`]: miden_mast_package::Package
#[derive(Clone)]
pub struct CoreLibrary {
    package: Arc<Package>,
}

impl From<&CoreLibrary> for HostLibrary {
    fn from(core_lib: &CoreLibrary) -> Self {
        Self {
            handlers: core_lib.handlers(),
            ..HostLibrary::from(core_lib.package.clone())
        }
    }
}

impl CoreLibrary {
    /// Serialized representation of the Miden `core` package.
    pub const SERIALIZED: &'static [u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/assets/miden-core.masp"));

    /// Returns a reference to the [MastForest] used to execute the core library
    pub fn mast_forest(&self) -> &Arc<MastForest> {
        self.package.mast_forest()
    }

    /// Returns the `miden-core` package.
    pub fn package(&self) -> Arc<Package> {
        Arc::clone(&self.package)
    }

    /// Returns the MAST root of `sys::vm::verify_proof`, the verifier identity under
    /// which recursive proofs are content-addressed.
    ///
    /// Operators pass this root when registering a proof package in the advice map
    /// (`RecursiveVerifierInputs::for_request`). A consumer derives the identical value
    /// in-VM with `procref` — a procedure's root is intrinsic to its own MAST — so the two sides
    /// agree without a shared constant; consumers key their proof fetches by this root.
    pub fn vm_recursive_verifier_root(&self) -> Word {
        self.package
            .get_procedure_root_by_path("::miden::core::sys::vm::verify_proof")
            .expect("vm::verify_proof is exported from the core library")
    }

    /// Returns the MAST root of `sys::pvm::verify_proof` — the verifier identity under which PVM
    /// proof packages are content-addressed.
    ///
    /// A host passes this root to the PVM advice builder when registering a package. A consumer
    /// derives the same root in-VM with `procref`, avoiding a duplicated constant.
    pub fn pvm_recursive_verifier_root(&self) -> Word {
        self.package
            .get_procedure_root_by_path("::miden::core::sys::pvm::verify_proof")
            .expect("pvm::verify_proof is exported from the core library")
    }

    /// Returns the MAST root of the common recursive conjectured security estimator.
    ///
    /// The MVM and PVM verifiers return relation-specific descriptors consumed by this one
    /// procedure. Its root does not encode an acceptance threshold; each consumer compares the
    /// returned level with its own threshold. The estimator does not verify proofs or authenticate
    /// descriptors assembled by the caller.
    pub fn conjectured_security_estimator_root(&self) -> Word {
        self.package
            .get_procedure_root_by_path(
                "::miden::core::stark::security::compute_conjectured_security_level",
            )
            .expect("the conjectured security estimator is exported from the core library")
    }

    /// Returns the MAST root of the common recursive proven security estimator.
    ///
    /// Like the conjectured estimator, it encodes no acceptance threshold and does not
    /// authenticate caller-assembled descriptors.
    pub fn proven_security_estimator_root(&self) -> Word {
        self.package
            .get_procedure_root_by_path(
                "::miden::core::stark::security::compute_proven_security_level",
            )
            .expect("the proven security estimator is exported from the core library")
    }

    /// Returns the MAST root of the finite Johnson/DKT estimator. Callers must supply a
    /// verified descriptor and enforce their own minimum on the returned level in bits.
    pub fn finite_security_estimator_root(&self) -> Word {
        self.package
            .get_procedure_root_by_path(
                "::miden::core::stark::security::compute_finite_security_level",
            )
            .expect("the finite security estimator is exported from the core library")
    }

    /// Returns the default event handlers required by the core library.
    ///
    /// Configure host support for the [EcGFp5/Eidos sealing events](crate::handlers::ecgfp5_eidos)
    /// separately.
    ///
    /// Stack and memory print-style debug handlers write to stdout by default. These handlers can
    /// print private values if a program moves witness data onto the operand stack or into memory.
    /// Hosts can replace those handlers to route output to a UI, log, no-op handler, or other sink.
    /// Advice debug handlers can expose witness data directly, so hosts must opt into those
    /// explicitly by extending this handler set with
    /// [`crate::handlers::debug::advice_debug_handlers`].
    pub fn handlers(&self) -> Vec<(EventName, Arc<dyn EventHandler>)> {
        let mut handlers: Vec<(EventName, Arc<dyn EventHandler>)> = vec![
            (AEAD_EIDOS_DECRYPT_EVENT_NAME, Arc::new(handle_aead_eidos_decrypt)),
            (OPEN_PROFILE_EVENT_NAME, Arc::new(handle_open_profile)),
            (SMT_PEEK_EVENT_NAME, Arc::new(handle_smt_peek)),
            (U64_DIV_EVENT_NAME, Arc::new(handle_u64_div)),
            (U128_DIV_EVENT_NAME, Arc::new(handle_u128_div)),
            (U256_DIV_EVENT_NAME, Arc::new(handle_u256_div)),
            (FALCON_DIV_EVENT_NAME, Arc::new(handle_falcon_div)),
            (LOWERBOUND_ARRAY_EVENT_NAME, Arc::new(handle_lowerbound_array)),
            (LOWERBOUND_KEY_VALUE_EVENT_NAME, Arc::new(handle_lowerbound_key_value)),
            (ECDSA_K256_KECCAK_RECOVER_EVENT_NAME, Arc::new(handle_ecdsa_k256_keccak_recover)),
            (ECDSA_P256_SHA256_RECOVER_EVENT_NAME, Arc::new(handle_ecdsa_p256_sha256_recover)),
            (SHAKE256_EVENT_NAME, Arc::new(handle_shake256)),
            (KECCAK256_DIGEST_EVENT_NAME, Arc::new(handle_keccak256_digest)),
            (SHA512_DIGEST_EVENT_NAME, Arc::new(handle_sha512_digest)),
            (SHA256_DIGEST_EVENT_NAME, Arc::new(handle_sha256_digest)),
            (ED25519_DECOMPRESS_EVENT_NAME, Arc::new(handle_ed25519_decompress)),
            (UINT_FIELD_INV_EVENT_NAME, Arc::new(handle_uint_field_inv)),
        ];
        handlers.extend(default_debug_handlers());
        handlers.extend(readonly_noop_handlers());
        handlers
    }
}

impl Default for CoreLibrary {
    fn default() -> Self {
        static CORELIB: LazyLock<CoreLibrary> = LazyLock::new(|| {
            let package = Arc::new(
                Package::read_from_bytes_trusted(CoreLibrary::SERIALIZED)
                    .expect("failed to read core package!"),
            );

            CoreLibrary { package }
        });
        CORELIB.clone()
    }
}

/// Returns the MAST root of the common recursive conjectured security estimator.
pub fn conjectured_security_estimator_root() -> Word {
    CoreLibrary::default().conjectured_security_estimator_root()
}

/// Returns the MAST root of the common recursive proven security estimator.
pub fn proven_security_estimator_root() -> Word {
    CoreLibrary::default().proven_security_estimator_root()
}

/// Returns the MAST root of the recursive finite Johnson/DKT estimator.
pub fn finite_security_estimator_root() -> Word {
    CoreLibrary::default().finite_security_estimator_root()
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use miden_verifier::Verifier;

    use super::*;

    fn core_package_versions_match(
        crate_version: &miden_mast_package::Version,
        package_version: &miden_mast_package::Version,
    ) -> bool {
        if !crate_version.pre.is_empty() || !package_version.pre.is_empty() {
            crate_version == package_version
        } else {
            (crate_version.major, crate_version.minor)
                == (package_version.major, package_version.minor)
        }
    }

    #[test]
    fn core_package_version_matches_crate_release_line() {
        let core_lib = CoreLibrary::default();
        let package_version = &core_lib.package.version;
        let crate_version = env!("CARGO_PKG_VERSION")
            .parse::<miden_mast_package::Version>()
            .expect("crate version should be a valid package version");

        assert!(
            core_package_versions_match(&crate_version, package_version),
            "embedded package {} version {} does not match the miden-core-lib crate version {}",
            core_lib.package.name,
            package_version,
            crate_version,
        );
    }

    #[test]
    fn core_package_version_policy() {
        for (crate_version, package_version, expected) in [
            ("0.36.4", "0.36.3", true),
            ("1.0.1", "1.0.0", true),
            ("1.0.0", "1.0.1", true),
            ("1.0.0-rc.0", "1.0.0-rc.0", true),
            ("1.0.0-rc.0", "1.0.0-rc.1", false),
            ("1.0.0-rc.0", "1.0.1-rc.0", false),
            ("1.0.1-rc.0", "1.0.0-rc.0", false),
            ("1.0.0-rc.0", "1.0.0", false),
            ("1.0.0", "1.0.0-rc.0", false),
            ("1.0.0", "1.1.0", false),
            ("1.0.0", "2.0.0", false),
        ] {
            let crate_version = crate_version.parse().unwrap();
            let package_version = package_version.parse().unwrap();
            assert_eq!(
                core_package_versions_match(&crate_version, &package_version),
                expected,
                "crate {crate_version}, package {package_version}",
            );
        }
    }

    #[test]
    fn core_package_debug_info_is_readable_with_standard_limits() {
        let core_lib = CoreLibrary::default();
        let debug_info = core_lib
            .package()
            .debug_info()
            .expect("embedded core library debug info must satisfy standard decode limits")
            .expect("embedded core library should contain debug info");

        assert!(!debug_info.functions().is_empty());
        assert!(!debug_info.nodes().is_empty());
    }

    #[cfg(feature = "std")]
    #[test]
    fn core_package_release_profile_trims_paths() {
        let mut registry = miden_package_registry::InMemoryPackageRegistry::default();
        let project = miden_assembly::Assembler::default()
            .for_project_at_path(
                concat!(env!("CARGO_MANIFEST_DIR"), "/asm/miden-project.toml"),
                &mut registry,
            )
            .expect("core library manifest should load");
        let release = project.project().get_profile("release").unwrap();

        assert!(release.should_emit_debug_info());
        assert!(release.should_trim_paths(), "core release profile must trim source paths");
    }

    #[cfg(feature = "std")]
    #[test]
    fn core_package_debug_paths_are_portable() {
        let core_lib = CoreLibrary::default();
        let debug_info = core_lib
            .package()
            .debug_info()
            .expect("embedded core library debug info should decode")
            .expect("embedded core library should contain debug info");

        let build_dir = env!("CARGO_MANIFEST_DIR").as_bytes();
        assert!(
            !CoreLibrary::SERIALIZED
                .windows(build_dir.len())
                .any(|window| window == build_dir),
            "embedded core package contains the build directory"
        );

        assert!(!debug_info.files().is_empty());
        for file in debug_info.files() {
            let path = debug_info.get_string(file.path_idx).expect("source path should exist");
            assert!(
                std::path::Path::new(path.as_ref()).is_relative(),
                "embedded core package contains an absolute source path: {path}"
            );
        }
    }

    #[test]
    fn exported_procedures_have_type_signatures() {
        use miden_mast_package::PackageExport;

        let core_lib = CoreLibrary::default();
        let missing: Vec<_> = core_lib
            .package()
            .manifest
            .exports()
            .filter_map(|export| match export {
                PackageExport::Procedure(procedure) if procedure.signature.is_none() => {
                    Some(procedure.path.clone())
                },
                _ => None,
            })
            .collect();

        assert!(missing.is_empty(), "procedures without binding signatures: {missing:?}");
    }

    #[test]
    fn test_compile() {
        let core_lib = CoreLibrary::default();
        let exists = core_lib
            .package
            .get_procedure_root_by_path("::miden::core::math::u64::overflowing_add")
            .is_some();

        assert!(exists);
    }

    /// The pinned roots are MAST digests. An assert message is not part of a digest, so this test
    /// does not see a changed message; the tests that match messages do.
    #[test]
    fn proof_compatibility_roots_match_the_embedded_core_library() {
        let core_lib = CoreLibrary::default();
        let compatibility = Verifier::proof_compatibility();

        assert_eq!(
            compatibility.vm_verifier_roots().last(),
            Some(&core_lib.vm_recursive_verifier_root()),
        );
        assert_eq!(
            compatibility.pvm_verifier_roots().last(),
            Some(&core_lib.pvm_recursive_verifier_root()),
        );
    }
}
