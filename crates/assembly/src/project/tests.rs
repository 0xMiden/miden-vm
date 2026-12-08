use std::{collections::BTreeSet, path::PathBuf, process::Command, string::String, sync::Arc};

use miden_assembly_syntax::source_file;
use miden_core::operations::Operation;
use miden_package_registry::PackageRegistry;
use tempfile::TempDir;

use super::*;
use crate::{
    ast::DebugVarLocation,
    mast::{BasicBlockNodeBuilder, MastForest, MastNodeExt, MastNodeId},
    package::{
        PackageExport, PackageModule, ProcedureExport, Section, SectionId,
        debug_info::{
            DEBUG_INFO_VERSION, DebugSourceAsmOp, DebugSourceNode, DebugSourceNodeId,
            DebugSourceVar, PackageDebugInfo, PackageDebugInfoBuilder,
        },
    },
    serde::{Deserializable, Serializable, SliceReader},
    testing::{TestContext, TestRegistry},
    utils::{Idx, hash_string_to_word},
};

#[test]
fn builds_library_package_from_project_profiles() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = tempdir.path().join("miden-project.toml");
    write_file(
        &manifest_path,
        r#"[package]
name = "libpkg"
version = "1.2.3"
description = "sample library"

[lib]
path = "lib.masm"
"#,
    );
    write_file(
        &tempdir.path().join("lib.masm"),
        r#"pub proc helper
    push.1
    push.2
    add
end
"#,
    );

    let mut context = TestContext::new();

    let dev = context
        .assemble_library_package(&manifest_path, None)
        .expect("failed to assemble under dev profile");
    assert_eq!(&dev.name, "libpkg");
    assert_eq!(dev.version.to_string(), "1.2.3");
    assert_eq!(dev.description.as_deref(), Some("sample library"));
    assert_eq!(dev.kind, TargetType::Library);
    assert!(
        dev.debug_info()
            .expect("dev package debug info should decode")
            .expect("dev package should contain debug info")
            .nodes()
            .iter()
            .any(|node| !node.asm_ops.is_empty())
    );
    assert!(dev.sections.iter().any(|section| section.id == SectionId::DEBUG_INFO));

    let release = context
        .assemble_library_package(&manifest_path, Some("release"))
        .expect("failed to assemble under release profile");
    assert!(
        release
            .debug_info()
            .expect("release package debug info should decode")
            .is_none()
    );
    assert!(!release.sections.iter().any(|section| section.id == SectionId::DEBUG_INFO));
}

#[test]
fn builds_executable_target_from_shared_source_tree() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = tempdir.path().join("miden-project.toml");
    write_file(
        &manifest_path,
        r#"[package]
name = "app"
version = "1.0.0"

[lib]
path = "library/root.masm"

[[bin]]
name = "primary"
path = "main.masm"

[[bin]]
name = "alternate"
path = "main2.masm"
"#,
    );
    write_file(
        &tempdir.path().join("library/root.masm"),
        r#"pub proc helper
    push.0
end
"#,
    );
    write_file(
        &tempdir.path().join("lib.masm"),
        r#"pub proc helper
    push.1
end
"#,
    );
    write_file(
        &tempdir.path().join("shared.masm"),
        r#"pub proc helper
    push.2
end
"#,
    );
    write_file(
        &tempdir.path().join("main.masm"),
        r#"pub mod lib
pub mod shared

begin
    exec.lib::helper
    exec.shared::helper
end
"#,
    );
    write_file(
        &tempdir.path().join("main2.masm"),
        r#"begin
    push.9
end
"#,
    );

    let mut context = TestContext::new();
    let package = context
        .assemble_executable_package(&manifest_path, Some("primary"), None)
        .expect("executable build should succeed");

    assert_eq!(&package.name, "app:primary");
    assert_eq!(package.kind, TargetType::Executable);
    assert!(package.is_program());
}

#[test]
fn builds_kernel_package_and_supports_kernel_conversion() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = tempdir.path().join("miden-project.toml");
    write_file(
        &manifest_path,
        r#"[package]
name = "kernel-pkg"
version = "1.0.0"

[lib]
kind = "kernel"
path = "kernel.masm"
"#,
    );
    write_file(
        &tempdir.path().join("support.masm"),
        r#"pub proc foo
    caller
end
"#,
    );
    write_file(
        &tempdir.path().join("kernel.masm"),
        r#"pub mod support
pub proc foo
    exec.support::foo
end
"#,
    );

    let mut registry = TestRegistry::default();
    let package = Assembler::default()
        .for_project_at_path(&manifest_path, &mut registry)
        .unwrap()
        .assemble(ProjectTargetSelector::Library, "dev")
        .expect("kernel build should succeed");

    assert_eq!(package.kind, TargetType::Kernel);
    assert!(package.to_kernel_descriptor().is_ok());
}

#[test]
fn emitted_debug_sections_deserialize_from_the_build_assembler_state() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = tempdir.path().join("miden-project.toml");
    write_file(
        &manifest_path,
        r#"[package]
name = "debuggable"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    write_file(
        &tempdir.path().join("lib.masm"),
        r#"pub proc entry
    push.1
    drop
end
"#,
    );

    let mut context = TestContext::new();
    let package = context
        .assemble_library_package(&manifest_path, Some("dev"))
        .expect("debug build should succeed");

    let debug_info = package
        .sections
        .iter()
        .find(|section| section.id == SectionId::DEBUG_INFO)
        .expect("package should contain DEBUG_INFO");

    let mut reader = SliceReader::new(debug_info.data.as_ref());
    let debug_info =
        PackageDebugInfo::read_from(&mut reader).expect("DEBUG_INFO should deserialize");
    assert_eq!(debug_info.version(), DEBUG_INFO_VERSION);
    assert_eq!(debug_info.files().len(), 1);
    assert_eq!(debug_info.functions().len(), 1);
    assert!(!debug_info.nodes().is_empty());
    assert!(!debug_info.roots().is_empty());
    assert!(debug_info.nodes().iter().any(|node| !node.asm_ops.is_empty()));
}

#[test]
fn source_debug_sections_distinguish_same_execution_metadata_occurrences() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = tempdir.path().join("miden-project.toml");
    write_file(
        &manifest_path,
        r#"[package]
name = "source-rows"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    write_file(
        &tempdir.path().join("lib.masm"),
        r#"pub proc alias_a
    push.1
    drop
end

pub proc alias_b
    push.1
    drop
end
"#,
    );

    let mut context = TestContext::new();
    let package = context
        .assemble_library_package(&manifest_path, Some("dev"))
        .expect("debug build should succeed");

    let debug_info = package
        .debug_info()
        .expect("package debug info should decode")
        .expect("package should contain debug info");

    let mut source_nodes_by_exec = BTreeMap::new();
    for (source_idx, source_node) in debug_info.nodes().iter().enumerate() {
        if !source_node.asm_ops.is_empty() {
            source_nodes_by_exec
                .entry(source_node.exec_node)
                .or_insert_with(BTreeSet::<DebugSourceNodeId>::new)
                .insert(DebugSourceNodeId::from(source_idx as u32));
        }
    }

    assert!(
        source_nodes_by_exec.values().any(|source_nodes| source_nodes.len() >= 2),
        "source-keyed asm-op rows should preserve multiple metadata occurrences for one execution node",
    );
}

#[test]
fn source_debug_sections_preserve_compiler_merged_block_ranges() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = tempdir.path().join("miden-project.toml");
    write_file(
        &manifest_path,
        r#"[package]
name = "source-ranges"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    write_file(
        &tempdir.path().join("lib.masm"),
        r#"pub proc entry
    mul
    repeat.5
        add
    end
end
"#,
    );

    let mut context = TestContext::new();
    let package = context
        .assemble_library_package(&manifest_path, Some("dev"))
        .expect("debug build should succeed");

    let debug_info = package
        .debug_info()
        .expect("package debug info should decode")
        .expect("package should contain debug info");

    let exec_with_split_ranges = debug_info
        .nodes()
        .iter()
        .fold(BTreeMap::new(), |mut ranges_by_exec, source_node| {
            if !source_node.asm_ops.is_empty() {
                ranges_by_exec
                    .entry(source_node.exec_node)
                    .or_insert_with(Vec::new)
                    .push((source_node.op_start, source_node.op_end));
            }
            ranges_by_exec
        })
        .into_values()
        .any(|mut ranges| {
            ranges.sort_unstable();
            ranges.contains(&(0, 1)) && ranges.contains(&(1, 2))
        });

    assert!(
        exec_with_split_ranges,
        "compiler-merged basic blocks should keep source nodes with distinct operation ranges",
    );
}

fn debug_bearing_static_package(
    name: &str,
    export: &str,
    context: &str,
    var_name: &str,
    marker_export: Option<(&str, Operation)>,
) -> MastPackage {
    let mut forest = MastForest::new();
    let root = BasicBlockNodeBuilder::new(vec![Operation::Add])
        .add_to_forest(&mut forest)
        .expect("test package block should build");
    forest.make_root(root);
    let digest = forest[root].digest();

    let mut exports = Vec::new();
    let mut module_paths = Vec::new();
    let export_path =
        miden_assembly_syntax::ast::PathBuf::new(export).expect("test export path should parse");
    let export_path = export_path.as_path().to_absolute().unwrap().into_owned();
    let export_path = Arc::from(export_path.into_boxed_path());
    push_export_module_path(&mut module_paths, &export_path);
    if let Some((marker_export, marker_op)) = marker_export {
        let marker_root = BasicBlockNodeBuilder::new(vec![marker_op])
            .add_to_forest(&mut forest)
            .expect("test package marker block should build");
        forest.make_root(marker_root);
        let marker_digest = forest[marker_root].digest();
        let marker_path = miden_assembly_syntax::ast::PathBuf::new(marker_export)
            .expect("test marker export path should parse");
        let marker_path = marker_path.as_path().to_absolute().unwrap().into_owned();
        let marker_path = Arc::from(marker_path.into_boxed_path());
        push_export_module_path(&mut module_paths, &marker_path);
        exports.push(PackageExport::Procedure(ProcedureExport::new(
            marker_path,
            Some(marker_root),
            marker_digest,
            None,
        )));
    }

    let mut debug_info = PackageDebugInfoBuilder::default();
    let context_name_idx = debug_info.add_string(context);
    let op_name_idx = debug_info.add_string("add");
    let name_idx = debug_info.add_string(var_name);
    let source_root = debug_info
        .add_node(DebugSourceNode {
            exec_node: root,
            children: vec![],
            op_start: 0,
            op_end: 1,
            asm_ops: vec![DebugSourceAsmOp::new(0, None, context_name_idx, op_name_idx, 1)],
            debug_vars: vec![DebugSourceVar {
                op_idx: 0,
                name_idx,
                type_id: None,
                arg_idx: None,
                location_idx: None,
                value_location: DebugVarLocation::Stack(0),
            }],
            inline_calls: vec![],
        })
        .expect("test package source node should build");
    debug_info.add_root(source_root);
    let debug_info = debug_info.build();

    let export = ProcedureExport::new(export_path, Some(root), digest, None)
        .with_source_node(Some(source_root));
    exports.insert(0, PackageExport::Procedure(export));

    let modules = module_paths.into_iter().map(|path| PackageModule::new(path, []));
    let mut package = MastPackage::create_with_modules(
        PackageId::from(name),
        "1.0.0".parse().unwrap(),
        TargetType::Library,
        Arc::new(forest),
        exports,
        modules,
        [],
    )
    .expect("test package should be valid");
    package.sections = vec![Section::new(SectionId::DEBUG_INFO, debug_info.to_bytes())];
    package
}

fn push_export_module_path(
    module_paths: &mut Vec<Arc<miden_assembly_syntax::ast::Path>>,
    export_path: &Arc<miden_assembly_syntax::ast::Path>,
) {
    let module_path = export_path.parent().expect("export path should have a module path");
    let module_path: Arc<miden_assembly_syntax::ast::Path> =
        Arc::from(module_path.to_path_buf().into_boxed_path());
    if !module_paths.iter().any(|path| path.as_ref() == module_path.as_ref()) {
        module_paths.push(module_path);
    }
}

#[test]
fn static_linking_keeps_validated_dependency_debug_rows() {
    let tempdir = TempDir::new().unwrap();

    let depa = debug_bearing_static_package(
        "depa",
        "deps::depa::leaf",
        "depa_ctx",
        "depa_var",
        Some(("deps::depa::marker", Operation::Mul)),
    );
    let depa_path = tempdir.path().join("depa.masp");
    depa.write_to_file(&depa_path).unwrap();

    let depb = debug_bearing_static_package(
        "depb",
        "deps::depb::leaf",
        "depb_ctx",
        "depb_var",
        Some(("deps::depb::marker", Operation::Incr)),
    );
    let depb_path = tempdir.path().join("depb.masp");
    depb.write_to_file(&depb_path).unwrap();

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
depa = { path = "../depa.masp", linkage = "static" }
depb = { path = "../depb.masp", linkage = "static" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::deps::depa::leaf
    exec.::deps::depb::leaf
end
"#,
    );

    let mut context = TestContext::new();
    let package = context
        .assemble_library_package(&root_manifest, Some("dev"))
        .expect("root package with static debug deps should build");
    let debug_info = package
        .debug_info()
        .expect("package debug sections should decode")
        .expect("root package should contain debug info");
    let source_for_context = |context_name: &str| {
        debug_info
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, node)| {
                node.asm_ops.len() == 1
                    && node.asm_ops.iter().any(|row| {
                        debug_info.get_string(row.context_name_idx).as_deref() == Some(context_name)
                    })
            })
            .map(|(source_idx, _)| DebugSourceNodeId::from(source_idx as u32))
            .unwrap_or_else(|| panic!("missing asm-op row for {context_name}"))
    };
    let depa_source = source_for_context("depa_ctx");
    let depb_source = source_for_context("depb_ctx");
    assert_ne!(depa_source, depb_source, "static package source occurrences must stay distinct",);

    let depa_exec = debug_info.source_node(depa_source).unwrap().exec_node;
    let depb_exec = debug_info.source_node(depb_source).unwrap().exec_node;
    assert_eq!(
        depa_exec, depb_exec,
        "identical static dependency bodies should dedup to one execution node",
    );
    assert!(debug_info.nodes().iter().any(|node| {
        node.exec_node == depa_exec
            && node
                .asm_ops
                .iter()
                .map(|row| debug_info.get_string(row.context_name_idx).unwrap())
                .eq([Arc::from("depa_ctx"), Arc::from("depb_ctx")])
    }));

    let contexts_for_deduped_exec = [depa_source, depb_source]
        .into_iter()
        .filter(|&source_node| debug_info.source_node(source_node).unwrap().exec_node == depa_exec)
        .map(|source_node| {
            let row = debug_info.first_asm_op_for_source_node(source_node).unwrap();
            debug_info.get_string(row.context_name_idx).unwrap()
        })
        .collect::<Vec<_>>();
    assert!(contexts_for_deduped_exec.iter().any(|context| context.as_ref() == "depa_ctx"));
    assert!(contexts_for_deduped_exec.iter().any(|context| context.as_ref() == "depb_ctx"));

    let vars_at_source_start = |source_node_id| {
        let op_start = debug_info.source_node(source_node_id).unwrap().op_start;
        debug_info
            .debug_vars_for_operation(source_node_id, op_start)
            .map(|row| debug_info.get_string(row.name_idx).unwrap())
            .collect::<Vec<_>>()
    };
    let depa_vars = vars_at_source_start(depa_source);
    let depb_vars = vars_at_source_start(depb_source);
    assert_eq!(depa_vars.len(), 1);
    assert_eq!(depa_vars[0].as_ref(), "depa_var");
    assert_eq!(depb_vars.len(), 1);
    assert_eq!(depb_vars[0].as_ref(), "depb_var");

    let round_tripped = MastPackage::read_from_bytes_trusted(&package.to_bytes())
        .expect("root package should deserialize as trusted");
    let round_tripped_debug_info = round_tripped
        .debug_info()
        .expect("round-tripped debug sections should decode")
        .expect("round-tripped package should contain debug info");
    let depa_asm_op = round_tripped_debug_info.first_asm_op_for_source_node(depa_source).unwrap();
    assert_eq!(
        round_tripped_debug_info.get_string(depa_asm_op.context_name_idx).as_deref(),
        Some("depa_ctx"),
    );
    let depb_vars = {
        let op_start = round_tripped_debug_info.source_node(depb_source).unwrap().op_start;
        round_tripped_debug_info.debug_vars_for_operation(depb_source, op_start)
    }
    .map(|row| round_tripped_debug_info.get_string(row.name_idx).unwrap())
    .collect::<Vec<_>>();
    assert_eq!(depb_vars.len(), 1);
    assert_eq!(depb_vars[0].as_ref(), "depb_var");
}

const TRIM_PATHS_CHILD_OUTPUT: &str = "MIDEN_TRIM_PATHS_TEST_OUTPUT";
const TRIM_PATHS_CHILD_MANIFEST: &str = "MIDEN_TRIM_PATHS_TEST_MANIFEST";
const TRIM_PATHS_CHILD_TEST: &str = "project::tests::trim_paths_package_child";

#[test]
#[ignore = "invoked by trim_paths_rewrites_mast_and_package_debug_paths"]
fn trim_paths_package_child() {
    let (Some(output_path), Some(manifest_path)) = (
        std::env::var_os(TRIM_PATHS_CHILD_OUTPUT),
        std::env::var_os(TRIM_PATHS_CHILD_MANIFEST),
    ) else {
        return;
    };
    let mut context = TestContext::new();
    let package = context
        .assemble_library_package(manifest_path, Some("dev"))
        .expect("trim-paths build should succeed");
    fs::write(output_path, package.to_bytes()).unwrap();
}

#[test]
fn trim_paths_rewrites_mast_and_package_debug_paths() {
    let caller_dir = tempfile::tempdir().unwrap();
    let builds = ["trim-paths-a-", "trim-paths-b-"].map(|prefix| {
        let tempdir = tempfile::Builder::new().prefix(prefix).tempdir().unwrap();
        let project_dir = tempdir.path().join("project");
        let shared_dir = tempdir.path().join("shared");
        let manifest_path = project_dir.join("miden-project.toml");
        write_file(
            &manifest_path,
            r#"[package]
name = "trimmed"
version = "1.0.0"

[lib]
path = "../shared/mod.masm"

[profile.dev]
trim-paths = true
"#,
        );
        write_file(
            &shared_dir.join("mod.masm"),
            r#"pub mod left
pub mod right

pub proc entry
    exec.left::one
    exec.right::two
end
"#,
        );
        write_file(
            &shared_dir.join("left/mod.masm"),
            r#"pub proc one
    push.1
end
"#,
        );
        write_file(
            &shared_dir.join("right/mod.masm"),
            r#"pub proc two
    push.2
end
"#,
        );

        let output_path = tempdir.path().join("package.masp");
        let status = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(TRIM_PATHS_CHILD_TEST)
            .arg("--ignored")
            .env(TRIM_PATHS_CHILD_OUTPUT, &output_path)
            .env(TRIM_PATHS_CHILD_MANIFEST, &manifest_path)
            .current_dir(caller_dir.path())
            .status()
            .unwrap();
        assert!(status.success(), "child package build failed");
        let serialized = fs::read(output_path).unwrap();
        (tempdir, serialized)
    });

    let mut serialized_packages = Vec::new();
    for (tempdir, serialized) in builds {
        let tempdir_prefix = tempdir.path().display().to_string();
        let package = MastPackage::read_from_bytes_trusted(&serialized).unwrap();
        let debug_info = package
            .debug_info()
            .expect("package debug info should decode")
            .expect("package should contain debug info");
        let asm_op_sources = debug_info
            .nodes()
            .iter()
            .flat_map(|node| node.asm_ops.iter())
            .filter_map(|asm_op| {
                let op_name = debug_info
                    .get_string(asm_op.op_name_idx)
                    .expect("assembly operation name should exist");
                if !matches!(op_name.as_ref(), "push.1" | "push.2") {
                    return None;
                }
                let location_idx = asm_op
                    .location_idx
                    .into_option()
                    .expect("fixture push operation should have a source location");
                let location = debug_info
                    .get_location(location_idx)
                    .expect("fixture push operation location should exist");
                Some((op_name.to_string(), PathBuf::from(location.uri.path())))
            })
            .collect::<BTreeSet<_>>();
        let expected_asm_op_sources = [
            (String::from("push.1"), PathBuf::from("..").join("shared/left/mod.masm")),
            (String::from("push.2"), PathBuf::from("..").join("shared/right/mod.masm")),
        ]
        .into_iter()
        .collect::<BTreeSet<_>>();
        assert_eq!(asm_op_sources, expected_asm_op_sources);

        assert!(!debug_info.files().is_empty());
        let file_paths = debug_info
            .files()
            .iter()
            .map(|file| {
                let path =
                    debug_info.get_string(file.path_idx).expect("source file path should exist");
                PathBuf::from(path.as_ref())
            })
            .collect::<BTreeSet<_>>();
        let expected_file_paths = [
            PathBuf::from("..").join("shared/mod.masm"),
            PathBuf::from("..").join("shared/left/mod.masm"),
            PathBuf::from("..").join("shared/right/mod.masm"),
        ]
        .into_iter()
        .collect::<BTreeSet<_>>();
        assert_eq!(file_paths, expected_file_paths);

        assert!(
            !serialized
                .windows(tempdir_prefix.len())
                .any(|window| { window == tempdir_prefix.as_bytes() }),
            "serialized package contains the build directory: {tempdir_prefix}"
        );
        let caller_dir_prefix = caller_dir.path().display().to_string();
        assert!(
            !serialized
                .windows(caller_dir_prefix.len())
                .any(|window| { window == caller_dir_prefix.as_bytes() }),
            "serialized package contains the caller directory: {caller_dir_prefix}"
        );
        serialized_packages.push(serialized);
    }

    assert_eq!(serialized_packages[0], serialized_packages[1]);
}

#[test]
fn static_linking_namespaces_relative_debug_paths_by_package() {
    let tempdir = TempDir::new().unwrap();
    let banana_dir = tempdir.path().join("banana");
    write_file(
        &banana_dir.join("miden-project.toml"),
        r#"[package]
name = "banana"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "fruit::banana"

[profile.dev]
trim-paths = true
"#,
    );
    write_file(
        &banana_dir.join("lib.masm"),
        r#"pub proc one
    push.1
end
"#,
    );

    let basket_dir = tempdir.path().join("basket");
    write_file(
        &basket_dir.join("miden-project.toml"),
        r#"[package]
name = "basket"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "fruit::basket"

[dependencies]
banana = { path = "../banana", linkage = "static" }

[profile.dev]
trim-paths = true
"#,
    );
    write_file(
        &basket_dir.join("lib.masm"),
        r#"pub proc one
    exec.::fruit::banana::one
end
"#,
    );

    let plantain_dir = tempdir.path().join("plantain");
    write_file(
        &plantain_dir.join("miden-project.toml"),
        r#"[package]
name = "plantain"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "fruit::plantain"

[profile.dev]
trim-paths = true
"#,
    );
    write_file(
        &plantain_dir.join("lib.masm"),
        r#"pub proc two
    push.2
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
basket = { path = "../basket", linkage = "static" }
plantain = { path = "../plantain", linkage = "static" }

[profile.dev]
trim-paths = true
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::fruit::basket::one
    exec.::fruit::plantain::two
end
"#,
    );

    let mut context = TestContext::new();
    let package = context
        .assemble_library_package(&root_manifest, Some("dev"))
        .expect("statically linked package should build");
    let debug_info = package
        .debug_info()
        .expect("package debug info should decode")
        .expect("package should contain debug info");
    let asm_op_sources = debug_info
        .nodes()
        .iter()
        .flat_map(|node| node.asm_ops.iter())
        .filter_map(|asm_op| {
            let op_name = debug_info.get_string(asm_op.op_name_idx).unwrap();
            if !matches!(op_name.as_ref(), "push.1" | "push.2") {
                return None;
            }
            let location_idx = asm_op.location_idx.into_option().unwrap();
            let location = debug_info.get_location(location_idx).unwrap();
            Some((op_name.to_string(), location.uri.to_string()))
        })
        .collect::<BTreeSet<_>>();

    assert_eq!(
        asm_op_sources,
        [
            (String::from("push.1"), String::from("miden-pkg://banana/lib.masm")),
            (String::from("push.2"), String::from("miden-pkg://plantain/lib.masm")),
        ]
        .into_iter()
        .collect()
    );
}

#[test]
fn assembles_mixed_dependencies_and_inherits_static_runtime_deps() {
    let tempdir = TempDir::new().unwrap();
    let mut context = TestContext::new();

    let runtime =
        context.assemble_library_package_with_export("runtime", "1.0.0", "deps::runtime::leaf", []);
    let runtime_digest = runtime.dependency_commitment();
    context.registry_mut().add_package(runtime.into());

    let regdep =
        context.assemble_library_package_with_export("regdep", "1.0.0", "deps::regdep::leaf", []);
    let regdep_digest = regdep.dependency_commitment();
    context.registry_mut().add_package(regdep.into());

    let predep =
        context.assemble_library_package_with_export("predep", "1.0.0", "deps::predep::leaf", []);
    let predep_path = tempdir.path().join("predep.masp");
    predep.write_to_file(&predep_path).unwrap();

    let pathdep_dir = tempdir.path().join("pathdep");
    write_file(
        &pathdep_dir.join("miden-project.toml"),
        r#"[package]
name = "pathdep"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::pathdep"

[dependencies]
runtime = "=1.0.0"
"#,
    );
    write_file(
        &pathdep_dir.join("lib.masm"),
        r#"use ::deps::runtime

pub proc call_runtime
    exec.runtime::leaf
end
"#,
    );

    let gitdep_repo = tempdir.path().join("gitdep");
    write_file(
        &gitdep_repo.join("miden-project.toml"),
        r#"[package]
name = "gitdep"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::gitdep"
"#,
    );
    write_file(
        &gitdep_repo.join("lib.masm"),
        r#"pub proc leaf
    push.7
end
"#,
    );
    run_git(&gitdep_repo, &["init", "-b", "main"]);
    run_git(&gitdep_repo, &["config", "user.email", "test@example.com"]);
    run_git(&gitdep_repo, &["config", "user.name", "Test"]);
    run_git(&gitdep_repo, &["config", "commit.gpgsign", "false"]);
    run_git(&gitdep_repo, &["add", "."]);
    run_git(&gitdep_repo, &["commit", "-m", "init"]);

    let root_dir = tempdir.path().join("root");
    write_file(
        &root_dir.join("miden-project.toml"),
        &format!(
            r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
pathdep = {{ path = "../pathdep", linkage = "static" }}
gitdep = {{ git = "{}", branch = "main" }}
regdep = "=1.0.0"
predep = {{ path = "../predep.masp" }}
"#,
            gitdep_repo.display()
        ),
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"use ::deps::pathdep
use ::deps::gitdep

pub proc entry
    exec.pathdep::call_runtime
    exec.gitdep::leaf
end
"#,
    );

    let package = context
        .assemble_library_package(root_dir.join("miden-project.toml"), Some("dev"))
        .expect("mixed dependency build should succeed");

    let dependency_names = package
        .manifest
        .dependencies()
        .map(|dependency| dependency.name.to_string())
        .collect::<Vec<_>>();
    assert_eq!(dependency_names, vec!["gitdep", "predep", "regdep", "runtime"]);
    assert_eq!(
        context.registry().loaded_packages(),
        vec![
            format!("runtime@1.0.0#{runtime_digest}"),
            format!("regdep@1.0.0#{regdep_digest}")
        ]
    );
    let cached_packages = context.registry().cached_packages();
    assert!(cached_packages.iter().any(|entry| entry.starts_with("pathdep@1.0.0#")));
    assert!(cached_packages.iter().any(|entry| entry.starts_with("gitdep@1.0.0#")));
    assert!(cached_packages.iter().any(|entry| entry.starts_with("predep@1.0.0#")));
    assert!(!cached_packages.iter().any(|entry| entry.starts_with("runtime@")));
    assert!(!cached_packages.iter().any(|entry| entry.starts_with("regdep@")));
    assert!(!dependency_names.iter().any(|name| name == "pathdep"));
    assert_eq!(package.kind, TargetType::Library);
    assert_eq!(
        runtime_digest,
        package.manifest.dependencies().find(|d| &d.name == "runtime").unwrap().digest
    );
    assert_eq!(
        package
            .manifest
            .dependencies()
            .find(|d| &d.name == "runtime")
            .unwrap()
            .version
            .to_string(),
        "1.0.0"
    );
    assert!(
        context
            .registry()
            .is_semver_available(&PackageId::from("pathdep"), &"1.0.0".parse().unwrap())
    );
    assert!(
        context
            .registry()
            .is_semver_available(&PackageId::from("gitdep"), &"1.0.0".parse().unwrap())
    );
}

#[test]
fn source_dependency_with_preassembled_dependency_does_not_require_registry_entry() {
    let tempdir = TempDir::new().unwrap();
    let context = TestContext::new();

    let predep =
        context.assemble_library_package_with_export("predep", "1.0.0", "deps::predep::leaf", []);
    let predep_path = tempdir.path().join("predep.masp");
    predep.write_to_file(&predep_path).unwrap();

    let pathdep_dir = tempdir.path().join("pathdep");
    write_file(
        &pathdep_dir.join("miden-project.toml"),
        r#"[package]
name = "pathdep"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::pathdep"

[dependencies]
predep = { path = "../predep.masp" }
"#,
    );
    write_file(
        &pathdep_dir.join("lib.masm"),
        r#"use ::deps::predep

pub proc call_predep
    exec.predep::leaf
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
pathdep = { path = "../pathdep" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"use ::deps::pathdep

pub proc entry
    exec.pathdep::call_predep
end
"#,
    );

    let mut context = context;
    let package = context
        .assemble_library_package(&root_manifest, None)
        .expect("source dependency with preassembled dependency should assemble");

    assert_eq!(&package.name, "root");
}

#[test]
fn preassembled_dependency_bypasses_registry_semver_collision() {
    let tempdir = TempDir::new().unwrap();
    let mut context = TestContext::new();

    let registered_module = context
        .parse_module(source_file!(
            context,
            r#"namespace deps::predep

pub proc leaf
    push.1
    drop
end
"#
        ))
        .unwrap();
    let registered = context
        .assemble_library("predep", Some("1.0.0"), registered_module, None::<Box<Module>>)
        .unwrap();
    let registered_digest = registered.dependency_commitment();
    context.registry_mut().add_package(registered.into());

    let predep =
        context.assemble_library_package_with_export("predep", "1.0.0", "deps::predep::leaf", []);
    let predep_digest = predep.dependency_commitment();
    assert_ne!(registered_digest, predep_digest);
    let predep_path = tempdir.path().join("predep.masp");
    predep.write_to_file(&predep_path).unwrap();

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
predep = { path = "../predep.masp" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"use ::deps::predep

pub proc entry
    exec.predep::leaf
end
"#,
    );

    let package = context
        .assemble_library_package(&root_manifest, None)
        .expect("explicit preassembled path should bypass registry semver collisions");

    assert_eq!(&package.name, "root");
    assert_eq!(
        package
            .manifest
            .dependencies()
            .find(|dependency| &dependency.name == "predep")
            .unwrap()
            .digest,
        predep_digest
    );
    assert!(
        !context
            .registry()
            .cached_packages()
            .iter()
            .any(|entry| entry.starts_with("predep@"))
    );
}

#[test]
fn preassembled_dependency_repairs_unreadable_exact_registry_artifact() {
    let tempdir = TempDir::new().unwrap();
    let mut context = TestContext::new();

    let predep =
        context.assemble_library_package_with_export("predep", "1.0.0", "deps::predep::leaf", []);
    let selected = context.registry_mut().add_package(predep.clone().into());
    context
        .registry_mut()
        .remove_package(&predep.name, &selected)
        .expect("test should leave an indexed package without an artifact");

    let predep_path = tempdir.path().join("predep.masp");
    predep.write_to_file(&predep_path).unwrap();

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
predep = { path = "../predep.masp" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"use ::deps::predep

pub proc entry
    exec.predep::leaf
end
"#,
    );

    context
        .assemble_library_package(&root_manifest, None)
        .expect("preassembled dependency should repair unreadable exact registry artifact");

    assert!(
        context
            .registry()
            .cached_packages()
            .iter()
            .any(|entry| entry == &format!("predep@{selected}"))
    );
}

#[test]
fn preassembled_dependency_does_not_repair_readable_exact_registry_artifact() {
    let tempdir = TempDir::new().unwrap();
    let mut context = TestContext::new();

    let predep =
        context.assemble_library_package_with_export("predep", "1.0.0", "deps::predep::leaf", []);
    let selected = context.registry_mut().add_package(predep.clone().into());

    let path_predep = MastPackage::read_from_bytes_trusted(&predep.to_bytes()).unwrap();
    assert_eq!(path_predep.dependency_commitment(), predep.dependency_commitment());

    let predep_path = tempdir.path().join("predep.masp");
    path_predep.write_to_file(&predep_path).unwrap();

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
predep = { path = "../predep.masp" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"use ::deps::predep

pub proc entry
    exec.predep::leaf
end
"#,
    );

    context
        .assemble_library_package(&root_manifest, None)
        .expect("preassembled dependency should use path artifact when exact registry entry loads");

    assert!(
        !context
            .registry()
            .cached_packages()
            .iter()
            .any(|entry| entry == &format!("predep@{selected}"))
    );
}

#[test]
fn assembles_mixed_path_and_git_dependencies_with_shared_registry_semver_resolution() {
    let tempdir = TempDir::new().unwrap();
    let mut context = TestContext::new();

    let shared_120 =
        context.assemble_library_package_with_export("shared", "1.2.0", "deps::shared::leaf", []);
    let shared_120_digest = shared_120.dependency_commitment();
    context.registry_mut().add_package(shared_120.into());

    let shared_130 =
        context.assemble_library_package_with_export("shared", "1.3.0", "deps::shared::leaf", []);
    let shared_130_digest = shared_130.dependency_commitment();
    context.registry_mut().add_package(shared_130.into());

    let pathdep_dir = tempdir.path().join("pathdep");
    write_file(
        &pathdep_dir.join("miden-project.toml"),
        r#"[package]
name = "pathdep"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::pathdep"

[dependencies]
shared = "^1.0.0"
"#,
    );
    write_file(
        &pathdep_dir.join("lib.masm"),
        r#"use ::deps::shared

pub proc call_shared
    exec.shared::leaf
    push.1
    drop
end
"#,
    );

    let gitdep_repo = tempdir.path().join("gitdep");
    write_file(
        &gitdep_repo.join("miden-project.toml"),
        r#"[package]
name = "gitdep"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::gitdep"

[dependencies]
shared = "=1.2.0"
"#,
    );
    write_file(
        &gitdep_repo.join("lib.masm"),
        r#"use ::deps::shared

pub proc call_shared
    exec.shared::leaf
    push.2
    drop
end
"#,
    );
    run_git(&gitdep_repo, &["init", "-b", "main"]);
    run_git(&gitdep_repo, &["config", "user.email", "test@example.com"]);
    run_git(&gitdep_repo, &["config", "user.name", "Test"]);
    run_git(&gitdep_repo, &["config", "commit.gpgsign", "false"]);
    run_git(&gitdep_repo, &["add", "."]);
    run_git(&gitdep_repo, &["commit", "-m", "init"]);

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        &format!(
            r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
pathdep = {{ path = "../pathdep" }}
gitdep = {{ git = "{}", branch = "main" }}
"#,
            gitdep_repo.display()
        ),
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"use ::deps::pathdep
use ::deps::gitdep

pub proc entry
    exec.pathdep::call_shared
    exec.gitdep::call_shared
end
"#,
    );

    let package = context
        .assemble_library_package(&root_manifest, None)
        .expect("compatible shared registry dependency should assemble");
    let shared_dependency = package
        .manifest
        .dependencies()
        .find(|dependency| &dependency.name == "shared")
        .expect("root package should retain the shared runtime dependency");
    assert_eq!(shared_dependency.version.to_string(), "1.2.0");
    assert_eq!(shared_dependency.digest, shared_120_digest);

    let shared_loads = context
        .registry()
        .loaded_packages()
        .into_iter()
        .filter(|entry| entry.starts_with("shared@"))
        .collect::<Vec<_>>();
    assert!(
        shared_loads
            .iter()
            .any(|entry| entry == &format!("shared@1.2.0#{shared_120_digest}"))
    );
    assert!(
        !shared_loads
            .iter()
            .any(|entry| entry == &format!("shared@1.3.0#{shared_130_digest}"))
    );
}

#[test]
fn assembles_mixed_path_and_git_dependencies_with_shared_registry_digest_resolution() {
    let tempdir = TempDir::new().unwrap();
    let mut context = TestContext::new();

    let shared_100 =
        context.assemble_library_package_with_export("shared", "1.0.0", "deps::shared::leaf", []);
    let shared_digest = shared_100.dependency_commitment();
    context.registry_mut().add_package(shared_100.into());

    let shared_200 =
        context.assemble_library_package_with_export("shared", "2.0.0", "deps::shared::leaf", []);
    assert_ne!(shared_200.dependency_commitment(), shared_digest);
    context.registry_mut().add_package(shared_200.into());

    let pathdep_dir = tempdir.path().join("pathdep");
    write_file(
        &pathdep_dir.join("miden-project.toml"),
        &format!(
            r#"[package]
name = "pathdep"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::pathdep"

[dependencies]
shared = "{shared_digest}"
"#
        ),
    );
    write_file(
        &pathdep_dir.join("lib.masm"),
        r#"use ::deps::shared

pub proc call_shared
    exec.shared::leaf
    push.1
    drop
end
"#,
    );

    let gitdep_repo = tempdir.path().join("gitdep");
    write_file(
        &gitdep_repo.join("miden-project.toml"),
        &format!(
            r#"[package]
name = "gitdep"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::gitdep"

[dependencies]
shared = "1.0.0#{shared_digest}"
"#
        ),
    );
    write_file(
        &gitdep_repo.join("lib.masm"),
        r#"use ::deps::shared

pub proc call_shared
    exec.shared::leaf
    push.2
    drop
end
"#,
    );
    run_git(&gitdep_repo, &["init", "-b", "main"]);
    run_git(&gitdep_repo, &["config", "user.email", "test@example.com"]);
    run_git(&gitdep_repo, &["config", "user.name", "Test"]);
    run_git(&gitdep_repo, &["config", "commit.gpgsign", "false"]);
    run_git(&gitdep_repo, &["add", "."]);
    run_git(&gitdep_repo, &["commit", "-m", "init"]);

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        &format!(
            r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
pathdep = {{ path = "../pathdep" }}
gitdep = {{ git = "{}", branch = "main" }}
"#,
            gitdep_repo.display()
        ),
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"use ::deps::pathdep
use ::deps::gitdep

pub proc entry
    exec.pathdep::call_shared
    exec.gitdep::call_shared
end
"#,
    );

    let package = context
        .assemble_library_package(&root_manifest, None)
        .expect("digest-compatible shared registry dependency should assemble");
    let shared_dependency = package
        .manifest
        .dependencies()
        .find(|dependency| &dependency.name == "shared")
        .expect("root package should retain the shared runtime dependency");
    assert_eq!(shared_dependency.version.to_string(), "1.0.0");
    assert_eq!(shared_dependency.digest, shared_digest);

    let shared_loads = context
        .registry()
        .loaded_packages()
        .into_iter()
        .filter(|entry| entry.starts_with("shared@"))
        .collect::<Vec<_>>();
    assert!(
        shared_loads
            .iter()
            .any(|entry| entry == &format!("shared@1.0.0#{shared_digest}"))
    );
    assert!(
        !shared_loads
            .iter()
            .any(|entry| entry == &format!("shared@2.0.0#{shared_digest}"))
    );
}

#[test]
fn runtime_dependency_conflict_requires_matching_digest() {
    let tempdir = TempDir::new().unwrap();
    let mut context = TestContext::new();

    let runtime_a_digest = hash_string_to_word("runtime-a");
    let runtime_b_digest = hash_string_to_word("runtime-b");

    let depa = context.assemble_library_package_with_export(
        "depa",
        "1.0.0",
        "deps::depa::leaf",
        [("runtime", "1.0.0", TargetType::Library, runtime_a_digest)],
    );
    let depa_path = tempdir.path().join("depa.masp");
    depa.write_to_file(&depa_path).unwrap();

    let depb = context.assemble_library_package_with_export(
        "depb",
        "1.0.0",
        "deps::depb::leaf",
        [("runtime", "1.0.0", TargetType::Library, runtime_b_digest)],
    );
    let depb_path = tempdir.path().join("depb.masp");
    depb.write_to_file(&depb_path).unwrap();

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
depa = { path = "../depa.masp" }
depb = { path = "../depb.masp" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::deps::depa::leaf
    exec.::deps::depb::leaf
end
"#,
    );

    let error = context
        .assemble_library_package(&root_manifest, None)
        .expect_err("runtime dependency digest conflicts should fail");
    let error = error.to_string();
    assert!(error.contains("dependency resolution failed"));
    assert!(error.contains("there is no version of runtime"));
}

#[test]
fn statically_linked_dynamic_dependencies_propagate_multiple_levels() {
    let tempdir = TempDir::new().unwrap();
    let mut context = TestContext::new();

    let runtime = Arc::<MastPackage>::from(context.assemble_library_package_with_export(
        "runtime",
        "1.0.0",
        "deps::runtime::leaf",
        [],
    ));
    let runtime_digest = runtime.dependency_commitment();
    context.registry_mut().add_package(runtime);

    let mid_dir = tempdir.path().join("mid");
    write_file(
        &mid_dir.join("miden-project.toml"),
        r#"[package]
name = "mid"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::mid"

[dependencies]
runtime = "=1.0.0"
"#,
    );
    write_file(
        &mid_dir.join("lib.masm"),
        r#"use ::deps::runtime

pub proc call_runtime
    exec.runtime::leaf
end
"#,
    );

    let top_dir = tempdir.path().join("top");
    write_file(
        &top_dir.join("miden-project.toml"),
        r#"[package]
name = "top"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::top"

[dependencies]
mid = { path = "../mid", linkage = "static" }
"#,
    );
    write_file(
        &top_dir.join("lib.masm"),
        r#"use ::deps::mid

pub proc call_mid
    exec.mid::call_runtime
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
top = { path = "../top", linkage = "static" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::deps::top::call_mid
end
"#,
    );

    let package = context
        .assemble_library_package(&root_manifest, None)
        .expect("multi-level static propagation should succeed");

    assert_eq!(
        package
            .manifest
            .dependencies()
            .map(|dep| format!("{}@{}#{}", dep.name, dep.version, dep.digest))
            .collect::<Vec<_>>(),
        vec![format!("runtime@1.0.0#{runtime_digest}")]
    );
}

fn write_file(path: &FsPath, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn run_git(dir: &FsPath, args: &[&str]) {
    let output = Command::new("git").current_dir(dir).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "git {} failed in '{}': {}",
        args.join(" "),
        dir.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn workspace_dependency_stays_on_the_workspace_member_version() {
    let tempdir = TempDir::new().unwrap();
    let root_dir = tempdir.path().join("workspace-dep");
    fs::create_dir_all(&root_dir).unwrap();
    fs::create_dir_all(root_dir.join("dep")).unwrap();
    fs::create_dir_all(root_dir.join("app")).unwrap();

    write_file(
        &root_dir.join("miden-project.toml"),
        r#"[workspace]
members = ["dep", "app"]

[workspace.dependencies]
dep = { path = "dep" }
"#,
    );
    let dep_dir = root_dir.join("dep");
    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"[package]
name = "dep"
version = "0.2.0"

[lib]
path = "mod.masm"

"#,
    );
    write_file(&dep_dir.join("mod.masm"), r#"pub proc foo add end"#);

    let app_dir = root_dir.join("app");
    let app_manifest = app_dir.join("miden-project.toml");
    write_file(
        &app_manifest,
        r#"[package]
name = "app"
version = "0.1.0"

[lib]
path = "mod.masm"

[dependencies]
dep.workspace = true
"#,
    );
    write_file(&app_dir.join("mod.masm"), r#"pub proc bar push.1 push.2 exec.::dep::foo end"#);

    let mut context = TestContext::new();

    // Add a pre-existing version of 'dep' that does not match the effective version requirement
    let dep010 = Arc::<MastPackage>::from(context.assemble_library_package_with_export(
        "dep",
        "0.1.0",
        "dep::foo",
        [],
    ));
    context.registry_mut().add_package(dep010.clone());

    let package = context
        .assemble_library_package(&app_manifest, None)
        .expect("failed to assemble 'app'");

    let dependency = package.manifest.dependencies().next().unwrap();
    assert_eq!(dependency.name, PackageId::from("dep"));
    assert_eq!(dependency.version, "0.2.0".parse().unwrap());
    assert_ne!(dependency.digest, dep010.dependency_commitment());
    let dep_record = context
        .registry()
        .get_by_semver(&dependency.name, &dependency.version)
        .expect("workspace dependency should be registered");
    assert_eq!(dep_record.version().digest, Some(dependency.digest));
}

#[test]
fn path_dependency_is_published_and_reused_when_sources_match() {
    let tempdir = TempDir::new().unwrap();
    let dep_dir = tempdir.path().join("dep");
    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"[package]
name = "dep"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    write_file(
        &dep_dir.join("lib.masm"),
        r#"pub proc foo
    push.1
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    let first = context
        .assemble_library_package(&root_manifest, None)
        .expect("first build should succeed");
    assert!(
        context
            .registry()
            .is_semver_available(&PackageId::from("dep"), &"1.0.0".parse().unwrap())
    );
    assert!(context.registry().loaded_packages().is_empty());

    let expected_dependency = first
        .manifest
        .dependencies()
        .map(|dep| format!("{}@{}#{}", dep.name, dep.version, dep.digest))
        .collect::<Vec<_>>();
    context.registry().clear_loaded_packages();

    let second = context
        .assemble_library_package(&root_manifest, None)
        .expect("second build should reuse canonical dependency");

    let dep_record = context
        .registry()
        .get_by_semver(&PackageId::from("dep"), &"1.0.0".parse().unwrap())
        .expect("dependency should be registered");
    assert_eq!(
        context.registry().loaded_packages(),
        vec![format!("dep@{}", dep_record.version())]
    );
    assert_eq!(
        second
            .manifest
            .dependencies()
            .map(|dep| format!("{}@{}#{}", dep.name, dep.version, dep.digest))
            .collect::<Vec<_>>(),
        expected_dependency
    );
}

/// A library assembled as a project root with a post-processor carries a section a dependency build
/// never produces, so it must not be reused as that library's source-dependency artifact.
#[test]
fn a_post_processed_root_artifact_is_not_reused_as_a_source_dependency() {
    let tempdir = TempDir::new().unwrap();
    let dep_dir = tempdir.path().join("dep");
    let dep_manifest = dep_dir.join("miden-project.toml");
    write_file(
        &dep_manifest,
        r#"[package]
name = "dep"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    write_file(
        &dep_dir.join("lib.masm"),
        r#"pub proc foo
    push.1
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::foo
end
"#,
    );

    // Build `dep` as a project root with a post-processor, then publish that artifact: its source
    // provenance matches a dependency build of the same sources, only the extra section differs.
    let mut context = TestContext::new();
    let mut dep_assembler = context.project_assembler_for_path(&dep_manifest).unwrap();
    dep_assembler.with_package_post_processor(MarkerPostProcessor {
        tag: "pp-root",
        invocations: Arc::new(std::sync::Mutex::new(Vec::new())),
    });
    let post_processed = dep_assembler
        .assemble(ProjectTargetSelector::Library, "dev")
        .expect("root build of dep should succeed");
    assert!(
        post_processed
            .sections
            .iter()
            .any(|section| section.id == SectionId::custom("pp-root").unwrap())
    );
    context.registry_mut().add_package(post_processed);

    let error = context
        .assemble_library_package(&root_manifest, None)
        .expect_err("a post-processed root artifact must not be reused as a dependency");
    let message = error.to_string();
    assert!(
        message.contains("a dependency build does not produce"),
        "unexpected error: {message}"
    );
    assert!(message.contains("pp-root"), "unexpected error: {message}");
}

#[test]
fn root_package_is_not_auto_published_when_assembling_source_dependencies() {
    let tempdir = TempDir::new().unwrap();
    let dep_dir = tempdir.path().join("dep");
    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"[package]
name = "dep"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    write_file(
        &dep_dir.join("lib.masm"),
        r#"pub proc foo
    push.1
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    let package = context
        .assemble_library_package(&root_manifest, None)
        .expect("assembly with a source dependency should succeed");

    assert_eq!(&package.name, "root");
    assert!(
        context
            .registry()
            .is_semver_available(&PackageId::from("dep"), &"1.0.0".parse().unwrap())
    );
    assert!(
        !context
            .registry()
            .is_semver_available(&PackageId::from("root"), &"1.0.0".parse().unwrap())
    );
}

#[test]
fn path_dependency_source_changes_require_semver_bump() {
    let tempdir = TempDir::new().unwrap();
    let dep_dir = tempdir.path().join("dep");
    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"[package]
name = "dep"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    let dep_source = dep_dir.join("lib.masm");
    write_file(
        &dep_source,
        r#"pub proc foo
    push.1
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    context
        .assemble_library_package(&root_manifest, None)
        .expect("initial build should succeed");

    write_file(
        &dep_source,
        r#"pub proc foo
    push.2
end
"#,
    );

    let error = context
        .assemble_library_package(&root_manifest, None)
        .expect_err("changed dependency sources should require a semver bump");
    assert!(error.to_string().contains("bump the semantic version"));
}

#[test]
fn transitive_path_dependency_source_changes_require_semver_bump() {
    let tempdir = TempDir::new().unwrap();
    let leaf_dir = tempdir.path().join("leaf");
    write_file(
        &leaf_dir.join("miden-project.toml"),
        r#"[package]
name = "leaf"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::leaf"
"#,
    );
    let leaf_source = leaf_dir.join("lib.masm");
    write_file(
        &leaf_source,
        r#"pub proc foo
    push.1
end
"#,
    );

    let dep_dir = tempdir.path().join("dep");
    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"[package]
name = "dep"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::dep"

[dependencies]
leaf = { path = "../leaf", linkage = "static" }
"#,
    );
    write_file(
        &dep_dir.join("lib.masm"),
        r#"use ::deps::leaf

pub proc call_leaf
    exec.leaf::foo
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::deps::dep::call_leaf
end
"#,
    );

    let mut context = TestContext::new();
    context
        .assemble_library_package(&root_manifest, None)
        .expect("initial build should succeed");

    write_file(
        &leaf_source,
        r#"pub proc foo
    push.2
end
"#,
    );

    let error = context
        .assemble_library_package(&root_manifest, None)
        .expect_err("changed transitive dependency sources should require a semver bump");
    assert!(error.to_string().contains("package 'dep' version '1.0.0'"));
    assert!(error.to_string().contains("different source provenance"));
}

#[test]
fn source_dependency_profile_changes_require_semver_bump() {
    let tempdir = TempDir::new().unwrap();
    let dep_dir = tempdir.path().join("dep");
    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"[package]
name = "dep"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    write_file(
        &dep_dir.join("lib.masm"),
        r#"pub proc foo
    push.1
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    context
        .assemble_library_package(&root_manifest, Some("dev"))
        .expect("initial dev build should succeed");
    context.registry().clear_loaded_packages();

    let error = context
        .assemble_library_package(&root_manifest, Some("release"))
        .expect_err("changing package-shaping profile inputs should require a semver bump");
    assert!(error.to_string().contains("package 'dep' version '1.0.0'"));
    assert!(error.to_string().contains("different source provenance"));
    assert!(error.to_string().contains("trim_paths=true"));
}

#[test]
fn source_dependency_rebuilds_when_canonical_artifact_is_unreadable() {
    let tempdir = TempDir::new().unwrap();
    let dep_dir = tempdir.path().join("dep");
    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"[package]
name = "dep"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    write_file(
        &dep_dir.join("lib.masm"),
        r#"pub proc foo
    push.1
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    context
        .assemble_library_package(&root_manifest, None)
        .expect("initial build should succeed");

    let dep_record = context
        .registry()
        .get_by_semver(&PackageId::from("dep"), &"1.0.0".parse().unwrap())
        .expect("dependency should be registered");
    let dep_version = dep_record.version().clone();
    let removed = context.registry_mut().remove_package(&PackageId::from("dep"), &dep_version);
    assert!(removed.is_some(), "expected indexed dependency artifact to exist");
    context.registry().clear_loaded_packages();

    context.assemble_library_package(&root_manifest, None).expect(
        "source dependency should rebuild from source when the canonical artifact is unreadable",
    );
    assert_eq!(context.registry().loaded_packages(), vec![format!("dep@{dep_version}")]);
}

#[test]
fn workspace_manifest_changes_without_effect_allow_reuse_of_member_packages() {
    let tempdir = TempDir::new().unwrap();
    let workspace_dir = tempdir.path().join("workspace");
    let dep_dir = workspace_dir.join("dep");
    let app_dir = workspace_dir.join("app");
    fs::create_dir_all(&dep_dir).unwrap();
    fs::create_dir_all(&app_dir).unwrap();

    let workspace_manifest = workspace_dir.join("miden-project.toml");
    write_file(
        &workspace_manifest,
        r#"[workspace]
members = ["dep", "app"]

[workspace.dependencies]
dep = { path = "dep" }
"#,
    );
    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"[package]
name = "dep"
version = "1.0.0"

[lib]
path = "mod.masm"
"#,
    );
    write_file(
        &dep_dir.join("mod.masm"),
        r#"pub proc foo
    push.1
end
"#,
    );

    let app_manifest = app_dir.join("miden-project.toml");
    write_file(
        &app_manifest,
        r#"[package]
name = "app"
version = "1.0.0"

[lib]
path = "mod.masm"

[dependencies]
dep.workspace = true
"#,
    );
    write_file(
        &app_dir.join("mod.masm"),
        r#"pub proc bar
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    let first = context
        .assemble_library_package(&app_manifest, None)
        .expect("initial workspace build should succeed");
    assert!(
        context
            .registry()
            .is_semver_available(&PackageId::from("dep"), &"1.0.0".parse().unwrap())
    );

    let expected_dependency = first
        .manifest
        .dependencies()
        .map(|dep| format!("{}@{}#{}", dep.name, dep.version, dep.digest))
        .collect::<Vec<_>>();
    context.registry().clear_loaded_packages();

    write_file(
        &workspace_manifest,
        r#"[workspace]
members = ["dep", "app"]

[workspace.dependencies]
dep = { path = "dep" }

# comment changes provenance hashing for workspace member builds
"#,
    );

    let second = context
        .assemble_library_package(&app_manifest, None)
        .expect("workspace manifest comment changes should still allow reuse");

    let dep_record = context
        .registry()
        .get_by_semver(&PackageId::from("dep"), &"1.0.0".parse().unwrap())
        .expect("workspace dependency should be registered");
    assert_eq!(
        context.registry().loaded_packages(),
        vec![format!("dep@{}", dep_record.version())]
    );
    assert_eq!(second.commitment(), first.commitment());
    assert_eq!(
        second
            .manifest
            .dependencies()
            .map(|dep| format!("{}@{}#{}", dep.name, dep.version, dep.digest))
            .collect::<Vec<_>>(),
        expected_dependency
    );
}

#[test]
fn package_manifest_changes_without_build_effect_allow_source_dependency_reuse() {
    let tempdir = TempDir::new().unwrap();
    let dep_dir = tempdir.path().join("dep");
    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"[package]
name = "dep"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    write_file(
        &dep_dir.join("lib.masm"),
        r#"pub proc foo
    push.1
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    context
        .assemble_library_package(&root_manifest, None)
        .expect("initial build should succeed");
    let dep_record = context
        .registry()
        .get_by_semver(&PackageId::from("dep"), &"1.0.0".parse().unwrap())
        .expect("dependency should be registered");
    let dep_version = dep_record.version().clone();
    context.registry().clear_loaded_packages();

    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"# comments and formatting should not affect build provenance

[package]
name = "dep"
version = "1.0.0"
description = "metadata-only update"

[package.metadata.audit]
ticket = "ignored"

[lib]
path = "lib.masm"

[[bin]]
name = "unused"
path = "bin/unused.masm"

[profile.unused]
debug = false
custom = "ignored"
"#,
    );

    context
        .assemble_library_package(&root_manifest, None)
        .expect("manifest-only changes outside build provenance should allow reuse");
    assert_eq!(context.registry().loaded_packages(), vec![format!("dep@{dep_version}")]);
}

#[test]
fn git_dependency_reuses_canonical_revision_and_rejects_new_commit_without_semver_bump() {
    let tempdir = TempDir::new().unwrap();
    let gitdep_repo = tempdir.path().join("gitdep");
    write_file(
        &gitdep_repo.join("miden-project.toml"),
        r#"[package]
name = "gitdep"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    let git_source = gitdep_repo.join("lib.masm");
    write_file(
        &git_source,
        r#"pub proc leaf
    push.7
end
"#,
    );
    run_git(&gitdep_repo, &["init", "-b", "main"]);
    run_git(&gitdep_repo, &["config", "user.email", "test@example.com"]);
    run_git(&gitdep_repo, &["config", "user.name", "Test"]);
    run_git(&gitdep_repo, &["config", "commit.gpgsign", "false"]);
    run_git(&gitdep_repo, &["add", "."]);
    run_git(&gitdep_repo, &["commit", "-m", "init"]);

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        &format!(
            r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
gitdep = {{ git = "{}", branch = "main" }}
"#,
            gitdep_repo.display()
        ),
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::gitdep::leaf
end
"#,
    );

    let mut context = TestContext::new();
    context
        .assemble_library_package(&root_manifest, None)
        .expect("initial build should succeed");
    context.registry().clear_loaded_packages();

    context
        .assemble_library_package(&root_manifest, None)
        .expect("matching revision should reuse canonical dependency");
    let dep_record = context
        .registry()
        .get_by_semver(&PackageId::from("gitdep"), &"1.0.0".parse().unwrap())
        .expect("git dependency should be registered");
    assert_eq!(
        context.registry().loaded_packages(),
        vec![format!("gitdep@{}", dep_record.version())]
    );

    write_file(
        &git_source,
        r#"pub proc leaf
    push.8
end
"#,
    );
    run_git(&gitdep_repo, &["add", "."]);
    run_git(&gitdep_repo, &["commit", "-m", "change"]);

    let error = context
        .assemble_library_package(&root_manifest, None)
        .expect_err("new git revision should require a semver bump");
    assert!(error.to_string().contains("bump the semantic version"));
}

#[test]
fn workspace_member_source_dependencies_preserve_workspace_inheritance() {
    let tempdir = TempDir::new().unwrap();
    let workspace_dir = tempdir.path().join("workspace");
    let dep_dir = workspace_dir.join("dep");
    let app_dir = workspace_dir.join("app");
    fs::create_dir_all(&dep_dir).unwrap();
    fs::create_dir_all(&app_dir).unwrap();

    write_file(
        &workspace_dir.join("miden-project.toml"),
        r#"[workspace]
members = ["dep", "app"]

[workspace.package]
version = "1.0.0"

[workspace.dependencies]
dep = { path = "dep" }
"#,
    );
    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"[package]
name = "dep"
version.workspace = true

[lib]
path = "mod.masm"
"#,
    );
    write_file(
        &dep_dir.join("mod.masm"),
        r#"pub proc foo
    push.1
end
"#,
    );

    let app_manifest = app_dir.join("miden-project.toml");
    write_file(
        &app_manifest,
        r#"[package]
name = "app"
version = "1.0.0"

[lib]
path = "mod.masm"

[dependencies]
dep.workspace = true
"#,
    );
    write_file(
        &app_dir.join("mod.masm"),
        r#"pub proc bar
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    let package = context
        .assemble_library_package(&app_manifest, None)
        .expect("workspace member dependency should assemble with inherited workspace config");
    assert!(
        context
            .registry()
            .is_semver_available(&PackageId::from("dep"), &"1.0.0".parse().unwrap())
    );

    let dependencies = package.manifest.dependencies().collect::<Vec<_>>();
    assert_eq!(dependencies.len(), 1);
    assert_eq!(dependencies[0].name, PackageId::from("dep"));
    assert_eq!(dependencies[0].version.to_string(), "1.0.0");
}

#[test]
fn executable_packages_preserve_kernel_when_converted_back_to_program() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = write_kernel_program_project(tempdir.path());

    let mut context = TestContext::new();
    let kernel_package = context
        .assemble_library_package(&manifest_path, None)
        .expect("kernel package build should succeed");
    let expected_kernel = kernel_package
        .to_kernel_descriptor()
        .expect("kernel package should round-trip as a kernel library");
    let package = context
        .assemble_executable_package(&manifest_path, Some("main"), None)
        .expect("executable package build should succeed");
    let kernel_dependency = package
        .manifest
        .dependencies()
        .find(|dependency| dependency.kind == TargetType::Kernel)
        .cloned()
        .expect("executable package should record the linked kernel runtime dependency");
    let embedded_kernel_package = package
        .sections
        .iter()
        .find(|section| section.id == SectionId::KERNEL)
        .map(|section| MastPackage::read_from_bytes_trusted(section.data.as_ref()).unwrap())
        .expect("executable package should embed the linked kernel package");
    assert_eq!(embedded_kernel_package.kind, TargetType::Kernel);
    assert_eq!(embedded_kernel_package.name, kernel_dependency.name);
    assert_eq!(embedded_kernel_package.version, kernel_dependency.version);
    assert_eq!(embedded_kernel_package.dependency_commitment(), kernel_dependency.digest);

    let round_tripped_package = MastPackage::read_from_bytes(&package.to_bytes())
        .expect("serialized executable package should round-trip");
    let round_tripped_program = round_tripped_package
        .try_into_program()
        .expect("executable package conversion should preserve kernel information");

    assert_eq!(round_tripped_program.kernel(), &expected_kernel);
}

#[test]
fn executable_packages_preserve_transitive_kernel_when_converted_back_to_program() {
    let tempdir = TempDir::new().unwrap();
    let (root_manifest, kernel_manifest) = write_transitive_kernel_program_project(tempdir.path());

    let mut context = TestContext::new();
    let kernel_package = context
        .assemble_library_package(&kernel_manifest, None)
        .expect("kernel package build should succeed");
    assert!(kernel_package.is_kernel());
    let expected_kernel = kernel_package
        .to_kernel_descriptor()
        .expect("kernel package should round-trip as a kernel library");
    let package = context
        .assemble_executable_package(&root_manifest, Some("main"), None)
        .expect("executable package build should succeed");
    let kernel_dependency = package
        .manifest
        .dependencies()
        .find(|dependency| dependency.kind == TargetType::Kernel)
        .cloned()
        .expect("executable package should record the transitive kernel runtime dependency");
    let embedded_kernel_package = package
        .sections
        .iter()
        .find(|section| section.id == SectionId::KERNEL)
        .map(|section| MastPackage::read_from_bytes_trusted(section.data.as_ref()).unwrap())
        .expect("executable package should embed the transitive kernel package");
    assert_eq!(embedded_kernel_package.kind, TargetType::Kernel);
    assert_eq!(embedded_kernel_package.name, kernel_dependency.name);
    assert_eq!(embedded_kernel_package.version, kernel_dependency.version);
    assert_eq!(embedded_kernel_package.dependency_commitment(), kernel_dependency.digest);

    let round_tripped_package = MastPackage::read_from_bytes(&package.to_bytes())
        .expect("serialized executable package should round-trip");
    let round_tripped_program = round_tripped_package
        .try_into_program()
        .expect("executable package conversion should preserve transitive kernel information");

    assert_eq!(round_tripped_program.kernel(), &expected_kernel);
}

#[test]
fn library_packages_with_transitive_kernels_do_not_embed_kernel_sections() {
    let tempdir = TempDir::new().unwrap();
    write_transitive_kernel_program_project(tempdir.path());
    let mid_manifest = tempdir.path().join("mid").join("miden-project.toml");

    let mut context = TestContext::new();
    let package = context
        .assemble_library_package(&mid_manifest, None)
        .expect("library package build should succeed");

    assert!(
        package
            .manifest
            .dependencies()
            .any(|dependency| dependency.kind == TargetType::Kernel)
    );
    assert!(!package.sections.iter().any(|section| section.id == SectionId::KERNEL));
}

#[test]
fn preassembled_libraries_prefer_store_kernel_over_embedded_copy() {
    let tempdir = TempDir::new().unwrap();
    let (_, kernel_manifest) = write_transitive_kernel_program_project(tempdir.path());
    let mid_manifest = tempdir.path().join("mid").join("miden-project.toml");
    let mid_package_path = tempdir.path().join("mid-embedded.masp");

    let mut build_context = TestContext::new();
    let kernel_package = build_context
        .assemble_library_package(&kernel_manifest, None)
        .expect("kernel package build should succeed");
    let expected_kernel = kernel_package
        .to_kernel_descriptor()
        .expect("kernel package should round-trip as a kernel library");
    let mut mid_package = MastPackage::read_from_bytes(
        &build_context
            .assemble_library_package(&mid_manifest, None)
            .expect("mid package build should succeed")
            .to_bytes(),
    )
    .expect("mid package should deserialize");
    let mut mismatched_kernel_package = MastPackage::read_from_bytes(&kernel_package.to_bytes())
        .expect("kernel should deserialize");
    mismatched_kernel_package.version = "2.0.0".parse().unwrap();
    mid_package
        .sections
        .push(Section::new(SectionId::KERNEL, mismatched_kernel_package.to_bytes()));
    mid_package.write_to_file(&mid_package_path).unwrap();

    let root_manifest =
        write_preassembled_kernel_executable_project(tempdir.path(), &mid_package_path);
    let mut context = TestContext::new();
    context.registry_mut().add_package(kernel_package.clone());

    let package = context
        .assemble_executable_package(&root_manifest, Some("main"), None)
        .expect("executable package build should prefer the store kernel");
    let embedded_kernel_package = package
        .sections
        .iter()
        .find(|section| section.id == SectionId::KERNEL)
        .map(|section| MastPackage::read_from_bytes_trusted(section.data.as_ref()).unwrap())
        .expect("executable package should embed the store-provided kernel package");
    assert_eq!(embedded_kernel_package.version, kernel_package.version);
    assert_eq!(embedded_kernel_package.commitment(), kernel_package.commitment());

    let round_tripped_program = MastPackage::read_from_bytes(&package.to_bytes())
        .expect("serialized executable package should round-trip")
        .try_into_program()
        .expect("program reconstruction should use the store-provided kernel");
    assert_eq!(round_tripped_program.kernel(), &expected_kernel);
}

#[test]
fn preassembled_libraries_require_registered_kernel_when_store_is_missing() {
    let tempdir = TempDir::new().unwrap();
    let (_, kernel_manifest) = write_transitive_kernel_program_project(tempdir.path());
    let mid_manifest = tempdir.path().join("mid").join("miden-project.toml");
    let mid_package_path = tempdir.path().join("mid-embedded.masp");

    let mut build_context = TestContext::new();
    let kernel_package = build_context
        .assemble_library_package(&kernel_manifest, None)
        .expect("kernel package build should succeed");
    let mut mid_package = MastPackage::read_from_bytes(
        &build_context
            .assemble_library_package(&mid_manifest, None)
            .expect("mid package build should succeed")
            .to_bytes(),
    )
    .expect("mid package should deserialize");
    mid_package
        .sections
        .push(Section::new(SectionId::KERNEL, kernel_package.to_bytes()));
    mid_package.write_to_file(&mid_package_path).unwrap();

    let root_manifest =
        write_preassembled_kernel_executable_project(tempdir.path(), &mid_package_path);
    let mut context = TestContext::new();
    let error = context
        .assemble_executable_package(&root_manifest, Some("main"), None)
        .expect_err("executable package build should reject unresolved kernel dependencies");
    assert!(error.to_string().contains("dependency resolution failed"));
    assert!(error.to_string().contains("kernelpkg"));
}

#[test]
fn preassembled_libraries_fall_back_to_embedded_kernel_when_store_artifact_is_unreadable() {
    let tempdir = TempDir::new().unwrap();
    let (_, kernel_manifest) = write_transitive_kernel_program_project(tempdir.path());
    let mid_manifest = tempdir.path().join("mid").join("miden-project.toml");
    let mid_package_path = tempdir.path().join("mid-embedded.masp");

    let mut build_context = TestContext::new();
    let kernel_package = build_context
        .assemble_library_package(&kernel_manifest, None)
        .expect("kernel package build should succeed");
    let expected_kernel = kernel_package
        .to_kernel_descriptor()
        .expect("kernel package should round-trip as a kernel library");
    let kernel_version = miden_package_registry::Version::new(
        kernel_package.version.clone(),
        kernel_package.dependency_commitment(),
    );
    let mut mid_package = MastPackage::read_from_bytes(
        &build_context
            .assemble_library_package(&mid_manifest, None)
            .expect("mid package build should succeed")
            .to_bytes(),
    )
    .expect("mid package should deserialize");
    mid_package
        .sections
        .push(Section::new(SectionId::KERNEL, kernel_package.to_bytes()));
    mid_package.write_to_file(&mid_package_path).unwrap();

    let root_manifest =
        write_preassembled_kernel_executable_project(tempdir.path(), &mid_package_path);
    let mut context = TestContext::new();
    context.registry_mut().add_package(kernel_package.clone());
    let removed = context
        .registry_mut()
        .remove_package(&PackageId::from("kernelpkg"), &kernel_version);
    assert!(removed.is_some(), "expected indexed kernel artifact to exist");
    context.registry().clear_loaded_packages();

    let package = context
        .assemble_executable_package(&root_manifest, Some("main"), None)
        .expect("embedded kernel should be used when the indexed artifact is unreadable");
    let embedded_kernel_package = package
        .sections
        .iter()
        .find(|section| section.id == SectionId::KERNEL)
        .map(|section| MastPackage::read_from_bytes_trusted(section.data.as_ref()).unwrap())
        .expect("executable package should embed the fallback kernel package");
    assert_eq!(embedded_kernel_package.version, kernel_package.version);
    assert_eq!(embedded_kernel_package.commitment(), kernel_package.commitment());
    assert_eq!(
        context.registry().loaded_packages(),
        vec![format!("kernelpkg@{kernel_version}"), format!("kernelpkg@{kernel_version}")]
    );
    assert!(
        context
            .registry()
            .cached_packages()
            .iter()
            .any(|entry| entry == &format!("kernelpkg@{kernel_version}"))
    );

    let round_tripped_program = MastPackage::read_from_bytes(&package.to_bytes())
        .expect("serialized executable package should round-trip")
        .try_into_program()
        .expect("program reconstruction should use the embedded fallback kernel");
    assert_eq!(round_tripped_program.kernel(), &expected_kernel);
}

#[test]
fn preassembled_libraries_skip_embedded_kernel_cache_on_semver_collision() {
    let tempdir = TempDir::new().unwrap();
    let (_, kernel_manifest) = write_transitive_kernel_program_project(tempdir.path());
    let mid_manifest = tempdir.path().join("mid").join("miden-project.toml");
    let mid_package_path = tempdir.path().join("mid-embedded.masp");

    let mut build_context = TestContext::new();
    let kernel_package = build_context
        .assemble_library_package(&kernel_manifest, None)
        .expect("kernel package build should succeed");
    let mut mid_package = MastPackage::read_from_bytes(
        &build_context
            .assemble_library_package(&mid_manifest, None)
            .expect("mid package build should succeed")
            .to_bytes(),
    )
    .expect("mid package should deserialize");
    mid_package
        .sections
        .push(Section::new(SectionId::KERNEL, kernel_package.to_bytes()));
    mid_package.write_to_file(&mid_package_path).unwrap();

    let conflicting_kernel_manifest = tempdir.path().join("conflicting-kernel/miden-project.toml");
    write_file(
        &conflicting_kernel_manifest,
        r#"[package]
name = "kernelpkg"
version = "1.0.0"

[lib]
kind = "kernel"
path = "kernel.masm"
"#,
    );
    write_file(
        &conflicting_kernel_manifest.parent().unwrap().join("kernel.masm"),
        r#"pub proc foo
    push.1
    drop
end
"#,
    );
    let conflicting_kernel = build_context
        .assemble_library_package(&conflicting_kernel_manifest, None)
        .expect("conflicting kernel package build should succeed");
    assert_ne!(
        conflicting_kernel.dependency_commitment(),
        kernel_package.dependency_commitment()
    );

    let root_manifest =
        write_preassembled_kernel_executable_project(tempdir.path(), &mid_package_path);
    let mut context = TestContext::new();
    context.registry_mut().add_package(kernel_package);
    let mut project_assembler = context
        .project_assembler_for_path(&root_manifest)
        .expect("dependency graph should build");
    project_assembler.store.replace_semver_package(conflicting_kernel);

    project_assembler
        .assemble(ProjectTargetSelector::Executable("main"), "dev")
        .expect("embedded kernel fallback should not try to cache over a semver collision");
    assert!(
        !project_assembler
            .store
            .cached_packages()
            .iter()
            .any(|entry| entry.starts_with("kernelpkg@"))
    );
}

#[test]
fn preassembled_libraries_without_store_or_embedded_kernel_cannot_reconstruct_program() {
    let tempdir = TempDir::new().unwrap();
    write_transitive_kernel_program_project(tempdir.path());
    let mid_manifest = tempdir.path().join("mid").join("miden-project.toml");
    let mid_package_path = tempdir.path().join("mid.masp");

    let mut build_context = TestContext::new();
    build_context
        .assemble_library_package(&mid_manifest, None)
        .expect("mid package build should succeed")
        .write_to_file(&mid_package_path)
        .unwrap();

    let root_manifest =
        write_preassembled_kernel_executable_project(tempdir.path(), &mid_package_path);
    let mut context = TestContext::new();
    let error = context
        .assemble_executable_package(&root_manifest, Some("main"), None)
        .expect_err("packages with unresolved kernel runtime dependencies must be rejected");
    assert!(error.to_string().contains("dependency resolution failed"));
    assert!(error.to_string().contains("kernelpkg"));
}

#[test]
fn embedded_kernel_package_must_match_runtime_dependency() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = write_kernel_program_project(tempdir.path());

    let mut context = TestContext::new();
    let package = context
        .assemble_executable_package(&manifest_path, Some("main"), None)
        .expect("executable package build should succeed");
    let mut round_tripped_package = MastPackage::read_from_bytes(&package.to_bytes())
        .expect("serialized executable package should round-trip");
    let kernel_dependency = round_tripped_package
        .manifest
        .dependencies()
        .find(|dependency| dependency.kind == TargetType::Kernel)
        .cloned()
        .expect("executable package should record a kernel dependency");
    let embedded_kernel_section = round_tripped_package
        .sections
        .iter_mut()
        .find(|section| section.id == SectionId::KERNEL)
        .expect("executable package should embed a kernel package");
    let mut embedded_kernel_package =
        MastPackage::read_from_bytes(embedded_kernel_section.data.as_ref())
            .expect("embedded kernel package should deserialize");
    embedded_kernel_package.version = "2.0.0".parse().unwrap();
    embedded_kernel_section.data = embedded_kernel_package.to_bytes().into();

    let error = round_tripped_package
        .try_into_program()
        .expect_err("mismatched embedded kernel metadata should be rejected");
    let kernel_name = kernel_dependency.name.to_string();
    assert!(error.to_string().contains("does not match the embedded kernel package"));
    assert!(error.to_string().contains(&kernel_name));
}

#[test]
fn executable_packages_without_embedded_kernel_section_are_rejected() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = write_kernel_program_project(tempdir.path());

    let mut context = TestContext::new();
    let package = context
        .assemble_executable_package(&manifest_path, Some("main"), None)
        .expect("executable package build should succeed");
    let mut round_tripped_package = MastPackage::read_from_bytes(&package.to_bytes())
        .expect("serialized executable package should round-trip");
    round_tripped_package.sections.retain(|section| section.id != SectionId::KERNEL);

    let error = round_tripped_package
        .try_into_program()
        .expect_err("packages without embedded kernels should be rejected");
    assert!(error.to_string().contains("does not embed the kernel package required"));
}

#[test]
fn preassembled_dependency_must_match_graph_selected_artifact() {
    let tempdir = TempDir::new().unwrap();
    let dep_package_path = tempdir.path().join("dep.masp");
    let dep_v1 =
        MastPackage::generate("dep".into(), "1.0.0".parse().unwrap(), TargetType::Library, []);
    dep_v1.write_to_file(&dep_package_path).unwrap();

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep.masp" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    let mut project_assembler = context.project_assembler_for_path(&root_manifest).unwrap();
    let dep_v2 =
        MastPackage::generate("dep".into(), "1.0.1".parse().unwrap(), TargetType::Library, []);
    dep_v2.write_to_file(&dep_package_path).unwrap();

    let error = project_assembler
        .assemble(ProjectTargetSelector::Library, "dev")
        .expect_err("mutating the preassembled artifact after graph construction should fail");
    assert!(error.to_string().contains("no longer matches the dependency graph selection"));
}

#[test]
fn preassembled_dependency_rejects_tampered_non_root_mast_node_after_graph_selection() {
    let tempdir = TempDir::new().unwrap();
    let dep_dir = tempdir.path().join("dep");
    let dep_manifest = dep_dir.join("miden-project.toml");
    write_file(
        &dep_manifest,
        r#"[package]
name = "dep"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "dep"
"#,
    );
    write_file(
        &dep_dir.join("lib.masm"),
        r#"pub proc leaf
    dup.0
    if.true
        push.2
    else
        push.3
    end
    drop
    push.1
end
"#,
    );

    let mut context = TestContext::new();
    let dep_package = context
        .assemble_library_package(&dep_manifest, Some("dev"))
        .expect("dependency package should assemble");
    let dep_package_path = tempdir.path().join("dep.masp");
    dep_package.write_to_file(&dep_package_path).unwrap();

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep.masp", linkage = "static" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::leaf
end
"#,
    );

    let mut project_assembler = context.project_assembler_for_path(&root_manifest).unwrap();
    fs::write(&dep_package_path, package_bytes_with_spoofed_non_root_node_digest(&dep_package))
        .unwrap();

    let error = project_assembler
        .assemble(ProjectTargetSelector::Library, "dev")
        .expect_err("tampered preassembled dependency MAST should fail validation");
    let error = error.to_string();
    assert!(error.contains("failed to decode package"));
    assert!(error.contains("invalid untrusted MAST forest"));
    assert!(error.contains("hash mismatch for node"));
}

#[test]
fn preassembled_dependency_must_match_graph_selected_runtime_dependencies() {
    let tempdir = TempDir::new().unwrap();
    let runtime_v1 = Arc::<MastPackage>::from(MastPackage::generate(
        "runtime".into(),
        "1.0.0".parse().unwrap(),
        TargetType::Library,
        [],
    ));
    let runtime_v2 = Arc::<MastPackage>::from(MastPackage::generate(
        "runtime".into(),
        "1.0.1".parse().unwrap(),
        TargetType::Library,
        [],
    ));
    let dep_package_path = tempdir.path().join("dep.masp");
    let dep_v1 = MastPackage::create(
        "dep".into(),
        "1.0.0".parse().unwrap(),
        TargetType::Library,
        runtime_v1.mast_forest().clone(),
        runtime_v1.manifest.exports().cloned(),
        [miden_mast_package::Dependency {
            name: PackageId::from("runtime"),
            version: runtime_v1.version.clone(),
            kind: TargetType::Library,
            digest: runtime_v1.dependency_commitment(),
        }],
    )
    .unwrap();
    dep_v1.write_to_file(&dep_package_path).unwrap();

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep.masp" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    context.registry_mut().add_package(runtime_v1.clone());
    let mut project_assembler = context.project_assembler_for_path(&root_manifest).unwrap();
    let dep_v2 = MastPackage::create(
        "dep".into(),
        "1.0.0".parse().unwrap(),
        TargetType::Library,
        runtime_v1.mast_forest().clone(),
        runtime_v1.manifest.exports().cloned(),
        [miden_mast_package::Dependency {
            name: PackageId::from("runtime"),
            version: runtime_v2.version.clone(),
            kind: TargetType::Library,
            digest: runtime_v2.dependency_commitment(),
        }],
    )
    .unwrap();
    dep_v2.write_to_file(&dep_package_path).unwrap();

    let error = project_assembler.assemble(ProjectTargetSelector::Library, "dev").expect_err(
        "changing preassembled dependency metadata after graph construction should fail",
    );
    assert!(error.to_string().contains("no longer matches the dependency graph selection"));
}

#[test]
fn preassembled_dependency_must_match_graph_selected_dependency_kinds() {
    let tempdir = TempDir::new().unwrap();
    let runtime = Arc::<MastPackage>::from(MastPackage::generate(
        "runtime".into(),
        "1.0.0".parse().unwrap(),
        TargetType::Library,
        [],
    ));
    let dep_package_path = tempdir.path().join("dep.masp");
    let dep_v1 = MastPackage::create(
        "dep".into(),
        "1.0.0".parse().unwrap(),
        TargetType::Library,
        runtime.mast_forest().clone(),
        runtime.manifest.exports().cloned(),
        [miden_mast_package::Dependency {
            name: PackageId::from("runtime"),
            version: runtime.version.clone(),
            kind: TargetType::Library,
            digest: runtime.dependency_commitment(),
        }],
    )
    .unwrap();
    dep_v1.write_to_file(&dep_package_path).unwrap();

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep.masp" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    context.registry_mut().add_package(runtime.clone());
    let mut project_assembler = context.project_assembler_for_path(&root_manifest).unwrap();
    let dep_v2 = MastPackage::create(
        "dep".into(),
        "1.0.0".parse().unwrap(),
        TargetType::Library,
        runtime.mast_forest().clone(),
        runtime.manifest.exports().cloned(),
        [miden_mast_package::Dependency {
            name: PackageId::from("runtime"),
            version: runtime.version.clone(),
            kind: TargetType::Kernel,
            digest: runtime.dependency_commitment(),
        }],
    )
    .unwrap();
    dep_v2.write_to_file(&dep_package_path).unwrap();

    let error = project_assembler
        .assemble(ProjectTargetSelector::Library, "dev")
        .expect_err("changing preassembled dependency kinds after graph construction should fail");
    assert!(error.to_string().contains("no longer matches the dependency graph selection"));
}

#[test]
fn preassembled_package_must_match_graph_selected_target_kind() {
    let tempdir = TempDir::new().unwrap();
    let runtime = Arc::<MastPackage>::from(MastPackage::generate(
        "runtime".into(),
        "1.0.0".parse().unwrap(),
        TargetType::Library,
        [],
    ));
    let dep_package_path = tempdir.path().join("dep.masp");
    let dep_v1 = MastPackage::create(
        "dep".into(),
        "1.0.0".parse().unwrap(),
        TargetType::Library,
        runtime.mast_forest().clone(),
        runtime.manifest.exports().cloned(),
        [miden_mast_package::Dependency {
            name: PackageId::from("runtime"),
            version: runtime.version.clone(),
            kind: TargetType::Library,
            digest: runtime.dependency_commitment(),
        }],
    )
    .unwrap();
    dep_v1.write_to_file(&dep_package_path).unwrap();

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
dep = { path = "../dep.masp" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"pub proc entry
    exec.::dep::foo
end
"#,
    );

    let mut context = TestContext::new();
    context.registry_mut().add_package(runtime.clone());
    let mut project_assembler = context.project_assembler_for_path(&root_manifest).unwrap();
    let dep_v2 = MastPackage::create(
        "dep".into(),
        "1.0.0".parse().unwrap(),
        TargetType::Kernel,
        runtime.mast_forest().clone(),
        runtime.manifest.exports().cloned(),
        [miden_mast_package::Dependency {
            name: PackageId::from("runtime"),
            version: runtime.version.clone(),
            kind: TargetType::Library,
            digest: runtime.dependency_commitment(),
        }],
    )
    .unwrap();
    dep_v2.write_to_file(&dep_package_path).unwrap();

    let error = project_assembler
        .assemble(ProjectTargetSelector::Library, "dev")
        .expect_err("changing preassembled package kind after graph construction should fail");
    assert!(error.to_string().contains("no longer matches the dependency graph selection"));
}

fn write_kernel_program_project(root: &FsPath) -> PathBuf {
    let manifest_path = root.join("miden-project.toml");
    write_file(
        &manifest_path,
        r#"[package]
name = "app"
version = "1.0.0"

[lib]
kind = "kernel"
path = "kernel.masm"

[[bin]]
name = "main"
path = "bin/main.masm"
"#,
    );
    write_file(
        &root.join("kernel.masm"),
        r#"pub proc foo
    caller
end
"#,
    );
    write_file(
        &root.join("bin/main.masm"),
        r#"begin
    syscall.foo
end
"#,
    );

    manifest_path
}

fn write_transitive_kernel_program_project(root: &FsPath) -> (PathBuf, PathBuf) {
    let kernel_dir = root.join("kernel");
    let kernel_manifest = kernel_dir.join("miden-project.toml");
    write_file(
        &kernel_manifest,
        r#"[package]
name = "kernelpkg"
version = "1.0.0"

[lib]
kind = "kernel"
path = "kernel.masm"
"#,
    );
    write_file(
        &kernel_dir.join("kernel.masm"),
        r#"pub proc foo
    caller
end
"#,
    );

    let mid_dir = root.join("mid");
    write_file(
        &mid_dir.join("miden-project.toml"),
        r#"[package]
name = "mid"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::mid"

[dependencies]
kernelpkg = { path = "../kernel" }
"#,
    );
    write_file(
        &mid_dir.join("lib.masm"),
        r#"pub proc call_kernel
    syscall.foo
end
"#,
    );

    let root_dir = root.join("app");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "app"
version = "1.0.0"

[[bin]]
name = "main"
path = "main.masm"

[dependencies]
mid = { path = "../mid", linkage = "static" }
"#,
    );
    write_file(
        &root_dir.join("main.masm"),
        r#"begin
    exec.::deps::mid::call_kernel
end
"#,
    );

    (root_manifest, kernel_manifest)
}

fn write_preassembled_kernel_executable_project(
    root: &FsPath,
    dependency_package_path: &FsPath,
) -> PathBuf {
    let manifest_path = root.join("preassembled-app").join("miden-project.toml");
    write_file(
        &manifest_path,
        &format!(
            r#"[package]
name = "app"
version = "1.0.0"

[[bin]]
name = "main"
path = "main.masm"

[dependencies]
mid = {{ path = "{}", linkage = "static" }}
"#,
            dependency_package_path.display()
        ),
    );
    write_file(
        &manifest_path.parent().unwrap().join("main.masm"),
        r#"begin
    exec.::deps::mid::call_kernel
end
"#,
    );

    manifest_path
}

fn package_bytes_with_spoofed_non_root_node_digest(package: &MastPackage) -> Vec<u8> {
    let forest = package.mast_forest();
    let target_node = (0..forest.num_nodes())
        .map(MastNodeId::new_unchecked)
        .find(|node_id| !forest.procedure_roots().contains(node_id))
        .expect("test package should contain a non-root node");

    let mut output_bytes = Vec::new();
    package.write_header_into(&mut output_bytes);
    let forest_offset = output_bytes.len();
    forest.write_into(&mut output_bytes);

    let (node_hashes_start, internal_node_count) =
        locate_first_node_hash(&output_bytes[forest_offset..]);
    assert!(
        target_node.to_usize() < internal_node_count,
        "test package should not contain external nodes before the tampered node",
    );

    let spoofed_digest = hash_string_to_word("spoofed-preassembled-dependency-digest");
    assert_ne!(
        spoofed_digest,
        forest[target_node].digest(),
        "spoofed digest must differ from the original node digest",
    );

    let mut spoofed_digest_bytes = Vec::new();
    spoofed_digest.write_into(&mut spoofed_digest_bytes);
    assert_eq!(spoofed_digest_bytes.len(), 32, "Word must serialize to 32 bytes");

    let digest_offset =
        forest_offset + node_hashes_start + target_node.to_usize() * spoofed_digest_bytes.len();
    output_bytes[digest_offset..digest_offset + spoofed_digest_bytes.len()]
        .copy_from_slice(&spoofed_digest_bytes);

    package.write_trailer_into(&mut output_bytes);

    output_bytes
}

fn locate_first_node_hash(bytes: &[u8]) -> (usize, usize) {
    // Header: magic[4] + flags[1] + version[3]
    let mut offset = 0usize;
    offset += 4;
    offset += 1;
    offset += 3;

    let internal_node_count = read_usize_vint64(bytes, &mut offset);
    let external_node_count = read_usize_vint64(bytes, &mut offset);
    let node_count = internal_node_count
        .checked_add(external_node_count)
        .expect("node count overflow");

    // Roots: len (usize) + elements (u32 LE)
    let roots_len = read_usize_vint64(bytes, &mut offset);
    offset += roots_len * 4;

    // Basic block data: len (usize) + bytes
    let bb_len = read_usize_vint64(bytes, &mut offset);
    offset += bb_len;

    offset += node_count * 8;
    offset += external_node_count * 32;

    (offset, internal_node_count)
}

fn read_usize_vint64(bytes: &[u8], offset: &mut usize) -> usize {
    // This test patches raw bytes in place, so it needs byte offsets that
    // ByteReader::read_usize does not expose.
    let first_byte = bytes.get(*offset).copied().expect("out-of-bounds vint64 peek");
    let length = first_byte.trailing_zeros() as usize + 1;

    if length == 9 {
        *offset += 1;
        let end = (*offset).checked_add(8).expect("offset overflow while reading vint64");
        let chunk: [u8; 8] = bytes[*offset..end].try_into().expect("out-of-bounds vint64");
        *offset = end;
        let value = u64::from_le_bytes(chunk);
        usize::try_from(value).expect("encoded usize does not fit host usize")
    } else {
        let end = (*offset).checked_add(length).expect("offset overflow while reading vint64");
        let mut encoded = [0u8; 8];
        encoded[..length].copy_from_slice(&bytes[*offset..end]);
        *offset = end;
        let value = u64::from_le_bytes(encoded) >> length;
        usize::try_from(value).expect("encoded usize does not fit host usize")
    }
}

// PACKAGE POST-PROCESSORS
// ================================================================================================

/// A test processor that records its invocation and appends a marker custom section, so a test
/// can observe both the invocation order and the package mutation.
struct MarkerPostProcessor {
    tag: &'static str,
    invocations: Arc<std::sync::Mutex<Vec<&'static str>>>,
}

impl PackagePostProcessor for MarkerPostProcessor {
    fn post_process(
        &self,
        package: &mut MastPackage,
        context: &PostProcessContext<'_>,
    ) -> Result<(), Report> {
        // The context must expose the resolved project manifest of the package under assembly.
        assert!(context.assembly.manifest_path.ends_with("miden-project.toml"));
        self.invocations.lock().unwrap().push(self.tag);
        package
            .sections
            .push(Section::new(SectionId::custom(self.tag).unwrap(), Vec::new()));
        Ok(())
    }
}

/// Writes a minimal library project and returns its manifest path.
fn write_post_processor_fixture(tempdir: &TempDir) -> PathBuf {
    let manifest_path = tempdir.path().join("miden-project.toml");
    write_file(
        &manifest_path,
        r#"[package]
name = "postproc"
version = "1.0.0"

[lib]
path = "lib.masm"
"#,
    );
    write_file(
        &tempdir.path().join("lib.masm"),
        r#"pub proc helper
    push.1
    push.2
    add
end
"#,
    );
    manifest_path
}

#[test]
fn package_post_processors_default_to_empty() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = write_post_processor_fixture(&tempdir);

    let mut registry = TestRegistry::default();
    let mut project_assembler =
        Assembler::default().for_project_at_path(&manifest_path, &mut registry).unwrap();
    assert!(project_assembler.post_processors.is_empty());

    let package = project_assembler
        .assemble(ProjectTargetSelector::Library, "dev")
        .expect("assembly without post-processors should succeed");
    assert!(
        !package
            .sections
            .iter()
            .any(|section| section.id == SectionId::custom("pp-a").unwrap())
    );
}

#[test]
fn package_post_processors_run_in_registration_order() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = write_post_processor_fixture(&tempdir);

    let invocations = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut registry = TestRegistry::default();
    let mut project_assembler =
        Assembler::default().for_project_at_path(&manifest_path, &mut registry).unwrap();
    project_assembler
        .with_package_post_processor(MarkerPostProcessor {
            tag: "pp-a",
            invocations: invocations.clone(),
        })
        .with_package_post_processor(MarkerPostProcessor {
            tag: "pp-b",
            invocations: invocations.clone(),
        });

    let package = project_assembler
        .assemble(ProjectTargetSelector::Library, "dev")
        .expect("assembly with post-processors should succeed");

    assert_eq!(invocations.lock().unwrap().as_slice(), &["pp-a", "pp-b"]);
    let marker_positions: Vec<_> = package
        .sections
        .iter()
        .enumerate()
        .filter_map(|(index, section)| {
            (section.id == SectionId::custom("pp-a").unwrap()
                || section.id == SectionId::custom("pp-b").unwrap())
            .then_some((index, section.id.clone()))
        })
        .collect();
    assert_eq!(marker_positions.len(), 2);
    // The sections appear in registration order because the processors run in that order.
    assert_eq!(marker_positions[0].1, SectionId::custom("pp-a").unwrap());
    assert_eq!(marker_positions[1].1, SectionId::custom("pp-b").unwrap());
}

#[test]
fn manually_provided_sources_skip_package_post_processors() {
    let tempdir = TempDir::new().unwrap();
    let manifest_path = write_post_processor_fixture(&tempdir);

    let invocations = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut registry = TestRegistry::default();
    let mut project_assembler =
        Assembler::default().for_project_at_path(&manifest_path, &mut registry).unwrap();
    project_assembler.with_package_post_processor(MarkerPostProcessor {
        tag: "pp-manual",
        invocations: invocations.clone(),
    });

    let project = project_assembler.project.clone();
    let target = ProjectTargetSelector::Library.select_target(project.as_ref()).unwrap();
    let source_manager = project_assembler.assembler.source_manager();
    let root_path = tempdir.path().join("lib.masm").canonicalize().unwrap();
    let (root, support) = miden_assembly_syntax::parser::read_modules_from_root(
        &root_path,
        Some(target.namespace.inner().clone()),
        Some(ModuleKind::Library),
        source_manager,
        false,
    )
    .unwrap();

    let root_id = project_assembler.dependency_graph.root().clone();
    let mut cache = BTreeMap::new();
    let resolved = match project_assembler
        .assemble_source_package(
            root_id,
            project,
            &target,
            "dev",
            InterruptedTargetRole::Root,
            None,
            Some(ProjectSourceInputs { root, support }),
            None,
            &mut cache,
        )
        .expect("assembly from manual sources should succeed")
    {
        ControlFlow::Continue(resolved) => resolved,
        ControlFlow::Break(_) => panic!("assembly should not be interrupted"),
    };

    assert!(invocations.lock().unwrap().is_empty());
    assert!(
        !resolved
            .package
            .sections
            .iter()
            .any(|section| section.id == SectionId::custom("pp-manual").unwrap())
    );
}

#[test]
fn source_dependencies_skip_package_post_processors() {
    let tempdir = TempDir::new().unwrap();

    let dep_dir = tempdir.path().join("pathdep");
    write_file(
        &dep_dir.join("miden-project.toml"),
        r#"[package]
name = "pathdep"
version = "1.0.0"

[lib]
path = "lib.masm"
namespace = "deps::pathdep"
"#,
    );
    write_file(
        &dep_dir.join("lib.masm"),
        r#"pub proc leaf
    push.7
    drop
end
"#,
    );

    let root_dir = tempdir.path().join("root");
    let root_manifest = root_dir.join("miden-project.toml");
    write_file(
        &root_manifest,
        r#"[package]
name = "root"
version = "1.0.0"

[lib]
path = "lib.masm"

[dependencies]
pathdep = { path = "../pathdep", linkage = "static" }
"#,
    );
    write_file(
        &root_dir.join("lib.masm"),
        r#"use ::deps::pathdep

pub proc entry
    exec.pathdep::leaf
end
"#,
    );

    let invocations = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut registry = TestRegistry::default();
    let mut project_assembler =
        Assembler::default().for_project_at_path(&root_manifest, &mut registry).unwrap();
    project_assembler.with_package_post_processor(MarkerPostProcessor {
        tag: "pp-root-only",
        invocations: invocations.clone(),
    });

    let package = project_assembler
        .assemble(ProjectTargetSelector::Library, "dev")
        .expect("the root and its source dependency assemble");

    // The processor ran exactly once — for the root package, not for the source dependency —
    // and the one marker section sits on the root package.
    assert_eq!(invocations.lock().unwrap().len(), 1);
    assert!(
        package
            .sections
            .iter()
            .any(|section| section.id == SectionId::custom("pp-root-only").unwrap())
    );
}
