fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    #[cfg(feature = "masm")]
    assemble_verifier_programs();
}

#[cfg(feature = "masm")]
fn assemble_verifier_programs() {
    use std::{env, path::PathBuf};

    use miden_assembly::{Assembler, Linkage};
    use miden_core_lib::CoreLibrary;

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo provides OUT_DIR"));
    let core_lib = CoreLibrary::default();
    let assembler = Assembler::default()
        .with_package(core_lib.package(), Linkage::Dynamic)
        .expect("link the embedded core library");

    for (relation, root) in [
        ("vm", core_lib.vm_recursive_verifier_root()),
        ("pvm", core_lib.pvm_recursive_verifier_root()),
    ] {
        // Advice must use the same procedure root that the assembler resolves for procref.
        std::fs::write(out_dir.join(format!("{relation}.root")), root.as_bytes())
            .expect("write recursive verifier root");

        // The input word is the claim commitment used by the relation's advice builder. Preserve
        // it while fetching the request, then retain the verifier's result as the program output.
        let source = format!(
            "use miden::core::sys
             use miden::core::sys::{relation}
             begin
                 dupw procref.{relation}::verify_proof exec.sys::build_proof_request_key
                 adv.push_mapval dropw
                 exec.{relation}::verify_proof
                 exec.sys::truncate_stack
             end"
        );
        assembler
            .clone()
            .assemble_program(relation, source)
            .expect("assemble recursive verification program")
            .unwrap_program()
            .write_to_file(out_dir.join(format!("{relation}.masb")))
            .expect("write recursive verification program");
    }
}
