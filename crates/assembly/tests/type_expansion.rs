#![cfg(feature = "std")]

use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use miden_assembly::{Assembler, DefaultSourceManager, ModuleParser, ast};

#[derive(Clone, Copy, Debug)]
enum Wrapper {
    Array,
    Pointer,
    Struct,
}

// Every reference points to the previous declaration. Each local expression is shallow,
// while resolution must compose the declarations with their nested type expressions.
#[derive(Clone, Debug)]
struct TypeCase {
    layers: Vec<Vec<Wrapper>>,
}
impl TypeCase {
    fn source(&self) -> String {
        let mut source = String::from("namespace depth_property\n");
        for (index, wrappers) in self.layers.iter().enumerate() {
            let mut ty = if index == 0 {
                String::from("felt")
            } else {
                format!("T{}", index - 1)
            };
            for wrapper in wrappers {
                ty = match wrapper {
                    Wrapper::Array => format!("[{ty}; 1]"),
                    Wrapper::Pointer => format!("ptr<{ty}>"),
                    Wrapper::Struct => format!("struct {{ value: {ty} }}"),
                };
            }
            source.push_str(&format!("pub type T{index} = {ty}\n"));
        }
        let last = self.layers.len() - 1;
        source.push_str(&format!("pub proc check(value: T{last}) -> T{last}\n    nop\nend\n"));
        source
    }
}
struct Outcome {
    success: bool,
    output: String,
}
fn subprocess(source: &str) -> Outcome {
    assert!(source.len() <= 65_536, "bounded generator exceeded source budget");
    let mut input = tempfile::NamedTempFile::new().unwrap();
    input.write_all(source.as_bytes()).unwrap();
    let output = tempfile::NamedTempFile::new().unwrap();
    let capture = output.reopen().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "type_expansion_subprocess",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("MIDEN_TYPE_EXPANSION_INPUT", input.path())
        .stdout(Stdio::from(capture.try_clone().unwrap()))
        .stderr(Stdio::from(capture))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        thread::sleep(Duration::from_millis(5));
    };
    let output = fs::read_to_string(output.path()).unwrap();
    Outcome {
        success: status.is_some_and(|status| status.success())
            && output.contains("PARSER_ACCEPTED"),
        output: format!("status={status:?}\n{output}"),
    }
}
#[test]
#[ignore = "invoked by the subprocess harness with an input fixture"]
fn type_expansion_subprocess() {
    let path = std::env::var_os("MIDEN_TYPE_EXPANSION_INPUT")
        .expect("subprocess fixture path is required");
    let source = fs::read_to_string(path).unwrap();
    let manager = Arc::new(DefaultSourceManager::default());
    let module = ModuleParser::new(Some(ast::ModuleKind::Library))
        .parse_str(None, source, manager.clone())
        .unwrap_or_else(|error| panic!("PARSER_REJECTED: {error}"));
    eprintln!("PARSER_ACCEPTED");
    thread::Builder::new()
        .name(String::from("type-assembly-2mib"))
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            eprintln!("ASSEMBLY_STARTED stack_bytes=2097152");
            match Assembler::new(manager).assemble_library(
                "depth-property",
                module,
                Vec::<Box<ast::Module>>::new(),
            ) {
                Ok(_) => eprintln!("ASSEMBLY_SUCCEEDED"),
                Err(error) => {
                    assert!(matches!(
                        error.downcast_ref::<miden_assembly::LinkerError>(),
                        Some(miden_assembly::LinkerError::SymbolResolution(error))
                            if matches!(**error, ast::SymbolResolutionError::TypeExpressionDepthExceeded { max_depth: 256, .. })
                    ), "unexpected assembly diagnostic: {error:?}");
                    eprintln!("ASSEMBLY_DEPTH_DIAGNOSTIC");
                },
            }
        })
        .unwrap()
        .join()
        .expect("assembly thread panicked");
}
#[test]
fn ordinary_type_expansion_controls() {
    use Wrapper::{Array, Pointer, Struct};

    for layers in [
        vec![vec![]],
        vec![vec![Array], vec![Pointer], vec![Struct]],
        vec![vec![Array, Pointer, Struct]; 4],
    ] {
        let source = TypeCase { layers }.source();
        let outcome = subprocess(&source);
        assert!(
            outcome.success && outcome.output.contains("ASSEMBLY_SUCCEEDED"),
            "{}\n{source}",
            outcome.output
        );
    }
}
#[test]
fn composed_type_expansion_returns_a_depth_diagnostic() {
    let source = include_str!("fixtures/type-expansion-depth.masm");
    let outcome = subprocess(source);
    assert!(
        outcome.success && outcome.output.contains("ASSEMBLY_DEPTH_DIAGNOSTIC"),
        "{}",
        outcome.output
    );
}
