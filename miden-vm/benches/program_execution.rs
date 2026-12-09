//! Measure execution, witness recording, and execution through VM trace construction.

use std::hint::black_box;

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use miden_core_lib::CoreLibrary;
use miden_processor::{ExecutionOptions, Processor, advice::AdviceInputs};
use miden_vm::{Assembler, DefaultHost, StackInputs, internal::InputFile};
use tokio::runtime::Runtime;
use walkdir::WalkDir;

/// The size of each trace fragment (in rows) when recording a witness.
const TRACE_FRAGMENT_SIZE: usize = 1024;

fn program_execution(c: &mut Criterion) {
    let mut examples = Vec::new();
    for entry in WalkDir::new("masm-examples") {
        let entry = entry.expect("failed to read MASM example directory");
        let path = entry.path();
        if !entry.file_type().is_file() || path.extension().is_none_or(|ext| ext != "masm") {
            continue;
        }

        let (stack_inputs, advice_inputs) = if path.with_extension("inputs").try_exists().unwrap() {
            let inputs = InputFile::read(&None, path).expect("failed to read example inputs");
            (inputs.parse_stack_inputs().unwrap(), inputs.parse_advice_inputs().unwrap())
        } else {
            (StackInputs::default(), AdviceInputs::default())
        };
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let source = std::fs::read_to_string(path).unwrap();
        let mut assembler = Assembler::default();
        assembler
            .link_package(CoreLibrary::default().package(), miden_assembly::Linkage::Dynamic)
            .expect("failed to load core library");
        let program = assembler
            .assemble_program("program", &source)
            .expect("failed to compile example")
            .unwrap_program();
        examples.push((name, program, stack_inputs, advice_inputs));
    }

    let runtime = Runtime::new().unwrap();
    let mut group = c.benchmark_group("program_execution_fast");
    for (name, program, stack_inputs, advice_inputs) in &examples {
        group.bench_function(name, |bench| {
            bench.to_async(&runtime).iter_batched(
                || {
                    let host =
                        DefaultHost::default().with_library(&CoreLibrary::default()).unwrap();
                    let execution = Processor::new(program)
                        .with_stack_inputs(*stack_inputs)
                        .with_advice(advice_inputs.clone())
                        .execute()
                        .prepare()
                        .expect("advice inputs should fit advice map limits");
                    (host, execution)
                },
                |(mut host, execution)| async move {
                    execution.run(&mut host).await.unwrap();
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();

    for (group_name, build_trace) in [("program_execution", false), ("build_trace", true)] {
        let mut group = c.benchmark_group(group_name);
        for (name, program, stack_inputs, advice_inputs) in &examples {
            group.bench_function(name, |bench| {
                let prepare = || {
                    let host =
                        DefaultHost::default().with_library(&CoreLibrary::default()).unwrap();
                    let options = ExecutionOptions::default()
                        .with_core_trace_fragment_size(TRACE_FRAGMENT_SIZE)
                        .unwrap();
                    let execution = Processor::new(program)
                        .with_stack_inputs(*stack_inputs)
                        .with_advice(advice_inputs.clone())
                        .with_options(options)
                        .record_witness()
                        .prepare()
                        .expect("processor advice inputs should fit advice map limits");
                    (host, execution)
                };
                bench.to_async(&runtime).iter_batched(
                    prepare,
                    |(mut host, execution)| async move {
                        let witness = execution.run(&mut host).await.unwrap().witness;
                        if build_trace {
                            let (vm_witness, _) = witness.into_parts();
                            let trace = vm_witness
                                .build_trace(&miden_vm_stark::memory::default_budget())
                                .unwrap();
                            black_box(trace);
                        } else {
                            black_box(witness);
                        }
                    },
                    BatchSize::SmallInput,
                );
            });
        }
        group.finish();
    }
}

criterion_group!(benchmark, program_execution);
criterion_main!(benchmark);
