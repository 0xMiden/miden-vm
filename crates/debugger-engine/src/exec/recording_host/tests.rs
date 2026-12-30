use alloc::{string::ToString, sync::Arc};
use std::sync::atomic::{AtomicUsize, Ordering};

use miden_assembly::{Assembler, DefaultSourceManager};
use miden_processor::{
    DefaultHost, Processor, ProcessorError, ProcessorState,
    event::{EventName, TraceError},
};

use super::{EventMutationRecorder, RecordingHost};
use crate::exec::poll_immediately;

#[test]
fn trace_handler_errors_preserve_the_registered_name() {
    let package = Assembler::new(Arc::new(DefaultSourceManager::default()))
        .assemble_program("program", "begin trace.event(\"test::reject\") end")
        .unwrap();
    let mut host = DefaultHost::default();
    let name = EventName::new("test::reject");
    host.register_trace_handler(
        name.clone(),
        Arc::new(|_: &ProcessorState<'_>| -> Result<(), TraceError> {
            Err(std::io::Error::other("trace rejected").into())
        }),
    )
    .unwrap();
    let mut recording = RecordingHost::new(&mut host, None, None);
    let error =
        poll_immediately(Processor::new(&package.unwrap_program()).execute().run(&mut recording))
            .expect_err("the trace handler must reject execution");
    let ProcessorError::Event { event_id, event_name, source: error } = error.kind() else {
        panic!("unexpected execution error: {error:?}");
    };
    assert_eq!(*event_id, name.to_event_id());
    assert_eq!(event_name.as_ref(), Some(&name));
    assert_eq!(error.to_string(), "trace rejected");
}

#[test]
fn trace_callbacks_do_not_add_advice_events() {
    let package = Assembler::new(Arc::new(DefaultSourceManager::default()))
        .assemble_program(
            "program",
            "begin trace.event(\"test::observe\") emit.event(\"test::event\") \
             trace.event(\"test::unhandled\") end",
        )
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let mut host = DefaultHost::default();
    host.register_trace_handler(
        EventName::new("test::observe"),
        Arc::new(move |_: &ProcessorState<'_>| -> Result<(), TraceError> {
            observed.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }),
    )
    .unwrap();
    host.register_handler(
        EventName::new("test::event"),
        Arc::new(|_: &ProcessorState<'_>| Ok(alloc::vec::Vec::new())),
    )
    .unwrap();
    let events = EventMutationRecorder::new();
    let mut recording = RecordingHost::new(&mut host, Some(events.clone()), None);
    poll_immediately(Processor::new(&package.unwrap_program()).execute().run(&mut recording))
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let log = events.snapshot();
    assert_eq!(log.len(), 1, "only the regular event belongs in the advice replay log");
    assert!(log[0].is_empty());
}

#[test]
fn replay_restores_library_advice_without_a_live_handler() {
    use miden_core::{Felt, ONE, Word, advice::AdviceMap, program::StackInputs};
    use miden_processor::advice::AdviceMutation;
    use miden_utils_testing::runtime_advice::{LOAD, assemble, load_table};

    use crate::exec::{ExecutionConfig, Executor, MastForestRecorder, ReplaySnapshot};

    let manager = Arc::new(DefaultSourceManager::default());
    let (package, library) = assemble(manager.clone());
    let mut host = DefaultHost::default().with_library(library.mast_forest()).unwrap();
    host.register_handler(LOAD, Arc::new(load_table)).unwrap();
    let events = EventMutationRecorder::new();
    let forests = MastForestRecorder::new();
    let mut recording = RecordingHost::new(&mut host, Some(events.clone()), Some(forests.clone()));
    let stack_inputs = StackInputs::new(&[ONE]).unwrap();
    let output = poll_immediately(
        Processor::new(&package.unwrap_program())
            .with_stack_inputs(stack_inputs)
            .execute()
            .run(&mut recording),
    )
    .unwrap();
    assert_eq!(output.stack.get_element(0), Some(Felt::from_u32(42)));

    let snapshot = ReplaySnapshot {
        package,
        stack_inputs,
        advice_inputs: Default::default(),
        options: Default::default(),
        mast_forests: forests.snapshot(),
        event_log: events.take(),
    };
    let restored = ReplaySnapshot::read_from_bytes(&snapshot.to_bytes().unwrap()).unwrap();
    assert_eq!(restored.mast_forests.len(), 1);
    assert_eq!(
        restored.mast_forests[0].mast_forest().commitment(),
        library.mast_forest_commitment()
    );
    let table = AdviceMap::from_iter([(Word::empty(), vec![Felt::from_u32(21)])]);
    assert_eq!(restored.event_log, [vec![AdviceMutation::extend_map(table)], vec![]]);

    let executor = Executor::from_config(ExecutionConfig {
        inputs: restored.stack_inputs,
        advice_inputs: restored.advice_inputs,
        options: restored.options,
    });
    let mut replay = executor.into_debug_with_replay(
        restored.package,
        manager,
        restored.mast_forests,
        restored.event_log.into(),
    );
    while !replay.stopped {
        replay.step().unwrap();
    }
    assert_eq!(replay.into_execution_trace().into_outputs(), output.stack);
}
