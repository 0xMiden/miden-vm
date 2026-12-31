use std::sync::{Arc, Mutex};

use miden_core::{Felt, ONE, Word, program::StackInputs};
use miden_processor::{
    DefaultHost, ExecutionOptions, Processor, ProcessorError, ProcessorState,
    advice::{AdviceError, AdviceInputs, AdviceMap, AdviceMutation, AdviceProvider},
};
use miden_utils_testing::runtime_advice::{LOAD, assemble, load_table};

#[test]
fn library_advice_appears_on_first_use() {
    let (package, library) = assemble(Arc::default());
    let program = package.unwrap_program();
    let mut host = DefaultHost::default();
    let batches = Arc::new(Mutex::new(Vec::new()));
    let log = batches.clone();
    let handler = move |state: &ProcessorState| {
        let mutations = load_table(state)?;
        log.lock().unwrap().push(match mutations.as_slice() {
            [] => None,
            [AdviceMutation::ExtendMap { map }] => Some(map.clone()),
            other => panic!("unexpected advice mutations: {other:?}"),
        });
        Ok(mutations)
    };
    host.register_handler(LOAD, Arc::new(handler)).unwrap();
    let take_batches = || std::mem::take(&mut *batches.lock().unwrap());
    let request = || Processor::new(&program).with_stack_inputs(StackInputs::new(&[ONE]).unwrap());

    let unused = Processor::new(&program).execute().run_sync(&mut host).unwrap();
    assert!(!unused.advice.contains_map_key(&Word::empty()));

    let digest = library.mast_forest().procedure_digests().next().unwrap();
    let missing = request().execute().run_sync(&mut host).unwrap_err();
    assert!(matches!(
        missing.kind(),
        ProcessorError::ProcedureNotFound { root_digest } if *root_digest == digest
    ));
    assert!(take_batches().is_empty());

    host.load_library(library.mast_forest()).unwrap();
    let unused = Processor::new(&program).execute().run_sync(&mut host).unwrap();
    assert!(!unused.advice.contains_map_key(&Word::empty()));
    assert!(take_batches().is_empty());

    let output = request().execute().run_sync(&mut host).unwrap();
    assert_eq!(output.stack.get_element(0), Some(Felt::from_u32(42)));
    let table = AdviceMap::from_iter([(Word::empty(), vec![Felt::from_u32(21)])]);
    assert_eq!(take_batches(), [Some(table), None]);

    // Preloading the same value changes the flag observed before the first read.
    let initial = |value| AdviceInputs::default().with_map([(Word::empty(), vec![value])]);
    let eager = request()
        .with_advice(initial(Felt::from_u32(21)))
        .execute()
        .run_sync(&mut host)
        .unwrap();
    assert_eq!(eager.stack.get_element(0), Some(Felt::from_u32(43)));
    assert_eq!(take_batches(), [None, None]);

    let error = request().with_advice(initial(ONE)).execute().run_sync(&mut host).unwrap_err();
    assert!(matches!(
        error.into_kind(),
        ProcessorError::Advice(AdviceError::MapKeyAlreadyPresent { key, prev_values, new_values })
            if key == Word::empty() && prev_values == [ONE] && new_values == [Felt::from_u32(21)]
    ));
}

#[test]
fn library_advice_is_charged_when_the_event_runs() {
    let (package, library) = assemble(Arc::default());
    let program = package.unwrap_program();
    let mut host = DefaultHost::default().with_library(library.mast_forest()).unwrap();
    host.register_handler(LOAD, Arc::new(load_table)).unwrap();

    let options = ExecutionOptions::default().with_max_advice_size_bytes(0);
    let AdviceError::SizeBudgetExceeded { current, .. } =
        AdviceProvider::new(AdviceInputs::default(), &options).unwrap_err()
    else {
        panic!("the empty Merkle store takes some of the budget");
    };
    // Allow the presence flag on the advice stack, but not the 40-byte table entry.
    let session = Processor::new(&program)
        .with_stack_inputs(StackInputs::new(&[ONE]).unwrap())
        .with_options(options.with_max_advice_size_bytes(current + 8))
        .execute()
        .start()
        .unwrap();
    let error = session.run_sync(&mut host).unwrap_err();
    assert!(matches!(
        error.into_kind(),
        ProcessorError::Advice(AdviceError::SizeBudgetExceeded { current: used, added: 40, max })
            if used == current && max == current + 8
    ));
}
