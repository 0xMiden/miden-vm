use miden_assembly::Assembler;
use miden_core::{
    field::PrimeField64,
    mast::{BasicBlockNodeBuilder, MastForest},
};
use miden_processor::{
    AceError, DefaultHost, Felt, MemoryError, Processor, ProcessorError, Program, StackInputs,
    operation::Operation,
    trace::chiplets::{MAX_ACE_ROWS, MAX_EVAL_CIRCUIT_WIRES},
};

#[test]
fn eval_circuit_overflow_panic_check() {
    let ptr = Felt::new_unchecked(0);
    let n_read = Felt::new_unchecked(Felt::ORDER_U64 - 3); // = 2^64 - 2^32 - 2
    let n_eval = Felt::new_unchecked((1u64 << 32) + 4); // = 2^32 + 4

    let stack_inputs = StackInputs::new(&[ptr, n_read, n_eval]).unwrap();

    let program = eval_circuit_program();

    let mut host = DefaultHost::default();
    let execution = Processor::new(&program).with_stack_inputs(stack_inputs).execute();

    // Namely, this checks that execution doesn't panic due to an overflow.
    assert!(matches!(
        execution.run_sync(&mut host).unwrap_err().kind(),
        ProcessorError::Ace(AceError(_))
    ));
}

#[test]
fn eval_circuit_rejects_excessive_wires_before_memory_access() {
    let program = eval_circuit_program();
    let limit = MAX_EVAL_CIRCUIT_WIRES;
    // READ-heavy and EVAL-heavy circuits, both two wires above the limit.
    for (num_read, num_eval) in [(limit - 2, 4), (2, limit)] {
        // An unaligned pointer would produce a memory error if execution reached the READ loop.
        let stack_inputs =
            StackInputs::new(&[Felt::new_unchecked(1), Felt::from(num_read), Felt::from(num_eval)])
                .unwrap();
        let error = Processor::new(&program)
            .with_stack_inputs(stack_inputs)
            .execute()
            .run_sync(&mut DefaultHost::default())
            .unwrap_err();
        let ProcessorError::Ace(AceError(message)) = error.kind() else {
            panic!("expected an ACE resource-limit error, got {error}");
        };
        assert_eq!(*message, format!("num of wires cannot exceed {limit} but was {}", limit + 2));
    }
}

#[test]
fn eval_circuit_checks_the_whole_address_range() {
    // Place x - x gates in the last word. The preceding word holds two unwritten inputs.
    let gate = 5 + (5_u64 << 30);
    let source = format!(
        "begin push.{gate}.{gate}.{gate}.{gate}.{} mem_storew_be dropw eval_circuit end",
        u32::MAX - 3
    );
    let program = Assembler::default()
        .assemble_program("program", source)
        .unwrap()
        .unwrap_program();
    // Two extension inputs and four gates occupy eight consecutive addresses.
    for ptr in [1, u32::MAX - 3, u32::MAX - 7] {
        let stack = [ptr, 2, 4].map(Felt::from);
        let result = Processor::new(&program)
            .with_stack_inputs(StackInputs::new(&stack).unwrap())
            .record_witness()
            .run_sync(&mut DefaultHost::default());
        if ptr == 1 {
            assert!(matches!(
                result.unwrap_err().kind(),
                ProcessorError::Memory(MemoryError::UnalignedWordAccess { .. })
            ));
        } else if ptr == u32::MAX - 3 {
            assert!(matches!(
                result.unwrap_err().kind(),
                ProcessorError::Memory(MemoryError::AddressOutOfBounds { .. })
            ));
        } else {
            result.unwrap();
        }
    }
}

#[test]
fn eval_circuit_row_budget_across_calls() {
    // Each call reads 16,380 unwritten words and evaluates four x - x gates. The first
    // 63 calls enter fresh contexts. Two more input wires on the last call cost one extra row.
    let rows = 1 << 14;
    let calls = MAX_ACE_ROWS / rows;
    let inputs = (rows - 4) * 2;
    let id = (inputs + 4 - 1) as u64;
    let gate = id + (id << 30);
    for extra in [0, 2] {
        let source = format!(
            r#"
            proc evaluate
                push.{gate}.{gate}.{gate}.{gate}.{} mem_storew_be dropw
                push.4.{inputs}.0 eval_circuit drop drop drop
            end
            begin
                repeat.{} call.evaluate end
                push.{gate}.{gate}.{gate}.{gate}.{} mem_storew_be dropw
                push.4.{}.0 eval_circuit drop drop drop
            end
            "#,
            2 * inputs,
            calls - 1,
            2 * (inputs + extra),
            inputs + extra,
        );
        let program = Assembler::default()
            .assemble_program("program", source)
            .unwrap()
            .unwrap_program();
        let mut host = DefaultHost::default();
        let result = Processor::new(&program)
            .record_witness()
            .start()
            .unwrap()
            .run_to_completion_sync(&mut host);
        if extra == 0 {
            let lengths = result.unwrap().trace_len_upper_bound().unwrap();
            assert_eq!(lengths.chiplets().ace_chiplet_len(), MAX_ACE_ROWS);
        } else {
            let error = result.err().expect("one row over budget must fail");
            assert!(matches!(error.kind(), ProcessorError::Ace(AceError(message))
                if message == &format!("ACE trace cannot exceed {MAX_ACE_ROWS} rows")));
            // Execution without recording still enforces only the per-circuit wire limit.
            Processor::new(&program).execute().run_sync(&mut host).unwrap();
        }
    }
}

fn eval_circuit_program() -> Program {
    let mut forest = MastForest::new();
    let root = BasicBlockNodeBuilder::new(vec![Operation::EvalCircuit])
        .add_to_forest(&mut forest)
        .unwrap();
    forest.make_root(root);
    Program::new(forest.into(), root)
}
