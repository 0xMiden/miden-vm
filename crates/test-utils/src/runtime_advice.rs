//! A dynamically linked library that requests its data on first use.

use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};

use miden_assembly::{Assembler, DefaultSourceManager, Linkage, ast::Module};
use miden_core::{Felt, Word, advice::AdviceMap, events::EventName};
use miden_mast_package::Package;
use miden_processor::{ProcessorState, advice::AdviceMutation, event::EventError};

pub const LOAD: EventName = EventName::new("example::load_table");

/// Return the same value on both calls, without masking a conflicting input.
pub fn load_table(state: &ProcessorState<'_>) -> Result<Vec<AdviceMutation>, EventError> {
    let value = Felt::from_u32(21);
    let key = Word::empty();
    if state.advice_provider().get_mapped_values(&key) == Some(&[value]) {
        return Ok(vec![]);
    }
    Ok(vec![AdviceMutation::extend_map(AdviceMap::from_iter([(key, vec![value])]))])
}

/// The caller adds the initial key presence flag to the sum of two reads.
/// A zero stack input skips the library entirely.
pub fn assemble(manager: Arc<DefaultSourceManager>) -> (Arc<Package>, Arc<Package>) {
    let mut assembler = Assembler::new(manager);
    let library: Arc<Package> = assembler
        .clone()
        .assemble_library(
            "example",
            r#"
            namespace example::table
            pub proc read
                emit.event("example::load_table")
                padw adv.push_mapval dropw adv_push
            end
            "#,
            None::<Box<Module>>,
        )
        .unwrap()
        .into();
    assembler.link_package(library.clone(), Linkage::Dynamic).unwrap();
    let program = assembler
        .assemble_program(
            "program",
            "
            use example::table
            begin
                if.true
                    padw adv.has_mapkey dropw adv_push
                    exec.table::read add
                    padw adv.has_mapkey dropw adv_push assert
                    exec.table::read add
                    swap drop
                end
            end
            ",
        )
        .unwrap();
    assert!(program.mast_forest().advice_map().is_empty());
    assert!(library.mast_forest().advice_map().is_empty());
    (program.into(), library)
}
