---
title: "Runtime advice"
sidebar_position: 4
---

# Runtime advice

Keep a lookup key in the program and supply its values when you run it.
For example, save this program as `table.masm`. It looks up the word
`[2, 3, 4, 5]` and checks that the first value is 3.

```masm
begin
    push.[2, 3, 4, 5] adv.push_mapval dropw
    adv_push push.3 assert_eq
end
```

Save the following JSON as `table.inputs`. Each key starts with `0x` followed
by the four field elements in order, each encoded in eight little-endian bytes.
The values are JSON numbers. Use an empty array for `operand_stack` when the
program takes no public inputs.

```json
{
  "operand_stack": [],
  "advice_map": {
    "0x0200000000000000030000000000000004000000000000000500000000000000": [3]
  }
}
```

Run `miden-vm run table.masm` to load the adjacent file. Use `--input` to
select another file. A missing key causes the lookup to fail.

In Rust, pass the same entry to the processor before starting execution.

```rust
use miden_core::{Felt, Word};
use miden_processor::{DefaultHost, Processor, advice::AdviceInputs};

let key = Word::from([2u32, 3, 4, 5]);
let advice = AdviceInputs::default().with_map([(key, vec![Felt::from_u32(3)])]);
let output = Processor::new(&program)
    .with_advice(advice)
    .execute()
    .run_sync(&mut DefaultHost::default())?;
```

## Libraries that need data on first use

Startup inputs are visible to the caller before it invokes a library.
If the caller uses `adv.has_mapkey` to decide what to do, preloading a key can
change the result even when the library never runs.

Emit a named [event](./assembly/events.md) in the library before the first
lookup. Route every procedure that needs the data through that step.
For example, put `emit.event("example::load_table")` before the lookup above
and register this handler on the host that loads the library.

```rust
use std::sync::Arc;
use miden_processor::{
    ProcessorState,
    advice::{AdviceMap, AdviceMutation},
    event::{EventError, EventName},
};

let load = move |state: &ProcessorState| -> Result<Vec<AdviceMutation>, EventError> {
    let value = Felt::from_u32(3);
    if state.advice_provider().get_mapped_values(&key) == Some(&[value]) {
        return Ok(vec![]);
    }
    let map = AdviceMap::from_iter([(key, vec![value])]);
    Ok(vec![AdviceMutation::extend_map(map)])
};
host.register_handler(EventName::new("example::load_table"), Arc::new(load))?;
```

Leave this key out of the initial inputs. The first call adds the entry and
the next returns an empty batch. If the key already maps to different values,
the provider rejects the insertion. Verify advice against a trusted value in
the program before using it.

## Read-only data from an older compiler package

The compiler stored each read-only segment under its digest in the package's
forest. Export the map with a version of `miden-mast-package` that can read
the original file and exposes `MastForest::advice_map`. Enable the crate's
`std` feature and use the matching `miden-core` version. The example uses
`serde_json` for the input file and `tempfile` to avoid publishing a partial
write. It uses `anyhow` to identify which operation failed. It exports every
entry because the map does not distinguish compiler data from other advice.

```rust
use std::collections::BTreeMap;
use anyhow::Context;
use miden_core::Felt;
use miden_mast_package::Package;

fn main() -> anyhow::Result<()> {
    let old = Package::deserialize_from_file("old.masp").context("reading old.masp")?;
    let mut map = BTreeMap::new();
    for (key, values) in old.mast_forest().advice_map().iter() {
        let elements: Vec<u64> = values.iter().map(Felt::as_canonical_u64).collect();
        map.insert(key.to_hex(), elements);
    }
    let inputs = serde_json::json!({ "operand_stack": [], "advice_map": map });
    let mut file = tempfile::NamedTempFile::new_in(".").context("creating a file in .")?;
    serde_json::to_writer_pretty(file.as_file_mut(), &inputs)
        .context("writing temporary data for program.inputs")?;
    file.as_file().sync_all().context("syncing temporary data for program.inputs")?;
    file.persist_noclobber("program.inputs").context("publishing program.inputs")?;
    #[cfg(unix)]
    {
        let dir = std::fs::File::open(".")
            .context("program.inputs was published but opening directory '.' failed")?;
        dir.sync_all()
            .context("program.inputs was published but syncing directory '.' failed")?;
    }
    Ok(())
}
```

The example syncs the file before publishing it and leaves an existing
destination untouched. On Unix it also syncs the directory so the new name
survives a crash. If opening or syncing the directory fails, check the published
file before retrying. Other platforms skip the directory sync.

If you already have an input file, merge the exported entries into its
`advice_map` and keep the other inputs. Resolve conflicting values before
running the program. Treat the exported file as private input.

Rebuild the program with the same lookup keys and an empty forest map.
Run `miden-vm run program.masp --input program.inputs` and compare the output
with the old program. Try omitting a required entry to confirm the rebuilt
program actually reads the exported data. The export only transfers advice.
It does not convert the old package format.
