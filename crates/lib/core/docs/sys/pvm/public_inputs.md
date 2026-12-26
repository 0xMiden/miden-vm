
## miden::core::sys::pvm::public_inputs
| Procedure | Description |
| ----------- | ------------- |
| stage_public_root | Stores the deferred root as the PVM's four base-field public values.<br /><br />The ACE READ layout represents each base value as a quadratic-extension element, so the root<br />is stored as `[D0, 0, D1, 0, D2, 0, D3, 0]` at the generated public-input boundary. Every cell<br />is overwritten, including the zero coordinates, so sequential verification cannot read stale<br />relation state.<br /><br />Inputs:  [D0, D1, D2, D3, ...]<br />Outputs: [...]<br /> |
| process_public_inputs | Observe the four deferred-root elements followed by the twelve original AIR heights<br />in ChipletAir order. The geometry block already included the AIR count.<br /><br />Inputs:  [...]<br />Outputs: [...]<br /> |
