
## miden::core::sys::vm::constraints_eval
| Procedure | Description |
| ----------- | ------------- |
| execute_constraint_evaluation_check | Prepares selector and fold-coefficient inputs, authenticates the ACE circuit, and<br />checks that the circuit evaluates to zero.<br /><br />Requires bounded AIR heights, height-sorted selector IDs and commitment-order IDs, and the<br />relation's public, lookup-boundary, and OOD values in ACE READ order. The transcript<br />must have stored the OOD point and constraint-composition challenges.<br /><br />Inputs:  [...]<br />Outputs: [...]<br /> |
