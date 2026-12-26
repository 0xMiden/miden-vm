
## miden::core::stark::protocol_params
| Procedure | Description |
| ----------- | ------------- |
| validate | Checks geometry and grinding at the start of a ProtocolParams record. Verification adds<br />a minimum query count. The verifier and estimators check their respective mode requirements<br />and require the declared schedule to cover all active folds once the capacity is known.<br /><br />Inputs:  [ptr, ...]<br />Outputs: [...]<br /> |
