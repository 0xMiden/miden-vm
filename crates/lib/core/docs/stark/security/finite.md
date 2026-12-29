
## miden::core::stark::security::finite
| Procedure | Description |
| ----------- | ------------- |
| compute_finite_security_level | Returns a lower bound in bits on the finite Johnson/DKT security level of a verified<br />VM or precompile proof. Supply the descriptor returned by the recursive verifier.<br />The caller must compare the result with its required minimum.<br /><br />The core library's event handler supplies a Merkle opening for the proof shape.<br />The estimator authenticates the round bounds for one agreement count and applies<br />the query count and grinding schedule from the descriptor. A suboptimal choice<br />of agreement count can lower the result.<br /><br />Inputs:  [descriptor(12), ...]<br />Outputs: [level, ...]<br /> |
