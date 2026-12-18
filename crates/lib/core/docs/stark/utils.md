
## miden::core::stark::utils
| Procedure | Description |
| ----------- | ------------- |
| load_security_params | Initializes the descriptor's `ProofParameters` in transcript order for uniform FRI grinding.<br />The VM wrapper writes the extra coefficient count and salt width after validating the layout tag.<br /><br />Advice order: [num_queries, query_pow_bits, deep_pow_bits, folding_pow_bits].<br />Inputs:  [...]<br />Outputs: [...]<br /> |
| compute_lde_generator | Compute the LDE domain generator from the log2 of its size.<br />Requires log_domain_size in 1..=32.<br /><br />Input: [log2(domain_size), ..]<br />Output: [domain_gen, ..]<br /> |
| compute_lde_shift | Compute the canonical LDE coset shift from the log2 of its size.<br /><br />This mirrors `LiftedDomain::canonical_lde_shift(log_lde_order)` on the Rust side:<br />`Felt::GENERATOR^(2^(TWO_ADICITY - log_lde_order))`.<br />Requires log_domain_size in 1..=32.<br /><br />Input: [log2(domain_size), ..]<br />Output: [domain_shift, ..]<br /> |
| validate_inputs | Validates generic security parameters for the recursive verifier.<br /><br />The instance-specific wrapper validates shape and stores these parameters before calling the<br />generic verifier.<br /><br />Input: [...]<br />Output: [...]<br /> |
| execute_constraint_evaluation_check | Executes the constraints evaluation check.<br /><br />Inputs:  [...]<br />Outputs: [...]<br /><br />Invocation: exec<br /> |
| observe_aux_trace | Observes the auxiliary trace: draws aux randomness, reseeds with the aux trace commitment,<br />and absorbs aux trace boundary values into the transcript.<br /><br />For AIRs without an auxiliary trace, the implementation should be a no-op.<br /><br />Inputs:  [...]<br />Outputs: [...]<br /><br />Invocation: exec<br /> |
| store_dynamically_executed_procedures | Stores digests of dynamically executed procedures.<br /><br />Input: [D0(4), D1(4), D2(4), D3(4), D4(4), ...]<br />Output: [...]<br /> |
| factorial | Computes x! for small x.<br /><br />Input:  [x]<br />Output: [x!]<br /> |
