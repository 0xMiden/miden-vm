
## miden::core::stark::utils
| Procedure | Description |
| ----------- | ------------- |
| observe_main_trace_commitments | Absorbs every main-trace cohort commitment and flushes before auxiliary randomness is sampled.<br /> |
| observe_aux_trace_commitments | Absorbs every auxiliary-trace cohort commitment without disturbing the following aux values.<br /> |
| reload_trace_commitments | Reloads cohort roots after OOD ingestion frees the unused tail of the dispatch workspace.<br /><br />The advice encoder repeats main roots followed by auxiliary roots at this point. These copies<br />are not observed into the transcript; they are used only for DEEP-query authentication.<br /> |
| load_security_params | Loads the proof's security parameters from advice into the generic verifier context.<br /><br />Advice order is [num_queries, query_pow_bits, deep_pow_bits, folding_pow_bits].<br />Input stack [...]<br />Output stack [...]<br /> |
| compute_lde_generator | Compute the LDE domain generator from the log2 of its size.<br />Requires log_domain_size in 1..=32.<br /><br />Input stack [log2(domain_size), ..]<br />Output stack [domain_gen, ..]<br /> |
| compute_lde_shift | Compute the canonical LDE coset shift from the log2 of its size.<br /><br />This mirrors `LiftedDomain::canonical_lde_shift(log_lde_order)` on the Rust side:<br />`Felt::GENERATOR^(2^(TWO_ADICITY - log_lde_order))`.<br />Requires log_domain_size in 1..=32.<br /><br />Input stack [log2(domain_size), ..]<br />Output stack [domain_shift, ..]<br /> |
| validate_inputs | Validates generic security parameters for the recursive verifier.<br /><br />The instance-specific wrapper validates shape and stores these parameters before calling the<br />generic verifier.<br /><br />Input stack [...]<br />Output stack [...]<br /> |
| execute_constraint_evaluation_check | Executes the constraints evaluation check.<br /><br />Input stack [...]<br />Output stack [...]<br /><br />Invoke with `exec`.<br /> |
| observe_aux_trace | Observes the auxiliary trace: draws aux randomness, reseeds with the aux trace commitment,<br />and absorbs aux trace boundary values into the transcript.<br /><br />For AIRs without an auxiliary trace, the implementation should be a no-op.<br /><br />Input stack [...]<br />Output stack [...]<br /><br />Invoke with `exec`.<br /> |
| store_dynamically_executed_procedures | Stores digests of dynamically executed procedures.<br /><br />Input stack [D0(4), D1(4), D2(4), D3(4), D4(4), ...]<br />Output stack [...]<br /> |
| factorial | Computes x! for small x.<br /><br />Input stack [x]<br />Output stack [x!]<br /> |
