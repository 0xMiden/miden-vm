
## miden::core::sys::vm::parameters
| Procedure | Description |
| ----------- | ------------- |
| derive_logup_separator | Computes gamma = beta^16, using the VM's maximum LogUp message width.<br />Preserves caller stack values.<br /><br />Input:  [beta0, beta1, ...]<br />Output: [gamma0, gamma1, ...]<br /> |
| blowup_constants | Returns the preprocessed commitment, the quotient's first coset shift and first<br />recomposition weight, and the preprocessed tree's index mask and depth. Fails if the<br />relation has no preprocessed commitment pinned for this log blowup.<br /><br />Inputs:  [log_blowup, ...]<br />Outputs: [PREPROCESSED_TRACE_COM, quotient_first_shift, quotient_first_weight,<br />index_mask, tree_depth, ...]<br /> |
