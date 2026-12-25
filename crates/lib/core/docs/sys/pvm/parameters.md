
## miden::core::sys::pvm::parameters
| Procedure | Description |
| ----------- | ------------- |
| blowup_constants | Returns the preprocessed commitment, the quotient's first coset shift and first<br />recomposition weight, and the preprocessed tree's index mask and depth. Fails if the<br />relation has no preprocessed commitment pinned for this log blowup.<br /><br />Inputs:  [log_blowup, ...]<br />Outputs: [PREPROCESSED_TRACE_COM, quotient_first_shift, quotient_first_weight,<br />index_mask, tree_depth, ...]<br /> |
