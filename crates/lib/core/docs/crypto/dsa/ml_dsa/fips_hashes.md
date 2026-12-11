SHAKE256 claims for ML-DSA. Each call appends its input and requested output to the<br />deferred computation. The caller logs the combined root or includes it in a larger claim.<br />SHAKE256 inputs can include the signing credential's hash and the message word.<br />


## miden::core::crypto::dsa::ml_dsa::fips_hashes
| Procedure | Description |
| ----------- | ------------- |
| h_begin | Computes the first hash, the first `output_bytes` bytes of H on the `input_bytes` bytes at<br />`input_ptr`, and stores the root of the claim in HASH_LAYER_STATE.<br /><br />Input:  [input_ptr, input_bytes, output_bytes, ...]<br />Output: [...]<br /> |
| h | Computes a further hash, the first `output_bytes` bytes of H on the `input_bytes` bytes at<br />`input_ptr`, and joins the claim to the root in HASH_LAYER_STATE.<br /><br />Input:  [input_ptr, input_bytes, output_bytes, ...]<br />Output: [...]<br /> |
| load_root | Loads the joined root of the claims over the word on top of the stack.<br /><br />Input:  [x(4), ...]<br />Output: [ROOT(4), ...]<br /> |
| log_claims | Logs the joined root of the claims for settlement.<br /><br />Input:  [ROOT(4), ...]<br />Output: [...]<br /> |
