SHAKE256 claims for ML-DSA. The host supplies each output. The claim commits to the input<br />and output bytes, including the public-key hash and signed word in the first input.<br />


## miden::core::crypto::dsa::ml_dsa::fips_hashes
| Procedure | Description |
| ----------- | ------------- |
| h_begin | Requests `output_bytes` bytes of SHAKE256 from the host for the `input_bytes` bytes at<br />`input_ptr`. Stores the first claim's root in HASH_LAYER_STATE.<br /><br />Input:  [input_ptr, input_bytes, output_bytes, ...]<br />Output: [...]<br /> |
| h | Requests another SHAKE256 prefix as in `h_begin` and joins the new claim to the root in<br />HASH_LAYER_STATE.<br /><br />Input:  [input_ptr, input_bytes, output_bytes, ...]<br />Output: [...]<br /> |
| load_root | Loads the joined root of the claims over the word on top of the stack.<br /><br />Input:  [x(4), ...]<br />Output: [ROOT(4), ...]<br /> |
| log_claims | Logs the joined root of the claims for settlement.<br /><br />Input:  [ROOT(4), ...]<br />Output: [...]<br /> |
