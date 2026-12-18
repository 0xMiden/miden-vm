Deferred FIPS 202 claims for G = SHA3-512 and PRF = SHAKE256.<br /><br />Each call reads the input prepared by the core and writes the host's output immediately<br />after it. `g` stores the first claim root at HASH_LAYER_STATE. Each `prf` joins its claim<br />to the accumulated root in nonce order. Settling the final root authenticates the outputs,<br />including their encoding as u32 limbs.<br />


## miden::core::crypto::kem::ml_kem::fips_hashes
| Procedure | Description |
| ----------- | ------------- |
| g | Reads the claimed SHA3-512 digest of the 64 bytes at `input_ptr` from advice. Writes its<br />16 limbs after the input and stores the claim root in HASH_LAYER_STATE.<br /><br />Input:  [input_ptr, ...]<br />Output: [...]<br /> |
| prf | Reads the claimed `output_bytes`-byte prefix of SHAKE256(r \|\| nonce) from advice for the<br />33 bytes at `input_ptr` and joins the claim to the root in HASH_LAYER_STATE.<br /><br />The buffer at `input_ptr` holds the input in 16 u32 limbs whose unused bytes are zero, and<br />the output starts behind them.<br /><br />Input:  [input_ptr, output_bytes, ...]<br />Output: [...]<br /> |
| load_root | Loads the joined root of the claims over the word on top of the stack.<br /><br />Input:  [x(4), ...]<br />Output: [ROOT(4), ...]<br /> |
| log_claims | Logs the joined root of the claims for settlement.<br /><br />Input:  [ROOT(4), ...]<br />Output: [...]<br /> |
