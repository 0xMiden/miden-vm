
## miden::core::precompiles::hashes::fips202
| Procedure | Description |
| ----------- | ------------- |
| shake256_with_root | Writes the host-supplied SHAKE256 prefix and returns the claim root without logging it.<br /><br />The word-aligned buffer starts with max(1, ceil(input_len / 32)) chunks of eight<br />little-endian u32 limbs. The caller must supply zero padding to the end of those<br />chunks. The output starts at the next chunk and uses the same encoding, including<br />one zero chunk for an empty output. Both padded segments must fit below this procedure's<br />local frame. The buffer may occupy the caller's locals.<br /><br />Execution and native verification charge the input and requested output lengths in bytes<br />before padding. For settlement, log the returned root directly or include it in a logged<br />statement that contributes to the final deferred root.<br /> |
