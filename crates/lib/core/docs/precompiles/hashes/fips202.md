
## miden::core::precompiles::hashes::fips202
| Procedure | Description |
| ----------- | ------------- |
| shake256_with_root | Writes a SHAKE256 prefix and returns the assertion root.<br /><br />The word-aligned buffer starts with max(1, ceil(input_len / 32)) chunks of eight<br />little-endian u32 limbs. The caller must supply zero padding to the end of those<br />chunks. The output starts at the next chunk and uses the same encoding, including<br />one zero chunk for an empty output. The execution and native verification limits charge the sum<br />of the input and requested output lengths in bytes, before padding.<br />The caller must log or compose the returned root to require settlement of the output.<br /> |
