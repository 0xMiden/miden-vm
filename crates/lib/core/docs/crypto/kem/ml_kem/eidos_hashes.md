Computes G and PRF in the VM with EIDOS-XOF in the ML_KEM_G and ML_KEM_PRF domains.<br /><br />Both procedures use the same buffer layout as `fips_hashes`. The core writes each input<br />as little-endian u32 limbs and leaves the rest of the last chunk zero. EIDOS-XOF absorbs<br />those limbs and writes the output starting at the next chunk.<br />


## miden::core::crypto::kem::ml_kem::eidos_hashes
| Procedure | Description |
| ----------- | ------------- |
| g | Reads m \|\| H(ek) at `input_ptr` and writes the 64 bytes of K \|\| r immediately after it.<br /><br />Input:  [input_ptr, ...]<br />Output: [...]<br /> |
| prf | Reads r \|\| nonce at `input_ptr` and writes `output_bytes` bytes of PRF output after<br />the two input chunks. The unused bytes in the second input chunk must be zero.<br /><br />Requires a whole number of 64-byte output blocks. Each stream has 64 eta bytes.<br /><br />Input:  [input_ptr, output_bytes, ...]<br />Output: [...]<br /> |
