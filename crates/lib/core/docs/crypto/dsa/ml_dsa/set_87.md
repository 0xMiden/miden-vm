Parameters and verification steps for ML-DSA-87 (FIPS 204, Table 1).<br />


## miden::core::crypto::dsa::ml_dsa::set_87
| Procedure | Description |
| ----------- | ------------- |
| seed_input | Reads the challenge seed c~ from advice, checks that each limb is a u32 and returns the<br />seed's address and length in bytes. The hash layer writes a prefix of H(c~) at STREAM.<br /><br />Input:  [...]<br />Output: [seed_ptr, seed_bytes, ...]<br /> |
| begin_challenge | Samples the challenge c = SampleInBall(c~) from `limbs` limbs at STREAM. Returns true if<br />any positions remain unfilled, in which case the public verifier rejects the signature.<br /><br />Input:  [limbs, ...]<br />Output: [more, ...]<br /> |
| commitment_input | Computes w1 = UseHint(h, A z - c 2^13 t1) and writes w1Encode(w1) immediately after mu.<br />Returns the address and byte length of mu \|\| w1Encode(w1) and the requested hash output<br />length in bytes, which equals the length of the challenge seed.<br /><br />Requires the sampled challenge in memory. Reads alpha, the response, the rows and the hints<br />from advice. Checks the response bounds and row identities at alpha, then verifies that the<br />transcript yields alpha. Checks that `public_key` commits to the prepared key and tr in<br />`public_key_domain` and validates each hint before applying it.<br /><br />Input:  [public_key_domain, public_key(4), ...]<br />Output: [input_ptr, input_bytes, output_bytes, ...]<br /> |
| check_seed | Checks that the hash following w1Encode(w1) in memory equals the challenge seed c~.<br /><br />Input:  [...]<br />Output: [...]<br /> |
