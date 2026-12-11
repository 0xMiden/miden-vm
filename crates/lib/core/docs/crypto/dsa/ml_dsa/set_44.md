Parameters and verification steps for ML-DSA-44 (FIPS 204, Table 1).<br />


## miden::core::crypto::dsa::ml_dsa::set_44
| Procedure | Description |
| ----------- | ------------- |
| seed_input | Reads the challenge seed c~ from advice and returns the arguments of its hash, the stream<br />H(c~): the address and the bytes of the seed. A hash layer writes the stream at STREAM,<br />in one bounded prefix.<br /><br />Asserts that every limb of the seed is a u32.<br /><br />Input:  [...]<br />Output: [seed_ptr, seed_bytes, ...]<br /> |
| begin_challenge | Starts the challenge c = SampleInBall(c~) on the first window of the stream, the `limbs`<br />limbs at STREAM, and returns whether positions remain when the window runs out.<br /><br />The public verifier rejects a challenge that exhausts this prefix.<br /><br />Input:  [limbs, ...]<br />Output: [more, ...]<br /> |
| commitment_input | Computes the commitment w1 = UseHint(h, A z - c 2^13 t1) of the signature in advice, writes<br />w1Encode(w1) behind mu, and returns the arguments of the last hash,<br />H(mu \|\| w1Encode(w1)): the address and the bytes of its input, and the bytes of its<br />output, those of the challenge seed.<br /><br />Reads the point alpha, the response, the rows and the hints from advice. Asserts that the<br />response is within its bound, that the row identity of every row holds at alpha, that<br />alpha is the transcript's point, that `public_key` commits, in the domain<br />`public_key_domain`, to the prepared key and to tr, and that the hints are valid. Requires<br />the challenge that the sampler wrote.<br /><br />Input:  [public_key_domain, public_key(4), ...]<br />Output: [input_ptr, input_bytes, output_bytes, ...]<br /> |
| check_seed | Asserts that the last hash, which a hash layer wrote behind the limbs of w1, is the<br />challenge seed c~.<br /><br />Input:  [...]<br />Output: [...]<br /> |
