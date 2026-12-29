//! EIDOS-XOF, the extendable-output function of Eidos on byte strings.
//!
//! EIDOS-XOF maps a registered Eidos domain and a byte string to a stream of bytes, as SHAKE256
//! does in FIPS 202. It absorbs the input as little-endian u32 limbs, eight to a block, from an
//! initial chaining value that binds the domain and the byte length of the input. The last
//! chaining value is the seed of the stream. Output block i is the extended output of the
//! compression of the counter block `[i, 0, 0, 0, 0, 0, 0, 0]` under the seed
//! ([`Eidos::compress_xof`]): sixteen 32-bit lanes, each as four little-endian bytes.
//!
//! A stream has 2^32 output blocks, and its output is not bound to a length: the first n bytes
//! of a longer output are the output of length n. The MASM module
//! `miden::core::crypto::hashes::eidos_xof` computes the same stream in the VM.

use alloc::{vec, vec::Vec};

use super::{BLOCK_LEN, Eidos, EidosDomain, Xof};
use crate::{Felt, Word, utils::zeroize::Zeroize};

/// Input bytes in one block: eight u32 limbs.
pub const BLOCK_BYTES: usize = 4 * BLOCK_LEN;

/// Output bytes in one output block: sixteen 32-bit lanes.
pub const OUTPUT_BLOCK_BYTES: usize = 64;

/// The output stream of EIDOS-XOF on one input, read in order.
#[derive(Clone)]
pub struct EidosXof {
    seed: Word,
    /// The index of the next output block.
    next_block: u64,
    /// The current output block.
    block: [u8; OUTPUT_BLOCK_BYTES],
    /// The number of bytes of `block` already read.
    read: usize,
}

impl EidosXof {
    /// Absorbs `input` under `domain` and returns the start of its output stream.
    ///
    /// `domain` must use the [`Xof`] encoding. The AEAD key domain uses a different schedule.
    ///
    /// ```compile_fail
    /// use miden_crypto::hash::eidos::{domains::AEAD_CTR_KEY, xof::EidosXof};
    /// EidosXof::new(AEAD_CTR_KEY, b"input");
    /// ```
    ///
    /// # Panics
    ///
    /// Panics if the input length does not fit in a u32.
    pub fn new<D: EidosDomain<Encoding = Xof>>(domain: D, input: &[u8]) -> Self {
        let length = u32::try_from(input.len()).expect("the input length must fit in a u32");
        let mut chaining_value = Eidos::init_chaining_word(domain, length);
        if input.is_empty() {
            // The empty input absorbs one zero block.
            chaining_value = Eidos::compress(chaining_value, [Felt::ZERO; BLOCK_LEN]);
        }
        for chunk in input.chunks(BLOCK_BYTES) {
            chaining_value = Eidos::compress(chaining_value, limb_block(chunk));
        }
        Self {
            seed: chaining_value,
            next_block: 0,
            block: [0; OUTPUT_BLOCK_BYTES],
            read: OUTPUT_BLOCK_BYTES,
        }
    }

    /// Fills `output` with the next bytes of the stream.
    ///
    /// # Panics
    ///
    /// Panics after copying the remaining bytes if the request runs past the end of the stream.
    pub fn squeeze(&mut self, mut output: &mut [u8]) {
        while !output.is_empty() {
            if self.read == OUTPUT_BLOCK_BYTES {
                self.block = output_block(self.seed, self.next_block);
                self.next_block += 1;
                self.read = 0;
            }
            let count = output.len().min(OUTPUT_BLOCK_BYTES - self.read);
            let (prefix, rest) = output.split_at_mut(count);
            prefix.copy_from_slice(&self.block[self.read..self.read + count]);
            self.read += count;
            output = rest;
        }
    }
}

/// Wipes the seed and the buffered output, which can be secret.
impl Drop for EidosXof {
    fn drop(&mut self) {
        for element in self.seed.iter_mut() {
            // SAFETY: `element` is a valid, aligned and exclusively borrowed field element.
            unsafe { core::ptr::write_volatile(element, Felt::ZERO) };
        }
        self.block.zeroize();
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// Omits the seed and the buffered output, which can be secret.
impl core::fmt::Debug for EidosXof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EidosXof").finish_non_exhaustive()
    }
}

/// Returns the first `length` bytes of the output of EIDOS-XOF on `input` under `domain`.
///
/// `domain` must use the [`Xof`] encoding. Falcon hash-to-point uses a different schedule.
///
/// ```compile_fail
/// use miden_crypto::hash::eidos::{domains::FALCON_HASH_TO_POINT, xof::eidos_xof};
/// eidos_xof(FALCON_HASH_TO_POINT, b"input", 32);
/// ```
///
/// # Panics
///
/// Panics if the input length exceeds u32::MAX or the output exceeds 2^32 blocks of 64 bytes.
pub fn eidos_xof<D: EidosDomain<Encoding = Xof>>(
    domain: D,
    input: &[u8],
    length: usize,
) -> Vec<u8> {
    let mut stream = EidosXof::new(domain, input);
    assert!(
        length as u64 <= (1_u64 << 32) * OUTPUT_BLOCK_BYTES as u64,
        "a stream has 2^32 output blocks"
    );
    let mut output = vec![0; length];
    stream.squeeze(&mut output);
    output
}

/// Returns output block `index` of the stream of `seed`: the sixteen lanes of the extended output
/// of the compression of the counter block under the seed, as little-endian u32s.
fn output_block(seed: Word, index: u64) -> [u8; OUTPUT_BLOCK_BYTES] {
    let index = u32::try_from(index).expect("a stream has 2^32 output blocks");
    let mut counter_block = [Felt::ZERO; BLOCK_LEN];
    counter_block[0] = Felt::from_u32(index);
    let lanes = Eidos::compress_xof_lanes(seed, counter_block);

    let mut bytes = [0; OUTPUT_BLOCK_BYTES];
    for (lane_bytes, lane) in bytes.chunks_exact_mut(4).zip(lanes) {
        lane_bytes.copy_from_slice(&lane.to_le_bytes());
    }
    bytes
}

/// Returns the block of up to 32 input bytes: their little-endian u32 limbs, zero-padded.
fn limb_block(bytes: &[u8]) -> [Felt; BLOCK_LEN] {
    let mut block = [Felt::ZERO; BLOCK_LEN];
    for (limb, chunk) in block.iter_mut().zip(bytes.chunks(4)) {
        let mut limb_bytes = [0; 4];
        limb_bytes[..chunk.len()].copy_from_slice(chunk);
        *limb = Felt::from_u32(u32::from_le_bytes(limb_bytes));
    }
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(
        dead_code,
        reason = "the tests use the domain, not the accessors of its registry"
    )]
    mod registry {
        use crate::hash::eidos::{DomainVersion, Xof, namespace};

        crate::eidos_domain_registry! {
            registry TestDomains {
                namespace: namespace::MIDEN_CRYPTO;
                domains: {
                    pub TEST: TestDomain {
                        local_id: 0xffff,
                        version: DomainVersion::numbered(1),
                        encoding: Xof,
                        description: "EIDOS-XOF unit tests.",
                        schema: "EIDOS-XOF; param0 = input length in bytes; param1 = 0; param2 = 0",
                    }
                }
            }
        }
    }
    use registry::{TEST, TestDomain};

    #[test]
    fn can_read_the_last_byte_and_then_an_empty_slice() {
        let mut stream = EidosXof::new(TEST, b"abc");
        stream.next_block = u64::from(u32::MAX);
        let mut last = [0; OUTPUT_BLOCK_BYTES];
        let (prefix, suffix) = last.split_at_mut(OUTPUT_BLOCK_BYTES - 1);
        stream.squeeze(prefix);
        stream.squeeze(suffix);
        assert_eq!(last, output_block(stream.seed, u64::from(u32::MAX)));
        stream.squeeze(&mut []);
        assert_eq!(stream.next_block, 1_u64 << 32);
        assert_eq!(stream.read, OUTPUT_BLOCK_BYTES);
    }

    #[test]
    #[should_panic(expected = "a stream has 2^32 output blocks")]
    fn refuses_a_byte_past_the_last_block() {
        let mut stream = EidosXof::new(TEST, b"abc");
        stream.next_block = 1_u64 << 32;
        stream.squeeze(&mut [0]);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    #[should_panic(expected = "a stream has 2^32 output blocks")]
    fn refuses_oversized_output_before_allocation() {
        let _ = eidos_xof(TEST, b"", (1_usize << 32) * OUTPUT_BLOCK_BYTES + 1);
    }

    #[test]
    fn reads_of_any_size_give_the_same_stream() {
        let input = b"abc";
        let whole = eidos_xof(TEST, input, 3 * OUTPUT_BLOCK_BYTES + 5);
        let mut stream = EidosXof::new(TEST, input);
        let mut pieces = Vec::new();
        for size in [1, 63, 2, 64, 65, 0, 2] {
            let mut piece = vec![0; size];
            stream.squeeze(&mut piece);
            pieces.extend(piece);
        }
        assert_eq!(pieces, whole);
    }

    #[test]
    fn debug_output_omits_the_seed_and_the_buffered_block() {
        let mut stream = EidosXof::new(TEST, b"abc");
        stream.squeeze(&mut [0; 5]);
        assert_eq!(stream.read, 5);
        assert_eq!(alloc::format!("{stream:?}"), "EidosXof { .. }");
        assert_eq!(alloc::format!("{stream:#?}"), "EidosXof { .. }");
    }

    /// Inputs and the first 128 bytes of their outputs, two output blocks, under the tag
    /// 0x00ffff01, as hex. These are the known answers recorded when EIDOS-XOF was specified.
    const KNOWN_ANSWERS: [(&str, &str); 5] = [
        (
            "",
            "af6b281c867151896e8a6415b3766d8a0400b9ff2d2af8d42e8e74f25803163e\
             f5dc59b2585ed2f63ee445c9c124930e6a395ad5587b282b9679b39d4b7d9e0e\
             5a4ad1c812f39408bfa6389ffa9b1b52f9b6acfc8a460cb4f251767a8c6045d3\
             4346fcc859688d6fd64d318f2237803b58c9f01dca67dafced92e5ed986fc620",
        ),
        (
            "616263",
            "597d13ba9a6014c41556811322564a88c21a029d47637480f69ead3fd1fbf5ce\
             eaabb02b35aaf540d8b7775d697c08710b7021eae17f25609f235868976ed8ba\
             aaa599136ad17c67dd5cb2b336da6c26330b90ee895a0c87b4eabfa06a2e07c1\
             715496515fc27d6178ed5823bfbada2646880d0e5cebafc5cf29565eeb604d03",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "9ffa156a54e4f1063107f2d4afa3788fd6069145da77e68167f4e4ff2219947b\
             0d864d96b0da4ad00fa86c1fe7c88ae672f210ef75313cead06ac32f31f2ed2f\
             51c0e282dd05c30b9f188cefc69d83ecd010673fafc84246be0baa0c6b7bd93e\
             1c2341d83769a32238d85c90b39c265aa84016767e1cf33212ae8bff3d8f23c8",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "de23c35089298f0a2c26d44516ac67ef6d0d65a6cc2d432181b85a0f8e15565c\
             80e9d49aee5de41d442c0753bc510bb4ae9bff672e6a2d3242e3c7a91024c402\
             4a5a16cdbe1ca039b65669b2b63b42e0104cbb1b1a4096d524ec83713b489222\
             53c774e0e6c8e26ea99a343292c7c923403688f24a6eaaf7b4ae3c44f99edb1e",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
             202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
             404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
             60616263",
            "8bda285f111a23891598a814e47c613c28dedbb2a9598ce842d4c1a9cf549132\
             59bef462db94f2e6405f3efb1d7763a2f3171db73b943bcbf667dc48643c36a0\
             4466ee4c731689d1a15b4265d5336c88beb8355ae06ef1e4f1ef5b22b654dc39\
             22aa2170a3f4a480bc58abdeeeb3536cbc8585561c4d47297da422a0aeeba549",
        ),
    ];

    #[test]
    fn the_output_matches_the_known_answers() {
        assert_eq!(TestDomain::TAG.as_u32(), 0x00ff_ff01);
        for (input, output) in KNOWN_ANSWERS {
            let actual = eidos_xof(TEST, &hex::decode(input).unwrap(), 2 * OUTPUT_BLOCK_BYTES);
            assert_eq!(actual, hex::decode(output).unwrap(), "input {input}");
        }
    }

    #[test]
    fn the_input_length_is_bound() {
        // Zero bytes that fill a limb or a block are part of the input, not padding.
        let outputs = [&b""[..], b"\0", b"\0\0\0\0", &[0; 32], &[0; 33]]
            .map(|input| eidos_xof(TEST, input, OUTPUT_BLOCK_BYTES));
        for (i, a) in outputs.iter().enumerate() {
            for b in &outputs[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
