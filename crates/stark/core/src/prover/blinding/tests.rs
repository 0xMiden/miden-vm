use alloc::vec;
use core::{convert::Infallible, slice};

use chacha20::ChaCha12Rng;
use miden_crypto::Felt;
use rand::{Rng, SeedableRng, TryRng, rand_core::utils, rngs::StdRng};

use super::{PrivateRandomness, SALT_CHUNK_LEN, blinded_trace_height, fill_salt_chunk};
use crate::pcs::PcsParams;

#[test]
fn each_tree_uses_a_fresh_key_and_each_chunk_its_own_stream() {
    let mut caller = StdRng::from_seed([17; 32]);
    let mut reference = StdRng::from_seed([17; 32]);
    let mut randomness = PrivateRandomness::new(&mut caller);
    let mut salts = vec![Felt::ZERO; 2 * SALT_CHUNK_LEN + 3];

    for _ in 0..2 {
        let mut tree_key = [0; 32];
        reference.fill_bytes(&mut tree_key);
        randomness.fill_tree_salts(&mut salts);

        for (index, chunk) in salts.chunks(SALT_CHUNK_LEN).enumerate() {
            let mut stream = ChaCha12Rng::from_seed(tree_key);
            stream.set_stream(index as u64);
            let expected = core::iter::repeat_with(|| stream.next_u64())
                .filter_map(|word| Felt::new(word).ok());
            assert!(chunk.iter().copied().eq(expected.take(chunk.len())), "chunk {index}");
        }
    }
    assert_eq!(caller.next_u64(), reference.next_u64());
}

struct ScriptedWords<'a>(slice::Iter<'a, u64>);

impl TryRng for ScriptedWords<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.next_u64() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(*self.0.next().expect("exhausted scripted words"))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        utils::fill_bytes_via_next_word(dest, || self.try_next_u64())
    }
}

#[test]
fn salt_sampling_rejects_noncanonical_words_across_refills() {
    let mut words = [7; 515];
    words[509..].copy_from_slice(&[0, Felt::ORDER - 1, Felt::ORDER, u64::MAX, 11, 13]);
    let mut rng = ScriptedWords(words.iter());
    let mut salts = [Felt::ZERO; 513];
    fill_salt_chunk(&mut rng, &mut salts);

    assert!(salts[..509].iter().all(|&salt| salt == Felt::from_u8(7)));
    assert_eq!(salts[509..], [Felt::ZERO, Felt::MAX, Felt::from_u8(11), Felt::from_u8(13)]);
    assert_eq!(rng.0.len(), 0);
}

#[test]
fn mask_budget_follows_query_count() {
    for (queries, expected) in [(2, 10), (27, 60), (28, 62), (29, 64), (30, 66)] {
        let params = PcsParams::new(3, 2, 2, 0, 0, queries, 0).unwrap();
        assert_eq!(params.mask_coefficients(2), Some(expected));
    }
}

#[test]
fn mask_budget_overflow_is_rejected() {
    for queries in [usize::MAX, usize::MAX / 2, usize::MAX / 2 - 2] {
        let params = PcsParams::new(3, 2, 2, 0, 0, queries, 0).unwrap();
        assert_eq!(params.mask_coefficients(2), None);
    }
}

#[test]
fn quotient_degree_can_require_more_room_than_the_trace_mask() {
    // Four mask draws fit in 16 rows. A degree-eight quotient factor requires
    // 32 rows and therefore 64 coefficient slots under the provisional convention.
    let doubled = |log_d, h, max| blinded_trace_height(16, log_d, h, max, 3, (0, 1));
    assert_eq!(doubled(3, 4, 64), Some(64));
    assert_eq!(doubled(3, 4, 32), None);
    assert_eq!(doubled(0, 4, 32), Some(32));
    assert_eq!(doubled(0, 3, 64), Some(32));
    assert_eq!(doubled(0, 0, 64), None);
}

#[test]
fn rate_slack_respects_native_and_lifted_bounds() {
    let rows = |n, log_d, h| blinded_trace_height(n, log_d, h, 1 << 28, 3, (5, 64));
    assert_eq!(rows(64, 3, 62), Some(16384));
    assert_eq!(rows(128, 3, 62), Some(8192));
    assert_eq!(rows(8192, 3, 62), Some(8192));
    assert_eq!(rows(8192, 3, 66), Some(8192));
    assert_eq!(rows(64, 1, 62), Some(1024));
    assert_eq!(rows(65536, 1, 62), Some(65536));
    assert_eq!(rows(8, 3, 62), None);
}
