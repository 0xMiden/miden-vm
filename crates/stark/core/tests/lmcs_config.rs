//! External-crate construction of the public LMCS configurations.
//!
//! Downstream crates use the same configuration for unsalted and salted commitments.

use miden_crypto::hash::stateful::StatefulSponge;
use miden_stark::lmcs::{Lmcs, config::LmcsConfig};
use p3_field::Field;
use p3_goldilocks::{Goldilocks, Poseidon2Goldilocks};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::TruncatedPermutation;
use rand::{SeedableRng, rngs::SmallRng};

type PackedFelt = <Goldilocks as Field>::Packing;
type Perm = Poseidon2Goldilocks<12>;
type Sponge = StatefulSponge<Perm, 12, 8, 4>;
type Compress = TruncatedPermutation<Perm, 2, 4, 12>;
type Config = LmcsConfig<PackedFelt, PackedFelt, Sponge, Compress, 12, 4>;

#[test]
fn constructs_public_lmcs_configs_from_external_crate() {
    let mut rng = SmallRng::seed_from_u64(7);
    let perm = Perm::new_from_rng_128(&mut rng);
    let sponge = Sponge::new(perm.clone());
    let compress = Compress::new(perm);
    let config = Config::new(sponge, compress);
    for width in [0, 2, 4] {
        let leaves = vec![RowMajorMatrix::rand(&mut rng, 8, 2)];
        let salt = (width > 0).then(|| RowMajorMatrix::rand(&mut rng, 8, width));
        let tree = config.build_aligned_with_optional_salt(leaves, salt);
        assert_eq!(tree.salt(0).map(<[_]>::len), (width > 0).then_some(width));
    }
}
