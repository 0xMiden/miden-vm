//! End-to-end tests for DEEP quotient prover/verifier agreement.

use alloc::vec;

use p3_util::reverse_bits_len;
use proof::DeepProof;
use prover::DeepPoly;
use rand::{RngExt, SeedableRng, distr::StandardUniform, prelude::SmallRng};
use verifier::DeepOracle;

use super::*;
use crate::{
    domain::LiftedDomain,
    lmcs::{Lmcs, LmcsTree, tree_indices::TreeIndices},
    pcs::verifier::CommitmentGroup,
    testing::{
        canonical_domain,
        configs::goldilocks_poseidon2::{
            Felt, Lmcs as BaseLmcs, QuadFelt, prover_channel_with_commitment, test_lmcs,
            verifier_channel_with_commitment,
        },
    },
};

/// End-to-end: prover's `DeepPoly.open()` must match verifier's channel-based openings.
#[test]
fn deep_quotient_end_to_end() {
    let rng = &mut SmallRng::seed_from_u64(42);
    let lmcs = test_lmcs();

    // Parameters
    let log_blowup: u8 = 2;
    let log_lde_height: u8 = 10;
    let lde_height = 1 << log_lde_height as usize;
    let max_domain: LiftedDomain<Felt> = canonical_domain(log_lde_height - log_blowup, log_blowup);

    let pcs = crate::pcs::PcsParams::new(log_blowup, 2, 2, 0, 1, 5, 0).unwrap();
    let params = pcs.deep;
    // Two random opening points
    let z1: QuadFelt = rng.sample(StandardUniform);
    let z2: QuadFelt = rng.sample(StandardUniform);

    // Create matrices of varying heights (ascending order required)
    // specs: (log_scaling, width) where height = n >> log_scaling
    let specs: Vec<(usize, usize)> = vec![(2, 2), (1, 3), (0, 4)]; // heights: n/4, n/2, n
    let matrices: Vec<RowMajorMatrix<Felt>> = specs
        .iter()
        .map(|&(log_scaling, width)| {
            let height = lde_height >> log_scaling;
            RowMajorMatrix::<Felt>::rand(rng, height, width)
        })
        .collect();

    // Step 1: Commit matrices via LMCS (aligned for trace commitments)
    let tree = lmcs.build_aligned_tree(matrices);
    let commitment = tree.root();
    let widths = tree.aligned_widths();

    // Step 3: Prover constructs DeepPoly (handles observe, grind, sample internally)
    let mut prover_channel = prover_channel_with_commitment(&commitment);
    let trace_trees: &[&_] = &[&tree];
    let deep_poly = DeepPoly::from_trees::<BaseLmcs, _, 2, _>(
        &pcs,
        &max_domain,
        trace_trees,
        [z1, z2],
        0,
        false,
        &mut prover_channel,
    );
    // Sample domain indices. The LMCS tree is indexed by domain order.
    let tree_indices =
        TreeIndices::new([0, 1, lde_height / 4, lde_height / 2, lde_height - 1], log_lde_height)
            .expect("indices are in range");
    tree.prove_batch(&lmcs, &tree_indices, &mut prover_channel);
    let (prover_digest, transcript) = prover_channel.finalize();

    // Create commitments slice for multi-commitment API (single commitment in this case)
    let commitments = vec![CommitmentGroup {
        root: commitment,
        widths,
        log_height: log_lde_height,
        setup_stride: 0,
        mask: false,
        salt_width: 0,
    }];

    // Step 4: Verifier constructs DeepOracle with same transcript state
    let mut verifier_channel = verifier_channel_with_commitment(&transcript, &commitment);
    let (deep_oracle, _evals) =
        DeepOracle::new(params, &[z1, z2], commitments, &max_domain, &mut verifier_channel)
            .expect("DeepOracle construction should succeed");

    // Step 5: Verify at multiple query tree indices (proofs are read from transcript)
    let verifier_evals = deep_oracle
        .open_batch(&lmcs, &tree_indices, &mut verifier_channel)
        .expect("Merkle verification should pass");

    for &tree_idx in tree_indices.iter() {
        // Prover's deep_evals are in bit-reversed order internally:
        // deep_evals[bitrev(d)] = Q(g·ω^d). For domain index d, access bitrev(d).
        let bitrev_idx = reverse_bits_len(tree_idx, log_lde_height as usize);
        let prover_eval = deep_poly.deep_evals[bitrev_idx];
        let verifier_eval = verifier_evals[&tree_idx];
        assert_eq!(
            prover_eval, verifier_eval,
            "Prover and verifier disagree at tree index {tree_idx}"
        );
    }

    let verifier_digest = verifier_channel.finalize().expect("transcript should finalize cleanly");
    assert_eq!(prover_digest, verifier_digest);

    // Re-parse DeepProof (DEEP phase only) from a fresh channel.
    let reparse_commitments = vec![(commitment, tree.aligned_widths())];
    let mut reparse_channel = verifier_channel_with_commitment(&transcript, &commitment);
    DeepProof::<Felt, QuadFelt>::read_from_channel(
        params,
        &reparse_commitments,
        2, // num_eval_points
        &mut reparse_channel,
    )
    .expect("DeepProof re-parse should succeed");
}

/// Interpolating on just m points would turn X^m into the constant shift^m.
/// Check the actual opening claims for both a short and a full-height column.
#[test]
fn rate_slack_preserves_high_coefficients_in_lifted_openings() {
    use p3_field::PrimeCharacteristicRing;

    use crate::domain::Coset;

    let pcs = crate::pcs::PcsParams::new(3, 2, 7, 0, 0, 3, 0)
        .unwrap()
        .with_rate_slack(5, 64)
        .unwrap();
    let domain = canonical_domain::<Felt>(6, pcs.log_blowup());
    let matrices = [5, 6]
        .into_iter()
        .map(|log_m| {
            let native = domain.try_sub_domain(log_m).unwrap();
            let evals = native
                .lde_coset()
                .points()
                .into_iter()
                .map(|x| x.exp_power_of_2(usize::from(log_m)))
                .collect();
            RowMajorMatrix::new_col(evals)
        })
        .collect();
    let tree = test_lmcs().build_aligned_tree(matrices);
    let commitment = tree.root();
    let mut prover = prover_channel_with_commitment(&commitment);
    let mut rng = SmallRng::seed_from_u64(42);
    let points: [QuadFelt; 2] = rng.sample(StandardUniform);
    DeepPoly::from_trees::<BaseLmcs, _, 2, _>(
        &pcs,
        &domain,
        &[&tree],
        points,
        0,
        false,
        &mut prover,
    );
    let (_, transcript) = prover.finalize();
    let mut reader = verifier_channel_with_commitment(&transcript, &commitment);
    let proof = DeepProof::<Felt, QuadFelt>::read_from_channel(
        pcs.deep,
        &[(commitment, tree.aligned_widths())],
        2,
        &mut reader,
    )
    .unwrap();
    for matrix in &proof.evals[0] {
        for (row, point) in points.iter().enumerate() {
            assert_eq!(matrix.values[row * matrix.width], point.exp_power_of_2(6));
        }
    }
}
