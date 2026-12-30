use alloc::vec;

use p3_field::PrimeCharacteristicRing;
use p3_matrix::{Matrix, bitrev::BitReversibleMatrix};

use super::*;
use crate::{
    domain::{Coset, LiftedDomain},
    lmcs::LmcsTree,
    prover::{AirDomain, commit::commit_traces},
    testing::configs::goldilocks_poseidon2::{Felt, test_config},
};

#[test]
fn repeated_trace_and_scratch_match_polynomial_evaluation() {
    let mut config = test_config();
    config.pcs = config.pcs.with_mode(crate::testing::params::blinded_mode(1, 4)).unwrap();
    let mut rng = ChaCha12Rng::seed_from_u64(7);
    let mut blinding = Blinding::new(&mut rng, 3);

    // The two original columns are T(X) = X and U(X) = X² + 1 on H_4.
    let mut trace = vec![];
    for x in Felt::two_adic_generator(2).powers().take(4) {
        trace.extend([x, x.square() + Felt::ONE]);
    }
    let domain = LiftedDomain::<Felt>::try_canonical(4, 2).unwrap();
    for samples in [1, 2, 8] {
        let air = AirDomain {
            domain,
            log_repeat: 2,
            log_degree: 2,
            samples,
        };
        let result = commit_traces(
            &config,
            &[air],
            vec![RowMajorMatrix::new(trace.clone(), 2)],
            Some(&mut blinding),
            |_| {},
        )
        .unwrap();
        let tree = result.committed.tree();
        assert_eq!(tree.salt(0).unwrap().len(), 4);
        let (coefficients, remainder) = result.tails[0].as_chunks::<2>();
        assert!(remainder.is_empty());
        let expected = |x: Felt| {
            let mut row = [x.exp_u64(4), x.exp_u64(8) + Felt::ONE];
            for (col, value) in row.iter_mut().enumerate() {
                let rho = coefficients.iter().rev().fold(Felt::ZERO, |acc, r| acc * x + r[col]);
                *value += (x.exp_u64(16) - Felt::ONE) * rho;
            }
            row
        };
        for (i, x) in domain.lde_coset().bit_reversed_points().into_iter().enumerate() {
            assert_eq!(&*tree.leaves()[0].row_slice(i).unwrap(), &expected(x));
        }
        let scratch = result.scratch[0].as_ref().unwrap().as_view().bit_reverse_rows();
        assert_eq!(scratch.height(), 2 * samples);
        let shift = domain.odd_lde_coset().lde_shift();
        let step = Felt::two_adic_generator(samples.ilog2() as usize);
        for (i, x) in step.shifted_powers(shift).take(samples).enumerate() {
            assert_eq!(&*scratch.row_slice(2 * i).unwrap(), &expected(x));
            let next = x * domain.trace_subgroup().generator();
            assert_eq!(&*scratch.row_slice(2 * i + 1).unwrap(), &expected(next));
        }
    }
}

#[test]
fn salt_streams_are_distinct_and_reproducible() {
    let mut rng = ChaCha12Rng::seed_from_u64(17);
    let mut reference = ChaCha12Rng::seed_from_u64(17);
    let mut blinding = Blinding::<Felt>::new(&mut rng, 3);
    // An unsalted commitment leaves the RNG at the start of the reference stream.
    assert!(salt_matrix(0, 2048, &mut blinding).unwrap().is_none());
    for _ in 0..2 {
        let salts = salt_matrix(4, 2048, &mut blinding).unwrap().unwrap();
        let mut stream = ChaCha12Rng::from_rng(&mut reference);
        for (index, chunk) in salts.values.chunks(4096).enumerate() {
            stream.set_stream(index as u64);
            for &value in chunk {
                let expected: Felt = StandardUniform.sample(&mut stream);
                assert_eq!(value, expected);
            }
        }
    }
    assert!(matches!(
        salt_matrix(4, usize::MAX, &mut blinding),
        Err(ProverError::BlindingCapacity)
    ));
}
