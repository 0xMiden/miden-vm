use alloc::collections::BTreeMap;

use p3_field::Field;

use crate::air::{
    LiftedAir,
    symbolic::{BaseEntry, BaseLeaf, ExtLeaf, SymLeaf, SymbolicAirBuilder, SymbolicExpr, eval_air},
};

/// Bound each numerator before interpolating its quotient on the selected points.
/// Exact division by the vanishing polynomial removes `rows` degrees. The symbolic degree
/// multiple used for the quotient layout counts transition selectors as constants, so it cannot
/// establish this bound for an AIR that multiplies several such selectors.
pub(in crate::prover) fn degree_fits_compact_grid<F, EF, A>(
    air: &A,
    original_height: usize,
    rows: usize,
    mask_coefficients: usize,
    samples: usize,
) -> bool
where
    F: Field,
    A: LiftedAir<F, EF>,
{
    let repeats = rows / original_height;
    let witness_degree = rows.saturating_add(mask_coefficients - 1);
    let limit = samples.saturating_add(rows);
    let mut builder = SymbolicAirBuilder::<F>::new(air.air_layout());
    eval_air(air, &mut builder);
    let base = builder.base_constraints();
    let extension = builder.extension_constraints();
    let mut base_cache = BTreeMap::new();
    let mut base_degree = |expr: &SymbolicExpr<BaseLeaf<F>>| {
        polynomial_degree(expr, &mut base_cache, &mut |leaf| match leaf {
            BaseLeaf::Variable(v) if matches!(v.entry, BaseEntry::Main { .. }) => witness_degree,
            // Public columns and selectors are composed with X^repeats. Without the column
            // periods, poly_degree bounds every periodic column by original_height - 1.
            _ => repeats * leaf.poly_degree(original_height, &[]),
        })
    };
    let mut ext_cache = BTreeMap::new();
    base.iter().all(|expr| base_degree(expr) < limit)
        && extension.iter().all(|expr| {
            polynomial_degree(expr, &mut ext_cache, &mut |leaf| match leaf {
                ExtLeaf::Base(expr) => base_degree(expr),
                // Only permutation trace columns have a nonzero degree multiple.
                ExtLeaf::ExtVariable(v) => v.degree_multiple() * witness_degree,
                ExtLeaf::ExtConstant(_) => 0,
            }) < limit
        })
}

/// Shared subexpressions, e.g. in repeated squaring, need only one degree calculation.
/// Saturating the product's degree makes unrepresentably high powers fail the strict bound.
fn polynomial_degree<L>(
    node: &SymbolicExpr<L>,
    cache: &mut BTreeMap<*const SymbolicExpr<L>, usize>,
    leaf_degree: &mut impl FnMut(&L) -> usize,
) -> usize {
    if let Some(&degree) = cache.get(&core::ptr::from_ref(node)) {
        return degree;
    }
    let degree = match node {
        SymbolicExpr::Leaf(leaf) => leaf_degree(leaf),
        SymbolicExpr::Add { x, y, .. } | SymbolicExpr::Sub { x, y, .. } => {
            polynomial_degree(x, cache, leaf_degree).max(polynomial_degree(y, cache, leaf_degree))
        },
        SymbolicExpr::Neg { x, .. } => polynomial_degree(x, cache, leaf_degree),
        SymbolicExpr::Mul { x, y, .. } => polynomial_degree(x, cache, leaf_degree)
            .saturating_add(polynomial_degree(y, cache, leaf_degree)),
    };
    cache.insert(core::ptr::from_ref(node), degree);
    degree
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use p3_field::{Algebra, PrimeCharacteristicRing};
    use p3_matrix::{Matrix, dense::RowMajorMatrix};

    use super::*;
    use crate::{
        air::{BaseAir, ExtensionBuilder, LiftedAirBuilder, WindowAccess},
        testing::configs::goldilocks_poseidon2::Felt,
    };

    struct SelectorAir {
        transition_squarings: u32,
    }

    impl BaseAir<Felt> for SelectorAir {
        fn width(&self) -> usize {
            3
        }
    }

    impl LiftedAir<Felt, Felt> for SelectorAir {
        type EvalData<B: Algebra<Felt>, E: Algebra<B>> = ();
        fn num_randomness(&self) -> usize {
            0
        }
        fn aux_width(&self) -> usize {
            1
        }
        fn num_aux_values(&self) -> usize {
            1
        }

        fn build_aux_trace(
            &self,
            main: &RowMajorMatrix<Felt>,
            _: &[Felt],
            _: &[Felt],
            _: &[Felt],
        ) -> (RowMajorMatrix<Felt>, Vec<Felt>) {
            let rows = (1..=main.height()).map(Felt::from_usize).collect();
            (RowMajorMatrix::new_col(rows), alloc::vec![Felt::ONE])
        }

        fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _: &()) {
            let main = builder.main();
            let row = main.current_slice();
            builder.assert_eq(row[0], builder.is_first_row());
            builder.assert_eq(row[1], builder.is_last_row());
            builder.assert_eq(row[2], builder.is_transition());
            let aux = builder.permutation();
            let expected: AB::ExprEF = builder.permutation_values()[0].clone().into();
            builder.when_last_row().assert_eq_ext(aux.next_slice()[0], expected);
            let mut transition = builder.is_transition();
            for _ in 0..self.transition_squarings {
                transition = transition.square();
            }
            builder.when_last_row().assert_zero_ext(transition);
        }
    }

    #[test]
    fn high_transition_powers_can_exceed_the_grid() {
        // For n=4, m=8, 24 samples give a strict numerator bound of 32. The last-row selector
        // times the transition raised to 2^s has degree 6 + 2 * 2^s.
        for (s, fits) in [(3, true), (4, false), (usize::BITS, false)] {
            let air = SelectorAir { transition_squarings: s };
            assert_eq!(degree_fits_compact_grid::<Felt, Felt, _>(&air, 4, 8, 2, 24), fits);
            if s == 3 {
                // Degree 22 needs at least 15 quotient samples after division by X^8 - 1.
                assert!(!degree_fits_compact_grid::<Felt, Felt, _>(&air, 4, 8, 2, 14));
                assert!(degree_fits_compact_grid::<Felt, Felt, _>(&air, 4, 8, 2, 15));
            }
        }
    }
}
