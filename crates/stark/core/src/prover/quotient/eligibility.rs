use alloc::collections::BTreeMap;

use p3_air::DebugConstraintBuilder;
use p3_field::{ExtensionField, Field, TwoAdicField};
use p3_matrix::{
    Matrix,
    dense::{RowMajorMatrix, RowMajorMatrixView},
    stack::ViewPair,
};
use p3_maybe_rayon::prelude::*;

use crate::{
    air::{
        EvalInputs, LiftedAir, log2_strict_u8,
        symbolic::{
            BaseEntry, BaseLeaf, ExtLeaf, SymLeaf, SymbolicAirBuilder, SymbolicExpr, eval_air,
        },
    },
    domain::{Coset, TwoAdicSubgroup},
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

/// Check divisibility of the AIR numerator before sampling a subset of its quotient grid.
/// On the repeated-row subgroup the masks vanish. Both the witness and the public columns
/// project to the original rows, including the cyclic successor, so each distinct row suffices.
pub(in crate::prover) fn constraints_vanish_on_trace<F, EF, A>(
    air: &A,
    main: &RowMajorMatrix<F>,
    aux: &RowMajorMatrix<EF>,
    preprocessed: Option<&RowMajorMatrix<F>>,
    inputs: EvalInputs<'_, F, EF>,
) -> bool
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    A: LiftedAir<F, EF>,
{
    let height = main.height();
    let subgroup = TwoAdicSubgroup::<F>::new(log2_strict_u8(height));
    let omega = subgroup.generator();
    let last_point = subgroup.generator_inverse();
    // The selector Z_H(X)/(X-a) has value Z'_H(a) = n/a at a and zero elsewhere.
    let first_selector = F::from_usize(height);
    let last_selector = first_selector * omega;
    let periodic = air.periodic_columns_matrix();
    let EvalInputs { public_values, challenges, aux_values } = inputs;

    // Keep sequential row reads together and prepare the scalar AIR data once per batch.
    const ROWS_PER_BATCH: usize = 256;
    (0..height.div_ceil(ROWS_PER_BATCH)).into_par_iter().all(|batch| {
        let start = batch * ROWS_PER_BATCH;
        let end = (start + ROWS_PER_BATCH).min(height);
        let data = air.prepare(EvalInputs { public_values, challenges, aux_values });
        let points = omega.shifted_powers(subgroup.point_at(start as u64));
        (start..end).zip(points).all(|(row, point)| {
            let next = (row + 1) % height;
            let public_rows = preprocessed.map_or_else(
                || {
                    ViewPair::new(
                        RowMajorMatrixView::new_row(&[]),
                        RowMajorMatrixView::new_row(&[]),
                    )
                },
                |table| row_pair(table, row, next),
            );
            let periodic_row =
                periodic.as_ref().map(|table| table.row_slice(row % table.height()).unwrap());
            let mut builder = DebugConstraintBuilder::new_with_permutation(
                row,
                row_pair(main, row, next),
                public_rows,
                public_values,
                if row == 0 { first_selector } else { F::ZERO },
                if row == height - 1 { last_selector } else { F::ZERO },
                point - last_point,
                row_pair(aux, row, next),
                challenges,
                aux_values,
                periodic_row.as_deref().unwrap_or(&[]),
            );
            air.eval(&mut builder, &data);
            !builder.has_failures()
        })
    })
}

fn row_pair<T: Clone + Send + Sync>(
    matrix: &RowMajorMatrix<T>,
    row: usize,
    next: usize,
) -> ViewPair<'_, T> {
    let row_view =
        |r| RowMajorMatrixView::new_row(&matrix.values[r * matrix.width..(r + 1) * matrix.width]);
    ViewPair::new(row_view(row), row_view(next))
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use p3_field::{Algebra, PrimeCharacteristicRing};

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

    fn selector_trace() -> RowMajorMatrix<Felt> {
        let subgroup = TwoAdicSubgroup::<Felt>::new(2);
        let last = subgroup.generator_inverse();
        // Evaluate (X^n - 1)/(X-a) as a polynomial, including at its removable singularity.
        let selector =
            |x: Felt, a: Felt| (0..4).map(|k| x.exp_u64(k) * a.exp_u64(3 - k)).sum::<Felt>();
        let rows = subgroup
            .points()
            .into_iter()
            .flat_map(|x| [selector(x, Felt::ONE), selector(x, last), x - last]);
        RowMajorMatrix::new(rows.collect(), 3)
    }

    #[test]
    fn checks_actual_selector_values_and_cyclic_successor() {
        let air = SelectorAir { transition_squarings: 0 };
        let mut main = selector_trace();
        let (mut aux, values) = air.build_aux_trace(&main, &[], &[], &[]);
        let check = |main: &RowMajorMatrix<Felt>, aux: &RowMajorMatrix<Felt>| {
            constraints_vanish_on_trace(
                &air,
                main,
                aux,
                None,
                EvalInputs {
                    public_values: &[],
                    challenges: &[],
                    aux_values: &values,
                },
            )
        };
        assert!(check(&main, &aux));
        aux.values[0] += Felt::ONE;
        assert!(!check(&main, &aux));
        aux.values[0] -= Felt::ONE;
        for row in 0..main.height() {
            let transition = row * main.width + 2;
            main.values[transition] += Felt::ONE;
            assert!(!check(&main, &aux));
            main.values[transition] -= Felt::ONE;
        }
    }

    #[test]
    fn high_transition_powers_vanish_on_the_trace_but_can_exceed_the_grid() {
        let main = selector_trace();
        // For n=4, m=8, 24 samples give a strict numerator bound of 32. The last-row selector
        // times the transition raised to 2^s has degree 6 + 2 * 2^s.
        for (s, fits) in [(3, true), (4, false), (usize::BITS, false)] {
            let air = SelectorAir { transition_squarings: s };
            let (aux, values) = air.build_aux_trace(&main, &[], &[], &[]);
            assert!(constraints_vanish_on_trace(
                &air,
                &main,
                &aux,
                None,
                EvalInputs {
                    public_values: &[],
                    challenges: &[],
                    aux_values: &values
                },
            ));
            assert_eq!(degree_fits_compact_grid::<Felt, Felt, _>(&air, 4, 8, 2, 24), fits);
            if s == 3 {
                // Degree 22 needs at least 15 quotient samples after division by X^8 - 1.
                assert!(!degree_fits_compact_grid::<Felt, Felt, _>(&air, 4, 8, 2, 14));
                assert!(degree_fits_compact_grid::<Felt, Felt, _>(&air, 4, 8, 2, 15));
            }
        }
    }
}
