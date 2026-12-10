//! SIMD-optimized constraint folder for prover evaluation.
//!
//! [`ProverConstraintFolder`] collects base and extension constraints during `air.eval()`,
//! then combines them via [`ProverConstraintFolder::finalize_constraints`] using decomposed alpha
//! powers and batched linear combinations.

use alloc::vec::Vec;

use p3_field::{Algebra, BasedVectorSpace, ExtensionField, Field};

use crate::{
    air::{AirBuilder, ExtensionBuilder, PermutationAirBuilder, RowWindow},
    selectors::Selectors,
};

/// Packed constraint folder for SIMD-optimized prover evaluation.
///
/// Uses packed types to evaluate constraints on multiple domain points simultaneously:
/// - `F::Packing`: Packed base field (e.g., `PackedGoldilocks`)
/// - `EF::ExtensionPacking`: Packed extension field over `F::Packing`
///
/// Collects constraints during `air.eval()` into separate base/ext vectors, then
/// combines them in [`Self::finalize_constraints`] using decomposed alpha powers and
/// `Algebra::batched_linear_combination` for efficient SIMD accumulation.
///
/// # Type Parameters
/// - `F`: Base field scalar
/// - `EF`: Extension field scalar
pub(super) struct ProverConstraintFolder<'a, F: Field, EF: ExtensionField<F>> {
    /// Main trace two-row window (packed base field)
    pub main: RowWindow<'a, F::Packing>,
    /// Preprocessed trace two-row window (packed base field); empty when the
    /// AIR declares no preprocessed columns.
    pub preprocessed: RowWindow<'a, F::Packing>,
    /// Aux/permutation trace two-row window (packed extension field)
    pub aux: RowWindow<'a, EF::ExtensionPacking>,
    /// Randomness for aux trace (packed extension field)
    pub packed_randomness: &'a [EF::ExtensionPacking],
    /// Public values (base field scalars)
    pub public_values: &'a [F],
    /// Periodic column values (packed base field)
    pub periodic_values: &'a [F::Packing],
    /// Permutation values (packed extension field)
    pub permutation_values: &'a [EF::ExtensionPacking],
    /// Constraint selectors (packed base field)
    pub selectors: Selectors<F::Packing>,
    /// Collected base-field constraints for this row
    pub base_constraints: Vec<F::Packing>,
    /// Collected extension-field constraints for this row
    pub ext_constraints: Vec<EF::ExtensionPacking>,
}

impl<'a, F: Field, EF: ExtensionField<F>> ProverConstraintFolder<'a, F, EF> {
    /// Combine all collected constraints with their pre-computed alpha powers.
    ///
    /// Both slices follow emission order within their respective constraint streams.
    /// `base_alpha_powers[d][j]` = d-th basis coefficient of alpha power for j-th base constraint.
    ///
    /// Base constraints use `Algebra::batched_linear_combination` per basis dimension,
    /// decomposing the extension-field multiply into D base-field SIMD dot products.
    /// Extension constraints use the same batched combination with scalar EF coefficients.
    ///
    /// We keep base and extension constraints separate because the base constraints can
    /// stay in the base field and use packed SIMD arithmetic. Decomposing EF powers of
    /// `alpha` into base-field coordinates turns the base-field fold into a small number
    /// of packed dot-products, avoiding repeated cross-field promotions.
    #[inline]
    pub fn finalize_constraints(
        self,
        base_alpha_powers: &[Vec<F>],
        ext_alpha_powers: &[EF],
    ) -> EF::ExtensionPacking {
        debug_assert_eq!(
            self.base_constraints.len(),
            base_alpha_powers.first().map_or(0, Vec::len)
        );
        debug_assert_eq!(self.ext_constraints.len(), ext_alpha_powers.len());

        // Base constraints: D independent base-field dot products
        let base = &self.base_constraints;
        let acc = EF::ExtensionPacking::from_basis_coefficients_fn(|d| {
            F::Packing::batched_linear_combination(base, &base_alpha_powers[d])
        });

        // Extension constraints: EF-coefficient dot product
        acc + EF::ExtensionPacking::batched_linear_combination(
            &self.ext_constraints,
            ext_alpha_powers,
        )
    }
}

impl<'a, F: Field, EF: ExtensionField<F>> AirBuilder for ProverConstraintFolder<'a, F, EF> {
    type F = F;
    type Expr = F::Packing;
    type Var = F::Packing;
    type PreprocessedWindow = RowWindow<'a, F::Packing>;
    type MainWindow = RowWindow<'a, F::Packing>;
    type PublicVar = F;
    type PeriodicVar = F::Packing;

    #[inline]
    fn main(&self) -> Self::MainWindow {
        self.main
    }

    #[inline]
    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.preprocessed
    }

    #[inline]
    fn is_first_row(&self) -> Self::Expr {
        self.selectors.is_first_row
    }

    #[inline]
    fn is_last_row(&self) -> Self::Expr {
        self.selectors.is_last_row
    }

    #[inline]
    fn is_transition(&self) -> Self::Expr {
        self.selectors.is_transition
    }

    #[inline]
    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.base_constraints.push(x.into());
    }

    #[inline]
    fn assert_zeros<const N: usize, I: Into<Self::Expr>>(&mut self, array: [I; N]) {
        let expr_array = array.map(Into::into);
        self.base_constraints.extend(expr_array);
    }

    #[inline]
    fn public_values(&self) -> &[Self::PublicVar] {
        self.public_values
    }

    #[inline]
    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        self.periodic_values
    }
}

impl<'a, F: Field, EF: ExtensionField<F>> ExtensionBuilder for ProverConstraintFolder<'a, F, EF> {
    type EF = EF;
    type ExprEF = EF::ExtensionPacking;
    type VarEF = EF::ExtensionPacking;

    #[inline]
    fn assert_zero_ext<I>(&mut self, x: I)
    where
        I: Into<Self::ExprEF>,
    {
        self.ext_constraints.push(x.into());
    }
}

impl<'a, F: Field, EF: ExtensionField<F>> PermutationAirBuilder
    for ProverConstraintFolder<'a, F, EF>
{
    type MP = RowWindow<'a, EF::ExtensionPacking>;
    type RandomVar = EF::ExtensionPacking;
    type PermutationVar = EF::ExtensionPacking;

    #[inline]
    fn permutation(&self) -> Self::MP {
        self.aux
    }

    #[inline]
    fn permutation_randomness(&self) -> &[Self::RandomVar] {
        self.packed_randomness
    }

    #[inline]
    fn permutation_values(&self) -> &[Self::PermutationVar] {
        self.permutation_values
    }
}
