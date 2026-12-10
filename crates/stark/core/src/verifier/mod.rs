//! Lifted STARK verifier.
//!
//! This module provides:
//! - [`VerifierInstance::verify`](crate::VerifierInstance::verify): Verify a [`Statement`].
//!
//! Takes a challenger (consumed by value) and proof data, constructs the
//! verifier transcript internally, and returns a [`StarkDigest`] on success.
//! The caller must check that the digest matches the prover's digest.
//!
//! # Fiat-Shamir / transcript binding
//!
//! The caller must produce the same challenger state as the prover — see the
//! prover module-level docs for the full binding contract and recommended
//! pattern.
//!
//! The proof's per-AIR log trace heights are carried on [`StarkProofData`] (in
//! instance order); [`VerifierInstance::verify`](crate::VerifierInstance::verify)
//! observes the derived instance count and those heights at the protocol layer.
//! Callers must not pre-observe them.
//!
//! # Trace heights
//!
//! All trace heights must satisfy the protocol's shape checks. An AIR's main trace must also match
//! the fixed native height of its preprocessed trace, when present, as declared by
//! [`LiftedAir::log_preprocessed_height`].
//!
//! Applications that additionally require a specific trace size must check
//! [`StarkProofData::log_trace_heights`] against that requirement alongside successful
//! verification.
//!
//! # Transcript boundaries (strict consumption)
//!
//! [`VerifierInstance::verify`](crate::VerifierInstance::verify) finalizes the
//! transcript internally: it rejects proofs with trailing data (via
//! [`TranscriptError::TrailingData`]) and returns a binding digest that must
//! match the prover's digest.
//!
//! If you want to bundle extra data alongside the proof, you must manage
//! boundaries yourself (e.g. parse and validate that data first, then pass the
//! remaining transcript to
//! [`VerifierInstance::verify`](crate::VerifierInstance::verify)).

extern crate alloc;

pub(crate) mod constraints;
pub(crate) mod periodic;

use alloc::vec::Vec;
use core::marker::PhantomData;

use constraints::ConstraintFolder;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::Matrix;
use periodic::PeriodicPolys;
use thiserror::Error;

use crate::{
    StarkConfig,
    air::{BaseAir, InstanceError, LiftedAir, MultiAir, ReductionError, RowWindow, Statement},
    domain::{Coset, DomainError},
    lmcs::Lmcs,
    order::ShapeError,
    pcs::verifier::{PcsError, verify_aligned},
    preprocessed::PreprocessedValidationError,
    proof::{StarkDigest, StarkProofData},
    transcript::TranscriptError,
    util::packing::row_to_packed_ext,
};

// ============================================================================
// VerifierInstance
// ============================================================================

/// Verifier-side bundle: a [`StarkConfig`], a borrowed [`Statement`], and the
/// optional preprocessed commitment (a trusted setup input, not read from the
/// proof).
///
/// Construction validates preprocessed presence parity, so holding a
/// `VerifierInstance` guarantees the commitment is present exactly when the
/// AIRs declare preprocessed columns.
pub struct VerifierInstance<'a, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    config: &'a SC,
    statement: &'a Statement<F, EF, MA>,
    preprocessed_commitment: Option<<SC::Lmcs as Lmcs>::Commitment>,
}

impl<'a, F, EF, MA, SC> VerifierInstance<'a, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    /// Bundle a config + statement with an optional preprocessed commitment.
    ///
    /// The commitment must be `Some` exactly when some AIR declares preprocessed
    /// columns; otherwise this errors with
    /// [`PreprocessedValidationError::PresenceMismatch`].
    pub fn new(
        config: &'a SC,
        statement: &'a Statement<F, EF, MA>,
        preprocessed_commitment: Option<<SC::Lmcs as Lmcs>::Commitment>,
    ) -> Result<Self, PreprocessedValidationError> {
        let expected = statement.airs().iter().any(|a| a.preprocessed_width() > 0);
        let actual = preprocessed_commitment.is_some();
        if expected != actual {
            return Err(PreprocessedValidationError::PresenceMismatch { expected, actual });
        }
        Ok(Self {
            config,
            statement,
            preprocessed_commitment,
        })
    }

    /// Verify a proof against this instance.
    ///
    /// For a Miden instance, initialize `challenger` with
    /// [`protocol_challenger(config)`](crate::config::protocol_challenger) using this instance's
    /// config.
    pub fn verify(
        &self,
        proof: &StarkProofData<F, EF, SC>,
        challenger: SC::Challenger,
    ) -> Result<StarkDigest<F, EF, SC>, VerifierError> {
        verify(self, proof, challenger)
    }

    /// Borrow the STARK configuration.
    pub fn config(&self) -> &SC {
        self.config
    }

    /// Borrow the wrapped air-crate statement.
    pub fn statement(&self) -> &Statement<F, EF, MA> {
        self.statement
    }

    /// Borrow the preprocessed commitment, if any.
    pub(crate) fn preprocessed_commitment(&self) -> Option<&<SC::Lmcs as Lmcs>::Commitment> {
        self.preprocessed_commitment.as_ref()
    }
}

/// Errors that can occur during verification.
///
/// Returned exclusively for runtime instance / proof-shape failures or
/// cryptographic verification failures. AIR structural correctness is
/// trusted — call [`crate::debug::assert_prover_setup`] (or
/// [`crate::air::debug::assert_multi_air_valid`]) from tests.
#[derive(Debug, Error)]
pub enum VerifierError {
    #[error(transparent)]
    Parameters(#[from] crate::pcs::PcsParamsError),
    #[error(transparent)]
    Instance(#[from] InstanceError),
    #[error(transparent)]
    Shape(#[from] ShapeError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    Pcs(#[from] PcsError),
    #[error(transparent)]
    Transcript(#[from] TranscriptError),
    #[error("external assertion evaluation failed: {0}")]
    Reduction(ReductionError),
    #[error("constraint mismatch: quotient * vanishing != folded constraints")]
    ConstraintMismatch,
    #[error("external assertion {assertion} is non-zero")]
    ExternalAssertionFailed {
        /// Index into the assertions vector returned by
        /// [`Statement::eval_external`].
        assertion: usize,
    },
}

/// Verify a [`Statement`].
///
/// The verifier reads per-AIR log trace heights from the proof (in caller
/// order, matching [`Statement::airs`]) and reconstructs the proof's AIR
/// ordering deterministically from those heights. The caller's challenger
/// must already be bound to protocol parameters and AIR configurations —
/// see the prover module-level docs. The statement's inputs are absorbed via
/// [`Statement::observe`], then the instance count and proof's log trace heights
/// are observed in instance order.
///
/// The verifier mirrors the prover's protocol:
///
/// 1. Validate runtime statement/proof shape data, absorb statement-owned inputs, and observe the
///    instance count plus log trace heights in instance order
/// 2. Receive commitments and sample challenges in the same order as the prover
/// 3. For each AIR (in proof order), evaluate constraints at the lifted OOD point yⱼ = z^{rⱼ}
/// 4. Accumulate folded constraints with β: acc = acc·β + foldedⱼ
/// 5. Check quotient identity: `acc == Q(z) * Z_{H_max}(z)`
/// 6. Evaluate [`Statement::eval_external`] with aux values reordered back to instance order
///
/// Lifting: for a trace of height nⱼ lifted by factor rⱼ, the committed
/// codeword encodes `p_lift(X) = p(X^{rⱼ})`; opening at `[z, z · h_max]`
/// yields the local/next row pair for the original trace domain.
///
/// **Statement-bound heights:** this function does not compare the proof's
/// declared heights against any caller expectation. If your statement fixes
/// trace dimensions, parse via
/// [`StarkProof::from_data`](crate::proof::StarkProof::from_data) using this instance and check
/// `proof.log_trace_heights()` before calling this. See the module-level docs for the full
/// contract.
///
/// # Trust contract
///
/// `verify` validates the runtime statement plus everything carried on the
/// proof; the AIR list is **trusted** (run
/// [`crate::air::debug::assert_multi_air_valid`] from tests).
///
/// ## Validated
/// - Same statement checks as [`prove`](crate::prove) minus trace shape (no traces here)
/// - Same `log_quotient_degree <= log_blowup` compat check
/// - Proof shape via the internal trace-order reconstruction from log heights
/// - Proof byte parsing (transcript channel)
/// - PCS / FRI / DEEP / LMCS / transcript / constraint identity
/// - External assertions from [`Statement::eval_external`]
/// - Preprocessed openings against the trusted commitment (via the PCS)
///
/// ## Trusted (NOT validated)
/// - AIR structural shape (same list as in [`prove`](crate::prove))
fn verify<F, EF, MA, SC>(
    instance: &VerifierInstance<'_, F, EF, MA, SC>,
    proof: &StarkProofData<F, EF, SC>,
    challenger: SC::Challenger,
) -> Result<StarkDigest<F, EF, SC>, VerifierError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    MA: MultiAir<F, EF>,
{
    let config = instance.config();
    let statement = instance.statement();
    let (trace_order, max_lde_domain, max_eval_domain, header, mut channel) =
        crate::proof::read_header(instance, proof, challenger)?;
    let crate::proof::StarkHeader {
        groups: commitments,
        aux_values: all_aux_values,
        randomness,
        alpha,
        beta,
        points: [z, z_next],
    } = header;

    // Preprocessed trace↔AIR mappings (instance order), reconstructed from the
    // heights — the same ones the prover used.
    let air_to_preprocessed_trace =
        trace_order.preprocessed_trace_index_for_air::<F, EF, _>(statement.airs());
    let air_inputs = statement.air_inputs();

    let row_domain = max_eval_domain.lifted();
    let max_trace_height = row_domain.trace_height();
    let instance_domains: Vec<_> = trace_order
        .log_heights_proof()
        .iter()
        .map(|&log_h| row_domain.try_sub_domain(log_h))
        .collect::<Result<_, _>>()?;

    // Group indices, in batch order `[preprocessed?, main, aux, quotient]`: the
    // preprocessed group occupies index 0 only when present, shifting the rest
    // up by one. The prover builds its `trees` vector in this same order.
    let s = commitments.len() - 3;
    let (preproc_g, main_g, aux_g, quot_g) = ((s == 1).then_some(0), s, s + 1, s + 2);

    // 9. Verify PCS openings (returns per-matrix RowMajorMatrix<EF>, truncated to original widths)
    let opened = verify_aligned::<F, EF, SC::Lmcs, _, 2>(
        *config.pcs(),
        config.grinding().pcs(),
        config.lmcs(),
        &commitments,
        &max_lde_domain,
        [z, z_next],
        &mut channel,
    )?;

    // 10. Per-AIR constraint evaluation and beta accumulation.
    //
    // opened[g] has one matrix per AIR (for main/aux) or one matrix total (quotient).
    // Each matrix has N=2 rows: row 0 = local (z), row 1 = next (z·h).
    //
    // Main and aux matrices are in proof order (ascending encoded height).
    // `position.private` indexes both, `position.air` indexes the original AIRs
    // and public inputs, and `position.setup` indexes the fixed preprocessed tree.
    debug_assert_eq!(opened[main_g].len(), statement.airs().len());
    debug_assert_eq!(opened[aux_g].len(), statement.airs().len());
    let mut accumulated = EF::ZERO;

    for position in trace_order.positions(&air_to_preprocessed_trace) {
        let j = position.private;
        let air = &statement.airs()[position.air];
        let domain_j = instance_domains[j];

        // opened[main_g][j] is a 2-row RowMajorMatrix (local, next) already truncated.
        let main_window = RowWindow::from_view(&opened[main_g][j].as_view());

        // Extract aux trace opened values (reconstitute EF from base field components).
        // Row widths were validated against `air.aux_width() * EF::DIMENSION`
        // by `verify_aligned` upstream; reaching here with a mismatch would
        // indicate a framework bug.
        let aux_mat = &opened[aux_g][j];
        let aux_local = row_to_packed_ext::<F, EF>(&aux_mat.row_slice(0).expect("aux row 0"))
            .expect("aux row width should match: PCS verify_aligned validates this upstream");
        let aux_next = row_to_packed_ext::<F, EF>(&aux_mat.row_slice(1).expect("aux row 1"))
            .expect("aux row width should match: PCS verify_aligned validates this upstream");
        let aux_window = RowWindow::from_two_rows(&aux_local, &aux_next);

        // Selectors at the lifted OOD point yⱼ = z^{rⱼ} (encapsulated in LiftedDomain).
        let selectors = domain_j.selectors_at(z);

        // Periodic values: for a column with period p, eval_at computes z^{n/p}.
        // Using (max_trace_height, z) gives z^{max_n / p}, which equals
        // y_j^{n_j / p} = (z^{max_n/n_j})^{n_j/p} = z^{max_n/p}. This avoids
        // computing y_j = z^{r_j} explicitly.
        let periodic_polys = PeriodicPolys::new(&air.periodic_columns());
        let periodic_values = periodic_polys.eval_at::<EF>(max_trace_height, z);

        let aux_values_j = &all_aux_values[j];
        let num_rand = air.num_randomness();

        // Extract the opened preprocessed window when this AIR declares
        // preprocessed columns. The preprocessed trace index comes from the inverse
        // `air_to_preprocessed_trace` mapping; the opened matrix is a 2-row
        // `RowMajorMatrix` already truncated to the declared width by `verify_aligned`, so this
        // is a zero-copy view (mirrors the main window above).
        let instance_idx = position.air;
        let preprocessed_window = match position.setup {
            Some(preprocessed_trace_idx) => RowWindow::from_view(
                &opened[preproc_g.expect("preproc group present")][preprocessed_trace_idx]
                    .as_view(),
            ),
            None => RowWindow::from_two_rows(&[], &[]),
        };

        let mut folder = ConstraintFolder {
            main: main_window,
            preprocessed: preprocessed_window,
            aux: aux_window,
            randomness: &randomness[..num_rand],
            public_values: &air_inputs[instance_idx],
            periodic_values: &periodic_values,
            permutation_values: aux_values_j,
            selectors,
            alpha,
            accumulator: EF::ZERO,
            _phantom: PhantomData,
        };

        #[cfg(debug_assertions)]
        crate::air::debug::check_builder_shape(air, &folder);
        let public_values: Vec<EF> =
            air_inputs[instance_idx].iter().copied().map(EF::from).collect();
        let data = air.prepare(crate::air::EvalInputs {
            public_values: &public_values,
            challenges: &randomness[..num_rand],
            aux_values: aux_values_j,
        });
        air.eval(&mut folder, &data);

        // Accumulate: acc = acc * beta + folded_j
        accumulated = accumulated * beta + folder.accumulator;
    }

    // 11. Evaluate the proof's external assertions. Aux values came off the
    // wire in proof order; reorder them back to instance order before handing
    // them to `eval_external`, which is defined in instance-order terms.
    let aux_instance = trace_order.to_instance_order(&all_aux_values);
    let aux_views: Vec<&[EF]> = aux_instance.iter().map(Vec::as_slice).collect();
    let assertions = statement
        .eval_external(&randomness, &aux_views, trace_order.log_heights())
        .map_err(VerifierError::Reduction)?;
    for (k, assertion) in assertions.iter().enumerate() {
        if *assertion != EF::ZERO {
            return Err(VerifierError::ExternalAssertionFailed { assertion: k });
        }
    }

    // 12. Reconstruct Q(z) and check quotient identity Q(z) * Z_{H_max}(z)
    // Quotient group has a single matrix; row 0 is the evaluation at z.
    let quot_row = opened[quot_g][0].row_slice(0).expect("quotient row 0");
    let quotient_chunks = row_to_packed_ext::<F, EF>(&quot_row)
        .expect("quotient row width should match: PCS verify_aligned validates this upstream");
    let quotient_z = max_eval_domain.reconstruct_quotient::<EF>(z, &quotient_chunks);

    // `max_lde_domain` is the tallest (lift_ratio = 0), so lifted == unlifted here.
    let vanishing = row_domain.trace_subgroup().vanishing_at(z);
    if accumulated != quotient_z * vanishing {
        return Err(VerifierError::ConstraintMismatch);
    }

    // 13. Finalize transcript: check emptiness and return digest
    Ok(channel.finalize()?)
}
