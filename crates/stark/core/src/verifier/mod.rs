//! Lifted STARK verifier.
//!
//! This module provides:
//! - [`VerifierInstance::verify`](crate::VerifierInstance::verify): Verify a [`Statement`].
//!
//! Verification starts with the relation seed from the configuration, binds all protocol
//! parameters and the optional trusted setup root, then observes the statement. See the
//! [prover module](crate::prover) for the full transcript order.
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
//! Both proof layouts require [liftable AIRs](LiftedAir#liftability). Even a single AIR
//! can be repeated for blinding. The AIR author must justify that the lifted constraints
//! imply the original statement. Structural checks cannot establish this property.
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
use miden_core::Felt;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::Matrix;
use periodic::PeriodicPolys;
use thiserror::Error;

use crate::{
    ProtocolParams, StarkConfig,
    air::{BaseAir, InstanceError, LiftedAir, MultiAir, ReductionError, RowWindow, Statement},
    domain::{Coset, DomainError},
    lmcs::Lmcs,
    order::ShapeError,
    pcs::verifier::{PcsError, verify_aligned},
    preprocessed::PreprocessedValidationError,
    proof::{
        Commitment, ProofDecodingError, ProofHeader, StarkDigest, StarkProofData, WireCommitment,
    },
    transcript::TranscriptError,
    util::packing::row_to_packed_ext,
};

/// Protocol and capacity authenticated by [`VerifierInstance::verify`].
///
/// Structured transcript replay alone cannot produce this result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifierParams {
    protocol: ProtocolParams,
    log_capacity: u8,
}

impl VerifierParams {
    /// The protocol bound into the verified transcript.
    pub fn protocol(&self) -> &ProtocolParams {
        &self.protocol
    }

    /// Log₂ of the largest encoded height before LDE expansion. Blinding can require
    /// repetition, so this can exceed every original log height in the proof.
    pub fn log_capacity(&self) -> u8 {
        self.log_capacity
    }
}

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

    /// Verify the proof and return the transcript digest and authenticated estimator inputs.
    pub fn verify(
        &self,
        proof: &StarkProofData<F, Commitment<F, EF, SC>>,
        limits: &crate::VerifierLimits,
    ) -> Result<(StarkDigest<F, EF, SC>, VerifierParams), VerifierError> {
        verify(self, proof, limits)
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

impl<EF, MA, SC> VerifierInstance<'_, Felt, EF, MA, SC>
where
    EF: ExtensionField<Felt>,
    MA: MultiAir<Felt, EF>,
    SC: StarkConfig<Felt, EF>,
    Commitment<Felt, EF, SC>: WireCommitment,
{
    /// Decode and verify a Miden proof after selecting trusted setup from the header.
    /// Use the statement's AIR count and apply the same limits at both boundaries.
    pub fn verify_encoded(
        &self,
        header: ProofHeader<'_>,
        limits: &crate::VerifierLimits,
    ) -> Result<(StarkDigest<Felt, EF, SC>, VerifierParams), VerifierError> {
        let proof = header.decode(limits, self.statement.airs().len())?;
        self.verify(&proof, limits)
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
    #[error("failed to decode STARK proof: {0}")]
    Decoding(#[from] ProofDecodingError),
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
/// The verifier derives the encoded heights and private commitment order from
/// the original log trace heights, AIRs and PCS parameters. The configuration must
/// bind the application domain and AIR configurations.
///
/// 1. Validate the proof shape, then bind protocol parameters and the optional setup commitment.
/// 2. Bind the statement and original heights via [`Statement::observe`].
/// 3. Receive commitments and sample challenges in the same order as the prover.
/// 4. Evaluate each AIR in commitment order and accumulate its folded constraints with β.
/// 5. Evaluate [`Statement::eval_external`] with auxiliary values in instance order.
/// 6. Check the quotient identity `acc == Q(z) * Z_{H_max}(z)`.
///
/// At common height `L`, a private polynomial of encoded height `m` opens at
/// `z^(L/m)`. Selectors and fixed columns use the original height `n` and
/// the projected point `z^(L/n)`. Repetition for blinding can make `m > n`.
///
/// Applications that require specific trace dimensions must check
/// [`StarkProofData::log_trace_heights`] alongside successful verification.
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
/// - Proof shape and private commitment order derived from validated heights
/// - Proof byte parsing (transcript channel)
/// - PCS / FRI / DEEP / LMCS / transcript / constraint identity
/// - External assertions from [`Statement::eval_external`]
/// - Preprocessed openings against the trusted commitment (via the PCS)
///
/// ## Trusted (NOT validated)
/// - AIR structural shape (same list as in [`prove`](crate::prove))
/// - [Liftability](LiftedAir#liftability) of each AIR, including its auxiliary claims
fn verify<F, EF, MA, SC>(
    instance: &VerifierInstance<'_, F, EF, MA, SC>,
    proof: &StarkProofData<F, Commitment<F, EF, SC>>,
    limits: &crate::VerifierLimits,
) -> Result<(StarkDigest<F, EF, SC>, VerifierParams), VerifierError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    MA: MultiAir<F, EF>,
{
    let config = instance.config();
    let statement = instance.statement();
    let (shape, header, mut channel) = crate::proof::read_header(instance, proof, limits)?;
    let crate::proof::StarkHeader {
        groups: commitments,
        aux_values: all_aux_values,
        randomness,
        alpha,
        beta,
        points: [z, z_next],
        ..
    } = header;

    let air_inputs = statement.air_inputs();

    let row_domain = shape.reconstruction.lifted();
    let max_trace_height = row_domain.trace_height();

    // Group indices, in batch order `[preprocessed?, main, aux, quotient]`: the
    // preprocessed group occupies index 0 only when present, shifting the rest
    // up by one. The prover builds its `trees` vector in this same order.
    let s = commitments.len() - 3;
    let (preproc_g, main_g, aux_g, quot_g) = ((s == 1).then_some(0), s, s + 1, s + 2);

    // 9. Verify PCS openings (returns per-matrix RowMajorMatrix<EF>, truncated to original widths)
    let opened = verify_aligned::<F, EF, SC::Lmcs, _, 2>(
        shape.pcs,
        &proof.params.grinding,
        config.lmcs(),
        &commitments,
        row_domain,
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
    // Borrow each auxiliary group in instance order for the external assertions.
    let mut aux_views: Vec<&[EF]> = alloc::vec![&[]; all_aux_values.len()];

    for position in shape.commitment_order.positions(statement.preprocessed_order()) {
        let j = position.private;
        let air = &statement.airs()[position.air];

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

        // Project to the original rows for selectors at yⱼ = z^(L/nⱼ).
        let selectors = shape.airs[j].original_domain().selectors_at(z);

        // Periodic values: for a column with period p, eval_at computes z^{n/p}.
        // Using (max_trace_height, z) gives z^{max_n / p}, which equals
        // y_j^{n_j / p} = (z^{max_n/n_j})^{n_j/p} = z^{max_n/p}. This avoids
        // computing y_j = z^{r_j} explicitly.
        let periodic_polys = PeriodicPolys::new(&air.periodic_columns());
        let periodic_values = periodic_polys.eval_at::<EF>(max_trace_height, z);

        let aux_values_j = &all_aux_values[j];
        aux_views[position.air] = aux_values_j;
        let num_rand = air.num_randomness();

        // The fixed setup slot selects the preprocessed opening for this AIR.
        // `verify_aligned` already truncated both rows to the declared width.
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

    // 11. Check the external assertions in instance order.
    let assertions = statement
        .eval_external(&randomness, &aux_views, &shape.trace_shape)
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
    let quotient_z = shape.reconstruction.reconstruct_quotient::<EF>(z, &quotient_chunks);

    // The common row domain has lift ratio one.
    let vanishing = row_domain.trace_subgroup().vanishing_at(z);
    if accumulated != quotient_z * vanishing {
        return Err(VerifierError::ConstraintMismatch);
    }

    // Finalization rejects trailing data. Only release parameters after every check passes.
    let digest = channel.finalize()?;
    let verified = VerifierParams {
        protocol: *proof.params(),
        log_capacity: row_domain.log_trace_height(),
    };
    Ok((digest, verified))
}
