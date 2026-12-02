//! Preprocessed data: the fixed per-AIR matrices and their committed LDE tree.
//!
//! Preprocessed columns are *fixed circuit data* (lookup tables, selectors)
//! declared by the AIR via [`BaseAir::preprocessed_trace`] and committed at
//! setup. The prover holds the raw matrices plus their LDE tree (the
//! [`Preprocessed`] bundle, which can be borrowed across proofs); the
//! verifier holds the commitment together with AIR definitions that declare each table's
//! width and native height. Both the root and the AIR definitions are trusted setup inputs.
//!
//! [`Preprocessed::build`] caches the by-value [`BaseAir::preprocessed_trace`]
//! evals and builds the aligned LDE tree using the supplied STARK config. The
//! resulting bundle is tied to that config's PCS blowup and LMCS alignment.
//! `validate_preprocessed` checks a bundle against a prover statement and
//! config before [`prove`](crate::prove) commits any witness data.

use alloc::vec::Vec;

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use thiserror::Error;
use tracing::trace_span;

use crate::{
    StarkConfig,
    air::{BaseAir, LiftedAir, MultiAir, ProverStatement, log2_strict_u8},
    domain::LiftedDomain,
    lmcs::{Lmcs, LmcsError, LmcsTree, tree_indices::TreeIndices},
    order::{ShapeError, TraceOrder},
    prover::commit::Committed,
};

// ============================================================================
// Preprocessed
// ============================================================================

/// Fixed per-AIR preprocessed data: the cached raw matrices plus their
/// committed LDE tree.
///
/// `traces[i]` is `Some` exactly when AIR `i` declares preprocessed columns;
/// the LDE tree commits one LDE trace per such AIR, in proof order. Built at
/// setup via [`Preprocessed::build`] and borrowed by prover instances.
///
/// Parameterized over the LMCS `L` rather than a full [`StarkConfig`] so the
/// value can be borrowed by prover instances with the same commitment type. The
/// bundle is still tied to the PCS blowup and LMCS alignment used at build time;
/// `validate_preprocessed` checks those config-dependent dimensions.
pub struct Preprocessed<F, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
{
    /// Per-AIR raw preprocessed matrices in instance order; `None` where the
    /// AIR declares none. The cached [`BaseAir::preprocessed_trace`] evals —
    /// `preprocessed_trace` re-allocates on every call, so they are computed
    /// once here and retained for validation, auxiliary-trace construction,
    /// and `check_constraints`.
    traces: Vec<Option<RowMajorMatrix<F>>>,
    /// Committed LDE tree, one committed LDE trace per preprocessed AIR.
    committed: Committed<F, RowMajorMatrix<F>, L>,
    log_blowup: u8,
}

impl<F, L> Preprocessed<F, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
{
    /// Build an unsalted setup tree from trusted AIR tables at the configured expansion.
    ///
    /// Returns `Ok(None)` when there are no tables and a domain error when the configured
    /// physical grid exceeds field or host limits. Tables are committed in original-height
    /// order, with AIR index breaking ties.
    ///
    /// # Panics
    ///
    /// Panics if a table has an invalid height or its dimensions differ from the AIR contract.
    pub fn build<EF, A, C>(airs: &[A], config: &C) -> Result<Option<Self>, crate::DomainError>
    where
        EF: ExtensionField<F>,
        A: LiftedAir<F, EF>,
        C: StarkConfig<F, EF, Lmcs = L>,
    {
        let traces: Vec<Option<RowMajorMatrix<F>>> = airs.iter()
            .enumerate()
            .map(|(air_idx, air)| {
                let trace = air.preprocessed_trace();
                let log_height = trace.as_ref().map(|trace| {
                    let height = trace.height();
                    assert!(
                        height >= 2 && height.is_power_of_two(),
                        "preprocessed matrix for AIR {air_idx} must have power-of-two height at least 2, got {height}",
                    );
                    log2_strict_u8(height)
                });
                assert_eq!(
                    log_height,
                    air.log_preprocessed_height(),
                    "preprocessed matrix height for AIR {air_idx} differs from its declaration",
                );
                trace
            })
            .collect();
        if traces.iter().all(Option::is_none) {
            return Ok(None);
        }

        // Sort by (native height, AIR index), matching the preprocessed subset of proof order.
        // TraceOrder requires each preprocessed AIR's main trace height to equal the declared
        // height checked above. AIRs without preprocessing can vary in height without changing
        // this subset's order.
        let mut pairs: Vec<(usize, &RowMajorMatrix<F>)> = traces
            .iter()
            .enumerate()
            .filter_map(|(i, t)| t.as_ref().map(|m| (i, m)))
            .collect();
        pairs.sort_by_key(|(air_idx, m)| (m.height(), *air_idx));

        let log_blowup = config.pcs().log_blowup();
        let expansion = config.log_preprocessed_expansion();
        let ldes: Vec<_> = pairs
            .into_iter()
            .map(|(air_idx, trace)| {
                let log_h = log2_strict_u8(trace.height());
                let physical_log = log_h.checked_add(expansion).ok_or(
                    crate::DomainError::LdeOrderTooLarge {
                        log_lde_order: log_h as usize + expansion as usize + log_blowup as usize,
                        bound: F::TWO_ADICITY.min(usize::BITS as usize - 1),
                    },
                )?;
                let domain = LiftedDomain::<F>::try_with_extra_capacity(
                    physical_log, log_blowup, expansion,
                )?;
                let width = trace.width();
                Ok(trace_span!(target: "miden::vm::prove", "preprocessed LDE", air = air_idx, log_height = log_h, width).in_scope(
                    || config.dft().coset_lde_batch(trace.clone(), domain.log_blowup() as usize + expansion as usize, domain.lde_shift()),
                ))
            })
            .collect::<Result<_, crate::DomainError>>()?;

        Ok(Some(Self {
            traces,
            log_blowup,
            committed: Committed::new(config.lmcs().build_aligned_tree(ldes)),
        }))
    }

    /// Commitment (Merkle root) of the preprocessed LDE tree — handed to the
    /// verifier via [`VerifierInstance::new`](crate::VerifierInstance::new).
    pub fn commitment(&self) -> L::Commitment {
        self.committed.root()
    }

    /// Raw setup traces in AIR instance order.
    pub(crate) fn raw_traces(&self) -> &[Option<RowMajorMatrix<F>>] {
        &self.traces
    }

    /// Build an LMCS batch opening for ordinary PCS queries against fixed setup.
    ///
    /// The returned proof opens the queried rows against [`Self::commitment`].
    /// Callers that need standalone row authentication can pair this proof with
    /// the preprocessed commitment supplied to their verifier instance.
    pub fn batch_proof<EF, C>(
        &self,
        config: &C,
        query_indices: impl IntoIterator<Item = usize>,
        query_log_height: u8,
    ) -> Result<L::BatchProof, LmcsError>
    where
        EF: ExtensionField<F>,
        C: StarkConfig<F, EF, Lmcs = L>,
    {
        let tree = self.committed.tree();
        let indices = TreeIndices::new(query_indices, query_log_height)?;
        let leaves =
            indices.project(log2_strict_u8(tree.height()), config.log_preprocessed_expansion())?;
        config.lmcs().batch_proof(tree, &leaves)
    }

    /// The committed LDE tree, for opening and per-AIR quotient-domain views.
    pub(crate) fn committed(&self) -> &Committed<F, RowMajorMatrix<F>, L> {
        &self.committed
    }
}

// ============================================================================
// Validation
// ============================================================================

/// Validate a [`Preprocessed`] bundle against a prover statement and STARK config:
/// per-AIR presence, raw matrix shape, committed LDE shape, and LMCS alignment.
///
/// Called by [`prove`](crate::prove) only when both
/// the AIRs declare preprocessed columns and a bundle is supplied; aggregate
/// presence parity is checked by the caller.
pub(crate) fn validate_preprocessed<F, EF, MA, SC>(
    config: &SC,
    prover_statement: &ProverStatement<F, EF, MA>,
    preprocessed: &Preprocessed<F, SC::Lmcs>,
    trace_order: &TraceOrder,
    extra: u8,
) -> Result<u8, PreprocessedValidationError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    let airs = prover_statement.statement().airs();
    let main_traces = prover_statement.traces();
    let log_blowup = config.pcs().log_blowup();

    if preprocessed.traces.len() != airs.len() {
        return Err(PreprocessedValidationError::RawTraceCountMismatch {
            expected: airs.len(),
            actual: preprocessed.traces.len(),
        });
    }

    let expected_alignment = config.lmcs().alignment();
    let actual_alignment = preprocessed.committed.tree().alignment();
    if actual_alignment != expected_alignment {
        return Err(PreprocessedValidationError::AlignmentMismatch {
            expected: expected_alignment,
            actual: actual_alignment,
        });
    }

    let preprocessed_trace_to_air = trace_order.preprocessed_air_for_trace_index::<F, EF, _>(airs);
    let air_to_preprocessed_trace = trace_order.preprocessed_trace_index_for_air::<F, EF, _>(airs);

    // Raw cached matrices must line up with AIR declarations in instance order.
    for (air_idx, (air, raw_preprocessed)) in airs.iter().zip(&preprocessed.traces).enumerate() {
        let expected_presence = air.preprocessed_width() > 0;
        let actual_presence = raw_preprocessed.is_some();
        if actual_presence != expected_presence {
            return Err(PreprocessedValidationError::TracePresenceMismatch {
                air: air_idx,
                expected: expected_presence,
                actual: actual_presence,
            });
        }

        let Some(raw_preprocessed) = raw_preprocessed else {
            continue;
        };

        let trace = air_to_preprocessed_trace[air_idx]
            .expect("presence validation guarantees a declared preprocessed AIR");
        let expected_width = air.preprocessed_width();
        let actual_width = raw_preprocessed.width();
        if actual_width != expected_width {
            return Err(PreprocessedValidationError::WidthMismatch {
                trace,
                air: air_idx,
                expected: expected_width,
                actual: actual_width,
            });
        }

        // The borrowed setup may have been built for an AIR with a different native height.
        let main = main_traces[air_idx].height();
        if raw_preprocessed.height() != main {
            return Err(PreprocessedValidationError::HeightMismatch {
                air: air_idx,
                main,
                preprocessed: raw_preprocessed.height(),
            });
        }
    }

    let committed_traces = preprocessed.committed.tree().leaves();
    if committed_traces.len() != preprocessed_trace_to_air.len() {
        return Err(PreprocessedValidationError::TreeLengthMismatch {
            expected: preprocessed_trace_to_air.len(),
            actual: committed_traces.len(),
        });
    }

    // A cached setup may have been built for different AIRs or PCS parameters. Check committed
    // widths against the current AIRs and LDE heights against the current main traces and blowup.
    for (preprocessed_trace_idx, &air_idx_u8) in preprocessed_trace_to_air.iter().enumerate() {
        let air_idx = air_idx_u8 as usize;
        let expected_width = airs[air_idx].preprocessed_width();
        let committed_trace = &committed_traces[preprocessed_trace_idx];
        let actual_width = committed_trace.width();
        if actual_width != expected_width {
            return Err(PreprocessedValidationError::WidthMismatch {
                trace: preprocessed_trace_idx,
                air: air_idx,
                expected: expected_width,
                actual: actual_width,
            });
        }

        let main_height = main_traces[air_idx].height();
        let needed = log_blowup + extra;
        let declared = log_blowup.saturating_add(config.log_preprocessed_expansion());
        let configured_height =
            1usize.checked_shl(u32::from(trace_order.log_heights()[air_idx]) + u32::from(declared));
        let required = 1usize
            .checked_shl(u32::from(trace_order.log_heights()[air_idx]) + u32::from(needed))
            .ok_or(PreprocessedValidationError::LdeHeightOverflow {
                air: air_idx,
                main: main_height,
                log_blowup: needed,
            })?;
        let actual = committed_trace.height();
        if Some(actual) != configured_height {
            return Err(PreprocessedValidationError::LdeHeightMismatch {
                trace: preprocessed_trace_idx,
                air: air_idx,
                log_blowup,
                expected: configured_height.unwrap_or(required),
                actual,
            });
        }
        if required > actual {
            return Err(PreprocessedValidationError::InsufficientSetupGrid {
                air: air_idx,
                required,
                actual,
            });
        }
        // The setup constructor retains the ordinary coset shift when widening.
        // Equal base blowup therefore fixes the shift for this original height.
        // The quotient degree is at most the blowup, so its grid is a subset of the
        // checked PCS grid and both use the same canonical generators.
        if preprocessed.log_blowup != log_blowup {
            return Err(PreprocessedValidationError::SetupCosetMismatch { air: air_idx });
        }
    }

    Ok(config.log_preprocessed_expansion() - extra)
}

/// Errors from constructing a stark-layer instance: preprocessed presence
/// parity and (prover side) the bundle's shape against the AIR declarations.
#[derive(Debug, Error)]
pub enum PreprocessedValidationError {
    #[error("AIR {air}: public setup requires {required} rows but provides {actual}")]
    InsufficientSetupGrid {
        air: usize,
        required: usize,
        actual: usize,
    },
    #[error("AIR {air}: public setup has an incompatible coset shift")]
    SetupCosetMismatch { air: usize },
    #[error(transparent)]
    Shape(#[from] ShapeError),
    #[error(
        "preprocessed setup presence mismatch: AIRs declare preprocessed columns = {expected}, setup supplied = {actual}"
    )]
    PresenceMismatch { expected: bool, actual: bool },
    #[error("raw preprocessed trace count {actual} does not match AIR count {expected}")]
    RawTraceCountMismatch { expected: usize, actual: usize },
    #[error(
        "AIR {air}: preprocessed trace presence mismatch: AIR declares preprocessed columns = {expected}, raw trace supplied = {actual}"
    )]
    TracePresenceMismatch { air: usize, expected: bool, actual: bool },
    #[error(
        "preprocessed setup alignment mismatch: config expects {expected}, setup uses {actual}"
    )]
    AlignmentMismatch { expected: usize, actual: usize },
    #[error(
        "preprocessed trace {trace} (AIR {air}) width mismatch: AIR declares {expected}, setup has {actual}"
    )]
    WidthMismatch {
        trace: usize,
        air: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "preprocessed trace count {actual} does not match the preprocessed-AIR count {expected}"
    )]
    TreeLengthMismatch { expected: usize, actual: usize },
    #[error(
        "AIR {air}: preprocessed matrix height ({preprocessed}) does not match main trace height ({main})"
    )]
    HeightMismatch {
        air: usize,
        main: usize,
        preprocessed: usize,
    },
    #[error(
        "AIR {air}: main trace height {main} overflows usize when shifted by log_blowup {log_blowup}"
    )]
    LdeHeightOverflow { air: usize, main: usize, log_blowup: u8 },
    #[error(
        "preprocessed trace {trace} (AIR {air}) LDE height mismatch for log_blowup {log_blowup}: expected {expected}, setup has {actual}"
    )]
    LdeHeightMismatch {
        trace: usize,
        air: usize,
        log_blowup: u8,
        expected: usize,
        actual: usize,
    },
}
