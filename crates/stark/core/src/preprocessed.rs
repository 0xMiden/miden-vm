//! Preprocessed data: the fixed per-AIR matrices and their committed LDE tree.
//!
//! AIRs declare fixed columns such as lookup tables and selectors via
//! [`BaseAir::preprocessed_trace`]. The prover can reuse the raw matrices and their committed
//! LDE tree across proofs. The verifier needs only the preprocessed commitment and each table's
//! declared width and native height. It obtains them from the relation definition.
//!
//! [`Preprocessed::build`] caches the by-value [`BaseAir::preprocessed_trace`]
//! evals and builds the aligned LDE tree using the supplied STARK config. The
//! resulting bundle is tied to that config's PCS blowup and LMCS alignment.
//! `validate_preprocessed` checks a bundle against a prover statement and
//! config; it runs at [`ProverInstance::new`](crate::ProverInstance::new)
//! construction time, so the prover never re-checks the shape.

use alloc::{sync::Arc, vec::Vec};

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use thiserror::Error;
use tracing::trace_span;

use crate::{
    StarkConfig,
    air::{BaseAir, LiftedAir, MultiAir, ProverStatement, Statement, log2_strict_u8},
    domain::{DomainError, LiftedDomain},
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
}

impl<F, L> Preprocessed<F, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
{
    /// Build the preprocessed bundle from a statement's AIRs, or `None` when no
    /// AIR declares preprocessed columns.
    ///
    /// Calls [`BaseAir::preprocessed_trace`] once per AIR (caching the by-value
    /// result), then LDEs the declared matrices, sorted height-ascending and
    /// tiebroken by AIR index (the committed trace order both sides reproduce),
    /// and builds the aligned tree.
    ///
    /// # Panics
    ///
    /// Panics if a preprocessed matrix's height is less than 2 or not a power of two, its presence
    /// or log height differs from [`LiftedAir::log_preprocessed_height`], or its LDE at the
    /// config's blowup exceeds the field's two-adicity or a `usize`.
    /// [`PreprocessedCache::get`] returns the last case as an error.
    pub fn build<EF, MA, C>(statement: &Statement<F, EF, MA>, config: &C) -> Option<Self>
    where
        EF: ExtensionField<F>,
        MA: MultiAir<F, EF>,
        C: StarkConfig<F, EF, Lmcs = L>,
    {
        Self::try_build(statement, config).expect("preprocessed LDE order exceeds the domain bound")
    }

    /// Builds the preprocessed bundle after checking that the tallest declared preprocessed LDE
    /// fits the domain.
    fn try_build<EF, MA, C>(
        statement: &Statement<F, EF, MA>,
        config: &C,
    ) -> Result<Option<Self>, DomainError>
    where
        EF: ExtensionField<F>,
        MA: MultiAir<F, EF>,
        C: StarkConfig<F, EF, Lmcs = L>,
    {
        let log_blowup = config.pcs().log_blowup();
        if let Some(max) =
            statement.airs().iter().filter_map(LiftedAir::log_preprocessed_height).max()
        {
            LiftedDomain::<F>::checked_log_lde_order(max, log_blowup)?;
        }

        let traces: Vec<Option<RowMajorMatrix<F>>> = statement
            .airs()
            .iter()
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

        if pairs.is_empty() {
            return Ok(None);
        }
        let ldes = pairs
            .into_iter()
            .map(|(air_idx, trace)| {
                let log_h = log2_strict_u8(trace.height());
                let coset_shift = LiftedDomain::<F>::canonical_lde_shift(log_h + log_blowup)
                    .expect("the tallest preprocessed LDE fits the field");
                let width = trace.width();
                trace_span!(target: "miden::vm::prove", "preprocessed LDE", air = air_idx, log_height = log_h, width).in_scope(
                    || config.dft().coset_lde_batch(trace.clone(), log_blowup.into(), coset_shift),
                )
            })
            .collect();

        Ok(Some(Self {
            traces,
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

    /// Build an LMCS batch opening for setup-fixed preprocessed rows.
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
        config.lmcs().lifted_batch_proof(tree, &indices)
    }

    /// The committed LDE tree, for opening and per-AIR quotient-domain views.
    pub(crate) fn committed(&self) -> &Committed<F, RowMajorMatrix<F>, L> {
        &self.committed
    }
}

// ============================================================================
// PreprocessedCache
// ============================================================================

/// Process-lifetime cache of [`Preprocessed`] bundles for fixed-relation provers.
///
/// # Keying invariant
///
/// Entries are keyed solely by `(TypeId::of::<(F, EF, MA, C)>(), config.pcs().log_blowup())`.
/// Every call that maps to the same key must supply the same AIRs in the same order with identical
/// preprocessed tables, LMCS parameters, and DFT behavior. Public inputs may vary by proof.
/// Supplying different preprocessed data or commitment parameters under an existing key silently
/// returns the previously cached bundle.
///
/// With `std`, callers share one built result per key and different keys build concurrently.
/// Without `std`, each call builds its own bundle.
pub struct PreprocessedCache {
    #[cfg(feature = "std")]
    entries: std::sync::OnceLock<std::sync::Mutex<CacheMap>>,
}

/// Each entry is the [`CacheEntry`] of the bundle type its key names.
#[cfg(feature = "std")]
type CacheMap =
    std::collections::HashMap<(core::any::TypeId, u8), Arc<dyn core::any::Any + Send + Sync>>;

/// One build result per key. Under the keying invariant, a domain error or absent preprocessing
/// depends only on the key, so it is cached as well.
#[cfg(feature = "std")]
type CacheEntry<T> = std::sync::OnceLock<Result<Option<Arc<T>>, DomainError>>;

impl PreprocessedCache {
    /// An empty cache.
    pub const fn new() -> Self {
        Self {
            #[cfg(feature = "std")]
            entries: std::sync::OnceLock::new(),
        }
    }

    /// Returns the bundle for `statement`'s AIRs under `config`, or `Ok(None)` if no AIR declares
    /// preprocessed columns.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::LdeOrderTooLarge`] if the tallest declared preprocessed table's LDE
    /// exceeds the field's two-adicity or `usize::BITS - 1`.
    ///
    /// # Panics
    ///
    /// Panics on the same malformed AIR declarations as [`Preprocessed::build`].
    pub fn get<F, EF, MA, C>(
        &self,
        statement: &Statement<F, EF, MA>,
        config: &C,
    ) -> Result<Option<Arc<Preprocessed<F, C::Lmcs>>>, DomainError>
    where
        F: TwoAdicField,
        EF: ExtensionField<F>,
        MA: MultiAir<F, EF> + 'static,
        C: StarkConfig<F, EF> + 'static,
        Preprocessed<F, C::Lmcs>: Send + Sync + 'static,
    {
        let build =
            || Preprocessed::try_build(statement, config).map(|bundle| bundle.map(Arc::new));
        #[cfg(feature = "std")]
        {
            let key = (core::any::TypeId::of::<(F, EF, MA, C)>(), config.pcs().log_blowup());
            // Hold the map lock only while finding the cell, so that a build blocks only the
            // callers that wait for the same bundle.
            let cell = self
                .entries
                .get_or_init(Default::default)
                .lock()
                .expect("preprocessed cache poisoned")
                .entry(key)
                .or_insert_with(|| Arc::new(CacheEntry::<Preprocessed<F, C::Lmcs>>::new()))
                .clone();
            // The key's types determine the bundle type.
            let cell = cell
                .downcast::<CacheEntry<Preprocessed<F, C::Lmcs>>>()
                .unwrap_or_else(|_| unreachable!("a key names one bundle type"));
            cell.get_or_init(build).clone()
        }
        #[cfg(not(feature = "std"))]
        build()
    }
}

impl Default for PreprocessedCache {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Validation
// ============================================================================

/// Validate a [`Preprocessed`] bundle against a prover statement and STARK config:
/// per-AIR presence, raw matrix shape, committed LDE shape, and LMCS alignment.
///
/// Called by [`ProverInstance::new`](crate::ProverInstance::new) only when both
/// the AIRs declare preprocessed columns and a bundle is supplied; aggregate
/// presence parity is checked separately by the constructor.
pub(crate) fn validate_preprocessed<F, EF, MA, SC>(
    config: &SC,
    prover_statement: &ProverStatement<F, EF, MA>,
    preprocessed: &Preprocessed<F, SC::Lmcs>,
) -> Result<(), PreprocessedValidationError>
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

    // Validate fixed preprocessing heights before reconstructing the table-to-AIR mapping.
    let heights: Vec<usize> = main_traces.iter().map(Matrix::height).collect();
    let trace_order = TraceOrder::from_trace_heights::<F, EF, _>(airs, &heights)?;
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
        let expected_lde_height = main_height.checked_shl(u32::from(log_blowup)).ok_or(
            PreprocessedValidationError::LdeHeightOverflow {
                air: air_idx,
                main: main_height,
                log_blowup,
            },
        )?;
        let actual_lde_height = committed_trace.height();
        if actual_lde_height != expected_lde_height {
            return Err(PreprocessedValidationError::LdeHeightMismatch {
                trace: preprocessed_trace_idx,
                air: air_idx,
                log_blowup,
                expected: expected_lde_height,
                actual: actual_lde_height,
            });
        }
    }

    Ok(())
}

/// Errors from constructing a stark-layer instance: preprocessed presence
/// parity and (prover side) the bundle's shape against the AIR declarations.
#[derive(Debug, Error)]
pub enum PreprocessedValidationError {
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
