//! Preprocessed data: the fixed per-AIR matrices and their committed LDE tree.
//!
//! AIRs declare fixed columns such as lookup tables and selectors via
//! [`BaseAir::preprocessed_trace`]. The prover can reuse the raw matrices and their committed
//! LDE tree across proofs. The verifier needs only the preprocessed commitment and each table's
//! declared width and native height. It obtains them from the relation definition.
//!
//! [`Preprocessed::build`] caches the by-value [`BaseAir::preprocessed_trace`]
//! evals and builds the aligned LDE tree using the supplied STARK config. The
//! resulting bundle is tied to that selected PCS blowup and LMCS alignment.
//! `validate_preprocessed` checks a bundle against a prover statement and
//! config before [`prove`](crate::prove) commits any witness data.

use alloc::{sync::Arc, vec::Vec};

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use thiserror::Error;
use tracing::trace_span;

use crate::{
    StarkConfig,
    air::{BaseAir, MultiAir, ProverStatement, log2_strict_u8},
    domain::{DomainError, LiftedDomain},
    lmcs::{Lmcs, LmcsError, LmcsTree, tree_indices::TreeIndices},
    order::{PreprocessedOrder, ShapeError},
    prover::commit::Committed,
};

// ============================================================================
// Preprocessed
// ============================================================================

/// Fixed per-AIR preprocessed data: the cached raw matrices plus their
/// committed LDE tree.
///
/// `traces[i]` is `Some` exactly when AIR `i` declares preprocessed columns;
/// the LDE tree commits one LDE trace per such AIR, sorted by original height and AIR index. Built
/// at setup via [`Preprocessed::build`] and borrowed by prover instances.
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
    /// Build the fixed tables for a [`MultiAir`] before supplying any per-proof inputs.
    /// Returns `None` when no AIR declares preprocessed columns.
    ///
    /// Calls [`BaseAir::preprocessed_trace`] once per AIR, caches the raw matrices in
    /// instance order and builds the aligned LDE tree in ascending table height and AIR index.
    ///
    /// # Panics
    ///
    /// Panics if a preprocessed matrix's height is less than 2 or not a power of two,
    /// its presence or log height differs from [`crate::air::LiftedAir::log_preprocessed_height`],
    /// or its LDE order exceeds the field's two-adicity or the host's address space.
    pub fn build<EF, MA, C>(multi_air: &MA, config: &C, log_blowup: u8) -> Option<Self>
    where
        EF: ExtensionField<F>,
        MA: MultiAir<F, EF>,
        C: StarkConfig<F, EF, Lmcs = L>,
    {
        Self::try_build(multi_air, config, log_blowup)
            .expect("preprocessed LDE order exceeds the domain bound")
    }

    /// Builds the preprocessed bundle after checking that the tallest declared preprocessed LDE
    /// fits the domain.
    fn try_build<EF, MA, C>(
        multi_air: &MA,
        config: &C,
        log_blowup: u8,
    ) -> Result<Option<Self>, DomainError>
    where
        EF: ExtensionField<F>,
        MA: MultiAir<F, EF>,
        C: StarkConfig<F, EF, Lmcs = L>,
    {
        let airs = multi_air.airs();
        let order = PreprocessedOrder::new::<F, EF, _>(airs);
        let tables = order.tables();
        if let Some(&(max_height, _)) = tables.last() {
            LiftedDomain::<F>::checked_log_lde_order(max_height, log_blowup)?;
        }
        let traces: Vec<Option<RowMajorMatrix<F>>> = airs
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
                    order.slot(air_idx).map(|slot| tables[slot].0),
                    "preprocessed matrix height for AIR {air_idx} differs from its declaration",
                );
                trace
            })
            .collect();
        if tables.is_empty() {
            return Ok(None);
        }

        let ldes: Vec<_> = tables
            .iter()
            .map(|&(log_h, air_idx)| {
                let trace = traces[air_idx].as_ref().expect("table presence checked above");
                let domain = LiftedDomain::<F>::try_canonical(log_h, log_blowup)
                    .expect("invalid preprocessed LDE domain");
                let width = trace.width();
                trace_span!(target: "miden::vm::prove", "preprocessed LDE", air = air_idx, log_height = log_h, width).in_scope(
                    || config.dft().coset_lde_batch(trace.clone(), domain.log_blowup() as usize, domain.lde_shift()),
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
        let leaves = indices.fold_to_depth(log2_strict_u8(tree.height()))?;
        config.lmcs().batch_proof(tree, &leaves)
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
/// Entries are keyed solely by `(TypeId::of::<(F, EF, MA, C)>(), log_blowup)`.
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

    /// Returns the bundle for `multi_air` under `config`, or `Ok(None)` if no AIR declares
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
        multi_air: &MA,
        config: &C,
        log_blowup: u8,
    ) -> Result<Option<Arc<Preprocessed<F, C::Lmcs>>>, DomainError>
    where
        F: TwoAdicField,
        EF: ExtensionField<F>,
        MA: MultiAir<F, EF> + 'static,
        C: StarkConfig<F, EF> + 'static,
        Preprocessed<F, C::Lmcs>: Send + Sync + 'static,
    {
        let build = || {
            Preprocessed::try_build(multi_air, config, log_blowup)
                .map(|bundle| bundle.map(Arc::new))
        };
        #[cfg(feature = "std")]
        {
            let key = (core::any::TypeId::of::<(F, EF, MA, C)>(), log_blowup);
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
/// Called by [`prove`](crate::prove) and [`prove_zk`](crate::prove_zk) only when both
/// the AIRs declare preprocessed columns and a bundle is supplied; aggregate
/// presence parity is checked by the caller.
pub(crate) fn validate_preprocessed<F, EF, MA, SC>(
    config: &SC,
    log_blowup: u8,
    prover_statement: &ProverStatement<F, EF, MA>,
    preprocessed: &Preprocessed<F, SC::Lmcs>,
) -> Result<(), PreprocessedValidationError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    let statement = prover_statement.statement();
    let airs = statement.airs();
    let order = statement.preprocessed_order();
    let main_traces = prover_statement.traces();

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

    // Raw cached matrices must line up with AIR declarations in instance order.
    for (air_idx, (air, raw_preprocessed)) in airs.iter().zip(&preprocessed.traces).enumerate() {
        let expected_width = air.preprocessed_width();
        let expected_presence = expected_width > 0;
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

        let actual_width = raw_preprocessed.width();
        if actual_width != expected_width {
            let trace = order.slot(air_idx).expect("validated preprocessed AIR");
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

    let tables = order.tables();
    let committed_traces = preprocessed.committed.tree().leaves();
    if committed_traces.len() != tables.len() {
        return Err(PreprocessedValidationError::TreeLengthMismatch {
            expected: tables.len(),
            actual: committed_traces.len(),
        });
    }

    // A cached setup may have been built for different AIRs or PCS parameters. TraceShape
    // already checked each main trace against the current statement's declared table height.
    for (preprocessed_trace_idx, &(log_height, air_idx)) in tables.iter().enumerate() {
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
        let required = 1usize.checked_shl(u32::from(log_height) + u32::from(log_blowup)).ok_or(
            PreprocessedValidationError::LdeHeightOverflow {
                air: air_idx,
                main: main_height,
                log_blowup,
            },
        )?;
        let actual = committed_trace.height();
        if actual != required {
            return Err(PreprocessedValidationError::LdeHeightMismatch {
                trace: preprocessed_trace_idx,
                air: air_idx,
                log_blowup,
                expected: required,
                actual,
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
