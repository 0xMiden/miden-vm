//! Lifted STARK prover.
//!
//! This module provides:
//! - [`prove`](crate::prove): Prove one or more AIR instances with traces of (possibly) different
//!   heights.
//!
//! [`prove`](crate::prove) writes the proof into a
//! [`crate::transcript::ProverChannel`] (commitments, grinding witnesses,
//! and openings).
//!
//! # Fiat-Shamir / transcript binding (initial challenger state)
//!
//! This crate does **not** prescribe the *initial* transcript state. The caller
//! must bind protocol and AIR configuration data before calling
//! [`prove`](crate::prove). Both prover and verifier must produce
//! identical challenger states. Concretely, the caller **MUST** observe:
//!
//! 1. **Protocol parameters** — Bind the PCS geometry, the complete grinding schedule, and the
//!    application domain separator.
//!
//! 2. **AIR configurations** — The framework does not commit to the [`MultiAir::airs`] list. The
//!    caller MUST bind every AIR configuration into the challenger before calling
//!    [`prove`](crate::prove) / [`VerifierInstance::verify`](crate::VerifierInstance::verify). The
//!    AIR ordering on the wire is derived deterministically from the trace heights (stable sort on
//!    `(log_trace_height, instance_index)`), so callers do not need to commit to it separately as
//!    long as they commit to the AIR list and trace heights match.
//!
//! The statement's `air_inputs` and `aux_inputs` are absorbed automatically by
//! [`Statement::observe`](crate::air::Statement::observe), followed by protocol-level
//! absorption of the instance count and each AIR's log trace height in instance
//! order. Callers do not bind these themselves.
//!
//! ## Recommended pattern
//!
//! For a Miden configuration, pass the digest of the ordered AIR relation to the config factory.
//! [`protocol_challenger`](crate::config::protocol_challenger) then absorbs the protocol
//! parameters.
//!
//! ```ignore
//! let challenger = miden_stark::config::protocol_challenger(&config);
//! let (output, statement) = prove(&config, prover_statement, None, challenger.clone())?;
//! let verifier_instance = VerifierInstance::new(&config, &statement, None)?;
//! let verifier_digest = verifier_instance.verify(&output.proof, challenger)?;
//! assert_eq!(output.digest, verifier_digest);
//! ```
//!
//! ## Multi-AIR binding example
//!
//! ```text
//! // Commit to AIRs in instance order — the proof's wire-format ordering is
//! // derived from the heights inside the framework, so binding the instance
//! // order is enough.
//! for air in statement.airs() {
//!     challenger.observe(air.commitment());
//! }
//! ```

extern crate alloc;

pub(crate) mod blinding;
pub(crate) mod commit;
pub(crate) mod constraints;
mod lde;
pub(crate) mod periodic;
pub(crate) mod quotient;

use alloc::vec::Vec;

use commit::commit_traces;
use constraints::QuotientCosets;
use p3_challenger::CanObserve;
use p3_field::{BasedVectorSpace, ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use p3_maybe_rayon::prelude::*;
use thiserror::Error;
use tracing::{instrument, trace_span};

use crate::{
    StarkConfig,
    air::{
        BaseAir, EvalInputs, InstanceError, LiftedAir, MultiAir, ProverStatement, ReductionError,
        Statement, log2_strict_u8,
    },
    domain::{Coset, DomainError, LiftedDomain, log_quotient_degree},
    lmcs::Lmcs,
    order::TraceOrder,
    pcs::prover::open_with_channel,
    preprocessed::{Preprocessed, PreprocessedValidationError, validate_preprocessed},
    proof::{StarkOutput, StarkProofData},
    transcript::{Channel, ProverChannel, ProverTranscript},
};

/// Prove an owned witness and return the proof with its public statement.
///
/// The caller's challenger must already be bound to protocol parameters and
/// AIR configurations — see the module-level docs. The statement's `air_inputs`
/// and `aux_inputs` are absorbed internally via
/// [`Statement::observe`](crate::air::Statement::observe); both prover and verifier
/// must carry the same statement.
///
/// # Trust contract
///
/// `prove` validates ONLY untrusted runtime inputs and returns typed
/// [`ProverError`] on failure. AIR structural correctness is the
/// implementer's contract — call [`crate::debug::assert_prover_setup`]
/// from your test harness to enforce it in debug builds.
///
/// ## Validated
/// - per AIR: `air.num_public_values() == statement.air_inputs()[i].len()`
/// - `statement.aux_inputs().len() <= multi_air.max_aux_inputs()`
/// - `prover_statement.traces().len() == statement.airs().len()` and `<= u8::MAX + 1`
/// - per AIR: `trace.width() == air.width()`
/// - per AIR: `trace.height().is_power_of_two()`
/// - per AIR: `trace.height() >= max periodic column length`
/// - per AIR: `log_quotient_degree(air) <= config.pcs().log_blowup()`
/// - LDE domain fits the field's two-adicity (via `LiftedDomain::try_canonical`)
/// - Preprocessed bundle presence, shape, and config-dependent LDE dimensions during proof
///   preparation
///
/// ## Trusted (NOT validated)
/// - AIR structural shape (positive `aux_width`, power-of-two periodic columns, window size 2)
/// - [`crate::air::ProverStatement::build_aux_traces`] output dimensions — a malformed output is
///   caught by the LDE/commit (panic) or by verification, since the verifier re-derives these
///   shapes.
///
/// # Arguments
/// - `challenger`: Fiat-Shamir challenger pre-bound to protocol parameters and AIR configurations
///
/// # Returns
/// `Ok((StarkOutput { digest, proof }, statement))`, or a [`ProverError`] if validation fails.
#[instrument(target = "miden::vm::prove", level = "trace", name = "prove", skip_all)]
pub fn prove<'a, F, EF, MA, SC>(
    config: impl blinding::ProvingConfig<'a, F, SC>,
    prover_statement: ProverStatement<F, EF, MA>,
    preprocessed: Option<&Preprocessed<F, SC::Lmcs>>,
    mut challenger: SC::Challenger,
) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF> + 'a,
    MA: MultiAir<F, EF>,
    <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    let (config, mut blinding) = config.prepare::<EF>()?;
    if blinding.is_some() && config.blinding_salt_width() == 0 {
        return Err(crate::ShapeError::UnsupportedBlinding.into());
    }
    let airs = prover_statement.statement().airs();
    let expected = airs.iter().any(|air| air.preprocessed_width() > 0);
    let actual = preprocessed.is_some();
    if expected != actual {
        return Err(PreprocessedValidationError::PresenceMismatch { expected, actual }.into());
    }

    let trace_heights: Vec<usize> = prover_statement.traces().iter().map(Matrix::height).collect();
    let mut trace_order = TraceOrder::from_trace_heights::<F, EF, _>(airs, &trace_heights)
        .map_err(PreprocessedValidationError::from)?;
    let log_blowup = config.pcs().log_blowup();
    let log_quotient_degrees: Vec<_> = airs.iter().map(log_quotient_degree::<F, EF, _>).collect();
    let log_quotient_degree = *log_quotient_degrees.iter().max().expect("validated AIR count");
    if log_quotient_degree > log_blowup {
        return Err(DomainError::ConstraintDegreeTooHigh {
            log_quotient: log_quotient_degree,
            log_blowup,
        }
        .into());
    }

    let slack = config.pcs().rate_slack();
    let blinded = blinding.is_some();
    if !blinded && slack.0 != 0 {
        return Err(crate::ShapeError::UnsupportedBlinding.into());
    }
    // Layout 1 reserves a doubled domain. Layout 2 only extends the quotient scratch grid.
    let extra_capacity = u8::from(blinded && slack.0 == 0);
    let layout = if slack.0 != 0 { 2 } else { extra_capacity };
    let extra_grid = u8::from(blinded);
    let mut native_logs = trace_order.log_heights().to_vec();
    if let Some(blinding) = &blinding {
        let max_log = F::TWO_ADICITY
            .min(usize::BITS as usize - 1)
            .checked_sub(log_blowup.into())
            .and_then(|bits| bits.checked_sub(usize::from(slack.0 != 0)))
            .ok_or(ProverError::BlindingCapacity)?;
        let max_height = 1usize << max_log;
        for (i, log) in native_logs.iter_mut().enumerate() {
            let capacity = blinding::blinded_trace_height(
                trace_heights[i],
                log_quotient_degrees[i],
                blinding.h,
                max_height,
                log_quotient_degree,
                slack,
            )
            .ok_or(ProverError::BlindingCapacity)?;
            *log = log2_strict_u8(capacity);
        }
        let mut permutation = trace_order.instance_indices().to_vec();
        permutation.sort_by_key(|&i| (native_logs[i as usize], i));
        trace_order
            .use_commitment_order(permutation)
            .expect("sorting preserves the permutation");
    }

    let mut log_capacity = *native_logs.iter().max().expect("validated AIR count");
    if blinding.is_none() {
        log_capacity = log_capacity.max(config.min_log_capacity());
    }
    let log_rows = log_capacity - extra_capacity;
    if blinding.is_some() {
        crate::proof::check_repetition::<F, EF, _>(airs, &trace_order, log_rows)
            .map_err(ProverError::Shape)?;
    }
    let max_lde_domain =
        LiftedDomain::<F>::try_with_extra_capacity(log_capacity, log_blowup, extra_capacity)?;
    let grinding = config.grinding();
    config.pcs().validate_domain(&max_lde_domain, grinding.pcs())?;
    grinding.validate_field::<F>()?;
    let air_domain = max_lde_domain.with_row_subgroup(log_rows);
    let max_eval_domain = air_domain.evaluation_domain(log_quotient_degree);
    let instance_domains: Vec<_> = trace_order
        .instance_indices()
        .iter()
        .map(|&i| max_lde_domain.try_sub_domain(native_logs[i as usize]))
        .collect::<Result<_, _>>()?;
    let setup_stride = if let Some(setup) = preprocessed {
        validate_preprocessed(config, &prover_statement, setup, &trace_order, extra_capacity)?
    } else {
        0
    };

    let (statement, traces) = prover_statement.into_parts();
    // Observe the preprocessed commitment first (when present); it is part of
    // the statement and binds Fiat-Shamir before any other instance data.
    if let Some(preprocessed) = preprocessed {
        challenger.observe(preprocessed.commitment());
    }

    // `Statement::observe` absorbs statement-owned inputs. The protocol then
    // binds the instance count and each log trace height in instance order.
    statement.observe(&mut challenger, trace_order.log_heights());
    crate::proof::observe_shape::<F, _>(&trace_order, layout, log_capacity, &mut challenger);

    let mut channel = ProverTranscript::new(challenger);

    let max_quotient_height = max_eval_domain.size() << extra_grid;
    let degree_bound = if let Some(blinding) = &blinding {
        trace_order
            .instance_indices()
            .iter()
            .zip(&instance_domains)
            .map(|(&i, domain)| {
                let i = i as usize;
                let m = domain.trace_height() >> extra_capacity;
                let r = m / trace_heights[i];
                let d = 1usize << log_quotient_degrees[i];
                let delta = (d + 1) * (blinding.h - 1) + 1 + r;
                let lift = max_lde_domain.trace_height() / domain.trace_height();
                1 + lift * (d * m + delta - 1)
            })
            .max()
            .expect("validated AIR count")
    } else {
        max_eval_domain.size()
    };

    // 1. Commit all main traces (trace order — ascending height).
    let main_traces = trace_order
        .instance_indices()
        .iter()
        .map(|&i| {
            let trace = &traces[i as usize];
            // Copy only the native rows. Each coset writes directly into the LDE allocation.
            #[cfg(feature = "concurrent")]
            if current_num_threads() > 1 {
                return RowMajorMatrix::new(
                    trace.values.par_iter().copied().collect(),
                    trace.width(),
                );
            }
            trace.clone()
        })
        .collect();
    let needs_extra =
        |j: usize| log_quotient_degrees[trace_order.instance_indices()[j] as usize] == log_blowup;
    let (main_committed, main_extra) =
        trace_span!(target: "miden::vm::prove", "commit to main traces").in_scope(|| {
            commit_traces(config, &instance_domains, main_traces, blinding.as_mut(), needs_extra)
        })?;
    channel.send_commitment(main_committed.root());

    // 2. Sample randomness, build aux traces, and commit them
    let chunks = 1usize << log_quotient_degree;
    let try_compact = chunks > 1
        && blinding.as_ref().is_some_and(|mode| {
            trace_order
                .instance_indices()
                .iter()
                .zip(&instance_domains)
                .all(|(&i, domain)| {
                    let i = i as usize;
                    log_quotient_degrees[i] < log_quotient_degree
                        || quotient::eligibility::degree_fits_compact_grid::<F, EF, _>(
                            &statement.airs()[i],
                            trace_heights[i],
                            domain.trace_height() >> extra_capacity,
                            mode.h,
                            chunks,
                        )
                })
        });
    trace_span!(target: "miden::vm::prove", "auxiliary grind", bits = grinding.auxiliary())
        .in_scope(|| channel.grind(grinding.auxiliary()));
    let AuxiliaryTraces {
        matrices: mut aux_traces_ef,
        values: all_aux_values,
        challenges: randomness,
        numerators_vanish,
    } = build_auxiliary(&statement, traces, preprocessed, &trace_order, &mut channel, |i| {
        try_compact && log_quotient_degrees[i] == log_quotient_degree
    })?;

    // Commit matrices in commitment order while retaining scalar claims in statement order.
    trace_order.reorder_to_proof_in_place(&mut aux_traces_ef);

    // Flatten EF -> F and commit aux traces
    let aux_traces: Vec<RowMajorMatrix<F>> = aux_traces_ef
        .into_iter()
        .zip(&instance_domains)
        .map(|(aux, domain)| {
            let base_width = blinding::matrix_size::<F>(aux.width(), EF::DIMENSION)?;
            blinding::matrix_size::<F>(domain.lde_height(), base_width)?;
            let base_values = <EF as BasedVectorSpace<F>>::flatten_to_base(aux.values);
            Ok(RowMajorMatrix::new(base_values, base_width))
        })
        .collect::<Result<_, ProverError>>()?;

    let (aux_committed, aux_extra) =
        trace_span!(target: "miden::vm::prove", "commit to aux traces").in_scope(|| {
            commit_traces(config, &instance_domains, aux_traces, blinding.as_mut(), needs_extra)
        })?;
    channel.send_commitment(aux_committed.root());

    // Observe aux values into the transcript (binds to Fiat-Shamir state).
    // When no AIR has aux columns, each entry is empty so nothing is sent.
    for &i in trace_order.instance_indices() {
        for &val in &all_aux_values[i as usize] {
            channel.send_algebra_element(val);
        }
    }

    // 3. Sample constraint folding alpha and accumulation beta
    trace_span!(target: "miden::vm::prove", "composition grind", bits = grinding.composition())
        .in_scope(|| channel.grind(grinding.composition()));
    let alpha: EF = channel.sample_algebra_element::<EF>();
    let beta: EF = channel.sample_algebra_element::<EF>();

    // For maximal-degree AIRs, divisibility and the encoder's degree envelope put the
    // quotient below (D+1)L. Every other AIR is interpolated from its full native grid
    // of 2*d*m points, so even an invalid one's interpolant fits below D*L after lifting.
    let cosets = if try_compact && numerators_vanish {
        QuotientCosets::ReconstructionAndExtra { chunks }
    } else {
        QuotientCosets::All
    };
    let accumulator = quotient::QuotientEvaluator {
        config,
        statement: &statement,
        order: &trace_order,
        domains: &instance_domains,
        degrees: &log_quotient_degrees,
        main: &main_committed,
        main_extra: &main_extra,
        aux_extra: &aux_extra,
        aux: &aux_committed,
        preprocessed,
        aux_values: &all_aux_values,
        challenges: &randomness,
        alpha,
    }
    .aggregate(log_quotient_degree, extra_grid, max_quotient_height, beta, cosets)?;
    drop((main_extra, aux_extra));

    // 5. Commit quotient.
    let quotient_committed =
        trace_span!(target: "miden::vm::prove", "commit to quotient poly chunks").in_scope(
            || {
                quotient::commit_quotient(
                    config,
                    accumulator,
                    &max_eval_domain,
                    &max_lde_domain,
                    degree_bound,
                    blinding.as_mut(),
                )
            },
        )?;
    channel.send_commitment(quotient_committed.root());

    // 6. Sample OOD point (outside H and gK)
    trace_span!(target: "miden::vm::prove", "OOD grind", bits = grinding.ood())
        .in_scope(|| channel.grind(grinding.ood()));
    let z: EF = max_lde_domain.sample_ood_point(&mut channel);
    let h = air_domain.trace_subgroup().generator();
    let z_next = z * h;

    // 7. Open via PCS. The prover and verifier use the same group order:
    // `[preprocessed?, main, aux, quotient]`.
    let mut trees = Vec::with_capacity(4);
    if let Some(p) = preprocessed {
        trees.push(p.committed().tree());
    }
    trees.push(main_committed.tree());
    trees.push(aux_committed.tree());
    trees.push(quotient_committed.tree());

    trace_span!(target: "miden::vm::prove", "open").in_scope(|| {
        open_with_channel::<F, EF, SC::Lmcs, RowMajorMatrix<F>, _, 2>(
            *config.pcs(),
            grinding.pcs(),
            config.lmcs(),
            &max_lde_domain,
            [z, z_next],
            &trees,
            setup_stride,
            blinded,
            &mut channel,
        )
    });

    let (digest, transcript) = channel.finalize();
    let proof = StarkProofData {
        layout,
        log_capacity,
        commitment_order: trace_order.instance_indices().to_vec(),
        log_trace_heights: trace_order.log_heights().to_vec(),
        transcript,
    };
    Ok((StarkOutput { digest, proof }, statement))
}

struct AuxiliaryTraces<EF> {
    matrices: Vec<RowMajorMatrix<EF>>,
    values: Vec<Vec<EF>>,
    challenges: Vec<EF>,
    numerators_vanish: bool,
}

fn build_auxiliary<F, EF, MA, L>(
    statement: &Statement<F, EF, MA>,
    traces: Vec<RowMajorMatrix<F>>,
    preprocessed: Option<&Preprocessed<F, L>>,
    trace_order: &TraceOrder,
    channel: &mut impl Channel<F = F>,
    check_divisibility: impl Fn(usize) -> bool + Sync,
) -> Result<AuxiliaryTraces<EF>, ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    L: Lmcs<F = F>,
{
    let airs = statement.airs();
    let air_inputs = statement.air_inputs();
    let max_num_randomness = airs.iter().map(|air| air.num_randomness()).max().unwrap_or(0);

    let challenges: Vec<EF> = (0..max_num_randomness)
        .map(|_| channel.sample_algebra_element::<EF>())
        .collect();

    // Build aux traces in instance order. The output shapes are trusted (see
    // trust contract above); a malformed output is caught downstream by the
    // LDE/commit or by verification.
    let preprocessed_traces = preprocessed.map(Preprocessed::raw_traces);
    let aux_inputs = statement.aux_inputs();
    let (matrices, (values, vanishing)): (Vec<_>, (Vec<_>, Vec<_>)) =
        trace_span!(target: "miden::vm::prove", "build aux traces").in_scope(|| {
            airs.par_iter()
                .zip(traces.into_par_iter())
                .enumerate()
                .map(|(air_index, (air, main))| {
                    let num_randomness = air.num_randomness();
                    debug_assert!(
                        challenges.len() >= num_randomness,
                        "AIR requested more aux randomness than the shared challenge pool contains",
                    );
                    let preprocessed_trace =
                        preprocessed_traces.and_then(|traces| traces[air_index].as_ref());
                    let (trace, values) = air.build_aux_trace_with_preprocessed(
                        &main,
                        preprocessed_trace,
                        &air_inputs[air_index],
                        aux_inputs,
                        &challenges[..num_randomness],
                    );
                    debug_assert_eq!(trace.height(), main.height(), "aux trace height mismatch");
                    debug_assert_eq!(trace.width(), air.aux_width(), "aux trace width mismatch");
                    debug_assert_eq!(
                        values.len(),
                        air.num_aux_values(),
                        "aux values length mismatch"
                    );
                    let vanishes = !check_divisibility(air_index)
                        || quotient::eligibility::constraints_vanish_on_trace(
                            air,
                            &main,
                            &trace,
                            preprocessed_trace,
                            EvalInputs {
                                public_values: &air_inputs[air_index],
                                challenges: &challenges[..num_randomness],
                                aux_values: &values,
                            },
                        );
                    (trace, (values, vanishes))
                })
                .unzip()
        });

    // Mirror the verifier's external assertion evaluation while aux values are
    // still in instance order. This is cheap and catches malformed statements
    // early; it could become a debug assertion if proving needs to skip this
    // verifier-side sanity check.
    let aux_views: Vec<&[EF]> = values.iter().map(Vec::as_slice).collect();
    let assertions = statement
        .eval_external(&challenges, &aux_views, trace_order.log_heights())
        .map_err(ProverError::Reduction)?;
    for (k, assertion) in assertions.iter().enumerate() {
        if *assertion != EF::ZERO {
            return Err(ProverError::ExternalAssertionFailed { assertion: k });
        }
    }

    Ok(AuxiliaryTraces {
        matrices,
        values,
        challenges,
        numerators_vanish: vanishing.into_iter().all(|v| v),
    })
}

/// Errors from proving — runtime validation failures of caller-supplied data.
/// The AIR's structural contract is trusted (see the crate-level trust model).
#[derive(Debug, Error)]
pub enum ProverError {
    #[error(transparent)]
    Parameters(#[from] crate::pcs::PcsParamsError),
    #[error(transparent)]
    Instance(#[from] InstanceError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    Preprocessed(#[from] PreprocessedValidationError),
    #[error("blinded trace or quotient exceeds the supported polynomial capacity")]
    BlindingCapacity,
    #[error(transparent)]
    Shape(#[from] crate::ShapeError),
    #[error("matrix dimensions {height} by {width} exceed the host allocation limit")]
    MatrixSize { height: usize, width: usize },
    #[error("quotient degree {degree} reaches or exceeds the exclusive bound {bound}")]
    QuotientDegreeTooHigh { degree: usize, bound: usize },
    #[error("external assertion evaluation failed: {0}")]
    Reduction(ReductionError),
    #[error("external assertion {assertion} is non-zero")]
    ExternalAssertionFailed {
        /// Index into the assertions vector returned by
        /// [`Statement::eval_external`](crate::air::Statement::eval_external).
        assertion: usize,
    },
}
