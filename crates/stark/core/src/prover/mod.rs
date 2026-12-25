//! Lifted STARK prover.
//!
//! This module provides:
//! - [`prove`]: Prove one or more AIR instances with traces of (possibly) different heights.
//! - [`prove_zk`]: Prove the same statement with blinded traces and quotient chunks.
//!
//! Both functions write the proof into a [`crate::transcript::ProverChannel`]
//! (commitments, grinding witnesses, and openings).
//!
//! # Fiat-Shamir / transcript binding (initial challenger state)
//!
//! This crate does **not** prescribe the *initial* transcript state. The caller
//! must bind protocol and AIR configuration data before calling
//! [`prove`] or [`prove_zk`]. Both prover and verifier must produce
//! identical challenger states. Concretely, the caller **MUST** observe:
//!
//! 1. **Protocol parameters** — Bind the PCS geometry (including the extra final coefficient
//!    count), the complete grinding schedule and the application domain separator.
//!
//! 2. **AIR configurations** — The framework does not commit to the [`MultiAir::airs`] list. The
//!    caller MUST bind every AIR configuration into the challenger before calling [`prove`] or
//!    [`prove_zk`] and [`VerifierInstance::verify`](crate::VerifierInstance::verify). Both layouts
//!    order private commitments by `(log_encoded_height, instance_index)`. The encoded height
//!    equals the original height in ordinary proofs and includes any private trace repetition in
//!    blinded proofs.
//!
//! The protocol observes the trusted preprocessed commitment first, when present.
//! [`Statement::observe`](crate::air::Statement::observe) binds the public inputs, then
//! the AIR count and original log heights in instance order. Both layouts derive capacity
//! and private commitment order from these heights, the AIRs and the PCS parameters.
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
//! For a custom challenger, bind the AIR configurations explicitly if the domain separator
//! does not already cover them. Here `air.commitment()` denotes an application-defined digest.
//!
//! ```text
//! // Commit to AIRs in instance order — the proof's wire-format ordering is
//! // derived from the heights, AIR degrees and PCS parameters, so binding the instance
//! // order is enough.
//! for air in statement.airs() {
//!     challenger.observe(air.commitment());
//! }
//! ```

pub(crate) mod blinding;
pub(crate) mod commit;
pub(crate) mod constraints;
mod lde;
pub(crate) mod periodic;
pub(crate) mod quotient;

use alloc::vec::Vec;

use blinding::Blinding;
use commit::commit_traces;
use p3_challenger::CanObserve;
use p3_field::{BasedVectorSpace, ExtensionField, PrimeField64, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use p3_maybe_rayon::prelude::*;
use rand::{
    CryptoRng,
    distr::{Distribution, StandardUniform},
};
use thiserror::Error;
use tracing::{instrument, trace_span};

pub use crate::preprocessed::PreprocessedCache;
use crate::{
    StarkConfig, TraceShape, VerifierInstance,
    air::{
        BaseAir, InstanceError, LiftedAir, MultiAir, ProverStatement, ReductionError, Statement,
    },
    domain::{Coset, DomainError},
    pcs::prover::open_with_channel,
    preprocessed::{Preprocessed, PreprocessedValidationError, validate_preprocessed},
    proof::{Commitment, ProofLayout, StarkDigest, StarkOutput, StarkProofData},
    shape::{AirDomain, ProofShape},
    transcript::{Channel, ProverChannel, ProverTranscript},
};

type ProveResult<F, EF, MA, SC> = Result<
    (
        StarkOutput<F, Commitment<F, EF, SC>, StarkDigest<F, EF, SC>>,
        Statement<F, EF, MA>,
    ),
    ProverError,
>;

/// Consume the witness and return an ordinary proof, its digest and the public statement.
///
/// The caller's challenger must already be bound to protocol parameters and
/// AIR configurations — see the [module-level docs](crate::prover). The statement's `air_inputs`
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
/// [`Statement::new`] and [`ProverStatement::new`] check the inputs and traces before proving.
/// Both provers check the domains and preprocessed bundle before committing the witness.
///
/// - per AIR: `air.num_public_values() == statement.air_inputs()[i].len()`
/// - `statement.aux_inputs().len() <= multi_air.max_aux_inputs()`
/// - `witness.traces().len() == statement.airs().len()` and `<= u8::MAX + 1`
/// - per AIR: `trace.width() == air.width()`
/// - per AIR: `trace.height() >= 2` and `trace.height().is_power_of_two()`
/// - per AIR: `trace.height() >= max periodic column length`
/// - per AIR: `log_quotient_degree(air) <= config.pcs().log_blowup()`
/// - LDE domain fits the field's two-adicity (via `LiftedDomain::try_canonical`)
/// - Preprocessed bundle presence, shape, config-dependent LDE dimensions and LMCS alignment
///
/// ## Trusted (NOT validated)
/// - AIR structural shape (positive `aux_width`, power-of-two periodic columns, window size 2)
/// - [`LiftedAir::build_aux_trace_with_preprocessed`] output dimensions — a malformed output is
///   caught by the LDE/commit (panic) or by verification, since the verifier re-derives these
///   shapes.
///
/// # Arguments
/// - `config`: the STARK configuration
/// - `witness`: the validated prover statement (AIRs, per-AIR `air_inputs`, and per-AIR traces, all
///   in instance order)
/// - `preprocessed`: [`Preprocessed::build`] output for the same AIRs and configuration
/// - `challenger`: Fiat-Shamir challenger pre-bound to protocol parameters and AIR configurations
///
/// `preprocessed` must be `Some` exactly when some AIR declares preprocessed
/// columns. Otherwise this errors with [`PreprocessedValidationError::PresenceMismatch`].
/// When both hold, the bundle's raw and committed shapes are validated against the AIRs
/// and config.
///
/// # Returns
/// `Ok((StarkOutput { digest, proof }, statement))`, or a [`ProverError`] if validation or
/// an external assertion fails.
pub fn prove<F, EF, MA, SC>(
    config: &SC,
    witness: ProverStatement<F, EF, MA>,
    preprocessed: Option<&Preprocessed<F, SC::Lmcs>>,
    challenger: SC::Challenger,
) -> ProveResult<F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    MA: MultiAir<F, EF>,
    <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    prove_inner(config, witness, preprocessed, challenger, false, None)
}

/// Like [`prove`], but hash the final trace's LDE in blocks as the DFT produces them.
///
/// This changes scheduling only. LMCS implementations without block support fall back to
/// eager hashing. Blinded proofs need the mask coefficients and always use eager hashing.
pub fn prove_with_block_hashing<F, EF, MA, SC>(
    config: &SC,
    witness: ProverStatement<F, EF, MA>,
    preprocessed: Option<&Preprocessed<F, SC::Lmcs>>,
    challenger: SC::Challenger,
) -> ProveResult<F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    MA: MultiAir<F, EF>,
    <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    prove_inner(config, witness, preprocessed, challenger, true, None)
}

/// Prove with fresh private randomness for trace masks, quotient masks and optional leaf salts.
///
/// The setup and challenger requirements are the same as for [`prove`]. Use a securely
/// seeded RNG and never replay its state across proofs. The prover verifies the resulting
/// proof locally and returns [`ProverError::SelfVerification`] if that check fails.
///
/// A salt width of zero leaves commitments unsalted. Choose a width that supplies
/// enough entropy per private leaf for the required hiding level.
///
/// Every AIR must satisfy the [liftability assumption](LiftedAir#liftability)
/// and the [masked degree bound](LiftedAir#masked-degree-bound).
/// The relation's public auxiliary claims, including lookup sums, remain visible.
pub fn prove_zk<F, EF, MA, SC>(
    config: &SC,
    witness: ProverStatement<F, EF, MA>,
    preprocessed: Option<&Preprocessed<F, SC::Lmcs>>,
    challenger: SC::Challenger,
    rng: &mut dyn CryptoRng,
) -> ProveResult<F, EF, MA, SC>
where
    F: TwoAdicField + PrimeField64,
    StandardUniform: Distribution<F>,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    MA: MultiAir<F, EF>,
    <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    let h = config
        .pcs()
        .mask_coefficients(EF::DIMENSION)
        .ok_or(ProverError::BlindingCapacity)?;
    prove_inner(config, witness, preprocessed, challenger, false, Some(Blinding::new(rng, h)))
}

#[instrument(target = "miden::vm::prove", level = "trace", name = "prove", skip_all)]
fn prove_inner<F, EF, MA, SC>(
    config: &SC,
    witness: ProverStatement<F, EF, MA>,
    preprocessed: Option<&Preprocessed<F, SC::Lmcs>>,
    mut challenger: SC::Challenger,
    hash_lde_blocks: bool,
    mut blinding: Option<Blinding<'_, F>>,
) -> ProveResult<F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    MA: MultiAir<F, EF>,
    <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    let airs = witness.statement().airs();
    let expected = airs.iter().any(|air| air.preprocessed_width() != 0);
    if expected != preprocessed.is_some() {
        return Err(PreprocessedValidationError::PresenceMismatch {
            expected,
            actual: preprocessed.is_some(),
        }
        .into());
    }
    let heights: Vec<_> = witness.traces().iter().map(Matrix::height).collect();
    let trace_shape = TraceShape::from_trace_heights::<F, EF, _>(airs, &heights)
        .map_err(PreprocessedValidationError::from)?;
    let shape = ProofShape::new::<EF, _>(config, airs, trace_shape, blinding.is_some())?;
    if let Some(setup) = preprocessed {
        validate_preprocessed(config, &witness, setup)?;
    }
    let (statement, traces) = witness.into_parts();
    let airs = statement.airs();
    let air_inputs = statement.air_inputs();
    let domain = shape.reconstruction.lifted();
    let grinding = config.grinding();
    config.pcs().validate_domain(domain, grinding)?;
    grinding.validate_field::<F>()?;
    // Local verification replays every observation, including the trusted setup root.
    let replay = blinding.as_ref().map(|_| challenger.clone());
    // Observe the preprocessed commitment first (when present); it is part of
    // the statement and binds Fiat-Shamir before any other instance data.
    if let Some(setup) = preprocessed {
        challenger.observe(setup.commitment());
    }
    statement.observe(&mut challenger, &shape.trace_shape);
    let mut channel = ProverTranscript::new(challenger);

    // 1. Commit all main traces in ascending encoded height order.
    // Keep original rows for auxiliary generation. Only the private LDE is repeated.
    let ordered = shape
        .commitment_order
        .instance_indices()
        .iter()
        .map(|&i| traces[i as usize].clone())
        .collect();
    let mut main =
        trace_span!(target: "miden::vm::prove", "commit to main traces").in_scope(|| {
            commit_traces(config, &shape.airs, ordered, hash_lde_blocks, blinding.as_mut())
        })?;
    channel.send_commitment(main.committed.root());

    // 2. Sample randomness, build aux traces, and commit them
    // The main commitment fixes the trace before the lookup challenges are sampled.
    let max_num_randomness = airs.iter().map(LiftedAir::num_randomness).max().unwrap_or(0);

    trace_span!(target: "miden::vm::prove", "auxiliary grind", bits = usize::from(grinding.auxiliary))
        .in_scope(|| channel.grind(usize::from(grinding.auxiliary)));
    let randomness: Vec<EF> = (0..max_num_randomness)
        .map(|_| channel.sample_algebra_element::<EF>())
        .collect();

    // Build aux traces in instance order. The output shapes are trusted (see
    // trust contract above); a malformed output is caught downstream by the
    // LDE/commit or by verification.
    let preprocessed_traces = preprocessed.map(Preprocessed::raw_traces);
    let aux_inputs = statement.aux_inputs();
    let (mut aux_traces_ef, mut all_aux_values): (Vec<_>, Vec<_>) =
        trace_span!(target: "miden::vm::prove", "build aux traces").in_scope(|| {
            airs.par_iter()
                .zip(traces.par_iter())
                .enumerate()
                .map(|(air_index, (air, main))| {
                    let num_randomness = air.num_randomness();
                    debug_assert!(
                        randomness.len() >= num_randomness,
                        "AIR requested more aux randomness than the shared challenge pool contains",
                    );
                    let preprocessed_trace =
                        preprocessed_traces.and_then(|traces| traces[air_index].as_ref());
                    let (trace, values) = air.build_aux_trace_with_preprocessed(
                        main,
                        preprocessed_trace,
                        &air_inputs[air_index],
                        aux_inputs,
                        &randomness[..num_randomness],
                    );
                    debug_assert_eq!(trace.height(), main.height(), "aux trace height mismatch");
                    debug_assert_eq!(trace.width(), air.aux_width(), "aux trace width mismatch");
                    debug_assert_eq!(
                        values.len(),
                        air.num_aux_values(),
                        "aux values length mismatch"
                    );
                    (trace, values)
                })
                .unzip()
        });

    // Mirror the verifier's external assertion evaluation while aux values are
    // still in instance order. This is cheap and catches malformed statements early.
    let aux_views: Vec<&[EF]> = all_aux_values.iter().map(Vec::as_slice).collect();
    let assertions = statement
        .eval_external(&randomness, &aux_views, &shape.trace_shape)
        .map_err(ProverError::Reduction)?;
    for (k, assertion) in assertions.iter().enumerate() {
        if *assertion != EF::ZERO {
            return Err(ProverError::ExternalAssertionFailed { assertion: k });
        }
    }

    // Auxiliary trace construction is the last use of the main traces. Release
    // them before the quotient and opening phases.
    drop(traces);

    // External assertions are defined in instance-order terms; now reorder aux
    // traces and aux values to proof order for commitment and the prover loop.
    shape.commitment_order.reorder_to_proof_in_place(&mut aux_traces_ef);
    shape.commitment_order.reorder_to_proof_in_place(&mut all_aux_values);

    // Flatten EF -> F and commit aux traces
    let aux_traces: Vec<RowMajorMatrix<F>> = aux_traces_ef
        .into_iter()
        .map(|aux| {
            let base_width = aux.width() * EF::DIMENSION;
            let base_values = <EF as BasedVectorSpace<F>>::flatten_to_base(aux.values);
            RowMajorMatrix::new(base_values, base_width)
        })
        .collect();

    let mut aux =
        trace_span!(target: "miden::vm::prove", "commit to aux traces").in_scope(|| {
            commit_traces(config, &shape.airs, aux_traces, hash_lde_blocks, blinding.as_mut())
        })?;
    channel.send_commitment(aux.committed.root());
    // Observe aux values into the transcript (binds to Fiat-Shamir state).
    // When no AIR has aux values, each entry is empty so nothing is sent.
    for &value in all_aux_values.iter().flatten() {
        channel.send_algebra_element(value);
    }

    // 3. Sample constraint folding alpha and accumulation beta
    trace_span!(target: "miden::vm::prove", "composition grind", bits = usize::from(grinding.composition))
        .in_scope(|| channel.grind(usize::from(grinding.composition)));
    let alpha = channel.sample_algebra_element::<EF>();
    let beta = channel.sample_algebra_element::<EF>();

    // 4. Evaluate constraints and accumulate quotient coefficients with beta folding.
    //
    // Per AIR in commitment order:
    //   1. Evaluate Q_j = (alpha-folded constraints) / Z_{H_j} on the native quotient domain
    //      (divide fused into the eval write).
    //   2. Interpolate Q_j, recovering any masked tail from extra evaluations.
    //   3. Lift Q_j by substituting X^(L/m_j) and add it with its power of beta.
    let coefficients =
        trace_span!(target: "miden::vm::prove", "evaluate constraints").in_scope(|| {
            quotient::compute(
                config,
                &statement,
                &shape,
                &main,
                &aux,
                preprocessed,
                &randomness,
                &all_aux_values,
                alpha,
                beta,
            )
        })?;
    drop((main.scratch, aux.scratch));

    // 5. Commit quotient.
    let (quotient, tail) =
        trace_span!(target: "miden::vm::prove", "commit to quotient poly chunks").in_scope(
            || quotient::commit_quotient(config, coefficients, &shape, blinding.as_mut()),
        )?;
    channel.send_commitment(quotient.root());

    // 6. Sample OOD point (outside H and gK)
    trace_span!(target: "miden::vm::prove", "OOD grind", bits = usize::from(grinding.ood))
        .in_scope(|| channel.grind(usize::from(grinding.ood)));
    let z: EF = domain.sample_ood_point(&mut channel);
    let points = [z, z * domain.trace_subgroup().generator()];

    // 7. Open via PCS. The prover and verifier use the same group order:
    // `[preprocessed?, main, aux, quotient]`.
    let mut trees = Vec::with_capacity(4);
    if let Some(setup) = preprocessed {
        trees.push(setup.committed().tree());
    }
    trees.extend([main.committed.tree(), aux.committed.tree(), quotient.tree()]);
    // PCS matches tails to the final matrices in opening order. The optional setup is
    // first and needs no correction. The query-only DEEP mask has no OOD opening.
    let tails = blinding.as_ref().map(|_| {
        main.tails.append(&mut aux.tails);
        main.tails.push(tail);
        main.tails.as_slice()
    });
    trace_span!(target: "miden::vm::prove", "open").in_scope(|| {
        open_with_channel::<F, EF, SC::Lmcs, RowMajorMatrix<F>, _, 2>(
            *config.pcs(),
            grinding,
            config.lmcs(),
            domain,
            points,
            &trees,
            tails,
            &mut channel,
        )
    });

    let (digest, transcript) = channel.finalize();
    let proof = StarkProofData {
        layout: if blinding.is_some() {
            ProofLayout::Blinded
        } else {
            ProofLayout::Ordinary
        },
        log_trace_heights: shape.trace_shape.into_log_heights(),
        transcript,
    };
    // A sparse interpolant can fit the degree bound even when division has a remainder.
    // Check the transcript's random-point quotient identity before releasing a blinded proof.
    if let Some(challenger) = replay {
        let verifier =
            VerifierInstance::new(config, &statement, preprocessed.map(Preprocessed::commitment))?;
        trace_span!(target: "miden::vm::prove", "self-verify blinded proof")
            .in_scope(|| verifier.verify(&proof, challenger))
            .map_err(ProverError::SelfVerification)?;
    }
    Ok((StarkOutput { digest, proof }, statement))
}

/// Errors from proving — runtime validation failures of caller-supplied data.
/// The AIR's structural contract is trusted (see the crate-level trust model).
#[derive(Debug, Error)]
pub enum ProverError {
    #[error(transparent)]
    Parameters(#[from] crate::pcs::PcsParamsError),
    #[error(transparent)]
    Shape(#[from] crate::ShapeError),
    #[error(transparent)]
    Preprocessed(#[from] PreprocessedValidationError),
    #[error("insufficient capacity for blinded proving")]
    BlindingCapacity,
    #[error("quotient degree {degree} exceeds the exclusive bound {bound}")]
    QuotientDegreeTooHigh { degree: usize, bound: usize },
    #[error("blinded proof failed local verification: {0}")]
    SelfVerification(crate::VerifierError),
    #[error(transparent)]
    Instance(#[from] InstanceError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error("external assertion evaluation failed: {0}")]
    Reduction(ReductionError),
    #[error("external assertion {assertion} is non-zero")]
    ExternalAssertionFailed {
        /// Index into the assertions vector returned by
        /// [`Statement::eval_external`](crate::air::Statement::eval_external).
        assertion: usize,
    },
}
