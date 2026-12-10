//! Ordinary and blinded lifted STARK proving.
//!
//! Before calling either prover, bind the application domain, protocol parameters and AIR
//! definitions to the challenger exactly as on the verifier. The prover absorbs the fixed
//! setup root, statement and trace geometry before the first witness commitment.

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

use crate::{
    StarkConfig, VerifierInstance,
    air::{
        BaseAir, InstanceError, LiftedAir, MultiAir, ProverStatement, ReductionError, Statement,
    },
    domain::{Coset, DomainError},
    order::TraceOrder,
    pcs::prover::open_with_channel,
    preprocessed::{Preprocessed, PreprocessedValidationError, validate_preprocessed},
    proof::{StarkOutput, StarkProofData, observe_shape},
    shape::{AirDomain, ProofShape},
    transcript::{Channel, ProverChannel, ProverTranscript},
};

/// Prove an ordinary statement with the caller's pre-seeded challenger.
pub fn prove<F, EF, MA, SC>(
    config: &SC,
    witness: ProverStatement<F, EF, MA>,
    preprocessed: Option<&Preprocessed<F, SC::Lmcs>>,
    challenger: SC::Challenger,
) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    MA: MultiAir<F, EF>,
    <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    prove_inner(config, witness, preprocessed, challenger, None)
}

/// Prove with private randomness freshly supplied for this proof.
///
/// AIR implementers must establish the masked degree envelope and the block extraction
/// property described in [`LiftedAir::supports_trace_repetition`]. The relation's public
/// auxiliary claims, including lookup sums, remain visible.
pub fn prove_zk<F, EF, MA, SC>(
    config: &SC,
    witness: ProverStatement<F, EF, MA>,
    preprocessed: Option<&Preprocessed<F, SC::Lmcs>>,
    challenger: SC::Challenger,
    rng: &mut dyn CryptoRng,
) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), ProverError>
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
    prove_inner(config, witness, preprocessed, challenger, Some(Blinding::new(rng, h)))
}

#[instrument(target = "miden::vm::prove", level = "trace", name = "prove", skip_all)]
fn prove_inner<F, EF, MA, SC>(
    config: &SC,
    witness: ProverStatement<F, EF, MA>,
    preprocessed: Option<&Preprocessed<F, SC::Lmcs>>,
    mut challenger: SC::Challenger,
    mut blinding: Option<Blinding<'_, F>>,
) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), ProverError>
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
    let order = TraceOrder::from_trace_heights::<F, EF, _>(airs, &heights)
        .map_err(PreprocessedValidationError::from)?;
    let shape = ProofShape::new::<EF, _>(config, airs, order, blinding.is_some())?;
    if let Some(setup) = preprocessed {
        validate_preprocessed(config, &witness, setup, &shape.order)?;
    }
    let (statement, traces) = witness.into_parts();
    let airs = statement.airs();
    let air_inputs = statement.air_inputs();
    let domain = shape.reconstruction.lifted();
    let grinding = config.grinding();
    config.pcs().validate_domain(domain, grinding.pcs())?;
    grinding.validate_field::<F>()?;
    let layout = if blinding.is_some() { 2 } else { 0 };
    let log_capacity = domain.log_trace_height();
    let replay = blinding.as_ref().map(|_| challenger.clone());
    if let Some(setup) = preprocessed {
        challenger.observe(setup.commitment());
    }
    statement.observe(&mut challenger, shape.order.log_heights());
    observe_shape::<F, _>(&shape.order, layout, log_capacity, &mut challenger);
    let mut channel = ProverTranscript::new(challenger);

    // Keep original rows for auxiliary generation. Only the private LDE is repeated.
    let ordered = shape
        .order
        .instance_indices()
        .iter()
        .map(|&i| traces[i as usize].clone())
        .collect();
    let mut main = trace_span!(target: "miden::vm::prove", "commit to main traces")
        .in_scope(|| commit_traces(config, &shape.airs, ordered, blinding.as_mut()))?;
    channel.send_commitment(main.committed.root());

    // The main commitment fixes the trace before the lookup challenges are sampled.
    let max_num_randomness = airs.iter().map(|air| air.num_randomness()).max().unwrap_or(0);

    trace_span!(target: "miden::vm::prove", "auxiliary grind", bits = grinding.auxiliary())
        .in_scope(|| channel.grind(grinding.auxiliary()));
    let randomness: Vec<EF> = (0..max_num_randomness)
        .map(|_| channel.sample_algebra_element::<EF>())
        .collect();

    // Build aux traces in instance order. The AIR supplies the declared output dimensions.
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

    // External reductions use statement order, before permutation for commitment.
    let aux_views: Vec<&[EF]> = all_aux_values.iter().map(Vec::as_slice).collect();
    let assertions = statement
        .eval_external(&randomness, &aux_views, shape.order.log_heights())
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
    shape.order.reorder_to_proof_in_place(&mut aux_traces_ef);
    shape.order.reorder_to_proof_in_place(&mut all_aux_values);

    // Flatten EF -> F and commit aux traces
    let aux_traces: Vec<RowMajorMatrix<F>> = aux_traces_ef
        .into_iter()
        .map(|aux| {
            let base_width = aux.width() * EF::DIMENSION;
            let base_values = <EF as BasedVectorSpace<F>>::flatten_to_base(aux.values);
            RowMajorMatrix::new(base_values, base_width)
        })
        .collect();

    let mut aux = trace_span!(target: "miden::vm::prove", "commit to aux traces")
        .in_scope(|| commit_traces(config, &shape.airs, aux_traces, blinding.as_mut()))?;
    channel.send_commitment(aux.committed.root());
    for &value in all_aux_values.iter().flatten() {
        channel.send_algebra_element(value);
    }
    trace_span!(target: "miden::vm::prove", "composition grind", bits = grinding.composition())
        .in_scope(|| channel.grind(grinding.composition()));
    let alpha = channel.sample_algebra_element::<EF>();
    let beta = channel.sample_algebra_element::<EF>();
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
    let (quotient, tail) =
        trace_span!(target: "miden::vm::prove", "commit to quotient poly chunks").in_scope(
            || quotient::commit_quotient(config, coefficients, &shape, blinding.as_mut()),
        )?;
    channel.send_commitment(quotient.root());

    trace_span!(target: "miden::vm::prove", "OOD grind", bits = grinding.ood())
        .in_scope(|| channel.grind(grinding.ood()));
    let z: EF = domain.sample_ood_point(&mut channel);
    let points = [z, z * domain.trace_subgroup().generator()];
    let mut trees = Vec::with_capacity(4);
    if let Some(setup) = preprocessed {
        trees.push(setup.committed().tree());
    }
    trees.extend([main.committed.tree(), aux.committed.tree(), quotient.tree()]);
    let tails = blinding.as_ref().map(|_| {
        main.tails.append(&mut aux.tails);
        main.tails.push(tail);
        main.tails.as_slice()
    });
    trace_span!(target: "miden::vm::prove", "open").in_scope(|| {
        open_with_channel::<F, EF, SC::Lmcs, RowMajorMatrix<F>, _, 2>(
            *config.pcs(),
            grinding.pcs(),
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
        layout,
        log_capacity,
        commitment_order: shape.order.instance_indices().to_vec(),
        log_trace_heights: shape.order.log_heights().to_vec(),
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
