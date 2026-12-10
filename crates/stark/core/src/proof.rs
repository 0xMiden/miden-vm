//! STARK proof types and structured transcript.
//!
//! This module defines the proof artifact types shared by prover and verifier:
//! - [`StarkProofData`]: raw transcript data (field elements and commitments)
//! - [`StarkDigest`]: binding digest committing to the entire interaction
//! - [`StarkOutput`]: combined prover output (proof + digest)
//! - [`StarkProof`]: structured parse-only view of the full protocol interaction
//!
//! [`StarkProof`] has a [`from_data`](StarkProof::from_data) constructor
//! that parses it from a verifier instance, proof data, and a challenger, following
//! the same pattern as [`PcsProof`] alongside the PCS verifier. After parsing,
//! custom verifiers can use the structured proof plus the same
//! [`VerifierInstance`] without replaying the challenger.

extern crate alloc;

use alloc::{vec, vec::Vec};

use p3_challenger::{CanFinalizeDigest, CanObserve};
use p3_field::{ExtensionField, Field, TwoAdicField};
use serde::{Deserialize, Serialize};

// Re-exported here so the crate root does not need a dedicated `transcript` module: callers
// reach these via `proof::` alongside the proof types they parameterize.
pub use crate::transcript::{TranscriptChallenger, TranscriptData, TranscriptError};
use crate::{
    StarkConfig,
    air::{BaseAir, LiftedAir, MultiAir},
    domain::{Coset, DomainError, LiftedDomain, log_quotient_degree},
    lmcs::Lmcs,
    order::TraceOrder,
    pcs::{proof::PcsProof, verifier::CommitmentGroup},
    transcript::{Channel, VerifierChannel, VerifierTranscript},
    util::align::aligned_len,
    verifier::{VerifierError, VerifierInstance},
};

/// Commitment type alias for convenience.
type Commitment<F, EF, SC> = <<SC as StarkConfig<F, EF>>::Lmcs as Lmcs>::Commitment;

/// STARK proof: per-AIR log trace heights (instance order) plus the raw
/// transcript data.
///
/// The proof's AIR ordering is *not* stored. Both sides reconstruct it with a
/// stable sort by `(log_trace_height, instance_index)`, where `instance_index`
/// is the AIR's position in [`crate::air::Statement::airs`]. The derived
/// order then drives commitment grouping, aux-value layout, quotient accumulation, and PCS
/// opening widths. The proof therefore commits to the instance-order heights,
/// not an explicit ordering permutation.
///
/// [`Self::log_trace_heights`] exposes the proof-supplied heights. Verification validates their
/// shape against the AIRs and binds them into the Fiat-Shamir transcript.
// Bounds target `Commitment` directly; `SC` itself isn't `Serialize`/`Debug`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "TranscriptData<F, Commitment<F, EF, SC>>: Serialize"))]
#[serde(bound(deserialize = "TranscriptData<F, Commitment<F, EF, SC>>: Deserialize<'de>"))]
pub struct StarkProofData<F: TwoAdicField, EF: ExtensionField<F>, SC: StarkConfig<F, EF>> {
    /// Per-AIR log₂ trace heights, in instance order. Matches
    /// [`crate::air::Statement::airs`] position-for-position.
    pub(crate) log_trace_heights: Vec<u8>,
    pub(crate) transcript: TranscriptData<F, Commitment<F, EF, SC>>,
}

impl<F, EF, SC> core::fmt::Debug for StarkProofData<F, EF, SC>
where
    F: TwoAdicField + core::fmt::Debug,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    Commitment<F, EF, SC>: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StarkProofData")
            .field("log_trace_heights", &self.log_trace_heights)
            .field("transcript", &self.transcript)
            .finish()
    }
}

impl<F, EF, SC> StarkProofData<F, EF, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    /// Number of traces (instances) the proof was produced for.
    pub fn num_traces(&self) -> usize {
        self.log_trace_heights.len()
    }

    /// Per-AIR log₂ trace heights, in instance order.
    ///
    /// Bound into the Fiat-Shamir transcript during verification, so a verified proof's heights
    /// are the ones it was produced with. Security terms that scale with trace length read them
    /// from here.
    pub fn log_trace_heights(&self) -> &[u8] {
        &self.log_trace_heights
    }

    /// Number of base-field elements in the transcript.
    pub fn num_field_elements(&self) -> usize {
        self.transcript.fields().len()
    }

    /// Number of commitments in the transcript.
    pub fn num_commitments(&self) -> usize {
        self.transcript.commitments().len()
    }

    /// Total byte size of the proof.
    pub fn size_in_bytes(&self) -> usize {
        self.log_trace_heights.len() + self.transcript.size_in_bytes()
    }
}

/// Transcript digest: the challenger's native binding digest that commits to
/// the entire prover–verifier interaction. The prover and verifier must produce
/// the same digest for the proof to be valid.
pub type StarkDigest<F, EF, SC> =
    <<SC as StarkConfig<F, EF>>::Challenger as CanFinalizeDigest>::Digest;

/// Output of [`ProverInstance::prove`](crate::ProverInstance::prove): the proof
/// data and its transcript digest.
pub struct StarkOutput<F: TwoAdicField, EF: ExtensionField<F>, SC: StarkConfig<F, EF>> {
    /// Transcript digest committing to the entire prover–verifier interaction.
    pub digest: StarkDigest<F, EF, SC>,
    /// Proof data consumed by the verifier.
    pub proof: StarkProofData<F, EF, SC>,
}

impl<F, EF, SC> core::fmt::Debug for StarkOutput<F, EF, SC>
where
    F: TwoAdicField + core::fmt::Debug,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    StarkDigest<F, EF, SC>: core::fmt::Debug,
    Commitment<F, EF, SC>: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StarkOutput")
            .field("digest", &self.digest)
            .field("proof", &self.proof)
            .finish()
    }
}

/// Structured transcript view for the full lifted STARK protocol.
///
/// Captures the proof-carried commitments, sampled challenges, OOD point, parsed
/// PCS sub-transcript, and LMCS hint data needed to implement verification logic
/// without replaying the Fiat-Shamir challenger. Verification context that is not
/// proof data — the STARK config, statement, and optional preprocessed setup
/// commitment — remains on [`VerifierInstance`].
///
/// Constructed via [`from_data`](Self::from_data), which mirrors the transcript
/// steps of [`VerifierInstance::verify`](crate::VerifierInstance::verify),
/// finalizes the challenger once, and returns the binding digest alongside this
/// parsed view. Custom verifiers in external crates should use this type together
/// with the same verifier instance to avoid re-parsing raw transcript data.
pub struct StarkProof<EF, L>
where
    L: Lmcs,
    L::F: Field,
    EF: ExtensionField<L::F>,
{
    /// AIR ordering reconstructed from the proof's log trace heights.
    /// Validated and observed into the challenger by
    /// [`from_data`](Self::from_data). Read its data through
    /// [`log_trace_heights`](Self::log_trace_heights) and
    /// [`air_order`](Self::air_order).
    trace_order: TraceOrder,
    /// Main trace commitment.
    pub(crate) main_commit: L::Commitment,
    /// Grinding witness checked before the auxiliary challenges.
    pub(crate) auxiliary_pow_witness: L::F,
    /// Auxiliary trace commitment.
    pub(crate) aux_commit: L::Commitment,
    /// Aux values per AIR instance, in the proof's AIR ordering.
    pub all_aux_values: Vec<Vec<EF>>,
    /// Grinding witness checked before the constraint-composition challenges.
    pub(crate) composition_pow_witness: L::F,
    /// Quotient polynomial commitment.
    pub quotient_commit: L::Commitment,
    /// Grinding witness checked before the OOD point.
    pub(crate) ood_pow_witness: L::F,
    /// Out-of-domain evaluation point z.
    pub z: EF,
    /// PCS sub-proof (DEEP evals, FRI rounds, query openings).
    pub pcs_proof: PcsProof<EF, L>,
}

impl<EF, L> StarkProof<EF, L>
where
    L: Lmcs,
    L::F: TwoAdicField,
    EF: ExtensionField<L::F>,
{
    /// Per-AIR log₂ trace heights in instance order (matches
    /// [`crate::air::Statement::airs`] position-for-position).
    pub fn log_trace_heights(&self) -> &[u8] {
        self.trace_order.log_heights()
    }

    /// The proof's AIR ordering: position `j` holds the instance index of the
    /// AIR at proof position `j`. Derived deterministically from the heights.
    pub fn air_order(&self) -> Vec<u8> {
        self.trace_order.instance_indices().to_vec()
    }

    /// Parse a STARK transcript from a verifier instance, proof data, and a challenger.
    ///
    /// Mirrors the transcript-facing steps of
    /// [`VerifierInstance::verify`](crate::VerifierInstance::verify):
    /// 0. Reconstruct and validate AIR ordering from the proof heights, observe the optional
    ///    preprocessed commitment, then absorb statement-owned inputs and trace-shape data.
    /// 1. Receive the main trace commitment.
    /// 2. Check the grinding witness, then sample randomness for auxiliary traces.
    /// 3. Receive the auxiliary trace commitment.
    /// 4. Receive auxiliary values, per AIR instance in proof order.
    /// 5. Check the grinding witness, then sample constraint folding `alpha` and accumulation
    ///    `beta`.
    /// 6. Receive the quotient commitment.
    /// 7. Check the grinding witness, then sample the OOD point `z`.
    /// 8. Build PCS commitment groups, including per-group tree depths for any virtually lifted
    ///    preprocessed tree.
    /// 9. Parse the PCS sub-proof via `PcsProof::read_from_channel`.
    ///
    /// For a Miden instance, initialize `challenger` with
    /// [`protocol_challenger(config)`](crate::config::protocol_challenger) using the verifier
    /// instance's config.
    ///
    /// Returns the parsed proof and the digest of the consumed transcript. Use
    /// [`VerifierInstance::verify`](crate::VerifierInstance::verify) to authenticate the proof.
    #[allow(clippy::type_complexity)]
    pub fn from_data<MA, SC>(
        instance: &VerifierInstance<'_, L::F, EF, MA, SC>,
        data: &StarkProofData<L::F, EF, SC>,
        mut challenger: SC::Challenger,
    ) -> Result<(Self, StarkDigest<L::F, EF, SC>), VerifierError>
    where
        MA: MultiAir<L::F, EF>,
        SC: StarkConfig<L::F, EF, Lmcs = L>,
    {
        let config = instance.config();
        let statement = instance.statement();
        let preprocessed_commitment = instance.preprocessed_commitment();

        // Validate proof heights against host bounds, periodic lengths, and fixed preprocessing
        // heights before deriving the table-to-AIR mapping or parsing openings.
        let trace_order = TraceOrder::from_log_heights::<L::F, EF, _>(
            statement.airs(),
            data.log_trace_heights.clone(),
        )?;

        let preprocessed_trace_to_air = if preprocessed_commitment.is_some() {
            trace_order.preprocessed_air_for_trace_index::<L::F, EF, _>(statement.airs())
        } else {
            Vec::new()
        };

        let air_refs: Vec<&MA::Air> = statement.airs().iter().collect();
        let proof_ordered_airs = trace_order.to_proof_order(&air_refs);

        let log_blowup = config.pcs().log_blowup();
        let log_max_trace_height = trace_order.max_log_height();
        let max_lde_domain = LiftedDomain::<L::F>::try_canonical(log_max_trace_height, log_blowup)?;
        let grinding = config.grinding();
        config.pcs().validate_domain(&max_lde_domain, grinding.pcs())?;
        grinding.validate_field::<L::F>()?;

        // The preprocessed commitment is a trusted statement input and must be bound
        // before the rest of the instance data, matching the prover/verifier transcript.
        if let Some(commitment) = preprocessed_commitment {
            challenger.observe(commitment.clone());
        }

        // `Statement::observe` absorbs statement-owned inputs. The protocol then
        // binds the proof's instance count and log trace heights in instance order.
        statement.observe(&mut challenger, trace_order.log_heights());
        trace_order.observe_shape::<L::F, _>(&mut challenger);

        let mut channel = VerifierTranscript::from_data(challenger, &data.transcript);

        let alignment = config.lmcs().alignment();

        // Infer quotient degree from symbolic AIR analysis (max across all AIRs)
        let max_log_quotient_degree = proof_ordered_airs
            .iter()
            .map(|&air| log_quotient_degree::<L::F, EF, _>(air))
            .max()
            .expect("TraceOrder construction rejects empty AIR sets");
        if max_log_quotient_degree > log_blowup {
            return Err(DomainError::ConstraintDegreeTooHigh {
                log_quotient: max_log_quotient_degree,
                log_blowup,
            }
            .into());
        }
        let quotient_degree = 1usize << max_log_quotient_degree as usize;

        // 1. Receive main trace commitment
        let main_commit = channel.receive_commitment()?.clone();

        // 2. Sample randomness for aux traces. Nothing in this crate reads the samples, but
        // sampling advances the transcript, so the draws must stay.
        let max_num_randomness =
            proof_ordered_airs.iter().map(|air| air.num_randomness()).max().unwrap_or(0);

        let auxiliary_pow_witness = channel.grind(grinding.auxiliary())?;
        for _ in 0..max_num_randomness {
            let _: EF = channel.sample_algebra_element();
        }

        // 3. Receive aux trace commitment
        let aux_commit = channel.receive_commitment()?.clone();

        // 4. Receive aux values from the transcript (one EF element per aux value, per instance).
        let all_aux_values: Vec<Vec<EF>> = proof_ordered_airs
            .iter()
            .map(|air| {
                let count = air.num_aux_values();
                (0..count)
                    .map(|_| channel.receive_algebra_element::<EF>())
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;

        // 5. Sample constraint folding alpha and accumulation beta; the draws stay because
        // they advance the transcript.
        let composition_pow_witness = channel.grind(grinding.composition())?;
        let _: EF = channel.sample_algebra_element();
        let _: EF = channel.sample_algebra_element();

        // 6. Receive quotient commitment
        let quotient_commit = channel.receive_commitment()?.clone();

        // 7. Sample OOD point (outside max trace domain H and max LDE coset gK)
        let ood_pow_witness = channel.grind(grinding.ood())?;
        let z: EF = max_lde_domain.sample_ood_point(&mut channel);
        let h = max_lde_domain.trace_subgroup().generator();
        let z_next = z * h;

        // 8. Build commitment groups for PCS.
        //
        // The structured parser consumes the transcript directly, so widths here are
        // the aligned widths stored in LMCS committed matrices. Each group also carries its tree
        // depth for virtually lifted preprocessed traces.
        let main_widths: Vec<usize> = proof_ordered_airs
            .iter()
            .map(|air| aligned_len(air.width(), alignment))
            .collect();
        let quotient_width = aligned_len(quotient_degree * EF::DIMENSION, alignment);

        let aux_widths: Vec<usize> = proof_ordered_airs
            .iter()
            .map(|air| aligned_len(air.aux_width() * EF::DIMENSION, alignment))
            .collect();

        let full_log_height = log_max_trace_height + log_blowup;
        let mut commitments = Vec::with_capacity(4);
        if let Some(commitment) = preprocessed_commitment {
            let preprocessed_widths: Vec<usize> = preprocessed_trace_to_air
                .iter()
                .map(|&air_idx| {
                    aligned_len(statement.airs()[air_idx as usize].preprocessed_width(), alignment)
                })
                .collect();
            let preprocessed_log_height = preprocessed_trace_to_air
                .iter()
                .map(|&air_idx| trace_order.log_heights()[air_idx as usize])
                .max()
                .expect("preprocessed commitment implies at least one preprocessed AIR")
                + log_blowup;
            commitments.push(CommitmentGroup {
                root: commitment.clone(),
                widths: preprocessed_widths,
                log_height: preprocessed_log_height,
            });
        }
        commitments.push(CommitmentGroup {
            root: main_commit.clone(),
            widths: main_widths,
            log_height: full_log_height,
        });
        commitments.push(CommitmentGroup {
            root: aux_commit.clone(),
            widths: aux_widths,
            log_height: full_log_height,
        });
        commitments.push(CommitmentGroup {
            root: quotient_commit.clone(),
            widths: vec![quotient_width],
            log_height: full_log_height,
        });

        // 9. Parse PCS sub-proof
        let pcs_proof = PcsProof::read_from_channel::<_, 2>(
            *config.pcs(),
            grinding.pcs(),
            config.lmcs(),
            &commitments,
            &max_lde_domain,
            [z, z_next],
            &mut channel,
        )?;

        // 10. Finalize transcript and extract digest
        let digest = channel.finalize()?;

        Ok((
            Self {
                trace_order,
                main_commit,
                auxiliary_pow_witness,
                aux_commit,
                all_aux_values,
                composition_pow_witness,
                quotient_commit,
                ood_pow_witness,
                z,
                pcs_proof,
            },
            digest,
        ))
    }
}
