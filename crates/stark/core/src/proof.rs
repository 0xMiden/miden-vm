//! STARK proof types and structured transcript.
//!
//! This module defines the proof artifact types shared by prover and verifier:
//! - [`StarkParameters`]: blowup, query count and grinding schedule for one STARK
//! - [`ProofHeader`]: parameters, layout and trace heights read before transcript decoding
//! - [`StarkProofData`]: the STARK body (layout, original trace heights and transcript)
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

mod header;
pub(crate) mod params;

use alloc::{vec, vec::Vec};

pub use header::{HeaderError, ProofHeader, encode_proof_parameters};
use p3_challenger::{CanFinalizeDigest, CanObserve};
use p3_field::{ExtensionField, Field, TwoAdicField};
pub use params::{LOG_FOLDING_ARITY, StarkParameterError, StarkParameters};
use serde::{Deserialize, Serialize};

// Re-exported here so the crate root does not need a dedicated `transcript` module: callers
// reach these via `proof::` alongside the proof types they parameterize.
pub use crate::transcript::{TranscriptChallenger, TranscriptData, TranscriptError};
use crate::{
    ShapeError, StarkConfig, TraceShape,
    air::{BaseAir, LiftedAir, MultiAir},
    domain::Coset,
    lmcs::Lmcs,
    order::CommitmentOrder,
    pcs::{proof::PcsProof, verifier::CommitmentGroup},
    shape::ProofShape,
    transcript::{Channel, VerifierChannel, VerifierTranscript},
    verifier::{VerifierError, VerifierInstance},
};

/// Commitment type alias for convenience.
type Commitment<F, EF, SC> = <<SC as StarkConfig<F, EF>>::Lmcs as Lmcs>::Commitment;

/// Layout byte in the STARK body and in recursive advice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(try_from = "u8", into = "u8")]
pub enum ProofLayout {
    /// Commit the original traces.
    Ordinary = 0,
    /// Commit the repeated, masked traces.
    Blinded = 2,
}

impl TryFrom<u8> for ProofLayout {
    type Error = ShapeError;

    fn try_from(tag: u8) -> Result<Self, Self::Error> {
        match tag {
            0 => Ok(Self::Ordinary),
            2 => Ok(Self::Blinded),
            _ => Err(ShapeError::InvalidLayout(tag)),
        }
    }
}

impl From<ProofLayout> for u8 {
    fn from(layout: ProofLayout) -> Self {
        layout as u8
    }
}

/// The STARK body contains the layout tag, original log trace heights in instance order
/// and transcript data. VM and precompile proofs prepend the two parameter words
/// read by [`ProofHeader`].
///
/// Both sides derive the encoded heights from the AIRs, original heights and PCS parameters.
/// Sorting by `(log_encoded_height, instance_index)` gives the private commitment order
/// used for auxiliary values, quotient accumulation and PCS openings. The preprocessed
/// tree retains its setup order even when private traces repeat.
///
/// Verification checks the supplied heights against the AIRs and binds them into the
/// Fiat-Shamir transcript.
// Bounds target `Commitment` directly; `SC` itself isn't `Serialize`/`Debug`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "TranscriptData<F, Commitment<F, EF, SC>>: Serialize"))]
#[serde(bound(deserialize = "TranscriptData<F, Commitment<F, EF, SC>>: Deserialize<'de>"))]
pub struct StarkProofData<F: TwoAdicField, EF: ExtensionField<F>, SC: StarkConfig<F, EF>> {
    pub(crate) layout: ProofLayout,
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
            .field("layout", &self.layout)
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
    /// The proof's layout tag. Verification authenticates this choice.
    pub fn layout(&self) -> ProofLayout {
        self.layout
    }

    /// Whether the proof uses blinded commitments.
    pub fn is_blinded(&self) -> bool {
        self.layout == ProofLayout::Blinded
    }

    /// Number of traces (instances) the proof was produced for.
    pub fn num_traces(&self) -> usize {
        self.log_trace_heights.len()
    }

    /// Per-AIR log₂ trace heights, in instance order.
    ///
    /// Verification binds these original heights to the transcript. For security estimates,
    /// [`VerifierInstance::verify_with_log_capacity`] returns log₂ of the largest encoded
    /// height, including any repetition needed for blinding.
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

    /// Size of the proof payload in bytes, excluding serialization framing.
    pub fn size_in_bytes(&self) -> usize {
        1 + self.log_trace_heights.len() + self.transcript.size_in_bytes()
    }
}

/// Transcript digest: the challenger's native binding digest that commits to
/// the entire prover–verifier interaction. The prover and verifier must produce
/// the same digest for the proof to be valid.
pub type StarkDigest<F, EF, SC> =
    <<SC as StarkConfig<F, EF>>::Challenger as CanFinalizeDigest>::Digest;

/// Output of [`prove`](crate::prove): the proof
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

pub(crate) struct StarkHeader<F, EF, C> {
    pub(crate) auxiliary_pow_witness: F,
    pub(crate) composition_pow_witness: F,
    pub(crate) ood_pow_witness: F,
    pub(crate) groups: Vec<CommitmentGroup<C>>,
    pub(crate) aux_values: Vec<Vec<EF>>,
    pub(crate) randomness: Vec<EF>,
    pub(crate) alpha: EF,
    pub(crate) beta: EF,
    pub(crate) points: [EF; 2],
}

/// Replay the common prefix for verification and structured parsing. Validate the
/// proof-supplied heights before converting them into domain sizes. Both consumers
/// must draw the same challenges, even when parsing only needs the transcript position.
#[allow(clippy::type_complexity)]
pub(crate) fn read_header<'p, F, EF, MA, SC>(
    instance: &VerifierInstance<'_, F, EF, MA, SC>,
    data: &'p StarkProofData<F, EF, SC>,
    mut challenger: SC::Challenger,
) -> Result<
    (
        ProofShape<F>,
        StarkHeader<F, EF, Commitment<F, EF, SC>>,
        VerifierTranscript<'p, F, Commitment<F, EF, SC>, SC::Challenger>,
    ),
    VerifierError,
>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    let config = instance.config();
    let statement = instance.statement();
    let preprocessed = instance.preprocessed_commitment();
    let blinded = data.is_blinded();
    // `TraceShape::from_log_heights` validates the (untrusted) proof heights
    // against the AIRs: it bounds `log_h` within the host's `usize` width
    // (later code dereferences `1usize << log_h` and would otherwise overflow on
    // a malicious proof) and checks per-AIR periodic lengths and fixed preprocessing heights.
    // Statement::new already enforced the input-side contracts before construction.
    let heights =
        TraceShape::from_log_heights::<F, EF, _>(statement.airs(), data.log_trace_heights.clone())?;
    let shape =
        ProofShape::new::<EF, _>(config, statement.airs(), heights, blinded).map_err(|err| {
            match err {
                ShapeError::Domain(domain) => VerifierError::Domain(domain),
                other => VerifierError::Shape(other),
            }
        })?;
    let pcs = shape.reconstruction.lifted();
    let grinding = config.grinding();
    config.pcs().validate_domain(pcs, grinding.pcs())?;
    grinding.validate_field::<F>()?;

    let airs: Vec<_> = shape
        .commitment_order
        .instance_indices()
        .iter()
        .map(|&i| &statement.airs()[i as usize])
        .collect();
    let log_blowup = config.pcs().log_blowup();

    // Observe the preprocessed commitment first (when present), mirroring the
    // prover. It is a trusted statement input, not read from the proof.
    if let Some(root) = preprocessed {
        challenger.observe(root.clone());
    }

    statement.observe(&mut challenger, &shape.trace_shape);
    let mut channel = VerifierTranscript::from_data(challenger, &data.transcript);

    // 1. Receive main trace commitment
    let main = channel.receive_commitment()?.clone();

    // 2. Sample randomness for aux traces. Even the structured parser must
    // perform these draws because they advance the transcript.
    let max_randomness = airs.iter().map(|air| air.num_randomness()).max().unwrap_or(0);
    let auxiliary_pow_witness = channel.grind(grinding.auxiliary())?;
    let randomness = (0..max_randomness).map(|_| channel.sample_algebra_element()).collect();

    // 3. Receive aux trace commitment
    let aux = channel.receive_commitment()?.clone();

    // 4. Receive aux values from the transcript (one EF element per aux value, per instance).
    // When no AIR has aux columns, each entry is empty so nothing is received.
    let aux_values = airs
        .iter()
        .map(|air| (0..air.num_aux_values()).map(|_| channel.receive_algebra_element()).collect())
        .collect::<Result<_, _>>()?;

    // 5. Sample constraint folding alpha and accumulation beta
    let composition_pow_witness = channel.grind(grinding.composition())?;
    let alpha = channel.sample_algebra_element();
    let beta = channel.sample_algebra_element();

    // 6. Receive quotient commitment
    let quotient = channel.receive_commitment()?.clone();

    // 7. Sample OOD point (outside max trace domain H and max LDE coset gK)
    let ood_pow_witness = channel.grind(grinding.ood())?;
    let z: EF = pcs.sample_ood_point(&mut channel);
    let points = [z, z * pcs.trace_subgroup().generator()];

    // 8. Build commitment groups for PCS with original (unpadded) widths.
    // The PCS aligned wrapper handles alignment and truncation internally.
    // The preprocessed group (when present) is first, mirroring the prover. Its
    // widths are in committed preprocessed trace order, while main/aux are in proof order.
    let mut groups = Vec::with_capacity(4);
    if let Some(root) = preprocessed {
        let tables = statement.preprocessed_order().tables();
        // The preprocessed tree is committed at its own setup-fixed depth, determined by the
        // tallest preprocessed trace. The PCS virtually lifts it to the max when shorter.
        let &(table_log, _) = tables.last().expect("setup AIR");
        groups.push(CommitmentGroup {
            root: root.clone(),
            widths: tables.iter().map(|&(_, i)| statement.airs()[i].preprocessed_width()).collect(),
            log_height: table_log + log_blowup,
            mask: false,
            salt_width: 0,
        });
    }
    let salt_width = usize::from(config.pcs().mode().salt_width());
    groups.extend([
        CommitmentGroup {
            root: main,
            widths: airs.iter().map(|air| air.width()).collect(),
            log_height: pcs.log_lde_height(),
            mask: false,
            salt_width,
        },
        CommitmentGroup {
            root: aux,
            widths: airs.iter().map(|air| air.aux_width() * EF::DIMENSION).collect(),
            log_height: pcs.log_lde_height(),
            mask: false,
            salt_width,
        },
        CommitmentGroup {
            root: quotient,
            widths: vec![shape.reconstruction.quotient_degree() * EF::DIMENSION],
            log_height: pcs.log_lde_height(),
            mask: blinded,
            salt_width,
        },
    ]);
    let header = StarkHeader {
        auxiliary_pow_witness,
        composition_pow_witness,
        ood_pow_witness,
        groups,
        aux_values,
        randomness,
        alpha,
        beta,
        points,
    };
    Ok((shape, header, channel))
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
    /// Validated original heights in instance order.
    trace_shape: TraceShape,
    /// Private commitment positions mapped to AIRs by encoded height and AIR index.
    commitment_order: CommitmentOrder,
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
    /// The original trace shape validated against the AIRs during parsing.
    ///
    /// Use this with [`Statement::eval_external`](crate::air::Statement::eval_external)
    /// on the same verifier instance, with the auxiliary values in instance order.
    pub fn trace_shape(&self) -> &TraceShape {
        &self.trace_shape
    }

    /// Per-AIR log₂ trace heights in instance order (matches
    /// [`crate::air::Statement::airs`] position-for-position).
    pub fn log_trace_heights(&self) -> &[u8] {
        self.trace_shape.log_heights()
    }

    /// The proof's AIR ordering: position `j` holds the instance index of the
    /// AIR at proof position `j`. Derived from the heights, AIR degrees and PCS parameters.
    pub fn air_order(&self) -> Vec<u8> {
        self.commitment_order.instance_indices().to_vec()
    }

    /// Parse a STARK transcript from a verifier instance, proof data, and a challenger.
    ///
    /// Mirrors the transcript-facing steps of
    /// [`VerifierInstance::verify`](crate::VerifierInstance::verify):
    /// 0. Reconstruct and validate AIR ordering from the proof shape, observe the optional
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
        challenger: SC::Challenger,
    ) -> Result<(Self, StarkDigest<L::F, EF, SC>), VerifierError>
    where
        MA: MultiAir<L::F, EF>,
        SC: StarkConfig<L::F, EF, Lmcs = L>,
    {
        let config = instance.config();
        let (
            ProofShape {
                trace_shape,
                commitment_order,
                reconstruction,
                ..
            },
            header,
            mut channel,
        ) = read_header(instance, data, challenger)?;

        // The structured parser consumes the transcript directly, so widths here are
        // the aligned widths stored in LMCS committed matrices. Each group also carries its tree
        // depth for virtually lifted preprocessed traces.
        let commitments: Vec<_> = header
            .groups
            .iter()
            .map(|group| group.aligned(config.lmcs().alignment()))
            .collect();

        // 9. Parse PCS sub-proof
        let pcs_proof = PcsProof::read_from_channel::<_, 2>(
            *config.pcs(),
            config.grinding().pcs(),
            config.lmcs(),
            &commitments,
            reconstruction.lifted(),
            header.points,
            &mut channel,
        )?;

        // 10. Finalize transcript and extract digest
        let digest = channel.finalize()?;
        let group = commitments.len() - 3;
        let main_commit = commitments[group].root.clone();
        let aux_commit = commitments[group + 1].root.clone();
        let quotient_commit = commitments[group + 2].root.clone();
        let all_aux_values = header.aux_values;
        let z = header.points[0];

        Ok((
            Self {
                trace_shape,
                commitment_order,
                main_commit,
                auxiliary_pow_witness: header.auxiliary_pow_witness,
                aux_commit,
                all_aux_values,
                composition_pow_witness: header.composition_pow_witness,
                quotient_commit,
                ood_pow_witness: header.ood_pow_witness,
                z,
                pcs_proof,
            },
            digest,
        ))
    }
}
