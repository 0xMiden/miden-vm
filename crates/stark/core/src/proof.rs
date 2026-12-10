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
    ShapeError, StarkConfig,
    air::{BaseAir, LiftedAir, MultiAir},
    domain::{Coset, LiftedDomain},
    lmcs::Lmcs,
    order::TraceOrder,
    pcs::{proof::PcsProof, verifier::CommitmentGroup},
    transcript::{Channel, VerifierChannel, VerifierTranscript},
    verifier::{VerifierError, VerifierInstance},
};

/// Commitment type alias for convenience.
type Commitment<F, EF, SC> = <<SC as StarkConfig<F, EF>>::Lmcs as Lmcs>::Commitment;

/// STARK proof: per-AIR log trace heights (instance order) plus the raw
/// transcript data and the public proof layout.
///
/// The first field on the wire is the layout tag, followed by the log₂ encoded
/// height and private commitment order. Both sides reconstruct the order with a
/// stable sort by `(log_encoded_height, instance_index)`, where `instance_index`
/// is the AIR's position in [`crate::air::Statement::airs`]. The derived
/// order then drives commitment grouping, aux-value layout, quotient accumulation, and PCS
/// opening widths. The verifier rejects a different capacity or permutation. The
/// preprocessed tree retains its setup order even when private traces repeat.
///
/// [`Self::log_trace_heights`] exposes the proof-supplied heights. Verification validates their
/// shape against the AIRs and binds them into the Fiat-Shamir transcript.
// Bounds target `Commitment` directly; `SC` itself isn't `Serialize`/`Debug`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "TranscriptData<F, Commitment<F, EF, SC>>: Serialize"))]
#[serde(bound(deserialize = "TranscriptData<F, Commitment<F, EF, SC>>: Deserialize<'de>"))]
pub struct StarkProofData<F: TwoAdicField, EF: ExtensionField<F>, SC: StarkConfig<F, EF>> {
    #[serde(deserialize_with = "read_layout")]
    pub(crate) layout: u8,
    pub(crate) log_capacity: u8,
    pub(crate) commitment_order: Vec<u8>,
    /// Per-AIR log₂ trace heights, in instance order. Matches
    /// [`crate::air::Statement::airs`] position-for-position.
    pub(crate) log_trace_heights: Vec<u8>,
    pub(crate) transcript: TranscriptData<F, Commitment<F, EF, SC>>,
}

fn read_layout<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u8, D::Error> {
    let tag = u8::deserialize(deserializer)?;
    match tag {
        0 | 2 => Ok(tag),
        _ => Err(serde::de::Error::custom("unknown STARK proof layout")),
    }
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
            .field("log_capacity", &self.log_capacity)
            .field("commitment_order", &self.commitment_order)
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
    /// Whether the proof uses blinded commitments. Verification authenticates this choice.
    pub fn is_blinded(&self) -> bool {
        self.layout != 0
    }

    /// Log₂ of the power-of-two domain before LDE expansion. The rate-slack layout
    /// derives the accepted coefficient count separately from its PCS parameters.
    pub fn log_capacity(&self) -> u8 {
        self.log_capacity
    }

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
        2 + self.commitment_order.len()
            + self.log_trace_heights.len()
            + self.transcript.size_in_bytes()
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

/// Validate the part of repetition that is visible from public shape. An AIR
/// that cannot close a block onto itself must occupy all L constraint rows.
pub(crate) fn check_repetition<F, EF, A: LiftedAir<F, EF>>(
    airs: &[A],
    order: &TraceOrder,
    log_rows: u8,
) -> Result<(), ShapeError>
where
    F: Field,
{
    for (air, (relation, &original)) in airs.iter().zip(order.log_heights()).enumerate() {
        if original != log_rows && !relation.supports_trace_repetition() {
            return Err(ShapeError::UnsupportedRepetition { air, original, lifted: log_rows });
        }
    }
    Ok(())
}

pub(crate) fn observe_shape<F: Field, C: CanObserve<F>>(
    order: &TraceOrder,
    layout: u8,
    log_capacity: u8,
    challenger: &mut C,
) {
    order.observe_shape::<F, _>(challenger);
    // Preserve the recursive transcript for the canonical ordinary layout.
    // Any other layout gets a distinct prefix before the first root.
    if layout != 0 || log_capacity != order.max_log_height() {
        challenger.observe(F::from_u8(layout));
        challenger.observe(F::from_u8(log_capacity));
        for &air in order.instance_indices() {
            challenger.observe(F::from_u8(air));
        }
    }
}

pub(crate) struct StarkHeader<EF, C> {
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
        TraceOrder,
        LiftedDomain<F>,
        crate::domain::EvaluationDomain<F>,
        StarkHeader<EF, Commitment<F, EF, SC>>,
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
    if !matches!(data.layout, 0 | 2) {
        return Err(ShapeError::InvalidLayout(data.layout).into());
    }
    let blinded = data.is_blinded();
    // `TraceOrder::from_log_heights` validates the (untrusted) proof heights
    // against the AIRs: it bounds `log_h` within the host's `usize` width
    // (later code dereferences `1usize << log_h` and would otherwise overflow on
    // a malicious proof) and checks per-AIR periodic lengths and fixed preprocessing heights.
    // Statement::new already enforced the input-side contracts before construction.
    let order =
        TraceOrder::from_log_heights::<F, EF, _>(statement.airs(), data.log_trace_heights.clone())?;
    let shape = crate::shape::ProofShape::new::<EF, _>(config, statement.airs(), order, blinded)
        .map_err(|err| match err {
            ShapeError::Domain(domain) => VerifierError::Domain(domain),
            other => VerifierError::Shape(other),
        })?;
    let order = shape.order;
    let reconstruction = shape.reconstruction;
    let pcs = *reconstruction.lifted();
    let grinding = config.grinding();
    config.pcs().validate_domain(&pcs, grinding.pcs())?;
    grinding.validate_field::<F>()?;
    if data.log_capacity != pcs.log_trace_height() {
        return Err(ShapeError::InvalidCapacity {
            capacity: data.log_capacity,
            rows: pcs.log_trace_height(),
        }
        .into());
    }
    if data.commitment_order != order.instance_indices() {
        return Err(ShapeError::InvalidCommitmentOrder.into());
    }

    let airs: Vec<_> = order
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

    // `Statement::observe` absorbs statement-owned inputs. The protocol then
    // binds the instance count and each log trace height in instance order.
    statement.observe(&mut challenger, order.log_heights());
    observe_shape::<F, _>(&order, data.layout, data.log_capacity, &mut challenger);
    let mut channel = VerifierTranscript::from_data(challenger, &data.transcript);

    // 1. Receive main trace commitment
    let main = channel.receive_commitment()?.clone();

    // 2. Sample randomness for aux traces. Even the structured parser must
    // perform these draws because they advance the transcript.
    let max_randomness = airs.iter().map(|air| air.num_randomness()).max().unwrap_or(0);
    channel.grind(grinding.auxiliary())?;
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
    channel.grind(grinding.composition())?;
    let alpha = channel.sample_algebra_element();
    let beta = channel.sample_algebra_element();

    // 6. Receive quotient commitment
    let quotient = channel.receive_commitment()?.clone();

    // 7. Sample OOD point (outside max trace domain H and max LDE coset gK)
    channel.grind(grinding.ood())?;
    let z: EF = pcs.sample_ood_point(&mut channel);
    let points = [z, z * pcs.trace_subgroup().generator()];

    // 8. Build commitment groups for PCS with original (unpadded) widths.
    // The PCS aligned wrapper handles alignment and truncation internally.
    // The preprocessed group (when present) is first, mirroring the prover. Its
    // widths are in committed preprocessed trace order, while main/aux are in proof order.
    let mut groups = Vec::with_capacity(4);
    if let Some(root) = preprocessed {
        let slots = order.preprocessed_air_for_trace_index::<F, EF, _>(statement.airs());
        // The preprocessed tree is committed at its own setup-fixed depth, determined by the
        // tallest preprocessed trace. The PCS virtually lifts it to the max when shorter.
        let table_log = order.log_heights()[*slots.last().expect("setup AIR") as usize];
        groups.push(CommitmentGroup {
            root: root.clone(),
            widths: slots
                .iter()
                .map(|&i| statement.airs()[i as usize].preprocessed_width())
                .collect(),
            log_height: table_log + log_blowup,
            mask: false,
            salt_width: 0,
        });
    }
    let salt_width = if blinded { config.blinding_salt_width() } else { 0 };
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
            widths: vec![reconstruction.quotient_degree() * EF::DIMENSION],
            log_height: pcs.log_lde_height(),
            mask: blinded,
            salt_width,
        },
    ]);
    let header = StarkHeader {
        groups,
        aux_values,
        randomness,
        alpha,
        beta,
        points,
    };
    Ok((order, pcs, reconstruction, header, channel))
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
    /// Auxiliary trace commitment.
    pub(crate) aux_commit: L::Commitment,
    /// Aux values per AIR instance, in the proof's AIR ordering.
    pub all_aux_values: Vec<Vec<EF>>,
    /// Quotient polynomial commitment.
    pub quotient_commit: L::Commitment,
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
    /// AIR at proof position `j`. Derived from the heights, AIR degrees and PCS parameters.
    pub fn air_order(&self) -> Vec<u8> {
        self.trace_order.instance_indices().to_vec()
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
        let (trace_order, pcs, _, header, mut channel) = read_header(instance, data, challenger)?;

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
            &pcs,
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
                trace_order,
                main_commit,
                aux_commit,
                all_aux_values,
                quotient_commit,
                z,
                pcs_proof,
            },
            digest,
        ))
    }
}
